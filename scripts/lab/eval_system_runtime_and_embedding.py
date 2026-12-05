"""End-to-end PDF scan stage latency, resource footprint, and system-embedding benchmark."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import ctypes
from ctypes import wintypes
from datetime import datetime, timezone
from email.mime.application import MIMEApplication
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
import hashlib
import io
import json
import math
import os
from pathlib import Path
import platform
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any

import numpy as np
import onnxruntime as ort
import pikepdf

REPO = Path(__file__).resolve().parents[2]
if str(REPO / "src") not in sys.path:
    sys.path.insert(0, str(REPO / "src"))
if str(REPO / "production") not in sys.path:
    sys.path.insert(0, str(REPO / "production"))
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from scripts.lab.verify_v4_1_real_pdfs import (
    PINNED_SAFE_FIXTURE_SHA256S,
    _compute_all_pages_min_ssim,
    _extract_full_text,
    materialize_68_real_pdfs_and_cdr_cases,
)

from malpdf.gateway.mail_filter import MailGatewayFilter
from malpdf.models.v4_graph_numpy import (
    collate_v4_numpy_feed,
    extract_semantic_evidence_v4_np,
    single_graph_tuple,
)
from malpdf.scanner.forensic import (
    _calibrated_probability,
    _reconcile_semantic_verdict,
    mark_verified_benign_js_nodes,
    semantic_graph_selection,
)

MANIFEST_PATH = REPO / "production/configs/onnx_manifest.json"
DEFAULT_RUN_ROOT = REPO / "reports/experiments/transgraph_v4_2/run_20261205T093636091608Z_1d46e41bef90"
DEFAULT_BULK_SUBDIR = "live_publisher_bulk_3127_unified_v4_2"
SEALED_BULK_3127_PATH = DEFAULT_RUN_ROOT / DEFAULT_BULK_SUBDIR / "sealed_export_3127.json"
BULK_METRICS_PATH = DEFAULT_RUN_ROOT / DEFAULT_BULK_SUBDIR / "metrics.json"
DEFAULT_OUT_DIR = REPO / "reports/experiments/transgraph_v4_2/runtime_embedding_20261205"
REQUIRED_BULK_ACCEPTANCE_GATES: frozenset[str] = frozenset(
    {
        "all_3127_live_scored",
        "zero_policy_fusion_overrides",
        "zero_verdict_conformal_contradictions",
        "conformal_benign_coverage_ge_99pct",
        "conformal_false_malicious_le_alpha_1pct",
        "unified_fp_strictly_better_than_prior_25",
    }
)


def _is_link_or_reparse(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return bool(reparse_flag and (getattr(st, "st_file_attributes", 0) & reparse_flag))


def resolve_and_validate_bulk_3127_dir(
    bulk_subdir: str = DEFAULT_BULK_SUBDIR,
    *,
    run_root: Path = DEFAULT_RUN_ROOT,
) -> dict[str, Any]:
    if not isinstance(bulk_subdir, str) or not bulk_subdir or bulk_subdir != bulk_subdir.strip():
        raise ValueError("invalid_bulk_subdir:empty_or_padded")
    if "/" in bulk_subdir or "\\" in bulk_subdir or bulk_subdir in {".", ".."}:
        raise ValueError(f"invalid_bulk_subdir_escape:{bulk_subdir}")
    rel = Path(bulk_subdir)
    if rel.is_absolute() or ".." in rel.parts or len(rel.parts) != 1 or rel.name != bulk_subdir:
        raise ValueError(f"invalid_bulk_subdir_escape:{bulk_subdir}")
    root_resolved = run_root.resolve()
    raw_target_dir = root_resolved / bulk_subdir
    if _is_link_or_reparse(raw_target_dir):
        raise ValueError(f"invalid_bulk_subdir_escape:{bulk_subdir}")
    target_dir = raw_target_dir.resolve()
    if target_dir == root_resolved or not target_dir.is_relative_to(root_resolved) or not target_dir.is_dir():
        raise ValueError(f"missing_bulk_subdir:{bulk_subdir}")

    max_artifact_bytes = 128 * 1024 * 1024

    def _read_verified_handle(fd: int, fname: str) -> tuple[str, dict[str, Any]]:
        try:
            st_before = os.fstat(fd)
            if not stat.S_ISREG(st_before.st_mode) or st_before.st_size <= 0 or st_before.st_size > max_artifact_bytes:
                raise ValueError(f"invalid_bulk_artifact_size:{fname}")
            with os.fdopen(fd, "rb", closefd=True) as fh:
                fd = -1
                raw_bytes = fh.read(max_artifact_bytes + 1)
                st_after = os.fstat(fh.fileno())
        finally:
            if fd >= 0:
                os.close(fd)
        ident_b = (st_before.st_dev, st_before.st_ino, st_before.st_size, st_before.st_mtime_ns)
        ident_a = (st_after.st_dev, st_after.st_ino, st_after.st_size, st_after.st_mtime_ns)
        if len(raw_bytes) > max_artifact_bytes or len(raw_bytes) != st_before.st_size or ident_b != ident_a:
            raise ValueError(f"bulk_artifact_changed_during_read:{fname}")
        digest = _sha256_bytes(raw_bytes)
        parsed = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError(f"invalid_bulk_artifact_json:{fname}")
        return digest, parsed

    use_dir_fd = hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW") and (os.open in os.supports_dir_fd)
    if use_dir_fd:
        root_fd = os.open(root_resolved, os.O_RDONLY | os.O_DIRECTORY)
        dir_fd = -1
        try:
            try:
                dir_fd = os.open(bulk_subdir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
            except OSError as exc:
                raise ValueError(f"missing_bulk_subdir:{bulk_subdir}") from exc

            def _read_contained_json(fname: str) -> tuple[Path, str, dict[str, Any]]:
                try:
                    file_fd = os.open(
                        fname,
                        os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0),
                        dir_fd=dir_fd,
                    )
                except OSError as exc:
                    raise ValueError(f"missing_bulk_artifact:{fname}") from exc
                digest, parsed = _read_verified_handle(file_fd, fname)
                return target_dir / fname, digest, parsed

            metrics_path, metrics_sha, bulk_metrics = _read_contained_json("metrics.json")
            lock_path, lock_sha, bulk_lock = _read_contained_json("locked_methodology.json")
            sealed_path, sealed_sha, sealed_3127 = _read_contained_json("sealed_export_3127.json")
        finally:
            if dir_fd >= 0:
                os.close(dir_fd)
            os.close(root_fd)
    else:
        st_dir_pin = os.lstat(raw_target_dir)
        dir_pin_id = (st_dir_pin.st_dev, st_dir_pin.st_ino)

        def _assert_dir_pinned(fname: str) -> None:
            if _is_link_or_reparse(raw_target_dir):
                raise ValueError(f"escaped_bulk_artifact:{fname}")
            st_cur = os.lstat(raw_target_dir)
            if (st_cur.st_dev, st_cur.st_ino) != dir_pin_id:
                raise ValueError(f"escaped_bulk_artifact:{fname}")

        def _read_contained_json(fname: str) -> tuple[Path, str, dict[str, Any]]:
            _assert_dir_pinned(fname)
            candidate = raw_target_dir / fname
            if _is_link_or_reparse(candidate):
                raise ValueError(f"escaped_bulk_artifact:{fname}")
            try:
                st_pre = os.lstat(candidate)
            except OSError as exc:
                raise ValueError(f"missing_bulk_artifact:{fname}") from exc
            if not stat.S_ISREG(st_pre.st_mode):
                raise ValueError(f"missing_bulk_artifact:{fname}")
            resolved = candidate.resolve()
            if resolved.parent != target_dir:
                raise ValueError(f"escaped_bulk_artifact:{fname}")
            try:
                file_fd = os.open(candidate, os.O_RDONLY | getattr(os, "O_BINARY", 0))
            except OSError as exc:
                raise ValueError(f"missing_bulk_artifact:{fname}") from exc
            try:
                st_fd = os.fstat(file_fd)
                if (st_pre.st_dev, st_pre.st_ino) != (st_fd.st_dev, st_fd.st_ino):
                    raise ValueError(f"escaped_bulk_artifact:{fname}")
                _assert_dir_pinned(fname)
                if _is_link_or_reparse(candidate):
                    raise ValueError(f"escaped_bulk_artifact:{fname}")
                st_post = os.lstat(candidate)
                if (st_post.st_dev, st_post.st_ino) != (st_fd.st_dev, st_fd.st_ino):
                    raise ValueError(f"escaped_bulk_artifact:{fname}")
            except Exception:
                os.close(file_fd)
                raise
            digest, parsed = _read_verified_handle(file_fd, fname)
            _assert_dir_pinned(fname)
            return resolved, digest, parsed

        metrics_path, metrics_sha, bulk_metrics = _read_contained_json("metrics.json")
        lock_path, lock_sha, bulk_lock = _read_contained_json("locked_methodology.json")
        sealed_path, sealed_sha, sealed_3127 = _read_contained_json("sealed_export_3127.json")

    if bulk_metrics.get("locked_methodology_sha256") != lock_sha:
        raise ValueError("bulk_locked_methodology_sha256_mismatch")
    saved_shas = bulk_lock.get("saved_artifact_sha256s")
    if not isinstance(saved_shas, dict) or saved_shas.get("sealed_export_3127.json") != sealed_sha:
        raise ValueError("bulk_sealed_export_sha256_mismatch")

    cov = bulk_metrics.get("coverage")
    all_3127 = bulk_metrics.get("all_3127_population")
    rows = sealed_3127.get("rows")
    pred_avail = cov.get("prediction_available_count") if isinstance(cov, dict) else None
    denom_scored = all_3127.get("denominator_scored") if isinstance(all_3127, dict) else None
    if (
        type(pred_avail) is not int
        or pred_avail != 3127
        or type(denom_scored) is not int
        or denom_scored != 3127
        or not isinstance(rows, list)
        or len(rows) != 3127
    ):
        raise ValueError("bulk_cohort_size_not_3127")

    gates = bulk_metrics.get("acceptance_gates")
    if not isinstance(gates, dict) or set(gates.keys()) != REQUIRED_BULK_ACCEPTANCE_GATES:
        raise ValueError("bulk_acceptance_gates_keys_mismatch")
    for gate_name in sorted(REQUIRED_BULK_ACCEPTANCE_GATES):
        val = gates.get(gate_name)
        if type(val) is not bool or val is not True:
            raise ValueError(f"bulk_acceptance_gate_failed:{gate_name}")

    return {
        "bulk_subdir": bulk_subdir,
        "metrics_path": metrics_path,
        "lock_path": lock_path,
        "sealed_path": sealed_path,
        "metrics_sha256": metrics_sha,
        "lock_sha256": lock_sha,
        "sealed_sha256": sealed_sha,
        "bulk_metrics": bulk_metrics,
        "sealed_3127": sealed_3127,
    }


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _snapshot_protected_files() -> dict[str, str]:
    paths = sorted(
        list((REPO / "production/models").glob("*"))
        + list((REPO / "production/configs").glob("*"))
        + [
            REPO / "configs/transgraph_v4_contract.json",
            REPO / "configs/conformal_calibration_v4.json",
            REPO / "configs/pdf_signature_rules.json",
            REPO / "scripts/lab/score_v4_external_holdout.py",
            REPO / "tests/test_score_v4_external_holdout.py",
        ]
    )
    return {p.relative_to(REPO).as_posix(): _sha256_file(p) for p in paths if p.is_file()}


def _write_json_atomic(path: Path, payload: dict[str, Any]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.stem}_", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
    return _sha256_bytes(raw)


class _ProcessMemoryCounters(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def get_process_memory_mib() -> dict[str, float]:
    if os.name == "nt":
        counters = _ProcessMemoryCounters()
        counters.cb = ctypes.sizeof(_ProcessMemoryCounters)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        psapi.GetProcessMemoryInfo.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_ProcessMemoryCounters),
            wintypes.DWORD,
        ]
        psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
        ok = psapi.GetProcessMemoryInfo(kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb)
        if not ok:
            raise OSError("GetProcessMemoryInfo_failed")
        mib = float(1024 * 1024)
        return {
            "working_set_mib": round(counters.WorkingSetSize / mib, 2),
            "peak_working_set_mib": round(counters.PeakWorkingSetSize / mib, 2),
        }
    import resource

    usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    divisor = float(1024 * 1024) if sys.platform == "darwin" else 1024.0
    peak_mib = round(float(usage) / divisor, 2)
    return {"working_set_mib": peak_mib, "peak_working_set_mib": peak_mib}


def quantiles_ms(values: Sequence[float]) -> dict[str, float | int]:
    arr = np.asarray(values, dtype=np.float64)
    if arr.ndim != 1 or arr.size == 0 or not np.isfinite(arr).all():
        raise ValueError("invalid_latency_samples")
    return {
        "count": int(arr.size),
        "min_ms": round(float(arr.min()), 3),
        "p25_ms": round(float(np.percentile(arr, 25)), 3),
        "p50_ms": round(float(np.median(arr)), 3),
        "p75_ms": round(float(np.percentile(arr, 75)), 3),
        "p90_ms": round(float(np.percentile(arr, 90)), 3),
        "p95_ms": round(float(np.percentile(arr, 95)), 3),
        "max_ms": round(float(arr.max()), 3),
        "mean_ms": round(float(arr.mean()), 3),
    }


def measure_contiguous_stages(scanner: Any, raw_pdf: bytes) -> dict[str, Any]:
    t0 = time.perf_counter()
    ingest_data = scanner.ingestion.ingest(raw_pdf)
    t1 = time.perf_counter()

    if ingest_data.get("prediction_blockers"):
        raise ValueError(f"unexpected_prediction_blocker:{ingest_data['prediction_blockers']}")

    if scanner.is_v4:
        ingest_data["v3_feature_names"] = ingest_data["v4_feature_names"]
        ingest_data["v3_raw_feature_vec"] = ingest_data["v4_raw_feature_vec"]
        ingest_data["v3_tab_features"] = ingest_data["v4_tab_features"]
        ingest_data["v3_scaler_center"] = ingest_data["v4_scaler_center"]
        ingest_data["v3_scaler_scale"] = ingest_data["v4_scaler_scale"]

    nf_np = np.ascontiguousarray(ingest_data["node_features"], dtype=np.float32)
    nt_np = np.ascontiguousarray(ingest_data["node_types"], dtype=np.int64)
    ei_np = np.asarray(ingest_data["edge_index"], dtype=np.int64)
    er_np = np.asarray(ingest_data["edge_rel"], dtype=np.int64)
    b_np = np.ascontiguousarray(ingest_data["batch"], dtype=np.int64)
    tok_np = np.ascontiguousarray(ingest_data["ast_tokens"], dtype=np.int64)
    tab_np = np.ascontiguousarray(ingest_data["v4_tab_features"], dtype=np.float32)

    graph_present = ingest_data.get("graph_present", True)
    password_locked = bool(ingest_data.get("encryption_analysis", {}).get("password_locked"))
    uri_ml_analysis = scanner.uri_head.score_pdf_uris(
        () if password_locked else (ingest_data.get("extracted_uris") or ()),
        qr_uris=() if password_locked else ((ingest_data.get("qr_analysis") or {}).get("decoded_uris") or ()),
    )
    ingest_data["uri_ml_analysis"] = uri_ml_analysis
    static_dossier = {
        name: ingest_data[name]
        for name in ("encryption_analysis", "qr_analysis", "differential_analysis", "js_semantics")
    }
    static_dossier["uri_ml_analysis"] = uri_ml_analysis

    es_np, ed_np, er_feed, em_np, he_np, _ = scanner._prepare_single_edges(ei_np, er_np)
    model_inputs = {
        "node_features": nf_np,
        "node_types": nt_np,
        "edge_src": es_np,
        "edge_dst": ed_np,
        "edge_rel": er_feed,
        "edge_mask": em_np,
        "has_edges": he_np,
        "batch": b_np,
        "tabular_features": tab_np,
    }

    def counterfactual(nodes: list[int], columns: list[int], baselines: list[float]) -> float:
        kept_nodes, kept_edges, edge_index = semantic_graph_selection(len(nf_np), ei_np, nodes)
        edge_src, edge_dst, edge_rel, edge_mask, has_edges, _ = scanner._prepare_single_edges(
            edge_index, er_np[kept_edges]
        )
        cf_tab = tab_np.copy()
        cf_tab[:, columns] = baselines
        logits = scanner._run_binary(
            ["logits"],
            {
                "node_features": nf_np[kept_nodes],
                "node_types": nt_np[kept_nodes],
                "edge_src": edge_src,
                "edge_dst": edge_dst,
                "edge_rel": edge_rel,
                "edge_mask": edge_mask,
                "has_edges": has_edges,
                "batch": b_np[kept_nodes],
                "tabular_features": cf_tab,
            },
            np.zeros_like(tok_np) if columns else tok_np,
            graph_present,
        )[0]
        return float(logits.reshape(-1)[0])

    request_v4_feed = collate_v4_numpy_feed(tab_np, [single_graph_tuple(nf_np, nt_np, ei_np, er_np, graph_present)])
    sem_np: np.ndarray | None = None
    sem_act_np: np.ndarray | None = None
    if getattr(scanner, "uses_unified_semantic_v4", False):
        sem_np, sem_act_np = extract_semantic_evidence_v4_np(ingest_data)
    logits_arr, _, _, _ = scanner._run_binary(
        None, model_inputs, tok_np, graph_present, sem_np=sem_np, sem_act_np=sem_act_np
    )
    raw_logit = float(np.asarray(logits_arr).reshape(-1)[0])
    raw_prob = _calibrated_probability(raw_logit, scanner.temperature)
    if getattr(scanner, "uses_unified_semantic_v4", False):
        if password_locked and raw_prob >= scanner.decision_threshold:
            prob = scanner.decision_threshold / 2.0
            ingest_data["semantic_verdict_enforcement"] = {
                "raw_prob": round(raw_prob, 4),
                "enforced_prob": round(prob, 4),
                "score_source": "password_locked_policy",
                "reasons": ["password_locked_structure_uninspected"],
            }
        else:
            prob = raw_prob
            if prob < scanner.decision_threshold:
                mark_verified_benign_js_nodes(ingest_data)
    else:
        _, prob = _reconcile_semantic_verdict(
            ingest_data,
            raw_logit,
            raw_prob,
            scanner.decision_threshold,
            scanner.temperature,
            scanner.uses_regime_b,
            counterfactual,
        )
    verdict = "MALICIOUS" if prob >= scanner.decision_threshold else "BENIGN"
    enforcement = ingest_data.get("semantic_verdict_enforcement")
    if enforcement:
        static_dossier["semantic_verdict_enforcement"] = enforcement
    scanner.taxonomy.classify(
        raw_pdf_bytes=raw_pdf,
        ingest_data=ingest_data,
        forensic_dossier=static_dossier,
        verdict=verdict,
        malware_prob=prob,
        v4_graph_feed=request_v4_feed,
    )
    neural_eval_prob = raw_prob if bool(enforcement) else prob
    conformal_res = (
        scanner.conformal.evaluate(neural_eval_prob, has_observed_threat=False)
        if scanner.conformal is not None and math.isfinite(neural_eval_prob)
        else None
    )
    t2 = time.perf_counter()

    return {
        "ingestion_and_static_ms": (t1 - t0) * 1000.0,
        "onnx_policy_conformal_ms": (t2 - t1) * 1000.0,
        "pipeline_core_ms": (t2 - t0) * 1000.0,
        "malware_probability": float(prob),
        "raw_model_probability": float(raw_prob),
        "verdict": verdict,
        "conformal_state": conformal_res["conformal_state"] if conformal_res else None,
        "retained_vertices": int(nf_np.shape[0]),
    }


def build_rfc5322_eml_cases(benign_bytes: bytes, threat_bytes: bytes) -> dict[str, bytes]:
    enc_buf = io.BytesIO()
    with pikepdf.open(io.BytesIO(benign_bytes)) as pdf:
        pdf.save(
            enc_buf,
            encryption=pikepdf.Encryption(user="Ctu2026!Safe", owner="Ctu2026!Owner", R=6),
        )
    encrypted_benign = enc_buf.getvalue()

    def make_eml(subject: str, body: str, attachments: list[tuple[str, bytes]]) -> bytes:
        msg = MIMEMultipart()
        msg["From"] = "sender@local.invalid"
        msg["To"] = "recipient@local.invalid"
        msg["Subject"] = subject
        msg["Message-ID"] = f"<{_sha256_bytes((subject + body).encode('utf-8'))[:16]}@malpdf.local.invalid>"
        msg.attach(MIMEText(body, "plain", "utf-8"))
        for fname, payload in attachments:
            part = MIMEApplication(payload, _subtype="pdf")
            part.add_header("Content-Disposition", "attachment", filename=fname)
            msg.attach(part)
        return msg.as_bytes()

    return {
        "clean_single_pdf": make_eml(
            "Quarterly academic bulletin",
            "Attached is the standard reference document.",
            [("bulletin.pdf", benign_bytes)],
        ),
        "mixed_benign_and_threat_cdr": make_eml(
            "Submission bundle with active trigger",
            "Please review both attached PDF files.",
            [("cover_clean.pdf", benign_bytes), ("form_trigger.pdf", threat_bytes)],
        ),
        "encrypted_with_password_cue": make_eml(
            "Protected benign statement",
            "Xin gửi tài liệu đính kèm. Mật khẩu mở tệp: Ctu2026!Safe",
            [("locked_statement.pdf", encrypted_benign)],
        ),
        "encrypted_without_password_cue": make_eml(
            "Protected unverified attachment",
            "Please open the confidential attachment.",
            [("opaque_locked.pdf", encrypted_benign)],
        ),
    }


def _probe_cold_init_subprocess(runs: int = 3) -> dict[str, Any]:
    benign_path = REPO / "tests/fixtures/real_benign_document.pdf"
    probe_code = """
import json, sys, time
from pathlib import Path
repo = Path(sys.argv[1])
sys.path.insert(0, str(repo / "src"))
sys.path.insert(0, str(repo / "production"))
sys.path.insert(0, str(repo))
from scripts.lab.eval_system_runtime_and_embedding import get_process_memory_mib
mem_base = get_process_memory_mib()
t0 = time.perf_counter()
from onnx_engine import ONNXMalPDFScannerEngine
engine = ONNXMalPDFScannerEngine()
init_ms = (time.perf_counter() - t0) * 1000.0
mem_loaded = get_process_memory_mib()
raw = Path(sys.argv[2]).read_bytes()
res = engine.scan_bytes(raw, file_name="warmup.pdf", explain=False)
mem_scanned = get_process_memory_mib()
print(json.dumps({
    "cold_init_ms": round(init_ms, 3),
    "rss_before_engine_mib": mem_base["working_set_mib"],
    "rss_after_engine_mib": mem_loaded["working_set_mib"],
    "engine_rss_delta_mib": round(max(0.0, mem_loaded["working_set_mib"] - mem_base["working_set_mib"]), 2),
    "rss_after_first_scan_mib": mem_scanned["working_set_mib"],
    "peak_rss_mib": mem_scanned["peak_working_set_mib"],
    "verdict": res.verdict,
}))
"""
    samples = []
    for _ in range(runs):
        proc = subprocess.run(
            [sys.executable, "-c", probe_code, str(REPO), str(benign_path)],
            cwd=str(REPO),
            capture_output=True,
            text=True,
            check=True,
        )
        line = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()][-1]
        item = json.loads(line)
        assert item["verdict"] == "BENIGN"
        samples.append(item)
    return {
        "runs": runs,
        "cold_init_ms": quantiles_ms([s["cold_init_ms"] for s in samples]),
        "rss_before_engine_median_mib": round(float(np.median([s["rss_before_engine_mib"] for s in samples])), 2),
        "rss_after_engine_median_mib": round(float(np.median([s["rss_after_engine_mib"] for s in samples])), 2),
        "engine_rss_delta_median_mib": round(float(np.median([s["engine_rss_delta_mib"] for s in samples])), 2),
        "rss_after_first_scan_median_mib": round(float(np.median([s["rss_after_first_scan_mib"] for s in samples])), 2),
        "isolated_peak_rss_max_mib": round(float(max(s["peak_rss_mib"] for s in samples)), 2),
    }


def compute_footprint_summary(manifest: dict[str, Any]) -> dict[str, Any]:
    models_dir = REPO / "production/models"
    configs_dir = REPO / "production/configs"
    bin_bytes = int(manifest["binary_model"]["size_bytes"])
    ml_bytes = int(manifest["multilabel_model"]["size_bytes"])
    uri_bytes = int(manifest["uri_lexical_model"]["size_bytes"])
    assert (models_dir / manifest["binary_model"]["filename"]).stat().st_size == bin_bytes
    assert (models_dir / manifest["multilabel_model"]["filename"]).stat().st_size == ml_bytes
    assert (models_dir / manifest["uri_lexical_model"]["filename"]).stat().st_size == uri_bytes

    active_config_files = (
        configs_dir / "onnx_manifest.json",
        configs_dir / "transgraph_v4_contract.json",
        configs_dir / "conformal_calibration_v4.json",
        configs_dir / "multilabel_threat_v4_contract.json",
        configs_dir / "uri_lexical_head_v4_contract.json",
        REPO / "configs/pdf_signature_rules.json",
    )
    cfg_bytes = sum(p.stat().st_size for p in active_config_files)
    weights_total = bin_bytes + ml_bytes + uri_bytes
    bundle_total = weights_total + cfg_bytes
    mib = float(1024 * 1024)
    return {
        "onnx_opset": int(manifest["onnx_opset"]),
        "gpu_required": False,
        "pytorch_runtime_required": False,
        "binary_onnx_bytes": bin_bytes,
        "binary_onnx_mib": round(bin_bytes / mib, 2),
        "multilabel_onnx_bytes": ml_bytes,
        "multilabel_onnx_mib": round(ml_bytes / mib, 2),
        "uri_onnx_bytes": uri_bytes,
        "uri_onnx_kib": round(uri_bytes / 1024.0, 1),
        "all_three_onnx_weights_bytes": weights_total,
        "all_three_onnx_weights_mib": round(weights_total / mib, 2),
        "active_contracts_and_rules_bytes": cfg_bytes,
        "deployable_model_and_config_bundle_bytes": bundle_total,
        "deployable_model_and_config_bundle_mib": round(bundle_total / mib, 2),
        "total_parameters_all_three_models": int(
            manifest["binary_model"]["parameter_count"]
            + manifest["multilabel_model"]["parameter_count"]
            + manifest["uri_lexical_model"]["parameter_count"]
        ),
    }


def summarize_locked_bulk_3127(sealed: dict[str, Any], bulk_metrics: dict[str, Any]) -> dict[str, Any]:
    rows = sealed["rows"]
    assert len(rows) == 3127
    assert bulk_metrics["coverage"]["scan_completed_count"] == 3127
    assert bulk_metrics["coverage"]["unexpected_worker_restarts"] == 0
    lats = np.asarray([float(r["latency_ms"]) for r in rows], dtype=np.float64)
    sizes = np.asarray([int(r["bytes"]) for r in rows], dtype=np.int64)
    pages = np.asarray([int(r["pages_count"]) for r in rows], dtype=np.int64)
    elapsed_sec = float(sealed["elapsed_ms"]) / 1000.0
    total_bytes = int(sizes.sum())
    total_gib = total_bytes / float(1024**3)
    total_mib = total_bytes / float(1024**2)

    size_tiers = {}
    for key, mask in (
        ("le_100_kib", sizes <= 100 * 1024),
        ("100_kib_to_1_mib", (sizes > 100 * 1024) & (sizes <= 1024 * 1024)),
        ("gt_1_mib", sizes > 1024 * 1024),
    ):
        size_tiers[key] = quantiles_ms(lats[mask])

    page_tiers = {}
    for key, mask in (
        ("pages_1_to_5", pages <= 5),
        ("pages_6_to_25", (pages >= 6) & (pages <= 25)),
        ("pages_gt_25", pages > 25),
    ):
        page_tiers[key] = quantiles_ms(lats[mask])

    return {
        "execution_environment": (
            "Air-gapped Ubuntu 24.04.5 LTS REMnux VM (8 vCPU, 4 concurrent worker processes, "
            "PyTorch CPU 2 intra-op threads)"
        ),
        "total_files": len(rows),
        "workers": int(sealed["workers"]),
        "unexpected_worker_restarts": int(sealed["unexpected_worker_restarts"]),
        "total_bytes": total_bytes,
        "total_gib": round(total_gib, 3),
        "wall_clock_sec": round(elapsed_sec, 2),
        "throughput_pdfs_per_sec": round(len(rows) / elapsed_sec, 2),
        "throughput_mib_per_min": round(total_mib / (elapsed_sec / 60.0), 1),
        "mean_wall_ms_per_pdf": round((elapsed_sec * 1000.0) / len(rows), 2),
        "worker_per_file_latency_ms": quantiles_ms(lats),
        "by_file_size_tier": size_tiers,
        "by_page_count_tier": page_tiers,
    }


def run_benchmark(
    out_dir: Path = DEFAULT_OUT_DIR,
    *,
    bulk_subdir: str = DEFAULT_BULK_SUBDIR,
) -> dict[str, Any]:
    before_protected = _snapshot_protected_files()
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    bulk_bundle = resolve_and_validate_bulk_3127_dir(bulk_subdir)
    sealed_3127 = bulk_bundle["sealed_3127"]
    bulk_metrics = bulk_bundle["bulk_metrics"]

    for fx_name, expected_sha in PINNED_SAFE_FIXTURE_SHA256S.items():
        actual_sha = _sha256_file(REPO / "tests/fixtures" / fx_name)
        if actual_sha != expected_sha:
            raise ValueError(f"fixture_sha256_mismatch:{fx_name}")

    footprint = compute_footprint_summary(manifest)
    cold_probe = _probe_cold_init_subprocess(runs=3)
    bulk_summary = summarize_locked_bulk_3127(sealed_3127, bulk_metrics)
    bulk_summary["selected_bulk_subdir"] = bulk_bundle["bulk_subdir"]
    bulk_summary["bulk_locked_methodology_sha256"] = bulk_bundle["lock_sha256"]
    bulk_summary["bulk_sealed_export_sha256"] = bulk_bundle["sealed_sha256"]
    bulk_summary["bulk_metrics_sha256"] = bulk_bundle["metrics_sha256"]

    with tempfile.TemporaryDirectory(prefix="malpdf_runtime_eval_") as tmp_str:
        tmp_root = Path(tmp_str)
        quarantine_dir = tmp_root / "quarantine"
        quarantine_dir.mkdir(parents=True, exist_ok=True)
        orig_env_quarantine = os.environ.get("MALPDF_QUARANTINE_DIR")

        from starlette.testclient import TestClient

        import web_service

        orig_quarantine_dir = web_service.QUARANTINE_DIR
        orig_quarantine_root = web_service.session_registry.quarantine_root
        with web_service.session_registry._lock:
            orig_sessions = dict(web_service.session_registry._sessions)
            web_service.session_registry.quarantine_root = quarantine_dir
            web_service.session_registry._sessions.clear()
        os.environ["MALPDF_QUARANTINE_DIR"] = str(quarantine_dir)
        web_service.QUARANTINE_DIR = str(quarantine_dir)

        try:
            scanner = web_service.scanner
            disarmer = web_service.disarmer
            cases_68, cdr_cases_8 = materialize_68_real_pdfs_and_cdr_cases(tmp_root / "work", REPO / "tests/fixtures")
            assert len(cases_68) == 68 and len(cdr_cases_8) == 8

            benign_bytes = (REPO / "tests/fixtures/real_benign_document.pdf").read_bytes()
            threat_bytes = (REPO / "tests/fixtures/real_threat_document.pdf").read_bytes()

            for _ in range(3):
                scanner.scan_bytes(benign_bytes, file_name="warmup_benign.pdf", explain=False)
                scanner.scan_bytes(threat_bytes, file_name="warmup_threat.pdf", explain=True)

            stage_rows: list[dict[str, Any]] = []
            for item in cases_68:
                raw_pdf = Path(item["path"]).read_bytes()
                stage_info = measure_contiguous_stages(scanner, raw_pdf)

                t_h0 = time.perf_counter()
                res_headless = scanner.scan_bytes(raw_pdf, file_name=f"{item['case_id']}.pdf", explain=False)
                headless_ms = (time.perf_counter() - t_h0) * 1000.0

                t_x0 = time.perf_counter()
                res_xai = scanner.scan_bytes(raw_pdf, file_name=f"{item['case_id']}.pdf", explain=True)
                xai_ms = (time.perf_counter() - t_x0) * 1000.0

                assert res_headless.verdict == stage_info["verdict"] == res_xai.verdict
                assert abs(float(res_headless.malware_probability) - stage_info["malware_probability"]) <= 1e-6

                stage_rows.append(
                    {
                        "case_id": item["case_id"],
                        "group": item["group"],
                        "size_bytes": len(raw_pdf),
                        "pages_count": int(res_headless.pages_count),
                        "retained_vertices": stage_info["retained_vertices"],
                        "verdict": res_headless.verdict,
                        "ingestion_and_static_ms": round(stage_info["ingestion_and_static_ms"], 3),
                        "onnx_policy_conformal_ms": round(stage_info["onnx_policy_conformal_ms"], 3),
                        "pipeline_core_ms": round(stage_info["pipeline_core_ms"], 3),
                        "headless_scan_ms": round(headless_ms, 3),
                        "interactive_xai_scan_ms": round(xai_ms, 3),
                    }
                )

            ing_arr = [r["ingestion_and_static_ms"] for r in stage_rows]
            ort_arr = [r["onnx_policy_conformal_ms"] for r in stage_rows]
            core_arr = [r["pipeline_core_ms"] for r in stage_rows]
            head_arr = [r["headless_scan_ms"] for r in stage_rows]
            xai_arr = [r["interactive_xai_scan_ms"] for r in stage_rows]
            onnx_share_pct = [
                100.0 * r["onnx_policy_conformal_ms"] / max(r["pipeline_core_ms"], 1e-6) for r in stage_rows
            ]

            cohorts_68 = {
                "standard_and_structural_35": [
                    r
                    for r in stage_rows
                    if r["group"] not in {"GroupD_RealPDFSubtreeGraftAttack", "GroupC_ArXivEmbeddedFileLadder"}
                ],
                "grafted_carriers_25": [r for r in stage_rows if r["group"] == "GroupD_RealPDFSubtreeGraftAttack"],
                "arxiv_multi_attachment_8": [r for r in stage_rows if r["group"] == "GroupC_ArXivEmbeddedFileLadder"],
            }
            assert sum(len(v) for v in cohorts_68.values()) == 68

            cdr_rows: list[dict[str, Any]] = []
            disarmer.sanitize_bytes(threat_bytes, file_name="warmup_cdr.pdf")
            for cdr_item in cdr_cases_8:
                raw_cdr = Path(cdr_item["path"]).read_bytes()
                orig_pages, orig_text = _extract_full_text(raw_cdr)
                t_c0 = time.perf_counter()
                cleaned_bytes, audit = disarmer.sanitize_bytes(raw_cdr, file_name=f"{cdr_item['cdr_id']}.pdf")
                cdr_mut_ms = (time.perf_counter() - t_c0) * 1000.0

                t_r0 = time.perf_counter()
                post_res = scanner.scan_bytes(cleaned_bytes, file_name=f"clean_{cdr_item['cdr_id']}.pdf", explain=False)
                rescan_ms = (time.perf_counter() - t_r0) * 1000.0

                t_s0 = time.perf_counter()
                min_ssim, mean_ssim, ssim_pages = _compute_all_pages_min_ssim(raw_cdr, cleaned_bytes)
                ssim_ms = (time.perf_counter() - t_s0) * 1000.0

                clean_pages, clean_text = _extract_full_text(cleaned_bytes)
                assert len(cleaned_bytes) > 0.8 * len(raw_cdr)
                assert audit.sanitized_pages == audit.original_pages == orig_pages == clean_pages == ssim_pages
                assert len(clean_text) > 0 and clean_text == orig_text
                assert min_ssim >= 0.95
                assert post_res.verdict == "BENIGN"
                assert post_res.forensic_dossier["conformal_analysis"]["conformal_state"] == "CERTIFIED_BENIGN"

                cdr_rows.append(
                    {
                        "cdr_id": cdr_item["cdr_id"],
                        "size_before_bytes": len(raw_cdr),
                        "size_after_bytes": len(cleaned_bytes),
                        "size_retention_ratio": round(len(cleaned_bytes) / len(raw_cdr), 6),
                        "min_page_ssim": round(min_ssim, 6),
                        "mean_page_ssim": round(mean_ssim, 6),
                        "cdr_mutation_and_reinspect_ms": round(cdr_mut_ms, 3),
                        "stateless_rescan_ms": round(rescan_ms, 3),
                        "cdr_plus_rescan_ms": round(cdr_mut_ms + rescan_ms, 3),
                        "ssim_render_check_ms": round(ssim_ms, 3),
                    }
                )

            eml_payloads = build_rfc5322_eml_cases(benign_bytes, threat_bytes)
            gateway = MailGatewayFilter(
                scanner_engine=scanner,
                disarmer=disarmer,
                quarantine_dir=quarantine_dir / "gateway",
                device=str(scanner.device),
            )
            expected_eml = {
                "clean_single_pdf": "PASSED",
                "mixed_benign_and_threat_cdr": "DISARMED_AND_QUARANTINED",
                "encrypted_with_password_cue": "PASSED",
                "encrypted_without_password_cue": "QUARANTINED_PASSWORD_LOCKED",
            }
            for raw_eml in eml_payloads.values():
                gateway.process_email_bytes(raw_eml)

            eml_summary: dict[str, Any] = {}
            for key, raw_eml in eml_payloads.items():
                timings = []
                last_rep = None
                for _ in range(5):
                    t_e0 = time.perf_counter()
                    _, rep = gateway.process_email_bytes(raw_eml)
                    timings.append((time.perf_counter() - t_e0) * 1000.0)
                    assert rep.action_taken == expected_eml[key], (key, rep.action_taken)
                    last_rep = rep
                assert last_rep is not None
                if key == "mixed_benign_and_threat_cdr":
                    assert last_rep.malicious_attachments == 1 and last_rep.attachments[1].disarmed is True
                if key == "encrypted_with_password_cue":
                    assert last_rep.attachments[0].unlocked_from_email_body is True
                eml_summary[key] = {
                    "action_taken": last_rep.action_taken,
                    "total_attachments": last_rep.total_attachments,
                    "malicious_attachments": last_rep.malicious_attachments,
                    "latency_ms": quantiles_ms(timings),
                }

            api_summary: dict[str, Any] = {}
            with TestClient(web_service.app) as client:
                r_h = client.get("/api/health")
                assert r_h.status_code == 200 and r_h.json()["status"] == "healthy"

                health_times = []
                scan_ben_times = []
                scan_thr_times = []
                disarm_headless_times = []
                disarm_preview_times = []
                eml_api_times = []

                for _ in range(5):
                    t0 = time.perf_counter()
                    resp = client.get("/api/health")
                    health_times.append((time.perf_counter() - t0) * 1000.0)
                    assert resp.status_code == 200

                    t0 = time.perf_counter()
                    resp = client.post(
                        "/api/scan",
                        files={"file": ("benign.pdf", benign_bytes, "application/pdf")},
                    )
                    scan_ben_times.append((time.perf_counter() - t0) * 1000.0)
                    assert resp.status_code == 200 and resp.json()["verdict"] == "BENIGN"

                    t0 = time.perf_counter()
                    resp = client.post(
                        "/api/scan",
                        files={"file": ("threat.pdf", threat_bytes, "application/pdf")},
                    )
                    scan_thr_times.append((time.perf_counter() - t0) * 1000.0)
                    assert resp.status_code == 200 and resp.json()["verdict"] == "MALICIOUS"

                    t0 = time.perf_counter()
                    resp = client.post(
                        "/api/disarm?include_preview_images=false",
                        files={"file": ("threat.pdf", threat_bytes, "application/pdf")},
                    )
                    disarm_headless_times.append((time.perf_counter() - t0) * 1000.0)
                    assert resp.status_code == 200 and resp.json()["download_ready"] is True

                    t0 = time.perf_counter()
                    resp = client.post(
                        "/api/disarm?include_preview_images=true",
                        files={"file": ("threat.pdf", threat_bytes, "application/pdf")},
                    )
                    disarm_preview_times.append((time.perf_counter() - t0) * 1000.0)
                    assert resp.status_code == 200 and resp.json()["download_ready"] is True

                    t0 = time.perf_counter()
                    resp = client.post(
                        "/api/gateway/inspect-eml",
                        files={"file": ("mixed.eml", eml_payloads["mixed_benign_and_threat_cdr"], "message/rfc822")},
                    )
                    eml_api_times.append((time.perf_counter() - t0) * 1000.0)
                    body_json = resp.json()
                    assert resp.status_code == 200
                    assert body_json["action_taken"] == "DISARMED_AND_QUARANTINED"
                    assert body_json["action"] == "SANITIZED_ATTACHMENT"

                api_summary = {
                    "get_health_ms": quantiles_ms(health_times),
                    "post_scan_benign_xai_ms": quantiles_ms(scan_ben_times),
                    "post_scan_threat_xai_ms": quantiles_ms(scan_thr_times),
                    "post_disarm_no_previews_ms": quantiles_ms(disarm_headless_times),
                    "post_disarm_with_previews_ms": quantiles_ms(disarm_preview_times),
                    "post_gateway_inspect_eml_mixed_ms": quantiles_ms(eml_api_times),
                }

            mem_end = get_process_memory_mib()
        finally:
            with web_service._RENDER_CACHE_LOCK:
                web_service._RENDER_CACHE.clear()
            with web_service.session_registry._lock:
                web_service.session_registry._sessions.clear()
                web_service.session_registry._sessions.update(orig_sessions)
                web_service.session_registry.quarantine_root = orig_quarantine_root
            web_service.QUARANTINE_DIR = orig_quarantine_dir
            if orig_env_quarantine is None:
                os.environ.pop("MALPDF_QUARANTINE_DIR", None)
            else:
                os.environ["MALPDF_QUARANTINE_DIR"] = orig_env_quarantine

    after_protected = _snapshot_protected_files()
    assert before_protected == after_protected, "Protected files drifted during benchmark!"

    lock_payload = {
        "experiment": "system_runtime_and_embedding_20261205",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "host": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "onnxruntime": ort.__version__,
            "pikepdf": pikepdf.__version__,
            "intra_op_threads": 2,
            "inter_op_threads": 1,
        },
        "script_sha256": _sha256_file(Path(__file__).resolve()),
        "selected_bulk_subdir": bulk_bundle["bulk_subdir"],
        "inputs_sha256": {
            "onnx_manifest": _sha256_file(MANIFEST_PATH),
            "sealed_export_3127": bulk_bundle["sealed_sha256"],
            "bulk_metrics_3127": bulk_bundle["metrics_sha256"],
            "bulk_locked_methodology_3127": bulk_bundle["lock_sha256"],
            **{f"fixture_{k}": v for k, v in PINNED_SAFE_FIXTURE_SHA256S.items()},
        },
    }
    lock_sha = _write_json_atomic(out_dir / "locked_methodology.json", lock_payload)

    metrics_payload = {
        "schema_version": 1,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "locked_methodology_sha256": lock_sha,
        "footprint": footprint,
        "cold_init_and_memory": {
            **cold_probe,
            "benchmark_suite_steady_rss_mib": mem_end["working_set_mib"],
            "benchmark_suite_peak_rss_mib": mem_end["peak_working_set_mib"],
        },
        "neural_forward_prepared_tensor_cpu": manifest["neural_forward_benchmark_cpu"],
        "windows_onnx_68_real_pdfs": {
            "execution_environment": (
                f"Windows 11 CPU ({platform.processor() or 'Intel Core i5-14400F'}), "
                f"ONNX Runtime {ort.__version__}, batch 1, 2 intra-op threads"
            ),
            "ingestion_and_static_ms": quantiles_ms(ing_arr),
            "onnx_policy_conformal_ms": quantiles_ms(ort_arr),
            "pipeline_core_ms": quantiles_ms(core_arr),
            "headless_scan_ms": quantiles_ms(head_arr),
            "interactive_xai_scan_ms": quantiles_ms(xai_arr),
            "onnx_share_of_core_pct": {
                "median_pct": round(float(np.median(onnx_share_pct)), 2),
                "mean_pct": round(float(np.mean(onnx_share_pct)), 2),
                "p90_pct": round(float(np.percentile(onnx_share_pct, 90)), 2),
            },
            "by_structural_cohort_headless_ms": {
                k: quantiles_ms([r["headless_scan_ms"] for r in rows]) for k, rows in cohorts_68.items()
            },
            "by_structural_cohort_xai_ms": {
                k: quantiles_ms([r["interactive_xai_scan_ms"] for r in rows]) for k, rows in cohorts_68.items()
            },
        },
        "cdr_8_real_threats": {
            "count": len(cdr_rows),
            "all_three_steel_invariants_passed": True,
            "min_size_retention_ratio": round(min(r["size_retention_ratio"] for r in cdr_rows), 6),
            "max_size_retention_ratio": round(max(r["size_retention_ratio"] for r in cdr_rows), 6),
            "min_page_ssim": round(min(r["min_page_ssim"] for r in cdr_rows), 6),
            "cdr_mutation_and_reinspect_ms": quantiles_ms([r["cdr_mutation_and_reinspect_ms"] for r in cdr_rows]),
            "stateless_rescan_ms": quantiles_ms([r["stateless_rescan_ms"] for r in cdr_rows]),
            "cdr_plus_rescan_ms": quantiles_ms([r["cdr_plus_rescan_ms"] for r in cdr_rows]),
            "ssim_render_check_ms": quantiles_ms([r["ssim_render_check_ms"] for r in cdr_rows]),
        },
        "email_gateway_rfc5322": eml_summary,
        "fastapi_microservice_inprocess": api_summary,
        "bulk_3127_remnux_4worker_pytorch": bulk_summary,
    }
    _write_json_atomic(out_dir / "metrics.json", metrics_payload)
    return metrics_payload


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--bulk-subdir", type=str, default=DEFAULT_BULK_SUBDIR)
    args = parser.parse_args()
    result = run_benchmark(args.out_dir, bulk_subdir=args.bulk_subdir)
    w68 = result["windows_onnx_68_real_pdfs"]
    cdr = result["cdr_8_real_threats"]
    fp = result["footprint"]
    mem = result["cold_init_and_memory"]
    print(
        json.dumps(
            {
                "out_dir": str(args.out_dir),
                "binary_onnx_mib": fp["binary_onnx_mib"],
                "all_three_onnx_mib": fp["all_three_onnx_weights_mib"],
                "cold_init_p50_ms": mem["cold_init_ms"]["p50_ms"],
                "engine_rss_delta_mib": mem["engine_rss_delta_median_mib"],
                "peak_rss_mib": mem["benchmark_suite_peak_rss_mib"],
                "ingest_p50_ms": w68["ingestion_and_static_ms"]["p50_ms"],
                "onnx_conformal_p50_ms": w68["onnx_policy_conformal_ms"]["p50_ms"],
                "onnx_share_median_pct": w68["onnx_share_of_core_pct"]["median_pct"],
                "headless_scan_p50_ms": w68["headless_scan_ms"]["p50_ms"],
                "xai_scan_p50_ms": w68["interactive_xai_scan_ms"]["p50_ms"],
                "cdr_plus_rescan_p50_ms": cdr["cdr_plus_rescan_ms"]["p50_ms"],
                "eml_disarm_p50_ms": result["email_gateway_rfc5322"]["mixed_benign_and_threat_cdr"]["latency_ms"][
                    "p50_ms"
                ],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
