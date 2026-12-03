"""Air-gapped end-to-end MalPDFScannerEngine (PDF-TransGraph v4.1) verification across all 3,127 Publisher Bulk PDFs."""

from __future__ import annotations

import argparse
import base64
from collections import Counter
from datetime import datetime, timezone
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import selectors
import signal
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from typing import Any
import uuid

REPO_ROOT = Path(__file__).resolve().parents[2]
for _cand in (REPO_ROOT / "src", REPO_ROOT / "scripts" / "lab", REPO_ROOT):
    if _cand.is_dir() and str(_cand) not in sys.path:
        sys.path.insert(0, str(_cand))

from lab_contract import text_failure

JOB_KIND = "pdf-v4-1-live-scanner-publisher-bulk-3127"
CANONICAL_RUN_REL = "reports/experiments/transgraph_v4_1/run_20261201T142056641450Z_6ec88c0624b8"
ACQUISITION_SHA256 = "855ceb1c4be78e7b72999721320e1c7b213b1313ab412a88e8a7d0c530992273"
EXPECTED_SOURCE_COUNTS = {"arxiv": 868, "fr": 990, "nasa": 55, "nist": 193, "rfc": 997, "usco": 24}
EXPECTED_TOTAL_ENTRIES = 3127
EXPECTED_TOTAL_BYTES = 2196930608
MAX_SINGLE_PDF_BYTES = 12 * 1024 * 1024
EXPORT_MAX_BYTES = 16 * 1024 * 1024

PINNED_MODEL_ARTIFACTS = {
    "bundle/v4_1_seed42.npz": "4f18421e6bc66cf84abac92f505b215ec0a01383a068c590a0347121662a832e",
    "bundle/transgraph_v4_1_contract.json": "fde52573f8b21dcdff8aa33128af5eefd5c075c9e4751e478b19cb914398bb58",
    "bundle/conformal_calibration_v4_1.json": "227ef44495c9267e2ba6d7b2cce29a77d0dbf1f1568f124fcd1a47c9581fc768",
    "runtime_root/artifacts/models/uri_lexical_head_v4/uri_lexical_head_v4.npz": (
        "bb66e70da72dd3477fe6527c5ddfad71795a662656897a8662d3e042c9999d60"
    ),
    "runtime_root/configs/uri_lexical_head_v4_contract.json": (
        "acdc1502704720a1b954ef0f604ef64eb4d12a113f0a9b40fdd3b19763c803ec"
    ),
    "runtime_root/artifacts/models/multilabel_threat_v4/multilabel_threat_net_v4_seed42.npz": (
        "1909c3b52770e151e8622d11f31da5a0b563b9e718b04c03e9c8fefdcc286697"
    ),
    "runtime_root/configs/multilabel_threat_v4_contract.json": (
        "c0fd177b4a5d7d40e66a7a3f13af66c463c8715119a84370917abd35ca6a9e05"
    ),
    "runtime_root/configs/pdf_signature_rules.json": (
        "929417455c39fe5e1d1f7e6aee7e5fdf2b4589b5523e5c9c5b846fc2b676fddf"
    ),
}
PINNED_CANDIDATE_ONNX_SHA256 = "62764c4c49fc39e1676533d62b952e3c2a8224eed3edf3911bea67e852ce262e"

PINNED_COMPARISON_SHAS = {
    "combined_external_manifest.json": "625a69f9a3aafd3a8ab99e4b175ec89abcc3d0e65dc002933ecf18a9c9f5fe92",
    "scores_publisher_bulk_3127.json": "c06ce848567ef85a874a93b792addd69aceda42736d96380775c14053705af57",
    "qualification_and_external_6model.json": "8c244e67c0d3926b853dfa2d0aff091235b52e6914ab6f2cea161034365c6673",
    "publisher_bulk_profile_export.json": "01e1bd1bdb082a54a17f271da7247d7fb541f03a6e9d8ec2a69261a9b9466149",
    "baseline_live_3127_sealed_export.json": "3c6f6324293129bc8cc3e03249dae1b74268402b2e5381e279005fa726adca23",
    "baseline_live_3127_metrics.json": "8f549c20723f1599319fede7e04238278331944462b6ab2cc62d2be5a9b3024a",
}

GUEST_STAGE_ROOT = Path("/var/lib/malpdf-v41-live3127")
GUEST_CORPUS_DIR = Path("/home/remnux/MalPDFDeepDetection/data/raw/v4_external_holdout/pdf-external-v4-publisher-bulk")
GUEST_PYTHON = Path("/home/remnux/MalPDFDeepDetection/.venv/bin/python")
GUEST_TICKET_PATH = Path("/etc/malpdf/oneshot_ticket.json")
GUEST_UNIT_PATH = Path("/etc/systemd/system/malpdf-offline-oneshot.service")
GUEST_WANTS_LINK = Path("/etc/systemd/system/multi-user.target.wants/malpdf-offline-oneshot.service")

HEX64_RE = re.compile(r"[0-9a-f]{64}\Z")
ENTRY_ID_RE = re.compile(r"(arxiv|fr|nasa|nist|rfc|usco)-[0-9]{3}\Z")
ENF_REASON_RE = re.compile(r"[A-Za-z0-9_./:-]{1,64}\Z")
ALLOWED_ROW_KEYS = frozenset(
    {
        "id",
        "source",
        "sha256",
        "bytes",
        "bytes_verified",
        "scan_invoked",
        "scan_completed",
        "status",
        "prediction_available",
        "verdict",
        "raw_model_probability",
        "malware_probability",
        "score_source",
        "confidence",
        "is_ood",
        "pages_count",
        "latency_ms",
        "conformal_state",
        "prediction_set",
        "p_benign",
        "p_malicious",
        "reject_for_cdr",
        "policy_reject_for_cdr",
        "taxonomy_detected_count",
        "enforcement_reasons",
    }
)
ALLOWED_STATUSES = frozenset({"scored", "scan_abstained", "worker_timeout", "worker_crash", "scan_error"})
ALLOWED_VERDICTS = frozenset({"BENIGN", "MALICIOUS", "UNAVAILABLE"})
ALLOWED_CONFORMAL_STATES = frozenset(
    {"CERTIFIED_BENIGN", "CERTIFIED_MALICIOUS", "AMBIGUOUS_BOTH", "DRIFT_OOD_EMPTY", "UNAVAILABLE"}
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def write_atomic_bytes(path: Path, raw: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            if os.name != "nt":
                os.fchmod(fh.fileno(), mode)
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)


def open_dir_nofollow(target: Path) -> int:
    if not target.is_absolute():
        raise ValueError("dir_must_be_absolute")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in target.parts[1:]:
            if part in ("", ".", ".."):
                raise ValueError("invalid_dir_component")
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        return fd
    except BaseException:
        os.close(fd)
        raise


def read_regular_at_nofollow(
    dir_fd: int,
    rel_name: str,
    *,
    max_bytes: int,
    expected_size: int | None = None,
    require_root_owner: bool = False,
) -> bytes:
    if not rel_name or "/" in rel_name or "\\" in rel_name or rel_name in (".", ".."):
        raise ValueError(f"unsafe_rel_name:{rel_name}")
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(rel_name, flags, dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ValueError(f"not_unique_regular_file:{rel_name}")
        if require_root_owner and (st.st_uid != 0 or st.st_gid != 0 or (st.st_mode & 0o022) != 0):
            raise ValueError(f"untrusted_file_owner_or_mode:{rel_name}")
        if st.st_size > max_bytes:
            raise ValueError(f"file_exceeds_bound:{rel_name}")
        if expected_size is not None and st.st_size != expected_size:
            raise ValueError(f"unexpected_file_size:{rel_name}")
        chunks: list[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, min(1024 * 1024, max_bytes + 1 - total))
            if not buf:
                break
            chunks.append(buf)
            total += len(buf)
            if total > max_bytes:
                raise ValueError(f"read_exceeds_bound:{rel_name}")
        raw = b"".join(chunks)
        if len(raw) != st.st_size:
            raise ValueError(f"short_or_racing_read:{rel_name}")
        return raw
    finally:
        os.close(fd)


def validate_scan_row(row: dict[str, Any], expected_entry: dict[str, Any]) -> None:
    if not isinstance(row, dict) or set(row.keys()) != ALLOWED_ROW_KEYS:
        raise ValueError("invalid_scan_row_keys")
    if (
        row["id"] != expected_entry["id"]
        or row["source"] != expected_entry["source"]
        or row["sha256"] != expected_entry["sha256"]
        or type(row["bytes"]) is not int
        or row["bytes"] != expected_entry["bytes"]
    ):
        raise ValueError(f"scan_row_identity_mismatch:{expected_entry['id']}")
    for bkey in (
        "bytes_verified",
        "scan_invoked",
        "scan_completed",
        "prediction_available",
    ):
        if type(row[bkey]) is not bool:
            raise ValueError(f"invalid_bool_field:{bkey}")
    if row["status"] not in ALLOWED_STATUSES:
        raise ValueError(f"invalid_row_status:{row['status']}")
    if row["verdict"] not in ALLOWED_VERDICTS:
        raise ValueError(f"invalid_row_verdict:{row['verdict']}")
    if row["conformal_state"] not in ALLOWED_CONFORMAL_STATES:
        raise ValueError(f"invalid_conformal_state:{row['conformal_state']}")
    rlst = row["enforcement_reasons"]
    if (
        not isinstance(rlst, list)
        or len(rlst) > 24
        or any((not isinstance(x, str) or not ENF_REASON_RE.fullmatch(x)) for x in rlst)
    ):
        raise ValueError("invalid_enforcement_reasons")
    if row["prediction_available"]:
        if not (row["bytes_verified"] and row["scan_invoked"] and row["scan_completed"]):
            raise ValueError("prediction_without_completed_scan")
        for pkey in ("raw_model_probability", "malware_probability", "p_benign", "p_malicious"):
            val = row[pkey]
            if not isinstance(val, (int, float)) or isinstance(val, bool) or not (0.0 <= float(val) <= 1.0):
                raise ValueError(f"invalid_probability_field:{pkey}")
        if row["verdict"] not in ("BENIGN", "MALICIOUS"):
            raise ValueError("missing_binary_verdict")
        if not isinstance(row["score_source"], str) or not re.fullmatch(r"[a-z0-9_]{2,40}", row["score_source"]):
            raise ValueError("invalid_score_source")
        if row["confidence"] not in ("LOW", "MEDIUM", "HIGH"):
            raise ValueError("invalid_confidence")
        if (
            type(row["is_ood"]) is not bool
            or type(row["reject_for_cdr"]) is not bool
            or type(row["policy_reject_for_cdr"]) is not bool
        ):
            raise ValueError("invalid_conformal_flags")
        if not isinstance(row["prediction_set"], list) or any(
            x not in ("BENIGN", "MALICIOUS") for x in row["prediction_set"]
        ):
            raise ValueError("invalid_prediction_set")
        if type(row["pages_count"]) is not int or row["pages_count"] < 0:
            raise ValueError("invalid_pages_count")
        if (
            not isinstance(row["latency_ms"], (int, float))
            or not math.isfinite(float(row["latency_ms"]))
            or float(row["latency_ms"]) < 0.0
        ):
            raise ValueError("invalid_latency_ms")
        if type(row["taxonomy_detected_count"]) is not int or not (0 <= row["taxonomy_detected_count"] <= 16):
            raise ValueError("invalid_taxonomy_count")
    else:
        for nkey in ("raw_model_probability", "malware_probability", "p_benign", "p_malicious"):
            if row[nkey] is not None:
                raise ValueError(f"expected_null_prob_when_unavailable:{nkey}")


def load_and_verify_corpus_manifest(corpus_dir_fd: int) -> list[dict[str, Any]]:
    raw_acq = read_regular_at_nofollow(corpus_dir_fd, "acquisition.json", max_bytes=2 * 1024 * 1024)
    if sha256_bytes(raw_acq) != ACQUISITION_SHA256:
        raise ValueError("corpus_acquisition_sha256_mismatch")
    doc = json.loads(raw_acq.decode("utf-8", errors="strict"))
    entries = doc.get("entries")
    if not isinstance(entries, list) or len(entries) != EXPECTED_TOTAL_ENTRIES:
        raise ValueError("corpus_entries_count_mismatch")
    seen_ids: set[str] = set()
    seen_shas: set[str] = set()
    counts: Counter[str] = Counter()
    total_bytes = 0
    cleaned: list[dict[str, Any]] = []
    for item in entries:
        cid = item.get("id")
        src = item.get("source")
        sha = item.get("sha256")
        nbytes = item.get("bytes")
        if (
            not isinstance(cid, str)
            or not ENTRY_ID_RE.fullmatch(cid)
            or not isinstance(src, str)
            or not cid.startswith(src + "-")
            or not isinstance(sha, str)
            or not HEX64_RE.fullmatch(sha)
            or type(nbytes) is not int
            or not (50 <= nbytes <= MAX_SINGLE_PDF_BYTES)
            or cid in seen_ids
            or sha in seen_shas
        ):
            raise ValueError("corpus_manifest_entry_invalid")
        seen_ids.add(cid)
        seen_shas.add(sha)
        counts[src] += 1
        total_bytes += nbytes
        cleaned.append({"id": cid, "source": src, "sha256": sha, "bytes": nbytes})
    if dict(counts) != EXPECTED_SOURCE_COUNTS or total_bytes != EXPECTED_TOTAL_BYTES:
        raise ValueError("corpus_source_counts_or_bytes_mismatch")
    return cleaned


def run_worker_loop(stage_root: Path, worker_gen: int) -> int:
    proto_fd = os.dup(1)
    proto_out = os.fdopen(proto_fd, "w", encoding="utf-8", buffering=1)
    devnull_fd = os.open(os.devnull, os.O_WRONLY)
    try:
        os.dup2(devnull_fd, 1)
    finally:
        os.close(devnull_fd)
    sys.stdout = open(os.devnull, "w", encoding="utf-8")

    import torch

    torch.set_num_threads(2)
    rt_root = (stage_root / "runtime_root").resolve()
    sys.path[:] = [
        str(rt_root / "src"),
        str(rt_root),
        *[
            p
            for p in sys.path
            if "/.venv/" in p or "\\.venv" in p or "MalPDFDeepDetection" not in p or str(rt_root) in p
        ],
    ]

    import malpdf
    from malpdf.scanner.engine import MalPDFScannerEngine
    import malpdf.scanner.taxonomy as tax_mod
    import malpdf.scanner.uri_head as uri_mod

    mod_file = Path(malpdf.__file__).resolve()
    if not mod_file.is_relative_to(rt_root / "src"):
        raise RuntimeError(f"unexpected_import_origin:{mod_file}")

    weights_p = stage_root / "bundle/v4_1_seed42.npz"
    contract_p = stage_root / "bundle/transgraph_v4_1_contract.json"
    bundle_dir = stage_root / "bundle"
    scanner = MalPDFScannerEngine(
        model_path=weights_p,
        device="cpu",
        v4_contract_path=contract_p,
        conformal_dir=bundle_dir,
    )
    uri_npz_p = uri_mod.DEFAULT_URI_NPZ_PATH.resolve()
    uri_con_p = (rt_root / "configs/uri_lexical_head_v4_contract.json").resolve()
    ml_npz_p = (
        scanner.taxonomy.ml_checkpoint_path.resolve()
        if scanner.taxonomy.ml_checkpoint_path is not None
        else Path("/missing")
    )
    ml_con_p = tax_mod.DEFAULT_MULTILABEL_V4_CONTRACT_PATH.resolve()
    sig_rules_p = (rt_root / "configs/pdf_signature_rules.json").resolve()

    for resolved_asset in (uri_npz_p, uri_con_p, ml_npz_p, ml_con_p, sig_rules_p):
        if not resolved_asset.is_relative_to(rt_root):
            raise RuntimeError(f"asset_escaped_staged_runtime:{resolved_asset}")

    observed = {
        "bundle/v4_1_seed42.npz": scanner.model_sha256,
        "bundle/transgraph_v4_1_contract.json": scanner.contract_sha256,
        "bundle/conformal_calibration_v4_1.json": scanner.conformal_sha256,
        "runtime_root/artifacts/models/uri_lexical_head_v4/uri_lexical_head_v4.npz": sha256_bytes(
            uri_npz_p.read_bytes()
        ),
        "runtime_root/configs/uri_lexical_head_v4_contract.json": sha256_bytes(uri_con_p.read_bytes()),
        "runtime_root/artifacts/models/multilabel_threat_v4/multilabel_threat_net_v4_seed42.npz": sha256_bytes(
            ml_npz_p.read_bytes()
        ),
        "runtime_root/configs/multilabel_threat_v4_contract.json": sha256_bytes(ml_con_p.read_bytes()),
        "runtime_root/configs/pdf_signature_rules.json": sha256_bytes(sig_rules_p.read_bytes()),
    }
    if observed != PINNED_MODEL_ARTIFACTS:
        raise RuntimeError("worker_observed_artifact_sha256_mismatch")
    if (
        not scanner.uri_head.model_loaded
        or scanner.uri_head.backend != "numpy"
        or not scanner.taxonomy.ml_weights_loaded
        or not scanner.taxonomy.is_v4
        or scanner.taxonomy.classification_source_name != "multilabel_neural_model_v4"
    ):
        raise RuntimeError(f"worker_auxiliary_models_degraded:{scanner.uri_head.backend}")

    def _extract_enf_reasons(rep_dict: dict[str, Any]) -> list[str]:
        enf = ((rep_dict.get("forensic_dossier") or {}).get("semantic_verdict_enforcement")) or {}
        reasons = enf.get("reasons") if isinstance(enf, dict) else None
        if not isinstance(reasons, list):
            return []
        out: list[str] = []
        for item in reasons[:24]:
            token = re.sub(r"[^A-Za-z0-9_./:-]", "_", str(item))[:64]
            if token:
                out.append(token)
        return out

    corpus_fd = open_dir_nofollow(GUEST_CORPUS_DIR)
    try:
        proto_out.write(
            json.dumps(
                {
                    "kind": "ready",
                    "worker_gen": worker_gen,
                    "torch_threads": int(torch.get_num_threads()),
                    "uri_backend": scanner.uri_head.backend,
                    "taxonomy_source": scanner.taxonomy.classification_source_name,
                    "observed_digests": observed,
                },
                separators=(",", ":"),
            )
            + "\n"
        )
        proto_out.flush()

        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            msg = json.loads(line)
            if msg.get("cmd") == "quit":
                break
            idx = int(msg["index"])
            entry = msg["entry"]
            cid = entry["id"]
            try:
                pdf_bytes = read_regular_at_nofollow(
                    corpus_fd,
                    f"{cid}.pdf",
                    max_bytes=MAX_SINGLE_PDF_BYTES,
                    expected_size=int(entry["bytes"]),
                )
                if sha256_bytes(pdf_bytes) != entry["sha256"]:
                    raise ValueError(f"pdf_sha256_mismatch:{cid}")
            except Exception as exc:
                proto_out.write(
                    json.dumps(
                        {
                            "kind": "fatal_corpus_mismatch",
                            "worker_gen": worker_gen,
                            "index": idx,
                            "reason": type(exc).__name__,
                        },
                        separators=(",", ":"),
                    )
                    + "\n"
                )
                proto_out.flush()
                return 3

            proto_out.write(
                json.dumps(
                    {"kind": "invoking", "worker_gen": worker_gen, "index": idx, "bytes_verified": True},
                    separators=(",", ":"),
                )
                + "\n"
            )
            proto_out.flush()

            try:
                rep = scanner.scan_bytes(pdf_bytes, file_name=f"{cid}.pdf", explain=False).to_dict()
                pred_avail = bool(rep.get("prediction_available"))
                conf = ((rep.get("forensic_dossier") or {}).get("conformal_analysis")) or {}
                tax = rep.get("threat_taxonomy") or {}
                pt_reasons = _extract_enf_reasons(rep)
                if pred_avail and conf:
                    row: dict[str, Any] = {
                        "id": cid,
                        "source": entry["source"],
                        "sha256": entry["sha256"],
                        "bytes": entry["bytes"],
                        "bytes_verified": True,
                        "scan_invoked": True,
                        "scan_completed": True,
                        "status": "scored",
                        "prediction_available": True,
                        "verdict": str(rep["verdict"]),
                        "raw_model_probability": float(rep["raw_model_probability"]),
                        "malware_probability": float(rep["malware_probability"]),
                        "score_source": str(rep.get("score_source") or "unknown"),
                        "confidence": str(rep.get("confidence") or "LOW"),
                        "is_ood": bool(rep.get("is_ood", False)),
                        "pages_count": int(rep.get("pages_count") or 0),
                        "latency_ms": round(float(rep.get("latency_ms") or 0.0), 3),
                        "conformal_state": str(conf.get("conformal_state") or "UNAVAILABLE"),
                        "prediction_set": list(conf.get("prediction_set") or []),
                        "p_benign": float(conf["p_benign"]),
                        "p_malicious": float(conf["p_malicious"]),
                        "reject_for_cdr": bool(conf.get("reject_for_cdr", False)),
                        "policy_reject_for_cdr": bool(conf.get("policy_reject_for_cdr", False)),
                        "taxonomy_detected_count": int(tax.get("detected_count") or 0),
                        "enforcement_reasons": pt_reasons,
                    }
                else:
                    row = {
                        "id": cid,
                        "source": entry["source"],
                        "sha256": entry["sha256"],
                        "bytes": entry["bytes"],
                        "bytes_verified": True,
                        "scan_invoked": True,
                        "scan_completed": True,
                        "status": "scan_abstained",
                        "prediction_available": False,
                        "verdict": "UNAVAILABLE",
                        "raw_model_probability": None,
                        "malware_probability": None,
                        "score_source": None,
                        "confidence": None,
                        "is_ood": None,
                        "pages_count": int(rep.get("pages_count") or 0),
                        "latency_ms": round(float(rep.get("latency_ms") or 0.0), 3),
                        "conformal_state": "UNAVAILABLE",
                        "prediction_set": None,
                        "p_benign": None,
                        "p_malicious": None,
                        "reject_for_cdr": None,
                        "policy_reject_for_cdr": None,
                        "taxonomy_detected_count": 0,
                        "enforcement_reasons": pt_reasons,
                    }
            except Exception:
                row = {
                    "id": cid,
                    "source": entry["source"],
                    "sha256": entry["sha256"],
                    "bytes": entry["bytes"],
                    "bytes_verified": True,
                    "scan_invoked": True,
                    "scan_completed": False,
                    "status": "scan_error",
                    "prediction_available": False,
                    "verdict": "UNAVAILABLE",
                    "raw_model_probability": None,
                    "malware_probability": None,
                    "score_source": None,
                    "confidence": None,
                    "is_ood": None,
                    "pages_count": 0,
                    "latency_ms": 0.0,
                    "conformal_state": "UNAVAILABLE",
                    "prediction_set": None,
                    "p_benign": None,
                    "p_malicious": None,
                    "reject_for_cdr": None,
                    "policy_reject_for_cdr": None,
                    "taxonomy_detected_count": 0,
                    "enforcement_reasons": [],
                }

            proto_out.write(
                json.dumps(
                    {"kind": "result", "worker_gen": worker_gen, "index": idx, "row": row}, separators=(",", ":")
                )
                + "\n"
            )
            proto_out.flush()
        return 0
    finally:
        os.close(corpus_fd)
        proto_out.close()


def _fallback_row(entry: dict[str, Any], status: str, bytes_verified: bool, scan_invoked: bool) -> dict[str, Any]:
    return {
        "id": entry["id"],
        "source": entry["source"],
        "sha256": entry["sha256"],
        "bytes": entry["bytes"],
        "bytes_verified": bytes_verified,
        "scan_invoked": scan_invoked,
        "scan_completed": False,
        "status": status,
        "prediction_available": False,
        "verdict": "UNAVAILABLE",
        "raw_model_probability": None,
        "malware_probability": None,
        "score_source": None,
        "confidence": None,
        "is_ood": None,
        "pages_count": 0,
        "latency_ms": 0.0,
        "conformal_state": "UNAVAILABLE",
        "prediction_set": None,
        "p_benign": None,
        "p_malicious": None,
        "reject_for_cdr": None,
        "policy_reject_for_cdr": None,
        "taxonomy_detected_count": 0,
        "enforcement_reasons": [],
    }


def run_scan_supervisor(stage_root: Path, out_dir: Path, num_workers: int = 4) -> int:
    started = time.monotonic()
    job_deadline = started + 5100.0
    corpus_fd = open_dir_nofollow(GUEST_CORPUS_DIR)
    try:
        entries = load_and_verify_corpus_manifest(corpus_fd)
    finally:
        os.close(corpus_fd)

    n_total = len(entries)
    next_idx = 0
    results: dict[int, dict[str, Any]] = {}
    worker_seq = 0
    unexpected_restarts = 0
    max_unexpected_restarts = 64
    recycle_limit = 80
    observed_worker_identity: dict[str, Any] | None = None

    sel = selectors.DefaultSelector()
    workers: dict[int, dict[str, Any]] = {}
    last_worker_err = ""
    script_path = stage_root / "runtime_root/scripts/lab/verify_v4_1_live_3127_publisher_pdfs.py"

    def kill_worker(wgen: int) -> None:
        nonlocal last_worker_err
        w = workers.pop(wgen, None)
        if w is None:
            return
        if w["stderr_buf"]:
            last_worker_err = bytes(w["stderr_buf"]).decode("utf-8", "replace").strip()[-120:]
        for pipe in (w["proc"].stdout, w["proc"].stderr):
            if pipe is not None:
                try:
                    sel.unregister(pipe)
                except Exception:
                    pass
        if w["proc"].stdin is not None:
            try:
                w["proc"].stdin.close()
            except Exception:
                pass
        try:
            os.killpg(w["proc"].pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            w["proc"].wait(timeout=5)
        except Exception:
            pass

    def spawn_worker() -> None:
        nonlocal worker_seq
        worker_seq += 1
        wgen = worker_seq
        env = {
            "PATH": "/usr/bin:/bin",
            "LANG": "C.UTF-8",
            "HOME": "/tmp",
            "PYTHONNOUSERSITE": "1",
            "PYTHONPATH": f"{stage_root}/runtime_root/src:{stage_root}/runtime_root",
            "OMP_NUM_THREADS": "2",
            "MKL_NUM_THREADS": "2",
            "OPENBLAS_NUM_THREADS": "1",
            "TORCH_NUM_THREADS": "2",
        }
        proc = subprocess.Popen(
            [
                str(GUEST_PYTHON),
                "-Es",
                "-B",
                str(script_path),
                "worker",
                "--stage-root",
                str(stage_root),
                "--worker-gen",
                str(wgen),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            env=env,
        )
        assert proc.stdout is not None and proc.stderr is not None
        os.set_blocking(proc.stdout.fileno(), False)
        os.set_blocking(proc.stderr.fileno(), False)
        state = {
            "gen": wgen,
            "proc": proc,
            "ready": False,
            "assigned_idx": None,
            "bytes_verified": False,
            "scan_invoked": False,
            "done_count": 0,
            "deadline": time.monotonic() + 120.0,
            "stdout_buf": bytearray(),
            "stderr_buf": bytearray(),
        }
        workers[wgen] = state
        sel.register(proc.stdout, selectors.EVENT_READ, ("stdout", wgen))
        sel.register(proc.stderr, selectors.EVENT_READ, ("stderr", wgen))

    def assign_next(w: dict[str, Any]) -> None:
        nonlocal next_idx
        if not w["ready"] or w["assigned_idx"] is not None:
            return
        if w["done_count"] >= recycle_limit or next_idx >= n_total:
            if w["proc"].stdin is not None:
                try:
                    w["proc"].stdin.write(b'{"cmd":"quit"}\n')
                    w["proc"].stdin.flush()
                except Exception:
                    pass
            kill_worker(w["gen"])
            if next_idx < n_total and len(workers) < num_workers:
                spawn_worker()
            return
        idx = next_idx
        next_idx += 1
        w["assigned_idx"] = idx
        w["bytes_verified"] = False
        w["scan_invoked"] = False
        w["deadline"] = time.monotonic() + 90.0
        payload = (
            json.dumps({"cmd": "scan", "index": idx, "entry": entries[idx]}, separators=(",", ":")) + "\n"
        ).encode("utf-8")
        assert w["proc"].stdin is not None
        w["proc"].stdin.write(payload)
        w["proc"].stdin.flush()

    try:
        for _ in range(min(num_workers, n_total)):
            spawn_worker()

        while len(results) < n_total:
            now = time.monotonic()
            if now > job_deadline:
                raise RuntimeError("whole_job_deadline_exceeded")

            events = sel.select(timeout=0.25)
            for key, _ in events:
                stream_kind, wgen = key.data
                w = workers.get(wgen)
                if w is None:
                    continue
                fd = key.fileobj.fileno()  # type: ignore[union-attr]
                try:
                    chunk = os.read(fd, 65536)
                except BlockingIOError:
                    continue
                if stream_kind == "stderr":
                    if chunk:
                        w["stderr_buf"].extend(chunk)
                        if len(w["stderr_buf"]) > 8192:
                            del w["stderr_buf"][:-8192]
                    continue
                if not chunk:
                    idx = w["assigned_idx"]
                    bv, si = w["bytes_verified"], w["scan_invoked"]
                    kill_worker(wgen)
                    unexpected_restarts += 1
                    if idx is not None and idx not in results:
                        results[idx] = _fallback_row(entries[idx], "worker_crash", bv, si)
                    if unexpected_restarts > max_unexpected_restarts:
                        raise RuntimeError(f"max_worker_restarts_exceeded:{last_worker_err}")
                    if next_idx < n_total and len(workers) < num_workers:
                        spawn_worker()
                    continue

                w["stdout_buf"].extend(chunk)
                if len(w["stdout_buf"]) > 262144:
                    idx = w["assigned_idx"]
                    bv, si = w["bytes_verified"], w["scan_invoked"]
                    kill_worker(wgen)
                    unexpected_restarts += 1
                    if idx is not None and idx not in results:
                        results[idx] = _fallback_row(entries[idx], "worker_crash", bv, si)
                    if unexpected_restarts > max_unexpected_restarts:
                        raise RuntimeError(f"max_worker_restarts_exceeded:{last_worker_err}")
                    if next_idx < n_total and len(workers) < num_workers:
                        spawn_worker()
                    continue

                while b"\n" in w["stdout_buf"]:
                    raw_line, _, rest = w["stdout_buf"].partition(b"\n")
                    w["stdout_buf"] = bytearray(rest)
                    msg = json.loads(raw_line.decode("utf-8", errors="strict"))
                    if msg.get("worker_gen") != wgen:
                        raise RuntimeError("worker_generation_mismatch")
                    mkind = msg.get("kind")
                    if mkind == "ready":
                        if msg.get("observed_digests") != PINNED_MODEL_ARTIFACTS:
                            raise RuntimeError("ready_digest_mismatch")
                        if observed_worker_identity is None:
                            observed_worker_identity = {
                                "torch_threads": msg["torch_threads"],
                                "uri_backend": msg["uri_backend"],
                                "taxonomy_source": msg["taxonomy_source"],
                                "observed_digests": msg["observed_digests"],
                            }
                        w["ready"] = True
                        assign_next(w)
                    elif mkind == "fatal_corpus_mismatch":
                        raise RuntimeError(f"fatal_corpus_identity_mismatch:{msg.get('index')}:{msg.get('reason')}")
                    elif mkind == "invoking":
                        if msg.get("index") != w["assigned_idx"]:
                            raise RuntimeError("worker_invoking_index_mismatch")
                        w["bytes_verified"] = bool(msg.get("bytes_verified"))
                        w["scan_invoked"] = True
                    elif mkind == "result":
                        idx = msg.get("index")
                        if idx != w["assigned_idx"] or idx in results:
                            raise RuntimeError("worker_result_index_mismatch")
                        row = msg["row"]
                        validate_scan_row(row, entries[idx])
                        results[idx] = row
                        w["assigned_idx"] = None
                        w["done_count"] += 1
                        assign_next(w)
                        if wgen not in workers:
                            break
                    else:
                        raise RuntimeError(f"unexpected_worker_msg:{mkind}")

            now = time.monotonic()
            for wgen in list(workers.keys()):
                w = workers.get(wgen)
                if w is not None and now > w["deadline"]:
                    idx = w["assigned_idx"]
                    bv, si = w["bytes_verified"], w["scan_invoked"]
                    kill_worker(wgen)
                    unexpected_restarts += 1
                    if idx is not None and idx not in results:
                        results[idx] = _fallback_row(entries[idx], "worker_timeout", bv, si)
                    if unexpected_restarts > max_unexpected_restarts:
                        raise RuntimeError(f"max_worker_restarts_exceeded:{last_worker_err}")
                    if next_idx < n_total and len(workers) < num_workers:
                        spawn_worker()

            while next_idx < n_total and len(workers) < num_workers:
                spawn_worker()
    finally:
        for wgen in list(workers.keys()):
            kill_worker(wgen)
        sel.close()

    if len(results) != n_total or observed_worker_identity is None:
        raise RuntimeError("incomplete_supervisor_results")
    ordered_rows = [results[i] for i in range(n_total)]
    for i, r in enumerate(ordered_rows):
        validate_scan_row(r, entries[i])

    elapsed_ms = int(round((time.monotonic() - started) * 1000.0))
    payload = {
        "schema_version": 1,
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "acquisition_sha256": ACQUISITION_SHA256,
        "total_planned": n_total,
        "bytes_verified_count": sum(1 for r in ordered_rows if r["bytes_verified"]),
        "scan_invoked_count": sum(1 for r in ordered_rows if r["scan_invoked"]),
        "scan_completed_count": sum(1 for r in ordered_rows if r["scan_completed"]),
        "prediction_available_count": sum(1 for r in ordered_rows if r["prediction_available"]),
        "status_counts": dict(sorted(Counter(r["status"] for r in ordered_rows).items())),
        "elapsed_ms": elapsed_ms,
        "workers": num_workers,
        "unexpected_worker_restarts": unexpected_restarts,
        "worker_runtime_identity": observed_worker_identity,
        "rows": ordered_rows,
    }
    raw_out = (json.dumps(payload, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
    if len(raw_out) > EXPORT_MAX_BYTES:
        raise RuntimeError("supervisor_output_exceeds_export_bound")
    write_atomic_bytes(out_dir / "scan_rows.json", raw_out, mode=0o600)
    return 0


def _verify_airgapped_guest_network() -> None:
    from malpdf.static.lab_guard import lab_state

    state = lab_state()
    if state["connected_interfaces"] or state["unknown_interfaces"] or state["shared_mounts"]:
        raise ValueError("guest_lab_guard_not_airgapped")
    links = json.loads(
        subprocess.run(["/usr/sbin/ip", "-j", "link"], capture_output=True, text=True, check=True, timeout=10).stdout
    )
    for iface in links:
        if iface.get("ifname") == "lo":
            continue
        flags = set(iface.get("flags") or [])
        if "LOWER_UP" in flags or iface.get("operstate") == "UP":
            raise ValueError(f"non_loopback_carrier_up:{iface.get('ifname')}")
    addrs = json.loads(
        subprocess.run(["/usr/sbin/ip", "-j", "addr"], capture_output=True, text=True, check=True, timeout=10).stdout
    )
    for iface in addrs:
        if iface.get("ifname") != "lo" and iface.get("addr_info"):
            raise ValueError(f"non_loopback_ip_assigned:{iface.get('ifname')}")
    for cmd in (["/usr/sbin/ip", "-j", "route"], ["/usr/sbin/ip", "-6", "-j", "route"]):
        routes = json.loads(subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=10).stdout)
        non_lo = [r for r in routes if r.get("dev") != "lo"]
        if non_lo:
            raise ValueError("unexpected_active_route")


def run_boot_coordinator(stage_root: Path) -> int:
    import fcntl

    if os.geteuid() != 0:
        raise SystemExit("coordinator_requires_root")
    receipt_path = stage_root / "oneshot_receipt.json"
    receipt: dict[str, Any] = {
        "schema_version": 1,
        "status": "blocked",
        "reason": "uninitialized",
        "job_id": None,
        "cycle_id": None,
        "runtime_manifest_sha256": None,
        "result_sha256": None,
        "result_bytes": 0,
        "completed_rows": 0,
        "scan_completed_count": 0,
        "prediction_available_count": 0,
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    lock_file = stage_root / ".coordinator.lock"
    try:
        raw_ssh = [k for k in os.environ if k.startswith("SSH_")]
        for p in (GUEST_WANTS_LINK, GUEST_UNIT_PATH):
            try:
                p.unlink()
            except FileNotFoundError:
                pass
        with lock_file.open("a+b") as lk:
            fcntl.flock(lk.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            etc_fd = open_dir_nofollow(Path("/etc/malpdf"))
            try:
                raw_ticket = read_regular_at_nofollow(
                    etc_fd, "oneshot_ticket.json", max_bytes=16384, require_root_owner=True
                )
                os.unlink("oneshot_ticket.json", dir_fd=etc_fd)
                os.fsync(etc_fd)
            finally:
                os.close(etc_fd)
            os.sync()

            if raw_ssh:
                raise ValueError("ssh_env_present_at_boot")
            ticket = json.loads(raw_ticket.decode("utf-8", errors="strict"))
            job_id = ticket["job_id"]
            cycle_id = ticket["cycle_id"]
            expected_rt_sha = ticket["runtime_manifest_sha256"]
            if not (
                HEX64_RE.fullmatch(job_id)
                and re.fullmatch(r"[0-9a-f]{32}\Z", cycle_id)
                and HEX64_RE.fullmatch(expected_rt_sha)
            ):
                raise ValueError("invalid_ticket_fields")
            receipt["job_id"] = job_id
            receipt["cycle_id"] = cycle_id
            receipt["runtime_manifest_sha256"] = expected_rt_sha

            _verify_airgapped_guest_network()

            stage_fd = open_dir_nofollow(stage_root)
            try:
                raw_rt_manifest = read_regular_at_nofollow(
                    stage_fd, "runtime_manifest.json", max_bytes=2 * 1024 * 1024, require_root_owner=True
                )
            finally:
                os.close(stage_fd)
            if sha256_bytes(raw_rt_manifest) != expected_rt_sha:
                raise ValueError("runtime_manifest_sha256_mismatch")
            rt_manifest = json.loads(raw_rt_manifest.decode("utf-8", errors="strict"))
            for rel_p, exp_digest in rt_manifest["files"].items():
                parent_fd = open_dir_nofollow((stage_root / rel_p).parent)
                try:
                    raw_f = read_regular_at_nofollow(
                        parent_fd, Path(rel_p).name, max_bytes=32 * 1024 * 1024, require_root_owner=True
                    )
                finally:
                    os.close(parent_fd)
                if sha256_bytes(raw_f) != exp_digest:
                    raise ValueError(f"staged_file_sha256_mismatch:{rel_p}")

            import pwd

            pw = pwd.getpwnam("remnux")
            work_out = stage_root / f"work_out_{cycle_id[:12]}"
            work_out.mkdir(mode=0o700, exist_ok=False)
            os.chown(work_out, pw.pw_uid, pw.pw_gid)

            unit_name = f"malpdf-v41-scan-{cycle_id[:8]}"
            script_path = stage_root / "runtime_root/scripts/lab/verify_v4_1_live_3127_publisher_pdfs.py"
            cmd = [
                "/usr/bin/systemd-run",
                f"--unit={unit_name}",
                "--wait",
                "--pipe",
                "--collect",
                "--quiet",
                "-p",
                "User=remnux",
                "-p",
                "Group=remnux",
                "-p",
                "MemoryMax=5800M",
                "-p",
                "MemorySwapMax=0",
                "-p",
                "TasksMax=256",
                "-p",
                "KillMode=control-group",
                "-p",
                "RuntimeMaxSec=5200",
                "-p",
                "Environment=PATH=/usr/bin:/bin",
                "-p",
                "Environment=LANG=C.UTF-8",
                "-p",
                "Environment=HOME=/tmp",
                "-p",
                "Environment=PYTHONNOUSERSITE=1",
                str(GUEST_PYTHON),
                "-Es",
                "-B",
                str(script_path),
                "scan-supervisor",
                "--stage-root",
                str(stage_root),
                "--out-dir",
                str(work_out),
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5300)
            subprocess.run(["/usr/bin/systemctl", "stop", f"{unit_name}.service"], capture_output=True, timeout=15)
            show_out = subprocess.run(
                ["/usr/bin/systemctl", "show", "-p", "SubState", "-p", "MainPID", f"{unit_name}.service"],
                capture_output=True,
                text=True,
                timeout=10,
                check=True,
            ).stdout
            if "MainPID=0" not in show_out and "SubState=dead" not in show_out and "SubState=failed" not in show_out:
                raise ValueError("transient_scan_cgroup_not_empty")
            if proc.returncode != 0:
                tail_err = re.sub(r"[^A-Za-z0-9_.:-]", "_", (proc.stderr or proc.stdout or "")[-64:])
                raise ValueError(f"scan_supervisor_failed:{proc.returncode}:{tail_err[:44]}")

            corpus_fd = open_dir_nofollow(GUEST_CORPUS_DIR)
            try:
                entries = load_and_verify_corpus_manifest(corpus_fd)
            finally:
                os.close(corpus_fd)

            out_fd = open_dir_nofollow(work_out)
            try:
                raw_scan = read_regular_at_nofollow(out_fd, "scan_rows.json", max_bytes=EXPORT_MAX_BYTES)
            finally:
                os.close(out_fd)
            if text_failure(raw_scan, "reports/scan_rows.json") is not None:
                raise ValueError("scan_output_failed_text_contract")

            scan_doc = json.loads(raw_scan.decode("utf-8", errors="strict"))
            rows = scan_doc.get("rows")
            if not isinstance(rows, list) or len(rows) != EXPECTED_TOTAL_ENTRIES:
                raise ValueError("scan_output_row_count_mismatch")
            for i, r in enumerate(rows):
                validate_scan_row(r, entries[i])

            sealed_path = stage_root / "sealed_export.json"
            write_atomic_bytes(sealed_path, raw_scan, mode=0o600)
            os.chown(sealed_path, 0, 0)
            res_sha = sha256_bytes(raw_scan)
            receipt.update(
                {
                    "status": "completed",
                    "reason": None,
                    "result_sha256": res_sha,
                    "result_bytes": len(raw_scan),
                    "completed_rows": len(rows),
                    "bytes_verified_count": int(scan_doc["bytes_verified_count"]),
                    "scan_invoked_count": int(scan_doc["scan_invoked_count"]),
                    "scan_completed_count": int(scan_doc["scan_completed_count"]),
                    "prediction_available_count": int(scan_doc["prediction_available_count"]),
                    "elapsed_ms": int(scan_doc["elapsed_ms"]),
                    "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                }
            )
    except Exception as exc:
        clean_msg = re.sub(r"[^A-Za-z0-9_.:-]", "_", f"{type(exc).__name__}:{exc}")[:110]
        receipt["status"] = "failed"
        receipt["reason"] = clean_msg
        receipt["generated_utc"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    finally:
        raw_rec = (json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        write_atomic_bytes(receipt_path, raw_rec, mode=0o600)
        os.chown(receipt_path, 0, 0)
        os.sync()
        subprocess.run(["/usr/bin/systemctl", "poweroff"], check=False, timeout=30)
    return 0


def run_export_sealed(stage_root: Path, expected_job_id: str, expected_cycle_id: str) -> int:
    if os.geteuid() != 0:
        raise SystemExit("export_sealed_requires_root")
    stage_fd = open_dir_nofollow(stage_root)
    try:
        raw_rec = read_regular_at_nofollow(stage_fd, "oneshot_receipt.json", max_bytes=65536, require_root_owner=True)
        rec = json.loads(raw_rec.decode("utf-8", errors="strict"))
        if rec.get("job_id") != expected_job_id or rec.get("cycle_id") != expected_cycle_id:
            raise ValueError("export_receipt_identity_mismatch")
        if rec.get("status") != "completed":
            envelope = {"receipt": rec, "export": None}
            out_b = (json.dumps(envelope, separators=(",", ":")) + "\n").encode("utf-8")
            sys.stdout.buffer.write(out_b)
            return 0
        raw_exp = read_regular_at_nofollow(
            stage_fd,
            "sealed_export.json",
            max_bytes=EXPORT_MAX_BYTES,
            expected_size=int(rec["result_bytes"]),
            require_root_owner=True,
        )
    finally:
        os.close(stage_fd)
    if sha256_bytes(raw_exp) != rec["result_sha256"]:
        raise ValueError("sealed_export_sha256_mismatch")
    if text_failure(raw_exp, "reports/sealed_export.json") is not None:
        raise ValueError("sealed_export_text_contract_failed")
    exp_doc = json.loads(raw_exp.decode("utf-8", errors="strict"))
    envelope = {"receipt": rec, "export": exp_doc}
    out_b = (json.dumps(envelope, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
    if text_failure(out_b, "reports/envelope.json") is not None:
        raise ValueError("envelope_text_contract_failed")
    sys.stdout.buffer.write(out_b)
    return 0


def _compute_prior_v4_1_neural_and_onnx_scores(
    run_dir: Path, profile_export_path: Path
) -> tuple[dict[str, float], dict[str, float]]:
    import numpy as np
    import onnxruntime as ort
    from scripts.lab import qualify_v4_1_candidate as qv41
    from scripts.lab import train_eval_transgraph_v4 as v4
    import torch

    from malpdf.models.v4_graph_numpy import collate_v4_numpy_feed

    raw_prof = profile_export_path.read_bytes()
    if sha256_bytes(raw_prof) != PINNED_COMPARISON_SHAS["publisher_bulk_profile_export.json"]:
        raise ValueError("publisher_bulk_profile_export_sha256_mismatch")
    prof_doc = json.loads(raw_prof.decode("utf-8", errors="strict"))
    rows = prof_doc.get("rows") or []

    cand_onnx_p = run_dir / "candidate_pdf_transgraph_v4_1_seed42.onnx"
    cand_onnx_bytes = cand_onnx_p.read_bytes()
    if sha256_bytes(cand_onnx_bytes) != PINNED_CANDIDATE_ONNX_SHA256:
        raise ValueError("candidate_onnx_sha256_mismatch")

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    _, seed_rec, model, transform, _ = v4.load_run_seed42(run_dir, device, arm=v4.V4_1_MODEL)
    temp = float(seed_rec["temperature"])
    probs_pt = qv41._score_rows_probs(model, transform, temp, rows, device)
    pt_by_id = {rec["id"]: float(p) for rec, p in zip(rows, probs_pt, strict=True) if p is not None}

    valid_idx, raw_73, graphs = qv41._prepare_graph_rows(rows)
    tab_29, _, _, _ = v4.slice_regime_inputs(*transform.transform(raw_73), "regime_b")
    opts = ort.SessionOptions()
    opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_BASIC
    opts.intra_op_num_threads = 2
    opts.inter_op_num_threads = 1
    sess = ort.InferenceSession(cand_onnx_bytes, sess_options=opts, providers=["CPUExecutionProvider"])

    ox_by_id: dict[str, float] = {}
    for start in range(0, len(valid_idx), 64):
        end = min(len(valid_idx), start + 64)
        batch_g = [
            (
                np.asarray(g[0], dtype=np.float32),
                np.asarray(g[1], dtype=np.int64),
                np.asarray(g[2], dtype=np.int64),
                np.asarray(g[3], dtype=np.int64),
                np.asarray(g[4], dtype=np.int64),
            )
            for g in graphs[start:end]
        ]
        feed = collate_v4_numpy_feed(tab_29[start:end], batch_g)
        logits_ox = np.asarray(sess.run(["logits"], feed)[0], dtype=np.float64).reshape(-1)
        probs_ox = 1.0 / (1.0 + np.exp(-np.clip(logits_ox / temp, -40.0, 40.0)))
        for pos, row_pos in enumerate(valid_idx[start:end]):
            ox_by_id[rows[row_pos]["id"]] = float(probs_ox[pos])
    return pt_by_id, ox_by_id


def run_host_cycle(run_dir: Path, *, out_subdir: str = "live_publisher_bulk_3127_policy_v4_2") -> dict[str, Any]:
    import lab_auto_cycle as lac

    if (
        not out_subdir
        or out_subdir in (".", "..", "live_publisher_bulk_3127")
        or "/" in out_subdir
        or "\\" in out_subdir
    ):
        raise ValueError(f"refusing_unsafe_or_baseline_out_subdir:{out_subdir}")

    vmrun = Path(r"C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe")
    vmx_path = lac.VMX
    log_path = vmx_path.with_name("vmware.log")
    active_path = lac.STATE_ROOT / "active_cycle.json"
    ssh_base = [
        "ssh",
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=8",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "IdentityAgent=none",
        "-o",
        "PasswordAuthentication=no",
        "-i",
        str(Path.home() / ".ssh/id_ed25519_remnux"),
        "remnux@192.168.217.10",
    ]

    def run_vmrun(*args: str, timeout: int = 240) -> str:
        p = subprocess.run([str(vmrun), *args], capture_output=True, text=True, timeout=timeout)
        if p.returncode != 0:
            raise RuntimeError(f"vmrun {args} failed ({p.returncode}): {p.stdout} {p.stderr}")
        return p.stdout.strip()

    def check_no_lck() -> None:
        if list(vmx_path.parent.glob("*.lck")):
            raise RuntimeError("vmx_lock_present")

    def wait_ssh_firewall(deadline_sec: float = 150.0) -> dict[str, Any]:
        dl = time.monotonic() + deadline_sec
        while time.monotonic() < dl:
            p = subprocess.run(
                [*ssh_base, "sudo -n /usr/local/sbin/malpdf-firewall status"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if p.returncode == 0 and p.stdout.strip():
                fw = json.loads(p.stdout.strip())
                if fw.get("mode") != "phase2_locked" or fw.get("nat_up") is not False:
                    raise RuntimeError(f"unsafe_firewall_mode:{fw}")
                return fw
            time.sleep(3)
        raise RuntimeError("ssh_wait_timeout")

    def poweroff_guest_cleanly() -> None:
        subprocess.run([*ssh_base, "sudo -n poweroff"], capture_output=True, timeout=15)
        for _ in range(45):
            if "Total running VMs: 0" in run_vmrun("list"):
                check_no_lck()
                return
            time.sleep(2)
        run_vmrun("stop", str(vmx_path), "hard")
        time.sleep(3)
        check_no_lck()

    bundle_dir = run_dir / "runtime_candidate_bundle"
    weights_npz = REPO_ROOT / "data/processed/pooled_bulk/transgraph_v4_1" / run_dir.name / "v4_1_seed42.npz"
    cand_onnx_p = run_dir / "candidate_pdf_transgraph_v4_1_seed42.onnx"
    baseline_dir = run_dir / "live_publisher_bulk_3127"
    baseline_exp_p = baseline_dir / "sealed_export_3127.json"
    baseline_met_p = baseline_dir / "metrics.json"
    if (
        sha256_bytes(baseline_exp_p.read_bytes()) != PINNED_COMPARISON_SHAS["baseline_live_3127_sealed_export.json"]
        or sha256_bytes(baseline_met_p.read_bytes()) != PINNED_COMPARISON_SHAS["baseline_live_3127_metrics.json"]
        or sha256_bytes(cand_onnx_p.read_bytes()) != PINNED_CANDIDATE_ONNX_SHA256
    ):
        raise ValueError("baseline_live_3127_or_candidate_onnx_sha256_mismatch")

    stage_files: dict[str, bytes] = {
        "bundle/v4_1_seed42.npz": weights_npz.read_bytes(),
        "bundle/transgraph_v4_1_contract.json": (bundle_dir / "transgraph_v4_1_contract.json").read_bytes(),
        "bundle/conformal_calibration_v4_1.json": (bundle_dir / "conformal_calibration_v4_1.json").read_bytes(),
        "runtime_root/artifacts/models/uri_lexical_head_v4/uri_lexical_head_v4.npz": (
            REPO_ROOT / "artifacts/models/uri_lexical_head_v4/uri_lexical_head_v4.npz"
        ).read_bytes(),
        "runtime_root/artifacts/models/multilabel_threat_v4/multilabel_threat_net_v4_seed42.npz": (
            REPO_ROOT / "artifacts/models/multilabel_threat_v4/multilabel_threat_net_v4_seed42.npz"
        ).read_bytes(),
        "runtime_root/scripts/lab/verify_v4_1_live_3127_publisher_pdfs.py": Path(__file__)
        .read_bytes()
        .replace(b"\r\n", b"\n"),
        "runtime_root/scripts/lab/lab_contract.py": (REPO_ROOT / "scripts/lab/lab_contract.py")
        .read_bytes()
        .replace(b"\r\n", b"\n"),
    }
    for sub_root, prefix in (
        (REPO_ROOT / "src", "runtime_root/src"),
        (REPO_ROOT / "configs", "runtime_root/configs"),
        (REPO_ROOT / "production/configs", "runtime_root/production/configs"),
    ):
        for fp in sorted(sub_root.rglob("*")):
            if not fp.is_file() or "__pycache__" in fp.parts or fp.suffix == ".pyc":
                continue
            rel_key = f"{prefix}/{fp.relative_to(sub_root).as_posix()}"
            raw_b = fp.read_bytes()
            if fp.suffix in (".py", ".json", ".yaml", ".yml", ".toml", ".md") and rel_key not in PINNED_MODEL_ARTIFACTS:
                raw_b = raw_b.replace(b"\r\n", b"\n")
            stage_files[rel_key] = raw_b

    for pkey, expected_sha in PINNED_MODEL_ARTIFACTS.items():
        if sha256_bytes(stage_files[pkey]) != expected_sha:
            raise ValueError(f"host_pinned_artifact_mismatch:{pkey}")

    rt_manifest = {
        "schema_version": 1,
        "files": {k: sha256_bytes(v) for k, v in sorted(stage_files.items())},
    }
    raw_rt_manifest = (json.dumps(rt_manifest, sort_keys=True, indent=2) + "\n").encode("utf-8")
    rt_manifest_sha = sha256_bytes(raw_rt_manifest)

    job_spec = {
        "schema_version": 1,
        "kind": JOB_KIND,
        "acquisition_sha256": ACQUISITION_SHA256,
        "planned_entries": EXPECTED_TOTAL_ENTRIES,
        "planned_total_bytes": EXPECTED_TOTAL_BYTES,
        "runtime_manifest_sha256": rt_manifest_sha,
        "export_max_bytes": EXPORT_MAX_BYTES,
        "recovery_mode": "revert_pre_job",
    }
    job_id = sha256_bytes(canonical_json_bytes(job_spec))
    cycle_id = uuid.uuid4().hex
    snap_name = f"pre-job-{job_id[:12]}-{cycle_id[:8]}"

    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
        for rel_k, content in sorted({**stage_files, "runtime_manifest.json": raw_rt_manifest}.items()):
            ti = tarfile.TarInfo(name=rel_k)
            ti.size = len(content)
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            ti.mode = 0o755 if rel_k.endswith(".py") else 0o644
            tf.addfile(ti, io.BytesIO(content))
    stage_tar_bytes = tar_buf.getvalue()

    with lac.cycle_lock(lac.STATE_ROOT):
        prev_active = json.loads(active_path.read_text(encoding="utf-8")) if active_path.is_file() else None
        lac.require_new_cycle(prev_active)

        if "Total running VMs: 0" not in run_vmrun("list"):
            raise RuntimeError("vm_already_running")
        check_no_lck()
        orig_vmx_bytes = vmx_path.read_bytes()
        hostonly_nic = lac.baseline_hostonly(orig_vmx_bytes)
        expected_nics = lac.adapters(lac.vmx_fields(lac.vmx_text(orig_vmx_bytes).splitlines()))
        snaps_before = run_vmrun("listSnapshots", str(vmx_path)).splitlines()[1:]
        if lac.CLEAN not in snaps_before or snap_name in snaps_before:
            raise RuntimeError("snapshot_baseline_invalid")

        cycle_state: dict[str, Any] = {
            "schema_version": 1,
            "cycle_id": cycle_id,
            "job_id": job_id,
            "kind": JOB_KIND,
            "job": job_spec,
            "vmx_path": vmx_path.as_posix(),
            "original_vmx_sha256": sha256_bytes(orig_vmx_bytes),
            "hostonly_adapter_id": hostonly_nic,
            "snapshot_name": snap_name,
            "recovery_mode": "revert_pre_job",
            "stage": "AUTHORIZED",
            "offline_session_verified": False,
            "artifact_sha256s": {},
        }

        def save_state(stage_name: str, **extra: Any) -> None:
            cycle_state["stage"] = stage_name
            cycle_state.update(extra)
            write_atomic_bytes(active_path, (json.dumps(cycle_state, indent=2, sort_keys=True) + "\n").encode("utf-8"))

        save_state("AUTHORIZED")
        print(f"[1/6] Taking Tier-1 VMware snapshot {snap_name}...")
        run_vmrun("snapshot", str(vmx_path), snap_name, timeout=240)
        save_state("SNAPSHOTTED")

        try:
            print("[2/6] Booting Lab.vmx in host-only (phase2_locked) to stage bundle & self-disarming unit...")
            run_vmrun("start", str(vmx_path), "nogui", timeout=180)
            fw_pre = wait_ssh_firewall()

            ticket_json = json.dumps(
                {"job_id": job_id, "cycle_id": cycle_id, "runtime_manifest_sha256": rt_manifest_sha},
                sort_keys=True,
                separators=(",", ":"),
            )
            guest_stage_s = GUEST_STAGE_ROOT.as_posix()
            guest_acq_s = (GUEST_CORPUS_DIR / "acquisition.json").as_posix()
            guest_ticket_s = GUEST_TICKET_PATH.as_posix()
            guest_unit_s = GUEST_UNIT_PATH.as_posix()
            guest_wants_s = GUEST_WANTS_LINK.as_posix()
            unit_text = (
                "[Unit]\n"
                "Description=MalPDF v4.1 Air-Gapped Publisher Bulk 3127 Live Scanner\n"
                "DefaultDependencies=no\n"
                "After=multi-user.target systemd-user-sessions.service\n"
                "Before=shutdown.target\n"
                "Conflicts=shutdown.target\n"
                f"ConditionPathExists={guest_ticket_s}\n\n"
                "[Service]\n"
                "Type=oneshot\n"
                f"ExecStart=/usr/bin/python3 -Es -B {guest_stage_s}/runtime_root/scripts/lab/verify_v4_1_live_3127_publisher_pdfs.py boot-coordinator --stage-root {guest_stage_s}\n"
                "StandardInput=null\n"
                "StandardOutput=journal\n"
                "StandardError=journal\n"
                "TimeoutStartSec=infinity\n\n"
                "[Install]\n"
                "WantedBy=multi-user.target\n"
            )
            arm_py = (
                "import os, pathlib, stat, subprocess, sys, tarfile\n"
                f"stage = pathlib.Path({guest_stage_s!r})\n"
                "netplan = pathlib.Path('/etc/netplan/90-malpdf-offline-boot.yaml')\n"
                "if not netplan.is_file(): raise SystemExit('missing_offline_netplan')\n"
                f"acq = pathlib.Path({guest_acq_s!r})\n"
                "st = acq.lstat()\n"
                "if not stat.S_ISREG(st.st_mode): raise SystemExit('missing_acquisition_json')\n"
                "subprocess.run(['rm', '-rf', str(stage)], check=True)\n"
                "stage.mkdir(mode=0o755, parents=True)\n"
                "os.chown(stage, 0, 0)\n"
                "with tarfile.open(fileobj=sys.stdin.buffer, mode='r:gz') as tf:\n"
                "    tf.extractall(path=stage, filter='data')\n"
                "for root_d, dirs, files in os.walk(stage):\n"
                "    os.chown(root_d, 0, 0); os.chmod(root_d, 0o755)\n"
                "    for fn in files:\n"
                "        fp = pathlib.Path(root_d) / fn\n"
                "        os.chown(fp, 0, 0)\n"
                "        os.chmod(fp, 0o755 if fn.endswith('.py') else 0o644)\n"
                "etc_m = pathlib.Path('/etc/malpdf'); etc_m.mkdir(mode=0o755, exist_ok=True)\n"
                f"t_path = pathlib.Path({guest_ticket_s!r})\n"
                f"t_path.write_bytes(({ticket_json!r} + '\\n').encode('utf-8'))\n"
                "os.chown(t_path, 0, 0); os.chmod(t_path, 0o600)\n"
                f"u_path = pathlib.Path({guest_unit_s!r})\n"
                f"u_path.write_bytes({unit_text!r}.encode('utf-8'))\n"
                "os.chown(u_path, 0, 0); os.chmod(u_path, 0o644)\n"
                f"w_link = pathlib.Path({guest_wants_s!r})\n"
                "w_link.unlink(missing_ok=True); w_link.symlink_to(u_path)\n"
                "subprocess.run(['/usr/bin/systemctl', 'daemon-reload'], check=True)\n"
                "os.sync()\n"
            )
            arm_b64 = base64.b64encode(arm_py.encode("utf-8")).decode("ascii")
            p_arm = subprocess.run(
                [
                    *ssh_base,
                    f"sudo -n /usr/bin/python3 -Es -c \"import base64;exec(base64.b64decode('{arm_b64}').decode('utf-8'))\"",
                ],
                input=stage_tar_bytes,
                capture_output=True,
                timeout=120,
            )
            if p_arm.returncode != 0:
                raise RuntimeError(f"arm_failed:{p_arm.stderr.decode('utf-8', 'replace')}")

            poweroff_guest_cleanly()
            save_state("STAGED_ARMED", pre_stage_firewall=fw_pre["mode"])

            log_raw_before = log_path.read_bytes() if log_path.is_file() else b""
            pre_log_size = len(log_raw_before)
            pre_log_sha = sha256_bytes(log_raw_before) if log_raw_before else None
            offline_vmx = lac.rewrite_vmx_network(vmx_path.read_bytes(), mode="offline")
            write_atomic_bytes(vmx_path, offline_vmx, mode=0o600)
            lac.verify_vmx_offline_config(vmx_path.read_bytes())

            boot_not_before = datetime.now(timezone.utc)
            save_state(
                "OFFLINE_BOOT_INTENT",
                pre_boot_log_size=pre_log_size,
                pre_boot_log_sha256=pre_log_sha,
                boot_not_before_utc=boot_not_before.isoformat(),
            )
            print("[3/6] Cold-booting Lab.vmx 100% air-gapped (all ethernet*.startConnected = FALSE)...")
            run_vmrun("start", str(vmx_path), "nogui", timeout=180)

            time.sleep(8)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(2.0)
                if s.connect_ex(("192.168.217.10", 22)) == 0:
                    raise RuntimeError("airgap_breach_tcp22_reachable")

            deadline_off = time.monotonic() + 5600.0
            t0 = time.monotonic()
            last_print = 0.0
            while time.monotonic() < deadline_off:
                if "Total running VMs: 0" in run_vmrun("list"):
                    break
                elapsed_s = time.monotonic() - t0
                if elapsed_s - last_print >= 60.0:
                    print(f"  ... air-gapped scan in progress ({elapsed_s:.0f}s elapsed)...", flush=True)
                    last_print = elapsed_s
                time.sleep(5)
            else:
                raise RuntimeError("airgap_guest_poweroff_timeout")
            check_no_lck()
            boot_not_after = datetime.now(timezone.utc)

            print("[4/6] Verifying C:\\VirtualMachine\\Lab\\vmware.log hypervisor air-gap proof...")
            vmw_proof = lac.verify_vmware_offline_session_log(
                log_path,
                previous_size=pre_log_size,
                previous_digest=pre_log_sha,
                expected_adapters=expected_nics,
                not_before=boot_not_before,
                not_after=boot_not_after,
            )
            save_state(
                "OFFLINE_POWOFF_VERIFIED",
                offline_session_verified=True,
                offline_log_sha256=vmw_proof,
                boot_not_after_utc=boot_not_after.isoformat(),
            )
        except Exception as exc:
            save_state(lac.BLOCKED, failure_reason=str(exc))
            raise

        return _export_verify_save_and_revert(
            lac=lac,
            run_dir=run_dir,
            out_subdir=out_subdir,
            vmx_path=vmx_path,
            ssh_base=ssh_base,
            run_vmrun=run_vmrun,
            check_no_lck=check_no_lck,
            wait_ssh_firewall=wait_ssh_firewall,
            poweroff_guest_cleanly=poweroff_guest_cleanly,
            cycle_state=cycle_state,
            save_state=save_state,
            snaps_before=snaps_before,
        )


def _export_verify_save_and_revert(
    *,
    lac: Any,
    run_dir: Path,
    out_subdir: str,
    vmx_path: Path,
    ssh_base: list[str],
    run_vmrun: Any,
    check_no_lck: Any,
    wait_ssh_firewall: Any,
    poweroff_guest_cleanly: Any,
    cycle_state: dict[str, Any],
    save_state: Any,
    snaps_before: list[str],
) -> dict[str, Any]:
    bundle_dir = run_dir / "runtime_candidate_bundle"
    out_dir = run_dir / out_subdir
    baseline_exp_p = run_dir / "live_publisher_bulk_3127/sealed_export_3127.json"
    prof_exp_p = Path(
        r"C:\Project\MalPDFDeepDetection-v4-publisher-bulk\reports\experiments\lab_runs\run_20261201T083344991682Z_ae03589087a5\profile_export.json"
    )
    job_id = str(cycle_state["job_id"])
    cycle_id = str(cycle_state["cycle_id"])
    snap_name = str(cycle_state["snapshot_name"])
    vmw_proof = str(cycle_state["offline_log_sha256"])
    job_spec = dict(cycle_state["job"])
    guest_stage_s = GUEST_STAGE_ROOT.as_posix()

    try:
        prior_v41_by_id, onnx_v41_by_id = _compute_prior_v4_1_neural_and_onnx_scores(run_dir, prof_exp_p)
        hostonly_vmx = lac.rewrite_vmx_network(vmx_path.read_bytes(), mode="host-only")
        write_atomic_bytes(vmx_path, hostonly_vmx, mode=0o600)
        lac.baseline_hostonly(vmx_path.read_bytes())
        save_state("HOSTONLY_RECONNECT_INTENT")

        print("[5/6] Booting host-only (NAT disconnected) to export sealed receipt & 3,127-row JSON...")
        run_vmrun("start", str(vmx_path), "nogui", timeout=180)
        fw_post = wait_ssh_firewall()
        exp_cmd = (
            f"sudo -n /usr/bin/python3 -Es -B {guest_stage_s}/runtime_root/scripts/lab/verify_v4_1_live_3127_publisher_pdfs.py "
            f"export-sealed --stage-root {guest_stage_s} --job-id {job_id} --cycle-id {cycle_id}"
        )
        p_exp = subprocess.run([*ssh_base, exp_cmd], capture_output=True, timeout=120)
        poweroff_guest_cleanly()
        if p_exp.returncode != 0:
            raise RuntimeError(f"export_sealed_failed:{p_exp.stderr.decode('utf-8', 'replace')}")
        raw_env = p_exp.stdout
        if len(raw_env) > EXPORT_MAX_BYTES + 131072 or text_failure(raw_env, "reports/envelope.json") is not None:
            raise RuntimeError("exported_envelope_failed_contract")
        env_doc = json.loads(raw_env.decode("utf-8", errors="strict"))
        rec = env_doc["receipt"]
        if rec.get("status") != "completed" or env_doc.get("export") is None:
            raise RuntimeError(f"guest_scan_did_not_complete:{rec}")
        export_doc = env_doc["export"]

        acq_win_p = (
            REPO_ROOT
            / "reports/experiments/v4_comprehensive_replay/run_20261130T165830902420Z_ae03589087a5/sealed_publisher_roster/acquisition.json"
        )
        if sha256_bytes(acq_win_p.read_bytes()) != ACQUISITION_SHA256:
            raise ValueError("win_acquisition_sha256_mismatch")
        win_entries = json.loads(acq_win_p.read_text(encoding="utf-8"))["entries"]
        rows = export_doc["rows"]
        if len(rows) != EXPECTED_TOTAL_ENTRIES:
            raise ValueError("exported_rows_count_mismatch")
        for i, r in enumerate(rows):
            validate_scan_row(r, win_entries[i])

        comb_p = (
            REPO_ROOT
            / "reports/experiments/v4_comprehensive_replay/five_model_complete_20261201/combined_external_manifest.json"
        )
        scores_v40_p = (
            REPO_ROOT
            / "reports/experiments/v4_comprehensive_replay/five_model_complete_20261201/scores_publisher_bulk_3127.json"
        )
        qual_p = run_dir / "qualification_and_external_6model.json"
        if (
            sha256_bytes(comb_p.read_bytes()) != PINNED_COMPARISON_SHAS["combined_external_manifest.json"]
            or sha256_bytes(scores_v40_p.read_bytes()) != PINNED_COMPARISON_SHAS["scores_publisher_bulk_3127.json"]
            or sha256_bytes(qual_p.read_bytes()) != PINNED_COMPARISON_SHAS["qualification_and_external_6model.json"]
        ):
            raise ValueError("pinned_comparison_artifact_sha256_mismatch")

        comb_rows = [
            x for x in json.loads(comb_p.read_text(encoding="utf-8")) if x.get("cohort") == "publisher_bulk_3127"
        ]
        comb_by_id = {x["id"]: x for x in comb_rows}
        v40_by_id = {x["id"]: x for x in json.loads(scores_v40_p.read_text(encoding="utf-8"))}
        if len(comb_by_id) != EXPECTED_TOTAL_ENTRIES or len(v40_by_id) != EXPECTED_TOTAL_ENTRIES:
            raise ValueError("comparison_manifest_cardinality_mismatch")
        for r in rows:
            if comb_by_id[r["id"]]["sha256"] != r["sha256"] or v40_by_id[r["id"]]["sha256"] != r["sha256"]:
                raise ValueError(f"comparison_sha_mismatch:{r['id']}")

        contract = json.loads((bundle_dir / "transgraph_v4_1_contract.json").read_text(encoding="utf-8"))
        thr_op = float(contract["decision_threshold"])
        thr_05 = 0.019031320980439773

        scored_rows = [r for r in rows if r["prediction_available"]]
        selected_all = [r for r in rows if comb_by_id[r["id"]]["disposition"] == "selected"]
        selected_scored = [r for r in selected_all if r["prediction_available"]]

        baseline_rows = json.loads(baseline_exp_p.read_text(encoding="utf-8"))["rows"]
        baseline_by_id = {x["id"]: x for x in baseline_rows}
        if len(baseline_by_id) != EXPECTED_TOTAL_ENTRIES:
            raise ValueError("baseline_live_3127_cardinality_mismatch")
        for r in rows:
            b_row = baseline_by_id.get(r["id"])
            if b_row is None or b_row["sha256"] != r["sha256"]:
                raise ValueError(f"baseline_live_3127_sha_mismatch:{r['id']}")

        pt_ox_3126_diffs = [
            abs(prior_v41_by_id[cid] - onnx_v41_by_id[cid]) for cid in sorted(prior_v41_by_id) if cid in onnx_v41_by_id
        ]
        onnx_parity = {
            "candidate_onnx_sha256": PINNED_CANDIDATE_ONNX_SHA256,
            "paired_extracted_3126_count": len(pt_ox_3126_diffs),
            "onnx_operating_fp_3126": sum(1 for p in onnx_v41_by_id.values() if p >= thr_op),
            "onnx_val05_fp_3126": sum(1 for p in onnx_v41_by_id.values() if p >= thr_05),
            "exact_op_decision_agreement_count": sum(
                1
                for cid in prior_v41_by_id
                if cid in onnx_v41_by_id and (prior_v41_by_id[cid] >= thr_op) == (onnx_v41_by_id[cid] >= thr_op)
            ),
            "max_abs_pytorch_vs_onnx_prob_diff": max(pt_ox_3126_diffs) if pt_ox_3126_diffs else 0.0,
        }

        paired_diffs: list[tuple[float, str, float, float]] = []
        for r in scored_rows:
            cid = r["id"]
            if cid in prior_v41_by_id:
                p_live = float(r["raw_model_probability"])
                p_prior = float(prior_v41_by_id[cid])
                paired_diffs.append((abs(p_live - p_prior), cid, p_live, p_prior))
        paired_diffs.sort(reverse=True)

        by_source: dict[str, dict[str, Any]] = {}
        by_source_before_after: dict[str, dict[str, int]] = {}
        for src in sorted(EXPECTED_SOURCE_COUNTS):
            s_rows = [r for r in rows if r["source"] == src]
            s_sc = [r for r in s_rows if r["prediction_available"]]
            s_sel = [r for r in selected_scored if r["source"] == src]
            base_fp_src = sum(1 for r in s_rows if baseline_by_id[r["id"]]["verdict"] == "MALICIOUS")
            post_fp_src = sum(1 for r in s_sc if r["verdict"] == "MALICIOUS")
            by_source[src] = {
                "planned": len(s_rows),
                "scored": len(s_sc),
                "baseline_verdict_fp_all": base_fp_src,
                "live_verdict_fp_all": post_fp_src,
                "live_neural_op_fp_all": sum(1 for r in s_sc if float(r["raw_model_probability"]) >= thr_op),
                "tlsh_selected_scored": len(s_sel),
                "live_verdict_fp_tlsh_selected": sum(1 for r in s_sel if r["verdict"] == "MALICIOUS"),
                "live_conformal_certified_malicious_all": sum(
                    1 for r in s_sc if r["conformal_state"] == "CERTIFIED_MALICIOUS"
                ),
            }
            by_source_before_after[src] = {
                "before_malicious_fp": base_fp_src,
                "after_malicious_fp": post_fp_src,
                "resolved_count": sum(
                    1 for r in s_sc if baseline_by_id[r["id"]]["verdict"] == "MALICIOUS" and r["verdict"] == "BENIGN"
                ),
                "newly_flagged_count": sum(
                    1 for r in s_sc if baseline_by_id[r["id"]]["verdict"] == "BENIGN" and r["verdict"] == "MALICIOUS"
                ),
            }

        live_fps_all = [
            {
                "id": r["id"],
                "source": r["source"],
                "sha256": r["sha256"],
                "disposition": comb_by_id[r["id"]]["disposition"],
                "verdict": r["verdict"],
                "raw_model_probability": r["raw_model_probability"],
                "malware_probability": r["malware_probability"],
                "score_source": r["score_source"],
                "conformal_state": r["conformal_state"],
                "enforcement_reasons": r["enforcement_reasons"],
            }
            for r in scored_rows
            if r["verdict"] == "MALICIOUS"
        ]

        resolved_ids = [
            r["id"]
            for r in scored_rows
            if baseline_by_id[r["id"]]["verdict"] == "MALICIOUS" and r["verdict"] == "BENIGN"
        ]
        retained_ids = [
            r["id"]
            for r in scored_rows
            if baseline_by_id[r["id"]]["verdict"] == "MALICIOUS" and r["verdict"] == "MALICIOUS"
        ]
        newly_flagged = [
            {
                "id": r["id"],
                "source": r["source"],
                "sha256": r["sha256"],
                "enforcement_reasons": r["enforcement_reasons"],
            }
            for r in scored_rows
            if baseline_by_id[r["id"]]["verdict"] == "BENIGN" and r["verdict"] == "MALICIOUS"
        ]
        retained_reason_counts = Counter(
            reason for r in scored_rows if r["id"] in set(retained_ids) for reason in r["enforcement_reasons"]
        )
        reconciliation_vs_baseline = {
            "baseline_sealed_export_sha256": PINNED_COMPARISON_SHAS["baseline_live_3127_sealed_export.json"],
            "baseline_malicious_fp_count": sum(1 for x in baseline_rows if x["verdict"] == "MALICIOUS"),
            "post_refinement_malicious_fp_count": len(live_fps_all),
            "resolved_malicious_to_benign_count": len(resolved_ids),
            "retained_malicious_count": len(retained_ids),
            "newly_flagged_benign_to_malicious_count": len(newly_flagged),
            "retained_reason_counts": dict(sorted(retained_reason_counts.items())),
            "by_source_before_after": by_source_before_after,
            "retained_ids": retained_ids,
            "newly_flagged_details": newly_flagged,
        }

        acceptance_gates = {
            "all_3127_live_scored": len(scored_rows) == EXPECTED_TOTAL_ENTRIES,
            "zero_neural_raw_op_fp": sum(1 for r in scored_rows if float(r["raw_model_probability"]) >= thr_op) == 0,
            "zero_conformal_certified_malicious": sum(
                1 for r in scored_rows if r["conformal_state"] == "CERTIFIED_MALICIOUS"
            )
            == 0,
            "onnx_3126_neural_parity_le_1e_5": (
                onnx_parity["paired_extracted_3126_count"] == 3126
                and onnx_parity["exact_op_decision_agreement_count"] == 3126
                and onnx_parity["max_abs_pytorch_vs_onnx_prob_diff"] <= 1e-5
            ),
            "zero_newly_flagged_alerts": len(newly_flagged) == 0,
            "post_refinement_fp_within_budget": len(live_fps_all) <= 25,
        }
        all_gates_passed = all(acceptance_gates.values())

        summary = {
            "schema_version": 2,
            "generated_utc": datetime.now(timezone.utc).isoformat(),
            "out_subdir": out_subdir,
            "job_id": job_id,
            "cycle_id": cycle_id,
            "acquisition_sha256": ACQUISITION_SHA256,
            "offline_vmware_log_sha256": vmw_proof,
            "post_export_firewall_mode": fw_post["mode"],
            "all_acceptance_gates_passed": all_gates_passed,
            "acceptance_gates": acceptance_gates,
            "coverage": {
                "planned": EXPECTED_TOTAL_ENTRIES,
                "bytes_verified_count": export_doc["bytes_verified_count"],
                "scan_invoked_count": export_doc["scan_invoked_count"],
                "scan_completed_count": export_doc["scan_completed_count"],
                "prediction_available_count": len(scored_rows),
                "abstained_or_failed_count": EXPECTED_TOTAL_ENTRIES - len(scored_rows),
                "status_counts": export_doc["status_counts"],
                "elapsed_ms": export_doc["elapsed_ms"],
                "unexpected_worker_restarts": export_doc["unexpected_worker_restarts"],
            },
            "all_3127_population": {
                "denominator_scored": len(scored_rows),
                "denominator_planned": EXPECTED_TOTAL_ENTRIES,
                "live_scanner_verdict_malicious_fp": len(live_fps_all),
                "live_neural_raw_op_fp": sum(1 for r in scored_rows if float(r["raw_model_probability"]) >= thr_op),
                "live_neural_raw_val05_fp": sum(1 for r in scored_rows if float(r["raw_model_probability"]) >= thr_05),
                "score_source_counts": dict(sorted(Counter(r["score_source"] for r in scored_rows).items())),
                "conformal_state_counts": dict(sorted(Counter(r["conformal_state"] for r in scored_rows).items())),
                "reject_for_cdr_count": sum(1 for r in scored_rows if r["reject_for_cdr"]),
                "policy_reject_for_cdr_count": sum(1 for r in scored_rows if r["policy_reject_for_cdr"]),
            },
            "tlsh_selected_1229_population": {
                "denominator_planned": len(selected_all),
                "denominator_scored": len(selected_scored),
                "live_scanner_verdict_malicious_fp": sum(1 for r in selected_scored if r["verdict"] == "MALICIOUS"),
                "live_neural_raw_op_fp": sum(1 for r in selected_scored if float(r["raw_model_probability"]) >= thr_op),
                "live_neural_raw_val05_fp": sum(
                    1 for r in selected_scored if float(r["raw_model_probability"]) >= thr_05
                ),
                "conformal_state_counts": dict(sorted(Counter(r["conformal_state"] for r in selected_scored).items())),
                "prior_v4_0_locked_op_fp": sum(
                    1 for r in selected_all if v40_by_id[r["id"]]["operating_fp"].get("pdf_transgraph_v4") is True
                ),
            },
            "onnx_parity": onnx_parity,
            "reconciliation_vs_baseline_385": reconciliation_vs_baseline,
            "paired_live_vs_prior_extracted_v4_1_neural": {
                "paired_count": len(paired_diffs),
                "unmatched_live_only_ids": [r["id"] for r in scored_rows if r["id"] not in prior_v41_by_id],
                "exact_op_threshold_decision_agreement_count": sum(
                    1 for _, _, pl, pp in paired_diffs if (pl >= thr_op) == (pp >= thr_op)
                ),
                "max_abs_raw_prob_diff": paired_diffs[0][0] if paired_diffs else 0.0,
                "median_abs_raw_prob_diff": sorted(x[0] for x in paired_diffs)[len(paired_diffs) // 2]
                if paired_diffs
                else 0.0,
                "top5_abs_diffs": [
                    {"id": cid, "abs_diff": d, "live_raw_prob": pl, "prior_extracted_prob": pp}
                    for d, cid, pl, pp in paired_diffs[:5]
                ],
            },
            "by_source": by_source,
            "live_verdict_fp_details": live_fps_all,
        }

        out_dir.mkdir(parents=True, exist_ok=True)
        rec_b = (json.dumps(rec, indent=2, sort_keys=True) + "\n").encode("utf-8")
        exp_b = (json.dumps(export_doc, indent=2) + "\n").encode("utf-8")
        sum_b = (json.dumps(summary, indent=2) + "\n").encode("utf-8")
        write_atomic_bytes(out_dir / "oneshot_receipt.json", rec_b, mode=0o644)
        write_atomic_bytes(out_dir / "sealed_export_3127.json", exp_b, mode=0o644)
        write_atomic_bytes(out_dir / "metrics.json", sum_b, mode=0o644)

        art_shas = {
            "oneshot_receipt.json": sha256_bytes((out_dir / "oneshot_receipt.json").read_bytes()),
            "sealed_export_3127.json": sha256_bytes((out_dir / "sealed_export_3127.json").read_bytes()),
            "metrics.json": sha256_bytes((out_dir / "metrics.json").read_bytes()),
        }
        assert art_shas["oneshot_receipt.json"] == sha256_bytes(rec_b)
        assert art_shas["sealed_export_3127.json"] == sha256_bytes(exp_b)
        assert art_shas["metrics.json"] == sha256_bytes(sum_b)

        meth = {
            "schema_version": 1,
            "job_spec": job_spec,
            "job_id": job_id,
            "cycle_id": cycle_id,
            "snapshot_name": snap_name,
            "offline_vmware_log_sha256": vmw_proof,
            "pinned_model_artifacts": PINNED_MODEL_ARTIFACTS,
            "pinned_comparison_shas": PINNED_COMPARISON_SHAS,
            "saved_artifact_sha256s": art_shas,
        }
        meth_b = (json.dumps(meth, indent=2, sort_keys=True) + "\n").encode("utf-8")
        write_atomic_bytes(out_dir / "locked_methodology.json", meth_b, mode=0o644)
        art_shas["locked_methodology.json"] = sha256_bytes((out_dir / "locked_methodology.json").read_bytes())
        assert art_shas["locked_methodology.json"] == sha256_bytes(meth_b)
        cycle_state.pop("failure_reason", None)
        save_state("SAVE_VERIFIED", artifact_sha256s=art_shas)

        print(f"[6/6] Save verified; reverting Lab.vmx to {snap_name} and pruning temporary snapshot...")
        run_vmrun("revertToSnapshot", str(vmx_path), snap_name, timeout=240)
        check_no_lck()
        lac.baseline_hostonly(vmx_path.read_bytes())
        save_state("REVERTED_TO_SNAPSHOT")
        run_vmrun("deleteSnapshot", str(vmx_path), snap_name, timeout=240)
        check_no_lck()
        snaps_after = run_vmrun("listSnapshots", str(vmx_path)).splitlines()[1:]
        if lac.CLEAN not in snaps_after or snap_name in snaps_after or snaps_after != snaps_before:
            raise RuntimeError(f"snapshot_cleanup_mismatch:{snaps_after}")
        lac.baseline_hostonly(vmx_path.read_bytes())
        save_state("REVERTED")
        if not all_gates_passed:
            failed = [k for k, v in acceptance_gates.items() if not v]
            raise RuntimeError(f"acceptance_gates_failed:{failed}")
        return summary
    except Exception as exc:
        if cycle_state.get("stage") != "REVERTED":
            save_state(lac.BLOCKED, failure_reason=str(exc))
        raise


def finalize_offline_verified_cycle(
    run_dir: Path, *, out_subdir: str = "live_publisher_bulk_3127_policy_v4_2"
) -> dict[str, Any]:
    import lab_auto_cycle as lac

    if (
        not out_subdir
        or out_subdir in (".", "..", "live_publisher_bulk_3127")
        or "/" in out_subdir
        or "\\" in out_subdir
    ):
        raise ValueError(f"refusing_unsafe_or_baseline_out_subdir:{out_subdir}")

    vmrun = Path(r"C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe")
    vmx_path = lac.VMX
    active_path = lac.STATE_ROOT / "active_cycle.json"
    ssh_base = [
        "ssh",
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=8",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "IdentityAgent=none",
        "-o",
        "PasswordAuthentication=no",
        "-i",
        str(Path.home() / ".ssh/id_ed25519_remnux"),
        "remnux@192.168.217.10",
    ]

    def run_vmrun(*args: str, timeout: int = 240) -> str:
        p = subprocess.run([str(vmrun), *args], capture_output=True, text=True, timeout=timeout)
        if p.returncode != 0:
            raise RuntimeError(f"vmrun {args} failed ({p.returncode}): {p.stdout} {p.stderr}")
        return p.stdout.strip()

    def check_no_lck() -> None:
        if list(vmx_path.parent.glob("*.lck")):
            raise RuntimeError("vmx_lock_present")

    def wait_ssh_firewall(deadline_sec: float = 150.0) -> dict[str, Any]:
        dl = time.monotonic() + deadline_sec
        while time.monotonic() < dl:
            p = subprocess.run(
                [*ssh_base, "sudo -n /usr/local/sbin/malpdf-firewall status"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if p.returncode == 0 and p.stdout.strip():
                fw = json.loads(p.stdout.strip())
                if fw.get("mode") != "phase2_locked" or fw.get("nat_up") is not False:
                    raise RuntimeError(f"unsafe_firewall_mode:{fw}")
                return fw
            time.sleep(3)
        raise RuntimeError("ssh_wait_timeout")

    def poweroff_guest_cleanly() -> None:
        subprocess.run([*ssh_base, "sudo -n poweroff"], capture_output=True, timeout=15)
        for _ in range(45):
            if "Total running VMs: 0" in run_vmrun("list"):
                check_no_lck()
                return
            time.sleep(2)
        run_vmrun("stop", str(vmx_path), "hard")
        time.sleep(3)
        check_no_lck()

    baseline_dir = run_dir / "live_publisher_bulk_3127"
    if (
        sha256_bytes((baseline_dir / "sealed_export_3127.json").read_bytes())
        != PINNED_COMPARISON_SHAS["baseline_live_3127_sealed_export.json"]
        or sha256_bytes((baseline_dir / "metrics.json").read_bytes())
        != PINNED_COMPARISON_SHAS["baseline_live_3127_metrics.json"]
        or sha256_bytes((run_dir / "candidate_pdf_transgraph_v4_1_seed42.onnx").read_bytes())
        != PINNED_CANDIDATE_ONNX_SHA256
    ):
        raise ValueError("baseline_live_3127_or_candidate_onnx_sha256_mismatch")

    with lac.cycle_lock(lac.STATE_ROOT):
        if not active_path.is_file():
            raise RuntimeError("missing_active_cycle_json")
        cycle_state = json.loads(active_path.read_text(encoding="utf-8"))
        if (
            cycle_state.get("kind") != JOB_KIND
            or cycle_state.get("offline_session_verified") is not True
            or not HEX64_RE.fullmatch(str(cycle_state.get("offline_log_sha256") or ""))
            or not HEX64_RE.fullmatch(str(cycle_state.get("job_id") or ""))
        ):
            raise RuntimeError("active_cycle_not_offline_verified_for_finalize")
        if "Total running VMs: 0" not in run_vmrun("list"):
            raise RuntimeError("vm_already_running")
        check_no_lck()
        snap_name = str(cycle_state["snapshot_name"])
        snaps_now = run_vmrun("listSnapshots", str(vmx_path)).splitlines()[1:]
        if lac.CLEAN not in snaps_now or snap_name not in snaps_now:
            raise RuntimeError(f"missing_expected_snapshot:{snap_name}")
        snaps_before = [s for s in snaps_now if s != snap_name]

        def save_state(stage_name: str, **extra: Any) -> None:
            cycle_state["stage"] = stage_name
            cycle_state.update(extra)
            write_atomic_bytes(active_path, (json.dumps(cycle_state, indent=2, sort_keys=True) + "\n").encode("utf-8"))

        return _export_verify_save_and_revert(
            lac=lac,
            run_dir=run_dir,
            out_subdir=out_subdir,
            vmx_path=vmx_path,
            ssh_base=ssh_base,
            run_vmrun=run_vmrun,
            check_no_lck=check_no_lck,
            wait_ssh_firewall=wait_ssh_firewall,
            poweroff_guest_cleanly=poweroff_guest_cleanly,
            cycle_state=cycle_state,
            save_state=save_state,
            snaps_before=snaps_before,
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_host = sub.add_parser("run-host-cycle")
    p_host.add_argument("--run", type=Path, default=REPO_ROOT / CANONICAL_RUN_REL)
    p_host.add_argument("--out-subdir", type=str, default="live_publisher_bulk_3127_policy_v4_2")

    p_fin = sub.add_parser("finalize-offline-verified-cycle")
    p_fin.add_argument("--run", type=Path, default=REPO_ROOT / CANONICAL_RUN_REL)
    p_fin.add_argument("--out-subdir", type=str, default="live_publisher_bulk_3127_policy_v4_2")

    p_coord = sub.add_parser("boot-coordinator")
    p_coord.add_argument("--stage-root", type=Path, required=True)

    p_sup = sub.add_parser("scan-supervisor")
    p_sup.add_argument("--stage-root", type=Path, required=True)
    p_sup.add_argument("--out-dir", type=Path, required=True)
    p_sup.add_argument("--workers", type=int, default=4)

    p_wrk = sub.add_parser("worker")
    p_wrk.add_argument("--stage-root", type=Path, required=True)
    p_wrk.add_argument("--worker-gen", type=int, required=True)

    p_exp = sub.add_parser("export-sealed")
    p_exp.add_argument("--stage-root", type=Path, required=True)
    p_exp.add_argument("--job-id", type=str, required=True)
    p_exp.add_argument("--cycle-id", type=str, required=True)

    args = parser.parse_args()
    if args.cmd == "run-host-cycle":
        res = run_host_cycle(args.run, out_subdir=args.out_subdir)
        print(json.dumps(res, indent=2))
    elif args.cmd == "finalize-offline-verified-cycle":
        res = finalize_offline_verified_cycle(args.run, out_subdir=args.out_subdir)
        print(json.dumps(res, indent=2))
    elif args.cmd == "boot-coordinator":
        raise SystemExit(run_boot_coordinator(args.stage_root))
    elif args.cmd == "scan-supervisor":
        raise SystemExit(run_scan_supervisor(args.stage_root, args.out_dir, num_workers=args.workers))
    elif args.cmd == "worker":
        raise SystemExit(run_worker_loop(args.stage_root, args.worker_gen))
    elif args.cmd == "export-sealed":
        raise SystemExit(run_export_sealed(args.stage_root, args.job_id, args.cycle_id))


if __name__ == "__main__":
    main()
