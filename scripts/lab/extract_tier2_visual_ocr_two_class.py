"""Air-gapped two-class (3,127 external benign + 1,600 wild 2020-2026 MalwareBazaar) static Visual/OCR & Tier-1 ONNX extractor."""

from __future__ import annotations

import argparse
import base64
from collections import Counter
from datetime import datetime, timezone
import gzip
import io
import json
import os
from pathlib import Path
import selectors
import signal
import socket
import subprocess
import sys
import tarfile
import time
from typing import Any
import uuid

REPO_ROOT = Path(__file__).resolve().parents[2]
for _cand in (REPO_ROOT / "src", REPO_ROOT / "scripts" / "lab", REPO_ROOT / "production", REPO_ROOT):
    if _cand.is_dir() and str(_cand) not in sys.path:
        sys.path.insert(0, str(_cand))

from eval_external_malware_2020_2026 import (  # noqa: E402
    INTAKE_IMAGE,
    MAX_SINGLE_PDF_BYTES,
    MIN_REMNUX_FREE_BYTES,
    _make_vm_helpers,
    run_finalize_intake,
    run_receive_shard,
)
from lab_contract import text_failure  # noqa: E402
from verify_v4_1_live_3127_publisher_pdfs import (  # noqa: E402
    ACQUISITION_SHA256 as BENIGN_ACQUISITION_SHA256,
)
from verify_v4_1_live_3127_publisher_pdfs import (
    GUEST_CORPUS_DIR as GUEST_BENIGN_CORPUS_DIR,
)
from verify_v4_1_live_3127_publisher_pdfs import (
    GUEST_PYTHON,
    GUEST_TICKET_PATH,
    GUEST_UNIT_PATH,
    GUEST_WANTS_LINK,
    _verify_airgapped_guest_network,
    canonical_json_bytes,
    load_and_verify_corpus_manifest,
    open_dir_nofollow,
    read_regular_at_nofollow,
    sha256_bytes,
    write_atomic_bytes,
)

JOB_KIND = "pdf-tier2-visual-ocr-two-class-4727"
GUEST_STAGE_ROOT = Path("/var/lib/malpdf-tier2-twoclass")
EXPORT_MAX_BYTES = 160 * 1024 * 1024
SCRIPT_REL = "scripts/lab/extract_tier2_visual_ocr_two_class.py"
OUT_BASE_REL = "reports/experiments/tier2_9router_two_class"

LOCKED_WILD_RUN_REL = "reports/experiments/external_malware_2020_2026/run_20261208T113340195882Z_4dd191ae0e38"
DEFAULT_SCRATCH_DIR = Path(r"C:\Users\Khang\.gemini\antigravity\brain\53067341-57f2-46e1-98eb-7c7dacf56e23\scratch")
DEFAULT_CATALOG_CACHE = DEFAULT_SCRATCH_DIR / "mb_2020_2026_cd_index.json"
DEFAULT_OCR_WHEELS_DIR = DEFAULT_SCRATCH_DIR / "remnux_ocr_wheels"

SUPERVISOR_DEADLINE_SEC = 7200.0
BOOT_COORDINATOR_TIMEOUT_SEC = 7500
HOST_OFFLINE_WAIT_SEC = 7800.0


def _fallback_row(entry: dict[str, Any], status: str) -> dict[str, Any]:
    return {
        "id": entry["id"],
        "corpus": entry["corpus"],
        "source": entry.get("source") or entry["corpus"],
        "cohort_tag": entry.get("cohort_tag") or "",
        "first_seen_utc": entry.get("first_seen_utc") or "",
        "sha256": entry["sha256"],
        "bytes": int(entry["bytes"]),
        "status": status,
        "ort_prediction_available": False,
        "ort_verdict": "UNAVAILABLE",
        "ort_prob": None,
        "ort_raw_prob": None,
        "ort_score_source": "unavailable",
        "ort_conformal_state": "UNAVAILABLE",
        "ort_latency_ms": 0.0,
        "password_locked": False,
        "pages_count": 0,
        "uri_max_prob": 0.0,
        "has_qr_threat": False,
        "visual_ocr": None,
        "tier2_gate_escalated": False,
        "tier2_gate_reasons": [status],
    }


def run_worker_loop(stage_root: Path, worker_gen: int) -> int:
    proto_fd = os.dup(1)
    proto_out = os.fdopen(proto_fd, "w", encoding="utf-8", buffering=1)
    devnull_fd = os.open(os.devnull, os.O_WRONLY)
    try:
        os.dup2(devnull_fd, 1)
    finally:
        os.close(devnull_fd)
    sys.stdout = open(os.devnull, "w", encoding="utf-8")

    rt_root = (stage_root / "runtime_root").resolve()
    pydeps = (stage_root / "pydeps").resolve()
    sys.path[:] = [
        str(rt_root / "src"),
        str(rt_root / "production"),
        str(rt_root / "scripts/lab"),
        str(rt_root),
        str(pydeps),
        *[
            p
            for p in sys.path
            if "/.venv/" in p or "\\.venv" in p or "MalPDFDeepDetection" not in p or str(rt_root) in p
        ],
    ]

    import malpdf
    from malpdf.scanner.tier2_triage import evaluate_tier2_gate
    from malpdf.scanner.visual_ocr import extract_visual_ocr_evidence, visual_ocr_available
    from onnx_engine import ONNXMalPDFScannerEngine

    mod_file = Path(malpdf.__file__).resolve()
    if not mod_file.is_relative_to(rt_root / "src"):
        raise RuntimeError(f"unexpected_import_origin:{mod_file}")
    if not visual_ocr_available():
        raise RuntimeError("rapidocr_unavailable_in_worker")

    onnx_scanner = ONNXMalPDFScannerEngine(intra_op_threads=1, enable_tier2_triage=False)
    if not onnx_scanner.uses_unified_semantic_v4 or not onnx_scanner.uri_head.model_loaded:
        raise RuntimeError("worker_onnx_scanner_degraded")

    last_ingest_box: dict[str, Any] = {"data": None}
    orig_ingest = onnx_scanner.ingestion.ingest

    def _capture_ingest(*args: Any, **kwargs: Any) -> dict[str, Any]:
        d = orig_ingest(*args, **kwargs)
        last_ingest_box["data"] = d
        return d

    onnx_scanner.ingestion.ingest = _capture_ingest  # type: ignore[method-assign]

    benign_fd = open_dir_nofollow(GUEST_BENIGN_CORPUS_DIR)
    wild_fd = open_dir_nofollow((stage_root / "corpus").resolve())
    try:
        proto_out.write(
            json.dumps(
                {
                    "kind": "ready",
                    "worker_gen": worker_gen,
                    "ocr_available": True,
                    "onnx_model": onnx_scanner.model_version,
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
            corpus = entry["corpus"]
            dir_fd = benign_fd if corpus == "benign_3127" else wild_fd
            try:
                pdf_bytes = read_regular_at_nofollow(
                    dir_fd,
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
                            "reason": f"{type(exc).__name__}:{exc}",
                        },
                        separators=(",", ":"),
                    )
                    + "\n"
                )
                proto_out.flush()
                return 3

            row = _fallback_row(entry, "ok")
            try:
                last_ingest_box["data"] = None
                scan_res = onnx_scanner.scan_bytes(pdf_bytes, file_name=f"{cid}.pdf", explain=False, tier2_triage=False)
                rep = scan_res.to_dict()
                fd = rep.get("forensic_dossier") or {}
                conf = fd.get("conformal_analysis") or {}
                tax = rep.get("threat_taxonomy") or {}
                uri_ml = fd.get("uri_ml_analysis") or tax.get("uri_ml_analysis") or {}
                qr_info = fd.get("qr_analysis") or tax.get("qr_analysis") or {}
                enc = fd.get("encryption_analysis") or tax.get("encryption_analysis") or {}

                pred_avail = bool(rep.get("prediction_available"))
                verdict = str(rep.get("verdict") or "UNAVAILABLE")
                raw_prob = (
                    float(rep["raw_model_probability"])
                    if pred_avail and rep.get("raw_model_probability") is not None
                    else None
                )
                prob = (
                    float(rep["malware_probability"])
                    if pred_avail and rep.get("malware_probability") is not None
                    else None
                )
                conf_state = str(conf.get("conformal_state") or "UNAVAILABLE") if conf else "UNAVAILABLE"
                uri_max = float(uri_ml.get("max_prob") or 0.0)
                score_src = str(rep.get("score_source") or "unknown")
                pw_locked = bool(score_src == "password_locked_policy" or enc.get("password_locked"))
                pages_cnt = int(rep.get("pages_count") or 0)

                captured = last_ingest_box["data"]
                vis_ingest = (
                    captured if isinstance(captured, dict) else {"pages_count": pages_cnt, "qr_analysis": qr_info}
                )
                visual_ocr = extract_visual_ocr_evidence(
                    pdf_bytes,
                    vis_ingest,
                    enable_ocr=(not pw_locked and verdict != "MALICIOUS"),
                    wall_budget_sec=2.5,
                )
                escalated, gate_reasons = evaluate_tier2_gate(
                    tier1_verdict=verdict,
                    raw_prob=float(raw_prob or 0.0),
                    conformal_state=conf_state,
                    pages_count=max(pages_cnt, int(visual_ocr.get("pages_count") or 0)),
                    uri_max_prob=uri_max,
                    visual_ocr=visual_ocr,
                    password_locked=pw_locked,
                )
                row.update(
                    {
                        "status": "ok",
                        "ort_prediction_available": pred_avail,
                        "ort_verdict": verdict,
                        "ort_prob": round(prob, 6) if prob is not None else None,
                        "ort_raw_prob": round(raw_prob, 6) if raw_prob is not None else None,
                        "ort_score_source": score_src,
                        "ort_conformal_state": conf_state,
                        "ort_latency_ms": round(float(rep.get("latency_ms") or 0.0), 3),
                        "password_locked": pw_locked,
                        "pages_count": max(pages_cnt, int(visual_ocr.get("pages_count") or 0)),
                        "uri_max_prob": round(uri_max, 6),
                        "has_qr_threat": bool(qr_info.get("has_qr_threat")),
                        "visual_ocr": visual_ocr,
                        "tier2_gate_escalated": bool(escalated),
                        "tier2_gate_reasons": gate_reasons,
                    }
                )
            except Exception as exc:
                row["status"] = f"worker_error:{type(exc).__name__}"

            row_bytes = json.dumps(row, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            if text_failure(row_bytes, "row.json") is not None:
                row = _fallback_row(entry, "sanitization_rejected")
            proto_out.write(json.dumps({"kind": "result", "index": idx, "row": row}, separators=(",", ":")) + "\n")
            proto_out.flush()
        return 0
    finally:
        os.close(benign_fd)
        os.close(wild_fd)
        proto_out.close()


def run_supervisor(stage_root: Path, out_dir: Path, num_workers: int = 4) -> int:
    started = time.monotonic()
    job_deadline = started + SUPERVISOR_DEADLINE_SEC

    benign_fd = open_dir_nofollow(GUEST_BENIGN_CORPUS_DIR)
    try:
        benign_entries = load_and_verify_corpus_manifest(benign_fd)
    finally:
        os.close(benign_fd)
    benign_acq_sha = BENIGN_ACQUISITION_SHA256

    wild_fd = open_dir_nofollow((stage_root / "corpus").resolve())
    try:
        raw_wild_acq = read_regular_at_nofollow(
            wild_fd, "acquisition.json", max_bytes=16 * 1024 * 1024, require_root_owner=True
        )
    finally:
        os.close(wild_fd)
    wild_acq_doc = json.loads(raw_wild_acq.decode("utf-8", errors="strict"))
    wild_acq_sha = sha256_bytes(raw_wild_acq)

    entries: list[dict[str, Any]] = []
    for row in benign_entries:
        entries.append(
            {
                "id": row["id"],
                "corpus": "benign_3127",
                "source": row["source"],
                "cohort_tag": "external_benign_publisher",
                "first_seen_utc": "",
                "sha256": row["sha256"],
                "bytes": int(row["bytes"]),
            }
        )
    for row in wild_acq_doc["entries"]:
        entries.append(
            {
                "id": row["id"],
                "corpus": "wild_2020_2026",
                "source": row.get("source") or "malwarebazaar",
                "cohort_tag": row.get("cohort_tag") or "",
                "first_seen_utc": row.get("first_seen_utc") or "",
                "sha256": row["sha256"],
                "bytes": int(row["bytes"]),
            }
        )

    n_total = len(entries)
    next_idx = 0
    results: dict[int, dict[str, Any]] = {}
    worker_seq = 0
    unexpected_restarts = 0
    recycle_limit = 120
    sel = selectors.DefaultSelector()
    workers: dict[int, dict[str, Any]] = {}
    last_worker_err = ""
    script_path = stage_root / "runtime_root" / SCRIPT_REL

    def kill_worker(wgen: int) -> None:
        nonlocal last_worker_err
        w = workers.pop(wgen, None)
        if w is None:
            return
        if w["stderr_buf"]:
            last_worker_err = bytes(w["stderr_buf"]).decode("utf-8", "replace").strip()[-240:]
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
            "MALPDF_LAB_ISOLATED": "1",
            "PYTHONPATH": (
                f"{stage_root}/runtime_root/src:{stage_root}/runtime_root/production:"
                f"{stage_root}/runtime_root/scripts/lab:{stage_root}/runtime_root:{stage_root}/pydeps"
            ),
            "OMP_NUM_THREADS": "1",
            "MKL_NUM_THREADS": "1",
            "OPENBLAS_NUM_THREADS": "1",
        }
        proc = subprocess.Popen(
            [
                str(GUEST_PYTHON),
                "-s",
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
        workers[wgen] = {
            "gen": wgen,
            "proc": proc,
            "ready": False,
            "assigned_idx": None,
            "done_count": 0,
            "deadline": time.monotonic() + 90.0,
            "stdout_buf": bytearray(),
            "stderr_buf": bytearray(),
        }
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
        w["deadline"] = time.monotonic() + 45.0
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
            if time.monotonic() > job_deadline:
                raise RuntimeError("whole_job_deadline_exceeded")
            for key, _ in sel.select(timeout=0.25):
                stream_kind, wgen = key.data
                w = workers.get(wgen)
                if w is None:
                    continue
                try:
                    chunk = os.read(key.fileobj.fileno(), 65536)  # type: ignore[union-attr]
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
                    kill_worker(wgen)
                    unexpected_restarts += 1
                    if idx is not None and idx not in results:
                        results[idx] = _fallback_row(entries[idx], "worker_crash")
                    if unexpected_restarts > 200:
                        raise RuntimeError(f"max_worker_restarts_exceeded:{last_worker_err}")
                    if next_idx < n_total and len(workers) < num_workers:
                        spawn_worker()
                    continue
                w["stdout_buf"].extend(chunk)
                while b"\n" in w["stdout_buf"]:
                    raw_line, _, rest = w["stdout_buf"].partition(b"\n")
                    w["stdout_buf"] = bytearray(rest)
                    msg = json.loads(raw_line.decode("utf-8", errors="strict"))
                    mkind = msg.get("kind")
                    if mkind == "ready":
                        w["ready"] = True
                        assign_next(w)
                    elif mkind == "fatal_corpus_mismatch":
                        raise RuntimeError(f"fatal_corpus_mismatch:{msg}")
                    elif mkind == "result":
                        idx = int(msg["index"])
                        results[idx] = msg["row"]
                        w["assigned_idx"] = None
                        w["done_count"] += 1
                        assign_next(w)
                        if wgen not in workers:
                            break
            now = time.monotonic()
            for wgen in list(workers):
                w = workers.get(wgen)
                if w is None:
                    continue
                if now > w["deadline"]:
                    idx = w["assigned_idx"]
                    kill_worker(wgen)
                    unexpected_restarts += 1
                    if idx is not None and idx not in results:
                        results[idx] = _fallback_row(entries[idx], "worker_timeout")
                    if unexpected_restarts > 200:
                        raise RuntimeError(f"max_worker_restarts_exceeded:{last_worker_err}")
                    if next_idx < n_total and len(workers) < num_workers:
                        spawn_worker()
            while len(workers) < num_workers and next_idx < n_total:
                spawn_worker()
    finally:
        for wgen in list(workers):
            kill_worker(wgen)
        sel.close()

    ordered_rows = [results[i] for i in range(n_total)]
    status_counts = Counter(r["status"] for r in ordered_rows)
    corpus_counts = Counter(r["corpus"] for r in ordered_rows)
    ocr_counts = Counter(r["corpus"] for r in ordered_rows if (r.get("visual_ocr") or {}).get("ocr_performed"))
    gate_counts = Counter(r["corpus"] for r in ordered_rows if r.get("tier2_gate_escalated"))
    doc = {
        "schema_version": 1,
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "benign_acquisition_sha256": benign_acq_sha,
        "wild_acquisition_sha256": wild_acq_sha,
        "total_rows": len(ordered_rows),
        "corpus_counts": dict(sorted(corpus_counts.items())),
        "status_counts": dict(sorted(status_counts.items())),
        "ocr_performed_counts": dict(sorted(ocr_counts.items())),
        "tier2_gate_escalated_counts": dict(sorted(gate_counts.items())),
        "elapsed_sec": round(time.monotonic() - started, 2),
        "unexpected_worker_restarts": unexpected_restarts,
        "rows": ordered_rows,
    }
    raw_out = (json.dumps(doc, ensure_ascii=False, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
    if len(raw_out) > EXPORT_MAX_BYTES:
        raise RuntimeError(f"export_exceeds_limit:{len(raw_out)}")
    tf = text_failure(raw_out, "reports/tier2_visual_ocr_4727.json")
    if tf is not None:
        raise RuntimeError(f"export_failed_text_contract:{tf}")
    out_dir.mkdir(parents=True, exist_ok=True)
    write_atomic_bytes(out_dir / "scan_rows.json", raw_out, mode=0o644)
    return 0


def run_boot_coordinator(stage_root: Path) -> int:
    if os.geteuid() != 0:
        raise SystemExit("boot_coordinator_requires_root")
    receipt_path = stage_root / "oneshot_receipt.json"
    receipt: dict[str, Any] = {
        "schema_version": 1,
        "kind": JOB_KIND,
        "status": "blocked",
        "reason": "uninitialized",
        "job_id": None,
        "cycle_id": None,
        "runtime_manifest_sha256": None,
        "result_sha256": None,
        "result_bytes": 0,
        "completed_rows": 0,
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
            import fcntl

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
            receipt["job_id"] = ticket["job_id"]
            receipt["cycle_id"] = ticket["cycle_id"]
            receipt["runtime_manifest_sha256"] = ticket["runtime_manifest_sha256"]

            _verify_airgapped_guest_network()

            stage_fd = open_dir_nofollow(stage_root)
            try:
                raw_rt_manifest = read_regular_at_nofollow(
                    stage_fd, "runtime_manifest.json", max_bytes=4 * 1024 * 1024, require_root_owner=True
                )
            finally:
                os.close(stage_fd)
            if sha256_bytes(raw_rt_manifest) != ticket["runtime_manifest_sha256"]:
                raise ValueError("runtime_manifest_sha256_mismatch")

            import pwd

            rem_pw = pwd.getpwnam("remnux")
            work_out = stage_root / "worker_out"
            work_out.mkdir(mode=0o700, exist_ok=True)
            os.chown(work_out, rem_pw.pw_uid, rem_pw.pw_gid)
            script_path = stage_root / "runtime_root" / SCRIPT_REL
            sup_env = {
                "PATH": "/usr/bin:/bin",
                "LANG": "C.UTF-8",
                "HOME": "/tmp",
                "PYTHONNOUSERSITE": "1",
                "MALPDF_LAB_ISOLATED": "1",
                "PYTHONPATH": (
                    f"{stage_root}/runtime_root/src:{stage_root}/runtime_root/production:"
                    f"{stage_root}/runtime_root/scripts/lab:{stage_root}/runtime_root:{stage_root}/pydeps"
                ),
            }
            p_sup = subprocess.run(
                [
                    str(GUEST_PYTHON),
                    "-s",
                    "-B",
                    str(script_path),
                    "supervisor",
                    "--stage-root",
                    str(stage_root),
                    "--out-dir",
                    str(work_out),
                    "--workers",
                    "4",
                ],
                user=rem_pw.pw_uid,
                group=rem_pw.pw_gid,
                env=sup_env,
                capture_output=True,
                timeout=BOOT_COORDINATOR_TIMEOUT_SEC,
            )
            if p_sup.returncode != 0:
                err_tail = p_sup.stderr.decode("utf-8", "replace").strip()[-320:]
                raise RuntimeError(f"supervisor_failed({p_sup.returncode}):{err_tail}")

            out_fd = open_dir_nofollow(work_out)
            try:
                raw_res = read_regular_at_nofollow(out_fd, "scan_rows.json", max_bytes=EXPORT_MAX_BYTES)
            finally:
                os.close(out_fd)
            if text_failure(raw_res, "reports/scan_rows.json") is not None:
                raise ValueError("export_failed_text_contract")
            res_doc = json.loads(raw_res.decode("utf-8", errors="strict"))
            final_res = stage_root / "sealed_export.json"
            write_atomic_bytes(final_res, raw_res, mode=0o600)
            os.chown(final_res, 0, 0)
            receipt.update(
                {
                    "status": "completed",
                    "reason": "ok",
                    "result_sha256": sha256_bytes(raw_res),
                    "result_bytes": len(raw_res),
                    "completed_rows": len(res_doc["rows"]),
                    "corpus_counts": res_doc["corpus_counts"],
                    "ocr_performed_counts": res_doc["ocr_performed_counts"],
                    "tier2_gate_escalated_counts": res_doc["tier2_gate_escalated_counts"],
                    "elapsed_sec": res_doc["elapsed_sec"],
                    "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                }
            )
    except Exception as exc:
        receipt["status"] = "blocked"
        receipt["reason"] = f"{type(exc).__name__}:{str(exc)[:300]}"
    finally:
        raw_rec = (json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        write_atomic_bytes(receipt_path, raw_rec, mode=0o600)
        os.chown(receipt_path, 0, 0)
        os.sync()
        subprocess.run(["/usr/bin/systemctl", "poweroff"], check=False, timeout=30)
    return 0


def run_export_sealed(stage_root: Path, job_id: str, cycle_id: str) -> int:
    if os.geteuid() != 0:
        raise SystemExit("export_sealed_requires_root")
    stage_fd = open_dir_nofollow(stage_root)
    try:
        raw_rec = read_regular_at_nofollow(stage_fd, "oneshot_receipt.json", max_bytes=65536, require_root_owner=True)
        rec = json.loads(raw_rec.decode("utf-8", errors="strict"))
        if rec.get("job_id") != job_id or rec.get("cycle_id") != cycle_id:
            raise ValueError("receipt_identity_mismatch")
        export_doc = None
        if rec.get("status") == "completed":
            raw_exp = read_regular_at_nofollow(
                stage_fd, "sealed_export.json", max_bytes=EXPORT_MAX_BYTES, require_root_owner=True
            )
            if (
                sha256_bytes(raw_exp) != rec["result_sha256"]
                or text_failure(raw_exp, "reports/sealed_export.json") is not None
            ):
                raise ValueError("sealed_export_integrity_failed")
            export_doc = json.loads(raw_exp.decode("utf-8", errors="strict"))
    finally:
        os.close(stage_fd)
    env_bytes = (
        json.dumps({"receipt": rec, "export": export_doc}, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        + "\n"
    ).encode("utf-8")
    sys.stdout.buffer.write(gzip.compress(env_bytes, compresslevel=6))
    return 0


def _build_locked_wild_shards(catalog_cache: Path, locked_manifest_path: Path) -> tuple[list[dict[str, Any]], int]:
    acq_doc = json.loads(locked_manifest_path.read_text(encoding="utf-8"))
    wanted_by_sha: dict[str, dict[str, Any]] = {r["sha256"]: r for r in acq_doc["entries"]}
    catalog_doc = json.loads(catalog_cache.read_text(encoding="utf-8"))

    selected: list[dict[str, Any]] = []
    matched_shas: set[str] = set()
    for arch in catalog_doc["archives"]:
        ap = arch["archive_path"]
        tsz = int(arch["total_size"])
        for ent in arch["entries"]:
            sha = ent.get("stem_sha256")
            if not sha or sha not in wanted_by_sha or sha in matched_shas:
                continue
            matched_shas.add(sha)
            meta = wanted_by_sha[sha]
            selected.append(
                {
                    "archive_path": ap,
                    "total_size": tsz,
                    "entry": ent,
                    "cohort_tag": meta["cohort_tag"],
                    "first_seen_utc": meta["first_seen_utc"],
                }
            )

    if len(matched_shas) < len(wanted_by_sha) - 15:
        raise RuntimeError(f"locked_wild_catalog_match_incomplete:{len(matched_shas)}/{len(wanted_by_sha)}")

    selected.sort(key=lambda c: (c["archive_path"], int(c["entry"].get("lh_offset", 0))))
    shards: list[dict[str, Any]] = []
    cur_batch: list[dict[str, Any]] = []
    cur_bytes = 0
    for cand in selected:
        usz = int(cand["entry"]["uncomp_size"])
        if cur_batch and (len(cur_batch) >= 60 or cur_bytes + usz > 75 * 1024 * 1024):
            shards.append(
                {
                    "shard_id": f"shard-{len(shards) + 1:03d}",
                    "preindexed_targets": cur_batch,
                    "max_total_pdfs": len(cur_batch),
                    "max_total_bytes": 96 * 1024 * 1024,
                    "fetch_workers": 4,
                }
            )
            cur_batch = []
            cur_bytes = 0
        cur_batch.append(cand)
        cur_bytes += usz
    if cur_batch:
        shards.append(
            {
                "shard_id": f"shard-{len(shards) + 1:03d}",
                "preindexed_targets": cur_batch,
                "max_total_pdfs": len(cur_batch),
                "max_total_bytes": 96 * 1024 * 1024,
                "fetch_workers": 4,
            }
        )
    return shards, len(matched_shas)


def _pack_ocr_wheels_tar(wheels_dir: Path) -> bytes:
    whls = sorted(wheels_dir.glob("*.whl"))
    if not whls:
        raise FileNotFoundError(f"no_ocr_wheels_in:{wheels_dir}")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:") as tf:
        for whl in whls:
            tf.add(whl, arcname=whl.name)
    return buf.getvalue()


def run_host_cycle(
    *,
    catalog_cache: Path = DEFAULT_CATALOG_CACHE,
    ocr_wheels_dir: Path = DEFAULT_OCR_WHEELS_DIR,
) -> Path:
    import lab_auto_cycle as lac

    locked_wild_manifest = REPO_ROOT / LOCKED_WILD_RUN_REL / "acquisition_manifest.json"
    for req_p in (
        locked_wild_manifest,
        catalog_cache,
        REPO_ROOT / "production/models/pdf_transgraph_v4.onnx",
        REPO_ROOT / "production/models/multilabel_threat_net_v4.onnx",
        REPO_ROOT / "production/models/uri_lexical_head_v4.onnx",
    ):
        if not req_p.is_file():
            raise FileNotFoundError(f"missing_required_file:{req_p}")

    ocr_wheels_tar = _pack_ocr_wheels_tar(ocr_wheels_dir)
    p_img = subprocess.run(
        ["docker", "image", "inspect", INTAKE_IMAGE, "--format", "{{.Id}}"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    if p_img.returncode != 0 or not p_img.stdout.strip():
        raise RuntimeError(f"missing_intake_docker_image:{INTAKE_IMAGE}")
    intake_image_id = p_img.stdout.strip()

    shards, matched_wild = _build_locked_wild_shards(catalog_cache, locked_wild_manifest)
    print(
        f"[0/7] Matched {matched_wild}/1600 locked wild 2020-2026 MalwareBazaar PDFs across {len(shards)} shards",
        flush=True,
    )

    vmx_path, log_path, active_path, ssh_base, run_vmrun, check_no_lck, wait_ssh_firewall, poweroff_guest_cleanly = (
        _make_vm_helpers(lac)
    )

    stage_files: dict[str, bytes] = {
        f"runtime_root/{SCRIPT_REL}": Path(__file__).read_bytes().replace(b"\r\n", b"\n"),
        "runtime_root/scripts/lab/eval_external_malware_2020_2026.py": (
            REPO_ROOT / "scripts/lab/eval_external_malware_2020_2026.py"
        )
        .read_bytes()
        .replace(b"\r\n", b"\n"),
        "runtime_root/scripts/lab/verify_v4_1_live_3127_publisher_pdfs.py": (
            REPO_ROOT / "scripts/lab/verify_v4_1_live_3127_publisher_pdfs.py"
        )
        .read_bytes()
        .replace(b"\r\n", b"\n"),
        "runtime_root/scripts/lab/lab_contract.py": (REPO_ROOT / "scripts/lab/lab_contract.py")
        .read_bytes()
        .replace(b"\r\n", b"\n"),
        "runtime_root/production/onnx_engine.py": (REPO_ROOT / "production/onnx_engine.py")
        .read_bytes()
        .replace(b"\r\n", b"\n"),
        "runtime_root/production/onnx_taxonomy.py": (REPO_ROOT / "production/onnx_taxonomy.py")
        .read_bytes()
        .replace(b"\r\n", b"\n"),
        "runtime_root/production/models/pdf_transgraph_v4.onnx": (
            REPO_ROOT / "production/models/pdf_transgraph_v4.onnx"
        ).read_bytes(),
        "runtime_root/production/models/multilabel_threat_net_v4.onnx": (
            REPO_ROOT / "production/models/multilabel_threat_net_v4.onnx"
        ).read_bytes(),
        "runtime_root/production/models/uri_lexical_head_v4.onnx": (
            REPO_ROOT / "production/models/uri_lexical_head_v4.onnx"
        ).read_bytes(),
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
            if fp.suffix in (".py", ".json", ".yaml", ".yml", ".toml", ".md"):
                raw_b = raw_b.replace(b"\r\n", b"\n")
            stage_files[rel_key] = raw_b

    rt_manifest = {"schema_version": 1, "files": {k: sha256_bytes(v) for k, v in sorted(stage_files.items())}}
    raw_rt_manifest = (json.dumps(rt_manifest, sort_keys=True, indent=2) + "\n").encode("utf-8")
    rt_manifest_sha = sha256_bytes(raw_rt_manifest)

    job_spec = {
        "schema_version": 1,
        "kind": JOB_KIND,
        "intake_image": intake_image_id,
        "runtime_manifest_sha256": rt_manifest_sha,
        "benign_acquisition_sha256": BENIGN_ACQUISITION_SHA256,
        "locked_wild_manifest_sha256": sha256_bytes(locked_wild_manifest.read_bytes()),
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
        print(f"[1/7] Taking Tier-1 VMware snapshot {snap_name}...", flush=True)
        run_vmrun("snapshot", str(vmx_path), snap_name, timeout=240)
        save_state("SNAPSHOTTED")

        try:
            print(
                "[2/7] Booting Lab.vmx host-only (phase2_locked) to stage runtime, ONNX, and headless RapidOCR...",
                flush=True,
            )
            run_vmrun("start", str(vmx_path), "nogui", timeout=180)
            fw_pre = wait_ssh_firewall()

            guest_stage_s = GUEST_STAGE_ROOT.as_posix()
            stage_py = (
                "import os, pathlib, shutil, subprocess, sys, tarfile\n"
                f"stage = pathlib.Path({guest_stage_s!r})\n"
                "if not pathlib.Path('/etc/netplan/90-malpdf-offline-boot.yaml').is_file(): raise SystemExit('missing_netplan')\n"
                "free_b = shutil.disk_usage('/var/lib').free\n"
                f"if free_b < {MIN_REMNUX_FREE_BYTES}: raise SystemExit(f'insufficient_remnux_disk:{{free_b}}')\n"
                "subprocess.run(['rm', '-rf', str(stage)], check=True)\n"
                "stage.mkdir(mode=0o755, parents=True); os.chown(stage, 0, 0)\n"
                "with tarfile.open(fileobj=sys.stdin.buffer, mode='r:gz') as tf:\n"
                "    tf.extractall(path=stage, filter='data')\n"
                "for r, d, fs in os.walk(stage):\n"
                "    os.chown(r, 0, 0); os.chmod(r, 0o755)\n"
                "    for fn in fs:\n"
                "        fp = pathlib.Path(r) / fn; os.chown(fp, 0, 0); os.chmod(fp, 0o755 if fn.endswith('.py') else 0o644)\n"
                "(stage / 'wheels').mkdir(mode=0o755, exist_ok=True)\n"
                "(stage / 'pydeps').mkdir(mode=0o755, exist_ok=True)\n"
                "(stage / 'corpus').mkdir(mode=0o755, exist_ok=True)\n"
                "subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:3072', '-nodes', "
                "'-keyout', str(stage / 'receiver.key'), '-out', str(stage / 'receiver.pem'), "
                "'-days', '2', '-subj', '/CN=malpdf-remnux-intake'], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
                "os.chmod(stage / 'receiver.key', 0o600); os.chown(stage / 'receiver.key', 0, 0)\n"
                "print(f'DISK_FREE_GIB={free_b / (1024**3):.2f}')\n"
                "print((stage / 'receiver.pem').read_text(encoding='ascii'))\n"
            )
            b64_stage = base64.b64encode(stage_py.encode("utf-8")).decode("ascii")
            p_st = subprocess.run(
                [
                    *ssh_base,
                    f"sudo -n /usr/bin/python3 -Es -c \"import base64;exec(base64.b64decode('{b64_stage}').decode('utf-8'))\"",
                ],
                input=stage_tar_bytes,
                capture_output=True,
                timeout=180,
            )
            if p_st.returncode != 0:
                raise RuntimeError(f"stage_runtime_failed:{p_st.stderr.decode('utf-8', 'replace')}")
            st_out = p_st.stdout.decode("ascii").strip()
            first_ln, _, receiver_pem = st_out.partition("\n")
            receiver_pem = receiver_pem.strip()
            if "BEGIN CERTIFICATE" not in receiver_pem:
                raise RuntimeError("missing_receiver_pem")
            print(f"  REMnux /var/lib preflight: {first_ln}", flush=True)

            unpack_wh_py = (
                "import os, pathlib, shutil, sys, tarfile, zipfile\n"
                f"stage = pathlib.Path({guest_stage_s!r})\n"
                "wh_dir = stage / 'wheels'; pydeps = stage / 'pydeps'\n"
                "shutil.rmtree(wh_dir, ignore_errors=True); wh_dir.mkdir(mode=0o755, exist_ok=True)\n"
                "with tarfile.open(fileobj=sys.stdin.buffer, mode='r|') as tf:\n"
                "    tf.extractall(path=wh_dir, filter='data')\n"
                "for whl in sorted(wh_dir.glob('*.whl')):\n"
                "    if whl.name.startswith('numpy-'): continue\n"
                "    with zipfile.ZipFile(whl, 'r') as zf: zf.extractall(pydeps)\n"
                "for r, d, fs in os.walk(pydeps):\n"
                "    os.chown(r, 0, 0); os.chmod(r, 0o755)\n"
                "    for fn in fs:\n"
                "        fp = pathlib.Path(r) / fn; os.chown(fp, 0, 0); os.chmod(fp, 0o755 if '.so' in fn else 0o644)\n"
            )
            b64_wh = base64.b64encode(unpack_wh_py.encode("utf-8")).decode("ascii")

            # Stage cp312 onnxruntime wheels from intake image
            p_wh = subprocess.Popen(
                ["docker", "run", "--rm", INTAKE_IMAGE, "tar", "-cf", "-", "-C", "/opt/ort_wheels", "."],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            assert p_wh.stdout is not None
            p_rx_wh = subprocess.run(
                [
                    *ssh_base,
                    f"sudo -n /usr/bin/python3 -Es -c \"import base64;exec(base64.b64decode('{b64_wh}').decode('utf-8'))\"",
                ],
                stdin=p_wh.stdout,
                capture_output=True,
                timeout=180,
            )
            p_wh.stdout.close()
            p_wh.wait(timeout=30)
            if p_wh.returncode != 0 or p_rx_wh.returncode != 0:
                raise RuntimeError(f"ort_wheel_stage_failed:{p_rx_wh.stderr.decode('utf-8', 'replace')}")

            # Stage cp312 headless OCR wheels
            p_rx_ocr = subprocess.run(
                [
                    *ssh_base,
                    f"sudo -n /usr/bin/python3 -Es -c \"import base64;exec(base64.b64decode('{b64_wh}').decode('utf-8'))\"",
                ],
                input=ocr_wheels_tar,
                capture_output=True,
                timeout=240,
            )
            if p_rx_ocr.returncode != 0:
                raise RuntimeError(f"ocr_wheel_stage_failed:{p_rx_ocr.stderr.decode('utf-8', 'replace')}")

            # End-to-end REMnux preflight on synthetic rasterized invoice + real_threat_document.pdf
            fix_bytes = (REPO_ROOT / "tests/fixtures/real_threat_document.pdf").read_bytes()
            pf_py = (
                "import os, sys, pymupdf as fitz\n"
                "os.environ['MALPDF_LAB_ISOLATED'] = '1'\n"
                "from onnx_engine import ONNXMalPDFScannerEngine\n"
                "from malpdf.scanner.visual_ocr import extract_visual_ocr_evidence\n"
                "raw = sys.stdin.buffer.read()\n"
                "ox = ONNXMalPDFScannerEngine(intra_op_threads=1, enable_tier2_triage=False)\n"
                "r = ox.scan_bytes(raw, file_name='real_threat_document.pdf', explain=False)\n"
                "assert r.verdict == 'MALICIOUS'\n"
                "s = fitz.open(); p = s.new_page(width=400, height=200)\n"
                "p.insert_text((30, 80), 'INVOICE #4921 CALL 1-888-555-0199', fontsize=18)\n"
                "png = p.get_pixmap(dpi=140, alpha=False).tobytes('png'); s.close()\n"
                "d = fitz.open(); dp = d.new_page(width=400, height=200)\n"
                "dp.insert_image(fitz.Rect(0, 0, 400, 200), stream=png)\n"
                "vis = extract_visual_ocr_evidence(d.tobytes(), enable_ocr=True, wall_budget_sec=4.0)\n"
                "d.close()\n"
                "assert vis['ocr_performed'] and '4921' in vis['sanitized_ocr_excerpt']\n"
                "print('FULL_TIER2_OCR_PREFLIGHT_OK', vis['ocr_text_chars'], vis['toll_free_callback_phones'])\n"
            )
            b64_pf = base64.b64encode(pf_py.encode("utf-8")).decode("ascii")
            pf_cmd = (
                f"PYTHONPATH={guest_stage_s}/runtime_root/src:{guest_stage_s}/runtime_root/production:{guest_stage_s}/pydeps "
                f"{GUEST_PYTHON.as_posix()} -s -B -c \"import base64;exec(base64.b64decode('{b64_pf}').decode('utf-8'))\""
            )
            p_pf = subprocess.run([*ssh_base, pf_cmd], input=fix_bytes, capture_output=True, timeout=120)
            pf_out = p_pf.stdout.decode("utf-8", "replace")
            pf_err = p_pf.stderr.decode("utf-8", "replace")
            if p_pf.returncode != 0 or "FULL_TIER2_OCR_PREFLIGHT_OK" not in pf_out:
                raise RuntimeError(f"remnux_tier2_preflight_failed:{pf_out} {pf_err}")
            print(f"  REMnux Tier-2 OCR preflight: {pf_out.strip()}", flush=True)

            # [3/7] Stream locked 1,600 wild MalwareBazaar PDFs directly container -> Host-only SSH -> REMnux
            print(f"[3/7] Streaming locked 1,600 wild MalwareBazaar PDFs ({len(shards)} CMS shards)...", flush=True)
            accepted_shas_so_far: set[str] = set()
            next_id = 1
            total_accepted = 0
            total_accepted_bytes = 0
            for sh in shards:
                req_obj = {
                    "receiver_pem": receiver_pem,
                    "exclude_sha256s": sorted(accepted_shas_so_far),
                    "id_start": next_id,
                    "id_prefix": "mbext",
                    "id_width": 5,
                    **sh,
                }
                req_bytes = json.dumps(req_obj, separators=(",", ":")).encode("utf-8")
                p_doc = subprocess.Popen(
                    [
                        "docker",
                        "run",
                        "--rm",
                        "-i",
                        "--read-only",
                        "--tmpfs",
                        "/tmp:rw,noexec,nosuid,size=1536m",
                        INTAKE_IMAGE,
                        "python3",
                        "-Es",
                        "-B",
                        "/opt/malwarebazaar_intake.py",
                        "fetch-shard",
                    ],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                p_ssh_rx = subprocess.Popen(
                    [
                        *ssh_base,
                        f"sudo -n /usr/bin/python3 -Es -B {guest_stage_s}/runtime_root/{SCRIPT_REL} receive-shard --stage-root {guest_stage_s}",
                    ],
                    stdin=p_doc.stdout,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                assert p_doc.stdin is not None and p_doc.stdout is not None and p_doc.stderr is not None
                p_doc.stdout.close()
                p_doc.stdin.write(req_bytes)
                p_doc.stdin.close()
                rx_out, rx_err = p_ssh_rx.communicate(timeout=900)
                doc_err = p_doc.stderr.read()
                p_doc.wait(timeout=30)
                if p_doc.returncode != 0 or p_ssh_rx.returncode != 0:
                    raise RuntimeError(
                        f"shard_transfer_failed({sh['shard_id']}):doc={p_doc.returncode}({doc_err.decode('utf-8', 'replace')[-200:]})"
                        f" rx={p_ssh_rx.returncode}({rx_err.decode('utf-8', 'replace')[-200:]})"
                    )
                rx_meta = json.loads(rx_out.decode("utf-8", errors="strict"))
                for new_sha in rx_meta.get("accepted_shas", []):
                    accepted_shas_so_far.add(new_sha)
                acc_n = int(rx_meta["accepted_count"])
                acc_b = int(rx_meta["accepted_bytes"])
                next_id += acc_n
                total_accepted += acc_n
                total_accepted_bytes += acc_b
                if total_accepted % 250 < acc_n or total_accepted >= matched_wild:
                    print(
                        f"  Shard {sh['shard_id']}: +{acc_n} verified PDFs | cumulative={total_accepted}/{matched_wild} ({total_accepted_bytes / (1024 * 1024):.1f} MiB)",
                        flush=True,
                    )

            p_fin = subprocess.run(
                [
                    *ssh_base,
                    f"sudo -n /usr/bin/python3 -Es -B {guest_stage_s}/runtime_root/{SCRIPT_REL} finalize-intake --stage-root {guest_stage_s}",
                ],
                capture_output=True,
                timeout=180,
            )
            if p_fin.returncode != 0:
                raise RuntimeError(f"finalize_intake_failed:{p_fin.stderr.decode('utf-8', 'replace')}")
            fin_doc = json.loads(p_fin.stdout.decode("utf-8", errors="strict"))
            acq_sha = fin_doc["acquisition_sha256"]
            acq_count = int(fin_doc["entry_count"])
            print(f"  Finalized wild corpus on REMnux: {acq_count} verified PDFs", flush=True)

            # Arm self-disarming systemd oneshot ticket
            ticket_json = json.dumps(
                {
                    "job_id": job_id,
                    "cycle_id": cycle_id,
                    "runtime_manifest_sha256": rt_manifest_sha,
                    "acquisition_sha256": acq_sha,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            guest_ticket_s = GUEST_TICKET_PATH.as_posix()
            guest_unit_s = GUEST_UNIT_PATH.as_posix()
            guest_wants_s = GUEST_WANTS_LINK.as_posix()
            unit_text = (
                "[Unit]\n"
                "Description=MalPDF Two-Class Air-Gapped Tier-2 Visual OCR Extraction\n"
                "DefaultDependencies=no\n"
                "After=multi-user.target systemd-user-sessions.service\n"
                "Before=shutdown.target\n"
                "Conflicts=shutdown.target\n"
                f"ConditionPathExists={guest_ticket_s}\n\n"
                "[Service]\n"
                "Type=oneshot\n"
                f"ExecStart=/usr/bin/python3 -Es -B {guest_stage_s}/runtime_root/{SCRIPT_REL} boot-coordinator --stage-root {guest_stage_s}\n"
                "StandardInput=null\n"
                "StandardOutput=journal\n"
                "StandardError=journal\n"
                "TimeoutStartSec=infinity\n\n"
                "[Install]\n"
                "WantedBy=multi-user.target\n"
            )
            arm_py = (
                "import os, pathlib, subprocess\n"
                "etc_m = pathlib.Path('/etc/malpdf'); etc_m.mkdir(mode=0o755, exist_ok=True)\n"
                f"t = pathlib.Path({guest_ticket_s!r}); t.write_bytes(({ticket_json!r} + '\\n').encode('utf-8'))\n"
                "os.chown(t, 0, 0); os.chmod(t, 0o600)\n"
                f"u = pathlib.Path({guest_unit_s!r}); u.write_bytes({unit_text!r}.encode('utf-8'))\n"
                "os.chown(u, 0, 0); os.chmod(u, 0o644)\n"
                f"w = pathlib.Path({guest_wants_s!r}); w.unlink(missing_ok=True); w.symlink_to(u)\n"
                "subprocess.run(['/usr/bin/systemctl', 'daemon-reload'], check=True)\n"
                "os.sync()\n"
            )
            b64_arm = base64.b64encode(arm_py.encode("utf-8")).decode("ascii")
            p_arm = subprocess.run(
                [
                    *ssh_base,
                    f"sudo -n /usr/bin/python3 -Es -c \"import base64;exec(base64.b64decode('{b64_arm}').decode('utf-8'))\"",
                ],
                capture_output=True,
                timeout=60,
            )
            if p_arm.returncode != 0:
                raise RuntimeError(f"arm_oneshot_failed:{p_arm.stderr.decode('utf-8', 'replace')}")

            poweroff_guest_cleanly()
            save_state(
                "STAGED_ARMED",
                pre_stage_firewall=fw_pre["mode"],
                wild_entry_count=acq_count,
                wild_acquisition_sha256=acq_sha,
            )

            # [4/7] Cold-boot 100% air-gapped
            log_raw_before = log_path.read_bytes() if log_path.is_file() else b""
            pre_log_size = len(log_raw_before)
            pre_log_sha = sha256_bytes(log_raw_before) if log_raw_before else None
            write_atomic_bytes(vmx_path, lac.rewrite_vmx_network(vmx_path.read_bytes(), mode="offline"), mode=0o600)
            lac.verify_vmx_offline_config(vmx_path.read_bytes())

            boot_not_before = datetime.now(timezone.utc)
            save_state(
                "OFFLINE_BOOT_INTENT",
                pre_boot_log_size=pre_log_size,
                pre_boot_log_sha256=pre_log_sha,
                boot_not_before_utc=boot_not_before.isoformat(),
            )
            print(
                f"[4/7] Cold-booting Lab.vmx 100% air-gapped to extract visual/OCR on 3,127 benign + {acq_count} wild PDFs...",
                flush=True,
            )
            run_vmrun("start", str(vmx_path), "nogui", timeout=180)
            time.sleep(8)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(2.0)
                if s.connect_ex(("192.168.217.10", 22)) == 0:
                    raise RuntimeError("airgap_breach_tcp22_reachable")

            deadline_off = time.monotonic() + HOST_OFFLINE_WAIT_SEC
            t0 = time.monotonic()
            last_print = 0.0
            while time.monotonic() < deadline_off:
                if "Total running VMs: 0" in run_vmrun("list"):
                    break
                el = time.monotonic() - t0
                if el - last_print >= 60.0:
                    print(
                        f"  ... air-gapped two-class visual/OCR extraction in progress ({el:.0f}s elapsed)...",
                        flush=True,
                    )
                    last_print = el
                time.sleep(5)
            else:
                raise RuntimeError("airgap_guest_poweroff_timeout")
            check_no_lck()
            boot_not_after = datetime.now(timezone.utc)

            # [5/7] Verify hypervisor vmware.log proof + export bounded UTF-8 JSON
            print("[5/7] Verifying C:\\VirtualMachine\\Lab\\vmware.log hypervisor air-gap proof...", flush=True)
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

            write_atomic_bytes(vmx_path, lac.rewrite_vmx_network(vmx_path.read_bytes(), mode="host-only"), mode=0o600)
            lac.baseline_hostonly(vmx_path.read_bytes())
            save_state("HOSTONLY_RECONNECT_INTENT")

            print("[6/7] Booting host-only (NAT disconnected) to export sanitized visual/OCR JSON...", flush=True)
            run_vmrun("start", str(vmx_path), "nogui", timeout=180)
            fw_post = wait_ssh_firewall()
            exp_cmd = (
                f"sudo -n /usr/bin/python3 -Es -B {guest_stage_s}/runtime_root/{SCRIPT_REL} "
                f"export-sealed --stage-root {guest_stage_s} --job-id {job_id} --cycle-id {cycle_id}"
            )
            p_exp = subprocess.run([*ssh_base, exp_cmd], capture_output=True, timeout=300)
            poweroff_guest_cleanly()
            if p_exp.returncode != 0:
                raise RuntimeError(f"export_sealed_failed:{p_exp.stderr.decode('utf-8', 'replace')}")
            raw_env = gzip.decompress(p_exp.stdout)
            if len(raw_env) > EXPORT_MAX_BYTES + 262144 or text_failure(raw_env, "reports/envelope.json") is not None:
                raise RuntimeError("exported_envelope_failed_contract")
            env_doc = json.loads(raw_env.decode("utf-8", errors="strict"))
            rec = env_doc["receipt"]
            if rec.get("status") != "completed" or env_doc.get("export") is None:
                raise RuntimeError(f"guest_extraction_did_not_complete:{rec}")

            commit_sha = subprocess.check_output(["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"], text=True).strip()[
                :12
            ]
            ts_tag = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
            out_dir = REPO_ROOT / OUT_BASE_REL / f"run_{ts_tag}_{commit_sha}"
            out_dir.mkdir(parents=True, exist_ok=True)

            exp_json_bytes = (
                json.dumps(env_doc["export"], ensure_ascii=False, separators=(",", ":"), allow_nan=False) + "\n"
            ).encode("utf-8")
            if text_failure(exp_json_bytes, "reports/sealed_tier2_visual_ocr_4727.json") is not None:
                raise RuntimeError("uncompressed_export_failed_text_contract")
            gz_bytes = gzip.compress(exp_json_bytes, compresslevel=6)
            write_atomic_bytes(out_dir / "sealed_tier2_visual_ocr_4727.json.gz", gz_bytes, mode=0o644)
            write_atomic_bytes(
                out_dir / "oneshot_receipt.json",
                (json.dumps(rec, indent=2, sort_keys=True) + "\n").encode("utf-8"),
                mode=0o644,
            )
            meta_doc = {
                "job_id": job_id,
                "cycle_id": cycle_id,
                "snapshot_name": snap_name,
                "offline_vmware_log_sha256": vmw_proof,
                "post_export_firewall_mode": fw_post["mode"],
                "windows_original_pdf_count": 0,
                "benign_acquisition_sha256": BENIGN_ACQUISITION_SHA256,
                "wild_acquisition_sha256": acq_sha,
                "export_uncompressed_sha256": sha256_bytes(exp_json_bytes),
                "export_gz_sha256": sha256_bytes(gz_bytes),
                "corpus_counts": rec.get("corpus_counts"),
                "ocr_performed_counts": rec.get("ocr_performed_counts"),
                "tier2_gate_escalated_counts": rec.get("tier2_gate_escalated_counts"),
                "elapsed_sec": rec.get("elapsed_sec"),
            }
            write_atomic_bytes(
                out_dir / "extraction_provenance.json",
                (json.dumps(meta_doc, indent=2, sort_keys=True) + "\n").encode("utf-8"),
                mode=0o644,
            )

            art_shas = {fp.name: sha256_bytes(fp.read_bytes()) for fp in sorted(out_dir.iterdir()) if fp.is_file()}
            cycle_state.pop("failure_reason", None)
            save_state("SAVE_VERIFIED", artifact_sha256s=art_shas, out_dir=out_dir.relative_to(REPO_ROOT).as_posix())

            print(
                f"[7/7] Verified saved visual/OCR export in {out_dir}; reverting Lab.vmx to {snap_name} and pruning snapshot...",
                flush=True,
            )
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
            print(f"DONE: {out_dir}", flush=True)
            return out_dir
        except Exception as exc:
            if cycle_state.get("stage") != "REVERTED":
                save_state(lac.BLOCKED, failure_reason=str(exc))
            raise


def run_resume_staged_cycle() -> Path:
    """Resume air-gapped two-class visual/OCR extraction on an already-staged 1,600 wild + 3,127 benign corpus."""
    import lab_auto_cycle as lac

    locked_wild_manifest = REPO_ROOT / LOCKED_WILD_RUN_REL / "acquisition_manifest.json"
    if not locked_wild_manifest.is_file():
        raise FileNotFoundError(f"missing_locked_wild_manifest:{locked_wild_manifest}")
    locked_wild_shas = {r["sha256"] for r in json.loads(locked_wild_manifest.read_text(encoding="utf-8"))["entries"]}

    vmx_path, log_path, active_path, ssh_base, run_vmrun, check_no_lck, wait_ssh_firewall, poweroff_guest_cleanly = (
        _make_vm_helpers(lac)
    )
    updated_script_bytes = Path(__file__).read_bytes().replace(b"\r\n", b"\n")
    updated_script_sha = sha256_bytes(updated_script_bytes)
    guest_stage_s = GUEST_STAGE_ROOT.as_posix()

    with lac.cycle_lock(lac.STATE_ROOT):
        if not active_path.is_file():
            raise RuntimeError("missing_active_cycle_to_resume")
        cycle_state = json.loads(active_path.read_text(encoding="utf-8"))
        if cycle_state.get("kind") != JOB_KIND:
            raise RuntimeError(f"unexpected_active_cycle_kind:{cycle_state.get('kind')}")
        snap_name = str(cycle_state["snapshot_name"])
        if "Total running VMs: 0" not in run_vmrun("list"):
            raise RuntimeError("vm_already_running")
        check_no_lck()
        snaps_now = run_vmrun("listSnapshots", str(vmx_path)).splitlines()[1:]
        if lac.CLEAN not in snaps_now or snap_name not in snaps_now:
            raise RuntimeError(f"missing_pre_job_snapshot:{snap_name}")
        snaps_before = [s for s in snaps_now if s != snap_name]
        orig_vmx_bytes = vmx_path.read_bytes()
        lac.baseline_hostonly(orig_vmx_bytes)
        expected_nics = lac.adapters(lac.vmx_fields(lac.vmx_text(orig_vmx_bytes).splitlines()))

        def save_state(stage_name: str, **extra: Any) -> None:
            cycle_state["stage"] = stage_name
            cycle_state.update(extra)
            write_atomic_bytes(active_path, (json.dumps(cycle_state, indent=2, sort_keys=True) + "\n").encode("utf-8"))

        try:
            print(
                f"[1/5] Booting Lab.vmx host-only to update extractor & run 2-sample smoke check (snapshot {snap_name})...",
                flush=True,
            )
            run_vmrun("start", str(vmx_path), "nogui", timeout=180)
            fw_pre = wait_ssh_firewall()

            update_py = (
                "import hashlib, json, os, pathlib, shutil, sys\n"
                f"stage = pathlib.Path({guest_stage_s!r})\n"
                f"script_p = stage / 'runtime_root/{SCRIPT_REL}'\n"
                "new_b = sys.stdin.buffer.read()\n"
                f"if hashlib.sha256(new_b).hexdigest() != {updated_script_sha!r}: raise SystemExit('script_sha_mismatch')\n"
                "script_p.write_bytes(new_b); os.chown(script_p, 0, 0); os.chmod(script_p, 0o755)\n"
                "rm_p = stage / 'runtime_manifest.json'\n"
                "rm = json.loads(rm_p.read_text(encoding='utf-8'))\n"
                f"rm['files']['runtime_root/{SCRIPT_REL}'] = {updated_script_sha!r}\n"
                "raw_rm = (json.dumps(rm, sort_keys=True, indent=2) + '\\n').encode('utf-8')\n"
                "rm_p.write_bytes(raw_rm); os.chown(rm_p, 0, 0); os.chmod(rm_p, 0o644)\n"
                "acq_b = (stage / 'corpus/acquisition.json').read_bytes()\n"
                "shutil.rmtree(stage / 'worker_out', ignore_errors=True)\n"
                "for fn in ('oneshot_receipt.json', 'sealed_export.json'):\n"
                "    (stage / fn).unlink(missing_ok=True)\n"
                "os.sync()\n"
                "acq_doc = json.loads(acq_b.decode('utf-8'))\n"
                "print(json.dumps({"
                "'rt_manifest_sha256': hashlib.sha256(raw_rm).hexdigest(), "
                "'wild_acquisition_sha256': hashlib.sha256(acq_b).hexdigest(), "
                "'entry_count': int(acq_doc['entry_count']), "
                "'wild_shas': [e['sha256'] for e in acq_doc['entries']]"
                "}, separators=(',', ':')))\n"
            )
            b64_up = base64.b64encode(update_py.encode("utf-8")).decode("ascii")
            p_up = subprocess.run(
                [
                    *ssh_base,
                    f"sudo -n /usr/bin/python3 -Es -c \"import base64;exec(base64.b64decode('{b64_up}').decode('utf-8'))\"",
                ],
                input=updated_script_bytes,
                capture_output=True,
                timeout=90,
            )
            if p_up.returncode != 0:
                raise RuntimeError(f"resume_update_failed:{p_up.stderr.decode('utf-8', 'replace')}")
            up_doc = json.loads(p_up.stdout.decode("utf-8", errors="strict"))
            rt_manifest_sha = str(up_doc["rt_manifest_sha256"])
            acq_sha = str(up_doc["wild_acquisition_sha256"])
            acq_count = int(up_doc["entry_count"])
            staged_shas = set(up_doc["wild_shas"])
            if acq_count != 1600 or staged_shas != locked_wild_shas:
                raise RuntimeError(
                    f"staged_wild_corpus_mismatch:count={acq_count},matched={len(staged_shas & locked_wild_shas)}/1600"
                )
            print(f"  Verified staged wild corpus: {acq_count}/1600 exact locked SHA-256s ({acq_sha[:12]})", flush=True)

            # Pre-arm 2-sample guest smoke check as remnux user before cold-booting air-gapped
            smoke_py = (
                "import json, os, pathlib, subprocess, sys\n"
                f"stage = pathlib.Path({guest_stage_s!r})\n"
                "sys.path[:0] = [str(stage/'runtime_root/src'), str(stage/'runtime_root/production'), "
                "str(stage/'runtime_root/scripts/lab'), str(stage/'runtime_root'), str(stage/'pydeps')]\n"
                "from verify_v4_1_live_3127_publisher_pdfs import GUEST_CORPUS_DIR, load_and_verify_corpus_manifest, open_dir_nofollow, read_regular_at_nofollow\n"
                "bfd = open_dir_nofollow(GUEST_CORPUS_DIR)\n"
                "try:\n"
                "    b_ents = load_and_verify_corpus_manifest(bfd)\n"
                "finally:\n"
                "    os.close(bfd)\n"
                "assert len(b_ents) == 3127, f'benign_len={len(b_ents)}'\n"
                "wfd = open_dir_nofollow(stage / 'corpus')\n"
                "try:\n"
                "    w_doc = json.loads(read_regular_at_nofollow(wfd, 'acquisition.json', max_bytes=16*1024*1024, require_root_owner=True))\n"
                "finally:\n"
                "    os.close(wfd)\n"
                "assert len(w_doc['entries']) == 1600\n"
                "b0 = {'id': b_ents[0]['id'], 'corpus': 'benign_3127', 'source': b_ents[0]['source'], 'cohort_tag': 'external_benign_publisher', 'first_seen_utc': '', 'sha256': b_ents[0]['sha256'], 'bytes': int(b_ents[0]['bytes'])}\n"
                "w0r = w_doc['entries'][0]\n"
                "w0 = {'id': w0r['id'], 'corpus': 'wild_2020_2026', 'source': w0r.get('source') or 'malwarebazaar', 'cohort_tag': w0r.get('cohort_tag') or '', 'first_seen_utc': w0r.get('first_seen_utc') or '', 'sha256': w0r['sha256'], 'bytes': int(w0r['bytes'])}\n"
                f"env = {{'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'HOME': '/tmp', 'PYTHONNOUSERSITE': '1', 'MALPDF_LAB_ISOLATED': '1', 'PYTHONPATH': '{guest_stage_s}/runtime_root/src:{guest_stage_s}/runtime_root/production:{guest_stage_s}/runtime_root/scripts/lab:{guest_stage_s}/runtime_root:{guest_stage_s}/pydeps', 'OMP_NUM_THREADS': '1'}}\n"
                f"p = subprocess.Popen(['{GUEST_PYTHON.as_posix()}', '-s', '-B', '{guest_stage_s}/runtime_root/{SCRIPT_REL}', 'worker', '--stage-root', '{guest_stage_s}', '--worker-gen', '1'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, text=True)\n"
                "rdy = json.loads(p.stdout.readline())\n"
                "assert rdy.get('kind') == 'ready' and rdy.get('ocr_available') is True, rdy\n"
                "outs = []\n"
                "for i, ent in enumerate((b0, w0)):\n"
                "    p.stdin.write(json.dumps({'cmd': 'scan', 'index': i, 'entry': ent}) + '\\n'); p.stdin.flush()\n"
                "    res = json.loads(p.stdout.readline())\n"
                "    assert res.get('kind') == 'result' and res['row']['status'] == 'ok', res\n"
                "    outs.append((res['row']['corpus'], res['row']['ort_verdict'], res['row']['tier2_gate_escalated']))\n"
                "p.stdin.write(json.dumps({'cmd': 'quit'}) + '\\n'); p.stdin.flush()\n"
                "p.wait(timeout=15)\n"
                "print('RESUME_SMOKE_OK', outs)\n"
            )
            b64_sm = base64.b64encode(smoke_py.encode("utf-8")).decode("ascii")
            p_sm = subprocess.run(
                [
                    *ssh_base,
                    f"{GUEST_PYTHON.as_posix()} -s -B -c \"import base64;exec(base64.b64decode('{b64_sm}').decode('utf-8'))\"",
                ],
                capture_output=True,
                timeout=120,
            )
            sm_out = p_sm.stdout.decode("utf-8", "replace").strip()
            sm_err = p_sm.stderr.decode("utf-8", "replace").strip()
            if p_sm.returncode != 0 or "RESUME_SMOKE_OK" not in sm_out:
                poweroff_guest_cleanly()
                raise RuntimeError(f"resume_pre_arm_smoke_failed:{sm_out} {sm_err}")
            print(f"  Pre-arm 2-sample worker smoke check: {sm_out}", flush=True)

            job_spec = dict(cycle_state["job"])
            job_spec["runtime_manifest_sha256"] = rt_manifest_sha
            job_id = sha256_bytes(canonical_json_bytes(job_spec))
            cycle_id = uuid.uuid4().hex
            ticket_json = json.dumps(
                {
                    "job_id": job_id,
                    "cycle_id": cycle_id,
                    "runtime_manifest_sha256": rt_manifest_sha,
                    "acquisition_sha256": acq_sha,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            guest_ticket_s = GUEST_TICKET_PATH.as_posix()
            guest_unit_s = GUEST_UNIT_PATH.as_posix()
            guest_wants_s = GUEST_WANTS_LINK.as_posix()
            unit_text = (
                "[Unit]\n"
                "Description=MalPDF Two-Class Air-Gapped Tier-2 Visual OCR Extraction\n"
                "DefaultDependencies=no\n"
                "After=multi-user.target systemd-user-sessions.service\n"
                "Before=shutdown.target\n"
                "Conflicts=shutdown.target\n"
                f"ConditionPathExists={guest_ticket_s}\n\n"
                "[Service]\n"
                "Type=oneshot\n"
                f"ExecStart=/usr/bin/python3 -Es -B {guest_stage_s}/runtime_root/{SCRIPT_REL} boot-coordinator --stage-root {guest_stage_s}\n"
                "StandardInput=null\n"
                "StandardOutput=journal\n"
                "StandardError=journal\n"
                "TimeoutStartSec=infinity\n\n"
                "[Install]\n"
                "WantedBy=multi-user.target\n"
            )
            arm_py = (
                "import os, pathlib, subprocess\n"
                "etc_m = pathlib.Path('/etc/malpdf'); etc_m.mkdir(mode=0o755, exist_ok=True)\n"
                f"t = pathlib.Path({guest_ticket_s!r}); t.write_bytes(({ticket_json!r} + '\\n').encode('utf-8'))\n"
                "os.chown(t, 0, 0); os.chmod(t, 0o600)\n"
                f"u = pathlib.Path({guest_unit_s!r}); u.write_bytes({unit_text!r}.encode('utf-8'))\n"
                "os.chown(u, 0, 0); os.chmod(u, 0o644)\n"
                f"w = pathlib.Path({guest_wants_s!r}); w.unlink(missing_ok=True); w.symlink_to(u)\n"
                "subprocess.run(['/usr/bin/systemctl', 'daemon-reload'], check=True)\n"
                "os.sync()\n"
            )
            b64_arm = base64.b64encode(arm_py.encode("utf-8")).decode("ascii")
            p_arm = subprocess.run(
                [
                    *ssh_base,
                    f"sudo -n /usr/bin/python3 -Es -c \"import base64;exec(base64.b64decode('{b64_arm}').decode('utf-8'))\"",
                ],
                capture_output=True,
                timeout=60,
            )
            if p_arm.returncode != 0:
                raise RuntimeError(f"arm_oneshot_failed:{p_arm.stderr.decode('utf-8', 'replace')}")

            poweroff_guest_cleanly()
            save_state(
                "STAGED_ARMED",
                job=job_spec,
                job_id=job_id,
                cycle_id=cycle_id,
                pre_stage_firewall=fw_pre["mode"],
                wild_entry_count=acq_count,
                wild_acquisition_sha256=acq_sha,
            )

            log_raw_before = log_path.read_bytes() if log_path.is_file() else b""
            pre_log_size = len(log_raw_before)
            pre_log_sha = sha256_bytes(log_raw_before) if log_raw_before else None
            write_atomic_bytes(vmx_path, lac.rewrite_vmx_network(vmx_path.read_bytes(), mode="offline"), mode=0o600)
            lac.verify_vmx_offline_config(vmx_path.read_bytes())

            boot_not_before = datetime.now(timezone.utc)
            save_state(
                "OFFLINE_BOOT_INTENT",
                pre_boot_log_size=pre_log_size,
                pre_boot_log_sha256=pre_log_sha,
                boot_not_before_utc=boot_not_before.isoformat(),
            )
            print(
                f"[2/5] Cold-booting Lab.vmx 100% air-gapped to extract visual/OCR on 3,127 benign + {acq_count} wild PDFs...",
                flush=True,
            )
            run_vmrun("start", str(vmx_path), "nogui", timeout=180)
            time.sleep(8)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(2.0)
                if s.connect_ex(("192.168.217.10", 22)) == 0:
                    raise RuntimeError("airgap_breach_tcp22_reachable")

            deadline_off = time.monotonic() + HOST_OFFLINE_WAIT_SEC
            t0 = time.monotonic()
            last_print = 0.0
            while time.monotonic() < deadline_off:
                if "Total running VMs: 0" in run_vmrun("list"):
                    break
                el = time.monotonic() - t0
                if el - last_print >= 60.0:
                    print(
                        f"  ... air-gapped two-class visual/OCR extraction in progress ({el:.0f}s elapsed)...",
                        flush=True,
                    )
                    last_print = el
                time.sleep(5)
            else:
                raise RuntimeError("airgap_guest_poweroff_timeout")
            check_no_lck()
            boot_not_after = datetime.now(timezone.utc)

            print("[3/5] Verifying C:\\VirtualMachine\\Lab\\vmware.log hypervisor air-gap proof...", flush=True)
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

            write_atomic_bytes(vmx_path, lac.rewrite_vmx_network(vmx_path.read_bytes(), mode="host-only"), mode=0o600)
            lac.baseline_hostonly(vmx_path.read_bytes())
            save_state("HOSTONLY_RECONNECT_INTENT")

            print("[4/5] Booting host-only (NAT disconnected) to export sanitized visual/OCR JSON...", flush=True)
            run_vmrun("start", str(vmx_path), "nogui", timeout=180)
            fw_post = wait_ssh_firewall()
            exp_cmd = (
                f"sudo -n /usr/bin/python3 -Es -B {guest_stage_s}/runtime_root/{SCRIPT_REL} "
                f"export-sealed --stage-root {guest_stage_s} --job-id {job_id} --cycle-id {cycle_id}"
            )
            p_exp = subprocess.run([*ssh_base, exp_cmd], capture_output=True, timeout=300)
            poweroff_guest_cleanly()
            if p_exp.returncode != 0:
                raise RuntimeError(f"export_sealed_failed:{p_exp.stderr.decode('utf-8', 'replace')}")
            raw_env = gzip.decompress(p_exp.stdout)
            if len(raw_env) > EXPORT_MAX_BYTES + 262144 or text_failure(raw_env, "reports/envelope.json") is not None:
                raise RuntimeError("exported_envelope_failed_contract")
            env_doc = json.loads(raw_env.decode("utf-8", errors="strict"))
            rec = env_doc["receipt"]
            if rec.get("status") != "completed" or env_doc.get("export") is None:
                raise RuntimeError(f"guest_extraction_did_not_complete:{rec}")

            commit_sha = subprocess.check_output(["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"], text=True).strip()[
                :12
            ]
            ts_tag = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
            out_dir = REPO_ROOT / OUT_BASE_REL / f"run_{ts_tag}_{commit_sha}"
            out_dir.mkdir(parents=True, exist_ok=True)

            exp_json_bytes = (
                json.dumps(env_doc["export"], ensure_ascii=False, separators=(",", ":"), allow_nan=False) + "\n"
            ).encode("utf-8")
            if text_failure(exp_json_bytes, "reports/sealed_tier2_visual_ocr_4727.json") is not None:
                raise RuntimeError("uncompressed_export_failed_text_contract")
            gz_bytes = gzip.compress(exp_json_bytes, compresslevel=6)
            write_atomic_bytes(out_dir / "sealed_tier2_visual_ocr_4727.json.gz", gz_bytes, mode=0o644)
            write_atomic_bytes(
                out_dir / "oneshot_receipt.json",
                (json.dumps(rec, indent=2, sort_keys=True) + "\n").encode("utf-8"),
                mode=0o644,
            )
            meta_doc = {
                "job_id": job_id,
                "cycle_id": cycle_id,
                "snapshot_name": snap_name,
                "resumed_from_staged_corpus": True,
                "offline_vmware_log_sha256": vmw_proof,
                "post_export_firewall_mode": fw_post["mode"],
                "windows_original_pdf_count": 0,
                "benign_acquisition_sha256": BENIGN_ACQUISITION_SHA256,
                "wild_acquisition_sha256": acq_sha,
                "export_uncompressed_sha256": sha256_bytes(exp_json_bytes),
                "export_gz_sha256": sha256_bytes(gz_bytes),
                "corpus_counts": rec.get("corpus_counts"),
                "ocr_performed_counts": rec.get("ocr_performed_counts"),
                "tier2_gate_escalated_counts": rec.get("tier2_gate_escalated_counts"),
                "elapsed_sec": rec.get("elapsed_sec"),
            }
            write_atomic_bytes(
                out_dir / "extraction_provenance.json",
                (json.dumps(meta_doc, indent=2, sort_keys=True) + "\n").encode("utf-8"),
                mode=0o644,
            )

            art_shas = {fp.name: sha256_bytes(fp.read_bytes()) for fp in sorted(out_dir.iterdir()) if fp.is_file()}
            cycle_state.pop("failure_reason", None)
            save_state("SAVE_VERIFIED", artifact_sha256s=art_shas, out_dir=out_dir.relative_to(REPO_ROOT).as_posix())

            print(
                f"[5/5] Verified saved visual/OCR export in {out_dir}; reverting Lab.vmx to {snap_name} and pruning snapshot...",
                flush=True,
            )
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
            print(f"DONE: {out_dir}", flush=True)
            return out_dir
        except Exception as exc:
            if cycle_state.get("stage") != "REVERTED":
                save_state(lac.BLOCKED, failure_reason=str(exc))
            raise


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Two-class air-gapped Visual/OCR extraction for Tier-2 9Router triage."
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_rx = sub.add_parser("receive-shard")
    p_rx.add_argument("--stage-root", type=Path, required=True)

    p_fin = sub.add_parser("finalize-intake")
    p_fin.add_argument("--stage-root", type=Path, required=True)

    p_w = sub.add_parser("worker")
    p_w.add_argument("--stage-root", type=Path, required=True)
    p_w.add_argument("--worker-gen", type=int, required=True)

    p_s = sub.add_parser("supervisor")
    p_s.add_argument("--stage-root", type=Path, required=True)
    p_s.add_argument("--out-dir", type=Path, required=True)
    p_s.add_argument("--workers", type=int, default=4)

    p_b = sub.add_parser("boot-coordinator")
    p_b.add_argument("--stage-root", type=Path, required=True)

    p_e = sub.add_parser("export-sealed")
    p_e.add_argument("--stage-root", type=Path, required=True)
    p_e.add_argument("--job-id", type=str, required=True)
    p_e.add_argument("--cycle-id", type=str, required=True)

    p_h = sub.add_parser("run-host-cycle")
    p_h.add_argument("--catalog-cache", type=Path, default=DEFAULT_CATALOG_CACHE)
    p_h.add_argument("--ocr-wheels-dir", type=Path, default=DEFAULT_OCR_WHEELS_DIR)

    sub.add_parser("resume-staged-cycle")

    args = parser.parse_args()
    if args.cmd == "receive-shard":
        return run_receive_shard(args.stage_root)
    if args.cmd == "finalize-intake":
        return run_finalize_intake(args.stage_root)
    if args.cmd == "worker":
        return run_worker_loop(args.stage_root, args.worker_gen)
    if args.cmd == "supervisor":
        return run_supervisor(args.stage_root, args.out_dir, num_workers=args.workers)
    if args.cmd == "boot-coordinator":
        return run_boot_coordinator(args.stage_root)
    if args.cmd == "export-sealed":
        return run_export_sealed(args.stage_root, args.job_id, args.cycle_id)
    if args.cmd == "run-host-cycle":
        run_host_cycle(catalog_cache=args.catalog_cache, ocr_wheels_dir=args.ocr_wheels_dir)
        return 0
    if args.cmd == "resume-staged-cycle":
        run_resume_staged_cycle()
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
