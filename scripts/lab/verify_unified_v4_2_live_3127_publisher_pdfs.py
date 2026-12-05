"""Air-gapped end-to-end Unified MalPDFScannerEngine (PDF-TransGraph v4.2, zero policy_fusion) scan of 3,127 Publisher PDFs."""

from __future__ import annotations

import argparse
import base64
from collections import Counter
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import re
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
for _cand in (REPO_ROOT / "src", REPO_ROOT / "scripts" / "lab", REPO_ROOT):
    if _cand.is_dir() and str(_cand) not in sys.path:
        sys.path.insert(0, str(_cand))

from lab_contract import text_failure  # noqa: E402
from verify_v4_1_live_3127_publisher_pdfs import (  # noqa: E402
    ACQUISITION_SHA256,
    EXPECTED_SOURCE_COUNTS,
    EXPECTED_TOTAL_BYTES,
    EXPECTED_TOTAL_ENTRIES,
    EXPORT_MAX_BYTES,
    GUEST_CORPUS_DIR,
    GUEST_PYTHON,
    GUEST_TICKET_PATH,
    GUEST_UNIT_PATH,
    GUEST_WANTS_LINK,
    MAX_SINGLE_PDF_BYTES,
    PINNED_COMPARISON_SHAS,
    _fallback_row,
    _verify_airgapped_guest_network,
    canonical_json_bytes,
    load_and_verify_corpus_manifest,
    open_dir_nofollow,
    read_regular_at_nofollow,
    run_export_sealed,
    sha256_bytes,
    validate_scan_row,
    write_atomic_bytes,
)

JOB_KIND = "pdf-v4-2-unified-live-scanner-publisher-bulk-3127"
GUEST_STAGE_ROOT = Path("/var/lib/malpdf-v42-live3127")
PRIOR_V41_RUN_REL = "reports/experiments/transgraph_v4_1/run_20261201T142056641450Z_6ec88c0624b8"


def _latest_v42_run() -> Path:
    ptr = REPO_ROOT / "data/processed/pooled_bulk/offline_provenance/current_transgraph_v4_2_run.txt"
    if ptr.is_file():
        return (REPO_ROOT / ptr.read_text(encoding="utf-8").strip()).resolve()
    runs = sorted((REPO_ROOT / "reports/experiments/transgraph_v4_2").glob("run_*"))
    if not runs:
        raise FileNotFoundError("no_transgraph_v4_2_run_found")
    return runs[-1].resolve()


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
        str(rt_root / "scripts/lab"),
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

    stage_fd = open_dir_nofollow(stage_root)
    try:
        raw_rt = read_regular_at_nofollow(stage_fd, "runtime_manifest.json", max_bytes=2 * 1024 * 1024)
    finally:
        os.close(stage_fd)
    rt_files = json.loads(raw_rt.decode("utf-8", errors="strict"))["files"]

    weights_p = stage_root / "bundle/v4_2_seed42.npz"
    contract_p = stage_root / "bundle/transgraph_v4_2_contract.json"
    bundle_dir = stage_root / "bundle"
    scanner = MalPDFScannerEngine(
        model_path=weights_p,
        device="cpu",
        v4_contract_path=contract_p,
        conformal_dir=bundle_dir,
    )
    if not scanner.uses_unified_semantic_v4:
        raise RuntimeError("worker_scanner_not_unified_v4_2")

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
        "bundle/v4_2_seed42.npz": scanner.model_sha256,
        "bundle/transgraph_v4_2_contract.json": scanner.contract_sha256,
        "bundle/conformal_calibration_v4.json": scanner.conformal_sha256,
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
    expected_pinned = {k: rt_files[k] for k in observed}
    if observed != expected_pinned:
        raise RuntimeError("worker_observed_artifact_sha256_mismatch")
    if (
        not scanner.uri_head.model_loaded
        or scanner.uri_head.backend != "numpy"
        or not scanner.taxonomy.ml_weights_loaded
        or not scanner.taxonomy.is_v4
        or scanner.taxonomy.classification_source_name != "multilabel_neural_model_v4"
    ):
        raise RuntimeError(f"worker_auxiliary_models_degraded:{scanner.uri_head.backend}")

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
                enf = ((rep.get("forensic_dossier") or {}).get("semantic_verdict_enforcement")) or {}
                raw_reasons = enf.get("reasons") if isinstance(enf, dict) else None
                pt_reasons = [
                    re.sub(r"[^A-Za-z0-9_./:-]", "_", str(item))[:64]
                    for item in (raw_reasons or [])[:24]
                    if str(item).strip()
                ]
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
                    row = _fallback_row(entry, "scan_abstained", True, True)
                    row["scan_completed"] = True
            except Exception:
                row = _fallback_row(entry, "scan_error", True, True)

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
    recycle_limit = 80
    observed_worker_identity: dict[str, Any] | None = None

    sel = selectors.DefaultSelector()
    workers: dict[int, dict[str, Any]] = {}
    last_worker_err = ""
    script_path = stage_root / "runtime_root/scripts/lab/verify_unified_v4_2_live_3127_publisher_pdfs.py"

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
            "PYTHONPATH": f"{stage_root}/runtime_root/src:{stage_root}/runtime_root/scripts/lab:{stage_root}/runtime_root",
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
            if time.monotonic() > job_deadline:
                raise RuntimeError("whole_job_deadline_exceeded")
            for key, _ in sel.select(timeout=0.25):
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
                    if unexpected_restarts > 64:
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
                        w["bytes_verified"] = bool(msg.get("bytes_verified"))
                        w["scan_invoked"] = True
                    elif mkind == "result":
                        idx = int(msg["index"])
                        row = msg["row"]
                        validate_scan_row(row, entries[idx])
                        results[idx] = row
                        w["assigned_idx"] = None
                        w["done_count"] += 1
                        assign_next(w)
                        if wgen not in workers:
                            break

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
                    if unexpected_restarts > 64:
                        raise RuntimeError(f"max_worker_restarts_exceeded:{last_worker_err}")
                    if next_idx < n_total and len(workers) < num_workers:
                        spawn_worker()
            while next_idx < n_total and len(workers) < num_workers:
                spawn_worker()
    finally:
        for wgen in list(workers.keys()):
            kill_worker(wgen)
        sel.close()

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


def run_boot_coordinator(stage_root: Path) -> int:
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
            job_id = ticket["job_id"]
            cycle_id = ticket["cycle_id"]
            expected_rt_sha = ticket["runtime_manifest_sha256"]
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

            unit_name = f"malpdf-v42-scan-{cycle_id[:8]}"
            script_path = stage_root / "runtime_root/scripts/lab/verify_unified_v4_2_live_3127_publisher_pdfs.py"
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
            if proc.returncode != 0:
                tail_err = re.sub(r"[^A-Za-z0-9_.:-]", "_", (proc.stderr or proc.stdout or "")[-64:])
                raise ValueError(f"scan_supervisor_failed:{proc.returncode}:{tail_err[:44]}")

            out_fd = open_dir_nofollow(work_out)
            try:
                raw_scan = read_regular_at_nofollow(out_fd, "scan_rows.json", max_bytes=EXPORT_MAX_BYTES)
            finally:
                os.close(out_fd)
            if text_failure(raw_scan, "reports/scan_rows.json") is not None:
                raise ValueError("scan_output_failed_text_contract")
            scan_doc = json.loads(raw_scan.decode("utf-8", errors="strict"))
            rows = scan_doc["rows"]
            if len(rows) != EXPECTED_TOTAL_ENTRIES:
                raise ValueError("scan_output_row_count_mismatch")

            sealed_path = stage_root / "sealed_export.json"
            write_atomic_bytes(sealed_path, raw_scan, mode=0o600)
            os.chown(sealed_path, 0, 0)
            receipt.update(
                {
                    "status": "completed",
                    "reason": None,
                    "result_sha256": sha256_bytes(raw_scan),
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


def run_host_cycle(run_dir: Path, *, out_subdir: str = "live_publisher_bulk_3127_unified_v4_2") -> dict[str, Any]:
    import lab_auto_cycle as lac

    resolved_run = run_dir.resolve()
    bundle_dir = resolved_run / "bundle"
    weights_npz = bundle_dir / "v4_2_seed42.npz"
    contract_p = bundle_dir / "transgraph_v4_2_contract.json"
    conf_p = bundle_dir / "conformal_calibration_v4.json"
    for req_p in (weights_npz, contract_p, conf_p):
        if not req_p.is_file():
            raise FileNotFoundError(f"missing_v4_2_bundle_file:{req_p}")

    prior_v41_dir = REPO_ROOT / PRIOR_V41_RUN_REL
    prior_policy_exp_p = prior_v41_dir / "live_publisher_bulk_3127_policy_v4_2/sealed_export_3127.json"
    baseline_385_exp_p = prior_v41_dir / "live_publisher_bulk_3127/sealed_export_3127.json"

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

    stage_files: dict[str, bytes] = {
        "bundle/v4_2_seed42.npz": weights_npz.read_bytes(),
        "bundle/transgraph_v4_2_contract.json": contract_p.read_bytes().replace(b"\r\n", b"\n"),
        "bundle/conformal_calibration_v4.json": conf_p.read_bytes().replace(b"\r\n", b"\n"),
        "runtime_root/artifacts/models/uri_lexical_head_v4/uri_lexical_head_v4.npz": (
            REPO_ROOT / "artifacts/models/uri_lexical_head_v4/uri_lexical_head_v4.npz"
        ).read_bytes(),
        "runtime_root/artifacts/models/multilabel_threat_v4/multilabel_threat_net_v4_seed42.npz": (
            REPO_ROOT / "artifacts/models/multilabel_threat_v4/multilabel_threat_net_v4_seed42.npz"
        ).read_bytes(),
        "runtime_root/scripts/lab/verify_unified_v4_2_live_3127_publisher_pdfs.py": Path(__file__)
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
        print(f"[1/6] Taking Tier-1 VMware snapshot {snap_name}...", flush=True)
        run_vmrun("snapshot", str(vmx_path), snap_name, timeout=240)
        save_state("SNAPSHOTTED")

        try:
            print("[2/6] Booting Lab.vmx in host-only (phase2_locked) to stage unified bundle...", flush=True)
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
                "Description=MalPDF Unified v4.2 Air-Gapped Publisher Bulk 3127 Live Scanner\n"
                "DefaultDependencies=no\n"
                "After=multi-user.target systemd-user-sessions.service\n"
                "Before=shutdown.target\n"
                "Conflicts=shutdown.target\n"
                f"ConditionPathExists={guest_ticket_s}\n\n"
                "[Service]\n"
                "Type=oneshot\n"
                f"ExecStart=/usr/bin/python3 -Es -B {guest_stage_s}/runtime_root/scripts/lab/verify_unified_v4_2_live_3127_publisher_pdfs.py boot-coordinator --stage-root {guest_stage_s}\n"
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
            print("[3/6] Cold-booting Lab.vmx 100% air-gapped (all ethernet*.startConnected = FALSE)...", flush=True)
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
                    print(f"  ... air-gapped unified scan in progress ({elapsed_s:.0f}s elapsed)...", flush=True)
                    last_print = elapsed_s
                time.sleep(5)
            else:
                raise RuntimeError("airgap_guest_poweroff_timeout")
            check_no_lck()
            boot_not_after = datetime.now(timezone.utc)

            print("[4/6] Verifying C:\\VirtualMachine\\Lab\\vmware.log hypervisor air-gap proof...", flush=True)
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

            hostonly_vmx = lac.rewrite_vmx_network(vmx_path.read_bytes(), mode="host-only")
            write_atomic_bytes(vmx_path, hostonly_vmx, mode=0o600)
            lac.baseline_hostonly(vmx_path.read_bytes())
            save_state("HOSTONLY_RECONNECT_INTENT")

            print("[5/6] Booting host-only (NAT disconnected) to export sealed receipt & 3,127-row JSON...", flush=True)
            run_vmrun("start", str(vmx_path), "nogui", timeout=180)
            fw_post = wait_ssh_firewall()
            exp_cmd = (
                f"sudo -n /usr/bin/python3 -Es -B {guest_stage_s}/runtime_root/scripts/lab/verify_unified_v4_2_live_3127_publisher_pdfs.py "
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
            comb_by_id = {
                x["id"]: x
                for x in json.loads(comb_p.read_text(encoding="utf-8"))
                if x.get("cohort") == "publisher_bulk_3127"
            }
            prior_policy_rows = json.loads(prior_policy_exp_p.read_text(encoding="utf-8"))["rows"]
            prior_policy_by_id = {x["id"]: x for x in prior_policy_rows}
            base_385_rows = json.loads(baseline_385_exp_p.read_text(encoding="utf-8"))["rows"]
            base_385_by_id = {x["id"]: x for x in base_385_rows}

            contract = json.loads(contract_p.read_text(encoding="utf-8"))
            thr_op = float(contract["decision_threshold"])
            thr_05 = 0.019031265721998456

            scored_rows = [r for r in rows if r["prediction_available"]]
            selected_scored = [r for r in scored_rows if comb_by_id[r["id"]]["disposition"] == "selected"]
            live_fps_all = [r for r in scored_rows if r["verdict"] == "MALICIOUS"]
            policy_override_rows = [
                r
                for r in scored_rows
                if r["score_source"] != "neural_calibrated"
                or r["raw_model_probability"] != r["malware_probability"]
                or r["policy_reject_for_cdr"] != r["reject_for_cdr"]
            ]
            by_source = {}
            for src in sorted(EXPECTED_SOURCE_COUNTS):
                s_sc = [r for r in scored_rows if r["source"] == src]
                s_sel = [r for r in selected_scored if r["source"] == src]
                by_source[src] = {
                    "planned": EXPECTED_SOURCE_COUNTS[src],
                    "scored": len(s_sc),
                    "baseline_385_fp": sum(1 for r in s_sc if base_385_by_id[r["id"]]["verdict"] == "MALICIOUS"),
                    "prior_policy_v4_2_fp": sum(
                        1 for r in s_sc if prior_policy_by_id[r["id"]]["verdict"] == "MALICIOUS"
                    ),
                    "unified_neural_v4_2_fp": sum(1 for r in s_sc if r["verdict"] == "MALICIOUS"),
                    "tlsh_selected_scored": len(s_sel),
                    "unified_tlsh_selected_fp": sum(1 for r in s_sel if r["verdict"] == "MALICIOUS"),
                    "certified_malicious_count": sum(1 for r in s_sc if r["conformal_state"] == "CERTIFIED_MALICIOUS"),
                }

            verdict_conformal_contradictions = [
                r
                for r in scored_rows
                if (r["verdict"] == "MALICIOUS" and r["conformal_state"] == "CERTIFIED_BENIGN")
                or (r["verdict"] == "BENIGN" and r["conformal_state"] == "CERTIFIED_MALICIOUS")
            ]
            cert_benign_count = sum(1 for r in scored_rows if r["conformal_state"] == "CERTIFIED_BENIGN")
            cert_mal_count = sum(1 for r in scored_rows if r["conformal_state"] == "CERTIFIED_MALICIOUS")
            acceptance_gates = {
                "all_3127_live_scored": len(scored_rows) == EXPECTED_TOTAL_ENTRIES,
                "zero_policy_fusion_overrides": len(policy_override_rows) == 0,
                "zero_verdict_conformal_contradictions": len(verdict_conformal_contradictions) == 0,
                "conformal_benign_coverage_ge_99pct": (cert_benign_count / max(1, len(scored_rows))) >= 0.99,
                "conformal_false_malicious_le_alpha_1pct": (cert_mal_count / max(1, len(scored_rows))) <= 0.01,
                "unified_fp_strictly_better_than_prior_25": len(live_fps_all) < 25,
            }
            all_gates_passed = all(acceptance_gates.values())

            summary = {
                "schema_version": 3,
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
                    "status_counts": export_doc["status_counts"],
                    "elapsed_ms": export_doc["elapsed_ms"],
                    "unexpected_worker_restarts": export_doc["unexpected_worker_restarts"],
                },
                "all_3127_population": {
                    "denominator_scored": len(scored_rows),
                    "live_scanner_verdict_malicious_fp": len(live_fps_all),
                    "live_neural_raw_op_fp": sum(1 for r in scored_rows if float(r["raw_model_probability"]) >= thr_op),
                    "live_neural_raw_val05_fp": sum(
                        1 for r in scored_rows if float(r["raw_model_probability"]) >= thr_05
                    ),
                    "policy_override_count": len(policy_override_rows),
                    "score_source_counts": dict(sorted(Counter(r["score_source"] for r in scored_rows).items())),
                    "conformal_state_counts": dict(sorted(Counter(r["conformal_state"] for r in scored_rows).items())),
                    "reject_for_cdr_count": sum(1 for r in scored_rows if r["reject_for_cdr"]),
                },
                "tlsh_selected_1229_population": {
                    "denominator_scored": len(selected_scored),
                    "live_scanner_verdict_malicious_fp": sum(1 for r in selected_scored if r["verdict"] == "MALICIOUS"),
                    "conformal_state_counts": dict(
                        sorted(Counter(r["conformal_state"] for r in selected_scored).items())
                    ),
                },
                "by_source": by_source,
                "live_verdict_fp_details": live_fps_all,
            }

            out_dir = resolved_run / out_subdir
            out_dir.mkdir(parents=True, exist_ok=True)
            rec_b = (json.dumps(rec, indent=2, sort_keys=True) + "\n").encode("utf-8")
            exp_b = (json.dumps(export_doc, indent=2) + "\n").encode("utf-8")
            write_atomic_bytes(out_dir / "oneshot_receipt.json", rec_b, mode=0o644)
            write_atomic_bytes(out_dir / "sealed_export_3127.json", exp_b, mode=0o644)
            meth = {
                "schema_version": 1,
                "job_spec": job_spec,
                "job_id": job_id,
                "cycle_id": cycle_id,
                "snapshot_name": snap_name,
                "offline_vmware_log_sha256": vmw_proof,
                "pinned_comparison_shas": PINNED_COMPARISON_SHAS,
                "saved_artifact_sha256s": {
                    "oneshot_receipt.json": sha256_bytes(rec_b),
                    "sealed_export_3127.json": sha256_bytes(exp_b),
                },
            }
            meth_b = (json.dumps(meth, indent=2, sort_keys=True) + "\n").encode("utf-8")
            write_atomic_bytes(out_dir / "locked_methodology.json", meth_b, mode=0o644)
            meth_sha = sha256_bytes((out_dir / "locked_methodology.json").read_bytes())
            assert meth_sha == sha256_bytes(meth_b)
            summary["locked_methodology_sha256"] = meth_sha
            sum_b = (json.dumps(summary, indent=2) + "\n").encode("utf-8")
            write_atomic_bytes(out_dir / "metrics.json", sum_b, mode=0o644)
            art_shas = {
                "oneshot_receipt.json": sha256_bytes((out_dir / "oneshot_receipt.json").read_bytes()),
                "sealed_export_3127.json": sha256_bytes((out_dir / "sealed_export_3127.json").read_bytes()),
                "locked_methodology.json": meth_sha,
                "metrics.json": sha256_bytes((out_dir / "metrics.json").read_bytes()),
            }
            assert art_shas["oneshot_receipt.json"] == sha256_bytes(rec_b)
            assert art_shas["sealed_export_3127.json"] == sha256_bytes(exp_b)
            assert art_shas["metrics.json"] == sha256_bytes(sum_b)
            cycle_state.pop("failure_reason", None)
            save_state("SAVE_VERIFIED", artifact_sha256s=art_shas)

            print(
                f"[6/6] Save verified; reverting Lab.vmx to {snap_name} and pruning temporary snapshot...", flush=True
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
            if not all_gates_passed:
                failed = [k for k, v in acceptance_gates.items() if not v]
                raise RuntimeError(f"acceptance_gates_failed:{failed}")
            return summary
        except Exception as exc:
            if cycle_state.get("stage") != "REVERTED":
                save_state(lac.BLOCKED, failure_reason=str(exc))
            raise


def resummarize_saved_run(
    run_dir: Path, *, out_subdir: str = "live_publisher_bulk_3127_unified_v4_2"
) -> dict[str, Any]:
    import lab_auto_cycle as lac

    resolved_run = run_dir.resolve()
    out_dir = resolved_run / out_subdir
    rec_raw = (out_dir / "oneshot_receipt.json").read_bytes()
    exp_raw = (out_dir / "sealed_export_3127.json").read_bytes()
    old_meth = json.loads((out_dir / "locked_methodology.json").read_text(encoding="utf-8"))
    old_sum = json.loads((out_dir / "metrics.json").read_text(encoding="utf-8"))
    assert old_meth["saved_artifact_sha256s"]["oneshot_receipt.json"] == sha256_bytes(rec_raw)
    assert old_meth["saved_artifact_sha256s"]["sealed_export_3127.json"] == sha256_bytes(exp_raw)

    export_doc = json.loads(exp_raw.decode("utf-8"))
    rows = export_doc["rows"]
    assert len(rows) == EXPECTED_TOTAL_ENTRIES
    scored_rows = [r for r in rows if r["prediction_available"]]
    live_fps_all = [r for r in scored_rows if r["verdict"] == "MALICIOUS"]
    policy_override_rows = [
        r
        for r in scored_rows
        if r["score_source"] != "neural_calibrated"
        or r["raw_model_probability"] != r["malware_probability"]
        or r["policy_reject_for_cdr"] != r["reject_for_cdr"]
    ]
    verdict_conformal_contradictions = [
        r
        for r in scored_rows
        if (r["verdict"] == "MALICIOUS" and r["conformal_state"] == "CERTIFIED_BENIGN")
        or (r["verdict"] == "BENIGN" and r["conformal_state"] == "CERTIFIED_MALICIOUS")
    ]
    cert_benign_count = sum(1 for r in scored_rows if r["conformal_state"] == "CERTIFIED_BENIGN")
    cert_mal_count = sum(1 for r in scored_rows if r["conformal_state"] == "CERTIFIED_MALICIOUS")
    acceptance_gates = {
        "all_3127_live_scored": len(scored_rows) == EXPECTED_TOTAL_ENTRIES,
        "zero_policy_fusion_overrides": len(policy_override_rows) == 0,
        "zero_verdict_conformal_contradictions": len(verdict_conformal_contradictions) == 0,
        "conformal_benign_coverage_ge_99pct": (cert_benign_count / max(1, len(scored_rows))) >= 0.99,
        "conformal_false_malicious_le_alpha_1pct": (cert_mal_count / max(1, len(scored_rows))) <= 0.01,
        "unified_fp_strictly_better_than_prior_25": len(live_fps_all) < 25,
    }
    if not all(acceptance_gates.values()):
        raise RuntimeError(f"acceptance_gates_failed:{acceptance_gates}")

    meth = {
        "schema_version": 1,
        "job_spec": old_meth["job_spec"],
        "job_id": old_meth["job_id"],
        "cycle_id": old_meth["cycle_id"],
        "snapshot_name": old_meth["snapshot_name"],
        "offline_vmware_log_sha256": old_meth["offline_vmware_log_sha256"],
        "pinned_comparison_shas": PINNED_COMPARISON_SHAS,
        "saved_artifact_sha256s": {
            "oneshot_receipt.json": sha256_bytes(rec_raw),
            "sealed_export_3127.json": sha256_bytes(exp_raw),
        },
    }
    meth_b = (json.dumps(meth, indent=2, sort_keys=True) + "\n").encode("utf-8")
    write_atomic_bytes(out_dir / "locked_methodology.json", meth_b, mode=0o644)
    meth_sha = sha256_bytes((out_dir / "locked_methodology.json").read_bytes())

    old_sum["all_acceptance_gates_passed"] = True
    old_sum["acceptance_gates"] = acceptance_gates
    old_sum["locked_methodology_sha256"] = meth_sha
    sum_b = (json.dumps(old_sum, indent=2) + "\n").encode("utf-8")
    write_atomic_bytes(out_dir / "metrics.json", sum_b, mode=0o644)
    sum_sha = sha256_bytes((out_dir / "metrics.json").read_bytes())

    active_path = lac.STATE_ROOT / "active_cycle.json"
    if active_path.is_file():
        act = json.loads(active_path.read_text(encoding="utf-8"))
        if act.get("cycle_id") == old_meth["cycle_id"]:
            act["artifact_sha256s"] = {
                "oneshot_receipt.json": sha256_bytes(rec_raw),
                "sealed_export_3127.json": sha256_bytes(exp_raw),
                "locked_methodology.json": meth_sha,
                "metrics.json": sum_sha,
            }
            write_atomic_bytes(active_path, (json.dumps(act, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    return old_sum


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_host = sub.add_parser("run-host-cycle")
    p_host.add_argument("--run", type=Path, default=None)
    p_host.add_argument("--out-subdir", type=str, default="live_publisher_bulk_3127_unified_v4_2")

    p_resum = sub.add_parser("resummarize")
    p_resum.add_argument("--run", type=Path, default=None)
    p_resum.add_argument("--out-subdir", type=str, default="live_publisher_bulk_3127_unified_v4_2")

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
        run_d = args.run.resolve() if args.run is not None else _latest_v42_run()
        res = run_host_cycle(run_d, out_subdir=args.out_subdir)
        print(json.dumps(res, indent=2))
    elif args.cmd == "resummarize":
        run_d = args.run.resolve() if args.run is not None else _latest_v42_run()
        res = resummarize_saved_run(run_d, out_subdir=args.out_subdir)
        print(
            json.dumps(
                {
                    "all_acceptance_gates_passed": res["all_acceptance_gates_passed"],
                    "acceptance_gates": res["acceptance_gates"],
                    "locked_methodology_sha256": res["locked_methodology_sha256"],
                },
                indent=2,
            )
        )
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
