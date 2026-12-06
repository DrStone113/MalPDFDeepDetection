"""Production Guard CLI, fail-closed CDR runner, EML gateway CLI, and Folder Guard watcher."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from datetime import datetime, timezone
import hashlib
import importlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import time
from typing import Any

from malpdf import __version__
from malpdf.guard_cli.sarif import build_sarif_report, write_sarif_report

EXIT_OK = 0
EXIT_USAGE_OR_IO_ERROR = 2
EXIT_THREAT_DETECTED = 10
EXIT_UNAVAILABLE_OR_LOCKED = 20

GUARD_SUBCOMMANDS = frozenset({"guard-scan", "disarm", "gateway-eml", "watch-dir"})
DEFAULT_QUARANTINE_DIR = Path(tempfile.gettempdir()) / "malpdf_quarantine"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _is_symlink_or_reparse(path: Path) -> bool:
    if path.is_symlink():
        return True
    try:
        info = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(info.st_mode):
        return True
    mount_tag = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", None)
    symlink_tag = getattr(stat, "IO_REPARSE_TAG_SYMLINK", None)
    reparse_tag = getattr(info, "st_reparse_tag", 0)
    return bool(reparse_tag and reparse_tag in {mount_tag, symlink_tag})


def _sanitize_basename(name: str) -> str:
    clean = Path(name).name
    if not clean or clean in {".", ".."} or "\x00" in clean or "/" in clean or "\\" in clean:
        raise ValueError(f"invalid_output_filename: {name!r}")
    return clean


def _safe_child_path(root_resolved: Path, filename: str) -> Path:
    safe_name = _sanitize_basename(filename)
    candidate = (root_resolved / safe_name).resolve(strict=False)
    if not candidate.is_relative_to(root_resolved) or candidate.parent != root_resolved:
        raise ValueError(f"path_traversal_refused: {filename!r}")
    if _is_symlink_or_reparse(candidate):
        raise ValueError(f"symlink_target_refused: {candidate}")
    return candidate


def _unique_safe_child_path(root_resolved: Path, filename: str, sha256: str) -> Path:
    base = _safe_child_path(root_resolved, filename)
    if not base.exists() and not _is_symlink_or_reparse(base):
        return base
    stem = base.stem
    suffix = base.suffix
    short_hash = (sha256 or "dup")[:8]
    candidate = _safe_child_path(root_resolved, f"{stem}_{short_hash}{suffix}")
    counter = 1
    while candidate.exists() or _is_symlink_or_reparse(candidate):
        candidate = _safe_child_path(root_resolved, f"{stem}_{short_hash}_{counter}{suffix}")
        counter += 1
    return candidate


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    if _is_symlink_or_reparse(target):
        raise ValueError(f"symlink_target_refused: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
        tmp_path = None
    finally:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
    if not target.is_file() or target.stat().st_size != len(data):
        raise OSError(f"atomic_write_verification_failed: {target}")


def _redact_secret(text: str, secret: str | None) -> str:
    if secret and secret in text:
        return text.replace(secret, "[redacted]")
    return text


def _find_onnx_runtime_dir() -> Path | None:
    repo_root = Path(__file__).resolve().parents[3]
    candidates = (
        repo_root / "production",
        repo_root,
        Path.cwd() / "production",
        Path.cwd(),
    )
    env_model = os.environ.get("MALPDF_ONNX_MODEL_PATH")
    for directory in candidates:
        engine_file = directory / "onnx_engine.py"
        if not engine_file.is_file():
            continue
        if env_model:
            if Path(env_model).is_file():
                return directory
            continue
        if (directory / "models" / "pdf_transgraph_v4.onnx").is_file():
            return directory
    return None


def load_scanner_engine(backend: str = "auto") -> tuple[Any, str]:
    """Load the ONNX scanner by default (torch-free); lazily load PyTorch only if requested or ONNX unavailable."""
    if backend not in {"auto", "onnx", "pytorch"}:
        raise ValueError(f"unsupported_backend: {backend}")

    if backend in {"auto", "onnx"}:
        ort_available = importlib.util.find_spec("onnxruntime") is not None
        prod_dir = _find_onnx_runtime_dir()
        if ort_available and prod_dir is not None:
            if str(prod_dir) not in sys.path:
                sys.path.insert(0, str(prod_dir))
            try:
                onnx_mod = importlib.import_module("onnx_engine")
                scanner = onnx_mod.ONNXMalPDFScannerEngine()
                if getattr(scanner, "weights_loaded", False) is not True:
                    raise RuntimeError("onnx_weights_not_loaded")
                return scanner, "onnx"
            except Exception as exc:
                if backend == "onnx":
                    raise RuntimeError(f"onnx_backend_unavailable: {exc}") from exc
        elif backend == "onnx":
            raise RuntimeError(
                "onnx_backend_unavailable: onnxruntime or production/models/pdf_transgraph_v4.onnx missing"
            )

    from malpdf.scanner.engine import MalPDFScannerEngine

    scanner = MalPDFScannerEngine(device="cpu")
    return scanner, "pytorch"


def _is_password_locked(scan_res: Any) -> bool:
    dossier = getattr(scan_res, "forensic_dossier", None)
    if not isinstance(dossier, dict):
        return False
    enc = dossier.get("encryption_analysis")
    return bool(isinstance(enc, dict) and enc.get("password_locked"))


def _compact_triggers(dossier: dict[str, Any]) -> list[dict[str, Any]]:
    triggers: list[dict[str, Any]] = []
    for item in dossier.get("trigger_objects") or []:
        if isinstance(item, dict) and item.get("is_threat_trigger"):
            triggers.append(
                {
                    "object_id": item.get("object_id"),
                    "obj_ref_str": item.get("obj_ref_str"),
                    "kind": item.get("kind"),
                    "invoker": item.get("invoker"),
                    "is_threat_trigger": True,
                    "xai_saliency": item.get("xai_saliency"),
                }
            )
    return triggers


def _collect_pdf_targets(
    paths: Sequence[Path],
    *,
    recursive: bool = False,
) -> tuple[list[Path], list[str]]:
    targets: list[Path] = []
    seen_resolved: set[Path] = set()
    skipped_symlinks: list[str] = []

    def _add_file(file_path: Path) -> None:
        if _is_symlink_or_reparse(file_path):
            skipped_symlinks.append(str(file_path))
            return
        resolved = file_path.resolve()
        if resolved not in seen_resolved:
            seen_resolved.add(resolved)
            targets.append(file_path)

    for raw_path in paths:
        if _is_symlink_or_reparse(raw_path):
            skipped_symlinks.append(str(raw_path))
            continue
        if not raw_path.exists():
            raise FileNotFoundError(f"input_path_not_found: {raw_path}")
        if raw_path.is_file():
            _add_file(raw_path)
            continue
        if raw_path.is_dir():
            if recursive:
                for root_str, dir_names, file_names in os.walk(raw_path, followlinks=False):
                    root_path = Path(root_str)
                    kept_dirs: list[str] = []
                    for dname in sorted(dir_names):
                        candidate_dir = root_path / dname
                        if _is_symlink_or_reparse(candidate_dir):
                            skipped_symlinks.append(str(candidate_dir))
                        else:
                            kept_dirs.append(dname)
                    dir_names[:] = kept_dirs
                    for fname in sorted(file_names):
                        candidate = root_path / fname
                        if _is_symlink_or_reparse(candidate):
                            skipped_symlinks.append(str(candidate))
                            continue
                        if candidate.suffix.lower() == ".pdf" and candidate.is_file():
                            _add_file(candidate)
            else:
                for entry in sorted(raw_path.iterdir(), key=lambda p: p.name):
                    if _is_symlink_or_reparse(entry):
                        skipped_symlinks.append(str(entry))
                        continue
                    if entry.is_file() and entry.suffix.lower() == ".pdf":
                        _add_file(entry)
            continue
        raise ValueError(f"unsupported_input_path: {raw_path}")

    return targets, skipped_symlinks


def disarm_and_verify_pdf(
    raw_bytes: bytes,
    file_name: str,
    scanner: Any,
    disarmer: Any,
    *,
    mode: str = "full",
    password: str | None = None,
) -> dict[str, Any]:
    """Run CDR sanitization + mandatory post-CDR neural rescan with strict fail-closed invariants."""
    sha256_before = hashlib.sha256(raw_bytes).hexdigest()
    rescore_fn = (
        (
            lambda candidate: scanner.scan_bytes(
                candidate,
                file_name=f"cf_{file_name}",
                explain=False,
                password=password,
            ).to_dict()
        )
        if mode == "minimal_cut"
        else None
    )

    try:
        clean_bytes, audit = disarmer.sanitize_bytes(
            raw_bytes,
            file_name=file_name,
            password=password,
            mode=mode,
            rescore_fn=rescore_fn,
        )
    except Exception as exc:
        reason = _redact_secret(str(exc), password)
        return {
            "approved": False,
            "reason": reason or type(exc).__name__,
            "sha256_before": sha256_before,
            "size_before": len(raw_bytes),
            "clean_bytes": None,
            "audit": None,
            "post_scan": None,
            "checks": {},
            "failed_checks": ["cdr_sanitize_exception"],
        }

    try:
        post_scan = scanner.scan_bytes(clean_bytes, file_name=f"sanitized_{file_name}", explain=False)
    except Exception as exc:
        reason = _redact_secret(str(exc), password)
        audit.is_sanitized = False
        audit.quarantine_recommended = True
        return {
            "approved": False,
            "reason": f"post_scan_exception: {reason}",
            "sha256_before": sha256_before,
            "size_before": len(raw_bytes),
            "clean_bytes": None,
            "audit": _sanitize_audit_for_json(audit.to_dict()),
            "post_scan": None,
            "checks": {"post_scan_executed": False},
            "failed_checks": ["post_scan_executed"],
        }

    checks: dict[str, bool] = {
        "is_sanitized": bool(audit.is_sanitized),
        "not_quarantine_recommended": not bool(audit.quarantine_recommended),
        "original_pages_positive": int(audit.original_pages) > 0,
        "pages_equal": int(audit.sanitized_pages) == int(audit.original_pages),
        "size_retained_over_80pct": len(clean_bytes) > 0.8 * len(raw_bytes),
        "text_integrity_verified": audit.text_integrity_verified is True,
        "post_scan_prediction_available": post_scan.prediction_available is True,
        "post_scan_benign": post_scan.verdict == "BENIGN",
        "post_scan_not_password_locked": not _is_password_locked(post_scan),
    }
    failed_checks = [name for name, passed in checks.items() if not passed]
    approved = not failed_checks
    if not approved:
        audit.is_sanitized = False
        audit.quarantine_recommended = True

    post_scan_summary = {
        "verdict": post_scan.verdict,
        "prediction_available": bool(post_scan.prediction_available),
        "malware_probability": post_scan.malware_probability,
        "raw_model_probability": post_scan.raw_model_probability,
        "score_source": post_scan.score_source,
        "latency_ms": post_scan.latency_ms,
        "password_locked": _is_password_locked(post_scan),
    }
    return {
        "approved": approved,
        "reason": "verified_clean" if approved else "cdr_invariants_failed:" + ",".join(failed_checks),
        "sha256_before": sha256_before,
        "sha256_after": audit.sha256_after,
        "size_before": len(raw_bytes),
        "size_after": len(clean_bytes),
        "clean_bytes": clean_bytes if approved else None,
        "audit": _sanitize_audit_for_json(audit.to_dict()),
        "post_scan": post_scan_summary,
        "checks": checks,
        "failed_checks": failed_checks,
    }


def _sanitize_audit_for_json(audit_dict: dict[str, Any]) -> dict[str, Any]:
    cleaned = dict(audit_dict)
    previews = cleaned.get("page_previews")
    if isinstance(previews, list):
        cleaned["page_previews"] = [
            {k: v for k, v in item.items() if k != "image_data_uri"} for item in previews if isinstance(item, dict)
        ]
    return cleaned


def run_guard_scan(
    paths: Sequence[Path],
    *,
    recursive: bool = False,
    emit_json: bool = False,
    sarif_path: Path | None = None,
    fail_on_threat: bool = False,
    backend: str = "auto",
) -> int:
    """Scan PDF files/directories, optionally emit JSON and SARIF 2.1.0, and return deterministic exit code."""
    try:
        targets, skipped_symlinks = _collect_pdf_targets(paths, recursive=recursive)
    except (OSError, ValueError) as exc:
        print(f"guard-scan error: {exc}", file=sys.stderr)
        return EXIT_USAGE_OR_IO_ERROR

    if sarif_path is not None and _is_symlink_or_reparse(sarif_path):
        print(f"guard-scan error: symlink SARIF output refused: {sarif_path}", file=sys.stderr)
        return EXIT_USAGE_OR_IO_ERROR

    try:
        scanner, backend_used = load_scanner_engine(backend)
    except Exception as exc:
        print(f"guard-scan error: failed to initialize scanner ({backend}): {exc}", file=sys.stderr)
        return EXIT_USAGE_OR_IO_ERROR

    sarif_entries: list[dict[str, Any]] = []
    json_results: list[dict[str, Any]] = []
    malicious_count = 0
    locked_count = 0
    unavailable_count = 0
    clean_count = 0

    for target in targets:
        try:
            raw_bytes = target.read_bytes()
        except OSError as exc:
            print(f"guard-scan error: unable to read {target}: {exc}", file=sys.stderr)
            return EXIT_USAGE_OR_IO_ERROR
        sha256 = hashlib.sha256(raw_bytes).hexdigest()
        try:
            scan_res = scanner.scan_bytes(raw_bytes, file_name=target.name, explain=True)
            scan_dict = scan_res.to_dict()
            dossier = scan_dict.get("forensic_dossier") or {}
            password_locked = _is_password_locked(scan_res)
            prediction_available = bool(scan_res.prediction_available)
            verdict = str(scan_res.verdict)
            conformal = dossier.get("conformal_analysis") if isinstance(dossier, dict) else {}
            triggers = _compact_triggers(dossier) if isinstance(dossier, dict) else []
            taxonomy = scan_dict.get("threat_taxonomy") or {}
            active_heads = [
                str(head.get("id"))
                for head in (taxonomy.get("ml_label_predictions") or [])
                if isinstance(head, dict) and head.get("detected")
            ]
            entry_summary = {
                "path": str(target),
                "file_name": target.name,
                "file_size_bytes": len(raw_bytes),
                "sha256": scan_res.sha256 or sha256,
                "verdict": verdict,
                "password_locked": password_locked,
                "prediction_available": prediction_available,
                "prediction_blockers": list(scan_res.prediction_blockers),
                "malware_probability": scan_res.malware_probability,
                "raw_model_probability": scan_res.raw_model_probability,
                "score_source": scan_res.score_source,
                "confidence": scan_res.confidence,
                "is_ood": scan_res.is_ood,
                "ood_score": scan_res.ood_score,
                "latency_ms": scan_res.latency_ms,
                "conformal": conformal if isinstance(conformal, dict) else {},
                "trigger_objects": triggers,
                "active_taxonomy_heads": active_heads,
            }
            sarif_entries.append({**entry_summary, "scan_result": scan_dict})
        except (ValueError, RuntimeError) as exc:
            verdict = "UNAVAILABLE"
            password_locked = False
            prediction_available = False
            entry_summary = {
                "path": str(target),
                "file_name": target.name,
                "file_size_bytes": len(raw_bytes),
                "sha256": sha256,
                "verdict": verdict,
                "password_locked": False,
                "prediction_available": False,
                "prediction_blockers": [str(exc)],
                "malware_probability": None,
                "raw_model_probability": None,
                "score_source": None,
                "confidence": "UNAVAILABLE",
                "is_ood": None,
                "ood_score": None,
                "latency_ms": 0.0,
                "conformal": {},
                "trigger_objects": [],
                "active_taxonomy_heads": [],
                "error": str(exc),
            }
            sarif_entries.append(entry_summary)

        if verdict == "MALICIOUS":
            malicious_count += 1
        elif password_locked:
            locked_count += 1
        elif not prediction_available or verdict == "UNAVAILABLE":
            unavailable_count += 1
        else:
            clean_count += 1

        json_results.append(entry_summary)

    written_sarif: str | None = None
    if sarif_path is not None:
        try:
            sarif_doc = build_sarif_report(sarif_entries, base_dir=Path.cwd())
            written_sarif = str(write_sarif_report(sarif_doc, sarif_path))
        except (OSError, ValueError) as exc:
            print(f"guard-scan error: failed to write SARIF report: {exc}", file=sys.stderr)
            return EXIT_USAGE_OR_IO_ERROR

    exit_code = EXIT_OK
    if fail_on_threat:
        if malicious_count > 0:
            exit_code = EXIT_THREAT_DETECTED
        elif locked_count > 0 or unavailable_count > 0:
            exit_code = EXIT_UNAVAILABLE_OR_LOCKED

    report_payload = {
        "tool": "MalPDF DeepDetection",
        "version": __version__,
        "backend": backend_used,
        "scanned_count": len(json_results),
        "clean_count": clean_count,
        "malicious_count": malicious_count,
        "password_locked_count": locked_count,
        "unavailable_count": unavailable_count,
        "skipped_symlinks": skipped_symlinks,
        "sarif_path": written_sarif,
        "exit_code": exit_code,
        "results": json_results,
    }

    if emit_json:
        print(json.dumps(report_payload, indent=2, ensure_ascii=False, allow_nan=False))
    else:
        print(
            f"MalPDF Guard Scan ({backend_used}): scanned={len(json_results)} "
            f"clean={clean_count} malicious={malicious_count} "
            f"password_locked={locked_count} unavailable={unavailable_count}"
        )
        for item in json_results:
            prob = item["malware_probability"]
            prob_str = f"{float(prob) * 100.0:.2f}%" if isinstance(prob, (int, float)) else "n/a"
            status_tag = (
                "PASSWORD_LOCKED" if item["password_locked"] and item["verdict"] != "MALICIOUS" else item["verdict"]
            )
            print(f"  [{status_tag}] {item['file_name']} (prob={prob_str}, sha256={item['sha256'][:12]})")
        if written_sarif:
            print(f"SARIF 2.1.0 written to: {written_sarif}")
    return exit_code


def run_disarm(
    input_path: Path,
    output_path: Path,
    *,
    mode: str = "full",
    password: str | None = None,
    quarantine_dir: Path | None = None,
    emit_json: bool = False,
    backend: str = "auto",
) -> int:
    """Disarm a single PDF with mandatory post-CDR rescan and fail-closed atomic write."""
    if _is_symlink_or_reparse(input_path) or _is_symlink_or_reparse(output_path):
        print("disarm error: symlink input or output path is refused", file=sys.stderr)
        return EXIT_USAGE_OR_IO_ERROR
    if quarantine_dir is not None and _is_symlink_or_reparse(quarantine_dir):
        print("disarm error: symlink quarantine directory is refused", file=sys.stderr)
        return EXIT_USAGE_OR_IO_ERROR
    if not input_path.is_file():
        print(f"disarm error: input PDF not found: {input_path}", file=sys.stderr)
        return EXIT_USAGE_OR_IO_ERROR

    try:
        raw_bytes = input_path.read_bytes()
    except OSError as exc:
        print(f"disarm error: unable to read input PDF: {exc}", file=sys.stderr)
        return EXIT_USAGE_OR_IO_ERROR

    try:
        scanner, backend_used = load_scanner_engine(backend)
    except Exception as exc:
        print(f"disarm error: failed to initialize scanner ({backend}): {exc}", file=sys.stderr)
        return EXIT_USAGE_OR_IO_ERROR

    from malpdf.cdr.engine import PDFDisarmer

    disarmer = PDFDisarmer()
    outcome = disarm_and_verify_pdf(
        raw_bytes,
        input_path.name,
        scanner,
        disarmer,
        mode=mode,
        password=password,
    )

    quarantine_pdf_path: str | None = None
    quarantine_meta_path: str | None = None
    written_output_path: str | None = None

    if outcome["approved"] and outcome["clean_bytes"] is not None:
        try:
            _atomic_write_bytes(output_path, outcome["clean_bytes"])
            written_output_path = str(output_path)
        except (OSError, ValueError) as exc:
            print(f"disarm error: failed to write clean PDF: {exc}", file=sys.stderr)
            return EXIT_USAGE_OR_IO_ERROR
        exit_code = EXIT_OK
    else:
        exit_code = EXIT_UNAVAILABLE_OR_LOCKED
        if quarantine_dir is not None:
            try:
                q_root = quarantine_dir.resolve(strict=False)
                q_root.mkdir(parents=True, exist_ok=True)
                q_root = q_root.resolve()
                sha = str(outcome["sha256_before"])
                q_pdf = _safe_child_path(q_root, f"{sha}.pdf")
                q_meta = _safe_child_path(q_root, f"{sha}.quarantine.json")
                _atomic_write_bytes(q_pdf, raw_bytes)
                meta_payload = {
                    "timestamp": _utc_now_iso(),
                    "file_name": input_path.name,
                    "sha256": sha,
                    "size_bytes": len(raw_bytes),
                    "mode": mode,
                    "reason": outcome["reason"],
                    "checks": outcome["checks"],
                    "failed_checks": outcome["failed_checks"],
                    "post_scan": outcome["post_scan"],
                }
                _atomic_write_bytes(
                    q_meta,
                    (json.dumps(meta_payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8"),
                )
                quarantine_pdf_path = str(q_pdf)
                quarantine_meta_path = str(q_meta)
            except (OSError, ValueError) as exc:
                print(f"disarm error: failed to write quarantine artifacts: {exc}", file=sys.stderr)
                return EXIT_USAGE_OR_IO_ERROR

    response_payload = {
        "backend": backend_used,
        "mode": mode,
        "input_path": str(input_path),
        "output_path": written_output_path,
        "approved": bool(outcome["approved"]),
        "reason": outcome["reason"],
        "sha256_before": outcome["sha256_before"],
        "sha256_after": outcome.get("sha256_after"),
        "size_before": outcome["size_before"],
        "size_after": outcome.get("size_after"),
        "checks": outcome["checks"],
        "failed_checks": outcome["failed_checks"],
        "post_scan": outcome["post_scan"],
        "cdr_audit": outcome["audit"],
        "quarantine_path": quarantine_pdf_path,
        "quarantine_metadata_path": quarantine_meta_path,
        "exit_code": exit_code,
    }
    if emit_json:
        print(json.dumps(response_payload, indent=2, ensure_ascii=False, allow_nan=False))
    else:
        if outcome["approved"]:
            print(f"DISARMED [OK]: {input_path.name} -> {output_path} (mode={mode}, backend={backend_used})")
        else:
            print(
                f"DISARM REFUSED [FAIL-CLOSED]: {input_path.name} ({outcome['reason']})",
                file=sys.stderr,
            )
            if quarantine_pdf_path:
                print(f"Quarantined original: {quarantine_pdf_path}", file=sys.stderr)
    return exit_code


def run_gateway_eml(
    input_path: Path,
    output_path: Path,
    *,
    quarantine_dir: Path | None = None,
    emit_json: bool = False,
    backend: str = "auto",
) -> int:
    """Inspect and disarm PDF attachments inside an .eml file via MailGatewayFilter."""
    if _is_symlink_or_reparse(input_path) or _is_symlink_or_reparse(output_path):
        print("gateway-eml error: symlink input or output path is refused", file=sys.stderr)
        return EXIT_USAGE_OR_IO_ERROR
    if quarantine_dir is not None and _is_symlink_or_reparse(quarantine_dir):
        print("gateway-eml error: symlink quarantine directory is refused", file=sys.stderr)
        return EXIT_USAGE_OR_IO_ERROR
    if not input_path.is_file():
        print(f"gateway-eml error: input EML not found: {input_path}", file=sys.stderr)
        return EXIT_USAGE_OR_IO_ERROR

    try:
        raw_eml = input_path.read_bytes()
    except OSError as exc:
        print(f"gateway-eml error: unable to read EML: {exc}", file=sys.stderr)
        return EXIT_USAGE_OR_IO_ERROR

    try:
        scanner, backend_used = load_scanner_engine(backend)
    except Exception as exc:
        print(f"gateway-eml error: failed to initialize scanner ({backend}): {exc}", file=sys.stderr)
        return EXIT_USAGE_OR_IO_ERROR

    from malpdf.cdr.engine import PDFDisarmer
    from malpdf.gateway.mail_filter import MailGatewayFilter

    resolved_q_dir = quarantine_dir or Path(os.environ.get("MALPDF_QUARANTINE_DIR", str(DEFAULT_QUARANTINE_DIR)))
    disarmer = PDFDisarmer()
    gateway = MailGatewayFilter(
        scanner_engine=scanner,
        disarmer=disarmer,
        quarantine_dir=resolved_q_dir,
    )
    try:
        sanitized_eml, report = gateway.process_email_bytes(raw_eml)
        _atomic_write_bytes(output_path, sanitized_eml)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"gateway-eml error: {exc}", file=sys.stderr)
        return EXIT_USAGE_OR_IO_ERROR

    payload = {
        "backend": backend_used,
        "input_path": str(input_path),
        "output_path": str(output_path),
        "quarantine_dir": str(resolved_q_dir.resolve()),
        "report": report.to_dict(),
    }
    if emit_json:
        print(json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False))
    else:
        print(
            f"EML Gateway ({backend_used}): action={report.action_taken} "
            f"attachments={report.total_attachments} malicious={report.malicious_attachments} "
            f"unavailable={report.unavailable_attachments} -> {output_path}"
        )
    return EXIT_OK


def validate_watch_directories(
    inbox: Path,
    clean_out: Path,
    quarantine_out: Path,
    *,
    audit_log: Path | None = None,
) -> tuple[Path, Path, Path, Path | None]:
    """Resolve watch directories and strictly reject symlinks or identical/nested folders."""
    for label, path in (("inbox", inbox), ("clean-out", clean_out), ("quarantine-out", quarantine_out)):
        if _is_symlink_or_reparse(path):
            raise ValueError(f"symlink_watch_directory_refused: {label}")
    if audit_log is not None and _is_symlink_or_reparse(audit_log):
        raise ValueError("symlink_audit_log_refused")

    resolved_map = {
        "inbox": inbox.resolve(strict=False),
        "clean-out": clean_out.resolve(strict=False),
        "quarantine-out": quarantine_out.resolve(strict=False),
    }
    pairs = (
        ("inbox", "clean-out"),
        ("inbox", "quarantine-out"),
        ("clean-out", "quarantine-out"),
    )
    for name_a, name_b in pairs:
        path_a = resolved_map[name_a]
        path_b = resolved_map[name_b]
        if path_a == path_b or path_a.is_relative_to(path_b) or path_b.is_relative_to(path_a):
            raise ValueError(f"overlapping_watch_directories: {name_a} and {name_b}")

    resolved_audit: Path | None = None
    if audit_log is not None:
        resolved_audit = audit_log.resolve(strict=False)
        if resolved_audit.is_relative_to(resolved_map["inbox"]):
            raise ValueError("audit_log_cannot_reside_inside_inbox")

    return (
        resolved_map["inbox"],
        resolved_map["clean-out"],
        resolved_map["quarantine-out"],
        resolved_audit,
    )


def _append_audit_jsonl(audit_log: Path | None, event: dict[str, Any]) -> None:
    if audit_log is None:
        return
    if _is_symlink_or_reparse(audit_log):
        raise ValueError("symlink_audit_log_refused")
    audit_log.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(event, ensure_ascii=False, allow_nan=False) + "\n"
    with audit_log.open("a", encoding="utf-8") as handle:
        handle.write(line)
        handle.flush()


def _build_quarantine_notice(
    *,
    file_name: str,
    sha256: str,
    reason: str,
    verdict: str,
    quarantine_file_name: str,
) -> bytes:
    lines = [
        "MalPDF DeepDetection - Folder Guard Quarantine Notice",
        f"Timestamp: {_utc_now_iso()}",
        f"Original File: {file_name}",
        f"Quarantined Artifact: {quarantine_file_name}",
        f"SHA-256: {sha256}",
        f"Verdict: {verdict}",
        f"Reason: {reason}",
        "Policy: File was withheld from clean-out under fail-closed enforcement.",
    ]
    return ("\n".join(lines) + "\n").encode("utf-8")


def process_watch_cycle(
    inbox_root: Path,
    clean_root: Path,
    quarantine_root: Path,
    scanner: Any,
    disarmer: Any,
    gateway: Any,
    *,
    audit_log: Path | None = None,
) -> list[dict[str, Any]]:
    """Process one pass of .pdf and .eml files in inbox_root safely and atomically."""
    events: list[dict[str, Any]] = []
    entries = sorted(inbox_root.iterdir(), key=lambda p: p.name)

    for entry in entries:
        if _is_symlink_or_reparse(entry):
            record = {
                "timestamp": _utc_now_iso(),
                "event": "SYMLINK_SKIPPED",
                "file_name": entry.name,
                "file_type": "symlink",
                "sha256": None,
                "verdict": "SKIPPED",
                "password_locked": False,
                "malware_probability": None,
                "action": "SKIPPED_SYMLINK",
                "clean_output_path": None,
                "quarantine_output_path": None,
                "notice_path": None,
                "removed_from_inbox": False,
                "reason": "symlink_entry_skipped",
                "latency_ms": 0.0,
            }
            _append_audit_jsonl(audit_log, record)
            events.append(record)
            continue

        if not entry.is_file():
            continue

        resolved_entry = entry.resolve()
        if not resolved_entry.is_relative_to(inbox_root):
            record = {
                "timestamp": _utc_now_iso(),
                "event": "SYMLINK_SKIPPED",
                "file_name": entry.name,
                "file_type": "symlink",
                "sha256": None,
                "verdict": "SKIPPED",
                "password_locked": False,
                "malware_probability": None,
                "action": "SKIPPED_OUTSIDE_INBOX",
                "clean_output_path": None,
                "quarantine_output_path": None,
                "notice_path": None,
                "removed_from_inbox": False,
                "reason": "resolved_entry_outside_inbox",
                "latency_ms": 0.0,
            }
            _append_audit_jsonl(audit_log, record)
            events.append(record)
            continue

        ext = entry.suffix.lower()
        if ext not in {".pdf", ".eml"}:
            continue

        t0 = time.perf_counter()
        safe_name = _sanitize_basename(entry.name)
        raw_bytes = entry.read_bytes()
        sha256 = hashlib.sha256(raw_bytes).hexdigest()

        if ext == ".eml":
            sanitized_eml, report = gateway.process_email_bytes(raw_bytes)
            clean_target = _unique_safe_child_path(clean_root, safe_name, sha256)
            _atomic_write_bytes(clean_target, sanitized_eml)
            entry.unlink()
            record = {
                "timestamp": _utc_now_iso(),
                "event": "EML_PROCESSED",
                "file_name": safe_name,
                "file_type": "eml",
                "sha256": sha256,
                "verdict": (
                    "MALICIOUS"
                    if report.malicious_attachments > 0
                    else ("UNAVAILABLE" if report.unavailable_attachments > 0 else "BENIGN")
                ),
                "password_locked": report.action_taken == "QUARANTINED_PASSWORD_LOCKED",
                "malware_probability": None,
                "action": report.action_taken,
                "clean_output_path": str(clean_target),
                "quarantine_output_path": None,
                "notice_path": None,
                "removed_from_inbox": True,
                "reason": report.action_taken,
                "total_attachments": report.total_attachments,
                "malicious_attachments": report.malicious_attachments,
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
            _append_audit_jsonl(audit_log, record)
            events.append(record)
            continue

        try:
            scan_res = scanner.scan_bytes(raw_bytes, file_name=safe_name, explain=True)
            verdict = str(scan_res.verdict)
            prediction_available = bool(scan_res.prediction_available)
            password_locked = _is_password_locked(scan_res)
            malware_prob = scan_res.malware_probability
            scan_error: str | None = None
        except (ValueError, RuntimeError) as exc:
            verdict = "UNAVAILABLE"
            prediction_available = False
            password_locked = False
            malware_prob = None
            scan_error = str(exc)

        if verdict == "BENIGN" and prediction_available and not password_locked:
            clean_target = _unique_safe_child_path(clean_root, safe_name, sha256)
            _atomic_write_bytes(clean_target, raw_bytes)
            entry.unlink()
            record = {
                "timestamp": _utc_now_iso(),
                "event": "FILE_PASSED_CLEAN",
                "file_name": safe_name,
                "file_type": "pdf",
                "sha256": sha256,
                "verdict": verdict,
                "password_locked": False,
                "malware_probability": malware_prob,
                "action": "COPIED_CLEAN",
                "clean_output_path": str(clean_target),
                "quarantine_output_path": None,
                "notice_path": None,
                "removed_from_inbox": True,
                "reason": "benign_verified",
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
        elif verdict == "MALICIOUS" and not password_locked:
            outcome = disarm_and_verify_pdf(raw_bytes, safe_name, scanner, disarmer, mode="full")
            q_target = _unique_safe_child_path(quarantine_root, safe_name, sha256)
            if outcome["approved"] and outcome["clean_bytes"] is not None:
                clean_target = _unique_safe_child_path(clean_root, safe_name, sha256)
                _atomic_write_bytes(q_target, raw_bytes)
                _atomic_write_bytes(clean_target, outcome["clean_bytes"])
                entry.unlink()
                record = {
                    "timestamp": _utc_now_iso(),
                    "event": "FILE_DISARMED_AND_QUARANTINED",
                    "file_name": safe_name,
                    "file_type": "pdf",
                    "sha256": sha256,
                    "sha256_after": outcome.get("sha256_after"),
                    "verdict": verdict,
                    "password_locked": False,
                    "malware_probability": malware_prob,
                    "action": "DISARMED_TO_CLEAN_AND_ORIGINAL_QUARANTINED",
                    "clean_output_path": str(clean_target),
                    "quarantine_output_path": str(q_target),
                    "notice_path": None,
                    "removed_from_inbox": True,
                    "reason": outcome["reason"],
                    "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                }
            else:
                notice_target = _safe_child_path(quarantine_root, f"{q_target.name}.quarantine.txt")
                notice_bytes = _build_quarantine_notice(
                    file_name=safe_name,
                    sha256=sha256,
                    reason=str(outcome["reason"]),
                    verdict=verdict,
                    quarantine_file_name=q_target.name,
                )
                _atomic_write_bytes(q_target, raw_bytes)
                _atomic_write_bytes(notice_target, notice_bytes)
                entry.unlink()
                record = {
                    "timestamp": _utc_now_iso(),
                    "event": "FILE_QUARANTINED",
                    "file_name": safe_name,
                    "file_type": "pdf",
                    "sha256": sha256,
                    "verdict": verdict,
                    "password_locked": False,
                    "malware_probability": malware_prob,
                    "action": "QUARANTINED_CDR_FAILED",
                    "clean_output_path": None,
                    "quarantine_output_path": str(q_target),
                    "notice_path": str(notice_target),
                    "removed_from_inbox": True,
                    "reason": str(outcome["reason"]),
                    "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                }
        else:
            q_target = _unique_safe_child_path(quarantine_root, safe_name, sha256)
            notice_target = _safe_child_path(quarantine_root, f"{q_target.name}.quarantine.txt")
            quarantine_reason = (
                "password_locked_uninspectable" if password_locked else (scan_error or "prediction_unavailable")
            )
            notice_bytes = _build_quarantine_notice(
                file_name=safe_name,
                sha256=sha256,
                reason=quarantine_reason,
                verdict="PASSWORD_LOCKED" if password_locked else "UNAVAILABLE",
                quarantine_file_name=q_target.name,
            )
            _atomic_write_bytes(q_target, raw_bytes)
            _atomic_write_bytes(notice_target, notice_bytes)
            entry.unlink()
            record = {
                "timestamp": _utc_now_iso(),
                "event": "FILE_QUARANTINED",
                "file_name": safe_name,
                "file_type": "pdf",
                "sha256": sha256,
                "verdict": "PASSWORD_LOCKED" if password_locked else "UNAVAILABLE",
                "password_locked": password_locked,
                "malware_probability": malware_prob,
                "action": "QUARANTINED_PASSWORD_LOCKED" if password_locked else "QUARANTINED_UNAVAILABLE",
                "clean_output_path": None,
                "quarantine_output_path": str(q_target),
                "notice_path": str(notice_target),
                "removed_from_inbox": True,
                "reason": quarantine_reason,
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }

        _append_audit_jsonl(audit_log, record)
        events.append(record)

    return events


def run_watch_dir(
    inbox: Path,
    clean_out: Path,
    quarantine_out: Path,
    *,
    audit_log: Path | None = None,
    once: bool = False,
    poll_seconds: float = 1.0,
    max_cycles: int | None = None,
    emit_json: bool = False,
    backend: str = "auto",
) -> int:
    """Run the Folder Guard watcher over inbox -> clean_out / quarantine_out."""
    if poll_seconds < 0:
        print("watch-dir error: --poll-seconds must be >= 0", file=sys.stderr)
        return EXIT_USAGE_OR_IO_ERROR
    if max_cycles is not None and max_cycles < 1:
        print("watch-dir error: --max-cycles must be >= 1", file=sys.stderr)
        return EXIT_USAGE_OR_IO_ERROR

    try:
        inbox_root, clean_root, quarantine_root, audit_resolved = validate_watch_directories(
            inbox,
            clean_out,
            quarantine_out,
            audit_log=audit_log,
        )
    except ValueError as exc:
        print(f"watch-dir error: {exc}", file=sys.stderr)
        return EXIT_USAGE_OR_IO_ERROR

    for folder in (inbox_root, clean_root, quarantine_root):
        folder.mkdir(parents=True, exist_ok=True)
    inbox_root = inbox_root.resolve()
    clean_root = clean_root.resolve()
    quarantine_root = quarantine_root.resolve()

    try:
        scanner, backend_used = load_scanner_engine(backend)
    except Exception as exc:
        print(f"watch-dir error: failed to initialize scanner ({backend}): {exc}", file=sys.stderr)
        return EXIT_USAGE_OR_IO_ERROR

    from malpdf.cdr.engine import PDFDisarmer
    from malpdf.gateway.mail_filter import MailGatewayFilter

    disarmer = PDFDisarmer()
    gateway = MailGatewayFilter(
        scanner_engine=scanner,
        disarmer=disarmer,
        quarantine_dir=quarantine_root,
    )

    effective_max_cycles = 1 if once else max_cycles
    cycles_completed = 0
    all_events: list[dict[str, Any]] = []

    try:
        while True:
            cycle_events = process_watch_cycle(
                inbox_root,
                clean_root,
                quarantine_root,
                scanner,
                disarmer,
                gateway,
                audit_log=audit_resolved,
            )
            all_events.extend(cycle_events)
            cycles_completed += 1
            if effective_max_cycles is not None and cycles_completed >= effective_max_cycles:
                break
            if poll_seconds > 0:
                time.sleep(poll_seconds)
    except KeyboardInterrupt:
        pass
    except (OSError, ValueError) as exc:
        print(f"watch-dir error: {exc}", file=sys.stderr)
        return EXIT_USAGE_OR_IO_ERROR

    summary = {
        "backend": backend_used,
        "inbox": str(inbox_root),
        "clean_out": str(clean_root),
        "quarantine_out": str(quarantine_root),
        "audit_log": str(audit_resolved) if audit_resolved is not None else None,
        "cycles": cycles_completed,
        "processed_count": len(all_events),
        "events": all_events,
    }
    if emit_json:
        print(json.dumps(summary, indent=2, ensure_ascii=False, allow_nan=False))
    else:
        print(
            f"Folder Guard ({backend_used}): cycles={cycles_completed} events={len(all_events)} "
            f"(inbox={inbox_root}, clean={clean_root}, quarantine={quarantine_root})"
        )
    return EXIT_OK


def register_guard_subcommands(subparsers: argparse._SubParsersAction[Any]) -> None:
    """Register production guard subcommands onto an existing argparse subparsers group."""
    scan_p = subparsers.add_parser(
        "guard-scan",
        help="scan PDF files/directories with ONNX-first neural detection and optional SARIF 2.1.0 output",
    )
    scan_p.add_argument("paths", nargs="+", type=Path, help="PDF files or directories to scan (symlinks skipped)")
    scan_p.add_argument("-r", "--recursive", action="store_true", help="recursively scan subdirectories")
    scan_p.add_argument("--json", action="store_true", help="emit machine-readable JSON summary")
    scan_p.add_argument("--sarif", type=Path, default=None, help="write OASIS SARIF 2.1.0 report to file")
    scan_p.add_argument(
        "--fail-on-threat",
        action="store_true",
        help="exit 10 on MALICIOUS findings or 20 on UNAVAILABLE/password-locked PDFs",
    )
    scan_p.add_argument("--backend", choices=("auto", "onnx", "pytorch"), default="auto")

    disarm_p = subparsers.add_parser(
        "disarm",
        help="run fail-closed CDR sanitization with mandatory post-CDR neural rescan",
    )
    disarm_p.add_argument("input_path", type=Path, help="input PDF file path")
    disarm_p.add_argument("-o", "--output", dest="output_path", type=Path, required=True, help="clean output PDF path")
    disarm_p.add_argument("--mode", choices=("full", "minimal_cut"), default="full")
    disarm_p.add_argument("--password", type=str, default=None, help="optional PDF unlock password")
    disarm_p.add_argument(
        "--quarantine-dir",
        type=Path,
        default=None,
        help="directory to isolate original PDF + .quarantine.json when CDR fails closed",
    )
    disarm_p.add_argument("--json", action="store_true", help="emit machine-readable JSON report")
    disarm_p.add_argument("--backend", choices=("auto", "onnx", "pytorch"), default="auto")

    eml_p = subparsers.add_parser(
        "gateway-eml",
        help="inspect and disarm PDF attachments in an RFC 822 .eml message",
    )
    eml_p.add_argument("input_path", type=Path, help="input .eml file path")
    eml_p.add_argument(
        "-o", "--output", dest="output_path", type=Path, required=True, help="sanitized .eml output path"
    )
    eml_p.add_argument("--quarantine-dir", type=Path, default=None, help="directory for quarantined PDF attachments")
    eml_p.add_argument("--json", action="store_true", help="emit machine-readable JSON report")
    eml_p.add_argument("--backend", choices=("auto", "onnx", "pytorch"), default="auto")

    watch_p = subparsers.add_parser(
        "watch-dir",
        help="monitor an inbox directory, routing clean/disarmed PDFs & EMLs to clean-out and threats to quarantine-out",
    )
    watch_p.add_argument("--inbox", type=Path, required=True, help="incoming files directory")
    watch_p.add_argument("--clean-out", type=Path, required=True, help="verified clean/disarmed output directory")
    watch_p.add_argument(
        "--quarantine-out", type=Path, required=True, help="quarantine directory for threats/locked PDFs"
    )
    watch_p.add_argument("--audit-log", type=Path, default=None, help="append structured JSONL audit events to file")
    watch_p.add_argument("--once", action="store_true", help="run exactly one scan/routing cycle and exit")
    watch_p.add_argument(
        "--poll-seconds", type=float, default=1.0, help="seconds between polling cycles (default: 1.0)"
    )
    watch_p.add_argument("--max-cycles", type=int, default=None, help="stop after N polling cycles")
    watch_p.add_argument("--json", action="store_true", help="emit machine-readable JSON summary on exit")
    watch_p.add_argument("--backend", choices=("auto", "onnx", "pytorch"), default="auto")


def dispatch_guard_command(args: argparse.Namespace) -> int:
    """Dispatch parsed argparse arguments for any guard_cli subcommand."""
    if args.command == "guard-scan":
        return run_guard_scan(
            args.paths,
            recursive=bool(args.recursive),
            emit_json=bool(args.json),
            sarif_path=args.sarif,
            fail_on_threat=bool(args.fail_on_threat),
            backend=str(args.backend),
        )
    if args.command == "disarm":
        return run_disarm(
            args.input_path,
            args.output_path,
            mode=str(args.mode),
            password=args.password,
            quarantine_dir=args.quarantine_dir,
            emit_json=bool(args.json),
            backend=str(args.backend),
        )
    if args.command == "gateway-eml":
        return run_gateway_eml(
            args.input_path,
            args.output_path,
            quarantine_dir=args.quarantine_dir,
            emit_json=bool(args.json),
            backend=str(args.backend),
        )
    if args.command == "watch-dir":
        return run_watch_dir(
            args.inbox,
            args.clean_out,
            args.quarantine_out,
            audit_log=args.audit_log,
            once=bool(args.once),
            poll_seconds=float(args.poll_seconds),
            max_cycles=args.max_cycles,
            emit_json=bool(args.json),
            backend=str(args.backend),
        )
    raise ValueError(f"unknown_guard_command: {args.command}")


def build_parser() -> argparse.ArgumentParser:
    """Build the standalone MalPDF Guard CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="malpdf-guard",
        description="MalPDF DeepDetection production CLI, fail-closed CDR disarmer, SARIF reporter, and Folder Guard.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)
    register_guard_subcommands(subparsers)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for ``python -m malpdf.guard_cli``."""
    parser = build_parser()
    args = parser.parse_args(argv)
    return dispatch_guard_command(args)
