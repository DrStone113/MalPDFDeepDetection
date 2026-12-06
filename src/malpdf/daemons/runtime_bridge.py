from __future__ import annotations

import importlib
import importlib.util
import os
from pathlib import Path
import sys
from typing import Any

from malpdf.cdr.engine import PDFDisarmer
from malpdf.gateway.mail_filter import MailGatewayFilter

ENGINE_HEADER_VALUE = "PDF-TransGraph-v4.2"
DEFAULT_ONNX_MODEL_NAME = "pdf_transgraph_v4.onnx"
CDR_MIN_SIZE_RETENTION_RATIO = 0.8


def discover_production_root() -> Path | None:
    env_dir = os.environ.get("MALPDF_PRODUCTION_DIR")
    candidates: list[Path] = []
    if env_dir:
        candidates.append(Path(env_dir))
    repo_root = Path(__file__).resolve().parents[3]
    candidates.extend(
        [
            repo_root / "production",
            repo_root,
            Path.cwd() / "production",
            Path.cwd(),
        ]
    )
    for candidate in candidates:
        if (candidate / "onnx_engine.py").is_file():
            return candidate
    return None


def resolve_default_onnx_model_path(production_root: Path | None = None) -> Path | None:
    env_model = os.environ.get("MALPDF_ONNX_MODEL_PATH")
    if env_model:
        return Path(env_model)
    root = production_root or discover_production_root()
    if root is None:
        return None
    return root / "models" / DEFAULT_ONNX_MODEL_NAME


def _load_onnx_scanner(model_path: Path | str | None = None) -> Any:
    if importlib.util.find_spec("onnxruntime") is None:
        raise ImportError("onnxruntime is not installed")
    prod_root = discover_production_root()
    if prod_root is None:
        raise FileNotFoundError("production/onnx_engine.py could not be located")
    resolved_model = Path(model_path) if model_path is not None else resolve_default_onnx_model_path(prod_root)
    if resolved_model is None or not resolved_model.is_file():
        raise FileNotFoundError(f"ONNX model not found: {resolved_model}")
    prod_root_str = str(prod_root)
    if prod_root_str not in sys.path:
        sys.path.insert(0, prod_root_str)
    onnx_mod = importlib.import_module("onnx_engine")
    engine_cls = onnx_mod.ONNXMalPDFScannerEngine
    scanner = engine_cls(model_path=resolved_model) if model_path is not None else engine_cls()
    if not getattr(scanner, "weights_loaded", False):
        raise RuntimeError("ONNX scanner initialized without loaded weights")
    return scanner


def _load_pytorch_scanner(*, device: str = "cpu", model_path: Path | str | None = None) -> Any:
    scanner_mod = importlib.import_module("malpdf.scanner.engine")
    engine_cls = scanner_mod.MalPDFScannerEngine
    if model_path is not None:
        return engine_cls(model_path=model_path, device=device)
    return engine_cls(device=device)


def load_scanner_engine(
    backend: str = "auto",
    *,
    device: str = "cpu",
    model_path: Path | str | None = None,
) -> tuple[Any, str]:
    normalized = backend.strip().lower()
    if normalized not in {"auto", "onnx", "pytorch"}:
        raise ValueError(f"Unsupported scanner backend: {backend!r}")

    if normalized in {"auto", "onnx"}:
        try:
            return _load_onnx_scanner(model_path=model_path), "onnx"
        except (ImportError, FileNotFoundError, RuntimeError, ValueError, OSError):
            if normalized == "onnx":
                raise

    return _load_pytorch_scanner(device=device, model_path=model_path), "pytorch"


def create_mail_gateway(
    *,
    scanner_engine: Any = None,
    disarmer: PDFDisarmer | None = None,
    quarantine_dir: Path | str = "data/quarantine",
    backend: str = "auto",
    device: str = "cpu",
) -> MailGatewayFilter:
    scanner = scanner_engine
    if scanner is None:
        scanner, _ = load_scanner_engine(backend=backend, device=device)
    resolved_disarmer = disarmer if disarmer is not None else PDFDisarmer()
    return MailGatewayFilter(
        scanner_engine=scanner,
        disarmer=resolved_disarmer,
        quarantine_dir=quarantine_dir,
    )


def verify_cdr_invariants(
    raw_bytes: bytes,
    sanitized_bytes: bytes,
    audit: Any,
    scanner: Any,
    *,
    file_name: str = "document.pdf",
) -> tuple[bool, Any | None, str]:
    if not raw_bytes or not sanitized_bytes:
        return False, None, "empty_cdr_payload"
    if len(sanitized_bytes) <= CDR_MIN_SIZE_RETENTION_RATIO * len(raw_bytes):
        return False, None, "cdr_size_retention_below_threshold"

    orig_pages = int(getattr(audit, "original_pages", 0) or 0)
    san_pages = int(getattr(audit, "sanitized_pages", 0) or 0)
    if orig_pages <= 0 or san_pages != orig_pages:
        return False, None, "cdr_page_count_mismatch"

    if getattr(audit, "text_integrity_verified", None) is not True:
        return False, None, "cdr_text_integrity_unverified"

    if getattr(audit, "is_sanitized", False) is not True:
        return False, None, "cdr_not_verified_sanitized"

    if getattr(audit, "quarantine_recommended", True) is not False:
        return False, None, "cdr_quarantine_recommended"

    post_scan = scanner.scan_bytes(
        sanitized_bytes,
        file_name=f"sanitized_{file_name or 'document.pdf'}",
        explain=False,
    )
    if getattr(post_scan, "prediction_available", False) is not True:
        return False, post_scan, "post_cdr_prediction_unavailable"
    if getattr(post_scan, "verdict", None) != "BENIGN":
        return False, post_scan, "post_cdr_verdict_not_benign"

    dossier = getattr(post_scan, "forensic_dossier", None) or {}
    if bool((dossier.get("encryption_analysis") or {}).get("password_locked", False)):
        return False, post_scan, "post_cdr_password_locked"

    return True, post_scan, "approved"
