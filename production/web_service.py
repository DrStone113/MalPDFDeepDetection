from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timezone
from email.mime.application import MIMEApplication
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
import hashlib
import json
import os
from pathlib import Path
import platform
import sys
import tempfile
import threading
import time
from typing import Annotated, Any

from fastapi import APIRouter, FastAPI, File, Form, Header, HTTPException, Query, Request, Response, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse
import onnxruntime as ort
import pymupdf as fitz

PROD_ROOT = Path(__file__).resolve().parent
REPO_ROOT = PROD_ROOT.parent
for candidate_src in (PROD_ROOT / "src", REPO_ROOT / "src"):
    if candidate_src.is_dir() and str(candidate_src) not in sys.path:
        sys.path.insert(0, str(candidate_src))
if str(PROD_ROOT) not in sys.path:
    sys.path.insert(0, str(PROD_ROOT))

from malpdf.api_v1.router import build_api_v1_router, enrich_session_audit_events, render_siem_export_response
from malpdf.cdr.engine import PDFDisarmer
from malpdf.gateway.mail_filter import EmailInspectionReport, MailGatewayFilter
from malpdf.scanner.ai_explainer import (
    CLIENT_LLM_SYSTEM_PROMPT,
    CLIENT_LLM_SYSTEM_PROMPT_EN,
    DEFAULT_WEBLLM_MODEL,
    FALLBACK_WEBLLM_MODEL,
    AIThreatExplainer,
    normalize_lang,
)
from malpdf.scanner.tier2_triage import resolve_tier2_provider_config
from malpdf.scanner.visual_ocr import visual_ocr_available
from malpdf.web.cloud_chat import cloud_answer_with_model, cloud_stream_response
from malpdf.web.http import (
    omit_preview_images,
    parse_optional_bool_flag,
    register_dashboard_assets,
    render_dashboard_html_response,
    sanitized_pdf_response,
    stream_batch_scan_request,
    stream_scan_upload_request,
)
from malpdf.web.sessions import BrowserSessionRegistry, current_session, optional_session, session_route_class
from malpdf.web.store import ScanJob
from onnx_engine import ONNXMalPDFScannerEngine
from sidecar_9router import get_sidecar_health

MAX_UPLOAD_BYTES = max(1, int(os.environ.get("MALPDF_MAX_UPLOAD_MB", "100"))) * 1024 * 1024
PDF_MAGIC = b"%PDF-"
PDF_MAGIC_SEARCH_WINDOW = 1024

FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
    '<rect width="32" height="32" rx="8" fill="#0071E3"/>'
    '<path d="M16 6l8 3.5v6c0 5.5-3.4 9.8-8 11.5-4.6-1.7-8-6-8-11.5v-6L16 6z" fill="#ffffff"/>'
    "</svg>"
)

DEFAULT_QUARANTINE_DIR = str(Path(tempfile.gettempdir()) / "malpdf_quarantine")
QUARANTINE_DIR = os.environ.get("MALPDF_QUARANTINE_DIR", DEFAULT_QUARANTINE_DIR)

scanner = ONNXMalPDFScannerEngine()
disarmer = PDFDisarmer()
ai_explainer = AIThreatExplainer()
session_registry = BrowserSessionRegistry(QUARANTINE_DIR)


SERVICE_STARTED_AT = time.time()
_RENDER_CACHE: dict[tuple[str, int], tuple[str, int]] = {}
_RENDER_CACHE_LOCK = threading.Lock()
_VERDICT_PRIORITY = {"MALICIOUS": 3, "UNAVAILABLE": 2, "BENIGN": 1}
_TEMPLATE_CACHE: str | None = None

production_router = APIRouter(route_class=session_route_class(session_registry))
register_dashboard_assets(production_router)


def _resolve_template_path() -> Path:
    if "MALPDF_TEMPLATE_PATH" in os.environ:
        return Path(os.environ["MALPDF_TEMPLATE_PATH"])
    for root in (PROD_ROOT, REPO_ROOT):
        candidate = root / "src" / "malpdf" / "web" / "templates" / "index.html"
        if candidate.is_file():
            return candidate
    raise FileNotFoundError("index.html template not found")


def _load_index_html() -> str:
    global _TEMPLATE_CACHE
    if _TEMPLATE_CACHE is None:
        _TEMPLATE_CACHE = _resolve_template_path().read_text(encoding="utf-8")
    return _TEMPLATE_CACHE


def _validate_pdf_bytes(content: bytes) -> None:
    if not content:
        raise HTTPException(status_code=400, detail="empty_upload")
    if len(content) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="size_limit_exceeded")
    if PDF_MAGIC not in content[:PDF_MAGIC_SEARCH_WINDOW]:
        raise HTTPException(status_code=415, detail="not_a_pdf_missing_header")


def _get_active_or_latest_job(scan_id: str | None = None) -> ScanJob:
    target_id = scan_id or current_session().active_job_id
    if target_id:
        job = current_session().store.get_job(target_id)
        if job:
            return job
        if scan_id is not None:
            raise HTTPException(status_code=404, detail="scan_job_not_found")
    jobs = current_session().store.list_jobs(limit=1)
    if jobs:
        current_session().active_job_id = jobs[0].scan_id
        return jobs[0]
    raise HTTPException(status_code=409, detail="no_document_staged_upload_first")


def _render_page_png_base64(pdf_bytes: bytes, page_idx: int = 0, cache_key: str = "") -> tuple[str, int]:
    if not pdf_bytes:
        return "", 0
    key = cache_key or hashlib.sha256(pdf_bytes).hexdigest()
    with _RENDER_CACHE_LOCK:
        cached = _RENDER_CACHE.get((key, page_idx))
    if cached is not None:
        return cached
    try:
        with fitz.open(stream=pdf_bytes, filetype="pdf") as doc:
            total_pages = len(doc)
            if page_idx < 0 or page_idx >= total_pages:
                page_idx = 0
            if total_pages == 0:
                return "", 0
            pix = doc[page_idx].get_pixmap(dpi=108)
            png_bytes = pix.tobytes("png")
            b64_str = base64.b64encode(png_bytes).decode("ascii")
            result = (f"data:image/png;base64,{b64_str}", total_pages)
            with _RENDER_CACHE_LOCK:
                if len(_RENDER_CACHE) >= 128:
                    _RENDER_CACHE.pop(next(iter(_RENDER_CACHE)), None)
                _RENDER_CACHE[(key, page_idx)] = result
            return result
    except Exception:
        return "", 0


def _gateway_record(rep: EmailInspectionReport, msg_id: str, subject: str, fallback_size: int) -> dict[str, Any]:
    attachments = rep.attachments
    primary = (
        max(
            attachments,
            key=lambda item: (_VERDICT_PRIORITY.get(item.verdict, 0), float(item.malware_probability or -1.0)),
        )
        if attachments
        else None
    )
    cdr_audit = primary.cdr_audit if primary and primary.cdr_audit else {}
    probs = [float(item.malware_probability) for item in attachments if item.malware_probability is not None]
    ood_flags = [item.is_ood for item in attachments if item.is_ood is not None]
    agg_is_ood = True if any(ood_flags) else (False if ood_flags else None)
    all_malicious_disarmed = (
        bool(attachments)
        and any(item.disarmed for item in attachments)
        and not any(item.verdict == "MALICIOUS" and not item.disarmed for item in attachments)
        and rep.unavailable_attachments == 0
    )
    att_label = (
        "Không có"
        if primary is None
        else (primary.filename if len(attachments) == 1 else f"{primary.filename} (+{len(attachments) - 1} tệp)")
    )
    removed_triggers = [trig for item in attachments for trig in (item.cdr_audit or {}).get("removed_triggers", [])]
    return {
        "msg_id": msg_id,
        "eml_job_id": msg_id,
        "message_id_header": rep.message_id,
        "subject": subject,
        "sender": rep.sender.split("@")[0],
        "sender_full": rep.sender,
        "source": rep.source,
        "recipient": rep.recipient,
        "attachment": att_label,
        "sha256": primary.sha256 if primary else "",
        "size_bytes": sum(item.size_bytes for item in attachments) if attachments else fallback_size,
        "verdict": primary.verdict if primary else "NOT_SCANNED",
        "malware_probability": max(probs) if probs else None,
        "is_ood": agg_is_ood,
        "disarmed": all_malicious_disarmed,
        "action": rep.action_taken,
        "latency_ms": rep.processing_latency_ms,
        "removed_triggers": removed_triggers,
        "sha256_after": cdr_audit.get("sha256_after", primary.sha256 if primary else ""),
        "size_retention_pct": cdr_audit.get("size_retention_pct"),
        "preserved_pages": cdr_audit.get("sanitized_pages", 0),
    }


@production_router.get("/", response_class=HTMLResponse)
@production_router.get("/ui", response_class=HTMLResponse)
def index() -> HTMLResponse:
    return render_dashboard_html_response(_load_index_html())


@production_router.head("/")
@production_router.head("/ui")
def root_head_probe() -> Response:
    return Response(status_code=200)


@production_router.get("/favicon.ico")
def favicon() -> Response:
    return Response(
        content=FAVICON_SVG,
        media_type="image/svg+xml",
        headers={"Cache-Control": "public, max-age=86400"},
    )


@production_router.get("/env-config.js")
def env_config_js() -> Response:
    return Response(
        content="window.__ENV_CONFIG__ = {};\n",
        media_type="application/javascript",
        headers={"Cache-Control": "no-store"},
    )


@production_router.get("/api/health")
def health() -> dict[str, Any]:
    session = optional_session()
    recent_jobs = session.store.list_jobs(limit=10) if session is not None else []
    ml_loaded = bool(scanner.taxonomy.ml_weights_loaded)
    ml_ver = getattr(scanner.taxonomy, "model_version", "PDFMultiLabelThreatNet v4")
    uri_head = getattr(scanner, "uri_head", None)
    uri_loaded = bool(getattr(uri_head, "model_loaded", False))
    uri_ver = str(getattr(uri_head, "model_version", "PDFURILexicalHead v4")) if uri_loaded else "Unavailable"
    label_defs = getattr(scanner.taxonomy, "label_defs", ()) or ()
    return {
        "status": "healthy" if (scanner.weights_loaded and ml_loaded) else "unavailable",
        "runtime": "onnxruntime",
        "onnxruntime_version": ort.__version__,
        "prediction_available": bool(scanner.weights_loaded),
        "prediction_blockers": [],
        "model": f"{scanner.model_version} ({scanner.node_in_dim}D ONNX)",
        "temperature": round(scanner.temperature, 6),
        "decision_threshold": round(scanner.decision_threshold, 6),
        "multilabel_model": f"{ml_ver} (ONNX)" if ml_loaded else "StructuralFallback",
        "multilabel_weights_loaded": ml_loaded,
        "uri_lexical_head_loaded": uri_loaded,
        "uri_lexical_head_model": f"{uri_ver} (ONNX)" if uri_loaded else "Unavailable",
        "multilabel_enabled_heads": sum(1 for item in label_defs if item.get("model_flag_enabled", True)),
        "multilabel_total_heads": len(label_defs),
        "node_in_dim": scanner.node_in_dim,
        "ood_threshold": scanner.ood_threshold,
        "cdr_engine": "pikepdf-inplace",
        "device": scanner.device,
        "cuda_available": False,
        "weights_loaded": scanner.weights_loaded,
        "checkpoint": scanner.model_path.name if scanner.model_path else None,
        "parameter_count": scanner.parameter_count,
        "hgt_layers": 3 if scanner.is_v4 else 2,
        "graph_encoder_layers": 3 if scanner.is_v4 else 2,
        "action_ir_features": 24 if scanner.is_v4 else 0,
        "ast_encoder_layers": 0 if scanner.uses_regime_b else 2,
        "tabular_features": scanner.tabular_in_features,
        "python_version": platform.python_version(),
        "uptime_s": round(time.time() - SERVICE_STARTED_AT, 1),
        "total_jobs": len(recent_jobs),
        "quarantined_files": len(session.store.list_quarantine()) if session is not None else 0,
        "events_logged": len(session.store.get_audit_logs()) if session is not None else 0,
        "max_upload_bytes": MAX_UPLOAD_BYTES,
        "gzip_scan_upload": True,
        "max_upload_mb": round(MAX_UPLOAD_BYTES / (1024 * 1024)),
        "router_sidecar": get_sidecar_health(),
        "tier2_semantic_triage": {
            "enabled": bool(getattr(scanner, "enable_tier2_triage", False)),
            "ocr_available": visual_ocr_available(),
            "router_ready": resolve_tier2_provider_config() is not None,
        },
    }


@production_router.get("/api/session")
def get_session_state() -> dict[str, Any]:
    if not current_session().active_job_id:
        jobs = current_session().store.list_jobs(limit=1)
        if jobs:
            current_session().active_job_id = jobs[0].scan_id
    if current_session().active_job_id:
        job = current_session().store.get_job(current_session().active_job_id)
        if job:
            return {
                "scan_id": job.scan_id,
                "staged": True,
                "file_name": job.file_name,
                "size_bytes": job.file_size_bytes,
                "sha256": job.sha256,
                "has_scan": job.scan_result is not None,
                "has_cdr": job.cdr_audit is not None,
                "has_sanitized": job.sanitized_bytes is not None,
            }
    return {
        "scan_id": None,
        "staged": False,
        "file_name": "",
        "size_bytes": 0,
        "sha256": "",
        "has_scan": False,
        "has_cdr": False,
        "has_sanitized": False,
    }


@production_router.get("/api/scans")
def list_scans(batch_id: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
    jobs = current_session().store.list_jobs(batch_id=batch_id, limit=limit)
    return [j.to_summary() for j in jobs]


@production_router.get("/api/scans/{scan_id}")
def get_scan_detail(scan_id: str, include_preview_images: bool = True) -> dict[str, Any]:
    job = current_session().store.get_job(scan_id)
    if not job:
        raise HTTPException(status_code=404, detail="scan_job_not_found")
    detail = job.to_detail()
    scan_res = detail.get("scan_result")
    cdr_dict = detail.get("cdr_audit") if isinstance(detail.get("cdr_audit"), dict) else None
    if scan_res and isinstance(scan_res, dict):
        scan_res["ai_threat_explanation"] = ai_explainer.explain_threat(scan_res, cdr_audit=cdr_dict)
    if cdr_dict is not None and not include_preview_images:
        omit_preview_images(cdr_dict)
    return detail


@production_router.delete("/api/scans/{scan_id}")
def delete_scan(scan_id: str) -> dict[str, bool]:
    deleted = current_session().store.delete_job(scan_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="scan_job_not_found")
    return {"deleted": True}


_BATCH_SCAN_CONCURRENCY = 4


@production_router.post("/api/scan")
async def scan_uploaded_file(
    request: Request,
    upload_encoding: Annotated[str | None, Header(alias="X-MalPDF-Upload-Encoding")] = None,
    password: Annotated[str | None, Query()] = None,
    tier2_triage: Annotated[bool | None, Query()] = None,
) -> dict[str, Any]:
    parsed = await stream_scan_upload_request(request, MAX_UPLOAD_BYTES, upload_encoding)
    effective_password = parsed.form_fields.get("password") if "password" in parsed.form_fields else password
    effective_tier2 = (
        parse_optional_bool_flag(parsed.form_fields.get("tier2_triage"))
        if "tier2_triage" in parsed.form_fields
        else tier2_triage
    )
    job = current_session().store.create_job(raw_bytes=parsed.content, file_name=parsed.filename, sha256=parsed.sha256)
    current_session().active_job_id = job.scan_id
    current_session().store.set_status(job.scan_id, "SCANNING")
    scan_kw: dict[str, Any] = {"password": effective_password}
    if effective_tier2 is not None:
        scan_kw["tier2_triage"] = effective_tier2
    try:
        scan_res = await run_in_threadpool(scanner.scan_bytes, parsed.content, parsed.filename, True, **scan_kw)
    except (ValueError, RuntimeError) as exc:
        detail = str(exc).replace(effective_password, "[redacted]") if effective_password else str(exc)
        current_session().store.set_status(job.scan_id, "FAILED", error=detail)
        raise HTTPException(status_code=422 if isinstance(exc, ValueError) else 503, detail=detail) from None
    current_session().store.attach_scan_result(job.scan_id, scan_res)
    res_dict = scan_res.to_dict()
    res_dict["scan_id"] = job.scan_id
    res_dict["ai_threat_explanation"] = ai_explainer.explain_threat(res_dict)
    return res_dict


@production_router.post("/api/scan/batch")
async def scan_batch_files(
    request: Request,
    upload_encoding: Annotated[str | None, Header(alias="X-MalPDF-Upload-Encoding")] = None,
    tier2_triage: Annotated[bool | None, Query()] = None,
) -> list[dict[str, Any]]:
    session = current_session()
    batch_token = f"batch-{int(time.time())}"
    sem = asyncio.Semaphore(_BATCH_SCAN_CONCURRENCY)
    scheduled: list[asyncio.Task[dict[str, Any]]] = []
    scan_kw: dict[str, Any] = {"tier2_triage": tier2_triage} if tier2_triage is not None else {}

    async def _failed_item(file_name: str, detail: str) -> dict[str, Any]:
        return {"file_name": file_name, "error": detail, "status": "FAILED"}

    async def _scan_one(job: ScanJob, content: bytes, filename: str) -> dict[str, Any]:
        async with sem:
            try:
                scan_res = await run_in_threadpool(scanner.scan_bytes, content, filename, True, **scan_kw)
                session.store.attach_scan_result(job.scan_id, scan_res)
                res_dict = scan_res.to_dict()
                res_dict["scan_id"] = job.scan_id
                res_dict["ai_threat_explanation"] = ai_explainer.explain_threat(res_dict)
                return res_dict
            except Exception as exc:
                session.store.set_status(job.scan_id, "FAILED", error=str(exc))
                return {"file_name": filename, "scan_id": job.scan_id, "error": str(exc), "status": "FAILED"}

    def _on_part_complete(
        _part_idx: int,
        filename: str,
        content: bytes | None,
        sha256_hex: str | None,
        error: Exception | None,
    ) -> None:
        if error is not None or content is None:
            detail = str(error.detail) if isinstance(error, HTTPException) else str(error or "empty_upload")
            scheduled.append(asyncio.create_task(_failed_item(filename, detail)))
            return
        job = session.store.create_job(raw_bytes=content, file_name=filename, batch_id=batch_token, sha256=sha256_hex)
        session.active_job_id = job.scan_id
        session.store.set_status(job.scan_id, "SCANNING")
        scheduled.append(asyncio.create_task(_scan_one(job, content, filename)))

    try:
        await stream_batch_scan_request(request, MAX_UPLOAD_BYTES, upload_encoding, _on_part_complete)
    except Exception:
        for task in scheduled:
            task.cancel()
        if scheduled:
            await asyncio.gather(*scheduled, return_exceptions=True)
        raise
    if not scheduled:
        return []
    return list(await asyncio.gather(*scheduled))


@production_router.post("/api/ai/chat", response_model=None)
def ai_chat_about_scan(payload: dict[str, Any]) -> dict[str, Any] | Response:
    scan_id = payload.get("scan_id")
    question = str(payload.get("question", "")).strip()
    if not question:
        raise HTTPException(status_code=400, detail="question_empty")
    cloud_requested = payload.get("mode") == "cloud"
    if cloud_requested and len(question) > 2000:
        raise HTTPException(status_code=400, detail="question_too_long")
    job = current_session().store.get_job(scan_id) if scan_id else _get_active_or_latest_job()
    if not job or not job.scan_result:
        raise HTTPException(status_code=404, detail="no_scan_data_for_ai_analysis")
    scan_dict = job.scan_result.to_dict()
    cdr_dict = (
        job.cdr_audit.to_dict()
        if job.cdr_audit is not None and hasattr(job.cdr_audit, "to_dict")
        else (job.cdr_audit if isinstance(job.cdr_audit, dict) else None)
    )
    lang = normalize_lang(payload.get("lang"))
    system_prompt = CLIENT_LLM_SYSTEM_PROMPT_EN if lang == "en" else CLIENT_LLM_SYSTEM_PROMPT
    answer = ai_explainer.answer_question(scan_dict, question, cdr_audit=cdr_dict, lang=lang)
    compact_ctx = ai_explainer.build_compact_llm_context(scan_dict, cdr_audit=cdr_dict, lang=lang)
    resolved_model: str | None = None
    if cloud_requested:
        if payload.get("stream") is True:
            stream = cloud_stream_response(question, compact_ctx, system_prompt)
            if stream is None:
                raise HTTPException(status_code=503, detail="cloud_ai_unavailable")
            return stream
        cloud_result = cloud_answer_with_model(question, compact_ctx, system_prompt)
        if cloud_result is None:
            raise HTTPException(status_code=503, detail="cloud_ai_unavailable")
        answer, resolved_model = cloud_result
    return {
        "scan_id": job.scan_id,
        "file_name": job.file_name,
        "question": question,
        "lang": lang,
        "answer": answer,
        "mode": "cloud" if cloud_requested else "deterministic_fallback",
        "model": resolved_model if cloud_requested else None,
        "llm_compact_context": compact_ctx,
        "llm_system_prompt": system_prompt,
        "preferred_webllm_model": DEFAULT_WEBLLM_MODEL,
        "fallback_webllm_model": FALLBACK_WEBLLM_MODEL,
    }


@production_router.post("/api/xai/ablate")
async def ablate_graph_node(
    node_id: str = Form(...),
    scan_id: str | None = Form(default=None),
    ablate_mode: str = Form(default="auto"),
    exclude_node_ids: str | None = Form(default=None),
) -> dict[str, Any]:
    job = _get_active_or_latest_job(scan_id)
    parsed_excludes = [x.strip() for x in exclude_node_ids.split(",") if x.strip()] if exclude_node_ids else None
    try:
        res = await run_in_threadpool(
            scanner.ablate_node,
            job.raw_bytes,
            node_id,
            job.file_name,
            ablate_mode,
            parsed_excludes,
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    current_session().store.record_audit(
        "XAI_ABLATION",
        {
            "scan_id": job.scan_id,
            "file_name": job.file_name,
            "target_node_id": res["target_node_id"],
            "verdict": res["verdict_after"],
            "prob_before": res["prob_before"],
            "prob_after": res["prob_after"],
            "prob_delta": res["prob_delta"],
            "latency_ms": res["latency_ms"],
            "ablation_method": res["ablation_method"],
            "action": (
                f"{'Gỡ thử trên bản sao' if res['ablation_method'] == 'pikepdf_binary_excision' else 'Che nút trong mô hình'}: "
                f"{res['target_node_id']} ({res['prob_delta'] * 100:+.2f} điểm %)"
            ),
        },
    )
    return res


@production_router.post("/api/disarm")
async def disarm_pdf(
    file: UploadFile | None = File(default=None),
    include_preview_images: bool = True,
    password: Annotated[str | None, Form()] = None,
    mode: str = "full",
) -> dict[str, Any]:
    if mode not in {"full", "minimal_cut"}:
        raise HTTPException(status_code=400, detail="invalid_disarm_mode")
    if file is not None:
        content = await file.read()
        _validate_pdf_bytes(content)
        filename = Path(file.filename or "uploaded_document.pdf").name
        job = current_session().store.create_job(raw_bytes=content, file_name=filename)
        current_session().active_job_id = job.scan_id
    else:
        job = _get_active_or_latest_job()
    return await run_in_threadpool(_execute_disarm_for_job, job, include_preview_images, password=password, mode=mode)


@production_router.post("/api/disarm/{scan_id}")
def disarm_specific_job(
    scan_id: str,
    include_preview_images: bool = True,
    password: Annotated[str | None, Form()] = None,
    mode: str = "full",
) -> dict[str, Any]:
    if mode not in {"full", "minimal_cut"}:
        raise HTTPException(status_code=400, detail="invalid_disarm_mode")
    job = current_session().store.get_job(scan_id)
    if not job:
        raise HTTPException(status_code=404, detail="scan_job_not_found")
    return _execute_disarm_for_job(job, include_preview_images, password=password, mode=mode)


def _execute_disarm_for_job(
    job: ScanJob, include_preview_images: bool = True, *, password: str | None = None, mode: str = "full"
) -> dict[str, Any]:
    raw_bytes = job.raw_bytes
    filename = job.file_name
    scan_res = job.scan_result
    attempt_id: int | None = None
    try:
        if scan_res is None or (
            password is not None and scan_res.forensic_dossier.get("encryption_analysis", {}).get("password_locked")
        ):
            scan_res = scanner.scan_bytes(raw_bytes, file_name=filename, explain=True, password=password)
            current_session().store.attach_scan_result(job.scan_id, scan_res)
        pre_scan = scan_res.to_dict()
        attempt_id = current_session().store.begin_disarm(job.scan_id)
        sanitized_bytes, audit = disarmer.sanitize_bytes(
            raw_bytes,
            file_name=filename,
            password=password,
            mode=mode,
            rescore_fn=(
                lambda candidate: scanner.scan_bytes(
                    candidate, file_name=f"cf_{filename}", explain=False, password=password, tier2_triage=False
                ).to_dict()
            )
            if mode == "minimal_cut"
            else None,
        )
        post_scan = scanner.scan_bytes(sanitized_bytes, file_name=f"sanitized_{filename}", explain=True)
    except Exception as exc:
        detail = str(exc).replace(password, "[redacted]") if password else str(exc)
        current_session().store.set_status(job.scan_id, "FAILED", error=detail, attempt_id=attempt_id)
        raise HTTPException(status_code=422, detail=detail) from None
    pre_dossier = pre_scan.get("forensic_dossier", {}) or {}
    audit_dict = audit.to_dict()
    audit_dict["scan_id"] = job.scan_id
    audit_dict["post_scan_verification"] = {
        "verdict_before": pre_scan.get("verdict", "UNKNOWN"),
        "verdict_after": post_scan.verdict,
        "prediction_available": bool(post_scan.prediction_available),
        "prob_before": pre_scan.get("malware_probability"),
        "prob_after": post_scan.malware_probability,
        "scripts_before": len(pre_dossier.get("threat_scripts", [])),
        "scripts_after": len(post_scan.forensic_dossier.get("threat_scripts", [])),
        "triggers_before": sum(bool(item.get("is_threat_trigger")) for item in pre_dossier.get("trigger_objects", [])),
        "triggers_after": sum(
            bool(item.get("is_threat_trigger")) for item in post_scan.forensic_dossier.get("trigger_objects", [])
        ),
        "ood_before": pre_scan.get("ood_score", 0.0),
        "ood_after": post_scan.ood_score,
        "rescan_latency_ms": post_scan.latency_ms,
        "integrity_assertions": {
            "size_retained_over_80pct": len(sanitized_bytes) > 0.8 * len(raw_bytes),
            "pages_equal": audit.sanitized_pages == audit.original_pages,
            "text_stream_intact": audit.text_integrity_verified,
            "content_streams_preserved": audit.content_streams_preserved,
            "resources_preserved": audit.resources_preserved,
        },
    }
    approved = current_session().store.attach_sanitized(
        job.scan_id, sanitized_bytes, audit, audit_dict["post_scan_verification"], attempt_id=attempt_id
    )
    if not approved:
        audit.is_sanitized = False
        audit.quarantine_recommended = True
        audit_dict["is_sanitized"] = False
        audit_dict["quarantine_recommended"] = True
    audit_dict["status"] = "DISARMED" if approved else "FAILED"
    audit_dict["download_ready"] = approved
    audit_dict["ai_threat_explanation"] = ai_explainer.explain_threat(pre_scan, cdr_audit=audit_dict)
    if not include_preview_images:
        omit_preview_images(audit_dict)
    return audit_dict


@production_router.get("/api/download/sanitized")
def download_sanitized() -> Response:
    job = _get_active_or_latest_job()
    if not job.sanitized_bytes:
        raise HTTPException(status_code=409, detail="no_sanitized_output_run_disarm_first")
    return sanitized_pdf_response(job.sanitized_bytes, job.file_name)


@production_router.get("/api/download/sanitized/{scan_id}")
@production_router.get("/api/disarm/download/{scan_id}")
def download_sanitized_by_id(scan_id: str) -> Response:
    job = current_session().store.get_job(scan_id)
    if not job:
        raise HTTPException(status_code=404, detail="scan_job_not_found")
    if not job.sanitized_bytes:
        raise HTTPException(status_code=409, detail="no_sanitized_output_run_disarm_first")
    return sanitized_pdf_response(job.sanitized_bytes, job.file_name)


@production_router.get("/api/diff/render")
@production_router.get("/api/diff/render/{scan_id}")
def render_visual_diff(scan_id: str = "latest", page: int = Query(default=0)) -> dict[str, Any]:
    if scan_id == "latest":
        job = _get_active_or_latest_job()
    else:
        job = current_session().store.get_job(scan_id)
    if not job:
        raise HTTPException(status_code=404, detail="scan_job_not_found")
    orig_key = f"{job.sha256}:orig"
    clean_sha = job.cdr_audit.sha256_after if job.cdr_audit else "none"
    clean_key = f"{clean_sha}:clean"
    orig_b64, total_orig = _render_page_png_base64(job.raw_bytes, page_idx=page, cache_key=orig_key)
    clean_b64, total_clean = _render_page_png_base64(job.sanitized_bytes or b"", page_idx=page, cache_key=clean_key)
    return {
        "scan_id": job.scan_id,
        "page": page,
        "total_pages": max(total_orig, total_clean),
        "original_render_uri": orig_b64,
        "sanitized_render_uri": clean_b64,
        "is_disarmed": job.sanitized_bytes is not None,
    }


def _wrap_pdf_bytes_as_rfc822_eml(pdf_bytes: bytes, pdf_filename: str) -> bytes:
    msg = MIMEMultipart()
    msg["From"] = "sender@local.invalid"
    msg["To"] = "recipient@local.invalid"
    msg["Subject"] = f"[Kiểm tra đính kèm PDF] {pdf_filename}"
    msg["Message-ID"] = f"<eml-{hashlib.sha256(pdf_bytes).hexdigest()[:12]}@malpdf.local.invalid>"
    msg.attach(MIMEText(f"Email đính kèm tài liệu PDF: {pdf_filename}", "plain", "utf-8"))
    part = MIMEApplication(pdf_bytes, _subtype="pdf")
    part.add_header("Content-Disposition", "attachment", filename=pdf_filename)
    msg.attach(part)
    return msg.as_bytes()


def _process_and_store_eml(raw_eml_bytes: bytes, filename: str, source: str) -> dict[str, Any]:
    job_id = f"eml-{int(time.time())}-{hashlib.sha256(raw_eml_bytes).hexdigest()[:8]}"
    gateway = MailGatewayFilter(
        scanner_engine=scanner,
        disarmer=disarmer,
        quarantine_dir=current_session().quarantine_dir,
        device=str(scanner.device),
    )
    sanitized_eml_bytes, report = gateway.process_email_bytes(raw_eml_bytes)
    report.source = source
    current_session().eml_store[job_id] = (sanitized_eml_bytes, report)
    current_session().store.record_audit(
        "EML_INSPECTION",
        {
            "job_id": job_id,
            "filename": filename,
            "file_name": filename,
            "subject": report.subject,
            "sender": report.sender if source == "uploaded_eml" else None,
            "source": source,
            "verdict": "UNAVAILABLE"
            if report.unavailable_attachments
            else "MALICIOUS"
            if report.malicious_attachments > 0
            else "UNAVAILABLE"
            if report.action_taken == "QUARANTINED_PASSWORD_LOCKED"
            else "BENIGN"
            if report.total_attachments
            else "NOT_SCANNED",
            "attachments_count": report.total_attachments,
            "malicious_count": report.malicious_attachments,
            "latency_ms": report.processing_latency_ms,
            "action": report.action_taken,
        },
    )
    rep_dict = report.to_dict()
    rep_dict["eml_job_id"] = job_id
    rep_dict["filename"] = filename
    rep_dict["has_sanitized_eml"] = report.unavailable_attachments == 0
    rep_dict["action"] = {
        "DISARMED_AND_QUARANTINED": "SANITIZED_ATTACHMENT",
        "PASSED": "DELIVERED_CLEAN",
    }.get(report.action_taken, report.action_taken)
    return rep_dict


@production_router.post("/api/gateway/inspect-eml")
async def inspect_eml_file(file: UploadFile = File(...)) -> dict[str, Any]:
    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="empty_eml_upload")
    filename = Path(file.filename or "inbound_email.eml").name
    if PDF_MAGIC in raw_bytes[:PDF_MAGIC_SEARCH_WINDOW] and b"Content-Type:" not in raw_bytes[:1024]:
        raw_eml_bytes = _wrap_pdf_bytes_as_rfc822_eml(raw_bytes, filename)
        return await run_in_threadpool(
            _process_and_store_eml, raw_eml_bytes, f"{Path(filename).stem}.eml", "generated_from_pdf"
        )
    return await run_in_threadpool(_process_and_store_eml, raw_bytes, filename, "uploaded_eml")


@production_router.post("/api/gateway/inspect-job")
@production_router.post("/api/gateway/inspect-job/{scan_id}")
async def inspect_staged_job_as_eml(scan_id: str | None = None) -> dict[str, Any]:
    job = _get_active_or_latest_job(scan_id)
    raw_eml_bytes = _wrap_pdf_bytes_as_rfc822_eml(job.raw_bytes, job.file_name)
    eml_filename = f"{Path(job.file_name).stem}.eml"
    return await run_in_threadpool(_process_and_store_eml, raw_eml_bytes, eml_filename, "generated_from_pdf")


@production_router.get("/api/gateway/download/eml/{job_id}")
def download_sanitized_eml(job_id: str) -> Response:
    if job_id not in current_session().eml_store:
        raise HTTPException(status_code=404, detail="eml_job_not_found")
    eml_bytes, rep = current_session().eml_store[job_id]
    if rep.unavailable_attachments:
        raise HTTPException(status_code=409, detail="email_held_for_review")
    safe_name = f"sanitized_{job_id}.eml"
    return Response(
        content=eml_bytes,
        media_type="message/rfc822",
        headers={"Content-Disposition": f'attachment; filename="{safe_name}"'},
    )


@production_router.get("/api/gateway/history")
def gateway_history() -> dict[str, Any]:
    records = [
        _gateway_record(report, job_id, report.subject, 0)
        for job_id, (_, report) in current_session().eml_store.items()
    ]
    reports = [report for _, report in current_session().eml_store.values()]
    intercepted = sum(
        report.malicious_attachments > 0 or report.action_taken == "QUARANTINED_PASSWORD_LOCKED" for report in reports
    )
    held = sum(report.action_taken == "HELD_FOR_REVIEW" for report in reports)
    return {
        "results": records,
        "summary": {
            "total_emails": len(reports),
            "intercepted_threats": intercepted,
            "passed_clean": sum(report.action_taken == "PASSED" for report in reports),
            "held_for_review": held,
            "avg_latency_ms": round(sum(report.processing_latency_ms for report in reports) / len(reports), 2)
            if reports
            else None,
        },
    }


@production_router.get("/api/quarantine/list")
def list_quarantine() -> list[dict[str, Any]]:
    return current_session().store.list_quarantine()


@production_router.get("/api/quarantine/download/{stored_name}")
def download_quarantined_file(stored_name: str) -> Response:
    content = current_session().store.get_quarantine_bytes(stored_name)
    if not content:
        raise HTTPException(status_code=404, detail="quarantine_item_not_found")
    return Response(
        content=content,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{stored_name}"'},
    )


@production_router.get("/api/audit/logs")
def get_siem_audit_logs() -> dict[str, Any]:
    logs = current_session().store.get_audit_logs(limit=200)
    threats = sum(
        1 for e in logs if e.get("details", {}).get("verdict") == "MALICIOUS" or e.get("event") == "QUARANTINE_ISOLATED"
    )
    disarmed = sum(1 for e in logs if e.get("event") == "DISARM_COMPLETED")
    avg_lat = None
    latencies = [
        e.get("details", {}).get("latency_ms")
        for e in logs
        if isinstance(e.get("details", {}).get("latency_ms"), (int, float))
    ]
    if latencies:
        avg_lat = round(sum(latencies) / len(latencies), 2)
    return {
        "logs": logs,
        "stats": {
            "total_events": len(logs),
            "threats_flagged": threats,
            "files_disarmed": disarmed,
            "avg_latency_ms": avg_lat,
        },
    }


@production_router.get("/api/audit/export")
def export_session_audit_siem(
    format: str = Query(default="cef"),
    limit: int = Query(default=100, ge=1, le=500),
) -> Response:
    session = current_session()
    logs = session.store.get_audit_logs(limit=limit)
    return render_siem_export_response(enrich_session_audit_events(logs, session.store), format)


@production_router.get("/api/report/export")
def export_forensic_report(scan_id: str | None = None) -> Response:
    job = _get_active_or_latest_job(scan_id)
    if not job.scan_result:
        raise HTTPException(status_code=409, detail="no_scan_result_available")
    sha_short = (job.sha256 or "report")[:10]
    cdr_export = job.cdr_audit.to_dict() if job.cdr_audit else None
    if cdr_export:
        cdr_export["page_previews"] = [
            {k: v for k, v in p.items() if k != "image_data_uri"} for p in cdr_export.get("page_previews", [])
        ]
    report_payload = {
        "platform": "MalPDF DeepDetection - ONNX Runtime Production Dossier",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "runtime": f"onnxruntime {ort.__version__}",
        "scan_id": job.scan_id,
        "file_name": job.file_name,
        "sha256": job.sha256,
        "model_checkpoint": scanner.model_path.name if scanner.model_path else None,
        "weights_loaded": scanner.weights_loaded,
        "scan_result": job.scan_result.to_dict(),
        "cdr_audit": cdr_export,
        "recent_audit_events": current_session().store.get_audit_logs(limit=20),
    }
    json_bytes = json.dumps(report_payload, indent=2, ensure_ascii=False).encode("utf-8")
    return Response(
        content=json_bytes,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="forensic_dossier_{sha_short}.json"'},
    )


api_v1_router = build_api_v1_router(
    lambda: scanner,
    lambda: disarmer,
    lambda: MAX_UPLOAD_BYTES,
    lambda: QUARANTINE_DIR,
)

app = FastAPI(title="MalPDF DeepDetection Production ONNX")
app.include_router(api_v1_router)
app.include_router(production_router)
