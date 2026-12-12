from __future__ import annotations

import base64
from collections import deque
from collections.abc import Callable
from datetime import datetime, timezone
from email.mime.application import MIMEApplication
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
import hashlib
import http.client
import json
from pathlib import Path
import re
import ssl
import tempfile
import threading
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.openapi.utils import get_openapi
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from malpdf.api_v1.access_guard import StatelessV1Route, configured_v1_auth_mode, verify_v1_api_key
from malpdf.api_v1.siem_formats import (
    format_cef,
    format_ocsf_event,
    format_ocsf_ndjson,
    format_stix_bundle,
    format_syslog_rfc5424,
)
from malpdf.api_v1.webhook import WebhookBlockedError, dispatch_webhook
from malpdf.gateway.mail_filter import MailGatewayFilter

PDF_MAGIC = b"%PDF-"
PDF_MAGIC_SEARCH_WINDOW = 1024
SCHEMA_VERSION = "malpdf.api.v1"
SUPPORTED_SIEM_FORMATS = ("cef", "syslog", "ocsf", "stix")
API_V1_CHANNELS = (
    "rest_api_v1",
    "python_sdk",
    "js_sdk",
    "cli_sarif_watcher",
    "smtp_inline_relay",
    "icap_rfc3507",
    "chrome_extension_mv3",
    "siem_cef_syslog_ocsf_stix",
    "hmac_webhook",
)
_MAX_TENANTS = 64
_MAX_EVENTS_PER_TENANT = 200
_SAFE_EVENT_TYPE_RE = re.compile(r"^[A-Z0-9_]{1,64}$")
_DOCS_CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'"


class WebhookTestRequest(BaseModel):
    target_url: str | None = Field(default=None)
    secret: str | None = Field(default=None)
    event_type: str = Field(default="THREAT_DETECTED")
    dry_run: bool = Field(default=True)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _sanitize_filename(raw_name: str | None, fallback: str = "document.pdf") -> str:
    cleaned = str(raw_name or "").replace("\r", "").replace("\n", "").replace('"', "").replace("\\", "/").strip()
    leaf = Path(cleaned).name if cleaned else ""
    return leaf if leaf and leaf not in {".", ".."} else fallback


def _parse_bool_flag(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in {"1", "true", "yes", "on"}:
        return True
    if text in {"0", "false", "no", "off"}:
        return False
    return default


def _validate_pdf_bytes(content: bytes, max_bytes: int) -> None:
    if not content:
        raise HTTPException(status_code=400, detail="empty_upload")
    if len(content) > max_bytes:
        raise HTTPException(status_code=413, detail="size_limit_exceeded")
    if PDF_MAGIC not in content[:PDF_MAGIC_SEARCH_WINDOW]:
        raise HTTPException(status_code=415, detail="not_a_pdf_missing_header")


async def _read_upload_or_raw(
    request: Request,
    *,
    max_bytes: int,
    default_filename: str,
) -> tuple[bytes, str, dict[str, str]]:
    content_type = (request.headers.get("content-type") or "").lower()
    header_filename = request.headers.get("x-malpdf-filename")
    form_fields: dict[str, str] = {}

    if content_type.startswith("multipart/form-data"):
        raw_cl = request.headers.get("content-length")
        if raw_cl:
            try:
                if int(raw_cl) > max_bytes + 2 * 1024 * 1024:
                    raise HTTPException(status_code=413, detail="size_limit_exceeded")
            except ValueError:
                pass
        form = await request.form()
        try:
            upload = form.get("file")
            for key, val in form.multi_items():
                if isinstance(val, str):
                    form_fields[key] = val
            if upload is None or not hasattr(upload, "read"):
                raise HTTPException(status_code=400, detail="missing_file_field")
            content = await upload.read(max_bytes + 1)
            if len(content) > max_bytes:
                raise HTTPException(status_code=413, detail="size_limit_exceeded")
            filename = _sanitize_filename(getattr(upload, "filename", None) or header_filename, default_filename)
            return content, filename, form_fields
        finally:
            await form.close()

    raw_cl = request.headers.get("content-length")
    if raw_cl:
        try:
            if int(raw_cl) > max_bytes:
                raise HTTPException(status_code=413, detail="size_limit_exceeded")
        except ValueError:
            pass

    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(status_code=413, detail="size_limit_exceeded")
        chunks.append(chunk)
    filename = _sanitize_filename(header_filename, default_filename)
    return b"".join(chunks), filename, form_fields


def _wrap_pdf_as_eml(pdf_bytes: bytes, pdf_filename: str) -> bytes:
    msg = MIMEMultipart()
    msg["From"] = "sender@local.invalid"
    msg["To"] = "recipient@local.invalid"
    msg["Subject"] = f"[MalPDF API v1] {pdf_filename}"
    msg["Message-ID"] = f"<eml-{hashlib.sha256(pdf_bytes).hexdigest()[:12]}@malpdf.local.invalid>"
    msg.attach(MIMEText(f"Attached PDF document: {pdf_filename}", "plain", "utf-8"))
    part = MIMEApplication(pdf_bytes, _subtype="pdf")
    part.add_header("Content-Disposition", "attachment", filename=pdf_filename)
    msg.attach(part)
    return msg.as_bytes()


def _content_disposition_attachment(filename: str) -> str:
    safe_ascii = re.sub(r"[^A-Za-z0-9._-]", "_", filename) or "document.pdf"
    encoded = quote(filename, safe="")
    return f"attachment; filename=\"{safe_ascii}\"; filename*=UTF-8''{encoded}"


def _extract_conformal_info(dossier: dict[str, Any], score_source: str | None) -> tuple[dict[str, Any], str, bool]:
    conformal = dossier.get("conformal_analysis") if isinstance(dossier.get("conformal_analysis"), dict) else {}
    pred_set = conformal.get("prediction_set")
    if isinstance(pred_set, list) and pred_set:
        label = ",".join(str(item) for item in pred_set)
    else:
        label = str(conformal.get("conformal_state") or "UNKNOWN")
    policy_override = bool(conformal.get("policy_override", False)) or (
        score_source not in {None, "", "neural_calibrated"}
    )
    return conformal, label, policy_override


def _extract_triggers_and_tags(dossier: dict[str, Any], taxonomy: dict[str, Any]) -> tuple[list[str], list[str]]:
    triggers: list[str] = []
    for item in dossier.get("trigger_objects") or []:
        if isinstance(item, dict) and item.get("is_threat_trigger"):
            label = str(item.get("invoker") or item.get("object_id") or "").strip()
            if label:
                triggers.append(label)
    tags: list[str] = []
    for key in ("threat_categories", "behavior_tags"):
        for val in taxonomy.get(key) or []:
            text = str(val).strip()
            if text and text not in tags:
                tags.append(text)
    return triggers, tags


def _build_siem_bundle_dict(event: dict[str, Any]) -> dict[str, Any]:
    return {
        "cef": format_cef(event),
        "syslog_rfc5424": format_syslog_rfc5424(event),
        "ocsf": format_ocsf_event(event),
        "stix_bundle": format_stix_bundle([event]),
    }


def _strip_preview_images(audit_dict: dict[str, Any]) -> dict[str, Any]:
    cleaned = dict(audit_dict)
    if isinstance(cleaned.get("page_previews"), list):
        cleaned["page_previews"] = [
            {k: v for k, v in page.items() if k != "image_data_uri"}
            for page in cleaned["page_previews"]
            if isinstance(page, dict)
        ]
    return cleaned


def enrich_session_audit_events(logs: list[dict[str, Any]], store: Any | None) -> list[dict[str, Any]]:
    enriched: list[dict[str, Any]] = []
    for entry in logs:
        if not isinstance(entry, dict):
            continue
        details = dict(entry.get("details") or {}) if isinstance(entry.get("details"), dict) else {}
        scan_id = details.get("scan_id")
        if scan_id and store is not None and hasattr(store, "get_job"):
            job = store.get_job(str(scan_id))
            if job is not None:
                if not details.get("sha256") and getattr(job, "sha256", None):
                    details["sha256"] = job.sha256
                if not details.get("file_name") and getattr(job, "file_name", None):
                    details["file_name"] = job.file_name
                scan_res = getattr(job, "scan_result", None)
                if scan_res is not None:
                    score_source = getattr(scan_res, "score_source", None)
                    if score_source and not details.get("score_source"):
                        details["score_source"] = score_source
                    dossier = getattr(scan_res, "forensic_dossier", None)
                    taxonomy = getattr(scan_res, "threat_taxonomy", None)
                    dossier_dict = dossier if isinstance(dossier, dict) else {}
                    taxonomy_dict = taxonomy if isinstance(taxonomy, dict) else {}
                    _, conf_label, _ = _extract_conformal_info(dossier_dict, score_source)
                    triggers, tags = _extract_triggers_and_tags(dossier_dict, taxonomy_dict)
                    if conf_label and not details.get("conformal_label"):
                        details["conformal_label"] = conf_label
                    if triggers and "triggers" not in details:
                        details["triggers"] = triggers
                    if tags and "taxonomy_tags" not in details:
                        details["taxonomy_tags"] = tags
        enriched.append(
            {
                "event_id": entry.get("event_id"),
                "timestamp": entry.get("timestamp"),
                "event": entry.get("event"),
                "details": details,
            }
        )
    return enriched


def render_siem_export_response(events: list[dict[str, Any]], fmt: str) -> Response:
    normalized = str(fmt or "").strip().lower()
    if normalized == "cef":
        body = "\n".join(format_cef(ev) for ev in events)
        return Response(
            content=body,
            media_type="text/plain; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="malpdf_siem.cef"'},
        )
    if normalized == "syslog":
        body = "\n".join(format_syslog_rfc5424(ev) for ev in events)
        return Response(
            content=body,
            media_type="text/plain; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="malpdf_siem.syslog"'},
        )
    if normalized == "ocsf":
        body = format_ocsf_ndjson(events)
        return Response(
            content=body,
            media_type="application/x-ndjson; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="malpdf_siem.ocsf.ndjson"'},
        )
    if normalized == "stix":
        bundle = format_stix_bundle(events)
        body = json.dumps(bundle, indent=2, ensure_ascii=False)
        return Response(
            content=body,
            media_type="application/stix+json; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="malpdf_siem.stix.json"'},
        )
    raise HTTPException(status_code=400, detail="unsupported_siem_format")


def _build_docs_html() -> str:
    return """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>MalPDF DeepDetection — REST API v1 Reference</title>
<style>
  :root { color-scheme: light dark; --bg: #eef2f7; --card: #f8fafc; --fg: #0f172a; --muted: #475569; --accent: #0071e3; --border: #cbd5e1; --code-bg: #e2e8f0; }
  @media (prefers-color-scheme: dark) { :root { --bg: #0f172a; --card: #1e293b; --fg: #f8fafc; --muted: #94a3b8; --accent: #38bdf8; --border: #334155; --code-bg: #0b1120; } }
  body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, sans-serif; background: var(--bg); color: var(--fg); line-height: 1.55; }
  main { max-width: 960px; margin: 0 auto; padding: 32px 20px 64px; }
  h1 { margin: 0 0 8px; font-size: 1.75rem; }
  h2 { margin: 28px 0 12px; font-size: 1.15rem; }
  p { color: var(--muted); margin: 0 0 12px; }
  .links { display: flex; flex-wrap: wrap; gap: 12px; margin: 16px 0 24px; }
  .links a { color: var(--accent); text-decoration: none; font-weight: 600; padding: 6px 12px; border: 1px solid var(--border); border-radius: 8px; background: var(--card); }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px 18px; margin-bottom: 14px; }
  .method { display: inline-block; font-size: 0.75rem; font-weight: 700; padding: 2px 8px; border-radius: 6px; margin-right: 8px; background: var(--accent); color: #fff; }
  code, pre { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 0.88rem; }
  pre { background: var(--code-bg); padding: 12px; border-radius: 8px; overflow-x: auto; margin: 10px 0 0; }
</style>
</head>
<body>
<main>
  <h1>MalPDF DeepDetection — Stateless REST API v1</h1>
  <p>Machine-to-machine PDF malware detection, fail-closed Content Disarm &amp; Reconstruction (CDR), email gateway inspection, SIEM exporters (CEF, Syslog RFC 5424, OCSF v1.1, STIX 2.1), and HMAC-SHA256 webhooks.</p>
  <div class="links">
    <a href="/api/v1/openapi.json">OpenAPI 3.1.0 JSON</a>
    <a href="/api/v1/capabilities">Capabilities JSON</a>
    <a href="/ui">Forensic Dashboard UI</a>
  </div>
  <h2>Authentication &amp; Isolation</h2>
  <div class="card">
    <p>All <code>/api/v1/*</code> routes are stateless and never set or read browser session cookies. When <code>MALPDF_API_KEYS</code> is configured, send <code>X-API-Key: &lt;key&gt;</code> or <code>Authorization: Bearer &lt;key&gt;</code>.</p>
  </div>
  <h2>Endpoints</h2>
  <div class="card"><span class="method">GET</span><code>/api/v1/capabilities</code><p>Engine readiness, model version, active auth mode, supported channels, and SIEM formats.</p></div>
  <div class="card"><span class="method">POST</span><code>/api/v1/scan</code><p>Scan a PDF via <code>multipart/form-data</code> (<code>file</code>) or raw <code>application/pdf</code> (<code>X-MalPDF-Filename</code>). Optional query params: <code>explain</code>, <code>password</code>.</p><pre>curl -X POST -F "file=@sample.pdf" /api/v1/scan</pre></div>
  <div class="card"><span class="method">POST</span><code>/api/v1/disarm</code><p>Fail-closed in-place CDR sanitization with mandatory post-CDR neural rescan. Query params: <code>mode=full|minimal_cut</code>, <code>response_format=pdf|json</code>, <code>include_bytes=false</code>.</p><pre>curl -X POST -F "file=@sample.pdf" "/api/v1/disarm?response_format=pdf" -o sanitized.pdf</pre></div>
  <div class="card"><span class="method">POST</span><code>/api/v1/gateway/inspect-eml</code><p>Inspect and sanitize PDF attachments inside an RFC 822 <code>.eml</code> message. Query params: <code>response_format=json|eml</code>, <code>include_eml=false</code>.</p></div>
  <div class="card"><span class="method">GET</span><code>/api/v1/siem/export?format=cef|syslog|ocsf|stix&amp;limit=100</code><p>Export tenant-scoped events (authenticated mode) or a deterministic engine heartbeat (public mode).</p></div>
  <div class="card"><span class="method">POST</span><code>/api/v1/webhook/test</code><p>Sign and optionally deliver an HMAC-SHA256 webhook event (<code>dry_run=true</code> enforced in public mode; IP-pinned SSRF guard in authenticated mode).</p></div>
</main>
</body>
</html>
"""


def _pdf_upload_openapi_extra(description: str) -> dict[str, Any]:
    return {
        "requestBody": {
            "required": True,
            "description": description,
            "content": {
                "multipart/form-data": {
                    "schema": {
                        "type": "object",
                        "required": ["file"],
                        "properties": {
                            "file": {"type": "string", "format": "binary"},
                            "password": {"type": "string"},
                        },
                    }
                },
                "application/pdf": {
                    "schema": {"type": "string", "format": "binary"},
                },
            },
        }
    }


def _eml_upload_openapi_extra() -> dict[str, Any]:
    return {
        "requestBody": {
            "required": True,
            "description": "RFC 822 .eml message (multipart file upload or raw message/rfc822 body).",
            "content": {
                "multipart/form-data": {
                    "schema": {
                        "type": "object",
                        "required": ["file"],
                        "properties": {"file": {"type": "string", "format": "binary"}},
                    }
                },
                "message/rfc822": {"schema": {"type": "string", "format": "binary"}},
                "application/pdf": {"schema": {"type": "string", "format": "binary"}},
            },
        }
    }


def build_api_v1_router(
    get_scanner: Callable[[], Any],
    get_disarmer: Callable[[], Any],
    max_upload_bytes_getter: Callable[[], int],
    quarantine_dir_getter: Callable[[], Path | str] | None = None,
) -> APIRouter:
    router = APIRouter(prefix="/api/v1", route_class=StatelessV1Route, tags=["MalPDF API v1"])
    tenant_events: dict[str, deque[dict[str, Any]]] = {}
    tenant_lock = threading.RLock()
    docs_html = _build_docs_html()

    def _record_tenant_event(tenant_id: str | None, event: dict[str, Any]) -> None:
        if tenant_id is None:
            return
        with tenant_lock:
            buf = tenant_events.get(tenant_id)
            if buf is None:
                if len(tenant_events) >= _MAX_TENANTS:
                    oldest_key = next(iter(tenant_events))
                    del tenant_events[oldest_key]
                buf = deque(maxlen=_MAX_EVENTS_PER_TENANT)
                tenant_events[tenant_id] = buf
            buf.appendleft(event)

    def _get_tenant_events(tenant_id: str, limit: int) -> list[dict[str, Any]]:
        with tenant_lock:
            buf = tenant_events.get(tenant_id)
            if not buf:
                return []
            return list(buf)[:limit]

    @router.options("/{rest_of_path:path}", include_in_schema=False)
    def cors_preflight(rest_of_path: str) -> Response:
        _ = rest_of_path
        return Response(status_code=204)

    @router.get("/capabilities")
    def get_capabilities() -> dict[str, Any]:
        scanner = get_scanner()
        weights_loaded = bool(getattr(scanner, "weights_loaded", False))
        return {
            "schema_version": SCHEMA_VERSION,
            "status": "ready" if weights_loaded else "degraded",
            "model_version": str(getattr(scanner, "model_version", "PDF-TransGraph v4")),
            "weights_loaded": weights_loaded,
            "auth_mode": configured_v1_auth_mode(),
            "max_upload_bytes": int(max_upload_bytes_getter()),
            "channels": list(API_V1_CHANNELS),
            "siem_formats": list(SUPPORTED_SIEM_FORMATS),
            "endpoints": {
                "capabilities": "/api/v1/capabilities",
                "openapi": "/api/v1/openapi.json",
                "docs": "/api/v1/docs",
                "scan": "/api/v1/scan",
                "disarm": "/api/v1/disarm",
                "gateway_inspect_eml": "/api/v1/gateway/inspect-eml",
                "siem_export": "/api/v1/siem/export",
                "webhook_test": "/api/v1/webhook/test",
            },
        }

    @router.get("/openapi.json", include_in_schema=False)
    def get_v1_openapi() -> JSONResponse:
        schema = get_openapi(
            title="MalPDF DeepDetection API v1",
            version="1.0.0",
            openapi_version="3.1.0",
            description="Stateless M2M PDF Malware Detection, Fail-Closed CDR, Email Gateway, SIEM & Webhook API.",
            routes=router.routes,
        )
        components = schema.setdefault("components", {})
        components["securitySchemes"] = {
            "ApiKeyAuth": {"type": "apiKey", "in": "header", "name": "X-API-Key"},
            "BearerAuth": {"type": "http", "scheme": "bearer"},
        }
        return JSONResponse(schema)

    @router.get("/docs", response_class=HTMLResponse, include_in_schema=False)
    def get_v1_docs() -> HTMLResponse:
        return HTMLResponse(content=docs_html, headers={"Content-Security-Policy": _DOCS_CSP})

    @router.post("/scan", openapi_extra=_pdf_upload_openapi_extra("PDF payload via multipart file or application/pdf."))
    async def scan_pdf_v1(
        request: Request,
        explain: bool = Query(default=False),
        password: str | None = Query(default=None),
        tier2_triage: bool | None = Query(default=None),
    ) -> JSONResponse:
        _auth_mode, tenant_id = verify_v1_api_key(request)
        max_bytes = int(max_upload_bytes_getter())
        raw_bytes, filename, form_fields = await _read_upload_or_raw(
            request, max_bytes=max_bytes, default_filename="uploaded_document.pdf"
        )
        _validate_pdf_bytes(raw_bytes, max_bytes)
        effective_explain = _parse_bool_flag(form_fields.get("explain"), explain)
        effective_password = form_fields.get("password") if "password" in form_fields else password
        effective_tier2 = (
            _parse_bool_flag(form_fields.get("tier2_triage"), False) if "tier2_triage" in form_fields else tier2_triage
        )

        scanner = get_scanner()
        scan_kw: dict[str, Any] = {"password": effective_password}
        if effective_tier2 is not None:
            scan_kw["tier2_triage"] = effective_tier2
        try:
            scan_res = await run_in_threadpool(scanner.scan_bytes, raw_bytes, filename, effective_explain, **scan_kw)
        except (ValueError, RuntimeError) as exc:
            detail = str(exc).replace(effective_password, "[redacted]") if effective_password else str(exc)
            raise HTTPException(status_code=422 if isinstance(exc, ValueError) else 503, detail=detail) from None

        res_dict = scan_res.to_dict()
        dossier = res_dict.get("forensic_dossier") if isinstance(res_dict.get("forensic_dossier"), dict) else {}
        taxonomy = res_dict.get("threat_taxonomy") if isinstance(res_dict.get("threat_taxonomy"), dict) else {}
        conformal, conformal_label, policy_override = _extract_conformal_info(dossier, res_dict.get("score_source"))
        triggers, taxonomy_tags = _extract_triggers_and_tags(dossier, taxonomy)
        timestamp = _utc_now_iso()

        siem_event = {
            "event": "THREAT_DETECTED" if res_dict["verdict"] == "MALICIOUS" else "SCAN_COMPLETED",
            "timestamp": timestamp,
            "sha256": res_dict["sha256"],
            "file_name": filename,
            "verdict": res_dict["verdict"],
            "malware_probability": res_dict.get("malware_probability"),
            "score_source": res_dict.get("score_source") or "unknown",
            "conformal_label": conformal_label,
            "disarmed": False,
            "latency_ms": res_dict.get("latency_ms"),
            "triggers": triggers,
            "taxonomy_tags": taxonomy_tags,
        }
        _record_tenant_event(tenant_id, siem_event)

        forensic_summary = {
            "pages_count": res_dict.get("pages_count"),
            "pdf_version": res_dict.get("pdf_version"),
            "raw_entropy": res_dict.get("raw_entropy"),
            "script_count": dossier.get("script_count", len(dossier.get("threat_scripts") or [])),
            "suspicious_object_count": dossier.get("suspicious_object_count", len(triggers)),
            "triggers": triggers,
            "password_locked": bool((dossier.get("encryption_analysis") or {}).get("password_locked", False)),
            "prediction_available": bool(res_dict.get("prediction_available", True)),
            "prediction_blockers": list(res_dict.get("prediction_blockers") or []),
            "attack_path": dossier.get("attack_path_string"),
            "mitre_attack": [
                {"id": m.get("id"), "name": m.get("name"), "tactic": m.get("tactic")}
                for m in (taxonomy.get("mitre_attack") or [])
                if isinstance(m, dict)
            ],
        }

        payload: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "timestamp": timestamp,
            "sha256": res_dict["sha256"],
            "file_name": filename,
            "file_size_bytes": len(raw_bytes),
            "verdict": res_dict["verdict"],
            "malware_probability": res_dict.get("malware_probability"),
            "raw_model_probability": res_dict.get("raw_model_probability"),
            "score_source": res_dict.get("score_source"),
            "policy_override": policy_override,
            "confidence": res_dict.get("confidence"),
            "is_ood": res_dict.get("is_ood"),
            "ood_score": res_dict.get("ood_score"),
            "latency_ms": res_dict.get("latency_ms"),
            "prediction_available": bool(res_dict.get("prediction_available", True)),
            "prediction_blockers": list(res_dict.get("prediction_blockers") or []),
            "conformal": conformal,
            "threat_taxonomy": taxonomy,
            "forensic_summary": forensic_summary,
            "siem": _build_siem_bundle_dict(siem_event),
        }
        if effective_explain:
            payload["graph_nodes"] = res_dict.get("graph_nodes") or []
            payload["graph_edges"] = res_dict.get("graph_edges") or []
        if isinstance(dossier.get("tier2_semantic_triage"), dict):
            payload["tier2_semantic_triage"] = dossier["tier2_semantic_triage"]

        prob_val = res_dict.get("malware_probability")
        headers = {
            "X-MalPDF-Verdict": str(res_dict["verdict"]),
            "X-MalPDF-Probability": "" if prob_val is None else f"{float(prob_val):.6f}",
            "X-MalPDF-Conformal-Set": conformal_label,
            "X-MalPDF-Disarmed": "false",
            "X-MalPDF-SHA256": str(res_dict["sha256"]),
            "X-MalPDF-Score-Source": str(res_dict.get("score_source") or "unknown"),
        }
        return JSONResponse(content=payload, headers=headers)

    @router.post(
        "/disarm",
        response_model=None,
        openapi_extra=_pdf_upload_openapi_extra("PDF payload to sanitize with fail-closed CDR + neural rescan."),
    )
    async def disarm_pdf_v1(
        request: Request,
        mode: str = Query(default="full"),
        response_format: str = Query(default="pdf"),
        include_bytes: bool = Query(default=False),
        password: str | None = Query(default=None),
    ) -> Response:
        _auth_mode, tenant_id = verify_v1_api_key(request)
        max_bytes = int(max_upload_bytes_getter())
        raw_bytes, filename, form_fields = await _read_upload_or_raw(
            request, max_bytes=max_bytes, default_filename="uploaded_document.pdf"
        )
        _validate_pdf_bytes(raw_bytes, max_bytes)

        effective_mode = (form_fields.get("mode") or mode or "full").strip()
        if effective_mode not in {"full", "minimal_cut"}:
            raise HTTPException(status_code=400, detail="invalid_disarm_mode")
        effective_format = (form_fields.get("response_format") or response_format or "pdf").strip().lower()
        if effective_format not in {"pdf", "json"}:
            raise HTTPException(status_code=400, detail="invalid_response_format")
        effective_include_bytes = _parse_bool_flag(form_fields.get("include_bytes"), include_bytes)
        effective_password = form_fields.get("password") if "password" in form_fields else password

        scanner = get_scanner()
        disarmer = get_disarmer()

        def _run_disarm_pipeline() -> tuple[Any, bytes, Any, Any]:
            pre_scan = scanner.scan_bytes(raw_bytes, file_name=filename, explain=False, password=effective_password)
            sanitized_bytes, audit = disarmer.sanitize_bytes(
                raw_bytes,
                file_name=filename,
                password=effective_password,
                mode=effective_mode,
                rescore_fn=(
                    lambda candidate: scanner.scan_bytes(
                        candidate,
                        file_name=f"cf_{filename}",
                        explain=False,
                        password=effective_password,
                        tier2_triage=False,
                    ).to_dict()
                )
                if effective_mode == "minimal_cut"
                else None,
            )
            post_scan = scanner.scan_bytes(sanitized_bytes, file_name=f"sanitized_{filename}", explain=False)
            return pre_scan, sanitized_bytes, audit, post_scan

        try:
            pre_scan, sanitized_bytes, audit, post_scan = await run_in_threadpool(_run_disarm_pipeline)
        except Exception as exc:
            detail = str(exc).replace(effective_password, "[redacted]") if effective_password else str(exc)
            return JSONResponse(
                status_code=422,
                content={
                    "schema_version": SCHEMA_VERSION,
                    "is_sanitized": False,
                    "quarantine_recommended": True,
                    "detail": detail,
                },
            )

        orig_pages = int(getattr(audit, "original_pages", 0))
        san_pages = int(getattr(audit, "sanitized_pages", 0))
        size_ok = bool(sanitized_bytes) and len(sanitized_bytes) > 0.8 * len(raw_bytes)
        pages_positive = orig_pages > 0
        pages_equal = san_pages == orig_pages
        text_ok = bool(getattr(audit, "text_integrity_verified", False))
        audit_flag_ok = bool(getattr(audit, "is_sanitized", False))
        not_quarantined = not bool(getattr(audit, "quarantine_recommended", True))
        post_pred_ok = getattr(post_scan, "prediction_available", False) is True
        post_benign_ok = getattr(post_scan, "verdict", None) == "BENIGN"

        failed_checks: list[str] = []
        if not audit_flag_ok:
            failed_checks.append("audit_not_sanitized")
        if not not_quarantined:
            failed_checks.append("quarantine_recommended")
        if not pages_positive:
            failed_checks.append("original_pages_zero")
        if not pages_equal:
            failed_checks.append("page_count_mismatch")
        if not size_ok:
            failed_checks.append("size_retention_below_80pct")
        if not text_ok:
            failed_checks.append("text_integrity_failed")
        if not post_pred_ok:
            failed_checks.append("post_scan_prediction_unavailable")
        if not post_benign_ok:
            failed_checks.append("post_scan_not_benign")

        approved = not failed_checks
        post_scan_verification = {
            "verdict_before": pre_scan.verdict,
            "verdict_after": post_scan.verdict,
            "prediction_available": bool(post_scan.prediction_available),
            "prob_before": pre_scan.malware_probability,
            "prob_after": post_scan.malware_probability,
            "rescan_latency_ms": post_scan.latency_ms,
            "integrity_assertions": {
                "size_retained_over_80pct": size_ok,
                "pages_positive": pages_positive,
                "pages_equal": pages_equal,
                "text_stream_intact": text_ok,
                "content_streams_preserved": bool(getattr(audit, "content_streams_preserved", False)),
                "resources_preserved": bool(getattr(audit, "resources_preserved", False)),
            },
        }

        clean_sha256 = hashlib.sha256(sanitized_bytes).hexdigest() if sanitized_bytes else ""
        post_dossier = post_scan.forensic_dossier if isinstance(post_scan.forensic_dossier, dict) else {}
        _, post_conformal_label, _ = _extract_conformal_info(post_dossier, post_scan.score_source)
        timestamp = _utc_now_iso()
        siem_event = {
            "event": "DISARM_COMPLETED" if approved else "QUARANTINE_ISOLATED",
            "timestamp": timestamp,
            "sha256": clean_sha256 if approved else hashlib.sha256(raw_bytes).hexdigest(),
            "file_name": filename,
            "verdict": post_scan.verdict if approved else pre_scan.verdict,
            "malware_probability": post_scan.malware_probability if approved else pre_scan.malware_probability,
            "score_source": post_scan.score_source or "cdr_verified",
            "conformal_label": post_conformal_label,
            "disarmed": approved,
            "latency_ms": getattr(audit, "disarm_latency_ms", None),
            "triggers": list(getattr(audit, "removed_triggers", []) or []),
            "taxonomy_tags": ["cdr-disarmed"] if approved else ["cdr-quarantined"],
        }
        _record_tenant_event(tenant_id, siem_event)
        siem_bundle = _build_siem_bundle_dict(siem_event)
        audit_clean = _strip_preview_images(audit.to_dict())

        if not approved:
            audit_clean["is_sanitized"] = False
            audit_clean["quarantine_recommended"] = True
            detail = (
                "cdr_post_scan_verification_failed"
                if (audit_flag_ok and not_quarantined and pages_positive and pages_equal and size_ok and text_ok)
                else "cdr_integrity_or_quarantine_failed"
            )
            return JSONResponse(
                status_code=422,
                content={
                    "schema_version": SCHEMA_VERSION,
                    "is_sanitized": False,
                    "quarantine_recommended": True,
                    "detail": detail,
                    "failed_checks": failed_checks,
                    "audit": audit_clean,
                    "post_scan_verification": post_scan_verification,
                    "siem": siem_bundle,
                },
            )

        prob_after = post_scan.malware_probability
        headers = {
            "X-MalPDF-Verdict": "BENIGN",
            "X-MalPDF-Verdict-Before": str(pre_scan.verdict),
            "X-MalPDF-Verdict-After": "BENIGN",
            "X-MalPDF-Probability": "" if prob_after is None else f"{float(prob_after):.6f}",
            "X-MalPDF-Conformal-Set": post_conformal_label,
            "X-MalPDF-Disarmed": "true",
            "X-MalPDF-SHA256": clean_sha256,
            "X-MalPDF-Score-Source": str(post_scan.score_source or "unknown"),
        }
        if effective_format == "pdf":
            headers["Content-Disposition"] = _content_disposition_attachment(f"sanitized_{filename}")
            return Response(content=sanitized_bytes, media_type="application/pdf", headers=headers)

        json_body: dict[str, Any] = {
            **audit_clean,
            "schema_version": SCHEMA_VERSION,
            "is_sanitized": True,
            "quarantine_recommended": False,
            "sha256_after": clean_sha256,
            "post_scan_verification": post_scan_verification,
            "siem": siem_bundle,
        }
        if effective_include_bytes:
            json_body["sanitized_pdf_b64"] = base64.b64encode(sanitized_bytes).decode("ascii")
        return JSONResponse(content=json_body, headers=headers)

    @router.post(
        "/gateway/inspect-eml",
        response_model=None,
        openapi_extra=_eml_upload_openapi_extra(),
    )
    async def inspect_eml_v1(
        request: Request,
        response_format: str = Query(default="json"),
        include_eml: bool = Query(default=False),
    ) -> Response:
        _auth_mode, tenant_id = verify_v1_api_key(request)
        max_bytes = int(max_upload_bytes_getter())
        raw_bytes, filename, form_fields = await _read_upload_or_raw(
            request, max_bytes=max_bytes, default_filename="inbound_email.eml"
        )
        if not raw_bytes:
            raise HTTPException(status_code=400, detail="empty_eml_upload")

        effective_format = (form_fields.get("response_format") or response_format or "json").strip().lower()
        if effective_format not in {"json", "eml"}:
            raise HTTPException(status_code=400, detail="invalid_response_format")
        effective_include_eml = _parse_bool_flag(form_fields.get("include_eml"), include_eml)

        source = "uploaded_eml"
        raw_eml_bytes = raw_bytes
        if PDF_MAGIC in raw_bytes[:PDF_MAGIC_SEARCH_WINDOW] and b"Content-Type:" not in raw_bytes[:1024]:
            raw_eml_bytes = _wrap_pdf_as_eml(raw_bytes, filename)
            filename = f"{Path(filename).stem}.eml"
            source = "generated_from_pdf"

        scanner = get_scanner()
        disarmer = get_disarmer()
        base_quarantine = (
            Path(quarantine_dir_getter())
            if quarantine_dir_getter is not None
            else Path(tempfile.gettempdir()) / "malpdf_quarantine"
        )

        def _run_gateway() -> tuple[bytes, Any]:
            base_quarantine.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix="malpdf_v1_eml_", dir=str(base_quarantine)) as tmp_qdir:
                gateway = MailGatewayFilter(
                    scanner_engine=scanner,
                    disarmer=disarmer,
                    quarantine_dir=tmp_qdir,
                    device=str(getattr(scanner, "device", "cpu")),
                )
                return gateway.process_email_bytes(raw_eml_bytes)

        try:
            sanitized_eml_bytes, report = await run_in_threadpool(_run_gateway)
        except (ValueError, RuntimeError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None

        report.source = source
        overall_verdict = (
            "UNAVAILABLE"
            if report.unavailable_attachments > 0 or report.action_taken == "QUARANTINED_PASSWORD_LOCKED"
            else "MALICIOUS"
            if report.malicious_attachments > 0
            else "BENIGN"
        )
        any_disarmed = any(att.disarmed for att in report.attachments)
        primary_sha = report.attachments[0].sha256 if report.attachments else hashlib.sha256(raw_eml_bytes).hexdigest()
        max_prob = max(
            (float(att.malware_probability) for att in report.attachments if att.malware_probability is not None),
            default=None,
        )
        siem_event = {
            "event": "EML_INSPECTION",
            "timestamp": _utc_now_iso(),
            "sha256": primary_sha,
            "file_name": filename,
            "verdict": overall_verdict,
            "malware_probability": max_prob,
            "score_source": "mail_gateway",
            "conformal_label": report.action_taken,
            "disarmed": any_disarmed,
            "latency_ms": report.processing_latency_ms,
            "triggers": [],
            "taxonomy_tags": ["email-gateway"],
        }
        _record_tenant_event(tenant_id, siem_event)

        headers = {
            "X-MalPDF-Verdict": overall_verdict,
            "X-MalPDF-Probability": "" if max_prob is None else f"{max_prob:.6f}",
            "X-MalPDF-Conformal-Set": report.action_taken,
            "X-MalPDF-Disarmed": "true" if any_disarmed else "false",
            "X-MalPDF-SHA256": primary_sha,
            "X-MalPDF-Score-Source": "mail_gateway",
        }
        if effective_format == "eml":
            if report.unavailable_attachments > 0:
                raise HTTPException(status_code=409, detail="email_held_for_review")
            headers["Content-Disposition"] = _content_disposition_attachment(f"sanitized_{filename}")
            return Response(content=sanitized_eml_bytes, media_type="message/rfc822", headers=headers)

        rep_dict = report.to_dict()
        rep_dict["schema_version"] = SCHEMA_VERSION
        rep_dict["filename"] = filename
        rep_dict["siem"] = _build_siem_bundle_dict(siem_event)
        if effective_include_eml:
            rep_dict["sanitized_eml_b64"] = base64.b64encode(sanitized_eml_bytes).decode("ascii")
        return JSONResponse(content=rep_dict, headers=headers)

    @router.get("/siem/export")
    def export_siem_v1(
        request: Request,
        format: str = Query(default="cef"),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> Response:
        _auth_mode, tenant_id = verify_v1_api_key(request)
        if tenant_id is not None:
            events = _get_tenant_events(tenant_id, limit=limit)
        else:
            events = [
                {
                    "event_id": "heartbeat-public-open",
                    "event": "ENGINE_HEARTBEAT",
                    "timestamp": _utc_now_iso(),
                    "sha256": "",
                    "file_name": "engine_heartbeat",
                    "verdict": "BENIGN",
                    "malware_probability": 0.0,
                    "score_source": "health_probe",
                    "conformal_label": "HEARTBEAT",
                    "disarmed": False,
                    "latency_ms": 0.0,
                    "triggers": [],
                    "taxonomy_tags": ["heartbeat"],
                }
            ]
        return render_siem_export_response(events, format)

    @router.post("/webhook/test")
    async def test_webhook_v1(request: Request, body: WebhookTestRequest) -> dict[str, Any]:
        auth_mode, _tenant_id = verify_v1_api_key(request)
        event_type = str(body.event_type or "THREAT_DETECTED").strip().upper()
        if not _SAFE_EVENT_TYPE_RE.fullmatch(event_type):
            raise HTTPException(status_code=400, detail="invalid_webhook_event_type")

        target_url = body.target_url if body.target_url is not None else request.headers.get("x-webhook-url")
        secret = body.secret if body.secret is not None else request.headers.get("x-webhook-secret")
        is_threat = event_type in {"THREAT_DETECTED", "QUARANTINE_ISOLATED"}
        event_payload: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "event": event_type,
            "test_event": True,
            "timestamp": _utc_now_iso(),
            "sha256": "0" * 64,
            "file_name": "webhook_probe.pdf",
            "verdict": "MALICIOUS" if is_threat else "BENIGN",
            "malware_probability": 0.99 if is_threat else 0.01,
            "score_source": "webhook_test_probe",
            "disarmed": event_type == "DISARM_COMPLETED",
        }
        try:
            return await run_in_threadpool(
                dispatch_webhook,
                event_payload,
                target_url=target_url,
                secret=secret,
                auth_mode=auth_mode,
                dry_run=body.dry_run,
            )
        except WebhookBlockedError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            raise HTTPException(status_code=502, detail=f"webhook_delivery_failed:{type(exc).__name__}") from None

    return router
