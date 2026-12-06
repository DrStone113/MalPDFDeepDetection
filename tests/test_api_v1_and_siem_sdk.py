from __future__ import annotations

import base64
from email.mime.application import MIMEApplication
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import threading
from types import SimpleNamespace
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pikepdf
import pymupdf as fitz
import pytest

from malpdf.api_v1.siem_formats import (
    SyslogForwarder,
    format_cef,
    format_ocsf_ndjson,
    format_stix_bundle,
    format_syslog_rfc5424,
)
from malpdf.api_v1.webhook import sign_webhook_payload, verify_webhook_signature
from malpdf.cdr.fixtures import load_real_benign_bytes, load_real_threat_bytes

REPO_ROOT = Path(__file__).resolve().parents[1]
PYTHON_SDK_PATH = REPO_ROOT / "integrations" / "sdk" / "python" / "malpdf_client.py"
JS_SDK_PATH = REPO_ROOT / "integrations" / "sdk" / "js" / "malpdf-client.mjs"


def _load_python_sdk_module():
    spec = importlib.util.spec_from_file_location("malpdf_client_sdk", PYTHON_SDK_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _extract_pdf_pages_and_text(pdf_bytes: bytes) -> tuple[int, str]:
    with fitz.open(stream=pdf_bytes, filetype="pdf") as doc:
        return len(doc), "\n".join(page.get_text("text") for page in doc).strip()


def _make_eml_with_pdf(pdf_bytes: bytes, filename: str = "invoice.pdf") -> bytes:
    msg = MIMEMultipart()
    msg["From"] = "alice@example.invalid"
    msg["To"] = "bob@example.invalid"
    msg["Subject"] = f"Monthly invoice {filename}"
    msg["Message-ID"] = f"<{hashlib.sha256(pdf_bytes).hexdigest()[:10]}@example.invalid>"
    msg.attach(MIMEText("Please review the attached PDF document.", "plain", "utf-8"))
    part = MIMEApplication(pdf_bytes, _subtype="pdf")
    part.add_header("Content-Disposition", "attachment", filename=filename)
    msg.attach(part)
    return msg.as_bytes()


def _make_password_locked_pdf(base_pdf: bytes, password: str = "SecretPass123!") -> bytes:
    buf = io.BytesIO()
    with pikepdf.open(io.BytesIO(base_pdf)) as pdf:
        pdf.save(buf, encryption=pikepdf.Encryption(owner=password, user=password, R=6))
    return buf.getvalue()


def _start_live_http_bridge(app: FastAPI) -> tuple[ThreadingHTTPServer, threading.Thread, str]:
    asgi_client = TestClient(app)

    class _ASGIBridgeHandler(BaseHTTPRequestHandler):
        def _proxy(self, method: str) -> None:
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(length) if length > 0 else b""
            fwd_headers = {
                k: v for k, v in self.headers.items() if k.lower() not in {"host", "content-length", "connection"}
            }
            resp = asgi_client.request(method, self.path, content=body, headers=fwd_headers)
            self.send_response(resp.status_code)
            for k, v in resp.headers.items():
                if k.lower() in {"content-length", "transfer-encoding", "connection"}:
                    continue
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(resp.content)))
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(resp.content)

        def do_GET(self) -> None:
            self._proxy("GET")

        def do_POST(self) -> None:
            self._proxy("POST")

        def do_OPTIONS(self) -> None:
            self._proxy("OPTIONS")

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _ASGIBridgeHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, f"http://127.0.0.1:{port}"


@pytest.fixture(
    params=[
        ("production.web_service", False),
        ("production.web_service", True),
        ("malpdf.web.app", False),
    ],
    ids=["onnx", "onnx-gradio-copied-routers", "pytorch"],
)
def web_service(request: pytest.FixtureRequest, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    module_name, copy_router = request.param
    module = importlib.import_module(module_name)
    monkeypatch.setattr(module.session_registry, "quarantine_root", tmp_path / "quarantine")
    monkeypatch.delenv("MALPDF_API_KEYS", raising=False)
    monkeypatch.delenv("MALPDF_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("MALPDF_WEBHOOK_SECRET", raising=False)
    monkeypatch.delenv("MALPDF_ALLOW_INTERNAL_WEBHOOKS", raising=False)
    if copy_router:
        mounted = FastAPI()
        mounted.router.routes[0:0] = list(module.api_v1_router.routes) + list(module.production_router.routes)
        return SimpleNamespace(app=mounted, module=module)
    return SimpleNamespace(app=module.app, module=module)


@pytest.fixture
def onnx_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    module = importlib.import_module("production.web_service")
    monkeypatch.setattr(module.session_registry, "quarantine_root", tmp_path / "quarantine")
    monkeypatch.delenv("MALPDF_API_KEYS", raising=False)
    monkeypatch.delenv("MALPDF_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("MALPDF_WEBHOOK_SECRET", raising=False)
    monkeypatch.delenv("MALPDF_ALLOW_INTERNAL_WEBHOOKS", raising=False)
    return TestClient(module.app, base_url="https://testserver")


def test_api_v1_imports_are_torch_free() -> None:
    code = (
        "import sys; "
        "sys.path.insert(0, 'src'); "
        "sys.modules['torch'] = None; "
        "sys.modules['malpdf.scanner.engine'] = None; "
        "import malpdf.api_v1; "
        "import malpdf.api_v1.access_guard; "
        "import malpdf.api_v1.siem_formats; "
        "import malpdf.api_v1.webhook; "
        "import malpdf.api_v1.router; "
        "print('TORCH_FREE_OK')"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    assert "TORCH_FREE_OK" in proc.stdout


def test_capabilities_openapi_docs_and_stateless_cors(web_service) -> None:
    client = TestClient(web_service.app, base_url="https://testserver")

    caps_resp = client.get("/api/v1/capabilities", headers={"Origin": "chrome-extension://test"})
    assert caps_resp.status_code == 200
    assert not caps_resp.headers.get_list("set-cookie")
    assert caps_resp.headers["access-control-allow-origin"] == "*"
    assert "access-control-allow-credentials" not in {k.lower() for k in caps_resp.headers}
    assert caps_resp.headers["cross-origin-resource-policy"] == "cross-origin"
    assert caps_resp.headers["cache-control"] == "no-store"
    assert caps_resp.headers["x-content-type-options"] == "nosniff"
    caps = caps_resp.json()
    assert caps["schema_version"] == "malpdf.api.v1"
    assert caps["status"] == "ready"
    assert caps["weights_loaded"] is True
    assert caps["auth_mode"] == "public_open"
    assert caps["siem_formats"] == ["cef", "syslog", "ocsf", "stix"]
    for channel in (
        "rest_api_v1",
        "python_sdk",
        "js_sdk",
        "cli_sarif_watcher",
        "smtp_inline_relay",
        "icap_rfc3507",
        "chrome_extension_mv3",
        "siem_cef_syslog_ocsf_stix",
        "hmac_webhook",
    ):
        assert channel in caps["channels"]

    pre = client.options("/api/v1/scan", headers={"Origin": "chrome-extension://test"})
    assert pre.status_code == 204
    assert not pre.headers.get_list("set-cookie")
    assert pre.headers["access-control-allow-origin"] == "*"
    assert "POST" in pre.headers["access-control-allow-methods"]
    for hdr in ("Authorization", "X-API-Key", "X-MalPDF-Filename", "X-Webhook-URL", "X-Webhook-Secret"):
        assert hdr in pre.headers["access-control-allow-headers"]
    for hdr in ("X-MalPDF-Verdict", "X-MalPDF-Disarmed", "X-MalPDF-SHA256", "Content-Disposition"):
        assert hdr in pre.headers["access-control-expose-headers"]

    oa_resp = client.get("/api/v1/openapi.json")
    assert oa_resp.status_code == 200
    assert not oa_resp.headers.get_list("set-cookie")
    oa = oa_resp.json()
    assert oa["openapi"] == "3.1.0"
    for path in (
        "/api/v1/capabilities",
        "/api/v1/scan",
        "/api/v1/disarm",
        "/api/v1/gateway/inspect-eml",
        "/api/v1/siem/export",
        "/api/v1/webhook/test",
    ):
        assert path in oa["paths"]

    docs_resp = client.get("/api/v1/docs")
    assert docs_resp.status_code == 200
    assert "text/html" in docs_resp.headers["content-type"]
    assert not docs_resp.headers.get_list("set-cookie")
    assert "default-src 'none'" in docs_resp.headers["content-security-policy"]
    assert "<script" not in docs_resp.text.lower()
    assert "cdn.jsdelivr" not in docs_resp.text.lower()
    assert "unpkg.com" not in docs_resp.text.lower()


def test_api_key_enforcement_and_error_cors_headers(onnx_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MALPDF_API_KEYS", "alpha-secret-key, beta-secret-key")

    caps = onnx_client.get("/api/v1/capabilities")
    assert caps.status_code == 200
    assert caps.json()["auth_mode"] == "api_key_required"

    pre = onnx_client.options("/api/v1/scan", headers={"Origin": "chrome-extension://test"})
    assert pre.status_code == 204
    assert pre.headers["access-control-allow-origin"] == "*"

    benign_bytes = load_real_benign_bytes()
    unauth = onnx_client.post(
        "/api/v1/scan",
        files={"file": ("benign.pdf", benign_bytes, "application/pdf")},
        headers={"Origin": "chrome-extension://test"},
    )
    assert unauth.status_code == 401
    assert unauth.json()["detail"] == "invalid_or_missing_api_key"
    assert unauth.headers["access-control-allow-origin"] == "*"
    assert unauth.headers["cross-origin-resource-policy"] == "cross-origin"
    assert not unauth.headers.get_list("set-cookie")

    bad_key = onnx_client.post(
        "/api/v1/scan",
        files={"file": ("benign.pdf", benign_bytes, "application/pdf")},
        headers={"X-API-Key": "wrong-key"},
    )
    assert bad_key.status_code == 401

    ok_xkey = onnx_client.post(
        "/api/v1/scan",
        files={"file": ("benign.pdf", benign_bytes, "application/pdf")},
        headers={"X-API-Key": "alpha-secret-key", "Origin": "chrome-extension://test"},
    )
    assert ok_xkey.status_code == 200
    assert ok_xkey.json()["verdict"] == "BENIGN"
    assert not ok_xkey.headers.get_list("set-cookie")

    ok_bearer = onnx_client.post(
        "/api/v1/scan",
        content=benign_bytes,
        headers={
            "Content-Type": "application/pdf",
            "X-MalPDF-Filename": "raw_benign.pdf",
            "Authorization": "Bearer beta-secret-key",
        },
    )
    assert ok_bearer.status_code == 200
    assert ok_bearer.json()["file_name"] == "raw_benign.pdf"
    assert ok_bearer.json()["verdict"] == "BENIGN"


def test_scan_v1_real_fixtures_multipart_and_raw(onnx_client: TestClient) -> None:
    threat_bytes = load_real_threat_bytes()
    benign_bytes = load_real_benign_bytes()

    resp_threat = onnx_client.post(
        "/api/v1/scan",
        files={"file": ("real_threat_document.pdf", threat_bytes, "application/pdf")},
        headers={"Origin": "chrome-extension://test"},
    )
    assert resp_threat.status_code == 200
    assert not resp_threat.headers.get_list("set-cookie")
    assert resp_threat.headers["x-malpdf-verdict"] == "MALICIOUS"
    assert resp_threat.headers["x-malpdf-disarmed"] == "false"
    assert resp_threat.headers["x-malpdf-sha256"] == hashlib.sha256(threat_bytes).hexdigest()
    assert resp_threat.headers["x-malpdf-score-source"]
    body = resp_threat.json()
    assert body["schema_version"] == "malpdf.api.v1"
    assert body["verdict"] == "MALICIOUS"
    assert body["malware_probability"] > 0.5
    assert body["conformal"]
    assert body["threat_taxonomy"]["detected_count"] >= 1
    assert body["forensic_summary"]["pages_count"] >= 1
    assert body["siem"]["cef"].startswith("CEF:0|MalPDF|DeepDetection|")
    assert body["siem"]["syslog_rfc5424"].startswith("<")
    assert body["siem"]["ocsf"]["class_uid"] == 2001
    assert body["siem"]["ocsf"]["category_uid"] == 2
    stix = body["siem"]["stix_bundle"]
    assert stix["type"] == "bundle"
    assert stix["spec_version"] == "2.1"
    assert any(obj["type"] == "indicator" and body["sha256"] in obj["pattern"] for obj in stix["objects"])
    assert any(obj["type"] == "malware-analysis" for obj in stix["objects"])

    resp_raw = onnx_client.post(
        "/api/v1/scan",
        content=benign_bytes,
        headers={"Content-Type": "application/pdf", "X-MalPDF-Filename": "direct_benign.pdf"},
    )
    assert resp_raw.status_code == 200
    assert resp_raw.json()["verdict"] == "BENIGN"
    assert resp_raw.headers["x-malpdf-verdict"] == "BENIGN"

    bad_magic = onnx_client.post(
        "/api/v1/scan",
        content=b"not a pdf file at all",
        headers={"Content-Type": "application/pdf"},
    )
    assert bad_magic.status_code == 415
    assert bad_magic.headers["access-control-allow-origin"] == "*"


def test_disarm_v1_enforces_all_cdr_invariants_and_fail_closed(onnx_client: TestClient) -> None:
    threat_bytes = load_real_threat_bytes()
    orig_pages, orig_text = _extract_pdf_pages_and_text(threat_bytes)
    assert orig_pages > 0 and len(orig_text) > 0

    pdf_resp = onnx_client.post(
        "/api/v1/disarm?response_format=pdf",
        files={"file": ("real_threat_document.pdf", threat_bytes, "application/pdf")},
    )
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"].startswith("application/pdf")
    assert pdf_resp.headers["x-malpdf-disarmed"] == "true"
    assert pdf_resp.headers["x-malpdf-verdict-before"] == "MALICIOUS"
    assert pdf_resp.headers["x-malpdf-verdict-after"] == "BENIGN"
    assert "sanitized_real_threat_document.pdf" in pdf_resp.headers["content-disposition"]
    assert not pdf_resp.headers.get_list("set-cookie")

    clean_bytes = pdf_resp.content
    assert pdf_resp.headers["x-malpdf-sha256"] == hashlib.sha256(clean_bytes).hexdigest()
    assert len(clean_bytes) > 0.8 * len(threat_bytes)
    clean_pages, clean_text = _extract_pdf_pages_and_text(clean_bytes)
    assert clean_pages == orig_pages
    assert len(clean_text) > 0

    rescan = onnx_client.post(
        "/api/v1/scan",
        content=clean_bytes,
        headers={"Content-Type": "application/pdf", "X-MalPDF-Filename": "clean.pdf"},
    )
    assert rescan.status_code == 200
    assert rescan.json()["verdict"] == "BENIGN"

    json_resp = onnx_client.post(
        "/api/v1/disarm?response_format=json&include_bytes=true",
        content=threat_bytes,
        headers={"Content-Type": "application/pdf", "X-MalPDF-Filename": "threat_raw.pdf"},
    )
    assert json_resp.status_code == 200
    jdata = json_resp.json()
    assert jdata["is_sanitized"] is True
    assert jdata["quarantine_recommended"] is False
    assert jdata["post_scan_verification"]["verdict_after"] == "BENIGN"
    assert jdata["post_scan_verification"]["integrity_assertions"]["size_retained_over_80pct"] is True
    assert jdata["post_scan_verification"]["integrity_assertions"]["pages_equal"] is True
    assert jdata["post_scan_verification"]["integrity_assertions"]["text_stream_intact"] is True
    decoded = base64.b64decode(jdata["sanitized_pdf_b64"])
    assert decoded.startswith(b"%PDF-")
    assert len(decoded) > 0.8 * len(threat_bytes)

    locked_pdf = _make_password_locked_pdf(load_real_benign_bytes())
    fail_resp = onnx_client.post(
        "/api/v1/disarm?response_format=pdf",
        files={"file": ("locked.pdf", locked_pdf, "application/pdf")},
    )
    assert fail_resp.status_code == 422
    fail_json = fail_resp.json()
    assert fail_json["is_sanitized"] is False
    assert fail_json["quarantine_recommended"] is True
    assert fail_resp.headers["access-control-allow-origin"] == "*"


def test_disarm_v1_fail_closed_when_size_or_post_scan_fails() -> None:
    from malpdf.api_v1.router import build_api_v1_router

    raw_pdf = load_real_benign_bytes()

    class _FakeScan:
        def __init__(self, verdict: str, pred_avail: bool) -> None:
            self.verdict = verdict
            self.prediction_available = pred_avail
            self.malware_probability = 0.9 if verdict == "MALICIOUS" else 0.01
            self.latency_ms = 1.0
            self.score_source = "neural_calibrated"
            self.forensic_dossier = {"conformal_analysis": {"prediction_set": [verdict]}}

    class _FakeAudit:
        def __init__(self, orig_pages: int = 1, san_pages: int = 1, text_ok: bool = True) -> None:
            self.is_sanitized = True
            self.quarantine_recommended = False
            self.original_pages = orig_pages
            self.sanitized_pages = san_pages
            self.text_integrity_verified = text_ok
            self.content_streams_preserved = True
            self.resources_preserved = True
            self.disarm_latency_ms = 2.0
            self.removed_triggers: list[str] = []

        def to_dict(self) -> dict[str, Any]:
            return {
                "is_sanitized": self.is_sanitized,
                "quarantine_recommended": self.quarantine_recommended,
                "original_pages": self.original_pages,
                "sanitized_pages": self.sanitized_pages,
                "text_integrity_verified": self.text_integrity_verified,
            }

    for case_name, clean_out, audit_obj, post_scan_obj, expected_check in (
        (
            "shrunk_below_80pct",
            raw_pdf[: len(raw_pdf) // 2],
            _FakeAudit(),
            _FakeScan("BENIGN", True),
            "size_retention_below_80pct",
        ),
        (
            "page_mismatch",
            raw_pdf,
            _FakeAudit(orig_pages=2, san_pages=1),
            _FakeScan("BENIGN", True),
            "page_count_mismatch",
        ),
        ("text_lost", raw_pdf, _FakeAudit(text_ok=False), _FakeScan("BENIGN", True), "text_integrity_failed"),
        ("post_scan_malicious", raw_pdf, _FakeAudit(), _FakeScan("MALICIOUS", True), "post_scan_not_benign"),
        ("post_scan_unavail", raw_pdf, _FakeAudit(), _FakeScan("BENIGN", False), "post_scan_prediction_unavailable"),
    ):
        call_idx = {"n": 0}

        class _Scanner:
            weights_loaded = True
            model_version = "fake"

            def scan_bytes(self, data: bytes, file_name: str = "", explain: bool = False, password: str | None = None):
                call_idx["n"] += 1
                return _FakeScan("MALICIOUS", True) if call_idx["n"] == 1 else post_scan_obj

        class _Disarmer:
            def sanitize_bytes(self, data: bytes, **kwargs: Any):
                return clean_out, audit_obj

        test_app = FastAPI()
        test_app.include_router(build_api_v1_router(lambda: _Scanner(), lambda: _Disarmer(), lambda: 10 * 1024 * 1024))
        tc = TestClient(test_app)
        resp = tc.post(
            "/api/v1/disarm?response_format=pdf", content=raw_pdf, headers={"Content-Type": "application/pdf"}
        )
        assert resp.status_code == 422, case_name
        body = resp.json()
        assert body["is_sanitized"] is False, case_name
        assert body["quarantine_recommended"] is True, case_name
        assert expected_check in body["failed_checks"], (case_name, body)


def test_gateway_inspect_eml_v1(onnx_client: TestClient) -> None:
    threat_bytes = load_real_threat_bytes()
    eml_bytes = _make_eml_with_pdf(threat_bytes, filename="threat_attachment.pdf")

    json_resp = onnx_client.post(
        "/api/v1/gateway/inspect-eml?response_format=json&include_eml=true",
        files={"file": ("inbound_threat.eml", eml_bytes, "message/rfc822")},
    )
    assert json_resp.status_code == 200
    assert not json_resp.headers.get_list("set-cookie")
    data = json_resp.json()
    assert data["schema_version"] == "malpdf.api.v1"
    assert data["malicious_attachments"] == 1
    assert data["action_taken"] == "DISARMED_AND_QUARANTINED"
    sanitized_eml = base64.b64decode(data["sanitized_eml_b64"])
    assert b"X-MalPDF-Inspection: THREATS_DETECTED_AND_DISARMED" in sanitized_eml

    raw_resp = onnx_client.post(
        "/api/v1/gateway/inspect-eml?response_format=eml",
        content=eml_bytes,
        headers={"Content-Type": "message/rfc822", "X-MalPDF-Filename": "inbound_threat.eml"},
    )
    assert raw_resp.status_code == 200
    assert raw_resp.headers["content-type"].startswith("message/rfc822")
    assert raw_resp.headers["x-malpdf-disarmed"] == "true"
    assert b"X-MalPDF-Sanitized: TRUE" in raw_resp.content


def test_bug010_isolation_for_audit_export_and_siem_export(web_service, monkeypatch: pytest.MonkeyPatch) -> None:
    threat_bytes = load_real_threat_bytes()
    threat_sha = hashlib.sha256(threat_bytes).hexdigest()

    owner = TestClient(web_service.app, base_url="https://testserver")
    stranger = TestClient(web_service.app, base_url="https://testserver")

    scan_resp = owner.post(
        "/api/scan",
        files={"file": ("owner_private_secret.pdf", threat_bytes, "application/pdf")},
    )
    assert scan_resp.status_code == 200

    for fmt in ("cef", "syslog", "ocsf", "stix"):
        owner_export = owner.get(f"/api/audit/export?format={fmt}&limit=50")
        assert owner_export.status_code == 200
        assert "owner_private_secret.pdf" in owner_export.text
        if fmt == "stix":
            bundle = owner_export.json()
            assert bundle["spec_version"] == "2.1"
            assert any(obj["type"] == "indicator" and threat_sha in obj["pattern"] for obj in bundle["objects"])

        stranger_export = stranger.get(f"/api/audit/export?format={fmt}&limit=50")
        assert stranger_export.status_code == 200
        assert "owner_private_secret.pdf" not in stranger_export.text
        assert threat_sha not in stranger_export.text
        if fmt == "stix":
            assert stranger_export.json()["objects"] == []
        else:
            assert stranger_export.text.strip() == ""

    pub_scan = owner.post(
        "/api/v1/scan",
        files={"file": ("public_ephemeral_doc.pdf", threat_bytes, "application/pdf")},
    )
    assert pub_scan.status_code == 200
    for fmt in ("cef", "syslog", "ocsf", "stix"):
        pub_siem = stranger.get(f"/api/v1/siem/export?format={fmt}&limit=50")
        assert pub_siem.status_code == 200
        assert not pub_siem.headers.get_list("set-cookie")
        assert "public_ephemeral_doc.pdf" not in pub_siem.text
        assert threat_sha not in pub_siem.text
        assert "ENGINE_HEARTBEAT" in pub_siem.text

    monkeypatch.setenv("MALPDF_API_KEYS", "tenant-one-key,tenant-two-key")
    r_a = owner.post(
        "/api/v1/scan",
        files={"file": ("tenant_a_doc.pdf", threat_bytes, "application/pdf")},
        headers={"X-API-Key": "tenant-one-key"},
    )
    assert r_a.status_code == 200
    r_b = stranger.post(
        "/api/v1/scan",
        files={"file": ("tenant_b_doc.pdf", load_real_benign_bytes(), "application/pdf")},
        headers={"X-API-Key": "tenant-two-key"},
    )
    assert r_b.status_code == 200

    siem_a = owner.get("/api/v1/siem/export?format=cef&limit=50", headers={"X-API-Key": "tenant-one-key"})
    assert siem_a.status_code == 200
    assert "tenant_a_doc.pdf" in siem_a.text
    assert "tenant_b_doc.pdf" not in siem_a.text

    siem_b = stranger.get("/api/v1/siem/export?format=stix&limit=50", headers={"X-API-Key": "tenant-two-key"})
    assert siem_b.status_code == 200
    assert "tenant_b_doc.pdf" in siem_b.text
    assert "tenant_a_doc.pdf" not in siem_b.text


def test_siem_serializers_escaping_and_udp_forwarder() -> None:
    tricky_sha = "a" * 64
    tricky_event = {
        "event": "THREAT|DETECTED\\v1",
        "timestamp": "2026-12-06T12:00:00Z",
        "sha256": tricky_sha,
        "file_name": 'evil=doc|"test]\\\nnext.pdf',
        "verdict": "MALICIOUS",
        "malware_probability": 0.987654,
        "score_source": "neural_calibrated",
        "conformal_label": "CERTIFIED_MALICIOUS",
        "disarmed": False,
        "latency_ms": 42.5,
        "triggers": ["/OpenAction", "/JS"],
        "taxonomy_tags": ["trojan", "js-embedded"],
    }

    cef = format_cef(tricky_event)
    assert cef.startswith("CEF:0|MalPDF|DeepDetection|4.0|THREAT\\|DETECTED\\\\v1|")
    assert "\n" not in cef and "\r" not in cef
    assert "\\=" in cef
    assert "\\n" in cef

    syslog = format_syslog_rfc5424(tricky_event)
    assert syslog.startswith("<130>1 2026-12-06T12:00:00Z ")
    assert "[malpdf@59999 " in syslog
    assert '\\"' in syslog
    assert "\\]" in syslog
    assert "\n" not in syslog

    ndjson = format_ocsf_ndjson([tricky_event])
    lines = ndjson.splitlines()
    assert len(lines) == 1
    ocsf_obj = json.loads(lines[0])
    assert ocsf_obj["class_uid"] == 2001
    assert ocsf_obj["category_uid"] == 2
    assert ocsf_obj["metadata"]["version"] == "1.1.0"

    bundle = format_stix_bundle([tricky_event])
    assert bundle["type"] == "bundle"
    assert bundle["spec_version"] == "2.1"
    indicators = [o for o in bundle["objects"] if o["type"] == "indicator"]
    analyses = [o for o in bundle["objects"] if o["type"] == "malware-analysis"]
    assert len(indicators) == 1
    assert indicators[0]["pattern"] == f"[file:hashes.'SHA-256' = '{tricky_sha}']"
    assert len(analyses) == 1
    assert analyses[0]["result"] == "malicious"

    benign_bundle = format_stix_bundle([{**tricky_event, "verdict": "BENIGN"}])
    assert not any(o["type"] == "indicator" for o in benign_bundle["objects"])
    assert any(o["type"] == "malware-analysis" and o["result"] == "benign" for o in benign_bundle["objects"])

    recv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    recv_sock.bind(("127.0.0.1", 0))
    recv_sock.settimeout(2.0)
    udp_port = recv_sock.getsockname()[1]
    fwd = SyslogForwarder("127.0.0.1", port=udp_port, protocol="udp")
    try:
        sent = fwd.send(tricky_event)
        assert sent > 0
        received, _ = recv_sock.recvfrom(8192)
        assert received.decode("utf-8").startswith("<130>1 ")
    finally:
        fwd.close()
        recv_sock.close()


def test_webhook_public_dry_run_ssrf_block_and_hmac_loopback(
    onnx_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    received_requests: list[dict[str, Any]] = []
    redirect_mode = {"enabled": False}

    class _Receiver(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            received_requests.append(
                {
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": raw,
                }
            )
            if redirect_mode["enabled"]:
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:1/should-not-follow")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"accepted":true}')

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Receiver)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        hook_url = f"http://127.0.0.1:{port}/webhook"
        monkeypatch.setenv("MALPDF_WEBHOOK_URL", hook_url)
        monkeypatch.setenv("MALPDF_WEBHOOK_SECRET", "server-env-top-secret-999")
        monkeypatch.setenv("MALPDF_ALLOW_INTERNAL_WEBHOOKS", "1")

        pub_empty = onnx_client.post("/api/v1/webhook/test", json={})
        assert pub_empty.status_code == 200
        pub_empty_data = pub_empty.json()
        assert pub_empty_data["delivered"] is False
        assert pub_empty_data["dry_run"] is True
        assert pub_empty_data["reason"] == "dry_run_in_public_open_mode"
        assert pub_empty_data["target_url"] is None
        assert hook_url not in json.dumps(pub_empty_data)
        canon_body = json.dumps(
            pub_empty_data["payload"], separators=(",", ":"), sort_keys=True, ensure_ascii=False
        ).encode("utf-8")
        assert (
            verify_webhook_signature(
                canon_body,
                "server-env-top-secret-999",
                int(pub_empty_data["timestamp"]),
                pub_empty_data["signature"],
            )
            is False
        )
        assert (
            verify_webhook_signature(
                canon_body,
                "",
                int(pub_empty_data["timestamp"]),
                pub_empty_data["signature"],
            )
            is True
        )

        pub_resp = onnx_client.post(
            "/api/v1/webhook/test",
            json={"target_url": hook_url, "secret": "pub-secret", "event_type": "THREAT_DETECTED", "dry_run": False},
        )
        assert pub_resp.status_code == 200
        pub_data = pub_resp.json()
        assert pub_data["delivered"] is False
        assert pub_data["dry_run"] is True
        assert pub_data["reason"] == "dry_run_in_public_open_mode"
        assert pub_data["headers"]["X-MalPDF-Signature-256"].startswith("sha256=")
        assert received_requests == []

        monkeypatch.setenv("MALPDF_API_KEYS", "webhook-admin-key")
        monkeypatch.setenv("MALPDF_ALLOW_INTERNAL_WEBHOOKS", "0")

        for blocked_url in (
            hook_url,
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5/internal",
            "http://192.0.2.1/doc-range",
            "http://[2001:db8::1]/doc-v6",
            "http://[::1]:8080/hook",
            "file:///etc/passwd",
        ):
            blocked = onnx_client.post(
                "/api/v1/webhook/test",
                json={"target_url": blocked_url, "secret": "s", "dry_run": False},
                headers={"X-API-Key": "webhook-admin-key"},
            )
            assert blocked.status_code == 400, (blocked_url, blocked.status_code, blocked.text)
        assert received_requests == []

        monkeypatch.setenv("MALPDF_ALLOW_INTERNAL_WEBHOOKS", "1")
        live_secret = "hmac-verify-secret-42"
        live_resp = onnx_client.post(
            "/api/v1/webhook/test",
            json={"target_url": hook_url, "secret": live_secret, "event_type": "THREAT_DETECTED", "dry_run": False},
            headers={"X-API-Key": "webhook-admin-key"},
        )
        assert live_resp.status_code == 200
        live_data = live_resp.json()
        assert live_data["delivered"] is True
        assert live_data["dry_run"] is False
        assert live_data["status_code"] == 200
        assert live_data["pinned_ip"] == "127.0.0.1"
        assert len(received_requests) == 1

        req = received_requests[0]
        ts = int(req["headers"]["x-malpdf-timestamp"])
        sig = req["headers"]["x-malpdf-signature-256"]
        assert sig == sign_webhook_payload(req["body"], live_secret, ts)
        assert verify_webhook_signature(req["body"], live_secret, ts, sig) is True
        assert verify_webhook_signature(req["body"], "wrong-secret", ts, sig) is False

        redirect_mode["enabled"] = True
        redir_resp = onnx_client.post(
            "/api/v1/webhook/test",
            json={"target_url": hook_url, "secret": live_secret, "dry_run": False},
            headers={"X-API-Key": "webhook-admin-key"},
        )
        assert redir_resp.status_code == 200
        redir_data = redir_resp.json()
        assert redir_data["delivered"] is False
        assert redir_data["reason"] == "redirect_blocked"
    finally:
        server.shutdown()
        server.server_close()


def test_python_and_js_sdks_against_live_http_server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = importlib.import_module("production.web_service")
    monkeypatch.setattr(module.session_registry, "quarantine_root", tmp_path / "quarantine")
    monkeypatch.setenv("MALPDF_API_KEYS", "sdk-live-key")
    monkeypatch.delenv("MALPDF_WEBHOOK_URL", raising=False)

    server, thread, base_url = _start_live_http_bridge(module.app)
    sdk_mod = _load_python_sdk_module()
    threat_bytes = load_real_threat_bytes()
    threat_file = tmp_path / "sdk_threat.pdf"
    threat_file.write_bytes(threat_bytes)
    disarmed_out = tmp_path / "sdk_disarmed.pdf"

    try:
        unauth_client = sdk_mod.MalPDFClient(base_url, api_key=None, timeout=30.0)
        with pytest.raises(sdk_mod.MalPDFAPIError) as exc_info:
            unauth_client.scan_bytes(threat_bytes, filename="unauth.pdf")
        assert exc_info.value.status_code == 401

        client = sdk_mod.MalPDFClient(base_url, api_key="sdk-live-key", timeout=30.0)
        caps = client.capabilities()
        assert caps["schema_version"] == "malpdf.api.v1"
        assert caps["auth_mode"] == "api_key_required"

        scan_res = client.scan_file(threat_file)
        assert scan_res["verdict"] == "MALICIOUS"

        clean_bytes = client.disarm_file(threat_file, output_path=disarmed_out, response_format="pdf")
        assert isinstance(clean_bytes, bytes)
        assert disarmed_out.is_file()
        assert len(clean_bytes) > 0.8 * len(threat_bytes)
        clean_scan = client.scan_bytes(clean_bytes, filename="clean.pdf")
        assert clean_scan["verdict"] == "BENIGN"

        eml_res = client.inspect_eml_bytes(_make_eml_with_pdf(threat_bytes, "att.pdf"), response_format="json")
        assert eml_res["malicious_attachments"] == 1
        assert eml_res["action_taken"] == "DISARMED_AND_QUARANTINED"

        cef_export = client.export_siem("cef", limit=20)
        assert isinstance(cef_export, str)
        assert "sdk_threat.pdf" in cef_export

        stix_export = client.export_siem("stix", limit=20)
        assert isinstance(stix_export, dict)
        assert stix_export["spec_version"] == "2.1"

        node_bin = shutil.which("node")
        if node_bin:
            subprocess.run([node_bin, "--check", str(JS_SDK_PATH)], check=True)
            js_probe = (
                f"import {{ MalPDFClient }} from {JS_SDK_PATH.as_uri()!r};"
                f"const c = new MalPDFClient({base_url!r}, {{ apiKey: 'sdk-live-key' }});"
                "const caps = await c.capabilities();"
                "if (caps.schema_version !== 'malpdf.api.v1') throw new Error('bad caps');"
                f"const scan = await c.scanFile({str(threat_file)!r});"
                "if (scan.verdict !== 'MALICIOUS') throw new Error('bad scan');"
                f"const clean = await c.disarmFile({str(threat_file)!r});"
                "if (!(clean instanceof Uint8Array) || clean.byteLength < 100) throw new Error('bad disarm');"
                "const stix = await c.exportSiem('stix', { limit: 10 });"
                "if (stix.spec_version !== '2.1') throw new Error('bad stix');"
                "console.log('JS_SDK_LIVE_OK');"
            )
            js_env = {
                k: v for k, v in os.environ.items() if k.lower() not in {"http_proxy", "https_proxy", "all_proxy"}
            }
            js_proc = subprocess.run(
                [node_bin, "--input-type=module", "-e", js_probe],
                capture_output=True,
                text=True,
                env=js_env,
                check=True,
            )
            assert "JS_SDK_LIVE_OK" in js_proc.stdout
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=10.0)
