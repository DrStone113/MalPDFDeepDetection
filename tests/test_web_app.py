from __future__ import annotations

from email.mime.application import MIMEApplication
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
import gzip
from hashlib import sha256
import importlib
from pathlib import Path

from fastapi.testclient import TestClient
import pymupdf as fitz
import pytest

from malpdf.cdr.fixtures import load_real_benign_bytes, load_real_threat_bytes
from malpdf.web.app import app
from malpdf.web.http import STATIC_ASSETS, compute_asset_version

client = TestClient(app)


@pytest.fixture(autouse=True)
def isolated_scan_session(tmp_path, monkeypatch):
    module = importlib.import_module("malpdf.web.app")
    monkeypatch.setattr(module.session_registry, "quarantine_root", tmp_path / "quarantine")
    client.cookies.clear()


def _scan_fixture(kind: str):
    data = load_real_threat_bytes() if kind == "threat" else load_real_benign_bytes()
    return client.post("/api/scan", files={"file": (f"reviewed_{kind}.pdf", data, "application/pdf")})


def _extract_pdf_text(data: bytes) -> tuple[int, str]:
    with fitz.open(stream=data, filetype="pdf") as doc:
        text = "\n".join(p.get_text() for p in doc).strip()
        return len(doc), text


def _combined_frontend_text() -> str:
    parts = [client.get("/").text]
    for asset_path in (
        "/assets/dashboard-theme.css",
        "/assets/dashboard-core.js",
        "/assets/dashboard-i18n.js",
        "/assets/dashboard-ai.js",
        "/assets/dashboard-graph.js",
        "/assets/dashboard-app.js",
    ):
        asset_res = client.get(asset_path)
        assert asset_res.status_code == 200
        parts.append(asset_res.text)
    return "\n".join(parts)


def test_index_page_returns_html() -> None:
    response = client.get("/")
    second = client.get("/")
    ui_response = client.get("/ui")
    assert response.status_code == 200
    assert ui_response.status_code == 200
    assert "MalPDF DeepDetection" in response.text
    assert '<meta name="color-scheme" content="light"' in response.text
    assert '<meta name="text-scale" content="scale"' in response.text
    assert "onclick=" not in response.text
    assert "fonts.googleapis.com" not in response.text

    csp_one = response.headers.get("content-security-policy", "")
    csp_two = second.headers.get("content-security-policy", "")
    assert csp_one != csp_two
    assert "require-trusted-types-for 'script'" in csp_one
    assert "frame-ancestors 'self' https://huggingface.co https://*.hf.space" in csp_one
    assert "x-frame-options" not in {k.lower() for k in response.headers.keys()}

    for route in STATIC_ASSETS:
        assert client.get(route).status_code == 200
    version = compute_asset_version()
    assert "immutable" in client.get(f"/assets/dashboard-app.js?v={version}").headers.get("cache-control", "")
    assert client.get("/assets/dashboard-app.js").headers.get("cache-control") == "no-cache"


def test_morphicons_asset_and_brand_shield_contract() -> None:
    assert "/assets/morphicons-2.0.2.min.js" in STATIC_ASSETS
    morph_res = client.get("/assets/morphicons-2.0.2.min.js")
    assert morph_res.status_code == 200
    assert "immutable" in morph_res.headers.get("cache-control", "")
    assert "MIT License" in morph_res.text
    assert "innerHTML" not in morph_res.text
    assert 'createElement("script")' not in morph_res.text
    assert "import(" not in morph_res.text

    html = client.get("/").text
    assert '<morph-icon id="brand-shield-icon"' in html
    assert 'id="btn-toggle-analyzers-icon"' in html


def test_health_endpoint() -> None:
    response = client.get("/api/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["prediction_available"] is True
    assert "PDF-TransGraph" in data["model"]
    assert data["cdr_engine"] == "pikepdf-inplace"
    assert data["max_upload_bytes"] == 100 * 1024 * 1024
    assert data["max_upload_mb"] == 100
    assert data["gzip_scan_upload"] is True


def test_upload_real_benign_and_disarm_preserves_text() -> None:
    raw_bytes = load_real_benign_bytes()
    orig_pages, orig_text = _extract_pdf_text(raw_bytes)
    assert len(orig_text) > 100

    scan_res = client.post(
        "/api/scan",
        files={"file": ("real_benign_document.pdf", raw_bytes, "application/pdf")},
    )
    assert scan_res.status_code == 200
    scan_data = scan_res.json()
    assert scan_data["verdict"] == "BENIGN"
    assert scan_data["malware_probability"] is not None
    assert scan_data["malware_probability"] < 0.50
    assert "scan_id" in scan_data

    disarm_res = client.post("/api/disarm")
    assert disarm_res.status_code == 200
    audit = disarm_res.json()
    assert audit["sanitized_pages"] == orig_pages

    dl_res = client.get("/api/download/sanitized")
    assert dl_res.status_code == 200
    cleaned_bytes = dl_res.content
    assert len(cleaned_bytes) > 0.8 * len(raw_bytes)

    clean_pages, clean_text = _extract_pdf_text(cleaned_bytes)
    assert clean_pages == orig_pages
    assert clean_text == orig_text


def test_compressed_scan_preserves_the_original_pdf_bytes() -> None:
    raw_bytes = load_real_benign_bytes()
    response = client.post(
        "/api/scan",
        headers={"X-MalPDF-Upload-Encoding": "gzip"},
        files={"file": ("reviewed.pdf", gzip.compress(raw_bytes), "application/pdf")},
    )
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["sha256"] == sha256(raw_bytes).hexdigest()
    assert result["file_size_bytes"] == len(raw_bytes)
    stored = client.get(f"/api/scans/{result['scan_id']}").json()["scan_result"]
    assert stored["sha256"] == result["sha256"]


@pytest.mark.parametrize(("oversized", "expected_status"), [(False, 400), (True, 413)])
def test_rejected_compressed_scan_creates_no_job(monkeypatch, oversized: bool, expected_status: int) -> None:
    raw_bytes = load_real_benign_bytes()
    compressed = gzip.compress(raw_bytes)
    if oversized:
        monkeypatch.setattr(importlib.import_module("malpdf.web.app"), "MAX_UPLOAD_BYTES", len(compressed))
    else:
        compressed = compressed[:-1]
    response = client.post(
        "/api/scan",
        headers={"X-MalPDF-Upload-Encoding": "gzip"},
        files={"file": ("reviewed.pdf", compressed, "application/pdf")},
    )
    assert response.status_code == expected_status, response.text
    assert client.get("/api/scans").json() == []


def test_upload_real_threat_and_disarm_strips_triggers_preserves_text() -> None:
    raw_bytes = load_real_threat_bytes()
    orig_pages, orig_text = _extract_pdf_text(raw_bytes)
    assert len(orig_text) > 100

    scan_res = client.post(
        "/api/scan",
        files={"file": ("real_threat_document.pdf", raw_bytes, "application/pdf")},
    )
    assert scan_res.status_code == 200
    scan_data = scan_res.json()
    assert scan_data["verdict"] == "MALICIOUS"
    assert scan_data["malware_probability"] is not None
    assert scan_data["malware_probability"] >= 0.50
    scan_id = scan_data["scan_id"]

    disarm_res = client.post(f"/api/disarm/{scan_id}")
    assert disarm_res.status_code == 200
    audit = disarm_res.json()
    assert audit["is_sanitized"] is True
    assert len(audit["removed_triggers"]) > 0
    assert audit["sanitized_pages"] == orig_pages
    assert audit["post_scan_verification"]["verdict_after"] == "BENIGN"
    assert audit["post_scan_verification"]["prob_after"] < scan_data["malware_probability"]

    dl_res = client.get(f"/api/download/sanitized/{scan_id}")
    assert dl_res.status_code == 200
    cleaned_bytes = dl_res.content
    assert len(cleaned_bytes) > 0.8 * len(raw_bytes)

    clean_pages, clean_text = _extract_pdf_text(cleaned_bytes)
    assert clean_pages == orig_pages
    assert clean_text == orig_text


def test_uploaded_reviewed_fixtures_are_scanned() -> None:
    t_res = _scan_fixture("threat")
    assert t_res.status_code == 200
    assert t_res.json()["verdict"] == "MALICIOUS"

    b_res = _scan_fixture("benign")
    assert b_res.status_code == 200
    assert b_res.json()["verdict"] == "BENIGN"


def test_scan_jobs_list_and_detail() -> None:
    _scan_fixture("benign")
    list_res = client.get("/api/scans")
    assert list_res.status_code == 200
    jobs = list_res.json()
    assert isinstance(jobs, list)
    assert len(jobs) > 0
    scan_id = jobs[0]["scan_id"]

    detail_res = client.get(f"/api/scans/{scan_id}")
    assert detail_res.status_code == 200
    detail = detail_res.json()
    assert detail["scan_id"] == scan_id
    assert "scan_result" in detail


def test_visual_diff_render() -> None:
    b_res = _scan_fixture("threat")
    scan_id = b_res.json()["scan_id"]
    client.post(f"/api/disarm/{scan_id}")

    diff_res = client.get(f"/api/diff/render/{scan_id}?page=0")
    assert diff_res.status_code == 200
    diff_data = diff_res.json()
    assert diff_data["scan_id"] == scan_id
    assert diff_data["is_disarmed"] is True
    assert diff_data["original_render_uri"].startswith("data:image/png;base64,")
    assert diff_data["sanitized_render_uri"].startswith("data:image/png;base64,")


def test_inspect_eml_file_and_download() -> None:
    threat_pdf = load_real_threat_bytes()
    msg = MIMEMultipart()
    msg["From"] = "external.threat@attacker-domain.org"
    msg["To"] = "victim.cfo@enterprise-corp.com"
    msg["Subject"] = "Urgent Wire Transfer Invoice Attachment"
    msg["Message-ID"] = "<mid-test-eml-001@enterprise.gateway>"
    msg.attach(MIMEText("Please process the attached invoice immediately.", "plain"))

    part = MIMEApplication(threat_pdf, _subtype="pdf")
    part.add_header("Content-Disposition", "attachment", filename="invoice_wire_2026.pdf")
    msg.attach(part)
    eml_bytes = msg.as_bytes()

    res = client.post(
        "/api/gateway/inspect-eml",
        files={"file": ("urgent_invoice.eml", eml_bytes, "message/rfc822")},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["malicious_attachments"] == 1
    assert data["unavailable_attachments"] == 0
    assert data["action_taken"] == "DISARMED_AND_QUARANTINED"
    assert data["has_sanitized_eml"] is True
    eml_job_id = data["eml_job_id"]

    dl_res = client.get(f"/api/gateway/download/eml/{eml_job_id}")
    assert dl_res.status_code == 200
    assert len(dl_res.content) > 100
    assert b"X-MalPDF-Inspection: THREATS_DETECTED_AND_DISARMED" in dl_res.content


def test_quarantine_list_and_download() -> None:
    q_res = client.get("/api/quarantine/list")
    assert q_res.status_code == 200
    q_list = q_res.json()
    assert isinstance(q_list, list)
    if q_list:
        stored_name = q_list[0]["stored_name"]
        dl = client.get(f"/api/quarantine/download/{stored_name}")
        assert dl.status_code == 200
        assert len(dl.content) > 0


def test_xai_ablation_endpoint() -> None:
    t_res = _scan_fixture("threat")
    scan_id = t_res.json()["scan_id"]
    ablate_res = client.post("/api/xai/ablate", data={"node_id": "action:open_action", "scan_id": scan_id})
    assert ablate_res.status_code == 200
    abl = ablate_res.json()
    assert abl["verdict_before"] == "MALICIOUS"
    assert abl["verdict_after"] == "BENIGN"
    assert abl["prob_after"] < abl["prob_before"]


def test_ai_threat_explainer_and_chat_endpoint() -> None:
    t_res = _scan_fixture("threat")
    data = t_res.json()
    assert "ai_threat_explanation" in data
    ai_info = data["ai_threat_explanation"]
    assert ai_info["danger_level"] in ("CRITICAL", "HIGH")
    assert ai_info["explanation_method"] == "deterministic_evidence_summary"
    assert ai_info["danger_score"] is not None
    assert ai_info["danger_score"] >= 50.0
    assert len(ai_info["danger_analysis"]) == 3
    assert len(ai_info["technical_breakdown"]) > 0
    assert "remediation" in ai_info
    assert "llm_compact_context" in ai_info
    assert "llm_system_prompt" in ai_info
    assert ai_info["preferred_webllm_model"] == "Qwen2.5-1.5B-Instruct-q4f16_1-MLC"
    assert ai_info["fallback_webllm_model"] == "Llama-3.2-1B-Instruct-q4f16_1-MLC"
    compact_ctx = ai_info["llm_compact_context"]
    assert compact_ctx["status"] == "Malicious"
    assert compact_ctx["verdict"] == "MALICIOUS"
    assert "threat_type" in compact_ctx
    assert "details" in compact_ctx

    scan_id = data["scan_id"]
    chat_res = client.post(
        "/api/ai/chat",
        json={"scan_id": scan_id, "question": "Tệp này nguy hiểm thế nào đối với máy tính?"},
    )
    assert chat_res.status_code == 200
    chat_data = chat_res.json()
    assert "answer" in chat_data
    assert len(chat_data["answer"]) > 50
    assert data["verdict"] in chat_data["answer"]
    assert chat_data["mode"] == "deterministic_fallback"
    assert chat_data["llm_compact_context"]["status"] == "Malicious"
    assert "MalPDF DeepDetection" in chat_data["llm_system_prompt"]

    model_q_res = client.post(
        "/api/ai/chat",
        json={"scan_id": scan_id, "question": "ban la model gi?"},
    )
    assert model_q_res.status_code == 200
    model_q_ans = model_q_res.json()["answer"]
    assert "Qwen2.5-1.5B-Instruct" in model_q_ans
    assert "MalPDF DeepDetection" in model_q_ans

    hello_res = client.post(
        "/api/ai/chat",
        json={"scan_id": scan_id, "question": "hello"},
    )
    assert hello_res.status_code == 200
    assert "Xin chào" in hello_res.json()["answer"]


def test_webllm_client_ai_and_hardware_fallback_markup_present() -> None:
    bundle = _combined_frontend_text()
    assert "checkSystemRequirements" in bundle
    assert "navigator.gpu" in bundle
    assert "navigator.deviceMemory" in bundle
    assert "Qwen2.5-1.5B-Instruct-q4f16_1-MLC" in bundle
    assert "Llama-3.2-1B-Instruct-q4f16_1-MLC" in bundle
    assert "ai-hardware-fallback-banner" in bundle
    assert "buildCompactScanContextJSON" in bundle
    assert "initWebLLMEngine" in bundle
    assert "_isRefusalOrBrokenLLMReply" in bundle
    assert "_describeGraphNodeVi" in bundle
    assert "setGraphLayoutMode" in bundle
    assert "toggleThreatOnlyFilter" in bundle


def test_web_ui_scanning_effect_and_decluttered_markup() -> None:
    bundle = _combined_frontend_text()

    for expected in (
        "doc-scan-stage",
        "scan-laser-line",
        "docScanSweep",
        "scanning-overlay",
        "cdr-disarm-scan-overlay",
        "ambient-cyber-canvas",
        "_createTechnicalNodeSvgUri",
        "_startGraphCanvasAnimation",
        "cardReveal",
        "shimmerBar",
        "vis-stage-wrap",
        "graph-floating-toolbar",
        "btn-graph-controls-toggle",
        "graph-controls-popover",
        "toggleGraphControlsPopover",
        "resetGraphViewControls",
        "scan-phase-badge",
        "doc-upload-badge",
        "btn-cancel-scan",
        "cancelActiveScan",
        "formatBytesVi",
        "xhr.upload",
    ):
        assert expected in bundle

    for removed in (
        "_createCartoonNodeSvgUri",
        "scanner-empty-state",
        "cdr-previews-container",
        "scan-history-ribbon",
        "eml-result-card",
        "ai-danger-banner",
        "xai-entropy",
    ):
        assert removed not in bundle


def test_demo_routes_are_absent() -> None:
    for endpoint in ("/api/fixture/threat", "/api/fixture/benign", "/api/fixtures/info"):
        assert client.get(endpoint).status_code == 404
    assert client.post("/api/gateway/simulate").status_code == 404


def test_surgical_cumulative_ablation_and_mail_gateway_inspect_job() -> None:
    threat_bytes = load_real_threat_bytes()
    scan_res = client.post(
        "/api/scan",
        files={"file": ("real_threat_document.pdf", threat_bytes, "application/pdf")},
    )
    assert scan_res.status_code == 200
    scan_id = scan_res.json()["scan_id"]

    s1 = client.post(
        "/api/xai/ablate",
        data={"node_id": "action:open_action", "scan_id": scan_id, "ablate_mode": "surgical"},
    )
    assert s1.status_code == 200
    s1_json = s1.json()
    assert "/Root/OpenAction" in s1_json["excised_keys"]
    assert len(s1_json["remaining_threat_node_ids"]) >= 1

    s2 = client.post(
        "/api/xai/ablate",
        data={
            "node_id": "script:names_js",
            "scan_id": scan_id,
            "ablate_mode": "surgical",
            "exclude_node_ids": "action:open_action,action:aa",
        },
    )
    assert s2.status_code == 200
    s2_json = s2.json()
    assert s2_json["verdict_after"] == "BENIGN"
    assert s2_json["remaining_threat_node_ids"] == []

    gw_res = client.post(f"/api/gateway/inspect-job/{scan_id}")
    assert gw_res.status_code == 200
    gw_json = gw_res.json()
    assert gw_json["action"] == "SANITIZED_ATTACHMENT"
    assert gw_json["has_sanitized_eml"] is True
    dl_eml = client.get(f"/api/gateway/download/eml/{gw_json['eml_job_id']}")
    assert dl_eml.status_code == 200
    assert len(dl_eml.content) > 500


def test_scan_conformal_analysis_and_disarm_modes() -> None:
    threat = load_real_threat_bytes()
    scan = client.post("/api/scan", files={"file": ("real_threat_document.pdf", threat, "application/pdf")})
    assert scan.status_code == 200, scan.text
    result = scan.json()
    conformal = result["forensic_dossier"]["conformal_analysis"]
    assert conformal["conformal_state"] in {
        "CERTIFIED_BENIGN",
        "CERTIFIED_MALICIOUS",
        "AMBIGUOUS_BOTH",
        "DRIFT_OOD_EMPTY",
    }
    assert 0.0 <= conformal["credibility"] <= 1.0
    assert 0.0 <= conformal["confidence"] <= 1.0
    assert isinstance(conformal["reject_for_cdr"], bool)

    scan_id = result["scan_id"]
    invalid = client.post(f"/api/disarm/{scan_id}?mode=invalid")
    assert invalid.status_code == 400, invalid.text
    assert invalid.json()["detail"] == "invalid_disarm_mode"

    disarm = client.post(f"/api/disarm/{scan_id}?mode=minimal_cut&include_preview_images=false")
    assert disarm.status_code == 200, disarm.text
    audit = disarm.json()
    assert audit["is_sanitized"] is True
    assert audit["sanitization_mode"] in {"minimal_cut", "full_fallback"}
    assert audit["visual_similarity"]["mean_ssim"] >= 0.95
    assert audit["cdr_evaluation_pillars"]["visual_similarity_verified"] is True
    assert audit["page_previews"] and all("image_data_uri" not in page for page in audit["page_previews"])

    download = client.get(f"/api/download/sanitized/{scan_id}")
    assert download.status_code == 200
    assert len(download.content) > 0.8 * len(threat)
    pages, content = _extract_pdf_text(download.content)
    assert content and (pages, content) == _extract_pdf_text(threat)


def test_soft_ui_tokens_pipeline_overview_and_unified_copy() -> None:
    bundle = _combined_frontend_text()
    template = (Path(__file__).resolve().parents[1] / "src/malpdf/web/templates/index.html").read_text(encoding="utf-8")
    theme = (Path(__file__).resolve().parents[1] / "src/malpdf/web/static/dashboard-theme.css").read_text(
        encoding="utf-8"
    )
    app_js = (Path(__file__).resolve().parents[1] / "src/malpdf/web/static/dashboard-app.js").read_text(
        encoding="utf-8"
    )
    tailwind_cfg = (Path(__file__).resolve().parents[1] / "src/malpdf/web/tailwind.config.cjs").read_text(
        encoding="utf-8"
    )

    for token in (
        "--neu-raised:",
        "--neu-inset:",
        "scrollbar-gutter: stable;",
        "view-transition-name: app-header;",
        "anchor-name: --active-primary-tab;",
        "@media (forced-colors: active)",
        "@media (pointer: coarse)",
    ):
        assert token in theme

    assert 'id="scan-pipeline-overview"' in template
    assert "syncWorkbenchState" in app_js
    assert "border-l-4" not in template
    assert "border-l-4" not in app_js
    assert "Kiểm tra qua Email với PDF đang mở" in template
    assert "Kiểm tra qua Email với PDF đang mở" in app_js
    assert "Kiểm thử Email với tệp PDF hiện tại" not in bundle
    assert 'id="siem-avg-lat">Chưa đo</span>' in template
    assert 'font-mono num block mt-1" id="siem-avg-lat"' not in template
    assert "dashboard-*.js" in tailwind_cfg


def test_scan_and_chat_bilingual_en_vi_contracts() -> None:
    threat_res = _scan_fixture("threat")
    assert threat_res.status_code == 200, threat_res.text
    threat_data = threat_res.json()
    threat_id = threat_data["scan_id"]

    benign_res = _scan_fixture("benign")
    assert benign_res.status_code == 200, benign_res.text
    benign_data = benign_res.json()

    for payload in (threat_data, benign_data):
        ai_exp = payload["ai_threat_explanation"]
        assert set(ai_exp["i18n"].keys()) == {"vi", "en"}
        assert "i18n" not in ai_exp["i18n"]["vi"]
        assert "i18n" not in ai_exp["i18n"]["en"]
        assert ai_exp["i18n"]["en"]["executive_summary"]
        dossier = payload["forensic_dossier"]
        assert isinstance(dossier["trigger_objects"], list)
        assert isinstance(dossier["threat_scripts"], list)
        assert isinstance(dossier["signature_matches"], list)
        assert isinstance(dossier["js_semantics"], dict)
        assert isinstance(dossier["codec_anomalies"], list)
        assert isinstance(dossier["codec_inspection_limits"], list)
        assert isinstance(dossier["qr_analysis"], dict) and dossier["qr_analysis"].get("coverage_complete") is True
        assert isinstance(dossier["differential_analysis"], dict)
        assert isinstance(dossier["polyglot_analysis"], dict)
        assert isinstance(dossier["phishing_analysis"], dict)
        assert isinstance(dossier["encryption_analysis"], dict)
        assert dossier["xai_coverage"]["nodes_total"] > 0
        assert isinstance(payload["prediction_blockers"], list)

    vi_default = client.post("/api/ai/chat", json={"scan_id": threat_id, "question": "hello"})
    assert vi_default.status_code == 200
    assert vi_default.json()["lang"] == "vi"
    assert "Xin chào" in vi_default.json()["answer"]

    vi_none = client.post("/api/ai/chat", json={"scan_id": threat_id, "question": "hello", "lang": None})
    assert vi_none.status_code == 200
    assert vi_none.json()["lang"] == "vi"
    assert "Xin chào" in vi_none.json()["answer"]

    vi_unsupported = client.post("/api/ai/chat", json={"scan_id": threat_id, "question": "hello", "lang": "fr"})
    assert vi_unsupported.status_code == 200
    assert vi_unsupported.json()["lang"] == "vi"
    assert "Xin chào" in vi_unsupported.json()["answer"]

    en_hello = client.post("/api/ai/chat", json={"scan_id": threat_id, "question": "hello", "lang": "en"})
    assert en_hello.status_code == 200
    en_hello_json = en_hello.json()
    assert en_hello_json["lang"] == "en"
    assert "Hello" in en_hello_json["answer"]
    assert "Xin chào" not in en_hello_json["answer"]
    assert "concisely and clearly in English" in en_hello_json["llm_system_prompt"]

    en_risk = client.post(
        "/api/ai/chat",
        json={"scan_id": threat_id, "question": "What risks apply if I open this PDF?", "lang": "en"},
    )
    assert en_risk.status_code == 200
    en_risk_json = en_risk.json()
    assert en_risk_json["lang"] == "en"
    assert threat_data["verdict"] in en_risk_json["answer"]
    assert not any(ch in en_risk_json["answer"] for ch in "ăâđêôơưĂÂĐÊÔƠƯáàảãạéèẻẽẹíìỉĩịóòỏõọúùủũụýỳỷỹỵ")
