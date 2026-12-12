from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
from pathlib import Path
import re
import threading
from urllib.parse import urlparse

from tests.test_web_notifications import (
    REPO_ROOT,
    STATIC_DIR,
    TEMPLATE_PATH,
    _browser_attributes,
    _inline_core_module,
)


def _serve_bilingual_harness(
    probe_script: str,
    *,
    host_page: str | None = None,
    head_script: str = "",
    pre_module_script: str = "",
) -> tuple[ThreadingHTTPServer, threading.Thread]:
    scan_payload = {
        "scan_id": "scan-bilingual-01",
        "file_name": "threat_sample.pdf",
        "file_size_bytes": 12288,
        "pages_count": 2,
        "pdf_version": "1.7",
        "verdict": "MALICIOUS",
        "prediction_available": True,
        "prediction_blockers": [],
        "malware_probability": 0.94,
        "raw_model_probability": 0.94,
        "decision_threshold": 0.5,
        "score_source": "neural_calibrated",
        "confidence": "HIGH",
        "is_ood": False,
        "ood_score": 0.24,
        "ood_threshold": 0.85,
        "latency_ms": 18.4,
        "sha256": "a" * 64,
        "ai_threat_explanation": {
            "executive_summary": "Tóm tắt tiếng Việt cho tệp nguy hiểm.",
            "danger_analysis": [
                {"title": "Điểm mô hình", "detail": "Điểm mô hình đạt 94%."},
                {"title": "Dấu hiệu cấu trúc", "detail": "Phát hiện /OpenAction và JavaScript."},
                {"title": "Làm sạch tệp (CDR)", "detail": "Khuyến nghị chạy CDR."},
            ],
            "key_findings": ["Khóa tự chạy /OpenAction được quan sát."],
            "recommended_action": "Không mở bản gốc; hãy chạy Làm sạch tệp.",
            "i18n": {
                "vi": {
                    "executive_summary": "Tóm tắt tiếng Việt cho tệp nguy hiểm.",
                    "danger_analysis": [
                        {"title": "Điểm mô hình", "detail": "Điểm mô hình đạt 94%."},
                        {"title": "Dấu hiệu cấu trúc", "detail": "Phát hiện /OpenAction và JavaScript."},
                        {"title": "Làm sạch tệp (CDR)", "detail": "Khuyến nghị chạy CDR."},
                    ],
                    "key_findings": ["Khóa tự chạy /OpenAction được quan sát."],
                    "recommended_action": "Không mở bản gốc; hãy chạy Làm sạch tệp.",
                },
                "en": {
                    "executive_summary": "English executive summary for flagged PDF.",
                    "danger_analysis": [
                        {"title": "Model Score", "detail": "Calibrated probability reached 94%."},
                        {"title": "Structural Signals", "detail": "Observed /OpenAction trigger and JavaScript."},
                        {"title": "CDR Sanitization", "detail": "Run in-place CDR before viewing."},
                    ],
                    "key_findings": ["Observed static /OpenAction auto-trigger."],
                    "recommended_action": "Do not open the original file; disarm with CDR first.",
                },
            },
        },
        "threat_taxonomy": {
            "threat_label": "JS_OpenAction",
            "threat_title_vi": "JavaScript tự chạy khi mở",
            "summary_vi": "Phát hiện khóa /OpenAction kích hoạt mã kịch bản.",
            "total_analyzers": 2,
            "detected_count": 1,
            "categories_vi": [{"code": "trojan", "label_vi": "Mã JavaScript"}],
            "families_vi": [{"code": "pdfjs", "label_vi": "PDF chứa JavaScript"}],
            "behavior_tags_vi": [{"code": "autoaction", "label_vi": "Tự chạy khi mở", "is_risk": True}],
            "matched_cves": [{"cve_id": "CVE-2010-0188"}],
            "mitre_attack": [
                {
                    "id": "T1059.007",
                    "name": "JavaScript",
                    "tactic": "Execution",
                    "evidence": "/Catalog/OpenAction -> /JS",
                }
            ],
            "ml_label_predictions": [
                {
                    "id": "js_script_exec",
                    "analyzer": "js_script_exec",
                    "label_vi": "Kích hoạt JavaScript",
                    "evidence_status": "observed",
                    "probability_pct": 92.5,
                    "model_flagged": True,
                    "detected": True,
                    "evidence": "/Catalog/OpenAction -> /JS",
                },
                {
                    "id": "embedded_dropper_or_launch",
                    "analyzer": "embedded_dropper_or_launch",
                    "label_vi": "Tệp nhúng",
                    "evidence_status": "not_observed",
                    "probability_pct": 3.5,
                    "model_flagged": False,
                    "detected": False,
                    "evidence": "Không ghi nhận tệp nhúng.",
                },
            ],
        },
        "graph_nodes": [
            {"id": "catalog:root", "label": "/Catalog", "kind": "catalog", "is_threat": False, "size_bytes": 120},
            {
                "id": "action:open_action",
                "obj_ref_str": "obj_4 0 R",
                "label": "/OpenAction",
                "kind": "action",
                "is_threat": True,
                "size_bytes": 256,
                "entropy": 4.82,
            },
        ],
        "graph_edges": [{"from": "catalog:root", "to": "action:open_action", "label": "OPEN_ACTION"}],
        "forensic_dossier": {
            "model_generation": "v4",
            "modality_schema": "v4_dag_action_ir_tabular",
            "cross_modal_weights": {"graph_weight": 0.45, "tabular_weight": 0.35, "action_ir_weight": 0.20},
            "attack_path": ["Catalog (/Root)", "Action (/OpenAction)", "Script (/JS)"],
            "attack_path_kind": "observed_active_object",
            "attack_path_string": "Catalog (/Root) -> Action (/OpenAction) -> Script (/JS)",
            "xai_method": "occlusion",
            "xai_metrics": {
                "fidelity_score": 0.912,
                "comprehensiveness_drop": 0.438,
                "sparsity_index": 22.5,
                "lipschitz_stability": 0.042,
            },
            "xai_coverage": {
                "nodes_measured": 2,
                "nodes_total": 4,
                "tabular_features_measured": 18,
                "tabular_features_total": 20,
            },
            "cross_attention_matrix": [
                {
                    "node_id": "action:open_action",
                    "source_obj_ref": "obj_4 0 R",
                    "source_role": "Action (/OpenAction)",
                    "attention_score": 0.674,
                    "impact_tier": "Critical",
                }
            ],
            "tabular_attributions": [
                {
                    "feature_name": "lexical_JS",
                    "raw_value": 2,
                    "train_mean": 0.04,
                    "z_score": 4.12,
                    "attribution_score": 0.31,
                    "impact_pct": 41.5,
                    "direction": "threat",
                }
            ],
            "ast_token_attributions": [
                {
                    "token_type": "CallExpression",
                    "count": 7,
                    "raw_attention": 0.38,
                    "normalized_pct": 38.0,
                }
            ],
            "ast_token_attribution_source": "model_attention",
            "trigger_objects": [
                {
                    "object_id": "action:open_action",
                    "obj_ref_str": "obj_4 0 R",
                    "kind": "action",
                    "invoker": "/OpenAction",
                    "is_threat_trigger": True,
                    "xai_saliency": 0.674,
                }
            ],
            "threat_scripts": [
                {
                    "script_id": "script:open_action",
                    "parent_id": "action:open_action",
                    "entropy": 5.12,
                    "length_chars": 148,
                    "is_verified_benign": False,
                    "dangerous_indicators": ["eval_exec", "alert_trigger"],
                    "code_snippet": "app.alert('test'); eval('x');",
                    "deobfuscation_techniques": ["unescape"],
                }
            ],
            "js_semantics": {"has_scripts": True, "is_verified_benign_js": False},
            "signature_matches": [{"id": "PDF_JS_OPENACTION", "severity": "high"}],
            "codec_inspection_limits": [],
            "codec_anomalies": [],
            "encryption_analysis": {
                "encrypted": False,
                "password_locked": False,
                "graph_inspected": True,
                "inspection_warnings": [],
            },
            "qr_analysis": {
                "images_scanned": 0,
                "decoded_uris": [],
                "suspicious_uris": [],
                "coverage_complete": True,
            },
            "phishing_analysis": {"has_phishing_threat": False, "suspicious_uris": [], "total_uris": 0},
            "polyglot_analysis": {"has_polyglot_payload": False, "incremental_eof_count": 1},
            "differential_analysis": {
                "has_differential_evasion": False,
                "pypdf_pages": 2,
                "pikepdf_pages": 2,
                "anomalies": [],
            },
            "xfa_analysis": {"present": False},
            "mitre_cascade": [
                {
                    "title": "Điểm kiểm tra 1: /Catalog/OpenAction",
                    "description": "Legacy saliency duplicate 67.4%.",
                    "severity": "critical",
                    "risk_score": "Mức liên quan: 67.4%",
                    "node_id": "action:open_action",
                    "tags": ["/OpenAction"],
                }
            ],
        },
    }
    disarm_payload = {
        "scan_id": "scan-bilingual-01",
        "file_name": "threat_sample.pdf",
        "is_sanitized": True,
        "quarantine_recommended": False,
        "sanitization_mode": "full",
        "original_pages": 2,
        "sanitized_pages": 2,
        "size_before": 12288,
        "size_after": 11600,
        "extracted_text_chars": 420,
        "text_integrity_verified": True,
        "content_streams_preserved": True,
        "resources_preserved": True,
        "sha256_after": "b" * 64,
        "removed_triggers": ["catalog_OpenAction"],
        "object_diff_matrix": [
            {
                "object_id": "1 0 R (/Root)",
                "object_type": "Hành động tự chạy (/OpenAction)",
                "diagnosis": "Tự chạy khi mở tệp PDF",
                "cdr_action": "Gỡ bỏ hành động tự chạy",
                "status": "Đã gỡ bỏ",
                "visual_impact": None,
            }
        ],
        "post_scan_verification": {"verdict_after": "BENIGN"},
        "visual_similarity": {"mean_ssim": 0.995},
    }
    mail_payload = {
        "eml_job_id": "eml-bilingual-01",
        "subject": "Quarterly Report",
        "source": "generated_from_pdf",
        "action": "SANITIZED_ATTACHMENT",
        "total_attachments": 1,
        "has_sanitized_eml": True,
        "attachments": [{"disarmed": True}],
    }
    raf_shim = (
        '<script nonce="test-nonce">'
        "let _rafTs = 0;"
        "window.requestAnimationFrame = (cb) => setTimeout(() => cb((_rafTs += 16.67)), 16);"
        "window.cancelAnimationFrame = (id) => clearTimeout(id);"
        "</script>"
    )
    head_extra = f'<script nonce="test-nonce">{head_script}</script>' if head_script else ""
    pre_mod = f'<script nonce="test-nonce">{pre_module_script}</script>' if pre_module_script else ""
    html = (
        TEMPLATE_PATH.read_text(encoding="utf-8")
        .replace("__MALPDF_CSP_NONCE__", "test-nonce")
        .replace("__MALPDF_ASSET_VERSION__", "1")
        .replace("<head>", f"<head>{raf_shim}{head_extra}", 1)
        .replace("</body>", f'{pre_mod}<script type="module" nonce="test-nonce">{probe_script}</script></body>')
    )

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def _send_json(self, payload: object, status: int = 200) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            path = urlparse(self.path).path
            if path == "/host" and host_page is not None:
                raw = host_page.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            if path == "/":
                raw = html.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            if path.startswith("/assets/"):
                asset = STATIC_DIR / Path(path).name
                if asset.is_file():
                    raw = asset.read_bytes()
                    ctype = mimetypes.guess_type(asset.name)[0] or "application/octet-stream"
                    if asset.suffix == ".js":
                        ctype = "application/javascript; charset=utf-8"
                    elif asset.suffix == ".css":
                        ctype = "text/css; charset=utf-8"
                    self.send_response(200)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
            if path == "/api/health":
                self._send_json({"status": "healthy", "prediction_available": True, "max_upload_bytes": 50_000_000})
                return
            if path == "/api/scans":
                self._send_json([scan_payload])
                return
            if path == "/api/gateway/history":
                self._send_json(
                    {
                        "summary": {
                            "total_emails": 1,
                            "intercepted_threats": 1,
                            "passed_clean": 0,
                            "avg_latency_ms": 14.2,
                        },
                        "results": [
                            {
                                "msg_id": "M-1",
                                "subject": "Quarterly Report",
                                "source": "generated_from_pdf",
                                "attachment": "threat_sample.pdf",
                                "action": "SANITIZED_ATTACHMENT",
                                "latency_ms": 14.2,
                                "eml_job_id": "eml-bilingual-01",
                            }
                        ],
                    }
                )
                return
            if path == "/api/audit/logs":
                self._send_json(
                    {
                        "stats": {
                            "total_events": 2,
                            "threats_flagged": 1,
                            "files_disarmed": 1,
                            "avg_latency_ms": 16.3,
                        },
                        "logs": [
                            {
                                "event_id": "EV-1",
                                "timestamp": "2026-12-06T02:00:00Z",
                                "event": "SCAN_COMPLETED",
                                "details": {
                                    "file_name": "threat_sample.pdf",
                                    "verdict": "MALICIOUS",
                                    "status": "SCANNED",
                                    "latency_ms": 18.4,
                                },
                            }
                        ],
                    }
                )
                return
            if path == "/api/quarantine/list":
                self._send_json([])
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            path = urlparse(self.path).path
            content_len = int(self.headers.get("Content-Length") or "0")
            if content_len > 0:
                self.rfile.read(content_len)
            if path == "/api/scan":
                self._send_json(scan_payload)
                return
            if path.startswith("/api/disarm/"):
                self._send_json(disarm_payload)
                return
            if path.startswith("/api/gateway/inspect-job/"):
                self._send_json(mail_payload)
                return
            self.send_response(404)
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def test_all_cdr_and_session_error_codes_localized_en(tmp_path: Path) -> None:
    cdr_source = (REPO_ROOT / "src/malpdf/cdr/engine.py").read_text(encoding="utf-8")
    cdr_codes = sorted(set(re.findall(r'raise ValueError\("(cdr_[^"]+)"\)', cdr_source)))
    expected_codes = [
        *cdr_codes,
        "invalid_disarm_mode",
        "ssim_requires_matching_nonempty_images",
        "browser_session_capacity_reached",
        "browser_session_context_required",
    ]
    page = (
        '<!doctype html><html><head><meta charset="utf-8"></head><body><script>\n'
        + _inline_core_module()
        + '\nappState.lang = "en";\nconst codes = '
        + json.dumps(expected_codes)
        + ";\nconst mapped = Object.fromEntries(codes.map((c) => [c, _formatApiErrorVi(422, c)]));"
        + "\ndocument.documentElement.setAttribute('data-mapped', JSON.stringify(mapped));"
        + "\n</script></body></html>"
    )
    attrs = _browser_attributes(tmp_path, page, profile_name="error-map-en")
    mapped = json.loads(attrs["data-mapped"])
    for code in expected_codes:
        text = mapped[code]
        assert text and text != code, f"Untranslated EN code: {code} -> {text}"
        assert "_" not in text, f"Raw snake_case leaked in EN for {code}: {text}"


def test_evidence_five_static_states_and_xai_proof_guards(tmp_path: Path) -> None:
    probe = r"""
import {
  buildXaiProofSummary,
  buildModelAttributionRows,
  buildStaticBehaviorChain,
  translateTaxonomyCategory,
  translateTaxonomyFamily,
  translateSiemAction,
} from "/assets/dashboard-i18n.js";

const root = document.documentElement;
try {
  const proofInvalid = buildXaiProofSummary({
    xai_metrics: { fidelity_score: -0.1, comprehensiveness_drop: null, sparsity_index: 22.5, lipschitz_stability: -0.5 },
    xai_coverage: { nodes_measured: 7, nodes_total: 4, tabular_features_measured: 0, tabular_features_total: 0 },
  }, "en");
  const proofMap = Object.fromEntries(proofInvalid.items.map((x) => [x.key, x.valueText]));

  const rowsFreqExcluded = buildModelAttributionRows({
    xai_method: "occlusion",
    cross_attention_matrix: [{ node_id: "action:open_action", source_obj_ref: "obj_4 0 R", source_role: "Action", attention_score: 0.72 }],
    tabular_attributions: [
      { feature_name: "lexical_JS", raw_value: 2, train_mean: 0.1, z_score: 3.1, impact_pct: 55.0, direction: "threat" },
      { feature_name: "raw_entropy", raw_value: 7.4, attribution_score: 100.0, direction: "threat" },
      { feature_name: "object_count", raw_value: 40, attribution_score: 200.0, direction: "threat" },
    ],
    ast_token_attributions: [{ token_type: "CallExpression", count: 4, normalized_pct: 40.0 }],
    ast_token_attribution_source: "observed_node_frequency",
  }, [], "en");

  const rowsModelAttn = buildModelAttributionRows({
    xai_method: "occlusion",
    cross_attention_matrix: [{ node_id: "action:open_action", source_obj_ref: "obj_4 0 R", source_role: "Action", attention_score: 0.72 }],
    tabular_attributions: [{ feature_name: "lexical_JS", raw_value: 2, train_mean: 0.1, z_score: 3.1, impact_pct: 55.0, direction: "threat" }],
    ast_token_attributions: [{ token_type: "CallExpression", count: 4, normalized_pct: 40.0 }],
    ast_token_attribution_source: "model_attention",
  }, [], "en");

  const parsedNodes = [
    { id: "catalog:root", kind: "catalog" },
    { id: "page:1", kind: "page" },
  ];
  const fullEmptyStatic = {
    xai_coverage: { nodes_total: 8 },
    trigger_objects: [],
    threat_scripts: [],
    signature_matches: [],
    js_semantics: { has_scripts: false, is_verified_benign_js: false },
    codec_anomalies: [],
    codec_inspection_limits: [],
    qr_analysis: { coverage_complete: true, images_scanned: 0, decoded_uris: [], suspicious_uris: [] },
    differential_analysis: { has_differential_evasion: false, pypdf_pages: 2, pikepdf_pages: 2, anomalies: [] },
    polyglot_analysis: { has_polyglot_payload: false, incremental_eof_count: 1 },
    phishing_analysis: { has_phishing_threat: false, suspicious_uris: [] },
    encryption_analysis: { encrypted: false, password_locked: false, graph_inspected: true, inspection_warnings: [] },
  };

  const s1 = buildStaticBehaviorChain({ verdict: "BENIGN", forensic_dossier: null }, "en");
  const s2 = buildStaticBehaviorChain({
    verdict: "MALICIOUS",
    prediction_available: true,
    prediction_blockers: [],
    graph_nodes: parsedNodes,
    threat_taxonomy: { matched_cves: [{ cve_id: "CVE-2010-0188" }], mitre_attack: [{ id: "T1059.007", name: "JavaScript" }] },
    forensic_dossier: {
      ...fullEmptyStatic,
      attack_path_kind: "observed_active_object",
      attack_path: ["Catalog (/Root)", "Action (/OpenAction)", "JS (obj_9 0 R)"],
      attack_path_string: "Catalog (/Root) -> Action (/OpenAction) -> JS (obj_9 0 R)",
      trigger_objects: [{ object_id: "action:open_action", invoker: "/OpenAction", is_threat_trigger: true, xai_saliency: 0.88 }],
      threat_scripts: [{ parent_id: "obj_12 0 R", length_chars: 40, entropy: 4.1, dangerous_indicators: ["eval_exec"] }],
      js_semantics: { has_scripts: true, is_verified_benign_js: false },
      signature_matches: [{ id: "RULE_1" }],
    },
  }, "en");
  const s3EmptyObjects = buildStaticBehaviorChain({
    verdict: "BENIGN",
    prediction_available: true,
    prediction_blockers: [],
    graph_nodes: parsedNodes,
    forensic_dossier: {
      xai_coverage: { nodes_total: 8 },
      trigger_objects: [],
      threat_scripts: [],
      signature_matches: [],
      codec_anomalies: [],
      codec_inspection_limits: [],
      qr_analysis: { coverage_complete: true, images_scanned: 0 },
      js_semantics: {},
      differential_analysis: {},
      polyglot_analysis: {},
      phishing_analysis: {},
      encryption_analysis: {},
    },
  }, "en");
  const s3PartialWithFinding = buildStaticBehaviorChain({
    verdict: "MALICIOUS",
    prediction_available: true,
    prediction_blockers: [],
    graph_nodes: parsedNodes,
    forensic_dossier: {
      ...fullEmptyStatic,
      trigger_objects: [{ object_id: "action:open_action", invoker: "/OpenAction", is_threat_trigger: true }],
      codec_inspection_limits: [{ reason: "resource_limit" }],
    },
  }, "en");
  const s4 = buildStaticBehaviorChain({
    verdict: "BENIGN",
    pages_count: 2,
    pdf_version: "1.7",
    prediction_available: true,
    prediction_blockers: [],
    graph_nodes: parsedNodes,
    forensic_dossier: fullEmptyStatic,
  }, "en");
  const s5Blocklist = buildStaticBehaviorChain({
    verdict: "MALICIOUS",
    score_source: "threat_intel_blocklist",
    pages_count: 1,
    prediction_available: true,
    prediction_blockers: [],
    graph_nodes: parsedNodes,
    forensic_dossier: fullEmptyStatic,
  }, "en");
  const s5UnknownSrc = buildStaticBehaviorChain({
    verdict: "MALICIOUS",
    pages_count: 1,
    prediction_available: true,
    prediction_blockers: [],
    graph_nodes: parsedNodes,
    forensic_dossier: fullEmptyStatic,
  }, "en");
  const s5Neural = buildStaticBehaviorChain({
    verdict: "MALICIOUS",
    score_source: "neural_calibrated",
    pages_count: 1,
    prediction_available: true,
    prediction_blockers: [],
    graph_nodes: parsedNodes,
    forensic_dossier: fullEmptyStatic,
  }, "en");

  const famTranslations = {
    js: translateTaxonomyFamily({ code: "js_script_exec" }, "en"),
    loop: translateTaxonomyFamily({ code: "buffer_loop_staging" }, "en"),
    gnn: translateTaxonomyFamily({ code: "gnn-structural" }, "en"),
    cveFam: translateTaxonomyFamily({ code: "cve-2010-0188" }, "en"),
    cveCat: translateTaxonomyCategory({ code: "cve-2010-0188" }, "en"),
  };
  const siemTranslations = {
    removed: translateSiemAction("Đã gỡ 5 khóa kích hoạt", "en"),
    disarming: translateSiemAction("Đang làm sạch tệp", "en"),
    quarantine: translateSiemAction("Đã lưu vào khu cách ly", "en"),
    above: translateSiemAction("Vượt ngưỡng cảnh báo", "en"),
    ablation: translateSiemAction("Gỡ thử trên bản sao: action:open_action (-79.00 điểm %)", "en"),
  };

  root.dataset.unitResult = JSON.stringify({
    proofMap,
    rowsFreqExcluded,
    rowsModelAttn,
    famTranslations,
    siemTranslations,
    states: [s1, s2, s3EmptyObjects, s3PartialWithFinding, s4, s5Blocklist, s5UnknownSrc, s5Neural],
  });
} catch (err) {
  root.dataset.runtimeError = String(err?.stack || err);
}
"""
    server, _thread = _serve_bilingual_harness(probe)
    try:
        port = server.server_address[1]
        attrs = _browser_attributes(
            tmp_path,
            url=f"http://127.0.0.1:{port}/",
            extra_args=["--window-size=1280,800", "--force-prefers-reduced-motion"],
            virtual_time_budget=8000,
            profile_name="evidence-unit",
        )
    finally:
        server.shutdown()
        server.server_close()

    assert "data-runtime-error" not in attrs, attrs.get("data-runtime-error")
    data = json.loads(attrs["data-unit-result"])
    assert data["proofMap"]["fidelity"] == "Not measured"
    assert data["proofMap"]["sparsity"] == "22.5%"
    assert data["proofMap"]["lipschitz"] == "Not measured"
    assert data["proofMap"]["graph_cov"] == "Not measured"
    assert data["proofMap"]["tab_cov"] == "N/A"
    assert [r["branch"] for r in data["rowsFreqExcluded"]] == ["graph", "tabular", "tabular", "tabular"]
    assert data["rowsFreqExcluded"][2]["scoreText"] == "Raw attr +100.0000"
    assert data["rowsFreqExcluded"][3]["scoreText"] == "Raw attr +200.0000"
    assert (
        data["rowsFreqExcluded"][1]["sortValue"]
        > data["rowsFreqExcluded"][3]["sortValue"]
        > data["rowsFreqExcluded"][2]["sortValue"]
    )
    assert [r["branch"] for r in data["rowsModelAttn"]] == ["graph", "tabular", "ast"]
    assert (
        data["rowsModelAttn"][0]["sortValue"]
        > data["rowsModelAttn"][1]["sortValue"]
        > data["rowsModelAttn"][2]["sortValue"]
    )

    s1, s2, s3_empty_objs, s3_partial, s4, s5_blocklist, s5_unknown, s5_neural = data["states"]
    assert s1["state"] == "unavailable"
    assert s2["state"] == "observed_findings"
    s2_text = " ".join(st["title"] + " " + st["description"] + " " + st["badge"] for st in s2["stages"])
    assert "88.0%" not in s2_text and "saliency" not in s2_text.lower()
    assert "trigger-to-script" not in s2_text.lower()
    assert "reference path to active object" in s2_text.lower()
    assert "Mapped" in s2_text
    assert s3_empty_objs["state"] == "limited_coverage"
    assert s3_partial["state"] == "limited_coverage"
    assert any(st["id"] == "check-triggers" for st in s3_partial["stages"])
    assert any(st["id"] == "static-coverage-limit" for st in s3_partial["stages"])
    assert s4["state"] == "verified_clean"
    assert s5_blocklist["state"] == "completed_no_static_triggers"
    assert "threat_intel_blocklist" in s5_blocklist["stages"][0]["description"]
    assert "model" not in s5_blocklist["stages"][0]["description"].lower()
    assert s5_unknown["state"] == "completed_no_static_triggers"
    assert s5_unknown["stages"][0]["tags"] == ["Completed checks"]
    assert s5_neural["state"] == "completed_no_static_triggers"
    assert "neural" in s5_neural["stages"][0]["description"].lower()
    assert data["famTranslations"] == {
        "js": "JavaScript-bearing PDF",
        "loop": "Loop-Heavy Script",
        "gnn": "Anomalous PDF Structure",
        "cveFam": "CVE-2010-0188 Exploit",
        "cveCat": "CVE-2010-0188 Vulnerability",
    }
    assert data["siemTranslations"] == {
        "removed": "Removed 5 active trigger(s)",
        "disarming": "Sanitizing PDF",
        "quarantine": "Saved original to quarantine",
        "above": "Above alert threshold",
        "ablation": "Excised on copy: action:open_action (-79.00 pp)",
    }


def test_bilingual_full_dashboard_desktop_1440_and_mobile_390(tmp_path: Path) -> None:
    probe = r"""
const root = document.documentElement;
window.addEventListener("error", (e) => { root.dataset.runtimeError = String(e.message || true); });
window.addEventListener("unhandledrejection", (e) => { root.dataset.runtimeError = String(e.reason?.stack || e.reason || true); });
const waitFor = async (predicate, maxTicks = 250) => {
  for (let i = 0; i < maxTicks; i++) {
    if (predicate()) return true;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  return Boolean(predicate());
};

(async () => {
  try {
    await waitFor(() => Boolean(window.__malpdfDebug));
    const initialStorage = Object.keys(localStorage);
    const initialLang = root.lang;
    const initialToggle = document.getElementById("lang-toggle-text").textContent.trim();

    const dt = new DataTransfer();
    dt.items.add(new File(["%PDF-1.7\n%%EOF\n"], "threat_sample.pdf", { type: "application/pdf" }));
    const fileInput = document.getElementById("file-input");
    fileInput.files = dt.files;
    fileInput.dispatchEvent(new Event("change", { bubbles: true }));
    await waitFor(() => !document.getElementById("results-panel").classList.contains("hidden"));

    const viXaiRows = document.querySelectorAll("#cross-matrix-body tr").length;
    const viProofChips = document.querySelectorAll("#xai-proof-strip .xai-proof-chip").length;
    const viStaticText = document.getElementById("mitre-cascade-container").innerText;

    document.getElementById("btn-lang-toggle").click();
    await waitFor(() => root.lang === "en");

    const enStorage = Object.keys(localStorage);
    const enLang = root.lang;
    const enToggle = document.getElementById("lang-toggle-text").textContent.trim();
    const enH1Overflow = document.querySelector("h1").scrollWidth - document.querySelector("h1").clientWidth;
    const enTablistOverflow =
      document.getElementById("primary-tablist").scrollWidth - document.getElementById("primary-tablist").clientWidth;
    const enHeadline = document.getElementById("status-headline").textContent.trim();
    const enAiSummary = document.getElementById("ai-executive-summary").textContent.trim();
    const enWelcome = document.querySelector('[data-ai-welcome="1"] p').textContent.trim();
    const enXaiBranches = Array.from(document.querySelectorAll("#cross-matrix-body tr[data-xai-branch]")).map(
      (tr) => tr.dataset.xaiBranch,
    );
    const enMobileLabels = Array.from(document.querySelectorAll("#cross-matrix-body tr:first-child td")).map(
      (td) => td.dataset.label,
    );
    const enStaticText = document.getElementById("mitre-cascade-container").innerText;
    const enStaticState = document.getElementById("mitre-cascade-container").dataset.staticState;

    await window.__malpdfDebug.switchTab("cdr", { transition: false });
    document.getElementById("btn-execute-disarm").click();
    await waitFor(() => document.getElementById("btn-disarm-text").textContent.trim() === "Sanitized");
    const enCdrDiffText = document.getElementById("cdr-diff-table-body").innerText;

    await window.__malpdfDebug.switchTab("mail", { transition: false });
    const enMailBtnText = document.getElementById("mail-active-job-text").textContent.trim();

    await window.__malpdfDebug.switchTab("siem", { transition: false });
    await waitFor(() => document.getElementById("siem-stream-body").rows.length > 0);
    const enSiemText = document.getElementById("siem-stream-body").innerText;

    document.getElementById("btn-lang-toggle").click();
    await waitFor(() => root.lang === "vi");
    const backToViStorage = Object.keys(localStorage);

    root.dataset.bilingualResult = JSON.stringify({
      initialStorage,
      initialLang,
      initialToggle,
      viXaiRows,
      viProofChips,
      viStaticText,
      enStorage,
      enLang,
      enToggle,
      enH1Overflow,
      enTablistOverflow,
      enHeadline,
      enAiSummary,
      enWelcome,
      enXaiBranches,
      enMobileLabels,
      enStaticText,
      enStaticState,
      enCdrDiffText,
      enMailBtnText,
      enSiemText,
      backToViStorage,
    });
  } catch (err) {
    root.dataset.runtimeError = String(err?.stack || err);
  }
})();
"""
    server, _thread = _serve_bilingual_harness(probe)
    try:
        port = server.server_address[1]
        attrs = _browser_attributes(
            tmp_path,
            url=f"http://127.0.0.1:{port}/",
            extra_args=["--window-size=1440,900", "--force-prefers-reduced-motion"],
            virtual_time_budget=25000,
            profile_name="bilingual-desktop",
        )
    finally:
        server.shutdown()
        server.server_close()

    assert "data-runtime-error" not in attrs, attrs.get("data-runtime-error")
    res = json.loads(attrs["data-bilingual-result"])
    assert res["initialStorage"] == []
    assert res["initialLang"] == "vi"
    assert res["initialToggle"] == "EN"
    assert res["viXaiRows"] == 3
    assert res["viProofChips"] == 6
    assert "67.4%" not in res["viStaticText"]
    assert res["enStorage"] == ["malpdf-lang"]
    assert res["enLang"] == "en"
    assert res["enToggle"] == "VI"
    assert res["enH1Overflow"] <= 1, res["enH1Overflow"]
    assert res["enTablistOverflow"] <= 1, res["enTablistOverflow"]
    assert res["enHeadline"] == "Malware Warning Detected"
    assert res["enAiSummary"] == "English executive summary for flagged PDF."
    assert "Completed scan for threat_sample.pdf" in res["enWelcome"]
    assert res["enXaiBranches"] == ["graph", "tabular", "ast"]
    assert res["enMobileLabels"] == [
        "Component / Feature",
        "Branch & Measurement",
        "Attribution Magnitude",
        "Inspect",
    ]
    assert res["enStaticState"] == "observed_findings"
    assert "67.4%" not in res["enStaticText"]
    assert "Auto-Open Action" in res["enCdrDiffText"]
    assert "Hành động tự chạy" not in res["enCdrDiffText"]
    assert res["enMailBtnText"] == "Test Mail Gateway with Active PDF"
    assert "PDF Scan Completed" in res["enSiemText"]
    assert res["backToViStorage"] == []

    host_page = r"""<!doctype html>
<html><head><meta charset="utf-8"><style>html,body{margin:0;padding:0;}</style></head>
<body>
<iframe id="mobile-frame" src="/" style="width:390px;height:844px;border:0;display:block;"></iframe>
<script>
const outer = document.documentElement;
const frame = document.getElementById("mobile-frame");
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
frame.addEventListener("load", async () => {
  try {
    const win = frame.contentWindow;
    const doc = frame.contentDocument;
    const root = doc.documentElement;
    for (let i = 0; i < 60 && !win.__malpdfDebug; i++) await sleep(25);
    doc.getElementById("btn-lang-toggle").click();
    await sleep(60);
    const widths = {};
    for (const tab of ["scan", "graph", "cdr", "mail", "siem"]) {
      await win.__malpdfDebug.switchTab(tab, { transition: false });
      await sleep(60);
      widths[tab] = { scrollWidth: root.scrollWidth, clientWidth: root.clientWidth, lang: root.lang };
    }
    outer.dataset.mobileEn = JSON.stringify(widths);
  } catch (err) {
    outer.dataset.runtimeError = String(err?.stack || err);
  }
});
</script></body></html>"""
    m_server, _m_thread = _serve_bilingual_harness("", host_page=host_page)
    try:
        m_port = m_server.server_address[1]
        m_attrs = _browser_attributes(
            tmp_path,
            url=f"http://127.0.0.1:{m_port}/host",
            extra_args=["--window-size=600,900", "--force-prefers-reduced-motion"],
            virtual_time_budget=15000,
            profile_name="bilingual-mobile-390",
        )
    finally:
        m_server.shutdown()
        m_server.server_close()

    assert "data-runtime-error" not in m_attrs, m_attrs.get("data-runtime-error")
    m_widths = json.loads(m_attrs["data-mobile-en"])
    for tab, metrics in m_widths.items():
        assert metrics["lang"] == "en", f"{tab} expected EN: {metrics}"
        assert metrics["scrollWidth"] <= 390, f"{tab} EN overflowed 390px: {metrics}"


def test_graph_threat_branch_filter_empty_state_ancestor_isolation_and_recovery(tmp_path: Path) -> None:
    probe_script = r"""
import { appState } from "/assets/dashboard-core.js";
import {
  clearGraphStage,
  collectThreatBranchNodeIds,
  initDAGGraph,
  inspectAndAblateNode,
  toggleThreatOnlyFilter,
} from "/assets/dashboard-graph.js";

const root = document.documentElement;
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

(async () => {
  try {
    for (let i = 0; i < 60 && !window.__malpdfDebug; i++) await sleep(25);

    const zeroIds = Array.from(
      collectThreatBranchNodeIds(
        [
          { id: "catalog:root", desc: { isThreat: false } },
          { id: "pages:root", desc: { isThreat: "false" } },
          { id: "page:0", desc: { isThreat: false } },
        ],
        [
          { from: "catalog:root", to: "pages:root" },
          { from: "pages:root", to: "page:0" },
        ],
      ),
    ).sort();

    const nestedIds = Array.from(
      collectThreatBranchNodeIds(
        [
          { id: "catalog:root", desc: { isThreat: false } },
          { id: "pages:root", desc: { isThreat: false } },
          { id: "page:0", desc: { isThreat: false } },
          { id: "stream:page_0", desc: { isThreat: false } },
          { id: "page:1", desc: { isThreat: false } },
          { id: "annot:1_0", desc: { isThreat: false } },
          { id: "action:annot_1_0", desc: { isThreat: true } },
        ],
        [
          { from: "catalog:root", to: "pages:root" },
          { from: "pages:root", to: "page:0" },
          { from: "page:0", to: "stream:page_0" },
          { from: "pages:root", to: "page:1" },
          { from: "page:1", to: "annot:1_0" },
          { from: "annot:1_0", to: "action:annot_1_0" },
        ],
      ),
    ).sort();

    const directCatalogIds = Array.from(
      collectThreatBranchNodeIds(
        [
          { id: "catalog:root", desc: { isThreat: false } },
          { id: "pages:root", desc: { isThreat: false } },
          { id: "page:0", desc: { isThreat: false } },
          { id: "action:open_action", desc: { isThreat: true } },
          { id: "script:open_action", desc: { isThreat: true } },
        ],
        [
          { from: "catalog:root", to: "pages:root" },
          { from: "pages:root", to: "page:0" },
          { from: "catalog:root", to: "action:open_action" },
          { from: "action:open_action", to: "script:open_action" },
        ],
      ),
    ).sort();

    const cycleIds = Array.from(
      collectThreatBranchNodeIds(
        [
          { id: "a", desc: { isThreat: false } },
          { id: "b", desc: { isThreat: false } },
          { id: "threat:1", desc: { isThreat: true } },
          { id: "orphan_benign", desc: { isThreat: false } },
        ],
        [
          { from: "a", to: "b" },
          { from: "b", to: "a" },
          { from: "b", to: "threat:1" },
          { from: "missing_node", to: "threat:1" },
        ],
      ),
    ).sort();

    const numericZeroIds = Array.from(
      collectThreatBranchNodeIds(
        [
          { id: 0, desc: { isThreat: false } },
          { id: 1, desc: { isThreat: true } },
        ],
        [{ from: 0, to: 1 }],
      ),
    ).sort((a, b) => a - b);

    const overlayState = () => {
      const container = document.getElementById("vis-container");
      const threatEl = document.getElementById("vis-threat-empty-state");
      const noScanEl = document.getElementById("vis-empty-placeholder");
      return {
        mountedOutside: !container.contains(threatEl) && !container.contains(noScanEl),
        threatHiddenAttr: threatEl.hidden,
        threatHiddenClass: threatEl.classList.contains("hidden"),
        noScanHiddenAttr: noScanEl.hidden,
        noScanHiddenClass: noScanEl.classList.contains("hidden"),
      };
    };

    const benignFivePage = {
      scan_id: "scan-benign-5p",
      file_name: "benign_5p.pdf",
      verdict: "BENIGN",
      prediction_available: true,
      malware_probability: 0.02,
      graph_nodes: [
        { id: "catalog:root", kind: "catalog", label: "/Catalog", is_threat: false },
        { id: "pages:root", kind: "pages", label: "/Pages", is_threat: false },
        { id: "page:0", kind: "page", label: "/Page (0)", is_threat: false },
        { id: "annot:0_0", kind: "annot", label: "/Annot 0", is_threat: false },
        { id: "annot:0_1", kind: "annot", label: "/Annot 1", is_threat: false },
        { id: "annot:0_2", kind: "annot", label: "/Annot 2", is_threat: false },
        { id: "page:1", kind: "page", label: "/Page (1)", is_threat: false },
        { id: "page:2", kind: "page", label: "/Page (2)", is_threat: false },
        { id: "page:3", kind: "page", label: "/Page (3)", is_threat: false },
        { id: "page:4", kind: "page", label: "/Page (4)", is_threat: false },
      ],
      graph_edges: [
        { from: "catalog:root", to: "pages:root" },
        { from: "pages:root", to: "page:0" },
        { from: "page:0", to: "annot:0_0" },
        { from: "page:0", to: "annot:0_1" },
        { from: "page:0", to: "annot:0_2" },
        { from: "pages:root", to: "page:1" },
        { from: "pages:root", to: "page:2" },
        { from: "pages:root", to: "page:3" },
        { from: "pages:root", to: "page:4" },
      ],
    };

    appState.currentScanResult = benignFivePage;
    appState.dagGraphDirty = true;
    appState.ablatedGraphNodeIds.clear();
    await window.__malpdfDebug.switchTab("graph", { transition: false });
    for (let i = 0; i < 80 && (!window.vis || appState.dagGraphDirty); i++) await sleep(25);
    await sleep(60);

    const initialCanvasCount = document.querySelectorAll("#vis-container canvas").length;
    const initialOverlay = overlayState();

    document.getElementById("btn-graph-filter-threat").click();
    await sleep(40);

    const emptyCanvasCount = document.querySelectorAll("#vis-container canvas").length;
    const emptyNodeCount = document.getElementById("graph-node-count").textContent.trim();
    const emptyEdgeCount = document.getElementById("graph-edge-count").textContent.trim();
    const emptyOverlay = overlayState();
    const emptyTitleVi = document.getElementById("vis-threat-empty-title").textContent.trim();
    const emptyToggleSubVi = document.getElementById("lbl-graph-filter-threat").textContent.trim();
    const emptyHudTitle = document.getElementById("hud-node-title").textContent.trim();
    const emptyAblateDisabled = document.getElementById("btn-ablate-node").getAttribute("aria-disabled");

    document.getElementById("btn-lang-toggle").click();
    await sleep(60);
    const emptyOverlayEn = overlayState();
    const emptyTitleEn = document.getElementById("vis-threat-empty-title").textContent.trim();
    const emptyBtnEn = document.getElementById("btn-graph-show-all-branches").textContent.trim();

    document.getElementById("btn-lang-toggle").click();
    await sleep(60);
    const emptyTitleBackVi = document.getElementById("vis-threat-empty-title").textContent.trim();

    await inspectAndAblateNode("annot:0_2");
    await sleep(40);
    const afterInspectCanvasCount = document.querySelectorAll("#vis-container canvas").length;
    const afterInspectOverlay = overlayState();
    const afterInspectFilterChecked = document.getElementById("btn-graph-filter-threat").getAttribute("aria-checked");
    const afterInspectCompactChecked = document.getElementById("btn-graph-compact").getAttribute("aria-checked");
    const afterInspectSelectedId = appState.selectedGraphNode?.id || null;

    const threatScan = {
      scan_id: "scan-threat-ablate",
      file_name: "threat_sample.pdf",
      verdict: "MALICIOUS",
      prediction_available: true,
      malware_probability: 0.94,
      graph_nodes: [
        { id: "catalog:root", kind: "catalog", label: "/Catalog", is_threat: false },
        { id: "pages:root", kind: "pages", label: "/Pages", is_threat: false },
        { id: "page:0", kind: "page", label: "/Page (0)", is_threat: false },
        { id: "action:open_action", kind: "action", label: "/OpenAction", is_threat: true },
        { id: "script:open_action", kind: "script", label: "/JS", is_threat: true },
      ],
      graph_edges: [
        { from: "catalog:root", to: "pages:root" },
        { from: "pages:root", to: "page:0" },
        { from: "catalog:root", to: "action:open_action" },
        { from: "action:open_action", to: "script:open_action" },
      ],
    };
    appState.currentScanResult = threatScan;
    appState.dagGraphDirty = false;
    appState.ablatedGraphNodeIds.clear();
    toggleThreatOnlyFilter();
    await sleep(40);
    const threatFilteredCount = document.getElementById("graph-node-count").textContent.trim();
    const threatFilteredEdges = document.getElementById("graph-edge-count").textContent.trim();

    appState.ablatedGraphNodeIds.add("action:open_action");
    appState.ablatedGraphNodeIds.add("script:open_action");
    appState.lastAblationResult = {
      ablation_method: "pikepdf_binary_excision",
      verdict_after: "BENIGN",
      excised_keys: ["/OpenAction", "/JS"],
      prob_before: 0.94,
      prob_after: 0.03,
      prob_delta: -0.91,
      remaining_threat_node_ids: [],
      latency_ms: 12.4,
    };
    initDAGGraph(threatScan, { preserveAblation: true });
    await sleep(40);
    const ablatedOverlay = overlayState();
    const ablatedDescVi = document.getElementById("vis-threat-empty-desc").textContent.trim();
    const ablatedBoxVisible = !document.getElementById("ablation-result-box").classList.contains("hidden");

    const recoveryBtn = document.getElementById("btn-graph-show-all-branches");
    recoveryBtn.focus();
    recoveryBtn.click();
    await sleep(40);
    const recoveredOverlay = overlayState();
    const recoveredCanvasCount = document.querySelectorAll("#vis-container canvas").length;
    const recoveredAblationStillVisible = !document.getElementById("ablation-result-box").classList.contains("hidden");
    const recoveredFocusId = document.activeElement?.id || null;

    const emptyGraphScan = {
      scan_id: "scan-empty-graph",
      file_name: "locked_empty.pdf",
      verdict: "UNAVAILABLE",
      prediction_available: false,
      graph_nodes: [],
      graph_edges: [],
    };
    appState.currentScanResult = emptyGraphScan;
    appState.dagGraphDirty = false;
    toggleThreatOnlyFilter();
    await sleep(30);
    const emptyScanFilteredOverlay = overlayState();
    document.getElementById("btn-graph-show-all-branches").click();
    await sleep(30);
    const emptyScanUnfilteredCanvasCount = document.querySelectorAll("#vis-container canvas").length;
    const emptyScanUnfilteredOverlay = overlayState();

    clearGraphStage();
    await sleep(30);
    const clearedOverlay = overlayState();
    const clearedCanvasCount = document.querySelectorAll("#vis-container canvas").length;

    root.dataset.graphThreatResult = JSON.stringify({
      zeroIds,
      nestedIds,
      directCatalogIds,
      cycleIds,
      numericZeroIds,
      initialCanvasCount,
      initialOverlay,
      emptyCanvasCount,
      emptyNodeCount,
      emptyEdgeCount,
      emptyOverlay,
      emptyTitleVi,
      emptyToggleSubVi,
      emptyHudTitle,
      emptyAblateDisabled,
      emptyOverlayEn,
      emptyTitleEn,
      emptyBtnEn,
      emptyTitleBackVi,
      afterInspectCanvasCount,
      afterInspectOverlay,
      afterInspectFilterChecked,
      afterInspectCompactChecked,
      afterInspectSelectedId,
      threatFilteredCount,
      threatFilteredEdges,
      ablatedOverlay,
      ablatedDescVi,
      ablatedBoxVisible,
      recoveredOverlay,
      recoveredCanvasCount,
      recoveredAblationStillVisible,
      recoveredFocusId,
      emptyScanFilteredOverlay,
      emptyScanUnfilteredCanvasCount,
      emptyScanUnfilteredOverlay,
      clearedOverlay,
      clearedCanvasCount,
    });
  } catch (err) {
    root.dataset.runtimeError = String(err?.stack || err);
  }
})();
"""
    server, _thread = _serve_bilingual_harness(probe_script)
    try:
        port = server.server_address[1]
        attrs = _browser_attributes(
            tmp_path,
            url=f"http://127.0.0.1:{port}/",
            extra_args=["--window-size=1440,960", "--force-prefers-reduced-motion"],
            virtual_time_budget=18000,
            profile_name="graph-threat-branch-filter",
        )
    finally:
        server.shutdown()
        server.server_close()

    assert "data-runtime-error" not in attrs, attrs.get("data-runtime-error")
    res = json.loads(attrs["data-graph-threat-result"])

    def _assert_overlay(state: dict[str, bool], *, threat_hidden: bool, no_scan_hidden: bool) -> None:
        assert state["mountedOutside"] is True, state
        assert state["threatHiddenAttr"] is threat_hidden, state
        assert state["threatHiddenClass"] is threat_hidden, state
        assert state["noScanHiddenAttr"] is no_scan_hidden, state
        assert state["noScanHiddenClass"] is no_scan_hidden, state

    assert res["zeroIds"] == []
    assert res["nestedIds"] == ["action:annot_1_0", "annot:1_0", "catalog:root", "page:1", "pages:root"]
    assert res["directCatalogIds"] == ["action:open_action", "catalog:root", "script:open_action"]
    assert res["cycleIds"] == ["a", "b", "threat:1"]
    assert res["numericZeroIds"] == [0, 1]
    assert res["initialCanvasCount"] == 1
    _assert_overlay(res["initialOverlay"], threat_hidden=True, no_scan_hidden=True)
    assert res["emptyCanvasCount"] == 0
    assert res["emptyNodeCount"] == "0"
    assert res["emptyEdgeCount"] == "0"
    _assert_overlay(res["emptyOverlay"], threat_hidden=False, no_scan_hidden=True)
    assert res["emptyTitleVi"] == "Không có nhánh đồ thị nguy hiểm"
    assert "Không có nhánh nguy hiểm" in res["emptyToggleSubVi"]
    assert res["emptyHudTitle"] == "Chi tiết thành phần"
    assert res["emptyAblateDisabled"] == "true"
    _assert_overlay(res["emptyOverlayEn"], threat_hidden=False, no_scan_hidden=True)
    assert res["emptyTitleEn"] == "No suspicious graph branches"
    assert res["emptyBtnEn"] == "Turn off suspicious-branch filter"
    assert res["emptyTitleBackVi"] == "Không có nhánh đồ thị nguy hiểm"
    assert res["afterInspectCanvasCount"] == 1
    _assert_overlay(res["afterInspectOverlay"], threat_hidden=True, no_scan_hidden=True)
    assert res["afterInspectFilterChecked"] == "false"
    assert res["afterInspectCompactChecked"] == "false"
    assert res["afterInspectSelectedId"] == "annot:0_2"
    assert res["threatFilteredCount"] == "3 (lọc từ 5)"
    assert res["threatFilteredEdges"] == "2"
    _assert_overlay(res["ablatedOverlay"], threat_hidden=False, no_scan_hidden=True)
    assert "đã được gỡ thử trên bản sao" in res["ablatedDescVi"]
    assert res["ablatedBoxVisible"] is True
    _assert_overlay(res["recoveredOverlay"], threat_hidden=True, no_scan_hidden=True)
    assert res["recoveredCanvasCount"] == 1
    assert res["recoveredAblationStillVisible"] is True
    assert res["recoveredFocusId"] == "btn-graph-controls-toggle"
    _assert_overlay(res["emptyScanFilteredOverlay"], threat_hidden=False, no_scan_hidden=True)
    assert res["emptyScanUnfilteredCanvasCount"] == 1
    _assert_overlay(res["emptyScanUnfilteredOverlay"], threat_hidden=True, no_scan_hidden=True)
    _assert_overlay(res["clearedOverlay"], threat_hidden=True, no_scan_hidden=False)
    assert res["clearedCanvasCount"] == 0


def test_evidence_subtabs_mutually_exclusive_in_safari_fallback_and_chromium_until_found(tmp_path: Path) -> None:
    theme_css = (STATIC_DIR / "dashboard-theme.css").read_text(encoding="utf-8")
    until_found_blocks = re.findall(
        r'\[role="tabpanel"\]\[hidden="until-found"\]\s*\{([^}]*)\}',
        theme_css,
    )
    assert until_found_blocks, "Expected [role='tabpanel'][hidden='until-found'] margin rule"
    for body in until_found_blocks:
        assert not re.search(r"\bdisplay\s*:", body), f"Must not set display on hidden=until-found: {body!r}"
        assert not re.search(r"\bvisibility\s*:", body), f"Must not set visibility on hidden=until-found: {body!r}"

    safari_head_script = "delete HTMLElement.prototype.onbeforematch;"
    safari_pre_module = """
window.__preModuleTimeline = (() => {
  const panel = document.getElementById("ev-view-timeline");
  return {
    hiddenAttr: panel.getAttribute("hidden"),
    hasHiddenClass: panel.classList.contains("hidden"),
    display: getComputedStyle(panel).display,
  };
})();
"""
    common_probe = r"""
const root = document.documentElement;
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const measure = (id) => {
  const el = document.getElementById(id);
  const rect = el.getBoundingClientRect();
  return {
    hiddenAttr: el.getAttribute("hidden"),
    hasHiddenClass: el.classList.contains("hidden"),
    display: getComputedStyle(el).display,
    height: Math.round(rect.height),
  };
};
(async () => {
  try {
    for (let i = 0; i < 60 && !window.__malpdfDebug; i++) await sleep(25);
    const postInitTime = measure("ev-view-timeline");
    const dt = new DataTransfer();
    dt.items.add(new File(["%PDF-1.7\n%%EOF\n"], "threat_sample.pdf", { type: "application/pdf" }));
    const fileInput = document.getElementById("file-input");
    fileInput.files = dt.files;
    fileInput.dispatchEvent(new Event("change", { bubbles: true }));
    for (let i = 0; i < 80 && document.getElementById("results-panel").classList.contains("hidden"); i++) {
      await sleep(25);
    }
    await sleep(60);

    const initComp = measure("ev-view-components");
    const initTime = measure("ev-view-timeline");

    document.getElementById("ev-tab-timeline").click();
    await sleep(40);
    const afterTimeTabSelected = document.getElementById("ev-tab-timeline").getAttribute("aria-selected");
    const afterTimeTabNowrap = document.getElementById("ev-tab-timeline").classList.contains("whitespace-nowrap");
    const afterTimeComp = measure("ev-view-components");
    const afterTimeTime = measure("ev-view-timeline");

    document.getElementById("ev-tab-components").click();
    await sleep(40);
    const afterBackTabSelected = document.getElementById("ev-tab-components").getAttribute("aria-selected");
    const afterBackTabNowrap = document.getElementById("ev-tab-components").classList.contains("whitespace-nowrap");
    const afterBackComp = measure("ev-view-components");
    const afterBackTime = measure("ev-view-timeline");

    let nativeReveal = null;
    if ("onbeforematch" in HTMLElement.prototype) {
      let sawNativeBeforematch = false;
      document.getElementById("ev-view-timeline").addEventListener(
        "beforematch",
        () => {
          sawNativeBeforematch = true;
        },
        { once: true },
      );
      window.location.hash = "#mitre-card-title";
      await sleep(80);
      nativeReveal = {
        sawNativeBeforematch,
        tabSelected: document.getElementById("ev-tab-timeline").getAttribute("aria-selected"),
        comp: measure("ev-view-components"),
        time: measure("ev-view-timeline"),
      };
    }

    root.dataset.evTabResult = JSON.stringify({
      preModule: window.__preModuleTimeline || null,
      postInitTime,
      supportsOnBeforeMatch: "onbeforematch" in HTMLElement.prototype,
      initComp,
      initTime,
      afterTimeTabSelected,
      afterTimeTabNowrap,
      afterTimeComp,
      afterTimeTime,
      afterBackTabSelected,
      afterBackTabNowrap,
      afterBackComp,
      afterBackTime,
      nativeReveal,
    });
  } catch (err) {
    root.dataset.runtimeError = String(err?.stack || err);
  }
})();
"""

    safari_server, _ = _serve_bilingual_harness(
        common_probe,
        head_script=safari_head_script,
        pre_module_script=safari_pre_module,
    )
    try:
        s_port = safari_server.server_address[1]
        s_attrs = _browser_attributes(
            tmp_path,
            url=f"http://127.0.0.1:{s_port}/",
            extra_args=["--window-size=414,896", "--force-prefers-reduced-motion"],
            virtual_time_budget=15000,
            profile_name="evidence-tabs-safari-fallback",
        )
    finally:
        safari_server.shutdown()
        safari_server.server_close()

    assert "data-runtime-error" not in s_attrs, s_attrs.get("data-runtime-error")
    s_res = json.loads(s_attrs["data-ev-tab-result"])
    assert s_res["supportsOnBeforeMatch"] is False
    assert s_res["preModule"] == {"hiddenAttr": "", "hasHiddenClass": True, "display": "none"}
    assert s_res["postInitTime"]["hiddenAttr"] == ""
    assert s_res["postInitTime"]["hasHiddenClass"] is True
    assert s_res["initComp"]["height"] > 0 and s_res["initComp"]["display"] != "none"
    assert s_res["initTime"]["hiddenAttr"] == ""
    assert s_res["initTime"]["hasHiddenClass"] is True
    assert s_res["initTime"]["display"] == "none"
    assert s_res["initTime"]["height"] == 0
    assert s_res["afterTimeTabSelected"] == "true"
    assert s_res["afterTimeTabNowrap"] is True
    assert s_res["afterTimeComp"]["hiddenAttr"] == ""
    assert s_res["afterTimeComp"]["hasHiddenClass"] is True
    assert s_res["afterTimeComp"]["display"] == "none"
    assert s_res["afterTimeComp"]["height"] == 0
    assert s_res["afterTimeTime"]["height"] > 0 and s_res["afterTimeTime"]["display"] != "none"
    assert s_res["afterBackTabSelected"] == "true"
    assert s_res["afterBackTabNowrap"] is True
    assert s_res["afterBackComp"]["height"] > 0 and s_res["afterBackComp"]["display"] != "none"
    assert s_res["afterBackTime"]["display"] == "none" and s_res["afterBackTime"]["height"] == 0

    chrome_server, _ = _serve_bilingual_harness(common_probe)
    try:
        c_port = chrome_server.server_address[1]
        c_attrs = _browser_attributes(
            tmp_path,
            url=f"http://127.0.0.1:{c_port}/",
            extra_args=["--window-size=1440,960", "--force-prefers-reduced-motion"],
            virtual_time_budget=15000,
            profile_name="evidence-tabs-chromium-until-found",
        )
    finally:
        chrome_server.shutdown()
        chrome_server.server_close()

    assert "data-runtime-error" not in c_attrs, c_attrs.get("data-runtime-error")
    c_res = json.loads(c_attrs["data-ev-tab-result"])
    assert c_res["supportsOnBeforeMatch"] is True
    assert c_res["postInitTime"]["hiddenAttr"] == "until-found"
    assert c_res["postInitTime"]["hasHiddenClass"] is False
    assert c_res["initComp"]["height"] > 0
    assert c_res["initTime"]["hiddenAttr"] == "until-found"
    assert c_res["initTime"]["hasHiddenClass"] is False
    assert c_res["initTime"]["height"] == 0
    assert c_res["afterTimeComp"]["hiddenAttr"] == "until-found"
    assert c_res["afterTimeComp"]["height"] == 0
    assert c_res["afterTimeTime"]["height"] > 0
    assert c_res["afterBackComp"]["height"] > 0
    assert c_res["afterBackTime"]["hiddenAttr"] == "until-found"
    assert c_res["afterBackTime"]["height"] == 0
    assert c_res["nativeReveal"]["sawNativeBeforematch"] is True
    assert c_res["nativeReveal"]["tabSelected"] == "true"
    assert c_res["nativeReveal"]["time"]["height"] > 0
    assert c_res["nativeReveal"]["comp"]["hiddenAttr"] == "until-found"
    assert c_res["nativeReveal"]["comp"]["height"] == 0


def test_graph_passive_embedded_files_and_true_document_page_count(tmp_path: Path) -> None:
    probe = r"""
import { appState, loadOptionalScript } from "/assets/dashboard-core.js";
import { _describeGraphNodeVi, collectThreatBranchNodeIds, initDAGGraph } from "/assets/dashboard-graph.js";

const root = document.documentElement;
(async () => {
  try {
    await loadOptionalScript("/assets/vis-network-10.1.5.min.js");
    const passiveNode = {
      id: "filespec:embedded_files",
      kind: "filespec",
      is_threat_trigger: false,
      is_threat: false,
      action_role: "passive_embedded_files",
    };
    const activeThreatFilespec = {
      id: "filespec:embedded_files",
      kind: "filespec",
      is_threat_trigger: true,
      is_threat: true,
    };

    appState.lang = "vi";
    const descPassiveVi = _describeGraphNodeVi(passiveNode);
    const descActiveVi = _describeGraphNodeVi(activeThreatFilespec);

    appState.lang = "en";
    const descPassiveEn = _describeGraphNodeVi(passiveNode);

    appState.lang = "vi";
    const nodes = [
      { id: "catalog:root", kind: "catalog", is_threat_trigger: false },
      { id: "pages:root", kind: "pages", is_threat_trigger: false },
      passiveNode,
    ];
    const edges = [
      { source: "catalog:root", target: "pages:root", relation: "pages" },
      { source: "catalog:root", target: "filespec:embedded_files", relation: "filespec" },
    ];
    for (let i = 0; i < 29; i += 1) {
      nodes.push({ id: `page:${i}`, kind: "page", is_threat_trigger: false });
      edges.push({ source: "pages:root", target: `page:${i}`, relation: "page" });
    }
    const scanData = {
      verdict: "BENIGN",
      pages_count: 97,
      graph_nodes: nodes,
      graph_edges: edges,
    };
    appState.currentScanResult = scanData;
    appState.activeTab = "graph";
    initDAGGraph(scanData);

    const flowStepsVi = document.getElementById("graph-flow-steps")?.textContent || "";
    const flowBadgeVi = document.getElementById("graph-flow-summary-badge")?.textContent || "";
    document.getElementById("vis-container")?.scrollIntoView();

    // Click cluster indicator check via rendered DOM & mapped threat branch check
    const mapped = nodes.map((n) => ({ id: n.id, desc: _describeGraphNodeVi(n) }));
    const threatBranchSize = collectThreatBranchNodeIds(
      mapped,
      edges.map((e) => ({ from: e.source, to: e.target })),
    ).size;

    appState.lang = "en";
    initDAGGraph(scanData);
    const flowStepsEn = document.getElementById("graph-flow-steps")?.textContent || "";
    const flowBadgeEn = document.getElementById("graph-flow-summary-badge")?.textContent || "";

    root.dataset.graphAudit = JSON.stringify({
      passiveViIsThreat: descPassiveVi.isThreat,
      passiveViBorder: descPassiveVi.borderHex,
      passiveViTitle: descPassiveVi.title,
      passiveViBadge: descPassiveVi.badgeText,
      passiveEnIsThreat: descPassiveEn.isThreat,
      passiveEnTitle: descPassiveEn.title,
      activeViIsThreat: descActiveVi.isThreat,
      activeViBorder: descActiveVi.borderHex,
      threatBranchSize,
      flowStepsVi,
      flowBadgeVi,
      flowStepsEn,
      flowBadgeEn,
    });
  } catch (err) {
    root.dataset.runtimeError = String(err?.stack || err);
  }
})();
"""
    server, _ = _serve_bilingual_harness(probe)
    try:
        port = server.server_address[1]
        attrs = _browser_attributes(
            tmp_path,
            url=f"http://127.0.0.1:{port}/",
            extra_args=["--window-size=390,844", "--force-prefers-reduced-motion"],
            virtual_time_budget=15000,
            profile_name="graph-passive-ef-97p",
        )
    finally:
        server.shutdown()
        server.server_close()

    assert "data-runtime-error" not in attrs, attrs.get("data-runtime-error")
    res = json.loads(attrs["data-graph-audit"])
    assert res["passiveViIsThreat"] is False
    assert res["passiveViBorder"] == "#0284C7"
    assert "thụ động" in res["passiveViTitle"].lower()
    assert res["passiveViBadge"] == "DỮ LIỆU"
    assert res["passiveEnIsThreat"] is False
    assert "passive" in res["passiveEnTitle"].lower()
    assert res["activeViIsThreat"] is True
    assert res["activeViBorder"] == "#BE123C"
    assert res["threatBranchSize"] == 0
    assert "97 trang tài liệu" in res["flowBadgeVi"]
    assert "0 đối tượng có dấu hiệu tĩnh" in res["flowBadgeVi"]
    assert "Không ghi nhận đối tượng kích hoạt" in res["flowStepsVi"]
    assert "97 document pages" in res["flowBadgeEn"]
    assert "0 flagged object(s)" in res["flowBadgeEn"]
