from __future__ import annotations

from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
import os
from pathlib import Path
import re
import shutil
import subprocess
import threading
from urllib.parse import urlparse

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
TEMPLATE_PATH = REPO_ROOT / "src/malpdf/web/templates/index.html"
STATIC_DIR = REPO_ROOT / "src/malpdf/web/static"


class DocumentAttributes(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.html_attributes: dict[str, str | None] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "html":
            self.html_attributes = dict(attrs)


def _inline_core_module() -> str:
    source = (STATIC_DIR / "dashboard-core.js").read_text(encoding="utf-8")
    return re.sub(r"^export\s+", "", source, flags=re.MULTILINE)


def _inline_morphicons_module() -> str:
    source = (STATIC_DIR / "morphicons-2.0.2.min.js").read_text(encoding="utf-8")
    return re.sub(r"^export\s+", "", source, flags=re.MULTILINE)


def test_browser_template_contains_no_provider_credentials() -> None:
    template_source = TEMPLATE_PATH.read_text(encoding="utf-8")
    assert re.search(r"\bon(?:click|change|keydown|keyup|input|submit|focus|blur)\s*=", template_source) is None
    for path in [TEMPLATE_PATH, *sorted(STATIC_DIR.glob("dashboard*"))]:
        source = path.read_text(encoding="utf-8")
        contains_key_literal = re.search(r"\b(?:sk-(?:proj-)?|hf_)[A-Za-z0-9_-]{20,}", source) is not None
        assert contains_key_literal is False, f"Credential literal found in {path.name}"
        assert "VILAO_API_CONFIG.apiKey" not in source
        assert "fonts.googleapis.com" not in source
        assert "fonts.gstatic.com" not in source
        assert "cdn.jsdelivr.net/npm/marked" not in source


def _find_browser() -> str:
    candidates = [
        os.environ.get("MALPDF_TEST_BROWSER"),
        shutil.which("google-chrome"),
        shutil.which("chromium"),
        shutil.which("chromium-browser"),
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    ]
    browser = next((str(path) for path in candidates if path and Path(path).is_file()), None)
    assert browser is not None, "Chrome/Chromium is required; set MALPDF_TEST_BROWSER to its executable"
    return browser


def _browser_attributes(
    tmp_path: Path,
    page: str | None = None,
    *,
    url: str | None = None,
    extra_args: list[str] | None = None,
    virtual_time_budget: int = 1000,
    profile_name: str = "browser-profile",
) -> dict[str, str | None]:
    browser = _find_browser()
    if url is None:
        assert page is not None
        target = tmp_path / "notification.html"
        target.write_text(page, encoding="utf-8")
        url = target.as_uri()
    cmd = [
        browser,
        "--headless=new",
        "--disable-gpu",
        "--disable-background-networking",
        "--no-first-run",
        f"--user-data-dir={tmp_path / profile_name}",
        *(extra_args or []),
        "--dump-dom",
        "--timeout=20000",
        f"--virtual-time-budget={virtual_time_budget}",
        url,
    ]
    result = subprocess.run(
        cmd,
        capture_output=True,
        timeout=30,
        check=True,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
    )
    dom = DocumentAttributes()
    dom.feed(result.stdout.decode("utf-8", errors="replace"))
    return dom.html_attributes


def test_notification_displays_untrusted_subject_as_text_in_real_browser(tmp_path: Path) -> None:
    payload = "<svg onload=\"document.documentElement.setAttribute('data-review-xss','executed')\"></svg>"
    page = (
        '<!doctype html><html><head><meta charset="utf-8"></head><body><div id="toast-container"></div><script>\n'
        + _inline_core_module()
        + "\nconst subject = "
        + json.dumps(payload)
        + ";\nshowToast(subject, 'success', 300000);"
        + "\ndocument.documentElement.setAttribute('data-review-literal-message',"
        + "String(document.getElementById('toast-container').textContent.includes(subject)));"
        + "\n</script></body></html>"
    )
    attributes = _browser_attributes(tmp_path, page)
    assert "data-review-xss" not in attributes
    assert attributes.get("data-review-literal-message") == "true"


@pytest.mark.parametrize(
    "action, attachments, source, expected, hidden",
    [
        ("HELD_FOR_REVIEW", [], "uploaded_eml", "Cần kiểm tra thêm", "true"),
        ("QUARANTINED_PASSWORD_LOCKED", [], "generated_from_pdf", "Đã cách ly tệp khóa mật khẩu", "false"),
        ("QUARANTINED_ATTACHMENT", [{"disarmed": True}], "uploaded_eml", "Đã cách ly tệp đính kèm", "false"),
    ],
)
def test_mail_result_uses_gateway_outcome_and_source(tmp_path, action, attachments, source, expected, hidden) -> None:
    ids = [
        "mail-tab-result-card",
        "mail-tab-res-subject",
        "mail-tab-res-sender",
        "mail-tab-res-attachments",
        "mail-tab-res-threats",
        "mail-tab-action-badge",
    ]
    markup = "".join(f'<div id="{name}"></div>' for name in ids) + '<a id="btn-mail-tab-download-eml"></a>'
    data = {
        "subject": "Needs review",
        "total_attachments": 1,
        "malicious_attachments": 0 if action == "QUARANTINED_PASSWORD_LOCKED" else 2,
        "unavailable_attachments": int(action == "HELD_FOR_REVIEW"),
        "action_taken": action,
        "attachments": attachments,
        "source": source,
        "sender": "sender@local.invalid" if source == "generated_from_pdf" else "verified@example.test",
        "eml_job_id": "held-email",
    }
    page = (
        '<!doctype html><html><head><meta charset="utf-8"></head><body>'
        + markup
        + "<script>\n"
        + _inline_core_module()
        + "\nrenderEMLInspectionResult("
        + json.dumps(data)
        + ");"
        + "document.documentElement.setAttribute('data-review-badge',document.getElementById('mail-tab-action-badge').innerText);"
        + "document.documentElement.setAttribute('data-review-sender',document.getElementById('mail-tab-res-sender').innerText);"
        + "document.documentElement.setAttribute('data-review-threats',document.getElementById('mail-tab-res-threats').innerText);"
        + "document.documentElement.setAttribute('data-review-download-hidden',String(document.getElementById('btn-mail-tab-download-eml').classList.contains('hidden')));"
        + "</script></body></html>"
    )
    attributes = _browser_attributes(tmp_path, page)
    assert attributes.get("data-review-badge") == expected
    assert attributes.get("data-review-download-hidden") == hidden
    assert attributes.get("data-review-sender") == ("Tạo từ PDF" if source == "generated_from_pdf" else data["sender"])
    if action == "QUARANTINED_ATTACHMENT":
        assert "Đã làm sạch 1 tệp" in attributes["data-review-threats"]


def test_scan_guidance_distinguishes_warnings_and_unresolved_results(tmp_path: Path) -> None:
    benign = {
        "verdict": "BENIGN",
        "prediction_available": True,
        "is_ood": False,
        "threat_taxonomy": {"ml_label_predictions": [{"evidence_status": "not_observed"}]},
    }
    observed = {"ml_label_predictions": [{"evidence_status": "observed"}]}
    cases = [
        (benign, "Chưa phát hiện dấu hiệu độc hại", "Kết quả áp dụng cho các phép kiểm tra đã hoàn tất."),
        ({**benign, "is_ood": True}, "Cần lưu ý trước khi mở tệp", "Tạm thời đừng mở bản gốc"),
        ({**benign, "is_ood": None}, "Cần lưu ý trước khi mở tệp", "Tạm thời đừng mở bản gốc"),
        ({**benign, "prediction_available": False}, "Cần lưu ý trước khi mở tệp", "Tạm thời đừng mở bản gốc"),
        ({**benign, "threat_taxonomy": {}}, "Cần lưu ý trước khi mở tệp", "Tạm thời đừng mở bản gốc"),
        (
            {**benign, "threat_taxonomy": {"ml_label_predictions": [{"evidence_status": "model_signal"}]}},
            "Cần lưu ý trước khi mở tệp",
            "Tạm thời đừng mở bản gốc",
        ),
        ({**benign, "threat_taxonomy": observed}, "Có dấu hiệu đáng ngờ", "Tránh mở bản gốc"),
        (
            {"verdict": "UNAVAILABLE", "forensic_dossier": {"threat_taxonomy": observed}},
            "Có dấu hiệu đáng ngờ",
            "Tránh mở bản gốc",
        ),
        ({**benign, "verdict": "MALICIOUS", "is_ood": True}, "Có cảnh báo mã độc", "Đừng mở bản gốc"),
    ]
    page = (
        '<!doctype html><html><head><meta charset="utf-8"></head><body><script>\n'
        + _inline_core_module()
        + "\nconst cases = "
        + json.dumps([data for data, _, _ in cases])
        + ";\n"
        + "document.documentElement.setAttribute('data-review-results',JSON.stringify(cases.map(scanAssessment)));"
        + "</script></body></html>"
    )
    attributes = _browser_attributes(tmp_path, page)
    results = json.loads(attributes["data-review-results"])
    for result, (_, title, guidance) in zip(results, cases, strict=True):
        assert result["title"] == title
        assert result["guidance"].startswith(guidance)


def test_trusted_types_csp_blocks_raw_innerhtml_and_allows_dom_toast(tmp_path: Path) -> None:
    payload = "<img src=x onerror=1>"
    page = (
        '<!doctype html><html><head><meta charset="utf-8">'
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"require-trusted-types-for 'script'; trusted-types malpdf-html malpdf-script-url dompurify;\">"
        '</head><body><div id="toast-container"></div><div id="sr-announcer"></div><script>\n'
        + _inline_core_module()
        + "\nlet rawBlocked = false;\n"
        + "try { document.body.innerHTML = "
        + json.dumps(payload)
        + "; } catch (err) { rawBlocked = err instanceof TypeError; }\n"
        + "initTrustedTypes();\n"
        + "showToast("
        + json.dumps(payload)
        + ", 'warning', 300000);\n"
        + "document.documentElement.setAttribute('data-raw-blocked', String(rawBlocked));\n"
        + "document.documentElement.setAttribute('data-toast-literal', "
        + "String(document.getElementById('toast-container').textContent.includes("
        + json.dumps(payload)
        + ")));\n"
        + "</script></body></html>"
    )
    attributes = _browser_attributes(tmp_path, page)
    assert attributes.get("data-raw-blocked") == "true"
    assert attributes.get("data-toast-literal") == "true"


def test_vietnamese_ime_composition_enter_does_not_submit_chat_form(tmp_path: Path) -> None:
    ai_source = (STATIC_DIR / "dashboard-ai.js").read_text(encoding="utf-8")
    assert "event.isComposing || event.keyCode === 229" in ai_source
    page = """<!doctype html><html><head><meta charset="utf-8"></head><body>
<form id="ai-chat-form"><textarea id="ai-chat-input">Xin chào</textarea><button id="ai-chat-send-btn" type="submit">Gửi</button></form>
<script>
const form = document.getElementById("ai-chat-form");
const input = document.getElementById("ai-chat-input");
let submits = 0;
form.addEventListener("submit", (event) => { event.preventDefault(); submits += 1; });
input.addEventListener("keydown", (event) => {
  if (event.key === "Enter" && !event.shiftKey) {
    event.preventDefault();
    if (event.isComposing || event.keyCode === 229) return;
    form.requestSubmit();
  }
});
input.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true, isComposing: true }));
const afterComposing = submits;
const safariKeyCode = new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true });
Object.defineProperty(safariKeyCode, "keyCode", { get: () => 229 });
input.dispatchEvent(safariKeyCode);
const after229 = submits;
input.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", shiftKey: true, bubbles: true, cancelable: true }));
const afterShift = submits;
input.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true }));
document.documentElement.setAttribute("data-ime-counts", JSON.stringify([afterComposing, after229, afterShift, submits]));
</script></body></html>"""
    attributes = _browser_attributes(tmp_path, page)
    assert json.loads(attributes["data-ime-counts"]) == [0, 0, 0, 1]


def test_modern_web_workbench_contract_and_highlight_api(tmp_path: Path) -> None:
    template = TEMPLATE_PATH.read_text(encoding="utf-8")
    theme = (STATIC_DIR / "dashboard-theme.css").read_text(encoding="utf-8")
    script = (STATIC_DIR / "dashboard-app.js").read_text(encoding="utf-8")
    for element_id in ("btn-theme-toggle", "cdr-mode-select", "conformal-state-badge", "cdr-ssim-metric"):
        assert f'id="{element_id}"' in template
    assert 'command="--sort"' in template
    assert "/assets/dashboard-theme.css" in template
    assert "/assets/dashboard-app.js" in template
    for feature in (
        "aria-sort",
        "moveBefore",
        "Intl.Collator",
        "CSS.highlights",
        "TreeWalker",
        "contentvisibilityautostatechange",
    ):
        assert feature in script
    assert "::highlight(malpdf-js-threat)" in theme
    assert ':root:has(> head > meta[name="color-scheme"][content="dark"])' in theme

    page = (
        '<!doctype html><html><head><meta charset="utf-8"><meta name="color-scheme" content="light dark"><style>'
        + theme
        + """</style></head><body>
<section id="deferred" class="deferred-below-fold"><code id="snippet">Observed marker: alert.</code></section>
<script>
const root = document.documentElement;
window.addEventListener("error", () => { root.dataset.runtimeError = "true"; });
const meta = document.querySelector('meta[name="color-scheme"]');
root.dataset.initialScheme = getComputedStyle(root).colorScheme;
meta.content = "dark";
root.dataset.explicitScheme = getComputedStyle(root).colorScheme;

const snippet = document.getElementById("snippet");
const walker = document.createTreeWalker(snippet, NodeFilter.SHOW_TEXT);
const node = walker.nextNode();
const marker = "alert";
const offset = node.data.indexOf(marker);
const range = new Range();
range.setStart(node, offset);
range.setEnd(node, offset + marker.length);
CSS.highlights.set("malpdf-js-threat", new Highlight(range));
root.dataset.highlightRegistered = String(CSS.highlights.has("malpdf-js-threat"));
const [registered] = CSS.highlights.get("malpdf-js-threat");
root.dataset.highlightNodes = JSON.stringify([registered.startContainer.nodeType, registered.endContainer.nodeType]);
root.dataset.highlightText = registered.toString();

const section = document.getElementById("deferred");
const eventName = "contentvisibilityautostatechange";
section.addEventListener(eventName, (event) => {
  root.dataset.visibilitySkipped = String(event.skipped);
}, { once: true });
section.dispatchEvent(new ContentVisibilityAutoStateChangeEvent(eventName, { skipped: true }));
</script></body></html>"""
    )
    attributes = _browser_attributes(tmp_path, page)
    assert "data-runtime-error" not in attributes
    assert attributes["data-initial-scheme"] == "light dark"
    assert attributes["data-explicit-scheme"] == "dark"
    assert attributes["data-highlight-registered"] == "true"
    assert json.loads(attributes["data-highlight-nodes"]) == [3, 3]
    assert attributes["data-highlight-text"] == "alert"
    assert attributes["data-visibility-skipped"] == "true"


def test_morphicons_svg_morphing_sort_reset_and_reduced_motion_in_real_browser(tmp_path: Path) -> None:
    theme = (STATIC_DIR / "dashboard-theme.css").read_text(encoding="utf-8")
    app_source = (STATIC_DIR / "dashboard-app.js").read_text(encoding="utf-8")
    paths_start = app_source.index("const MORPH_ICON_PATHS = {")
    paths_end = app_source.index("function syncBrandShieldTone(")
    sort_start = app_source.index("const tableCollator =")
    sort_end = app_source.index("function resortActiveTable(")
    page = (
        '<!doctype html><html><head><meta charset="utf-8">'
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"require-trusted-types-for 'script'; trusted-types malpdf-html malpdf-script-url dompurify;\">"
        "<style>"
        + theme
        + """</style></head><body>
<morph-icon id="brand-shield-icon" reduced-motion="user" stroke-width="1.8">
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M12 3l8 3v5c0 5-3 8-8 10-5-2-8-5-8-10V6zm-4 9 3 3 5-6"/></svg>
</morph-icon>
<span id="theme-toggle-icon" class="material-symbols-outlined" data-icon="dark_mode"></span>
<span id="rm-icon" class="material-symbols-outlined" data-icon="shield"></span>
<p id="table-sort-status"></p>
<table id="demo-table">
  <thead><tr>
    <th id="th-a" data-col-label="Cột A"><button type="button"><span class="sort-indicator"></span></button></th>
    <th id="th-b" data-col-label="Cột B"><button type="button"><span class="sort-indicator"></span></button></th>
  </tr></thead>
  <tbody><tr><td>B</td><td>2</td></tr><tr><td>A</td><td>1</td></tr></tbody>
</table>
<script>
const root = document.documentElement;
window.addEventListener("error", (e) => { root.dataset.runtimeError = String(e.message || true); });
let rafTs = 0;
window.requestAnimationFrame = (cb) => setTimeout(() => cb((rafTs += 16.67)), 16);
window.cancelAnimationFrame = (id) => clearTimeout(id);
"""
        + _inline_morphicons_module()
        + "\n"
        + _inline_core_module()
        + "\n"
        + app_source[paths_start:paths_end]
        + "\n"
        + app_source[sort_start:sort_end]
        + """
initTrustedTypes();
defineMorphIcon();
registerMorphIconsRuntime({ createMorph, iconPaths: MORPH_ICON_PATHS });

const themeIcon = document.getElementById("theme-toggle-icon");
setIcon(themeIcon, "dark_mode", { animate: false });
const beforeContent = getComputedStyle(themeIcon, "::before").content;
const darkD = themeIcon.querySelector("path")?.getAttribute("d") || "";
let midFlightD = "";
setIcon(themeIcon, "light_mode");
setTimeout(() => {
  midFlightD = themeIcon.querySelector("path")?.getAttribute("d") || "";
}, 48);

const indA = document.querySelector("#th-a .sort-indicator");
const indB = document.querySelector("#th-b .sort-indicator");
setIcon(indA, "swap_vert", { animate: false });
setIcon(indB, "swap_vert", { animate: false });
const table = document.getElementById("demo-table");
sortTableByHeader(table, document.getElementById("th-a"));
const afterFirstSort = [indA.dataset.icon, indB.dataset.icon, getComputedStyle(indA).maskImage];
sortTableByHeader(table, document.getElementById("th-b"));
const afterSecondSort = [indA.dataset.icon, indB.dataset.icon];

setTimeout(() => {
  const lightD = themeIcon.querySelector("path")?.getAttribute("d") || "";
  const origMatchMedia = window.matchMedia.bind(window);
  window.matchMedia = (query) =>
    query.includes("prefers-reduced-motion")
      ? { matches: true, media: query, addEventListener() {}, removeEventListener() {} }
      : origMatchMedia(query);

  const rmIcon = document.getElementById("rm-icon");
  setIcon(rmIcon, "shield", { animate: false });
  setIcon(rmIcon, "verified_user");
  const rmSnapped = rmIcon.querySelector("path")?.getAttribute("d") === canonicalD(MORPH_ICON_PATHS.verified_user);

  const brandShield = document.getElementById("brand-shield-icon");
  brandShield.morphTo(MORPH_ICON_PATHS.gpp_maybe, "snappy");
  const shieldSnapped = brandShield.querySelector("path")?.getAttribute("d") === canonicalD(MORPH_ICON_PATHS.gpp_maybe);

  root.dataset.morphCustomElement = String(Boolean(customElements.get("morph-icon")));
  root.dataset.beforeContent = beforeContent;
  root.dataset.themeMidFlight = String(Boolean(midFlightD && midFlightD !== darkD && midFlightD !== lightD));
  root.dataset.themeMorphed = String(Boolean(darkD && lightD && darkD !== lightD && lightD === canonicalD(MORPH_ICON_PATHS.light_mode)));
  root.dataset.firstSort = JSON.stringify(afterFirstSort);
  root.dataset.secondSort = JSON.stringify(afterSecondSort);
  root.dataset.rmSnapped = String(rmSnapped && shieldSnapped);
}, 800);
</script></body></html>"""
    )
    attributes = _browser_attributes(tmp_path, page)
    assert "data-runtime-error" not in attributes, attributes.get("data-runtime-error")
    assert attributes.get("data-morph-custom-element") == "true"
    assert attributes.get("data-before-content") == "none"
    assert attributes.get("data-theme-mid-flight") == "true"
    assert attributes.get("data-theme-morphed") == "true"
    assert json.loads(attributes["data-first-sort"]) == ["arrow_upward", "swap_vert", "none"]
    assert json.loads(attributes["data-second-sort"]) == ["swap_vert", "arrow_upward"]
    assert attributes.get("data-rm-snapped") == "true"


def _serve_dashboard_harness(probe_script: str, *, host_page: str | None = None):
    recorded_posts: list[str] = []
    scan_payload = {
        "scan_id": "scan-softui-01",
        "file_name": "sample_probe.pdf",
        "file_size_bytes": 4096,
        "page_count": 1,
        "sha256": "a" * 64,
        "verdict": "MALICIOUS",
        "confidence": "HIGH",
        "malware_probability": 0.91,
        "raw_model_probability": 0.91,
        "decision_threshold": 0.5,
        "score_source": "neural_calibrated",
        "prediction_available": True,
        "is_ood": False,
        "ood_score": 0.12,
        "latency_ms": 18.4,
        "graph_nodes": [
            {"id": "catalog:root", "label": "/Catalog", "kind": "catalog", "is_threat": False},
            {"id": "action:open_action", "label": "/OpenAction", "kind": "action", "is_threat": True},
        ],
        "graph_edges": [{"from": "catalog:root", "to": "action:open_action", "label": "OPEN_ACTION"}],
        "forensic_dossier": {
            "trigger_objects": [{"object_id": "action:open_action", "is_threat_trigger": True}],
            "threat_scripts": [],
            "mitre_cascade": [],
            "cross_attention_matrix": [],
        },
    }
    disarm_payload = {
        "scan_id": "scan-softui-01",
        "file_name": "sample_probe.pdf",
        "is_sanitized": True,
        "quarantine_recommended": False,
        "sanitization_mode": "full",
        "original_pages": 1,
        "sanitized_pages": 1,
        "size_before": 4096,
        "size_after": 3920,
        "extracted_text_chars": 120,
        "text_integrity_verified": True,
        "content_streams_preserved": True,
        "resources_preserved": True,
        "sha256_after": "b" * 64,
        "removed_triggers": ["/OpenAction"],
        "object_diff_matrix": [],
        "post_scan_verification": {"verdict_after": "BENIGN"},
        "visual_similarity": {"mean_ssim": 0.99},
    }
    mail_payload = {
        "eml_job_id": "eml-01",
        "subject": "Probe Email",
        "source": "generated_from_pdf",
        "action": "SANITIZED_ATTACHMENT",
        "total_attachments": 1,
        "has_sanitized_eml": True,
        "attachments": [{"disarmed": True}],
    }
    ablate_payload = {
        "ablation_method": "pikepdf_binary_excision",
        "excised_node_ids": ["action:open_action"],
        "excised_keys": ["/Root/OpenAction"],
        "prob_before": 0.91,
        "prob_after": 0.12,
        "prob_delta": -0.79,
        "verdict_after": "BENIGN",
        "remaining_threat_node_ids": [],
        "latency_ms": 9.5,
    }
    raf_shim = (
        '<script nonce="test-nonce">'
        "let _rafTs = 0;"
        "window.requestAnimationFrame = (cb) => setTimeout(() => cb((_rafTs += 16.67)), 16);"
        "window.cancelAnimationFrame = (id) => clearTimeout(id);"
        "</script>"
    )
    html = (
        TEMPLATE_PATH.read_text(encoding="utf-8")
        .replace("__MALPDF_CSP_NONCE__", "test-nonce")
        .replace("__MALPDF_ASSET_VERSION__", "1")
        .replace("<head>", f"<head>{raf_shim}", 1)
        .replace("</body>", f'<script type="module" nonce="test-nonce">{probe_script}</script></body>')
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
                self._send_json(
                    {"status": "healthy", "prediction_available": True, "max_upload_bytes": 10 * 1024 * 1024}
                )
                return
            if path == "/api/scans":
                self._send_json([])
                return
            if path == "/api/gateway/history":
                self._send_json(
                    {
                        "summary": {
                            "total_emails": 0,
                            "intercepted_threats": 0,
                            "passed_clean": 0,
                            "avg_latency_ms": None,
                        },
                        "results": [],
                    }
                )
                return
            if path == "/api/audit/logs":
                self._send_json(
                    {
                        "stats": {"total_events": 0, "threats_flagged": 0, "files_disarmed": 0, "avg_latency_ms": None},
                        "logs": [],
                    }
                )
                return
            if path == "/api/quarantine/list":
                self._send_json([])
                return
            if path.startswith("/api/diff/render/"):
                self._send_json({"scan_id": "scan-softui-01", "page": 0, "total_pages": 1})
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            path = urlparse(self.path).path
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length > 0:
                self.rfile.read(length)
            recorded_posts.append(path)
            if path == "/api/scan":
                self._send_json(scan_payload)
                return
            if path.startswith("/api/disarm/"):
                self._send_json(disarm_payload)
                return
            if path.startswith("/api/gateway/inspect-job"):
                self._send_json(mail_payload)
                return
            if path == "/api/xai/ablate":
                self._send_json(ablate_payload)
                return
            self.send_response(404)
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, recorded_posts


def test_soft_ui_idle_readiness_guards_theme_underline_and_desktop_layout(tmp_path: Path) -> None:
    probe = r"""
const root = document.documentElement;
window.addEventListener("error", (e) => { root.dataset.runtimeError = String(e.message || true); });
window.addEventListener("unhandledrejection", (e) => { root.dataset.runtimeError = String(e.reason?.stack || e.reason || true); });
const waitFor = async (predicate, maxTicks = 300) => {
  for (let i = 0; i < maxTicks; i++) {
    if (predicate()) return true;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  return Boolean(predicate());
};

(async () => {
  try {
    await waitFor(() => Boolean(window.__malpdfDebug));
    root.dataset.probeStep = "initial";
    const initial = {
      localStorageKeys: Object.keys(localStorage),
      metaScheme: document.querySelector('meta[name="color-scheme"]').content,
      computedScheme: getComputedStyle(root).colorScheme,
      bodyBg: getComputedStyle(document.body).backgroundColor,
      overviewVisible: !document.getElementById("scan-pipeline-overview").classList.contains("hidden"),
      resultsHidden: document.getElementById("results-panel").classList.contains("hidden"),
      h1Overflow: document.querySelector("h1").scrollWidth - document.querySelector("h1").clientWidth,
      tablistOverflow: document.getElementById("primary-tablist").scrollWidth - document.getElementById("primary-tablist").clientWidth,
    };

    root.dataset.probeStep = "theme";
    document.getElementById("btn-theme-toggle").click();
    const darkBg = getComputedStyle(document.body).backgroundColor;
    const darkScheme = getComputedStyle(root).colorScheme;
    document.getElementById("btn-theme-toggle").click();

    root.dataset.probeStep = "siem";
    await window.__malpdfDebug.switchTab("siem", { transition: false });
    const vaultBtn = document.getElementById("subtab-siem-vault");
    vaultBtn.click();
    const vaultAfter = getComputedStyle(vaultBtn, "::after");
    const primaryActive = document.querySelector('#primary-tablist [aria-selected="true"]');
    const supportsAnchorUnderline =
      CSS.supports("position-anchor", "--active-primary-tab") && CSS.supports("left", "anchor(left)");
    const primaryAnchorName = getComputedStyle(primaryActive).anchorName;
    const primaryBeforeBorder = getComputedStyle(document.getElementById("primary-tablist"), "::before").borderBottomWidth;
    const primaryAfterBorder = getComputedStyle(primaryActive, "::after").borderBottomWidth;

    root.dataset.probeStep = "cdr-idle";
    await window.__malpdfDebug.switchTab("cdr", { transition: false });
    const leftTop = document.getElementById("card-cdr-before").getBoundingClientRect().top;
    const rightSticky = document.getElementById("diff-side-by-side-view").closest(".xl\\:sticky");
    const rightCard = document.getElementById("diff-side-by-side-view").closest(".glass-card");
    const cdrLayout = {
      deltaTop: Math.abs(rightCard.getBoundingClientRect().top - leftTop),
      stickyPosition: getComputedStyle(rightSticky).position,
    };

    const disarmBtn = document.getElementById("btn-execute-disarm");
    const mailBtn = document.getElementById("btn-inspect-active-job-mail");
    const ablateBtn = document.getElementById("btn-ablate-node");

    const idleStates = {
      disarmAria: disarmBtn.getAttribute("aria-disabled"),
      disarmDisabled: disarmBtn.disabled,
      mailAria: mailBtn.getAttribute("aria-disabled"),
      mailDisabled: mailBtn.disabled,
      ablateAria: ablateBtn.getAttribute("aria-disabled"),
      ablateDisabled: ablateBtn.disabled,
    };

    disarmBtn.click();
    disarmBtn.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
    await window.__malpdfDebug.switchTab("mail", { transition: false });
    mailBtn.click();
    mailBtn.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
    const mailLabelAfterIdle = document.getElementById("mail-active-job-text").textContent.trim();

    await window.__malpdfDebug.switchTab("graph", { transition: false });
    ablateBtn.click();
    ablateBtn.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
    const idleToastCount = document.getElementById("toast-container").children.length;

    root.dataset.probeStep = "scan";
    await window.__malpdfDebug.switchTab("scan", { transition: false });
    const dt = new DataTransfer();
    dt.items.add(new File(["%PDF-1.4\n%%EOF\n"], "sample_probe.pdf", { type: "application/pdf" }));
    const fileInput = document.getElementById("file-input");
    fileInput.files = dt.files;
    fileInput.dispatchEvent(new Event("change", { bubbles: true }));
    await waitFor(() => !document.getElementById("results-panel").classList.contains("hidden"));

    const afterScan = {
      overviewHidden: document.getElementById("scan-pipeline-overview").classList.contains("hidden"),
      resultsVisible: !document.getElementById("results-panel").classList.contains("hidden"),
      disarmAria: disarmBtn.getAttribute("aria-disabled"),
      mailAria: mailBtn.getAttribute("aria-disabled"),
    };

    root.dataset.probeStep = "cdr-ready";
    await window.__malpdfDebug.switchTab("cdr", { transition: false });
    disarmBtn.click();
    await waitFor(() => document.getElementById("btn-disarm-text").textContent.includes("Đã làm sạch"));

    root.dataset.probeStep = "mail-ready";
    await window.__malpdfDebug.switchTab("mail", { transition: false });
    mailBtn.click();
    await waitFor(() => !document.getElementById("mail-tab-result-card").classList.contains("hidden"));

    root.dataset.probeStep = "graph-ready";
    await window.__malpdfDebug.switchTab("graph", { transition: false });
    root.dataset.graphStatus = document.getElementById("graph-load-status")?.textContent || "";
    await waitFor(() => ablateBtn.getAttribute("aria-disabled") === null);
    const ablateAriaReady = ablateBtn.getAttribute("aria-disabled");
    ablateBtn.click();
    await waitFor(() => !document.getElementById("ablation-result-box").classList.contains("hidden"));

    root.dataset.probeStep = "done";
    root.dataset.probeResult = JSON.stringify({
      initial,
      darkBg,
      darkScheme,
      vaultAfterContent: vaultAfter.content,
      vaultAfterBorder: vaultAfter.borderBottomWidth,
      supportsAnchorUnderline,
      primaryAnchorName,
      primaryBeforeBorder,
      primaryAfterBorder,
      cdrLayout,
      idleStates,
      mailLabelAfterIdle,
      idleToastCount,
      afterScan,
      ablateAriaReady,
    });
  } catch (err) {
    root.dataset.runtimeError = String(err?.stack || err);
  }
})();
"""
    server, _thread, recorded_posts = _serve_dashboard_harness(probe)
    try:
        port = server.server_address[1]
        attributes = _browser_attributes(
            tmp_path,
            url=f"http://127.0.0.1:{port}/",
            extra_args=["--window-size=1440,900", "--force-dark-mode", "--force-prefers-reduced-motion"],
            virtual_time_budget=30000,
            profile_name="desktop-profile",
        )
    finally:
        server.shutdown()
        server.server_close()

    assert "data-runtime-error" not in attributes, attributes.get("data-runtime-error")
    assert "data-probe-result" in attributes, (
        f"stopped at step={attributes.get('data-probe-step')}, graphStatus={attributes.get('data-graph-status')}"
    )
    result = json.loads(attributes["data-probe-result"])
    assert result["initial"]["localStorageKeys"] == []
    assert result["initial"]["metaScheme"] == "light"
    assert result["initial"]["computedScheme"] == "light"
    assert result["initial"]["bodyBg"] == "rgb(232, 238, 245)"
    assert result["initial"]["overviewVisible"] is True
    assert result["initial"]["resultsHidden"] is True
    assert result["initial"]["h1Overflow"] <= 1
    assert result["initial"]["tablistOverflow"] <= 1
    assert result["darkScheme"] == "dark"
    assert result["darkBg"] == "rgb(27, 34, 48)"
    assert result["vaultAfterContent"] == "none"
    assert result["vaultAfterBorder"] == "0px"
    if result["supportsAnchorUnderline"]:
        assert result["primaryAnchorName"] == "--active-primary-tab"
        assert result["primaryBeforeBorder"] != "0px"
    else:
        assert result["primaryAfterBorder"] != "0px"
    assert result["cdrLayout"]["stickyPosition"] == "sticky"
    assert result["cdrLayout"]["deltaTop"] <= 2.0
    assert result["idleStates"] == {
        "disarmAria": "true",
        "disarmDisabled": False,
        "mailAria": "true",
        "mailDisabled": False,
        "ablateAria": "true",
        "ablateDisabled": False,
    }
    assert result["mailLabelAfterIdle"] == "Kiểm tra qua Email với PDF đang mở"
    assert result["idleToastCount"] >= 3
    assert result["afterScan"] == {
        "overviewHidden": True,
        "resultsVisible": True,
        "disarmAria": None,
        "mailAria": None,
    }
    assert result["ablateAriaReady"] is None
    assert recorded_posts == [
        "/api/scan",
        "/api/disarm/scan-softui-01",
        "/api/gateway/inspect-job/scan-softui-01",
        "/api/xai/ablate",
    ]


def test_soft_ui_mobile_390px_zero_horizontal_overflow_across_all_tabs(tmp_path: Path) -> None:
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
    const widths = {};
    for (const tab of ["scan", "graph", "cdr", "mail", "siem"]) {
      await win.__malpdfDebug.switchTab(tab, { transition: false });
      await sleep(60);
      widths[tab] = {
        scrollWidth: root.scrollWidth,
        clientWidth: root.clientWidth,
      };
      if (tab === "graph") {
        doc.getElementById("btn-graph-controls-toggle").click();
        await sleep(60);
        widths["graph_popover_open"] = {
          scrollWidth: root.scrollWidth,
          clientWidth: root.clientWidth,
        };
        doc.getElementById("btn-graph-controls-close").click();
        await sleep(40);
      }
    }
    outer.dataset.mobileWidths = JSON.stringify(widths);
  } catch (err) {
    outer.dataset.runtimeError = String(err?.stack || err);
  }
});
</script>
</body></html>"""
    server, _thread, _posts = _serve_dashboard_harness("", host_page=host_page)
    try:
        port = server.server_address[1]
        attributes = _browser_attributes(
            tmp_path,
            url=f"http://127.0.0.1:{port}/host",
            extra_args=["--window-size=600,900"],
            virtual_time_budget=4000,
            profile_name="mobile-profile",
        )
    finally:
        server.shutdown()
        server.server_close()

    assert "data-runtime-error" not in attributes, attributes.get("data-runtime-error")
    widths = json.loads(attributes["data-mobile-widths"])
    for view, metrics in widths.items():
        assert metrics["clientWidth"] <= 390, f"{view} unexpected viewport width: {metrics}"
        assert metrics["scrollWidth"] <= metrics["clientWidth"], f"{view} overflowed viewport: {metrics}"
        assert metrics["scrollWidth"] <= 390, f"{view} overflowed 390px: {metrics}"
