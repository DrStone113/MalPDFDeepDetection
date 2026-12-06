from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import mimetypes
from pathlib import Path
import re
import threading
from urllib.parse import parse_qs, urlparse

from tests.test_web_notifications import (
    STATIC_DIR,
    TEMPLATE_PATH,
    _browser_attributes,
    _find_browser,
)

from malpdf.web import http as web_http

HAS_PLAYWRIGHT = importlib.util.find_spec("playwright") is not None


def _serve_integrations_harness(
    probe_script: str,
    *,
    host_page: str | None = None,
    head_script: str = "",
    api_v1_offline: bool = False,
) -> tuple[ThreadingHTTPServer, threading.Thread, list[tuple[str, str, dict | None]]]:
    recorded_requests: list[tuple[str, str, dict | None]] = []

    raf_shim = (
        '<script nonce="test-nonce">'
        "let _rafTs = 0;"
        "window.requestAnimationFrame = (cb) => setTimeout(() => cb((_rafTs += 16.67)), 16);"
        "window.cancelAnimationFrame = (id) => clearTimeout(id);"
        "</script>"
    )
    head_extra = f'<script nonce="test-nonce">{head_script}</script>' if head_script else ""
    csp_header = web_http.build_html_csp("test-nonce")
    html = (
        TEMPLATE_PATH.read_text(encoding="utf-8")
        .replace("__MALPDF_CSP_NONCE__", "test-nonce")
        .replace("__MALPDF_ASSET_VERSION__", web_http.compute_asset_version())
        .replace("<head>", f"<head>{raf_shim}{head_extra}", 1)
        .replace("</body>", f'<script type="module" nonce="test-nonce">{probe_script}</script></body>')
    )

    capabilities_payload = {
        "schema_version": "malpdf.api.v1",
        "status": "ready",
        "model_version": "PDF-TransGraph-v4.2-ONNX",
        "weights_loaded": True,
        "auth_mode": "public_open",
        "channels": [
            "rest_api_v1",
            "python_sdk",
            "js_sdk",
            "cli_sarif_watcher",
            "smtp_inline_relay",
            "icap_rfc3507",
            "chrome_extension_mv3",
            "siem_cef_syslog_ocsf_stix",
            "hmac_webhook",
        ],
        "siem_formats": ["cef", "syslog", "ocsf", "stix"],
        "endpoints": {
            "capabilities": "/api/v1/capabilities",
            "docs": "/api/v1/docs",
            "openapi": "/api/v1/openapi.json",
            "scan": "/api/v1/scan",
            "disarm": "/api/v1/disarm",
            "webhook_test": "/api/v1/webhook/test",
        },
    }

    siem_samples = {
        "cef": (
            "text/plain; charset=utf-8",
            "CEF:0|MalPDF|DeepDetection|4.2|SCAN_COMPLETED|PDF Threat Detected|9|fname=threat_sample.pdf act=MALICIOUS",
        ),
        "syslog": (
            "text/plain; charset=utf-8",
            '<134>1 2026-12-06T09:30:00Z malpdf-host malpdf - SCAN_COMPLETED [malpdf@32473 verdict="MALICIOUS"] threat_sample.pdf',
        ),
        "ocsf": (
            "application/x-ndjson; charset=utf-8",
            json.dumps(
                {
                    "class_uid": 2001,
                    "category_uid": 2,
                    "activity_name": "SCAN_COMPLETED",
                    "finding_info": {"title": "threat_sample.pdf"},
                }
            ),
        ),
        "stix": (
            "application/json; charset=utf-8",
            json.dumps(
                {
                    "type": "bundle",
                    "id": "bundle--11111111-2222-3333-4444-555555555555",
                    "spec_version": "2.1",
                    "objects": [
                        {
                            "type": "indicator",
                            "id": "indicator--aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                            "pattern_type": "stix",
                            "pattern": "[file:hashes.'SHA-256' = '" + ("a" * 64) + "']",
                        }
                    ],
                }
            ),
        ),
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def _send_bytes(
            self,
            raw: bytes,
            content_type: str,
            status: int = 200,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            if extra_headers:
                for key, val in extra_headers.items():
                    self.send_header(key, val)
            self.end_headers()
            self.wfile.write(raw)

        def _send_json(self, payload: object, status: int = 200) -> None:
            self._send_bytes(
                json.dumps(payload).encode("utf-8"),
                "application/json; charset=utf-8",
                status=status,
                extra_headers={"Cache-Control": "no-store"},
            )

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            recorded_requests.append(("GET", self.path, None))
            if path == "/host" and host_page is not None:
                self._send_bytes(host_page.encode("utf-8"), "text/html; charset=utf-8")
                return
            if path == "/":
                self._send_bytes(
                    html.encode("utf-8"),
                    "text/html; charset=utf-8",
                    extra_headers={"Content-Security-Policy": csp_header},
                )
                return
            if path.startswith("/assets/"):
                asset = STATIC_DIR / Path(path).name
                if asset.is_file():
                    ctype = mimetypes.guess_type(asset.name)[0] or "application/octet-stream"
                    if asset.suffix == ".js":
                        ctype = "text/javascript; charset=utf-8"
                    elif asset.suffix == ".css":
                        ctype = "text/css; charset=utf-8"
                    self._send_bytes(asset.read_bytes(), ctype)
                    return
            if path == "/api/health":
                self._send_json({"status": "healthy", "prediction_available": True, "max_upload_bytes": 50_000_000})
                return
            if path == "/api/scans":
                self._send_json([])
                return
            if path == "/api/v1/capabilities":
                if api_v1_offline:
                    self._send_json({"detail": "Not Found"}, status=404)
                    return
                self._send_json(capabilities_payload)
                return
            if path == "/api/audit/export":
                if api_v1_offline:
                    self._send_json({"detail": "Not Found"}, status=404)
                    return
                fmt = (parse_qs(parsed.query).get("format") or ["cef"])[0].lower()
                ctype, body = siem_samples.get(fmt, siem_samples["cef"])
                self._send_bytes(body.encode("utf-8"), ctype, extra_headers={"Cache-Control": "no-store"})
                return
            self._send_json({"detail": "Not Found"}, status=404)

        def do_POST(self) -> None:
            path = urlparse(self.path).path
            content_len = int(self.headers.get("Content-Length") or "0")
            body_bytes = self.rfile.read(content_len) if content_len > 0 else b""
            body_json = None
            if body_bytes:
                try:
                    body_json = json.loads(body_bytes.decode("utf-8"))
                except json.JSONDecodeError:
                    body_json = None
            recorded_requests.append(("POST", path, body_json))
            if path == "/api/v1/webhook/test":
                if api_v1_offline:
                    self._send_json({"detail": "Not Found"}, status=404)
                    return
                event_type = (body_json or {}).get("event_type", "THREAT_DETECTED")
                self._send_json(
                    {
                        "delivered": False,
                        "dry_run": True,
                        "reason": "dry_run_in_public_open_mode",
                        "headers": {
                            "X-MalPDF-Timestamp": "1796549200",
                            "X-MalPDF-Event": event_type,
                            "X-MalPDF-Signature-256": "sha256=" + ("f" * 64),
                        },
                        "payload": {
                            "event": event_type,
                            "verdict": "MALICIOUS",
                            "file_name": "dry_run_sample.pdf",
                        },
                    }
                )
                return
            self._send_json({"detail": "Not Found"}, status=404)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, recorded_requests


def _run_browser_probe(
    tmp_path: Path,
    url: str,
    *,
    width: int,
    height: int,
    result_attr: str,
    profile_name: str,
    virtual_time_budget: int = 20000,
) -> dict[str, str | None]:
    if HAS_PLAYWRIGHT:
        from playwright.sync_api import sync_playwright

        page_errors: list[str] = []
        with sync_playwright() as p:
            browser = p.chromium.launch(
                executable_path=_find_browser(),
                headless=True,
                args=["--force-prefers-reduced-motion"],
            )
            try:
                context = browser.new_context(viewport={"width": width, "height": height})
                page = context.new_page()
                page.on("pageerror", lambda err: page_errors.append(str(err)))
                page.goto(url, wait_until="domcontentloaded")
                page.wait_for_function(
                    "(attr) => document.documentElement.hasAttribute(attr) || document.documentElement.hasAttribute('data-runtime-error')",
                    arg=result_attr,
                    timeout=15000,
                )
                attrs = page.evaluate(
                    "() => Object.fromEntries(Array.from(document.documentElement.attributes, (a) => [a.name, a.value]))"
                )
            finally:
                browser.close()
        assert page_errors == [], f"Uncaught Playwright page errors: {page_errors}"
        return attrs

    return _browser_attributes(
        tmp_path,
        url=url,
        extra_args=[f"--window-size={width},{height}", "--force-prefers-reduced-motion"],
        virtual_time_budget=virtual_time_budget,
        profile_name=profile_name,
    )


def test_integrations_http_assets_icons_and_bug051_invariants() -> None:
    assert web_http.STATIC_ASSETS["/assets/dashboard-integrations.js"] == (
        "dashboard-integrations.js",
        "text/javascript",
        False,
    )
    assert "dashboard-integrations.js" in web_http.ASSET_VERSION_FILES
    assert (STATIC_DIR / "dashboard-integrations.js").is_file()

    template = TEMPLATE_PATH.read_text(encoding="utf-8")
    theme_css = (STATIC_DIR / "dashboard-theme.css").read_text(encoding="utf-8")
    app_js = (STATIC_DIR / "dashboard-app.js").read_text(encoding="utf-8")
    integ_js = (STATIC_DIR / "dashboard-integrations.js").read_text(encoding="utf-8")

    assert 'from "./dashboard-integrations.js"' in app_js
    assert '"integrations"' in app_js
    assert 'id="tab-integrations"' in template
    assert 'id="view-integrations"' in template
    assert re.search(
        r'<div\s+id="view-integrations"[^>]*role="tabpanel"[^>]*aria-labelledby="tab-integrations"[^>]*hidden[^>]*class="hidden',
        template,
    )
    assert re.search(r"\bon(?:click|change|keydown|keyup|input|submit|focus|blur)\s*=", template) is None

    assert "innerHTML" not in integ_js
    assert "outerHTML" not in integ_js
    assert "eval(" not in integ_js
    assert "localStorage" not in integ_js
    assert 'if (!("CommandEvent" in window))' in integ_js
    assert (
        'document.addEventListener(\n      "command",' in integ_js or 'document.addEventListener("command",' in integ_js
    )
    assert "\\u00A0" in integ_js

    registered_icons = set(re.findall(r"--icon-([a-z0-9_]+)\s*:", theme_css))
    template_icons = set(re.findall(r'data-icon="([a-z0-9_]+)"', template))
    unknown_icons = template_icons - registered_icons
    assert not unknown_icons, f"Unregistered data-icon names in index.html: {sorted(unknown_icons)}"

    until_found_blocks = re.findall(r'\[role="tabpanel"\]\[hidden="until-found"\]\s*\{([^}]*)\}', theme_css)
    assert until_found_blocks
    for block in until_found_blocks:
        assert not re.search(r"\bdisplay\s*:", block), block
        assert not re.search(r"\bvisibility\s*:", block), block

    copy_buttons = re.findall(r'<button[^>]*class="copy-button"[^>]*>', template)
    assert len(copy_buttons) >= 7
    for btn_tag in copy_buttons:
        assert 'type="button"' in btn_tag
        assert 'command="--copy"' in btn_tag
        assert 'commandfor="' in btn_tag
        assert 'aria-label="' in btn_tag


def test_integrations_desktop_1440_vi_en_live_apis_and_graceful_404(tmp_path: Path) -> None:
    probe = r"""
const root = document.documentElement;
const cspViolations = [];
const runtimeErrors = [];
window.addEventListener("securitypolicyviolation", (e) => cspViolations.push(`${e.violatedDirective}:${e.blockedURI}`));
window.addEventListener("error", (e) => runtimeErrors.push(String(e.message || e)));
window.addEventListener("unhandledrejection", (e) => runtimeErrors.push(String(e.reason?.stack || e.reason || e)));

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const waitFor = async (predicate, maxTicks = 240) => {
  for (let i = 0; i < maxTicks; i++) {
    if (predicate()) return true;
    await sleep(25);
  }
  return Boolean(predicate());
};

const measureNav = () => {
  const nav = document.getElementById("primary-tablist");
  const h1 = document.querySelector("h1");
  const tabRects = Array.from(nav.querySelectorAll('[role="tab"]')).map((el) => Math.round(el.getBoundingClientRect().top));
  return {
    lang: root.lang,
    h1Overflow: Math.max(0, h1.scrollWidth - h1.clientWidth),
    tablistOverflow: Math.max(0, nav.scrollWidth - nav.clientWidth),
    singleRow: new Set(tabRects).size === 1,
    tabCount: tabRects.length,
    integTabLabel: document.getElementById("tab-integrations").textContent.trim(),
  };
};

(async () => {
  try {
    await waitFor(() => Boolean(window.__malpdfDebug));
    const initialStorage = Object.keys(localStorage);
    const viNav = measureNav();

    document.getElementById("tab-integrations").click();
    await waitFor(() => !document.getElementById("view-integrations").classList.contains("hidden"));
    await waitFor(() => document.getElementById("integ-meta-status").dataset.state !== "checking");
    await waitFor(() => document.getElementById("integ-siem-output").textContent.trim().length > 0 && !document.getElementById("integ-siem-output").textContent.includes("Đang tải"));

    const storageAfterTabOpen = Object.keys(localStorage);
    const cardStates = ["rest", "cli", "daemons", "ext"].map((id) => ({
      id,
      state: document.getElementById(`integ-card-status-${id}`).dataset.state,
      text: document.getElementById(`integ-card-status-${id}`).textContent.trim(),
      badges: Array.from(document.querySelectorAll(`#integ-card-badges-${id} .integ-channel-badge`)).map((el) => el.textContent.trim()),
    }));
    const metaStatus = document.getElementById("integ-meta-status").textContent.trim();
    const metaAuth = document.getElementById("integ-meta-auth").textContent.trim();
    const metaModel = document.getElementById("integ-meta-model").textContent.trim();

    const siemOutputs = {};
    for (const fmt of ["cef", "syslog", "ocsf", "stix"]) {
      document.querySelector(`[data-siem-format="${fmt}"]`).click();
      await waitFor(() => {
        const text = document.getElementById("integ-siem-output").textContent;
        return text.trim().length > 0 && !text.includes("Đang tải") && !text.includes("Loading");
      });
      siemOutputs[fmt] = document.getElementById("integ-siem-output").textContent;
    }

    const secretInput = document.getElementById("input-webhook-secret");
    secretInput.value = "ephemeral-test-key";
    document.getElementById("select-webhook-event").value = "DISARM_COMPLETED";
    document.getElementById("btn-webhook-dryrun").click();
    await waitFor(() => document.getElementById("integ-webhook-output").textContent.includes("DISARM_COMPLETED") || document.getElementById("integ-webhook-output").textContent.includes("HTTP 404"));
    const webhookSig = document.getElementById("integ-webhook-signature").textContent.trim();
    const webhookOut = document.getElementById("integ-webhook-output").textContent;
    const storageBeforeLangToggle = Object.keys(localStorage);

    document.getElementById("btn-lang-toggle").click();
    await waitFor(() => root.lang === "en");
    const enNav = measureNav();
    const enTitle = document.querySelector("#view-integrations h2").textContent.trim();

    document.getElementById("btn-theme-toggle").click();
    const darkScheme = getComputedStyle(root).colorScheme;
    document.getElementById("btn-theme-toggle").click();
    document.getElementById("btn-lang-toggle").click();
    await waitFor(() => root.lang === "vi");

    root.dataset.integDesktop = JSON.stringify({
      initialStorage,
      storageAfterTabOpen,
      storageBeforeLangToggle,
      viNav,
      enNav,
      enTitle,
      darkScheme,
      metaStatus,
      metaAuth,
      metaModel,
      cardStates,
      siemOutputs,
      webhookSig,
      webhookOut,
      cspViolations,
      runtimeErrors,
    });
  } catch (err) {
    root.dataset.runtimeError = String(err?.stack || err);
  }
})();
"""
    server, _thread, requests = _serve_integrations_harness(probe, api_v1_offline=False)
    try:
        port = server.server_address[1]
        attrs = _run_browser_probe(
            tmp_path,
            f"http://127.0.0.1:{port}/",
            width=1440,
            height=900,
            result_attr="data-integ-desktop",
            profile_name="integ-desktop-online",
        )
    finally:
        server.shutdown()
        server.server_close()

    assert "data-runtime-error" not in attrs, attrs.get("data-runtime-error")
    res = json.loads(attrs["data-integ-desktop"])
    assert res["cspViolations"] == []
    assert res["runtimeErrors"] == []
    assert res["initialStorage"] == []
    assert res["storageAfterTabOpen"] == []
    assert res["storageBeforeLangToggle"] == []

    assert res["viNav"]["h1Overflow"] == 0, res["viNav"]
    assert res["viNav"]["tablistOverflow"] == 0, res["viNav"]
    assert res["viNav"]["singleRow"] is True, res["viNav"]
    assert res["viNav"]["tabCount"] == 6
    assert res["viNav"]["integTabLabel"] == "Tích hợp & API"

    assert res["enNav"]["h1Overflow"] == 0, res["enNav"]
    assert res["enNav"]["tablistOverflow"] == 0, res["enNav"]
    assert res["enNav"]["singleRow"] is True, res["enNav"]
    assert res["enNav"]["integTabLabel"] == "API & SDK"
    assert res["enTitle"] == "Enterprise Integrations & API Hub"
    assert res["darkScheme"] == "dark"

    assert res["metaStatus"] == "ONLINE"
    assert "Public Open" in res["metaAuth"]
    assert res["metaModel"] == "PDF-TransGraph-v4.2-ONNX"
    assert all(card["state"] == "online" and card["text"] == "ONLINE" for card in res["cardStates"])

    assert res["siemOutputs"]["cef"].startswith("CEF:0|MalPDF|")
    assert res["siemOutputs"]["syslog"].startswith("<134>1 ")
    assert '"class_uid": 2001' in res["siemOutputs"]["ocsf"]
    assert '"spec_version": "2.1"' in res["siemOutputs"]["stix"]

    assert res["webhookSig"] == "sha256=" + ("f" * 64)
    assert "X-MalPDF-Signature-256: sha256=" in res["webhookOut"]
    assert "DISARM_COMPLETED" in res["webhookOut"]

    posts = [(method, path, body) for method, path, body in requests if method == "POST"]
    assert len(posts) == 1, f"Expected exactly 1 explicit webhook POST, got {posts}"
    assert posts[0][1] == "/api/v1/webhook/test"
    assert posts[0][2] == {
        "dry_run": True,
        "secret": "ephemeral-test-key",
        "event_type": "DISARM_COMPLETED",
    }

    offline_server, _offline_thread, offline_requests = _serve_integrations_harness(probe, api_v1_offline=True)
    try:
        o_port = offline_server.server_address[1]
        o_attrs = _run_browser_probe(
            tmp_path,
            f"http://127.0.0.1:{o_port}/",
            width=1440,
            height=900,
            result_attr="data-integ-desktop",
            profile_name="integ-desktop-offline",
        )
    finally:
        offline_server.shutdown()
        offline_server.server_close()

    assert "data-runtime-error" not in o_attrs, o_attrs.get("data-runtime-error")
    o_res = json.loads(o_attrs["data-integ-desktop"])
    assert o_res["cspViolations"] == []
    assert o_res["runtimeErrors"] == []
    assert o_res["metaStatus"] == "OFFLINE"
    assert all(card["state"] == "offline" and card["text"] == "OFFLINE" for card in o_res["cardStates"])
    assert "HTTP 404" in o_res["siemOutputs"]["cef"]
    assert "HTTP 404" in o_res["webhookOut"]
    assert len([r for r in offline_requests if r[0] == "POST"]) == 1


def test_integrations_mobile_390_and_375_zero_overflow_vi_and_en(tmp_path: Path) -> None:
    def _run_mobile(width: int, height: int, profile: str) -> dict[str, dict[str, int | str]]:
        host_page = f"""<!doctype html>
<html><head><meta charset="utf-8"><style>html,body{{margin:0;padding:0;}}</style></head>
<body>
<iframe id="mobile-frame" src="/" style="width:{width}px;height:{height}px;border:0;display:block;"></iframe>
<script>
const outer = document.documentElement;
const frame = document.getElementById("mobile-frame");
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
frame.addEventListener("load", async () => {{
  try {{
    const win = frame.contentWindow;
    const doc = frame.contentDocument;
    const root = doc.documentElement;
    for (let i = 0; i < 80 && !win.__malpdfDebug; i++) await sleep(25);
    const metrics = {{}};
    await win.__malpdfDebug.switchTab("integrations", {{ transition: false }});
    await sleep(80);
    for (const lang of ["vi", "en"]) {{
      if (root.lang !== lang) {{
        doc.getElementById("btn-lang-toggle").click();
        await sleep(60);
      }}
      for (const tab of ["rest", "sdk", "cli", "daemons", "chrome"]) {{
        doc.getElementById("integ-tab-" + tab).click();
        await sleep(30);
        metrics[lang + "_" + tab] = {{
          lang: root.lang,
          scrollWidth: root.scrollWidth,
          innerWidth: win.innerWidth,
        }};
      }}
    }}
    outer.dataset.mobileResult = JSON.stringify(metrics);
  }} catch (err) {{
    outer.dataset.runtimeError = String(err?.stack || err);
  }}
}});
</script></body></html>"""
        server, _thread, _reqs = _serve_integrations_harness("", host_page=host_page)
        try:
            port = server.server_address[1]
            attrs = _run_browser_probe(
                tmp_path,
                f"http://127.0.0.1:{port}/host",
                width=600,
                height=900,
                result_attr="data-mobile-result",
                profile_name=profile,
            )
        finally:
            server.shutdown()
            server.server_close()
        assert "data-runtime-error" not in attrs, attrs.get("data-runtime-error")
        return json.loads(attrs["data-mobile-result"])

    for width, height, profile in ((390, 844, "integ-mobile-390"), (375, 667, "integ-mobile-375")):
        metrics = _run_mobile(width, height, profile)
        assert len(metrics) == 10
        for key, item in metrics.items():
            assert item["innerWidth"] == width, f"{key}: {item}"
            assert item["scrollWidth"] <= item["innerWidth"], f"{key} overflowed {width}px: {item}"


def test_integrations_safari_emulated_snippet_subtabs_exclusivity_and_origin(tmp_path: Path) -> None:
    safari_head = "delete HTMLElement.prototype.onbeforematch;"
    probe = r"""
const root = document.documentElement;
const cspViolations = [];
const runtimeErrors = [];
window.addEventListener("securitypolicyviolation", (e) => cspViolations.push(`${e.violatedDirective}:${e.blockedURI}`));
window.addEventListener("error", (e) => runtimeErrors.push(String(e.message || e)));

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const panels = ["rest", "sdk", "cli", "daemons", "chrome"];
const measurePanels = () =>
  Object.fromEntries(
    panels.map((id) => {
      const el = document.getElementById("integ-panel-" + id);
      const rect = el.getBoundingClientRect();
      return [
        id,
        {
          hiddenAttr: el.getAttribute("hidden"),
          hasHiddenClass: el.classList.contains("hidden"),
          display: getComputedStyle(el).display,
          height: Math.round(rect.height),
        },
      ];
    }),
  );

(async () => {
  try {
    for (let i = 0; i < 80 && !window.__malpdfDebug; i++) await sleep(25);
    await window.__malpdfDebug.switchTab("integrations", { transition: false });
    await sleep(60);

    const steps = {};
    for (const tab of panels) {
      document.getElementById("integ-tab-" + tab).click();
      await sleep(30);
      steps[tab] = {
        selected: document.getElementById("integ-tab-" + tab).getAttribute("aria-selected"),
        panels: measurePanels(),
      };
    }

    const restTab = document.getElementById("integ-tab-rest");
    restTab.focus();
    restTab.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
    await sleep(30);
    const afterArrowRightSelected = document.getElementById("integ-tab-sdk").getAttribute("aria-selected");

    root.dataset.safariResult = JSON.stringify({
      supportsBeforeMatch: "onbeforematch" in HTMLElement.prototype,
      origin: window.location.origin,
      restCode: document.getElementById("integ-code-rest").textContent,
      sdkPyCode: document.getElementById("integ-code-sdk-py").textContent,
      sdkJsCode: document.getElementById("integ-code-sdk-js").textContent,
      chromeCode: document.getElementById("integ-code-chrome").textContent,
      steps,
      afterArrowRightSelected,
      cspViolations,
      runtimeErrors,
    });
  } catch (err) {
    root.dataset.runtimeError = String(err?.stack || err);
  }
})();
"""
    server, _thread, _reqs = _serve_integrations_harness(probe, head_script=safari_head)
    try:
        port = server.server_address[1]
        attrs = _run_browser_probe(
            tmp_path,
            f"http://127.0.0.1:{port}/",
            width=1280,
            height=900,
            result_attr="data-safari-result",
            profile_name="integ-safari-subtabs",
        )
    finally:
        server.shutdown()
        server.server_close()

    assert "data-runtime-error" not in attrs, attrs.get("data-runtime-error")
    res = json.loads(attrs["data-safari-result"])
    assert res["supportsBeforeMatch"] is False
    assert res["cspViolations"] == []
    assert res["runtimeErrors"] == []
    origin = res["origin"]
    assert f"{origin}/api/v1/scan" in res["restCode"]
    assert f"{origin}/api/v1/disarm?response_format=pdf" in res["restCode"]
    assert origin in res["sdkPyCode"]
    assert origin in res["sdkJsCode"]
    assert origin in res["chromeCode"]
    assert res["afterArrowRightSelected"] == "true"

    for active_tab, step in res["steps"].items():
        assert step["selected"] == "true"
        for panel_id, state in step["panels"].items():
            if panel_id == active_tab:
                assert state["hiddenAttr"] is None
                assert state["hasHiddenClass"] is False
                assert state["display"] != "none"
                assert state["height"] > 0
            else:
                assert state["hiddenAttr"] == ""
                assert state["hasHiddenClass"] is True
                assert state["display"] == "none"
                assert state["height"] == 0


def test_integrations_copy_button_invoker_command_fallback_and_voiceover(tmp_path: Path) -> None:
    copy_probe = r"""
const root = document.documentElement;
const cspViolations = [];
const runtimeErrors = [];
window.addEventListener("securitypolicyviolation", (e) => cspViolations.push(`${e.violatedDirective}:${e.blockedURI}`));
window.addEventListener("error", (e) => runtimeErrors.push(String(e.message || e)));

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

(async () => {
  try {
    for (let i = 0; i < 80 && !window.__malpdfDebug; i++) await sleep(25);
    await window.__malpdfDebug.switchTab("integrations", { transition: false });
    await sleep(60);

    const copied = [];
    let shouldFail = false;
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: {
        writeText: async (text) => {
          copied.push(text);
          if (shouldFail) throw new Error("denied");
        },
      },
    });

    const btn = document.querySelector('button[command="--copy"][commandfor="integ-code-rest"]');
    const tip = btn.nextElementSibling;
    const iconEl = btn.querySelector("[data-icon]");
    btn.scrollIntoView({ block: "center" });
    await sleep(40);

    btn.click();
    await sleep(120);
    for (const anim of tip.getAnimations?.() || []) {
      try {
        anim.finish();
      } catch {}
    }
    const first = {
      copyCount: copied.length,
      copiedHasScan: copied[0]?.includes("/api/v1/scan"),
      hasCopiedAttr: btn.hasAttribute("data-copied"),
      disabledDuringFeedback: btn.disabled,
      iconName: iconEl?.dataset.icon,
      tipOutsideButton: !btn.contains(tip) && tip.getAttribute("role") === "status",
      tipDisplay: getComputedStyle(tip).display,
      tipVisibility: getComputedStyle(tip).visibility,
      tipOpacity: getComputedStyle(tip).opacity,
      tipText: tip.textContent,
    };

    btn.click();
    await sleep(60);
    const second = {
      copyCount: copied.length,
      tipText: tip.textContent,
      endsWithNbsp: tip.textContent.endsWith("\u00A0"),
    };

    btn.click();
    await sleep(60);
    const third = {
      copyCount: copied.length,
      tipText: tip.textContent,
      endsWithNbsp: tip.textContent.endsWith("\u00A0"),
    };

    shouldFail = true;
    btn.click();
    await sleep(60);
    const failed = {
      copyCount: copied.length,
      hasFailedAttr: btn.hasAttribute("data-failed"),
      hasCopiedAttr: btn.hasAttribute("data-copied"),
      disabledDuringFailure: btn.disabled,
      tipText: tip.textContent,
    };

    root.dataset.copyResult = JSON.stringify({
      hasCommandEvent: "CommandEvent" in window,
      first,
      second,
      third,
      failed,
      cspViolations,
      runtimeErrors,
    });
  } catch (err) {
    root.dataset.runtimeError = String(err?.stack || err);
  }
})();
"""
    native_server, _t1, _r1 = _serve_integrations_harness(copy_probe)
    try:
        n_port = native_server.server_address[1]
        n_attrs = _run_browser_probe(
            tmp_path,
            f"http://127.0.0.1:{n_port}/",
            width=1280,
            height=900,
            result_attr="data-copy-result",
            profile_name="integ-copy-native",
        )
    finally:
        native_server.shutdown()
        native_server.server_close()

    assert "data-runtime-error" not in n_attrs, n_attrs.get("data-runtime-error")
    n_res = json.loads(n_attrs["data-copy-result"])
    assert n_res["cspViolations"] == []
    assert n_res["runtimeErrors"] == []
    assert n_res["first"]["copyCount"] == 1
    assert n_res["first"]["copiedHasScan"] is True
    assert n_res["first"]["hasCopiedAttr"] is True
    assert n_res["first"]["disabledDuringFeedback"] is False
    assert n_res["first"]["iconName"] == "check"
    assert n_res["first"]["tipOutsideButton"] is True
    assert n_res["first"]["tipDisplay"] != "none"
    assert n_res["first"]["tipVisibility"] != "hidden"
    assert float(n_res["first"]["tipOpacity"]) > 0.5
    assert n_res["first"]["tipText"] == "Đã chép"
    assert n_res["second"]["copyCount"] == 2
    assert n_res["second"]["endsWithNbsp"] is True
    assert n_res["third"]["copyCount"] == 3
    assert n_res["third"]["endsWithNbsp"] is False
    assert n_res["failed"]["copyCount"] == 4
    assert n_res["failed"]["hasFailedAttr"] is True
    assert n_res["failed"]["hasCopiedAttr"] is False
    assert n_res["failed"]["disabledDuringFailure"] is False
    assert n_res["failed"]["tipText"] == "Sao chép lỗi"

    fallback_server, _t2, _r2 = _serve_integrations_harness(copy_probe, head_script="delete window.CommandEvent;")
    try:
        f_port = fallback_server.server_address[1]
        f_attrs = _run_browser_probe(
            tmp_path,
            f"http://127.0.0.1:{f_port}/",
            width=1280,
            height=900,
            result_attr="data-copy-result",
            profile_name="integ-copy-fallback",
        )
    finally:
        fallback_server.shutdown()
        fallback_server.server_close()

    assert "data-runtime-error" not in f_attrs, f_attrs.get("data-runtime-error")
    f_res = json.loads(f_attrs["data-copy-result"])
    assert f_res["hasCommandEvent"] is False
    assert f_res["cspViolations"] == []
    assert f_res["runtimeErrors"] == []
    assert f_res["first"]["copyCount"] == 1
    assert f_res["first"]["hasCopiedAttr"] is True
    assert f_res["second"]["copyCount"] == 2
    assert f_res["second"]["endsWithNbsp"] is True
    assert f_res["failed"]["copyCount"] == 4
    assert f_res["failed"]["hasFailedAttr"] is True
