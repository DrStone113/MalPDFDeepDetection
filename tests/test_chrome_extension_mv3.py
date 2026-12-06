from __future__ import annotations

from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).resolve().parents[1]
EXT_DIR = REPO_ROOT / "integrations" / "chrome_extension"
MANIFEST_PATH = EXT_DIR / "manifest.json"
SW_PATH = EXT_DIR / "service-worker.js"
POPUP_HTML_PATH = EXT_DIR / "popup.html"
POPUP_CSS_PATH = EXT_DIR / "popup.css"
POPUP_JS_PATH = EXT_DIR / "popup.js"
VERIFY_SCRIPT = REPO_ROOT / "scripts" / "verify_chrome_extension.cjs"


class PopupHtmlInspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.scripts: list[tuple[dict[str, str | None], str]] = []
        self.links: list[dict[str, str | None]] = []
        self.inline_event_attrs: list[str] = []
        self.svg_count = 0
        self._in_script = False
        self._script_attrs: dict[str, str | None] = {}
        self._script_chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        for name in attr_map:
            if name.lower().startswith("on"):
                self.inline_event_attrs.append(f"<{tag} {name}>")
        if tag.lower() == "script":
            self._in_script = True
            self._script_attrs = attr_map
            self._script_chunks = []
        elif tag.lower() == "link":
            self.links.append(attr_map)
        elif tag.lower() == "svg":
            self.svg_count += 1

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._script_chunks.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script" and self._in_script:
            self.scripts.append((self._script_attrs, "".join(self._script_chunks)))
            self._in_script = False


def test_manifest_v3_structure_and_no_missing_files() -> None:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 3
    assert manifest["name"] == "MalPDF DeepDetection Guard"
    assert manifest["version"] == "1.0.0"

    assert "icons" not in manifest
    assert "side_panel" not in manifest
    assert "default_icon" not in manifest.get("action", {})

    assert manifest["permissions"] == ["storage", "contextMenus", "activeTab"]
    host_permissions = manifest["host_permissions"]
    assert "https://drstone113-malpdfdetection.hf.space/*" in host_permissions
    assert "http://127.0.0.1/*" in host_permissions
    assert "http://localhost/*" in host_permissions
    assert "<all_urls>" not in host_permissions

    assert manifest["background"] == {"service_worker": "service-worker.js", "type": "module"}
    assert manifest["action"] == {
        "default_title": "MalPDF DeepDetection",
        "default_popup": "popup.html",
    }

    assert (EXT_DIR / manifest["background"]["service_worker"]).is_file()
    assert (EXT_DIR / manifest["action"]["default_popup"]).is_file()


def test_zero_png_files_and_strict_csp_and_dom_hygiene() -> None:
    png_files = list(EXT_DIR.rglob("*.png"))
    assert png_files == [], f"Unexpected PNG files inside extension: {png_files}"

    html_source = POPUP_HTML_PATH.read_text(encoding="utf-8")
    inspector = PopupHtmlInspector()
    inspector.feed(html_source)

    assert inspector.inline_event_attrs == [], f"Inline event handlers found: {inspector.inline_event_attrs}"
    assert inspector.svg_count >= 5, "Expected crisp inline SVG icons in popup.html"
    assert len(inspector.scripts) == 1
    script_attrs, script_body = inspector.scripts[0]
    assert script_attrs.get("src") == "popup.js"
    assert script_body.strip() == "", "Inline script content is forbidden under MV3 CSP"

    for link in inspector.links:
        href = link.get("href") or ""
        parsed = urlparse(href)
        assert parsed.scheme == "", f"External stylesheet not allowed: {href}"
        assert (EXT_DIR / href).is_file(), f"Missing referenced asset: {href}"

    for js_path in (SW_PATH, POPUP_JS_PATH):
        src = js_path.read_text(encoding="utf-8")
        assert "eval(" not in src
        assert "new Function(" not in src
        assert ".innerHTML" not in src
        assert ".outerHTML" not in src
        assert "insertAdjacentHTML" not in src
        assert "document.write(" not in src
        assert ".then(" not in src, f"Use async/await rather than .then() chains in {js_path.name}"
        assert "sidePanel.setPanelBehavior" not in src
        assert re.search(r"storage\.local\.set\([^)]*apiKey", src) is None

    sw_source = SW_PATH.read_text(encoding="utf-8")
    top_level_mutable = re.findall(r"^(?:let|var)\s+[A-Za-z_$]", sw_source, flags=re.MULTILINE)
    assert top_level_mutable == [], f"Service worker must not hold module-scope mutable state: {top_level_mutable}"
    assert "return true;" in sw_source
    assert "chrome.storage.session" in sw_source


def test_node_syntax_check_all_scripts() -> None:
    for script_path in (SW_PATH, POPUP_JS_PATH, VERIFY_SCRIPT):
        result = subprocess.run(
            ["node", "--check", str(script_path)],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        assert result.returncode == 0, f"node --check failed for {script_path}: {result.stderr}"


def test_service_worker_runtime_invariants_in_node() -> None:
    probe = r"""
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";

const swUrl = pathToFileURL(process.env.MALPDF_SW_PATH).href;
const localData = {};
const sessionData = { apiKey: "secret-session-token" };
const menus = [];
const badgeHistory = [];

const makeArea = (backing) => ({
  async get(keys) {
    if (typeof keys === "string") return { [keys]: backing[keys] };
    if (Array.isArray(keys)) {
      const out = {};
      for (const k of keys) out[k] = backing[k];
      return out;
    }
    return { ...backing };
  },
  async set(obj) {
    Object.assign(backing, obj);
  },
});

globalThis.chrome = {
  storage: {
    local: makeArea(localData),
    session: makeArea(sessionData),
  },
  contextMenus: {
    removeAll(cb) {
      menus.length = 0;
      if (cb) cb();
    },
    create(item) {
      menus.push(item);
    },
    onClicked: { addListener() {} },
  },
  action: {
    async setBadgeText(arg) {
      badgeHistory.push({ kind: "text", ...arg });
    },
    async setBadgeBackgroundColor(arg) {
      badgeHistory.push({ kind: "bg", ...arg });
    },
    async setBadgeTextColor() {},
    async setTitle() {},
  },
  runtime: {
    onInstalled: { addListener() {} },
    onMessage: { addListener() {} },
  },
};

const sw = await import(swUrl);

// 1. onInstalled registers context menu & defaults.
await sw.onInstalledHandler();
assert.equal(menus.length, 1);
assert.equal(menus[0].id, "malpdf-scan-pdf-link");
assert.deepEqual(menus[0].contexts, ["link"]);
assert.deepEqual(menus[0].targetUrlPatterns, ["http://*/*.pdf*", "https://*/*.pdf*"]);
assert.equal(localData.endpointUrl, "https://drstone113-malpdfdetection.hf.space");
assert.equal(localData.lang, "vi");

const pdfBytes = new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x37, 0x0a]);
let capturedApiKey = "";
const makeFetch = (verdict) => async (url, init = {}) => {
  if (String(url).endsWith("/api/v1/scan")) {
    capturedApiKey = init.headers?.["X-API-Key"] || "";
    return {
      ok: true,
      status: 200,
      async json() {
        return {
          sha256: "a".repeat(64),
          file_name: "report.pdf",
          file_size_bytes: pdfBytes.length,
          verdict,
          malware_probability: verdict === "MALICIOUS" ? 0.95 : 0.02,
          score_source: "neural_calibrated",
          conformal: { prediction_set: [verdict], conformal_state: `CERTIFIED_${verdict}` },
          siem: { cef: `CEF:0|MalPDFDeepDetection|Scanner|4.2|${verdict}|Scan|1|` },
        };
      },
    };
  }
  return {
    ok: true,
    status: 200,
    headers: { get: () => String(pdfBytes.length) },
    async arrayBuffer() {
      return pdfBytes.buffer.slice(0);
    },
  };
};

// 2. Valid scan sends X-API-Key from chrome.storage.session and never writes apiKey to local.
const benignRes = await sw.handleScanUrl("https://example.org/files/report.pdf", {}, makeFetch("BENIGN"));
assert.equal(benignRes.ok, true);
assert.equal(capturedApiKey, "secret-session-token");
assert.equal("apiKey" in localData, false);
assert.equal(localData.lastScan.verdict, "BENIGN");
assert.equal(badgeHistory.filter((x) => x.kind === "text").at(-1).text, "SAFE");
assert.equal(badgeHistory.filter((x) => x.kind === "bg").at(-1).color, "#15803d");

const malRes = await sw.handleScanUrl("https://example.org/files/bad.pdf", {}, makeFetch("MALICIOUS"));
assert.equal(malRes.ok, true);
assert.equal(badgeHistory.filter((x) => x.kind === "text").at(-1).text, "RISK");
assert.equal(badgeHistory.filter((x) => x.kind === "bg").at(-1).color, "#dc2626");

const lockRes = await sw.handleScanUrl("https://example.org/files/locked.pdf", {}, makeFetch("UNAVAILABLE"));
assert.equal(lockRes.ok, true);
assert.equal(badgeHistory.filter((x) => x.kind === "text").at(-1).text, "LOCK");
assert.equal(badgeHistory.filter((x) => x.kind === "bg").at(-1).color, "#d97706");

// 3. Rejects non-http(s) schemes, non-PDF magic bytes, and oversized PDFs.
const badScheme = await sw.handleScanUrl("javascript:alert(1)", {}, makeFetch("BENIGN"));
assert.equal(badScheme.ok, false);
assert.equal(badgeHistory.filter((x) => x.kind === "text").at(-1).text, "ERR");

const fileScheme = await sw.handleScanUrl("file:///C:/Windows/win.ini", {}, makeFetch("BENIGN"));
assert.equal(fileScheme.ok, false);

const notPdfFetch = async () => ({
  ok: true,
  status: 200,
  headers: { get: () => "12" },
  async arrayBuffer() {
    return new TextEncoder().encode("<html>nope</html>").buffer;
  },
});
const notPdfRes = await sw.handleScanUrl("https://example.org/fake.pdf", {}, notPdfFetch);
assert.equal(notPdfRes.ok, false);
assert.match(notPdfRes.error, /not a valid PDF/i);

const hugeFetch = async () => ({
  ok: true,
  status: 200,
  headers: { get: () => String(30 * 1024 * 1024) },
  async arrayBuffer() {
    return new ArrayBuffer(0);
  },
});
const hugeRes = await sw.handleScanUrl("https://example.org/huge.pdf", {}, hugeFetch);
assert.equal(hugeRes.ok, false);
assert.match(hugeRes.error, /25 MiB/i);

// 4. Async runtime.onMessage returns true synchronously.
const responsePromise = new Promise((resolve) => {
  const keepOpen = sw.onRuntimeMessageHandler({ type: "GET_STATE" }, {}, resolve);
  assert.equal(keepOpen, true);
});
const stateResp = await responsePromise;
assert.equal(stateResp.ok, true);
assert.equal(stateResp.hasApiKey, true);

// 5. Fallback safely when chrome.storage.session is unavailable.
globalThis.chrome.storage.session = undefined;
const settingsNoSession = await sw.readStoredSettings();
assert.equal(settingsNoSession.apiKey, "");
assert.equal("apiKey" in localData, false);

console.log("SW_NODE_TESTS_OK");
"""
    result = subprocess.run(
        ["node", "--input-type=module", "-e", probe],
        cwd=REPO_ROOT,
        env={**os.environ, "MALPDF_SW_PATH": str(SW_PATH)},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, (
        f"Service worker Node checks failed:\nSTDOUT: {result.stdout}\nSTDERR: {result.stderr}"
    )
    assert "SW_NODE_TESTS_OK" in result.stdout


def test_playwright_chrome_extension_popup_e2e() -> None:
    result = subprocess.run(
        ["node", str(VERIFY_SCRIPT)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )
    assert result.returncode == 0, (
        f"verify_chrome_extension.cjs failed (rc={result.returncode}):\n"
        f"STDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}"
    )
    assert "PASS verify_chrome_extension:" in result.stdout
