"""BUG-052 regression tests for slow upload KB/s rate, ETA, multipart total parity, and overlay layout."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import threading
import time

import pytest
from tests.test_web_notifications import _browser_attributes

REPO_ROOT = Path(__file__).resolve().parents[1]
STATIC_DIR = REPO_ROOT / "src/malpdf/web/static"
TEMPLATE_PATH = REPO_ROOT / "src/malpdf/web/templates/index.html"
BENIGN_FIXTURE = REPO_ROOT / "tests/fixtures/real_benign_document.pdf"

HAS_PLAYWRIGHT = importlib.util.find_spec("playwright") is not None
HAS_UVICORN = importlib.util.find_spec("uvicorn") is not None

TARGET_PDF_BYTES = 667443  # 651.8 KB exact payload
MULTIPART_FRAMING_BYTES = 208  # +208 B -> 667651 B (652.0 KB wire total)
MULTIPART_TOTAL_BYTES = TARGET_PDF_BYTES + MULTIPART_FRAMING_BYTES

_XHR_CONTROLLER_INIT_SCRIPT = r"""
(() => {
  window.__cspViolations = [];
  window.__runtimeErrors = [];
  window.addEventListener("securitypolicyviolation", (e) => {
    window.__cspViolations.push(`${e.violatedDirective}:${e.blockedURI}`);
  });
  window.addEventListener("error", (e) => {
    window.__runtimeErrors.push(String(e.message || e));
  });
  window.addEventListener("unhandledrejection", (e) => {
    window.__runtimeErrors.push(String(e.reason?.stack || e.reason || e));
  });

  const origPerfNow = performance.now.bind(performance);
  let lastPerfNow = origPerfNow();
  let frozenPerfNow = null;
  performance.now = () => {
    lastPerfNow = frozenPerfNow !== null ? frozenPerfNow : origPerfNow();
    return lastPerfNow;
  };

  const NativeXHR = window.XMLHttpRequest;
  let activeUpload = null;

  class ControlledXMLHttpRequest {
    constructor() {
      this._native = new NativeXHR();
      this._intercepted = false;
      this._method = "";
      this._url = "";
      this._headers = [];
      this._body = null;
      this._capturedStart = 0;
      this.upload = { onprogress: null, onload: null };
      this.onload = null;
      this.onerror = null;
      this.onabort = null;
      this.status = 0;
      this.responseText = "";
      this.readyState = 0;
    }

    open(method, url, async = true) {
      this._method = String(method || "GET").toUpperCase();
      this._url = String(url || "");
      this._intercepted = this._method === "POST" && this._url === "/api/scan";
      if (!this._intercepted) {
        this._native.open(method, url, async);
      }
    }

    setRequestHeader(name, value) {
      this._headers.push([name, value]);
      if (!this._intercepted) {
        this._native.setRequestHeader(name, value);
      }
    }

    send(body) {
      this._body = body;
      if (!this._intercepted) {
        this._native.onload = () => {
          this.status = this._native.status;
          this.responseText = this._native.responseText;
          this.readyState = this._native.readyState;
          this.onload?.();
        };
        this._native.onerror = () => this.onerror?.();
        this._native.onabort = () => this.onabort?.();
        this._native.send(body);
        return;
      }
      this._capturedStart = lastPerfNow;
      this.readyState = 1;
      activeUpload = this;
    }

    abort() {
      if (!this._intercepted) {
        this._native.abort();
        return;
      }
      if (activeUpload === this) activeUpload = null;
      this.onabort?.();
    }

    _emitProgress(loaded, total, targetBps) {
      const elapsedMs = Math.floor((loaded / targetBps) * 1000);
      frozenPerfNow = this._capturedStart + elapsedMs;
      try {
        this.upload.onprogress?.({ lengthComputable: true, loaded, total });
      } finally {
        frozenPerfNow = null;
      }
    }

    _emitUploadDone() {
      this.upload.onload?.();
    }

    async _completeWithRealServer() {
      this._emitUploadDone();
      const realXhr = new NativeXHR();
      realXhr.open(this._method, this._url, true);
      for (const [k, v] of this._headers) {
        realXhr.setRequestHeader(k, v);
      }
      await new Promise((resolve) => {
        realXhr.onload = () => {
          this.status = realXhr.status;
          this.responseText = realXhr.responseText;
          this.readyState = realXhr.readyState;
          if (activeUpload === this) activeUpload = null;
          this.onload?.();
          resolve();
        };
        realXhr.onerror = () => {
          if (activeUpload === this) activeUpload = null;
          this.onerror?.();
          resolve();
        };
        realXhr.send(this._body);
      });
    }
  }

  window.XMLHttpRequest = ControlledXMLHttpRequest;
  window.__malpdfUploadCtrl = {
    hasActive: () => Boolean(activeUpload),
    fileSize: () => {
      const f = activeUpload?._body instanceof FormData ? activeUpload._body.get("file") : null;
      return f && typeof f.size === "number" ? f.size : null;
    },
    emitProgress: (loaded, total, targetBps) => {
      if (!activeUpload) throw new Error("No active intercepted upload");
      activeUpload._emitProgress(loaded, total, targetBps);
    },
    emitUploadDone: () => {
      if (!activeUpload) throw new Error("No active intercepted upload");
      activeUpload._emitUploadDone();
    },
    completeWithRealServer: async () => {
      if (!activeUpload) throw new Error("No active intercepted upload");
      await activeUpload._completeWithRealServer();
    },
  };
})();
"""

_MEASURE_LAYOUT_JS = r"""
() => {
  const docEl = document.documentElement;
  const dropzone = document.getElementById("dropzone");
  const overlay = document.getElementById("scanning-overlay");
  const subtext = document.getElementById("scan-spinner-subtext");
  const step1 = document.getElementById("scan-step-1");
  const dzRect = dropzone.getBoundingClientRect();
  const ovRect = overlay.getBoundingClientRect();
  const subRect = subtext.getBoundingClientRect();
  const step1Rect = step1.getBoundingClientRect();
  return {
    innerWidth: window.innerWidth,
    innerHeight: window.innerHeight,
    scrollWidth: docEl.scrollWidth,
    overlayHidden: overlay.classList.contains("hidden"),
    overlayFlexDirection: getComputedStyle(overlay).flexDirection,
    dropzoneRect: { left: dzRect.left, right: dzRect.right, top: dzRect.top, bottom: dzRect.bottom, width: dzRect.width, height: dzRect.height },
    overlayRect: { left: ovRect.left, right: ovRect.right, top: ovRect.top, bottom: ovRect.bottom, width: ovRect.width, height: ovRect.height },
    subtextRect: { left: subRect.left, right: subRect.right, top: subRect.top, bottom: subRect.bottom, width: subRect.width, height: subRect.height },
    subtextScrollWidth: subtext.scrollWidth,
    subtextClientWidth: subtext.clientWidth,
    step1Rect: { left: step1Rect.left, right: step1Rect.right, top: step1Rect.top, bottom: step1Rect.bottom, width: step1Rect.width, height: step1Rect.height },
  };
}
"""

_READ_OVERLAY_SNAPSHOT_JS = r"""
() => {
  const track = document.getElementById("scan-progress-track");
  return {
    lang: document.documentElement.lang,
    fileSize: document.getElementById("scan-file-size")?.textContent?.trim() ?? "",
    pct: document.getElementById("scan-progress-pct")?.textContent?.trim() ?? "",
    subtext: document.getElementById("scan-spinner-subtext")?.textContent?.trim() ?? "",
    step1Label: document.getElementById("scan-step-1-label")?.textContent?.trim() ?? "",
    localStorageKeys: Object.keys(localStorage),
    track: track
      ? {
          role: track.getAttribute("role"),
          ariaValuemin: track.getAttribute("aria-valuemin"),
          ariaValuemax: track.getAttribute("aria-valuemax"),
          ariaValuenow: track.getAttribute("aria-valuenow"),
          ariaLabelledby: track.getAttribute("aria-labelledby"),
          hasTabindex: track.hasAttribute("tabindex"),
          isFocused: document.activeElement === track,
        }
      : null,
  };
}
"""


def _find_chrome() -> str | None:
    candidates = [
        os.environ.get("MALPDF_TEST_BROWSER"),
        shutil.which("google-chrome"),
        shutil.which("chromium"),
        shutil.which("chromium-browser"),
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    ]
    return next((str(path) for path in candidates if path and Path(path).is_file()), None)


def _find_node() -> str:
    node = shutil.which("node")
    assert node is not None, "Node.js is required for ESM unit testing of dashboard-core.js"
    return node


def _build_padded_benign_pdf(target_bytes: int = TARGET_PDF_BYTES) -> bytes:
    raw = BENIGN_FIXTURE.read_bytes()
    assert raw.startswith(b"%PDF-"), "Fixture must be a valid PDF"
    pad_needed = target_bytes - len(raw)
    assert pad_needed > 16, f"Fixture already larger than {target_bytes} bytes"
    comment_line = b"% " + (b"0" * 97) + b"\n"
    prefix = b"\n"
    remaining = pad_needed - len(prefix)
    full_lines, tail = divmod(remaining, len(comment_line))
    parts = [raw, prefix, comment_line * full_lines]
    if tail == 1:
        parts.append(b"\n")
    elif tail == 2:
        parts.append(b"%\n")
    elif tail > 2:
        parts.append(b"%" + (b"0" * (tail - 2)) + b"\n")
    padded = b"".join(parts)
    assert len(padded) == target_bytes
    return padded


def _extract_tag_by_id(html: str, element_id: str) -> str:
    match = re.search(rf'<[a-zA-Z0-9]+\b[^>]*\bid="{re.escape(element_id)}"[^>]*>', html)
    assert match is not None, f"Element #{element_id} not found in index.html"
    return match.group(0)


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _load_real_web_app_module():
    try:
        return importlib.import_module("malpdf.web.app")
    except FileNotFoundError:
        if str(REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(REPO_ROOT))
        return importlib.import_module("production.web_service")


@contextmanager
def _serve_real_malpdf_app(
    tmp_path: Path,
    *,
    pdf_bytes: bytes | None = None,
    inject_init_script: str | None = None,
    host_page: str | None = None,
) -> Iterator[str]:
    """Serve the real malpdf.web.app (or ONNX production.web_service fallback) on an ephemeral localhost port."""
    web_app_module = _load_real_web_app_module()
    original_quarantine_root = web_app_module.session_registry.quarantine_root
    web_app_module.session_registry.quarantine_root = tmp_path / "quarantine"

    use_uvicorn = HAS_UVICORN and inject_init_script is None and host_page is None
    try:
        if use_uvicorn:
            import uvicorn

            port = _find_free_port()
            config = uvicorn.Config(web_app_module.app, host="127.0.0.1", port=port, log_level="error")
            server = uvicorn.Server(config)
            server.install_signal_handlers = lambda: None
            thread = threading.Thread(target=server.run, daemon=True)
            thread.start()
            origin = f"http://127.0.0.1:{port}"
            deadline = time.monotonic() + 20.0
            while time.monotonic() < deadline:
                if server.started:
                    break
                if not thread.is_alive():
                    raise RuntimeError("Real malpdf.web.app uvicorn server thread exited prematurely")
                time.sleep(0.05)
            else:
                server.should_exit = True
                thread.join(timeout=5.0)
                raise RuntimeError("Timed out waiting for real malpdf.web.app uvicorn server")
            try:
                yield origin
            finally:
                server.should_exit = True
                thread.join(timeout=10.0)
            return

        from fastapi.testclient import TestClient

        client_lock = threading.Lock()
        with TestClient(web_app_module.app) as client:

            class BridgeHandler(BaseHTTPRequestHandler):
                def log_message(self, format: str, *args: object) -> None:
                    return

                def _forward(self, method: str) -> None:
                    if method == "GET" and self.path == "/favicon.ico":
                        self.send_response(204)
                        self.end_headers()
                        return
                    if method == "GET" and self.path == "/__test_fixture.pdf" and pdf_bytes is not None:
                        self.send_response(200)
                        self.send_header("Content-Type", "application/pdf")
                        self.send_header("Content-Length", str(len(pdf_bytes)))
                        self.end_headers()
                        self.wfile.write(pdf_bytes)
                        return
                    if method == "GET" and self.path == "/host" and host_page is not None:
                        raw = host_page.encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "text/html; charset=utf-8")
                        self.send_header("Content-Length", str(len(raw)))
                        self.end_headers()
                        self.wfile.write(raw)
                        return

                    content_len = int(self.headers.get("Content-Length") or "0")
                    body = self.rfile.read(content_len) if content_len > 0 else b""
                    req_headers = {
                        k: v
                        for k, v in self.headers.items()
                        if k.lower() not in {"host", "content-length", "connection"}
                    }
                    with client_lock:
                        resp = client.request(method, self.path, content=body, headers=req_headers)

                    payload = resp.content
                    if method == "GET" and self.path.split("?", 1)[0] in {"/", "/ui"} and inject_init_script:
                        csp = resp.headers.get("content-security-policy", "")
                        nonce_match = re.search(r"'nonce-([^']+)'", csp)
                        nonce = nonce_match.group(1) if nonce_match else ""
                        nonce_attr = f' nonce="{nonce}"' if nonce else ""
                        text = payload.decode("utf-8")
                        text = text.replace("<head>", f"<head><script{nonce_attr}>{inject_init_script}</script>", 1)
                        payload = text.encode("utf-8")

                    self.send_response(resp.status_code)
                    for key, value in resp.headers.multi_items():
                        if key.lower() in {"content-length", "transfer-encoding", "content-encoding", "connection"}:
                            continue
                        self.send_header(key, value)
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)

                def do_GET(self) -> None:
                    self._forward("GET")

                def do_POST(self) -> None:
                    self._forward("POST")

                def do_DELETE(self) -> None:
                    self._forward("DELETE")

            httpd = ThreadingHTTPServer(("127.0.0.1", 0), BridgeHandler)
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            try:
                yield f"http://127.0.0.1:{httpd.server_address[1]}"
            finally:
                httpd.shutdown()
                httpd.server_close()
    finally:
        web_app_module.session_registry.quarantine_root = original_quarantine_root


def _assert_layout_metrics(label: str, width: int, metrics: dict) -> None:
    assert metrics["innerWidth"] == width, f"{label}: unexpected viewport width {metrics}"
    assert metrics["overlayHidden"] is False, f"{label}: #scanning-overlay must be visible"
    assert metrics["scrollWidth"] <= metrics["innerWidth"], (
        f"{label}: horizontal page overflow {metrics['scrollWidth']} > {metrics['innerWidth']}"
    )
    dz = metrics["dropzoneRect"]
    ov = metrics["overlayRect"]
    sub = metrics["subtextRect"]
    step1 = metrics["step1Rect"]

    assert ov["width"] > 0 and ov["height"] > 0, f"{label}: #scanning-overlay collapsed: {ov}"
    assert ov["left"] >= dz["left"] - 1 and ov["right"] <= dz["right"] + 1, (
        f"{label}: #scanning-overlay exceeds #dropzone horizontally: overlay={ov}, dropzone={dz}"
    )
    assert ov["top"] >= dz["top"] - 1 and ov["bottom"] <= dz["bottom"] + 1, (
        f"{label}: #scanning-overlay exceeds #dropzone vertically: overlay={ov}, dropzone={dz}"
    )
    assert sub["width"] > 0 and sub["height"] > 0, f"{label}: #scan-spinner-subtext not visible: {sub}"
    assert sub["right"] <= dz["right"] + 1, f"{label}: #scan-spinner-subtext clipped past #dropzone: {sub} vs {dz}"
    assert metrics["subtextScrollWidth"] <= metrics["subtextClientWidth"] + 1, (
        f"{label}: #scan-spinner-subtext truncated horizontally: "
        f"scrollWidth={metrics['subtextScrollWidth']} > clientWidth={metrics['subtextClientWidth']}"
    )
    assert step1["width"] > 0 and step1["height"] > 0, f"{label}: #scan-step-1 not visible: {step1}"
    assert step1["right"] <= dz["right"] + 1, f"{label}: #scan-step-1 clipped past #dropzone: {step1} vs {dz}"


def _assert_e2e_results(res: dict) -> None:
    assert res["cspViolations"] == [], f"CSP violations detected: {res['cspViolations']}"
    assert res["runtimeErrors"] == [], f"Runtime errors detected: {res['runtimeErrors']}"
    assert res["consoleErrors"] == [], f"Console errors detected: {res['consoleErrors']}"
    assert res["uploadedFileSize"] == TARGET_PDF_BYTES
    assert res["storageAtUploadStart"] == [], f"Unexpected localStorage writes: {res['storageAtUploadStart']}"

    # Scenario A: 18.35 KB/s at 61% (~14s left) with +208 B multipart framing
    vi_18 = res["vi18"]
    assert vi_18["lang"] == "vi"
    assert vi_18["fileSize"] == "651.8 KB"
    assert vi_18["pct"] == "61%"
    assert "/ 651.8 KB" in vi_18["subtext"], vi_18
    assert "652.0 KB" not in vi_18["subtext"], vi_18
    assert "18.4 KB/s" in vi_18["subtext"], vi_18
    assert "còn ~14s" in vi_18["subtext"], vi_18
    assert "0.0 MiB/s" not in vi_18["subtext"], vi_18
    assert "MiB/s" not in vi_18["subtext"], vi_18
    assert vi_18["subtext"] == "Đã gửi 397.6 KB / 651.8 KB • 18.4 KB/s • còn ~14s"
    assert vi_18["localStorageKeys"] == []

    track = vi_18["track"]
    assert track is not None
    assert track["role"] == "progressbar"
    assert track["ariaValuemin"] == "0"
    assert track["ariaValuemax"] == "100"
    assert track["ariaValuenow"] == "61"
    assert track["ariaLabelledby"] == "scan-spinner-text"
    assert track["hasTabindex"] is False
    assert track["isFocused"] is False

    # Mid-upload language toggle VI -> EN -> VI
    en_18 = res["en18"]
    assert en_18["lang"] == "en"
    assert en_18["subtext"].startswith("Sent "), en_18
    assert "/ 651.8 KB" in en_18["subtext"], en_18
    assert "652.0 KB" not in en_18["subtext"], en_18
    assert "18.4 KB/s" in en_18["subtext"], en_18
    assert "~14s left" in en_18["subtext"], en_18
    assert "MiB/s" not in en_18["subtext"], en_18
    assert en_18["subtext"] == "Sent 397.6 KB / 651.8 KB • 18.4 KB/s • ~14s left"

    back_vi_18 = res["backVi18"]
    assert back_vi_18["lang"] == "vi"
    assert back_vi_18["subtext"] == "Đã gửi 397.6 KB / 651.8 KB • 18.4 KB/s • còn ~14s"
    assert back_vi_18["localStorageKeys"] == []

    # Scenario B: 5.0 KB/s (< 10.24 KB/s slow-3G link)
    vi_5 = res["vi5"]
    assert vi_5["lang"] == "vi"
    assert vi_5["fileSize"] == "651.8 KB"
    assert vi_5["pct"] == "25%"
    assert vi_5["track"]["ariaValuenow"] == "25"
    assert "/ 651.8 KB" in vi_5["subtext"], vi_5
    assert "652.0 KB" not in vi_5["subtext"], vi_5
    assert "5.0 KB/s" in vi_5["subtext"], vi_5
    assert "còn ~" in vi_5["subtext"], vi_5
    assert "còn ~1p 38s" in vi_5["subtext"], vi_5
    assert "0.0 MiB/s" not in vi_5["subtext"], vi_5
    assert "MiB/s" not in vi_5["subtext"], vi_5

    # Layout geometry across mobile (390), lg (1024), and xl (1440)
    for key, width in (("390x844", 390), ("1024x768", 1024), ("1440x900", 1440)):
        _assert_layout_metrics(key, width, res["viewports"][key])

    # Transition to scan phase + real server completion
    assert res["scanPhaseAriaValuenow"] == "100"
    assert res["resultsVisible"] is True
    assert res["cardSizeText"] == "651.8 KB"


def test_upload_progress_static_contract_and_node_esm_formatters() -> None:
    """Test 1: Always runs in .venv-windows-dev & .venv — static contract + Node ESM unit tests."""
    app_js = (STATIC_DIR / "dashboard-app.js").read_text(encoding="utf-8")
    core_js = (STATIC_DIR / "dashboard-core.js").read_text(encoding="utf-8")
    template = TEMPLATE_PATH.read_text(encoding="utf-8")

    # Zero legacy MiB/s formatting or 0.01 MiB/s ETA cutoff cliff
    assert "MiB/s" not in app_js
    assert "mbps > 0.01" not in app_js
    assert "formatTransferRate" in app_js
    assert "formatEtaDuration" in app_js
    assert "formatBytesVi" in app_js
    assert "scan-progress-track" in app_js
    assert "aria-valuenow" in app_js
    assert re.search(r"(?:progressTrack|scan-progress-track)[^;\n]*\.focus\(", app_js) is None

    for fn_name in ("formatBytesVi", "formatTransferRate", "formatEtaDuration"):
        assert f"export function {fn_name}" in core_js

    # Template layout + ARIA progressbar invariants
    assert re.search(r"\bon(?:click|change|keydown|keyup|input|submit|focus|blur)\s*=", template) is None

    overlay_tag = _extract_tag_by_id(template, "scanning-overlay")
    assert "xl:flex-row" in overlay_tag
    assert "md:flex-row" not in overlay_tag

    subtext_tag = _extract_tag_by_id(template, "scan-spinner-subtext")
    subtext_classes = re.search(r'class="([^"]+)"', subtext_tag)
    assert subtext_classes is not None and "num" in subtext_classes.group(1).split()

    track_tag = _extract_tag_by_id(template, "scan-progress-track")
    assert 'role="progressbar"' in track_tag
    assert 'aria-valuemin="0"' in track_tag
    assert 'aria-valuemax="100"' in track_tag
    assert 'aria-valuenow="0"' in track_tag
    assert 'aria-labelledby="scan-spinner-text"' in track_tag
    assert "tabindex" not in track_tag.lower()

    step_box_match = re.search(
        r'<div\b[^>]*\bclass="([^"]*xl:min-w-\[300px\][^"]*)"[^>]*>\s*<div\b[^>]*\bid="scan-step-1"',
        template,
    )
    assert step_box_match is not None, "Step container around #scan-step-1 must use xl:min-w-[300px]"

    # Node ESM boundary unit test on dashboard-core.js
    node_script = f"""
import assert from "node:assert/strict";
import {{ pathToFileURL }} from "node:url";

const core = await import(pathToFileURL({json.dumps(str(STATIC_DIR / "dashboard-core.js"))}).href);
const {{ appState, formatBytesVi, formatTransferRate, formatEtaDuration }} = core;

const KB = 1024;
const MB = 1024 * 1024;
const GB = 1024 * 1024 * 1024;

// formatBytesVi boundary matrix
assert.equal(formatBytesVi(0), "0 B");
assert.equal(formatBytesVi(NaN), "0 B");
assert.equal(formatBytesVi(-5), "0 B");
assert.equal(formatBytesVi(Infinity), "0 B");
assert.equal(formatBytesVi(-Infinity), "0 B");
assert.equal(formatBytesVi(0.2), "0 B");
assert.equal(formatBytesVi(1), "1 B");
assert.equal(formatBytesVi(512), "512 B");
assert.equal(formatBytesVi(1023), "1023 B");
assert.equal(formatBytesVi(1024), "1.0 KB");
assert.equal(formatBytesVi(667443), "651.8 KB");
assert.equal(formatBytesVi(667651), "652.0 KB");
assert.equal(formatBytesVi(18.35 * KB), "18.4 KB");
assert.equal(formatBytesVi(5 * KB), "5.0 KB");
assert.equal(formatBytesVi(1023.94 * KB), "1023.9 KB");
assert.equal(formatBytesVi(1023.96 * KB), "1.0 MB");
assert.equal(formatBytesVi(1023.99 * KB), "1.0 MB");
assert.equal(formatBytesVi(2.5 * MB), "2.5 MB");
assert.equal(formatBytesVi(1023.94 * MB), "1023.9 MB");
assert.equal(formatBytesVi(1023.96 * MB), "1.00 GB");
assert.equal(formatBytesVi(1.5 * GB), "1.50 GB");

// formatTransferRate boundary matrix
assert.equal(formatTransferRate(0), "");
assert.equal(formatTransferRate(NaN), "");
assert.equal(formatTransferRate(-5), "");
assert.equal(formatTransferRate(Infinity), "");
assert.equal(formatTransferRate(-Infinity), "");
assert.equal(formatTransferRate(0.2), "1 B/s");
assert.equal(formatTransferRate(1), "1 B/s");
assert.equal(formatTransferRate(512), "512 B/s");
assert.equal(formatTransferRate(1024), "1.0 KB/s");
assert.equal(formatTransferRate(18.35 * KB), "18.4 KB/s");
assert.equal(formatTransferRate(5 * KB), "5.0 KB/s");
assert.equal(formatTransferRate(1023.94 * KB), "1023.9 KB/s");
assert.equal(formatTransferRate(1023.96 * KB), "1.0 MB/s");
assert.equal(formatTransferRate(1023.99 * KB), "1.0 MB/s");
assert.equal(formatTransferRate(2.5 * MB), "2.5 MB/s");
assert.equal(formatTransferRate(1023.94 * MB), "1023.9 MB/s");
assert.equal(formatTransferRate(1023.96 * MB), "1.00 GB/s");
assert.equal(formatTransferRate(1.5 * GB), "1.50 GB/s");

// formatEtaDuration boundary matrix (VI & EN + default appState.lang)
for (const invalid of [0.4, 0, -5, NaN, Infinity, 90000]) {{
  assert.equal(formatEtaDuration(invalid, "vi"), "");
  assert.equal(formatEtaDuration(invalid, "en"), "");
}}
assert.equal(formatEtaDuration(1, "vi"), "còn ~1s");
assert.equal(formatEtaDuration(1, "en"), "~1s left");
assert.equal(formatEtaDuration(13.2, "vi"), "còn ~14s");
assert.equal(formatEtaDuration(13.2, "en"), "~14s left");
assert.equal(formatEtaDuration(14, "vi"), "còn ~14s");
assert.equal(formatEtaDuration(14, "en"), "~14s left");
assert.equal(formatEtaDuration(59, "vi"), "còn ~59s");
assert.equal(formatEtaDuration(59, "en"), "~59s left");
assert.equal(formatEtaDuration(60, "vi"), "còn ~1p");
assert.equal(formatEtaDuration(60, "en"), "~1m left");
assert.equal(formatEtaDuration(75, "vi"), "còn ~1p 15s");
assert.equal(formatEtaDuration(75, "en"), "~1m 15s left");
assert.equal(formatEtaDuration(120, "vi"), "còn ~2p");
assert.equal(formatEtaDuration(120, "en"), "~2m left");
assert.equal(formatEtaDuration(3600, "vi"), "còn ~1g");
assert.equal(formatEtaDuration(3600, "en"), "~1h left");
assert.equal(formatEtaDuration(3660, "vi"), "còn ~1g 1p");
assert.equal(formatEtaDuration(3660, "en"), "~1h 1m left");
assert.equal(formatEtaDuration(86400, "vi"), "còn ~24g");
assert.equal(formatEtaDuration(86400, "en"), "~24h left");

appState.lang = "vi";
assert.equal(formatEtaDuration(14), "còn ~14s");
appState.lang = "en";
assert.equal(formatEtaDuration(14), "~14s left");
appState.lang = "vi";

console.log(JSON.stringify({{ ok: true }}));
"""
    proc = subprocess.run(
        [_find_node(), "--no-warnings", "--input-type=module"],
        input=node_script,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=20,
        check=False,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
    )
    assert proc.returncode == 0, f"Node ESM formatter test failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert json.loads(proc.stdout.strip()) == {"ok": True}


def test_live_slow_upload_progress_kbs_i18n_a11y_and_viewports(tmp_path: Path) -> None:
    """Test 2: Live browser E2E against real malpdf.web.app server at 18.35 KB/s & 5.0 KB/s across 3 viewports."""
    chrome_exe = _find_chrome()
    if not HAS_PLAYWRIGHT and chrome_exe is None:
        pytest.skip("Neither Playwright nor Chrome/Chromium is available")

    pdf_bytes = _build_padded_benign_pdf(TARGET_PDF_BYTES)
    pdf_path = tmp_path / "slow_upload_651kb.pdf"
    pdf_path.write_bytes(pdf_bytes)

    if HAS_PLAYWRIGHT:
        from playwright.sync_api import sync_playwright

        with _serve_real_malpdf_app(tmp_path) as origin:
            page_errors: list[str] = []
            console_errors: list[str] = []
            with sync_playwright() as p:
                launch_kwargs: dict[str, object] = {
                    "headless": True,
                    "args": ["--force-prefers-reduced-motion"],
                }
                if chrome_exe is not None:
                    launch_kwargs["executable_path"] = chrome_exe
                browser = p.chromium.launch(**launch_kwargs)
                try:
                    context = browser.new_context(viewport={"width": 1440, "height": 900})
                    page = context.new_page()
                    page.route("**/favicon.ico", lambda route: route.fulfill(status=204, body=b""))
                    page.on("pageerror", lambda err: page_errors.append(str(err)))
                    page.on(
                        "console",
                        lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
                    )
                    page.add_init_script(_XHR_CONTROLLER_INIT_SCRIPT)
                    page.goto(f"{origin}/ui", wait_until="domcontentloaded")
                    page.wait_for_function("() => Boolean(window.__malpdfDebug)", timeout=15000)

                    page.locator("#file-input").set_input_files(str(pdf_path))
                    page.wait_for_function("() => window.__malpdfUploadCtrl?.hasActive() === true", timeout=10000)
                    uploaded_file_size = page.evaluate("() => window.__malpdfUploadCtrl.fileSize()")
                    storage_at_upload_start = page.evaluate("() => Object.keys(localStorage)")

                    # Scenario A: 18.35 KB/s at 61% (~14s left) with +208 B multipart framing
                    page.evaluate(
                        "([loaded, total, bps]) => window.__malpdfUploadCtrl.emitProgress(loaded, total, bps)",
                        [407267, MULTIPART_TOTAL_BYTES, 18.35 * 1024],
                    )
                    vi_18 = page.evaluate(_READ_OVERLAY_SNAPSHOT_JS)

                    # Measure geometry across mobile (390), lg (1024), and xl (1440)
                    viewports: dict[str, dict] = {}
                    for vp_key, width, height in (
                        ("390x844", 390, 844),
                        ("1024x768", 1024, 768),
                        ("1440x900", 1440, 900),
                    ):
                        page.set_viewport_size({"width": width, "height": height})
                        page.evaluate("() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))")
                        viewports[vp_key] = page.evaluate(_MEASURE_LAYOUT_JS)

                    # Mid-upload language toggle VI -> EN -> VI
                    page.locator("#btn-lang-toggle").click()
                    page.wait_for_function("() => document.documentElement.lang === 'en'", timeout=5000)
                    en_18 = page.evaluate(_READ_OVERLAY_SNAPSHOT_JS)

                    page.locator("#btn-lang-toggle").click()
                    page.wait_for_function("() => document.documentElement.lang === 'vi'", timeout=5000)
                    back_vi_18 = page.evaluate(_READ_OVERLAY_SNAPSHOT_JS)

                    # Scenario B: 5.0 KB/s slow-3G link (< 10.24 KB/s)
                    page.evaluate(
                        "([loaded, total, bps]) => window.__malpdfUploadCtrl.emitProgress(loaded, total, bps)",
                        [166913, MULTIPART_TOTAL_BYTES, 5.0 * 1024],
                    )
                    vi_5 = page.evaluate(_READ_OVERLAY_SNAPSHOT_JS)

                    # Transition to scan phase and complete against real /api/scan
                    page.evaluate("() => window.__malpdfUploadCtrl.emitUploadDone()")
                    scan_phase_valuenow = page.evaluate(
                        "() => document.getElementById('scan-progress-track')?.getAttribute('aria-valuenow') ?? null"
                    )
                    page.evaluate("() => window.__malpdfUploadCtrl.completeWithRealServer()")
                    page.locator("#results-panel").wait_for(state="visible", timeout=20000)
                    card_size_text = page.locator("#card-size").text_content() or ""
                    csp_violations = page.evaluate("() => window.__cspViolations || []")
                    runtime_errors = page.evaluate("() => window.__runtimeErrors || []")
                finally:
                    browser.close()

            _assert_e2e_results(
                {
                    "cspViolations": csp_violations,
                    "runtimeErrors": [*runtime_errors, *page_errors],
                    "consoleErrors": console_errors,
                    "uploadedFileSize": uploaded_file_size,
                    "storageAtUploadStart": storage_at_upload_start,
                    "vi18": vi_18,
                    "en18": en_18,
                    "backVi18": back_vi_18,
                    "vi5": vi_5,
                    "viewports": viewports,
                    "scanPhaseAriaValuenow": scan_phase_valuenow,
                    "resultsVisible": True,
                    "cardSizeText": card_size_text.strip(),
                }
            )
        return

    # Headless Chrome fallback (used in .venv-windows-dev when Python playwright is absent)
    host_page = f"""<!doctype html>
<html>
<head><meta charset="utf-8"><style>html,body{{margin:0;padding:0;}}</style></head>
<body>
<iframe id="vp-frame" src="/ui" style="width:1440px;height:900px;border:0;display:block;"></iframe>
<script>
const outer = document.documentElement;
const frame = document.getElementById("vp-frame");
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const waitFor = async (predicate, maxTicks = 400) => {{
  for (let i = 0; i < maxTicks; i++) {{
    if (predicate()) return true;
    await sleep(25);
  }}
  return Boolean(predicate());
}};

frame.addEventListener("load", async () => {{
  try {{
    const win = frame.contentWindow;
    const doc = frame.contentDocument;
    const consoleErrors = [];
    const origConsoleError = win.console.error.bind(win.console);
    win.console.error = (...args) => {{
      consoleErrors.push(args.map((a) => String(a)).join(" "));
      origConsoleError(...args);
    }};

    await waitFor(() => Boolean(win.__malpdfDebug && win.__malpdfUploadCtrl));

    const resp = await win.fetch("/__test_fixture.pdf");
    const buf = await resp.arrayBuffer();
    const dt = new win.DataTransfer();
    dt.items.add(new win.File([buf], "slow_upload_651kb.pdf", {{ type: "application/pdf" }}));
    const fileInput = doc.getElementById("file-input");
    fileInput.files = dt.files;
    fileInput.dispatchEvent(new win.Event("change", {{ bubbles: true }}));

    await waitFor(() => win.__malpdfUploadCtrl.hasActive());
    const uploadedFileSize = win.__malpdfUploadCtrl.fileSize();
    const storageAtUploadStart = Object.keys(win.localStorage);

    const readSnapshot = () => {{
      const track = doc.getElementById("scan-progress-track");
      return {{
        lang: doc.documentElement.lang,
        fileSize: doc.getElementById("scan-file-size")?.textContent?.trim() ?? "",
        pct: doc.getElementById("scan-progress-pct")?.textContent?.trim() ?? "",
        subtext: doc.getElementById("scan-spinner-subtext")?.textContent?.trim() ?? "",
        step1Label: doc.getElementById("scan-step-1-label")?.textContent?.trim() ?? "",
        localStorageKeys: Object.keys(win.localStorage),
        track: track
          ? {{
              role: track.getAttribute("role"),
              ariaValuemin: track.getAttribute("aria-valuemin"),
              ariaValuemax: track.getAttribute("aria-valuemax"),
              ariaValuenow: track.getAttribute("aria-valuenow"),
              ariaLabelledby: track.getAttribute("aria-labelledby"),
              hasTabindex: track.hasAttribute("tabindex"),
              isFocused: doc.activeElement === track,
            }}
          : null,
      }};
    }};

    const measureLayout = () => {{
      const docEl = doc.documentElement;
      const dropzone = doc.getElementById("dropzone");
      const overlay = doc.getElementById("scanning-overlay");
      const subtext = doc.getElementById("scan-spinner-subtext");
      const step1 = doc.getElementById("scan-step-1");
      const dzRect = dropzone.getBoundingClientRect();
      const ovRect = overlay.getBoundingClientRect();
      const subRect = subtext.getBoundingClientRect();
      const step1Rect = step1.getBoundingClientRect();
      return {{
        innerWidth: win.innerWidth,
        innerHeight: win.innerHeight,
        scrollWidth: docEl.scrollWidth,
        overlayHidden: overlay.classList.contains("hidden"),
        overlayFlexDirection: win.getComputedStyle(overlay).flexDirection,
        dropzoneRect: {{ left: dzRect.left, right: dzRect.right, top: dzRect.top, bottom: dzRect.bottom, width: dzRect.width, height: dzRect.height }},
        overlayRect: {{ left: ovRect.left, right: ovRect.right, top: ovRect.top, bottom: ovRect.bottom, width: ovRect.width, height: ovRect.height }},
        subtextRect: {{ left: subRect.left, right: subRect.right, top: subRect.top, bottom: subRect.bottom, width: subRect.width, height: subRect.height }},
        subtextScrollWidth: subtext.scrollWidth,
        subtextClientWidth: subtext.clientWidth,
        step1Rect: {{ left: step1Rect.left, right: step1Rect.right, top: step1Rect.top, bottom: step1Rect.bottom, width: step1Rect.width, height: step1Rect.height }},
      }};
    }};

    win.__malpdfUploadCtrl.emitProgress(407267, {MULTIPART_TOTAL_BYTES}, 18.35 * 1024);
    const vi18 = readSnapshot();

    const viewports = {{}};
    for (const [key, w, h] of [["390x844", 390, 844], ["1024x768", 1024, 768], ["1440x900", 1440, 900]]) {{
      frame.style.width = w + "px";
      frame.style.height = h + "px";
      await sleep(60);
      viewports[key] = measureLayout();
    }}

    doc.getElementById("btn-lang-toggle").click();
    await waitFor(() => doc.documentElement.lang === "en");
    const en18 = readSnapshot();

    doc.getElementById("btn-lang-toggle").click();
    await waitFor(() => doc.documentElement.lang === "vi");
    const backVi18 = readSnapshot();

    win.__malpdfUploadCtrl.emitProgress(166913, {MULTIPART_TOTAL_BYTES}, 5.0 * 1024);
    const vi5 = readSnapshot();

    win.__malpdfUploadCtrl.emitUploadDone();
    const scanPhaseAriaValuenow = doc.getElementById("scan-progress-track")?.getAttribute("aria-valuenow") ?? null;
    await win.__malpdfUploadCtrl.completeWithRealServer();
    await waitFor(() => !doc.getElementById("results-panel").classList.contains("hidden"), 400);
    const resultsVisible = !doc.getElementById("results-panel").classList.contains("hidden");
    const cardSizeText = doc.getElementById("card-size")?.textContent?.trim() ?? "";

    outer.dataset.uploadResult = JSON.stringify({{
      cspViolations: win.__cspViolations || [],
      runtimeErrors: win.__runtimeErrors || [],
      consoleErrors,
      uploadedFileSize,
      storageAtUploadStart,
      vi18,
      en18,
      backVi18,
      vi5,
      viewports,
      scanPhaseAriaValuenow,
      resultsVisible,
      cardSizeText,
    }});
  }} catch (err) {{
    outer.dataset.runtimeError = String(err?.stack || err);
  }}
}});
</script>
</body>
</html>"""

    with _serve_real_malpdf_app(
        tmp_path,
        pdf_bytes=pdf_bytes,
        inject_init_script=_XHR_CONTROLLER_INIT_SCRIPT,
        host_page=host_page,
    ) as origin:
        attrs = _browser_attributes(
            tmp_path,
            url=f"{origin}/host",
            extra_args=["--window-size=1500,1000", "--force-prefers-reduced-motion"],
            virtual_time_budget=25000,
            profile_name="upload-progress-e2e",
        )

    assert "data-runtime-error" not in attrs, attrs.get("data-runtime-error")
    assert "data-upload-result" in attrs, f"Probe did not complete; attrs={list(attrs)}"
    _assert_e2e_results(json.loads(attrs["data-upload-result"]))
