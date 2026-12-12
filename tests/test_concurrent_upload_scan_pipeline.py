"""Tests for zero-spool streaming upload ingestion and concurrent pipelined upload + scan."""

from __future__ import annotations

import asyncio
import gzip
from hashlib import sha256
import importlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import threading
import time
from typing import Any

from fastapi.testclient import TestClient
import httpx
import pytest
from tests.test_web_notifications import _browser_attributes
from tests.test_web_upload_progress import _serve_real_malpdf_app

from malpdf.cdr.fixtures import load_real_benign_bytes, load_real_threat_bytes
from malpdf.web.app import app

HAS_PLAYWRIGHT = importlib.util.find_spec("playwright") is not None


def _find_chrome() -> str | None:
    candidates = [
        os.environ.get("MALPDF_TEST_BROWSER"),
        shutil.which("google-chrome"),
        shutil.which("chromium"),
        shutil.which("chromium-browser"),
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    ]
    return next((str(path) for path in candidates if path and Path(path).is_file()), None)


def _build_multipart_part(boundary: bytes, field_name: str, filename: str, payload: bytes) -> bytes:
    return (
        b"--"
        + boundary
        + b"\r\n"
        + f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'.encode()
        + b"Content-Type: application/pdf\r\n\r\n"
        + payload
        + b"\r\n"
    )


def test_streaming_scan_upload_zero_spool_and_validation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = importlib.import_module("malpdf.web.app")
    monkeypatch.setattr(module.session_registry, "quarantine_root", tmp_path / "quarantine")
    client = TestClient(app)

    raw_benign = load_real_benign_bytes()
    expected_sha = sha256(raw_benign).hexdigest()

    # 1. Multipart uncompressed streaming upload with Unicode filename
    r1 = client.post(
        "/api/scan",
        files={"file": ("Bản báo cáo.pdf", raw_benign, "application/pdf")},
    )
    assert r1.status_code == 200, r1.text
    d1 = r1.json()
    assert d1["sha256"] == expected_sha
    assert d1["file_size_bytes"] == len(raw_benign)
    assert d1["file_name"] == "Bản báo cáo.pdf"
    assert d1["verdict"] == "BENIGN"

    # 2. Multipart gzip streaming upload (decompressed + hashed incrementally in flight)
    r2 = client.post(
        "/api/scan",
        headers={"X-MalPDF-Upload-Encoding": "gzip"},
        files={"file": ("streamed_gz.pdf", gzip.compress(raw_benign), "application/pdf")},
    )
    assert r2.status_code == 200, r2.text
    d2 = r2.json()
    assert d2["sha256"] == expected_sha
    assert d2["file_size_bytes"] == len(raw_benign)

    # 3. Raw application/pdf streaming upload with X-MalPDF-Filename header
    r3 = client.post(
        "/api/scan",
        headers={"Content-Type": "application/pdf", "X-MalPDF-Filename": "raw_stream.pdf"},
        content=raw_benign,
    )
    assert r3.status_code == 200, r3.text
    d3 = r3.json()
    assert d3["sha256"] == expected_sha
    assert d3["file_name"] == "raw_stream.pdf"

    # 4. Validation error paths create zero jobs in a fresh session
    client.cookies.clear()
    bad_enc = client.post(
        "/api/scan",
        headers={"X-MalPDF-Upload-Encoding": "br"},
        files={"file": ("a.pdf", raw_benign, "application/pdf")},
    )
    assert bad_enc.status_code == 415
    assert bad_enc.json()["detail"] == "unsupported_scan_upload_encoding"

    bad_hdr = client.post(
        "/api/scan",
        files={"file": ("not_pdf.pdf", b"plain text without pdf magic" * 60, "application/pdf")},
    )
    assert bad_hdr.status_code == 415
    assert bad_hdr.json()["detail"] == "not_a_pdf_missing_header"

    bad_gz = client.post(
        "/api/scan",
        headers={"X-MalPDF-Upload-Encoding": "gzip"},
        files={"file": ("broken.pdf", gzip.compress(raw_benign)[:-2], "application/pdf")},
    )
    assert bad_gz.status_code == 400
    assert bad_gz.json()["detail"] == "invalid_scan_upload_gzip"

    monkeypatch.setattr(module, "MAX_UPLOAD_BYTES", len(raw_benign) - 10)
    oversized = client.post(
        "/api/scan",
        files={"file": ("too_big.pdf", raw_benign, "application/pdf")},
    )
    assert oversized.status_code == 413
    assert oversized.json()["detail"] == "size_limit_exceeded"
    assert client.get("/api/scans").json() == []


def test_streaming_batch_scan_overlaps_upload_and_scanning(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = importlib.import_module("malpdf.web.app")
    monkeypatch.setattr(module.session_registry, "quarantine_root", tmp_path / "quarantine")

    benign = load_real_benign_bytes()
    threat = load_real_threat_bytes()
    orig_scan_bytes = module.scanner.scan_bytes

    lock = threading.Lock()
    in_flight = 0
    max_in_flight = 0
    finished_ts: dict[str, float] = {}

    def _instrumented_scan(data: bytes, file_name: str = "sample.pdf", explain: bool = True, **kwargs: Any):
        nonlocal in_flight, max_in_flight
        with lock:
            in_flight += 1
            max_in_flight = max(max_in_flight, in_flight)
        try:
            # Simulate network/Tier-2 I/O wait (releases GIL) to test true overlap
            time.sleep(0.35)
            res = orig_scan_bytes(data, file_name, explain, **kwargs)
            with lock:
                finished_ts[file_name] = time.monotonic()
            return res
        finally:
            with lock:
                in_flight -= 1

    monkeypatch.setattr(module.scanner, "scan_bytes", _instrumented_scan)

    async def _run_async_checks() -> None:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as aclient:
            # Subtest A: Stream 2-part batch where Part 2 pauses 0.45s mid-upload.
            # Part 1 MUST finish scanning BEFORE Part 2 finishes uploading!
            boundary = b"----MalPDFStreamBoundary001"
            p1 = _build_multipart_part(boundary, "files", "first_part.pdf", benign)
            p2 = _build_multipart_part(boundary, "files", "second_part.pdf", threat)
            closing = b"--" + boundary + b"--\r\n"
            part2_upload_done_ts = 0.0

            async def _slow_stream():
                nonlocal part2_upload_done_ts
                # Deliver Part 1 completely + start of Part 2 boundary so MultipartParser fires on_part_end(Part 1)
                yield p1 + p2[:96]
                # Keep Part 2 uploading slowly while Part 1 scans concurrently on the server
                await asyncio.sleep(0.80)
                yield p2[96:] + closing
                part2_upload_done_ts = time.monotonic()

            resp_a = await aclient.post(
                "/api/scan/batch",
                headers={"Content-Type": f"multipart/form-data; boundary={boundary.decode()}"},
                content=_slow_stream(),
            )
            assert resp_a.status_code == 200, resp_a.text
            items_a = resp_a.json()
            assert [it["file_name"] for it in items_a] == ["first_part.pdf", "second_part.pdf"]
            assert [it["verdict"] for it in items_a] == ["BENIGN", "MALICIOUS"]
            assert "first_part.pdf" in finished_ts
            assert finished_ts["first_part.pdf"] < part2_upload_done_ts, (
                f"Expected Part 1 to finish scanning ({finished_ts['first_part.pdf']:.3f}) "
                f"BEFORE Part 2 finished uploading ({part2_upload_done_ts:.3f})"
            )

            # Subtest B: 4 valid PDFs + 1 invalid part run concurrently under Semaphore(4)
            nonlocal max_in_flight
            with lock:
                max_in_flight = 0
            boundary_b = b"----MalPDFStreamBoundary002"
            body_b = b"".join(
                [
                    _build_multipart_part(boundary_b, "files", "b1.pdf", benign),
                    _build_multipart_part(boundary_b, "files", "t1.pdf", threat),
                    _build_multipart_part(boundary_b, "files", "bad.pdf", b"not a pdf"),
                    _build_multipart_part(boundary_b, "files", "b2.pdf", benign),
                    _build_multipart_part(boundary_b, "files", "t2.pdf", threat),
                    b"--" + boundary_b + b"--\r\n",
                ]
            )
            t0 = time.monotonic()
            resp_b = await aclient.post(
                "/api/scan/batch",
                headers={"Content-Type": f"multipart/form-data; boundary={boundary_b.decode()}"},
                content=body_b,
            )
            elapsed_b = time.monotonic() - t0
            assert resp_b.status_code == 200, resp_b.text
            items_b = resp_b.json()
            assert [it["file_name"] for it in items_b] == ["b1.pdf", "t1.pdf", "bad.pdf", "b2.pdf", "t2.pdf"]
            assert items_b[0]["verdict"] == "BENIGN"
            assert items_b[1]["verdict"] == "MALICIOUS"
            assert items_b[2]["status"] == "FAILED"
            assert items_b[3]["verdict"] == "BENIGN"
            assert items_b[4]["verdict"] == "MALICIOUS"
            assert max_in_flight >= 2, f"Expected concurrent server scan overlap, got max_in_flight={max_in_flight}"
            # 4 x (0.35s I/O + ~0.24s scan) sequentially would be ~2.36s; concurrent overlaps I/O and finishes faster
            assert elapsed_b < 1.80, f"Concurrent batch took too long: {elapsed_b:.3f}s"

    asyncio.run(_run_async_checks())


_MULTI_XHR_CONTROLLER_INIT_SCRIPT = r"""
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

  const NativeXHR = window.XMLHttpRequest;
  const activeByName = new Map();
  const events = [];

  class MultiControlledXHR {
    constructor() {
      this._native = new NativeXHR();
      this._intercepted = false;
      this._method = "";
      this._url = "";
      this._headers = [];
      this._body = null;
      this._fileName = "";
      this._aborted = false;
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
      const f = body instanceof FormData ? body.get("file") : null;
      this._fileName = f && typeof f.name === "string" ? f.name : `anon-${activeByName.size + 1}.pdf`;
      this.readyState = 1;
      activeByName.set(this._fileName, this);
      events.push({ type: "send", fileName: this._fileName });
    }

    abort() {
      if (!this._intercepted) {
        this._native.abort();
        return;
      }
      this._aborted = true;
      activeByName.delete(this._fileName);
      events.push({ type: "abort", fileName: this._fileName });
      this.onabort?.();
    }

    emitProgress(loaded, total) {
      this.upload.onprogress?.({ lengthComputable: true, loaded, total });
    }

    emitUploadDone() {
      events.push({ type: "upload_done", fileName: this._fileName });
      this.upload.onload?.();
    }

    async completeWithRealServer() {
      this.emitUploadDone();
      const realXhr = new NativeXHR();
      realXhr.open(this._method, this._url, true);
      for (const [k, v] of this._headers) {
        realXhr.setRequestHeader(k, v);
      }
      await new Promise((resolve) => {
        realXhr.onload = () => {
          if (this._aborted) {
            resolve();
            return;
          }
          this.status = realXhr.status;
          this.responseText = realXhr.responseText;
          this.readyState = realXhr.readyState;
          activeByName.delete(this._fileName);
          events.push({ type: "done", fileName: this._fileName, status: this.status });
          this.onload?.();
          resolve();
        };
        realXhr.onerror = () => {
          activeByName.delete(this._fileName);
          this.onerror?.();
          resolve();
        };
        realXhr.send(this._body);
      });
    }
  }

  window.XMLHttpRequest = MultiControlledXHR;
  window.__malpdfPipelineCtrl = {
    activeNames: () => Array.from(activeByName.keys()),
    events: () => events.slice(),
    emitProgress: (name, loaded, total) => {
      const x = activeByName.get(name);
      if (!x) throw new Error(`No active upload for ${name}`);
      x.emitProgress(loaded, total);
    },
    emitUploadDone: (name) => {
      const x = activeByName.get(name);
      if (!x) throw new Error(`No active upload for ${name}`);
      x.emitUploadDone();
    },
    completeWithRealServer: async (name) => {
      const x = activeByName.get(name);
      if (!x) throw new Error(`No active upload for ${name}`);
      await x.completeWithRealServer();
    },
  };
})();
"""


def _assert_pipeline_e2e(res: dict[str, Any]) -> None:
    assert res["cspViolations"] == [], res["cspViolations"]
    assert res["runtimeErrors"] == [], res["runtimeErrors"]
    assert res["consoleErrors"] == [], res["consoleErrors"]

    # 1. Dropping 3 files starts 2 concurrent uploads while 3rd stays queued, and clears #file-input immediately
    assert res["inputClearedImmediately"] is True
    assert res["initialActiveNames"] == ["doc1.pdf", "doc2.pdf"]
    assert res["initialQueuedCount"] == 1

    # 2. The instant doc1 finishes uploading (while doc1 server scan is STILL pending!),
    # doc3 IMMEDIATELY begins uploading AND both Step 1 & Step 2 are active in parallel!
    assert "doc3.pdf" in res["afterDoc1UploadDoneActiveNames"], res["afterDoc1UploadDoneActiveNames"]
    assert res["step1StateWhileOverlapping"] == "active"
    assert res["step2StateWhileOverlapping"] == "active"
    assert "doc1.pdf" in res["parallelHeadlineVi"] and (
        "doc2.pdf" in res["parallelHeadlineVi"] or "doc3.pdf" in res["parallelHeadlineVi"]
    ), res["parallelHeadlineVi"]
    assert "Uploading" in res["parallelHeadlineEn"] and "Scanning" in res["parallelHeadlineEn"], res[
        "parallelHeadlineEn"
    ]

    # Layout integrity across 390, 1024, 1440 while overlapping upload + scan
    for vp, m in res["viewports"].items():
        assert m["scrollWidth"] <= m["innerWidth"], f"{vp}: horizontal overflow {m}"
        assert m["overlayHidden"] is False, f"{vp}: overlay hidden"
        assert m["overlayRight"] <= m["dropzoneRight"] + 1, f"{vp}: overlay clips dropzone {m}"

    # 3. Completing doc1 IMMEDIATELY renders #results-panel for doc1 while doc2 & doc3 remain in-flight!
    assert res["resultsVisibleWhileOthersInFlight"] is True
    assert res["firstShownFileName"] == "doc1.pdf"
    assert res["overlayStillVisibleAfterDoc1"] is True

    # 4. Adding doc4 mid-scan never aborts doc2/doc3 and enqueues doc4 seamlessly
    assert res["abortedBeforeIndividualCancel"] == []
    assert res["doc4QueuedOrActive"] is True

    # 5. Cancelling doc3 individually aborts ONLY doc3 and lets doc4 start uploading immediately
    assert res["abortedAfterDoc3Cancel"] == ["doc3.pdf"]
    assert "doc4.pdf" in res["activeNamesAfterDoc3Cancel"]

    # 6. Completing doc2 & doc4 finishes wave without yanking doc1 away; clicking doc2 in queue switches results
    assert res["overlayHiddenAtEnd"] is True
    assert res["stillShowingDoc1BeforeClick"] == "doc1.pdf"
    assert res["afterClickingDoc2Name"] == "doc2.pdf"


def test_live_browser_concurrent_upload_and_scan_pipeline_e2e(tmp_path: Path) -> None:
    chrome_exe = _find_chrome()
    if not HAS_PLAYWRIGHT and chrome_exe is None:
        pytest.skip("Neither Playwright nor Chrome/Chromium is available")

    benign = load_real_benign_bytes()
    files = {}
    for name in ("doc1.pdf", "doc2.pdf", "doc3.pdf", "doc4.pdf"):
        p = tmp_path / name
        p.write_bytes(benign)
        files[name] = str(p)

    if HAS_PLAYWRIGHT:
        from playwright.sync_api import sync_playwright

        with _serve_real_malpdf_app(tmp_path) as origin:
            page_errors: list[str] = []
            console_errors: list[str] = []
            with sync_playwright() as p:
                launch_kwargs: dict[str, object] = {"headless": True, "args": ["--force-prefers-reduced-motion"]}
                if chrome_exe is not None:
                    launch_kwargs["executable_path"] = chrome_exe
                browser = p.chromium.launch(**launch_kwargs)
                try:
                    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
                    page = ctx.new_page()
                    page.route("**/favicon.ico", lambda route: route.fulfill(status=204, body=b""))
                    page.on("pageerror", lambda err: page_errors.append(str(err)))
                    page.on(
                        "console",
                        lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
                    )
                    page.add_init_script(_MULTI_XHR_CONTROLLER_INIT_SCRIPT)
                    page.goto(f"{origin}/ui", wait_until="domcontentloaded")
                    page.wait_for_function("() => Boolean(window.__malpdfDebug)", timeout=15000)

                    # 1. Select 3 PDFs at once
                    page.locator("#file-input").set_input_files(
                        [files["doc1.pdf"], files["doc2.pdf"], files["doc3.pdf"]]
                    )
                    page.wait_for_function(
                        "() => (window.__malpdfPipelineCtrl?.activeNames().length || 0) === 2", timeout=10000
                    )
                    input_cleared = page.evaluate("() => document.getElementById('file-input').value === ''")
                    initial_active = page.evaluate("() => window.__malpdfPipelineCtrl.activeNames()")
                    initial_queued = page.locator('[data-pipeline-phase="queued"]').count()

                    # 2. Emit progress on doc1 & doc2, then upload_done on doc1 -> doc3 starts uploading immediately!
                    page.evaluate(
                        "() => { window.__malpdfPipelineCtrl.emitProgress('doc1.pdf', 5000, 10000); "
                        "window.__malpdfPipelineCtrl.emitProgress('doc2.pdf', 4000, 10000); "
                        "window.__malpdfPipelineCtrl.emitUploadDone('doc1.pdf'); }"
                    )
                    page.wait_for_function(
                        "() => window.__malpdfPipelineCtrl.activeNames().includes('doc3.pdf')", timeout=10000
                    )
                    after_doc1_up_active = page.evaluate("() => window.__malpdfPipelineCtrl.activeNames()")
                    step1_state = page.locator("#scan-step-1").get_attribute("data-step-state")
                    step2_state = page.locator("#scan-step-2").get_attribute("data-step-state")
                    parallel_vi = (page.locator("#scan-spinner-text").text_content() or "").strip()

                    # Viewport geometry audit across 390, 1024, 1440 while overlapping
                    viewports: dict[str, dict[str, Any]] = {}
                    for vp_key, width, height in (
                        ("390x844", 390, 844),
                        ("1024x768", 1024, 768),
                        ("1440x900", 1440, 900),
                    ):
                        page.set_viewport_size({"width": width, "height": height})
                        page.evaluate("() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))")
                        viewports[vp_key] = page.evaluate(
                            """() => {
                              const dz = document.getElementById("dropzone").getBoundingClientRect();
                              const ov = document.getElementById("scanning-overlay");
                              const ovr = ov.getBoundingClientRect();
                              return {
                                innerWidth: window.innerWidth,
                                scrollWidth: document.documentElement.scrollWidth,
                                overlayHidden: ov.classList.contains("hidden"),
                                overlayRight: ovr.right,
                                dropzoneRight: dz.right,
                              };
                            }"""
                        )

                    # Mid-pipeline language toggle VI -> EN -> VI
                    page.locator("#btn-lang-toggle").click()
                    page.wait_for_function("() => document.documentElement.lang === 'en'", timeout=5000)
                    parallel_en = (page.locator("#scan-spinner-text").text_content() or "").strip()
                    page.locator("#btn-lang-toggle").click()
                    page.wait_for_function("() => document.documentElement.lang === 'vi'", timeout=5000)

                    # 3. Finish doc1 on server while doc2 & doc3 stay in flight
                    page.evaluate("() => window.__malpdfPipelineCtrl.completeWithRealServer('doc1.pdf')")
                    page.locator("#results-panel").wait_for(state="visible", timeout=15000)
                    results_vis_mid = page.locator("#results-panel").is_visible()
                    first_shown = (page.locator("#status-subtext").text_content() or "").strip()
                    overlay_still_vis = page.locator("#scanning-overlay").is_visible()

                    # 4. Add doc4 mid-scan via #file-input without aborting doc2/doc3
                    page.locator("#file-input").set_input_files([files["doc4.pdf"]])
                    aborted_before = page.evaluate(
                        "() => window.__malpdfPipelineCtrl.events().filter((e) => e.type === 'abort').map((e) => e.fileName)"
                    )
                    doc4_present = page.locator("#scan-history-items-vertical").get_by_text("doc4.pdf").count() >= 1

                    # 5. Cancel ONLY doc3 via its individual cancel button in the vertical queue
                    doc3_row = page.locator("[data-pipeline-task]").filter(has_text="doc3.pdf").first
                    doc3_row.locator("button[data-cancel-task]").click()
                    page.wait_for_function(
                        "() => window.__malpdfPipelineCtrl.activeNames().includes('doc4.pdf')", timeout=10000
                    )
                    aborted_after = page.evaluate(
                        "() => window.__malpdfPipelineCtrl.events().filter((e) => e.type === 'abort').map((e) => e.fileName)"
                    )
                    active_after_cancel = page.evaluate("() => window.__malpdfPipelineCtrl.activeNames()")

                    # 6. Complete doc2 and doc4; verify doc1 stays focused until user clicks doc2
                    page.evaluate(
                        "() => Promise.all(["
                        "window.__malpdfPipelineCtrl.completeWithRealServer('doc2.pdf'), "
                        "window.__malpdfPipelineCtrl.completeWithRealServer('doc4.pdf')])"
                    )
                    page.locator("#scanning-overlay").wait_for(state="hidden", timeout=15000)
                    overlay_hidden_end = page.locator("#scanning-overlay").is_hidden()
                    still_doc1 = (page.locator("#status-subtext").text_content() or "").strip()

                    page.locator("#scan-history-items-vertical button[data-scan-job]").filter(
                        has_text="doc2.pdf"
                    ).first.click()
                    page.wait_for_function(
                        "() => (document.getElementById('status-subtext')?.textContent || '').includes('doc2.pdf')",
                        timeout=10000,
                    )
                    after_click_doc2 = (page.locator("#status-subtext").text_content() or "").strip()

                    csp_violations = page.evaluate("() => window.__cspViolations || []")
                    runtime_errors = page.evaluate("() => window.__runtimeErrors || []")
                finally:
                    browser.close()

            _assert_pipeline_e2e(
                {
                    "cspViolations": csp_violations,
                    "runtimeErrors": [*runtime_errors, *page_errors],
                    "consoleErrors": console_errors,
                    "inputClearedImmediately": input_cleared,
                    "initialActiveNames": initial_active,
                    "initialQueuedCount": initial_queued,
                    "afterDoc1UploadDoneActiveNames": after_doc1_up_active,
                    "step1StateWhileOverlapping": step1_state,
                    "step2StateWhileOverlapping": step2_state,
                    "parallelHeadlineVi": parallel_vi,
                    "parallelHeadlineEn": parallel_en,
                    "viewports": viewports,
                    "resultsVisibleWhileOthersInFlight": results_vis_mid,
                    "firstShownFileName": first_shown,
                    "overlayStillVisibleAfterDoc1": overlay_still_vis,
                    "abortedBeforeIndividualCancel": aborted_before,
                    "doc4QueuedOrActive": doc4_present,
                    "abortedAfterDoc3Cancel": aborted_after,
                    "activeNamesAfterDoc3Cancel": active_after_cancel,
                    "overlayHiddenAtEnd": overlay_hidden_end,
                    "stillShowingDoc1BeforeClick": still_doc1,
                    "afterClickingDoc2Name": after_click_doc2,
                }
            )
        return

    # Headless Chrome fallback (when running in .venv-windows-dev without python playwright)
    assert chrome_exe is not None
    host_page = """<!doctype html>
<html>
<head><meta charset="utf-8"><style>html,body{margin:0;padding:0;}</style></head>
<body>
<iframe id="vp-frame" src="/ui" style="width:1440px;height:900px;border:0;display:block;"></iframe>
<script>
const outer = document.documentElement;
const frame = document.getElementById("vp-frame");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const waitFor = async (pred, maxTicks = 400) => {
  for (let i = 0; i < maxTicks; i++) {
    if (pred()) return true;
    await sleep(25);
  }
  return Boolean(pred());
};
frame.addEventListener("load", async () => {
  try {
    const win = frame.contentWindow;
    const doc = frame.contentDocument;
    if (!(await waitFor(() => Boolean(win.__malpdfDebug)))) throw new Error("Dashboard init timeout");
    const pdfBlob = await (await fetch("/__test_fixture.pdf")).blob();
    const makeFile = (name) => new win.File([pdfBlob], name, { type: "application/pdf" });
    const setFiles = (names) => {
      const dt = new win.DataTransfer();
      for (const n of names) dt.items.add(makeFile(n));
      const inp = doc.getElementById("file-input");
      inp.files = dt.files;
      inp.dispatchEvent(new win.Event("change", { bubbles: true }));
    };

    setFiles(["doc1.pdf", "doc2.pdf", "doc3.pdf"]);
    if (!(await waitFor(() => (win.__malpdfPipelineCtrl?.activeNames().length || 0) === 2))) {
      throw new Error("Expected 2 concurrent uploads");
    }
    const inputClearedImmediately = doc.getElementById("file-input").value === "";
    const initialActiveNames = win.__malpdfPipelineCtrl.activeNames();
    const initialQueuedCount = doc.querySelectorAll('[data-pipeline-phase="queued"]').length;

    win.__malpdfPipelineCtrl.emitProgress("doc1.pdf", 5000, 10000);
    win.__malpdfPipelineCtrl.emitProgress("doc2.pdf", 4000, 10000);
    win.__malpdfPipelineCtrl.emitUploadDone("doc1.pdf");
    if (!(await waitFor(() => win.__malpdfPipelineCtrl.activeNames().includes("doc3.pdf")))) {
      throw new Error("doc3 did not start uploading when doc1 entered scanning");
    }
    const afterDoc1UploadDoneActiveNames = win.__malpdfPipelineCtrl.activeNames();
    const step1StateWhileOverlapping = doc.getElementById("scan-step-1").dataset.stepState;
    const step2StateWhileOverlapping = doc.getElementById("scan-step-2").dataset.stepState;
    const parallelHeadlineVi = doc.getElementById("scan-spinner-text").textContent.trim();

    const viewports = {};
    for (const [key, w, h] of [["390x844", 390, 844], ["1024x768", 1024, 768], ["1440x900", 1440, 900]]) {
      frame.style.width = w + "px";
      frame.style.height = h + "px";
      await sleep(60);
      const dz = doc.getElementById("dropzone").getBoundingClientRect();
      const ov = doc.getElementById("scanning-overlay");
      const ovr = ov.getBoundingClientRect();
      viewports[key] = {
        innerWidth: win.innerWidth,
        scrollWidth: doc.documentElement.scrollWidth,
        overlayHidden: ov.classList.contains("hidden"),
        overlayRight: ovr.right,
        dropzoneRight: dz.right,
      };
    }

    doc.getElementById("btn-lang-toggle").click();
    await waitFor(() => doc.documentElement.lang === "en");
    const parallelHeadlineEn = doc.getElementById("scan-spinner-text").textContent.trim();
    doc.getElementById("btn-lang-toggle").click();
    await waitFor(() => doc.documentElement.lang === "vi");

    await win.__malpdfPipelineCtrl.completeWithRealServer("doc1.pdf");
    if (!(await waitFor(() => !doc.getElementById("results-panel").classList.contains("hidden")))) {
      throw new Error("results-panel not shown after doc1 completed");
    }
    const resultsVisibleWhileOthersInFlight = !doc.getElementById("results-panel").classList.contains("hidden");
    const firstShownFileName = doc.getElementById("status-subtext").textContent.trim();
    const overlayStillVisibleAfterDoc1 = !doc.getElementById("scanning-overlay").classList.contains("hidden");

    setFiles(["doc4.pdf"]);
    const abortedBeforeIndividualCancel = win.__malpdfPipelineCtrl
      .events()
      .filter((e) => e.type === "abort")
      .map((e) => e.fileName);
    const doc4QueuedOrActive = doc.getElementById("scan-history-items-vertical").textContent.includes("doc4.pdf");

    const doc3Row = Array.from(doc.querySelectorAll("[data-pipeline-task]")).find((el) =>
      el.textContent.includes("doc3.pdf"),
    );
    if (!doc3Row) throw new Error("Missing doc3 pipeline row");
    doc3Row.querySelector("button[data-cancel-task]").click();
    if (!(await waitFor(() => win.__malpdfPipelineCtrl.activeNames().includes("doc4.pdf")))) {
      throw new Error("doc4 did not start after doc3 cancel");
    }
    const abortedAfterDoc3Cancel = win.__malpdfPipelineCtrl
      .events()
      .filter((e) => e.type === "abort")
      .map((e) => e.fileName);
    const activeNamesAfterDoc3Cancel = win.__malpdfPipelineCtrl.activeNames();

    await Promise.all([
      win.__malpdfPipelineCtrl.completeWithRealServer("doc2.pdf"),
      win.__malpdfPipelineCtrl.completeWithRealServer("doc4.pdf"),
    ]);
    if (!(await waitFor(() => doc.getElementById("scanning-overlay").classList.contains("hidden")))) {
      throw new Error("overlay did not hide after wave completion");
    }
    const overlayHiddenAtEnd = doc.getElementById("scanning-overlay").classList.contains("hidden");
    const stillShowingDoc1BeforeClick = doc.getElementById("status-subtext").textContent.trim();

    await waitFor(() =>
      Array.from(doc.querySelectorAll("#scan-history-items-vertical button[data-scan-job]")).some((b) =>
        b.textContent.includes("doc2.pdf"),
      ),
    );
    const doc2Btn = Array.from(doc.querySelectorAll("#scan-history-items-vertical button[data-scan-job]")).find((b) =>
      b.textContent.includes("doc2.pdf"),
    );
    doc2Btn.click();
    if (!(await waitFor(() => doc.getElementById("status-subtext").textContent.includes("doc2.pdf")))) {
      throw new Error("Clicking doc2 in vertical queue did not open doc2");
    }
    const afterClickingDoc2Name = doc.getElementById("status-subtext").textContent.trim();

    outer.dataset.e2eResult = JSON.stringify({
      cspViolations: win.__cspViolations || [],
      runtimeErrors: win.__runtimeErrors || [],
      consoleErrors: [],
      inputClearedImmediately,
      initialActiveNames,
      initialQueuedCount,
      afterDoc1UploadDoneActiveNames,
      step1StateWhileOverlapping,
      step2StateWhileOverlapping,
      parallelHeadlineVi,
      parallelHeadlineEn,
      viewports,
      resultsVisibleWhileOthersInFlight,
      firstShownFileName,
      overlayStillVisibleAfterDoc1,
      abortedBeforeIndividualCancel,
      doc4QueuedOrActive,
      abortedAfterDoc3Cancel,
      activeNamesAfterDoc3Cancel,
      overlayHiddenAtEnd,
      stillShowingDoc1BeforeClick,
      afterClickingDoc2Name,
    });
  } catch (err) {
    outer.dataset.e2eError = String(err?.stack || err);
  }
});
</script>
</body>
</html>"""

    with _serve_real_malpdf_app(
        tmp_path,
        pdf_bytes=benign,
        inject_init_script=_MULTI_XHR_CONTROLLER_INIT_SCRIPT,
        host_page=host_page,
    ) as origin:
        attrs = _browser_attributes(
            tmp_path,
            url=f"{origin}/host",
            extra_args=["--window-size=1500,1000", "--force-prefers-reduced-motion"],
            virtual_time_budget=25000,
            profile_name="concurrent-pipeline-e2e",
        )
    assert "data-e2e-error" not in attrs, attrs.get("data-e2e-error")
    assert "data-e2e-result" in attrs, f"Probe did not complete; attrs={list(attrs)}"
    _assert_pipeline_e2e(json.loads(attrs["data-e2e-result"]))
