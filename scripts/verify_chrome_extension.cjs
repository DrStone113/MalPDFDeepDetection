const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");

const REPO_ROOT = path.resolve(__dirname, "..");
const EXT_DIR = path.join(REPO_ROOT, "integrations", "chrome_extension");
const BENIGN_FIXTURE = path.join(REPO_ROOT, "tests", "fixtures", "real_benign_document.pdf");
const THREAT_FIXTURE = path.join(REPO_ROOT, "tests", "fixtures", "real_threat_document.pdf");
const PDF_MAGIC = Buffer.from([0x25, 0x50, 0x44, 0x46, 0x2d]);

const HEAD_DEFINITIONS = [
  { id: "auto_open_trigger", label_vi: "Tự chạy khi mở" },
  { id: "obfuscated_payload", label_vi: "Mã làm rối" },
  { id: "js_script_exec", label_vi: "Thực thi JS" },
  { id: "active_form_or_exploit", label_vi: "XFA / Lỗ hổng" },
  { id: "embedded_dropper_or_launch", label_vi: "Tệp nhúng / Launch" },
  { id: "buffer_loop_staging", label_vi: "Vòng lặp Heap" },
  { id: "suspicious_uri_redirect", label_vi: "Liên kết đáng ngờ" },
  { id: "structural_parser_evasion", label_vi: "Né trình phân tích" },
];

function loadPlaywright() {
  const candidates = [];
  if (process.env.MALPDF_PLAYWRIGHT_MODULE) {
    candidates.push(process.env.MALPDF_PLAYWRIGHT_MODULE);
  }
  candidates.push("playwright", "playwright-core");
  const appData = process.env.APPDATA || "";
  if (appData) {
    candidates.push(
      path.join(appData, "npm", "node_modules", "@playwright", "cli", "node_modules", "playwright"),
      path.join(appData, "npm", "node_modules", "@playwright", "cli", "node_modules", "playwright-core"),
      path.join(appData, "npm", "node_modules", "playwright"),
      path.join(appData, "npm", "node_modules", "playwright-core"),
    );
  }
  for (const candidate of candidates) {
    try {
      return require(candidate);
    } catch {
      // Try next lookup path.
    }
  }
  throw new Error("Playwright not found; install playwright or set MALPDF_PLAYWRIGHT_MODULE");
}

function resolveChromiumExe() {
  const candidates = [
    process.env.MALPDF_CHROMIUM_EXE,
    process.env.MALPDF_TEST_BROWSER,
    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
  ];
  for (const candidate of candidates) {
    if (candidate && fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return undefined;
}

function hasPdfMagic(buffer) {
  return buffer.subarray(0, 1024).indexOf(PDF_MAGIC) !== -1;
}

function readRequestBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

function parseMultipartFile(body, contentType) {
  const match = /boundary=([^;\s]+)/i.exec(contentType || "");
  if (!match) {
    return { filename: "document.pdf", content: body };
  }
  const boundary = match[1].replace(/^"|"$/g, "");
  const boundaryBuf = Buffer.from(`--${boundary}`);
  const headerSep = Buffer.from("\r\n\r\n");
  let cursor = body.indexOf(boundaryBuf);
  while (cursor !== -1) {
    const partStart = cursor + boundaryBuf.length;
    if (body.subarray(partStart, partStart + 2).equals(Buffer.from("--"))) {
      break;
    }
    const headersEnd = body.indexOf(headerSep, partStart);
    if (headersEnd === -1) {
      break;
    }
    const headersText = body.subarray(partStart, headersEnd).toString("utf8");
    const nextBoundary = body.indexOf(boundaryBuf, headersEnd + 4);
    const contentEnd = nextBoundary === -1 ? body.length : nextBoundary - 2;
    if (/name="file"/i.test(headersText)) {
      const fnMatch = /filename="([^"]+)"/i.exec(headersText);
      return {
        filename: fnMatch ? fnMatch[1] : "document.pdf",
        content: body.subarray(headersEnd + 4, contentEnd),
      };
    }
    cursor = nextBoundary;
  }
  return { filename: "document.pdf", content: body };
}

function setCorsHeaders(res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader(
    "Access-Control-Allow-Headers",
    "Authorization, X-API-Key, Content-Type, X-MalPDF-Filename, X-Webhook-URL, X-Webhook-Secret",
  );
  res.setHeader(
    "Access-Control-Expose-Headers",
    "X-MalPDF-Verdict, X-MalPDF-Probability, X-MalPDF-Conformal-Set, X-MalPDF-Disarmed, X-MalPDF-SHA256, X-MalPDF-Score-Source, Content-Disposition",
  );
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
}

function startExtensionStaticServer() {
  const mimeTypes = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
  };
  const server = http.createServer((req, res) => {
    const pathname = new URL(req.url || "/popup.html", "http://127.0.0.1").pathname;
    if (pathname === "/favicon.ico") {
      res.writeHead(204);
      res.end();
      return;
    }
    const rel = pathname === "/" ? "popup.html" : pathname.replace(/^\/+/, "");
    const target = path.resolve(EXT_DIR, rel);
    if (!target.startsWith(EXT_DIR) || !fs.existsSync(target) || !fs.statSync(target).isFile()) {
      res.writeHead(404);
      res.end("Not found");
      return;
    }
    const ext = path.extname(target).toLowerCase();
    res.setHeader("Content-Type", mimeTypes[ext] || "application/octet-stream");
    res.setHeader("Content-Security-Policy", "script-src 'self'; object-src 'self';");
    res.writeHead(200);
    fs.createReadStream(target).pipe(res);
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, origin: `http://127.0.0.1:${addr.port}` });
    });
  });
}

function startMockApiServer(benignBytes, threatBytes) {
  const threatSha = crypto.createHash("sha256").update(threatBytes).digest("hex");
  const server = http.createServer(async (req, res) => {
    setCorsHeaders(res);
    if (req.method === "OPTIONS") {
      res.writeHead(204);
      res.end();
      return;
    }

    const urlObj = new URL(req.url || "/", "http://127.0.0.1");
    if (req.method === "GET" && urlObj.pathname === "/api/v1/capabilities") {
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      res.writeHead(200);
      res.end(
        JSON.stringify({
          schema_version: "malpdf.api.v1",
          status: "ready",
          model_version: "transgraph-v4.2-mock",
          weights_loaded: true,
          auth_mode: "public_open",
          channels: ["rest_api_v1", "chrome_extension_mv3", "siem_cef_syslog_ocsf_stix"],
          siem_formats: ["cef", "syslog", "ocsf", "stix"],
        }),
      );
      return;
    }

    if (req.method === "GET" && urlObj.pathname === "/active_tab_sample.pdf") {
      res.setHeader("Content-Type", "application/pdf");
      res.writeHead(200);
      res.end(benignBytes);
      return;
    }

    if (req.method === "POST" && urlObj.pathname === "/api/v1/scan") {
      const rawBody = await readRequestBody(req);
      const { filename, content } = parseMultipartFile(rawBody, req.headers["content-type"]);
      if (!hasPdfMagic(content)) {
        res.setHeader("Content-Type", "application/json; charset=utf-8");
        res.writeHead(415);
        res.end(JSON.stringify({ detail: "not_a_pdf_missing_header" }));
        return;
      }
      const sha256 = crypto.createHash("sha256").update(content).digest("hex");
      const isThreat = sha256 === threatSha || /threat/i.test(filename);
      const verdict = isThreat ? "MALICIOUS" : "BENIGN";
      const prob = isThreat ? 0.9642 : 0.0185;
      const conformalSet = isThreat ? ["MALICIOUS"] : ["BENIGN"];
      const conformalState = isThreat ? "CERTIFIED_MALICIOUS" : "CERTIFIED_BENIGN";
      const mlPredictions = HEAD_DEFINITIONS.map((head) => {
        const active = isThreat && (head.id === "auto_open_trigger" || head.id === "js_script_exec");
        return {
          id: head.id,
          analyzer: head.id,
          label_vi: head.label_vi,
          evidence_status: active ? "observed" : "not_observed",
          probability_pct: active ? 94.1 : 2.3,
          detected: active,
          model_flagged: active,
        };
      });
      const cefLine = `CEF:0|MalPDFDeepDetection|Scanner|4.2|${verdict}|PDF Scan ${verdict}|${isThreat ? 8 : 1}|fname=${filename} fileHash=${sha256} cs1=${prob.toFixed(4)} cs1Label=MalwareProbability`;
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      res.setHeader("X-MalPDF-Verdict", verdict);
      res.setHeader("X-MalPDF-Probability", prob.toFixed(4));
      res.setHeader("X-MalPDF-Conformal-Set", conformalSet.join(","));
      res.setHeader("X-MalPDF-SHA256", sha256);
      res.setHeader("X-MalPDF-Score-Source", "neural_calibrated");
      res.writeHead(200);
      res.end(
        JSON.stringify({
          schema_version: "malpdf.api.v1",
          sha256,
          file_name: filename,
          file_size_bytes: content.length,
          verdict,
          malware_probability: prob,
          raw_model_probability: prob,
          score_source: "neural_calibrated",
          policy_override: false,
          confidence: "HIGH",
          is_ood: false,
          ood_score: 0.19,
          latency_ms: 14.6,
          conformal: {
            prediction_set: conformalSet,
            conformal_state: conformalState,
            p_benign: isThreat ? 0.002 : 0.91,
            p_malicious: isThreat ? 0.93 : 0.001,
            confidence: 0.998,
            reject_for_cdr: false,
          },
          threat_taxonomy: {
            threat_label: isThreat ? "JS_OpenAction" : "Clean_Document",
            threat_title_vi: isThreat ? "JavaScript tự chạy khi mở" : "Tài liệu an toàn",
            detected_count: isThreat ? 2 : 0,
            ml_label_predictions: mlPredictions,
          },
          forensic_summary: isThreat ? "Observed /OpenAction -> /JS trigger." : "No active threat structures.",
          siem: {
            cef: cefLine,
            syslog_rfc5424: `<14>1 - malpdf - - - - ${cefLine}`,
            ocsf: { class_uid: 2001, category_uid: 2, verdict },
            stix_bundle: { type: "bundle", spec_version: "2.1", objects: [] },
          },
        }),
      );
      return;
    }

    if (req.method === "POST" && urlObj.pathname === "/api/v1/disarm") {
      const rawBody = await readRequestBody(req);
      const { filename, content } = parseMultipartFile(rawBody, req.headers["content-type"]);
      if (!hasPdfMagic(content)) {
        res.setHeader("Content-Type", "application/json; charset=utf-8");
        res.writeHead(415);
        res.end(JSON.stringify({ detail: "not_a_pdf_missing_header" }));
        return;
      }
      if (/quarantine/i.test(filename)) {
        res.setHeader("Content-Type", "application/json; charset=utf-8");
        res.writeHead(422);
        res.end(
          JSON.stringify({
            is_sanitized: false,
            quarantine_recommended: true,
            detail: "post_cdr_rescan_blocked",
          }),
        );
        return;
      }
      const cleanSha = crypto.createHash("sha256").update(benignBytes).digest("hex");
      res.setHeader("Content-Type", "application/pdf");
      res.setHeader("Content-Disposition", `attachment; filename="sanitized_${filename}"`);
      res.setHeader("X-MalPDF-Disarmed", "true");
      res.setHeader("X-MalPDF-Verdict-Before", "MALICIOUS");
      res.setHeader("X-MalPDF-Verdict-After", "BENIGN");
      res.setHeader("X-MalPDF-SHA256", cleanSha);
      res.writeHead(200);
      res.end(benignBytes);
      return;
    }

    res.writeHead(404);
    res.end(JSON.stringify({ detail: "not_found" }));
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, origin: `http://127.0.0.1:${addr.port}` });
    });
  });
}

(async () => {
  assert.ok(fs.existsSync(BENIGN_FIXTURE), `Missing benign fixture: ${BENIGN_FIXTURE}`);
  assert.ok(fs.existsSync(THREAT_FIXTURE), `Missing threat fixture: ${THREAT_FIXTURE}`);
  const benignBytes = fs.readFileSync(BENIGN_FIXTURE);
  const threatBytes = fs.readFileSync(THREAT_FIXTURE);

  const staticSrv = await startExtensionStaticServer();
  const externalApiBase = (process.env.MALPDF_API_BASE || "").trim().replace(/\/+$/, "");
  const mockApi = externalApiBase ? null : await startMockApiServer(benignBytes, threatBytes);
  const apiBase = externalApiBase || mockApi.origin;
  const activeTabUrl = mockApi ? `${mockApi.origin}/active_tab_sample.pdf` : `${apiBase}/active_tab_sample.pdf`;

  const { chromium } = loadPlaywright();
  const browser = await chromium.launch({ executablePath: resolveChromiumExe() });
  const tempDownloadDir = fs.mkdtempSync(path.join(os.tmpdir(), "malpdf-ext-verify-"));

  try {
    const context = await browser.newContext({
      viewport: { width: 412, height: 820 },
      acceptDownloads: true,
    });
    const page = await context.newPage();
    page.setDefaultTimeout(20000);

    const consoleErrors = [];
    const pageErrors = [];
    page.on("console", (msg) => {
      if (msg.type() === "error") {
        consoleErrors.push(msg.text());
      }
    });
    page.on("pageerror", (err) => pageErrors.push(err.message));

    await page.addInitScript(
      ({ initialEndpoint, tabUrl }) => {
        window.__cspViolations = [];
        window.addEventListener("securitypolicyviolation", (e) => {
          window.__cspViolations.push(`${e.violatedDirective}:${e.blockedURI}`);
        });

        const localStore = { endpointUrl: initialEndpoint, lang: "vi" };
        const sessionStore = {};
        const badgeCalls = [];
        window.__testState = {
          localStore,
          sessionStore,
          badgeCalls,
          copiedText: "",
        };

        const makeArea = (backing) => ({
          async get(keys) {
            if (!keys) {
              return { ...backing };
            }
            if (typeof keys === "string") {
              return { [keys]: backing[keys] };
            }
            if (Array.isArray(keys)) {
              const out = {};
              for (const k of keys) {
                out[k] = backing[k];
              }
              return out;
            }
            const out = { ...keys };
            for (const k of Object.keys(keys)) {
              if (k in backing) {
                out[k] = backing[k];
              }
            }
            return out;
          },
          async set(obj) {
            Object.assign(backing, obj);
          },
          async remove(keys) {
            const list = Array.isArray(keys) ? keys : [keys];
            for (const k of list) {
              Reflect.deleteProperty(backing, k);
            }
          },
        });

        window.chrome = {
          storage: {
            local: makeArea(localStore),
            session: makeArea(sessionStore),
            onChanged: {
              addListener() {},
            },
          },
          tabs: {
            async query() {
              return [{ id: 1, active: true, url: tabUrl }];
            },
          },
          runtime: {
            async sendMessage(msg) {
              if (msg?.type === "SET_BADGE") {
                badgeCalls.push(msg);
                return { ok: true };
              }
              return null;
            },
          },
        };

        Object.defineProperty(navigator, "clipboard", {
          configurable: true,
          value: {
            async writeText(text) {
              window.__testState.copiedText = String(text);
            },
          },
        });
      },
      { initialEndpoint: apiBase, tabUrl: activeTabUrl },
    );

    await page.goto(`${staticSrv.origin}/popup.html`, { waitUntil: "domcontentloaded" });

    // 1. Capabilities health check transitions to online.
    await page.waitForFunction(
      () => document.getElementById("health-badge")?.getAttribute("data-state") === "online",
      null,
      { timeout: 15000 },
    );
    assert.equal(await page.locator("#health-text").textContent(), "ONLINE");
    assert.equal(await page.locator("#link-open-dashboard").getAttribute("href"), `${apiBase}/ui`);

    // 2. Bilingual VI -> EN -> VI switch.
    assert.equal(await page.locator("html").getAttribute("lang"), "vi");
    await page.locator("#btn-lang-toggle").click();
    assert.equal(await page.locator("html").getAttribute("lang"), "en");
    assert.match(await page.locator("#btn-scan-active-tab").textContent(), /Scan Active Tab PDF/);
    await page.locator("#btn-lang-toggle").click();
    assert.equal(await page.locator("html").getAttribute("lang"), "vi");
    assert.match(await page.locator("#btn-scan-active-tab").textContent(), /Quét PDF từ tab hiện tại/);

    // 3. Theme toggle light <-> dark.
    await page.locator("#btn-theme-toggle").click();
    const themeAfterFirst = await page.locator("html").getAttribute("data-theme");
    assert.ok(themeAfterFirst === "dark" || themeAfterFirst === "light");
    await page.locator("#btn-theme-toggle").click();
    const themeAfterSecond = await page.locator("html").getAttribute("data-theme");
    assert.notEqual(themeAfterSecond, themeAfterFirst);

    // 4. API key isolation: stored ONLY in chrome.storage.session, NEVER chrome.storage.local.
    await page.locator("#input-api-key").fill("ephemeral-session-key-check");
    const storageSnapshot = await page.evaluate(() => ({
      sessionKey: window.__testState.sessionStore.apiKey,
      localHasKey: "apiKey" in window.__testState.localStore,
    }));
    assert.equal(storageSnapshot.sessionKey, "ephemeral-session-key-check");
    assert.equal(storageSnapshot.localHasKey, false, "apiKey must NEVER be written to chrome.storage.local");
    await page.locator("#input-api-key").fill(process.env.MALPDF_API_KEY || "");

    // 5. Scan real_benign_document.pdf via local file picker.
    await page.locator("#file-input").setInputFiles(BENIGN_FIXTURE);
    await page.waitForFunction(
      () =>
        !document.getElementById("verdict-card")?.hidden &&
        document.getElementById("verdict-filename")?.textContent?.includes("real_benign_document.pdf"),
      null,
      { timeout: 20000 },
    );
    assert.equal(await page.locator("#verdict-badge").getAttribute("data-verdict"), "BENIGN");
    assert.match((await page.locator("#metric-probability").textContent()) || "", /\d+\.\d+%/);
    assert.equal(await page.locator("#taxonomy-pills .taxonomy-pill").count(), 8);

    await page.locator("#btn-copy-cef").click();
    const benignCef = await page.evaluate(() => window.__testState.copiedText);
    assert.match(benignCef, /^CEF:0\|/, "Copied CEF must begin with CEF:0|");

    // 6. Scan real_threat_document.pdf via local file picker.
    await page.locator("#file-input").setInputFiles(THREAT_FIXTURE);
    await page.waitForFunction(
      () =>
        !document.getElementById("verdict-card")?.hidden &&
        document.getElementById("verdict-filename")?.textContent?.includes("real_threat_document.pdf") &&
        document.getElementById("verdict-badge")?.getAttribute("data-verdict") === "MALICIOUS",
      null,
      { timeout: 20000 },
    );
    assert.equal(await page.locator("#verdict-badge").getAttribute("data-verdict"), "MALICIOUS");
    assert.match((await page.locator("#metric-probability").textContent()) || "", /\d+\.\d+%/);
    assert.equal(await page.locator("#taxonomy-pills .taxonomy-pill").count(), 8);
    assert.ok(
      (await page.locator('#taxonomy-pills .taxonomy-pill[data-active="true"]').count()) >= 1,
      "Malicious scan should highlight at least one taxonomy head",
    );

    await page.locator("#btn-copy-cef").click();
    const threatCef = await page.evaluate(() => window.__testState.copiedText);
    assert.match(threatCef, /^CEF:0\|/, "Threat CEF must begin with CEF:0|");

    // 7. 1-click Disarm & Download Safe PDF (CDR).
    const downloadPromise = page.waitForEvent("download", { timeout: 20000 });
    await page.locator("#btn-disarm-pdf").click();
    const download = await downloadPromise;
    const suggested = download.suggestedFilename();
    assert.match(suggested, /^sanitized_.*\.pdf$/i, `Unexpected sanitized filename: ${suggested}`);
    const savedPath = path.join(tempDownloadDir, suggested);
    await download.saveAs(savedPath);
    const downloadedBytes = fs.readFileSync(savedPath);
    assert.ok(downloadedBytes.length > 0, "Downloaded sanitized PDF must be non-empty");
    assert.equal(hasPdfMagic(downloadedBytes), true, "Downloaded sanitized PDF must contain %PDF- magic header");

    if (process.env.MALPDF_EXT_SCREENSHOT) {
      await page.screenshot({ path: process.env.MALPDF_EXT_SCREENSHOT, fullPage: true });
    }

    // Verify strictly zero console/page/CSP errors across the full normal E2E flow.
    assert.deepEqual(consoleErrors, [], `Unexpected console errors: ${consoleErrors.join(" | ")}`);
    assert.deepEqual(pageErrors, [], `Unexpected page errors: ${pageErrors.join(" | ")}`);

    // 8. Standalone-only extra assertions (422 fail-closed quarantine & active tab scan).
    if (!externalApiBase) {
      await page.locator("#file-input").setInputFiles({
        name: "quarantine_test.pdf",
        mimeType: "application/pdf",
        buffer: benignBytes,
      });
      await page.waitForFunction(
        () => document.getElementById("verdict-filename")?.textContent?.includes("quarantine_test.pdf"),
        null,
        { timeout: 10000 },
      );
      await page.locator("#btn-disarm-pdf").click();
      await page.waitForFunction(
        () => document.getElementById("status-banner")?.getAttribute("data-tone") === "quarantine",
        null,
        { timeout: 10000 },
      );

      // Expected HTTP 422 resource message is the only permitted console entry during the 422 test.
      const unexpectedAfter422 = consoleErrors.filter((msg) => !/status of 422 \(Unprocessable Entity\)/i.test(msg));
      assert.deepEqual(
        unexpectedAfter422,
        [],
        `Unexpected console errors during 422 test: ${unexpectedAfter422.join(" | ")}`,
      );
      consoleErrors.length = 0;

      await page.locator("#btn-scan-active-tab").click();
      await page.waitForFunction(
        () =>
          document.getElementById("verdict-filename")?.textContent?.includes("active_tab_sample.pdf") &&
          document.getElementById("verdict-badge")?.getAttribute("data-verdict") === "BENIGN",
        null,
        { timeout: 10000 },
      );
    }

    const cspViolations = await page.evaluate(() => window.__cspViolations);
    assert.deepEqual(cspViolations, [], `Unexpected CSP violations: ${cspViolations.join(", ")}`);
    assert.deepEqual(consoleErrors, [], `Unexpected console errors: ${consoleErrors.join(" | ")}`);
    assert.deepEqual(pageErrors, [], `Unexpected page errors: ${pageErrors.join(" | ")}`);

    console.log(
      `PASS verify_chrome_extension: mode=${externalApiBase ? "live" : "standalone"} api=${apiBase} benign=BENIGN threat=MALICIOUS cef=ok disarm=${suggested} errors=0`,
    );
  } finally {
    await browser.close();
    fs.rmSync(tempDownloadDir, { recursive: true, force: true });
    staticSrv.server.close();
    if (mockApi) {
      mockApi.server.close();
    }
  }
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
