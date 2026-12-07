const assert = require("node:assert/strict");
const path = require("node:path");
const { chromium } = require(process.env.MALPDF_PLAYWRIGHT_MODULE || "playwright");

const origin = `http://127.0.0.1:${Number(process.env.MALPDF_TEST_PORT || 8765)}`;
const fixture = path.join(__dirname, "../tests/fixtures/real_benign_document.pdf");
const namedFixture = require("node:fs").readFileSync(fixture);

async function scan(page, name) {
  const response = page.waitForResponse((r) => r.url() === origin + "/api/scan" && r.request().method() === "POST");
  await page.locator("#file-input").setInputFiles({ name, mimeType: "application/pdf", buffer: namedFixture });
  const job = await (await response).json();
  await page.locator("#status-subtext").getByText(name, { exact: false }).waitFor();
  return job.scan_id;
}

async function assertPointerPressElevation(page, selector) {
  const loc = page.locator(selector);
  await loc.waitFor({ state: "visible" });
  await loc.scrollIntoViewIfNeeded();
  const shadowState = () =>
    loc.evaluate((el) => {
      const s = String(getComputedStyle(el).boxShadow || "").trim();
      if (!s || s === "none") return "flush";
      return /\binset\b/i.test(s) ? "recessed" : "raised";
    });
  assert.equal(await shadowState(), "raised", `${selector} should be raised at rest`);
  await loc.hover();
  const box = await loc.boundingBox();
  assert.ok(box && box.width > 0 && box.height > 0, `${selector} missing bounding box`);
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  await page.mouse.down();
  assert.equal(
    await loc.evaluate((el) => el.matches(":active")),
    true,
    `${selector} should match :active during pointer-down`,
  );
  assert.equal(await shadowState(), "recessed", `${selector} should depress to recessed on pointer-down`);
  await page.mouse.up();
  await page.waitForFunction(
    (sel) => {
      const el = document.querySelector(sel);
      if (!el) return false;
      const s = String(getComputedStyle(el).boxShadow || "").trim();
      return s !== "" && s !== "none" && !/\binset\b/i.test(s);
    },
    selector,
    { timeout: 2000 },
  );
  assert.equal(await shadowState(), "raised", `${selector} should return to raised on pointer-up`);
}

async function assertSelectOpenHoverElevation(page, selector) {
  const loc = page.locator(selector);
  await loc.waitFor({ state: "visible" });
  const supportsOpen = await page.evaluate(() => CSS.supports("selector(:open)"));
  const shadowState = () =>
    loc.evaluate((el) => {
      const s = String(getComputedStyle(el).boxShadow || "").trim();
      if (!s || s === "none") return "flush";
      return /\binset\b/i.test(s) ? "recessed" : "raised";
    });
  assert.equal(await shadowState(), "raised", `${selector} should be raised when closed`);
  if (!supportsOpen) return;
  await loc.hover();
  await loc.click();
  await page.waitForFunction((sel) => document.querySelector(sel)?.matches(":open") === true, selector, {
    timeout: 2000,
  });
  await loc.hover();
  assert.equal(await loc.evaluate((el) => el.matches(":open:hover")), true, `${selector} should match :open:hover`);
  assert.equal(await shadowState(), "recessed", `${selector} should remain recessed while :open:hover`);
  await page.keyboard.press("Escape");
  await page.waitForFunction(
    (sel) => {
      const el = document.querySelector(sel);
      if (!el || el.matches(":open")) return false;
      const s = String(getComputedStyle(el).boxShadow || "").trim();
      return s !== "" && s !== "none" && !/\binset\b/i.test(s);
    },
    selector,
    { timeout: 2000 },
  );
  assert.equal(await shadowState(), "raised", `${selector} should return to raised when closed`);
}

(async () => {
  const browser = await chromium.launch({ executablePath: process.env.MALPDF_CHROMIUM_EXE || undefined });
  try {
    const page = await browser.newPage({ viewport: { width: 1365, height: 900 } });
    page.setDefaultTimeout(10000);
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    await page.addInitScript(() => {
      window.__cspViolations = [];
      window.addEventListener("securitypolicyviolation", (e) => {
        window.__cspViolations.push(`${e.violatedDirective}:${e.blockedURI}`);
      });
    });
    await page.goto(origin);
    const styles = await page.request.get(origin + "/assets/dashboard.css");
    assert.equal(styles.status(), 200);
    assert.match(styles.headers()["content-type"], /text\/css/);
    assert.equal((await page.request.get(origin + "/api/scans")).headers()["cache-control"], "no-store");
    assert.equal(await page.locator('script[src*="vis-network"], script[src*="marked"]').count(), 0);
    assert.equal(await page.locator("#scan-pipeline-overview").isVisible(), true);
    const idlePosts = [];
    const recordIdlePost = (req) => {
      if (req.method() === "POST") idlePosts.push(new URL(req.url()).pathname);
    };
    page.on("request", recordIdlePost);
    for (const [tabSel, btnSel] of [
      ["#tab-cdr", "#btn-execute-disarm"],
      ["#tab-mail", "#btn-inspect-active-job-mail"],
      ["#tab-graph", "#btn-ablate-node"],
    ]) {
      await page.locator(tabSel).click();
      const btn = page.locator(btnSel);
      await btn.waitFor({ state: "visible" });
      assert.equal(await btn.getAttribute("aria-disabled"), "true");
      assert.equal(await btn.evaluate((el) => el.disabled), false);
      if (btnSel === "#btn-execute-disarm") {
        await assertPointerPressElevation(page, btnSel);
        await assertSelectOpenHoverElevation(page, "#cdr-mode-select");
      }
      await btn.focus();
      await page.keyboard.press("Enter");
      await btn.click({ force: true });
    }
    await page.locator("#tab-integrations").click();
    await page.locator("#view-integrations").waitFor({ state: "visible" });
    for (const [subTabSel, activePanelSel, hiddenPanelSel] of [
      ["#integ-tab-sdk", "#integ-panel-sdk", "#integ-panel-rest"],
      ["#integ-tab-cli", "#integ-panel-cli", "#integ-panel-sdk"],
      ["#integ-tab-daemons", "#integ-panel-daemons", "#integ-panel-cli"],
      ["#integ-tab-chrome", "#integ-panel-chrome", "#integ-panel-daemons"],
      ["#integ-tab-rest", "#integ-panel-rest", "#integ-panel-chrome"],
    ]) {
      await page.locator(subTabSel).click();
      await page.locator(activePanelSel).waitFor({ state: "visible" });
      assert.equal(await page.locator(hiddenPanelSel).isHidden(), true);
    }
    assert.deepEqual(idlePosts, []);
    assert.ok((await page.locator("#toast-container > div").count()) >= 3);
    assert.equal(
      (await page.locator("#mail-active-job-text").textContent()).trim(),
      "Kiểm tra qua Email với PDF đang mở",
    );
    page.off("request", recordIdlePost);
    await page.locator("#tab-scan").click();
    await page.locator("#dropzone").waitFor({ state: "visible" });
    const first = await scan(page, "A.pdf");
    assert.equal(await page.locator("#scan-pipeline-overview").isHidden(), true);
    assert.match(
      await page.locator("#status-headline").innerText(),
      /^(Chưa phát hiện dấu hiệu độc hại|Cần lưu ý trước khi mở tệp|Có dấu hiệu đáng ngờ|Có cảnh báo mã độc)$/,
    );
    assert.ok(await page.locator("#status-action").innerText());
    assert.equal(await page.locator("#scan-details").count(), 0);
    assert.equal(await page.locator("#card-prob").isVisible(), true);
    const progressTrack = page.locator("#scan-progress-track");
    assert.equal(await progressTrack.getAttribute("role"), "progressbar");
    assert.equal(await progressTrack.getAttribute("aria-valuemin"), "0");
    assert.equal(await progressTrack.getAttribute("aria-valuemax"), "100");
    assert.equal(await progressTrack.getAttribute("aria-labelledby"), "scan-spinner-text");
    assert.equal(await progressTrack.getAttribute("tabindex"), null);
    const coreAsset = await page.request.get(origin + "/assets/dashboard-core.js");
    assert.equal(coreAsset.status(), 200);
    const coreModule = await import(
      `data:text/javascript;base64,${Buffer.from(await coreAsset.text(), "utf8").toString("base64")}`
    );
    assert.equal(typeof coreModule.formatTransferRate, "function");
    assert.equal(coreModule.formatTransferRate(18.35 * 1024), "18.4 KB/s");
    assert.equal(coreModule.formatTransferRate(512), "512 B/s");
    assert.equal(coreModule.formatTransferRate(1023.99 * 1024), "1.0 MB/s");
    assert.equal(coreModule.formatTransferRate(0), "");
    await page.locator("#tab-cdr").click();
    const url = origin + "/api/disarm/" + first + "?include_preview_images=false";
    let requests = 0;
    let release;
    const hold = new Promise((resolve) => {
      release = resolve;
    });
    await page.route(url, async (route) => {
      requests++;
      const result = await route.fetch();
      await hold;
      await route.fulfill({ response: result });
    });
    await page.locator("#btn-execute-disarm").click();
    assert.equal(await page.locator("#btn-execute-disarm").isDisabled(), true);
    await page.locator("#tab-scan").click();
    const second = await scan(page, "Bản B.pdf");
    assert.equal(await page.locator("#card-prob").isVisible(), true);
    assert.ok((await page.locator("#ev-view-components").boundingBox()).height > 0);
    const initialTimelineBox = await page.locator("#ev-view-timeline").boundingBox();
    assert.equal(initialTimelineBox === null || initialTimelineBox.height === 0, true);
    await page.locator("#ev-tab-timeline").click();
    assert.ok((await page.locator("#ev-view-timeline").boundingBox()).height > 0);
    const hiddenCompBox = await page.locator("#ev-view-components").boundingBox();
    assert.equal(hiddenCompBox === null || hiddenCompBox.height === 0, true);
    await page.locator("#ev-tab-components").click();
    assert.ok((await page.locator("#ev-view-components").boundingBox()).height > 0);
    const firstResponse = page.waitForResponse((r) => r.url() === url);
    release();
    assert.equal((await firstResponse).status(), 200);
    await page.locator("#tab-cdr").click();
    assert.equal(await page.locator("#btn-download-sanitized").isDisabled(), true);
    assert.match(await page.locator("#cdr-clean-filename").textContent(), /B\.pdf/);
    assert.equal(requests, 1);
    const graphAsset = page.waitForResponse((r) => new URL(r.url()).pathname === "/assets/vis-network-10.1.5.min.js");
    await page.locator("#tab-graph").click();
    const graph = await graphAsset;
    assert.equal(graph.status(), 200);
    assert.match(graph.headers()["cache-control"], /immutable/);
    await page.locator("#vis-container canvas").waitFor();
    await page.locator("#btn-graph-controls-toggle").click();
    await assertPointerPressElevation(page, "#btn-graph-compact");
    await page.locator("#btn-graph-filter-threat").click();
    await page.locator("#vis-threat-empty-state").waitFor({ state: "visible" });
    assert.equal(await page.locator("#vis-container canvas").count(), 0);
    assert.equal((await page.locator("#graph-node-count").textContent()).trim(), "0");
    assert.match(await page.locator("#vis-threat-empty-title").textContent(), /Không có nhánh đồ thị nguy hiểm/);
    await page.locator("#btn-graph-show-all-branches").click();
    await page.locator("#vis-threat-empty-state").waitFor({ state: "hidden" });
    await page.locator("#vis-container canvas").waitFor({ state: "visible" });
    await page.locator("#tab-cdr").click();

    const secondUrl = origin + "/api/disarm/" + second + "?include_preview_images=false";
    await page.route(
      secondUrl,
      async (route) => {
        assert.equal((await route.fetch()).status(), 200);
        await route.abort("failed");
      },
      { times: 1 },
    );
    await page.locator("#btn-execute-disarm").click();
    await page.locator("#btn-download-sanitized:enabled").waitFor();
    await page.locator("#diff-clean-img").waitFor();
    const download = page.waitForEvent("download");
    await page.locator("#btn-download-sanitized").click();
    const file = await download;
    assert.match(file.url(), new RegExp(second + "$"));
    assert.equal(file.suggestedFilename(), "sanitized_Bản B.pdf");
    assert.equal(await file.failure(), null);

    const previewUrl = new RegExp("/api/diff/render/" + second + "\\?page=1");
    let sawPreview;
    let releasePreview;
    const sawPageRequest = new Promise((resolve) => {
      sawPreview = resolve;
    });
    const holdPreview = new Promise((resolve) => {
      releasePreview = resolve;
    });
    await page.route(
      previewUrl,
      async (route) => {
        sawPreview();
        const result = await route.fetch();
        await holdPreview;
        await route.fulfill({ response: result }).catch(() => {});
      },
      { times: 1 },
    );
    await page.locator("#btn-diff-next").click();
    await sawPageRequest;
    await page.locator("#btn-diff-prev").click();
    releasePreview();
    await page
      .locator("#diff-page-indicator")
      .getByText(/Trang 1/)
      .waitFor();

    await page.route(previewUrl, (route) => route.abort("failed"), { times: 1 });
    await page.locator("#btn-diff-next").click();
    await page.locator("#diff-retry").waitFor();
    assert.equal(await page.locator("#btn-download-sanitized").isEnabled(), true);
    await page.locator("#diff-retry").click();
    await page
      .locator("#diff-page-indicator")
      .getByText(/Trang 2/)
      .waitFor();

    await page.locator("#tab-scan").click();
    const expired = await scan(page, "Expired.pdf");
    assert.equal((await page.request.delete(origin + "/api/scans/" + expired)).ok(), true);
    await page.locator("#tab-cdr").click();
    await page.locator("#btn-execute-disarm").click();
    await page
      .getByText(/chọn lại tệp PDF/i)
      .first()
      .waitFor();
    assert.equal(await page.locator("#btn-download-sanitized").isDisabled(), true);
    await page.locator("#tab-scan").click();
    const historyItem = page.locator("#scan-history-items-vertical > div").filter({ hasText: "Bản B.pdf" }).first();
    await historyItem.getByText("Bản B.pdf", { exact: true }).click();
    await page.locator("#status-subtext").getByText("Bản B.pdf", { exact: false }).waitFor();
    await historyItem.getByTitle("Xóa khỏi danh sách").click();
    await page.locator("#results-panel").waitFor({ state: "hidden" });
    assert.equal((await page.request.get(origin + "/api/scans/" + second)).status(), 404);
    await page.locator("#tab-cdr").click();
    assert.equal(await page.locator("#btn-download-sanitized").isDisabled(), true);

    await page.locator("#diff-mode-slider").click();
    await page.reload();
    await page.emulateMedia({ reducedMotion: "reduce" });
    await page.locator("#tab-cdr").focus();
    await page.keyboard.press("Enter");
    assert.equal(await page.locator("#tab-cdr").getAttribute("aria-selected"), "true");
    assert.equal(new URL(page.url()).searchParams.get("tab"), "cdr");
    assert.equal(await page.locator("#tab-cdr").evaluate((el) => el === document.activeElement), true);
    await page.keyboard.press("ArrowRight");
    assert.equal(await page.locator("#tab-mail").evaluate((el) => el === document.activeElement), true);
    assert.equal(await page.locator("#tab-mail").getAttribute("tabindex"), "0");
    assert.equal(await page.locator("#tab-cdr").getAttribute("aria-selected"), "true");
    await page.keyboard.press("ArrowLeft");
    assert.equal(await page.locator("#tab-cdr").evaluate((el) => el === document.activeElement), true);
    assert.equal(await page.locator("#diff-mode-slider").getAttribute("aria-pressed"), "true");
    const slider = page.locator("#diff-split-handle");
    await slider.focus();
    await page.keyboard.press("ArrowRight");
    assert.equal(await slider.getAttribute("aria-valuenow"), "55");
    const box = await page.locator("#diff-split-box").boundingBox();
    await page.mouse.move(box.x + box.width * 0.25, box.y + 20);
    await page.mouse.down();
    await page.mouse.move(box.x + box.width * 0.75, box.y + 20, { steps: 5 });
    await page.mouse.up();
    await page.waitForFunction(
      () => Number(document.querySelector("#diff-split-handle").getAttribute("aria-valuenow")) >= 74,
    );
    await page.context().setOffline(true);
    await page.locator("#diff-mode-side").click();
    assert.equal(await page.locator("#diff-mode-side").getAttribute("aria-pressed"), "true");
    await page.context().setOffline(false);
    const storage = await page.evaluate(() => Object.keys(localStorage));
    assert.deepEqual(storage, []);

    await page.locator("#btn-lang-toggle").click();
    assert.equal(await page.evaluate(() => document.documentElement.lang), "en");
    assert.equal((await page.locator("#tab-scan").textContent()).trim(), "PDF Scanner");
    assert.deepEqual(await page.evaluate(() => Object.keys(localStorage)), ["malpdf-lang"]);
    await page.reload();
    assert.equal(await page.evaluate(() => document.documentElement.lang), "en");
    assert.equal((await page.locator("#tab-cdr").textContent()).trim(), "CDR Disarm");
    await page.locator("#btn-lang-toggle").click();
    assert.equal(await page.evaluate(() => document.documentElement.lang), "vi");
    assert.deepEqual(await page.evaluate(() => Object.keys(localStorage)), []);

    await page.addInitScript(() => {
      Object.defineProperty(window, "localStorage", {
        get() {
          throw new DOMException("Storage blocked", "SecurityError");
        },
      });
      window.startViewTransition = undefined;
    });
    await page.reload();
    await page.locator("#btn-lang-toggle").click();
    assert.equal(await page.evaluate(() => document.documentElement.lang), "en");
    await page.locator("#btn-lang-toggle").click();
    assert.equal(await page.evaluate(() => document.documentElement.lang), "vi");
    await page.locator("#tab-cdr").click();
    assert.equal(await page.locator("#diff-mode-side").getAttribute("aria-pressed"), "true");
    await page.locator("#diff-mode-slider").click();
    assert.equal(await page.locator("#diff-mode-slider").getAttribute("aria-pressed"), "true");
    assert.deepEqual(await page.evaluate(() => window.__cspViolations || []), []);
    assert.deepEqual(errors, []);
    console.log(
      "PASS: scoped CDR, lost acknowledgement, preview retry, expired scan, Unicode download, local settings, keyboard and pointer",
    );
  } finally {
    await browser.close();
  }
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
