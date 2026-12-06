import { dom, setIcon, showToast, updateTabs } from "./dashboard-core.js";
import { isEn, t } from "./dashboard-i18n.js";

const DEFAULT_DEMO_SECRET = "malpdf-demo-hmac-key";
const SIEM_FORMATS = new Set(["cef", "syslog", "ocsf", "stix"]);
const SIEM_META = {
  cef: { ext: "cef", mime: "text/plain;charset=utf-8", label: "CEF" },
  syslog: { ext: "syslog.log", mime: "text/plain;charset=utf-8", label: "RFC 5424 Syslog" },
  ocsf: { ext: "ocsf.ndjson", mime: "application/x-ndjson;charset=utf-8", label: "OCSF v1.1 NDJSON" },
  stix: { ext: "stix.json", mime: "application/json;charset=utf-8", label: "STIX 2.1 Bundle" },
};

const CHANNEL_CARDS = [
  {
    id: "rest",
    channels: ["rest_api_v1", "python_sdk", "js_sdk"],
    fallbackBadges: ["rest_api_v1", "python_sdk", "js_sdk"],
  },
  {
    id: "cli",
    channels: ["cli_sarif_watcher"],
    fallbackBadges: ["cli_sarif_watcher", "sarif-2.1.0", "watch-dir"],
  },
  {
    id: "daemons",
    channels: ["smtp_inline_relay", "icap_rfc3507"],
    fallbackBadges: ["smtp_inline_relay", "icap_rfc3507", "10025→10026"],
  },
  {
    id: "ext",
    channels: ["chrome_extension_mv3", "siem_cef_syslog_ocsf_stix", "hmac_webhook"],
    fallbackBadges: ["chrome_extension_mv3", "siem_cef_syslog_ocsf_stix", "hmac_webhook"],
  },
];

const hubState = {
  wired: false,
  copyWired: false,
  capabilities: null,
  capabilitiesState: "idle",
  activeSiemFormat: "cef",
  siemState: "idle",
  siemRawText: "",
  siemErrorDetail: "",
  webhookResult: null,
  webhookErrorDetail: "",
  activeSnippetTab: "rest",
  capReqToken: 0,
  siemReqToken: 0,
  webhookReqToken: 0,
};

const copyTimers = new WeakMap();
let lastCopyAnnouncement = "";

function getRuntimeOrigin() {
  const origin = window.location?.origin;
  if (origin && origin !== "null" && /^https?:\/\//i.test(origin)) {
    return origin;
  }
  return "https://drstone113-malpdfdetection.hf.space";
}

function reportCopyFeedback(button, ok) {
  if (!button) return;
  const tip = button.nextElementSibling;
  const iconEl = button.querySelector(".material-symbols-outlined[data-icon]");
  clearTimeout(copyTimers.get(button));
  button.removeAttribute("data-copied");
  button.removeAttribute("data-failed");

  let message = ok ? (isEn() ? "Copied" : "Đã chép") : isEn() ? "Copy failed" : "Sao chép lỗi";
  if (message === lastCopyAnnouncement) message += "\u00A0";
  lastCopyAnnouncement = message;

  if (tip) tip.textContent = "";
  void button.offsetWidth;
  button.setAttribute(ok ? "data-copied" : "data-failed", "");
  if (iconEl) setIcon(iconEl, ok ? "check" : "description");

  requestAnimationFrame(() => {
    if (tip) tip.textContent = message;
  });

  const timer = setTimeout(() => {
    button.removeAttribute("data-copied");
    button.removeAttribute("data-failed");
    if (iconEl) setIcon(iconEl, "description");
    if (tip) tip.textContent = "";
    copyTimers.delete(button);
  }, 2000);
  copyTimers.set(button, timer);
}

async function handleCopyCommand(button, target) {
  if (!button || !target) return;
  const raw = target.matches("input, textarea") ? target.value : target.textContent || "";
  const text = String(raw).trim();
  if (!text) {
    reportCopyFeedback(button, false);
    return;
  }
  try {
    await navigator.clipboard.writeText(text);
    reportCopyFeedback(button, true);
  } catch {
    reportCopyFeedback(button, false);
  }
}

function wireCopyCommands() {
  if (hubState.copyWired) return;
  hubState.copyWired = true;
  if (!("CommandEvent" in window)) {
    document.addEventListener("click", (event) => {
      if (event.defaultPrevented) return;
      const button = event.target?.closest?.('button[command="--copy"]');
      if (!button) return;
      const targetId = button.getAttribute("commandfor");
      const target = targetId ? document.getElementById(targetId) : null;
      if (target) handleCopyCommand(button, target);
    });
  } else {
    document.addEventListener(
      "command",
      (event) => {
        if (event.command === "--copy" && event.source && event.target) {
          handleCopyCommand(event.source, event.target);
        }
      },
      true,
    );
  }
}

function formatAuthMode(authMode) {
  if (authMode === "api_key_required" || authMode === "api_key_verified") return t("integ_auth_apikey");
  if (authMode === "public_open") return t("integ_auth_public");
  return t("integ_auth_unknown");
}

function renderCapabilities() {
  const en = isEn();
  const isOnline = hubState.capabilitiesState === "online" && Boolean(hubState.capabilities);
  const isChecking = hubState.capabilitiesState === "loading";
  const data = hubState.capabilities;
  const channelsSet = new Set(Array.isArray(data?.channels) ? data.channels : []);

  const metaStatus = document.getElementById("integ-meta-status");
  if (metaStatus) {
    metaStatus.dataset.state = isOnline ? "online" : isChecking ? "checking" : "offline";
    metaStatus.textContent = isOnline
      ? t("integ_status_online")
      : isChecking
        ? t("integ_status_checking")
        : t("integ_status_offline");
  }

  const metaAuth = document.getElementById("integ-meta-auth");
  if (metaAuth) {
    metaAuth.textContent = isOnline ? formatAuthMode(data?.auth_mode) : t("integ_auth_unknown");
  }

  const metaModel = document.getElementById("integ-meta-model");
  if (metaModel) {
    metaModel.textContent = isOnline
      ? String(data?.model_version || "PDF-TransGraph v4.2")
      : en
        ? "Offline / v1 not mounted"
        : "Ngoại tuyến / API v1 chưa bật";
  }

  for (const card of CHANNEL_CARDS) {
    const pill = document.getElementById(`integ-card-status-${card.id}`);
    const badgesEl = document.getElementById(`integ-card-badges-${card.id}`);
    const metaEl = document.getElementById(`integ-card-meta-${card.id}`);
    const matched = card.channels.filter((ch) => channelsSet.has(ch));
    const cardOnline = isOnline && (matched.length > 0 || channelsSet.size === 0);

    if (pill) {
      pill.dataset.state = cardOnline ? "online" : isChecking ? "checking" : "offline";
      pill.textContent = cardOnline
        ? t("integ_status_online")
        : isChecking
          ? t("integ_status_checking")
          : t("integ_status_offline");
    }

    if (metaEl) {
      if (card.id === "rest") {
        metaEl.textContent = cardOnline
          ? `${formatAuthMode(data?.auth_mode)} · ${String(data?.model_version || "v4.2")}`
          : en
            ? "Endpoint /api/v1/capabilities offline"
            : "Cổng /api/v1/capabilities ngoại tuyến";
      } else if (card.id === "cli") {
        metaEl.textContent = cardOnline
          ? en
            ? "ONNX-first · SARIF 2.1.0 & watch-dir"
            : "Ưu tiên ONNX · SARIF 2.1.0 & watch-dir"
          : en
            ? "Local CLI & CI/CD runner ready"
            : "Sẵn sàng chạy CLI & CI/CD cục bộ";
      } else if (card.id === "daemons") {
        metaEl.textContent = cardOnline
          ? en
            ? "ESMTP 10025→10026 · ICAP :1344/malpdf"
            : "ESMTP 10025→10026 · ICAP :1344/malpdf"
          : en
            ? "Standalone Postfix & Squid daemons"
            : "Dịch vụ nền Postfix & Squid độc lập";
      } else {
        const siemCount = Array.isArray(data?.siem_formats) ? data.siem_formats.length : 4;
        metaEl.textContent = cardOnline
          ? en
            ? `MV3 · ${siemCount} SIEM formats · HMAC-SHA256`
            : `MV3 · ${siemCount} chuẩn SIEM · HMAC-SHA256`
          : en
            ? "MV3 popup & offline SIEM blueprints"
            : "Tiện ích MV3 & mẫu cấu hình SIEM";
      }
    }

    if (badgesEl) {
      const displayBadges = cardOnline && matched.length > 0 ? matched : card.fallbackBadges;
      badgesEl.replaceChildren(
        ...displayBadges.map((badge) =>
          dom(
            "span",
            {
              class: "integ-channel-badge",
              dataset: { active: cardOnline && channelsSet.has(badge) ? "true" : "false" },
            },
            badge,
          ),
        ),
      );
    }
  }
}

async function fetchCapabilities() {
  const token = ++hubState.capReqToken;
  hubState.capabilitiesState = "loading";
  renderCapabilities();
  try {
    const res = await fetch("/api/v1/capabilities", { cache: "no-store" });
    if (token !== hubState.capReqToken) return;
    if (!res.ok) {
      hubState.capabilities = null;
      hubState.capabilitiesState = "offline";
      renderCapabilities();
      return;
    }
    const data = await res.json();
    if (token !== hubState.capReqToken) return;
    hubState.capabilities = data && typeof data === "object" ? data : null;
    hubState.capabilitiesState = hubState.capabilities ? "online" : "offline";
  } catch {
    if (token !== hubState.capReqToken) return;
    hubState.capabilities = null;
    hubState.capabilitiesState = "offline";
  }
  renderCapabilities();
}

function renderSiemOutput() {
  const en = isEn();
  const codeEl = document.getElementById("integ-siem-output");
  const labelEl = document.getElementById("integ-siem-active-label");
  const meta = SIEM_META[hubState.activeSiemFormat] || SIEM_META.cef;

  if (labelEl) {
    labelEl.textContent = `GET /api/audit/export?format=${hubState.activeSiemFormat}&limit=50 · ${meta.label}`;
  }

  for (const btn of document.querySelectorAll("[data-siem-format]")) {
    const active = btn.dataset.siemFormat === hubState.activeSiemFormat;
    btn.setAttribute("aria-pressed", String(active));
  }

  if (!codeEl) return;
  if (hubState.siemState === "loading") {
    codeEl.textContent = en
      ? `# Loading ${meta.label} export for your session...`
      : `# Đang tải dữ liệu ${meta.label} cho phiên hiện tại...`;
    return;
  }
  if (hubState.siemState === "offline") {
    codeEl.textContent = en
      ? `# SIEM export endpoint unavailable (${hubState.siemErrorDetail || "offline"}).\n# Merge or enable GET /api/audit/export?format=${hubState.activeSiemFormat}&limit=50 to stream live session events.`
      : `# Cổng xuất SIEM hiện chưa sẵn sàng (${hubState.siemErrorDetail || "ngoại tuyến"}).\n# Bật GET /api/audit/export?format=${hubState.activeSiemFormat}&limit=50 để xem trực tiếp sự kiện của phiên này.`;
    return;
  }
  if (!hubState.siemRawText.trim()) {
    codeEl.textContent = en
      ? `# No audit events recorded in this browser session yet.\n# Scan or disarm a PDF in the PDF Scanner tab, then refresh to inspect live ${meta.label} telemetry.`
      : `# Chưa có sự kiện nào được ghi nhận trong phiên trình duyệt này.\n# Hãy quét hoặc làm sạch một tệp PDF ở tab Quét tệp PDF rồi bấm Làm mới để xem dữ liệu ${meta.label}.`;
    return;
  }
  codeEl.textContent = hubState.siemRawText;
}

async function fetchSiemExport(format = hubState.activeSiemFormat) {
  const fmt = SIEM_FORMATS.has(format) ? format : "cef";
  hubState.activeSiemFormat = fmt;
  const token = ++hubState.siemReqToken;
  hubState.siemState = "loading";
  hubState.siemErrorDetail = "";
  renderSiemOutput();

  try {
    const res = await fetch(`/api/audit/export?format=${encodeURIComponent(fmt)}&limit=50`, {
      cache: "no-store",
    });
    if (token !== hubState.siemReqToken) return;
    if (!res.ok) {
      hubState.siemState = "offline";
      hubState.siemRawText = "";
      hubState.siemErrorDetail = `HTTP ${res.status}`;
      renderSiemOutput();
      return;
    }
    const contentType = String(res.headers.get("content-type") || "").toLowerCase();
    const raw = await res.text();
    if (token !== hubState.siemReqToken) return;
    let formatted = raw;
    if (raw.trim() && contentType.includes("json") && !contentType.includes("ndjson")) {
      try {
        formatted = JSON.stringify(JSON.parse(raw), null, 2);
      } catch {
        formatted = raw;
      }
    }
    hubState.siemRawText = formatted;
    hubState.siemState = "ready";
  } catch {
    if (token !== hubState.siemReqToken) return;
    hubState.siemState = "offline";
    hubState.siemRawText = "";
    hubState.siemErrorDetail = "network_error";
  }
  renderSiemOutput();
}

function downloadSiemExport() {
  const en = isEn();
  const fmt = hubState.activeSiemFormat;
  const meta = SIEM_META[fmt] || SIEM_META.cef;
  const content = hubState.siemRawText.trim();
  if (hubState.siemState !== "ready" || !content) {
    showToast(
      en
        ? "No live SIEM export data available yet. Scan a PDF or refresh first."
        : "Chưa có dữ liệu SIEM trực tiếp để tải xuống. Hãy quét tệp PDF hoặc làm mới trước.",
      "info",
    );
    return;
  }
  const blob = new Blob([hubState.siemRawText], { type: meta.mime });
  const url = URL.createObjectURL(blob);
  const link = dom("a", {
    href: url,
    download: `malpdf-session-audit.${meta.ext}`,
  });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  showToast(
    en ? `Downloaded ${meta.label} session export.` : `Đã tải xuống tệp xuất phiên chuẩn ${meta.label}.`,
    "success",
  );
}

function renderWebhookOutput() {
  const en = isEn();
  const sigEl = document.getElementById("integ-webhook-signature");
  const codeEl = document.getElementById("integ-webhook-output");
  if (!codeEl) return;

  if (hubState.webhookErrorDetail) {
    if (sigEl) sigEl.textContent = "--";
    codeEl.textContent = en
      ? `# Webhook dry-run endpoint unavailable (${hubState.webhookErrorDetail}).\n# Ensure POST /api/v1/webhook/test is enabled on the backend server.`
      : `# Cổng thử ký Webhook hiện chưa khả dụng (${hubState.webhookErrorDetail}).\n# Hãy đảm bảo máy chủ đã bật POST /api/v1/webhook/test.`;
    return;
  }

  if (!hubState.webhookResult) {
    if (sigEl) sigEl.textContent = "--";
    codeEl.textContent = t("integ_webhook_placeholder");
    return;
  }

  const data = hubState.webhookResult;
  const headers = data.headers && typeof data.headers === "object" ? data.headers : {};
  const signature = headers["X-MalPDF-Signature-256"] || headers["x-malpdf-signature-256"] || data.signature || "--";
  if (sigEl) sigEl.textContent = String(signature);

  const lines = [
    `# dry_run=${String(data.dry_run !== false)} | delivered=${String(Boolean(data.delivered))}${data.reason ? ` | reason=${data.reason}` : ""}`,
    `X-MalPDF-Signature-256: ${signature}`,
  ];
  if (headers["X-MalPDF-Timestamp"]) {
    lines.push(`X-MalPDF-Timestamp: ${headers["X-MalPDF-Timestamp"]}`);
  }
  if (headers["X-MalPDF-Event"]) {
    lines.push(`X-MalPDF-Event: ${headers["X-MalPDF-Event"]}`);
  }
  lines.push("", JSON.stringify(data.payload ?? data, null, 2));
  codeEl.textContent = lines.join("\n");
}

async function runWebhookDryRun() {
  const en = isEn();
  const btn = document.getElementById("btn-webhook-dryrun");
  const secretInput = document.getElementById("input-webhook-secret");
  const eventSelect = document.getElementById("select-webhook-event");
  const secret = String(secretInput?.value || "").trim() || DEFAULT_DEMO_SECRET;
  const eventType = String(eventSelect?.value || "THREAT_DETECTED").trim() || "THREAT_DETECTED";
  const token = ++hubState.webhookReqToken;

  if (btn) {
    btn.disabled = true;
    btn.setAttribute("aria-busy", "true");
  }
  hubState.webhookErrorDetail = "";

  try {
    const res = await fetch("/api/v1/webhook/test", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        dry_run: true,
        secret,
        event_type: eventType,
      }),
    });
    if (token !== hubState.webhookReqToken) return;
    if (!res.ok) {
      hubState.webhookResult = null;
      hubState.webhookErrorDetail = `HTTP ${res.status}`;
      renderWebhookOutput();
      showToast(
        en
          ? `Webhook dry-run unavailable (HTTP ${res.status}).`
          : `Cổng thử ký Webhook chưa sẵn sàng (HTTP ${res.status}).`,
        "warning",
      );
      return;
    }
    const data = await res.json();
    if (token !== hubState.webhookReqToken) return;
    hubState.webhookResult = data && typeof data === "object" ? data : null;
    hubState.webhookErrorDetail = "";
    renderWebhookOutput();
    showToast(
      en
        ? `Generated HMAC-SHA256 dry-run signature for ${eventType}.`
        : `Đã tạo chữ ký thử nghiệm HMAC-SHA256 cho sự kiện ${eventType}.`,
      "success",
    );
  } catch {
    if (token !== hubState.webhookReqToken) return;
    hubState.webhookResult = null;
    hubState.webhookErrorDetail = "network_error";
    renderWebhookOutput();
    showToast(en ? "Could not reach /api/v1/webhook/test." : "Không kết nối được tới /api/v1/webhook/test.", "warning");
  } finally {
    if (btn && token === hubState.webhookReqToken) {
      btn.disabled = false;
      btn.removeAttribute("aria-busy");
    }
  }
}

function renderBlueprintSnippets() {
  const origin = getRuntimeOrigin();
  const en = isEn();

  const restCode = document.getElementById("integ-code-rest");
  if (restCode) {
    restCode.textContent = en
      ? `# 1. Inspect API v1 capabilities & model metadata
curl -sS "${origin}/api/v1/capabilities" | jq .

# 2. Stateless PDF threat scan (JSON verdict + conformal set + SIEM bundle)
curl -sS -X POST "${origin}/api/v1/scan" \\
  -F "file=@document.pdf"

# 3. In-place CDR disarm (returns verified benign PDF binary)
curl -sS -X POST "${origin}/api/v1/disarm?response_format=pdf" \\
  -F "file=@suspicious.pdf" \\
  -o sanitized.pdf`
      : `# 1. Kiểm tra trạng thái & năng lực API v1
curl -sS "${origin}/api/v1/capabilities" | jq .

# 2. Quét PDF không trạng thái (trả JSON kết luận + Conformal + SIEM)
curl -sS -X POST "${origin}/api/v1/scan" \\
  -F "file=@document.pdf"

# 3. Làm sạch PDF tại chỗ (trả về tệp PDF đã xác minh an toàn)
curl -sS -X POST "${origin}/api/v1/disarm?response_format=pdf" \\
  -F "file=@suspicious.pdf" \\
  -o sanitized.pdf`;
  }

  const pyCode = document.getElementById("integ-code-sdk-py");
  if (pyCode) {
    pyCode.textContent = en
      ? `# integrations/sdk/python/malpdf_client.py (stdlib-only)
from integrations.sdk.python.malpdf_client import MalPDFClient

client = MalPDFClient(base_url="${origin}")
scan = client.scan_file("document.pdf")
print(scan["verdict"], scan["malware_probability"])

if scan["verdict"] == "MALICIOUS":
    clean_pdf = client.disarm_file("document.pdf", response_format="pdf")
    open("sanitized.pdf", "wb").write(clean_pdf)`
      : `# integrations/sdk/python/malpdf_client.py (chỉ dùng Python stdlib)
from integrations.sdk.python.malpdf_client import MalPDFClient

client = MalPDFClient(base_url="${origin}")
scan = client.scan_file("document.pdf")
print(scan["verdict"], scan["malware_probability"])

if scan["verdict"] == "MALICIOUS":
    clean_pdf = client.disarm_file("document.pdf", response_format="pdf")
    open("sanitized.pdf", "wb").write(clean_pdf)`;
  }

  const jsCode = document.getElementById("integ-code-sdk-js");
  if (jsCode) {
    jsCode.textContent = en
      ? `// integrations/sdk/js/malpdf-client.mjs (modern ESM fetch)
import { readFile, writeFile } from "node:fs/promises";
import { MalPDFClient } from "./integrations/sdk/js/malpdf-client.mjs";

const client = new MalPDFClient("${origin}");
const pdfBytes = await readFile("document.pdf");
const scan = await client.scanBytes(pdfBytes, { filename: "document.pdf" });

if (scan.verdict === "MALICIOUS") {
  const cleanBytes = await client.disarmBytes(pdfBytes, { filename: "document.pdf", responseFormat: "pdf" });
  await writeFile("sanitized.pdf", Buffer.from(cleanBytes));
}`
      : `// integrations/sdk/js/malpdf-client.mjs (ESM fetch hiện đại)
import { readFile, writeFile } from "node:fs/promises";
import { MalPDFClient } from "./integrations/sdk/js/malpdf-client.mjs";

const client = new MalPDFClient("${origin}");
const pdfBytes = await readFile("document.pdf");
const scan = await client.scanBytes(pdfBytes, { filename: "document.pdf" });

if (scan.verdict === "MALICIOUS") {
  const cleanBytes = await client.disarmBytes(pdfBytes, { filename: "document.pdf", responseFormat: "pdf" });
  await writeFile("sanitized.pdf", Buffer.from(cleanBytes));
}`;
  }

  const cliCode = document.getElementById("integ-code-cli");
  if (cliCode) {
    cliCode.textContent = en
      ? `# CI/CD scan with OASIS SARIF 2.1.0 output (exit 10 on threat, 20 on locked)
malpdf guard-scan ./docs --recursive --sarif malpdf.sarif --fail-on-threat

# In-place fail-closed CDR disarm from CLI
malpdf disarm suspicious.pdf -o clean.pdf --quarantine-dir ./quarantine

# Continuous Folder Guard watcher (auto-disarm + JSONL audit)
malpdf watch-dir \\
  --inbox ./inbox \\
  --clean-out ./clean \\
  --quarantine-out ./quarantine \\
  --audit-log ./events.jsonl`
      : `# Quét CI/CD xuất OASIS SARIF 2.1.0 (mã thoát 10: độc hại, 20: bị khóa)
malpdf guard-scan ./docs --recursive --sarif malpdf.sarif --fail-on-threat

# Làm sạch CDR tại chỗ từ dòng lệnh (chặn xuất nếu chưa an toàn)
malpdf disarm suspicious.pdf -o clean.pdf --quarantine-dir ./quarantine

# Trình giám sát thư mục tự động (Folder Guard + nhật ký JSONL)
malpdf watch-dir \\
  --inbox ./inbox \\
  --clean-out ./clean \\
  --quarantine-out ./quarantine \\
  --audit-log ./events.jsonl`;
  }

  const daemonsCode = document.getElementById("integ-code-daemons");
  if (daemonsCode) {
    daemonsCode.textContent = en
      ? `# Postfix Inline ESMTP Content-Filter Relay (10025 -> 10026)
python -m malpdf.daemons.smtp_relay \\
  --listen-host 127.0.0.1 --listen-port 10025 \\
  --upstream-host 127.0.0.1 --upstream-port 10026 \\
  --mode disarm-relay --quarantine-dir ./quarantine

# Squid Proxy RFC 3507 ICAP Server (:1344/malpdf, RESPMOD & REQMOD)
python -m malpdf.daemons.icap_server \\
  --listen-host 127.0.0.1 --listen-port 1344 \\
  --mode disarm

# Operator config templates:
#   integrations/postfix/master.cf.snippet
#   integrations/icap/squid.conf.snippet`
      : `# Bộ lọc thư trực tuyến Postfix ESMTP (10025 -> 10026)
python -m malpdf.daemons.smtp_relay \\
  --listen-host 127.0.0.1 --listen-port 10025 \\
  --upstream-host 127.0.0.1 --upstream-port 10026 \\
  --mode disarm-relay --quarantine-dir ./quarantine

# Máy chủ Squid Proxy ICAP chuẩn RFC 3507 (:1344/malpdf, RESPMOD & REQMOD)
python -m malpdf.daemons.icap_server \\
  --listen-host 127.0.0.1 --listen-port 1344 \\
  --mode disarm

# Tệp cấu hình mẫu cho vận hành:
#   integrations/postfix/master.cf.snippet
#   integrations/icap/squid.conf.snippet`;
  }

  const chromeCode = document.getElementById("integ-code-chrome");
  if (chromeCode) {
    chromeCode.textContent = en
      ? `# Chrome / Edge Extension (Manifest V3) — Load Unpacked
Extension folder : integrations/chrome_extension/
Active API Origin: ${origin}
Health check     : ${origin}/api/v1/capabilities
Scan endpoint    : ${origin}/api/v1/scan
CDR disarm       : ${origin}/api/v1/disarm?response_format=pdf`
      : `# Tiện ích Chrome / Edge (Manifest V3) — Tải thư mục giải nén
Thư mục tiện ích : integrations/chrome_extension/
Địa chỉ máy chủ  : ${origin}
Kiểm tra kết nối : ${origin}/api/v1/capabilities
Cổng quét PDF    : ${origin}/api/v1/scan
Làm sạch 1 chạm  : ${origin}/api/v1/disarm?response_format=pdf`;
  }
}

export function switchIntegrationsSnippetTab(tab) {
  const tablist = document.getElementById("integ-snippet-tablist");
  if (!tablist) return;
  hubState.activeSnippetTab = tab;
  updateTabs(tablist, tab, false);
  const activeTab = tablist.querySelector('[role="tab"][aria-selected="true"]');
  if (activeTab && typeof activeTab.scrollIntoView === "function") {
    activeTab.scrollIntoView({ block: "nearest", inline: "nearest" });
  }
}

export function wireIntegrationsHub({ wireTablist } = {}) {
  wireCopyCommands();
  if (hubState.wired) return;
  hubState.wired = true;

  const snippetTablist = document.getElementById("integ-snippet-tablist");
  if (snippetTablist && typeof wireTablist === "function") {
    wireTablist(snippetTablist, switchIntegrationsSnippetTab, { activateOnFocus: true });
    switchIntegrationsSnippetTab("rest");
  }

  document.getElementById("btn-refresh-integrations")?.addEventListener("click", () => {
    loadIntegrationsHub({ force: true });
  });

  document.getElementById("btn-download-siem-format")?.addEventListener("click", downloadSiemExport);
  document.getElementById("btn-webhook-dryrun")?.addEventListener("click", runWebhookDryRun);

  for (const btn of document.querySelectorAll("[data-siem-format]")) {
    btn.addEventListener("click", () => {
      const fmt = btn.dataset.siemFormat;
      if (fmt) fetchSiemExport(fmt);
    });
  }

  renderBlueprintSnippets();
  renderCapabilities();
  renderSiemOutput();
  renderWebhookOutput();
}

export function loadIntegrationsHub() {
  renderBlueprintSnippets();
  fetchCapabilities();
  fetchSiemExport(hubState.activeSiemFormat);
}

export function relocalizeIntegrationsHub() {
  renderCapabilities();
  renderSiemOutput();
  renderWebhookOutput();
  renderBlueprintSnippets();
}
