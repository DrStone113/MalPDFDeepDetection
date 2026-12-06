const DEFAULT_ENDPOINT_URL = "https://drstone113-malpdfdetection.hf.space";
const MAX_PDF_BYTES = 25 * 1024 * 1024;
const PDF_MAGIC_WINDOW = 1024;
const PDF_MAGIC_BYTES = Object.freeze([0x25, 0x50, 0x44, 0x46, 0x2d]);
const CONTEXT_MENU_ID = "malpdf-scan-pdf-link";
const FETCH_TIMEOUT_MS = 30000;

const BADGE_STYLES = Object.freeze({
  BENIGN: Object.freeze({ text: "SAFE", color: "#15803d" }),
  MALICIOUS: Object.freeze({ text: "RISK", color: "#dc2626" }),
  UNAVAILABLE: Object.freeze({ text: "LOCK", color: "#d97706" }),
  SCANNING: Object.freeze({ text: "...", color: "#0052a8" }),
  ERROR: Object.freeze({ text: "ERR", color: "#475569" }),
});

export function normalizeLang(value) {
  return typeof value === "string" && value.trim().toLowerCase() === "en" ? "en" : "vi";
}

export function normalizeEndpointUrl(rawUrl) {
  const candidate = typeof rawUrl === "string" && rawUrl.trim() ? rawUrl.trim() : DEFAULT_ENDPOINT_URL;
  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error("Invalid endpoint URL");
  }
  if (parsed.username || parsed.password) {
    throw new Error("Endpoint URL must not include embedded credentials");
  }
  const isHttps = parsed.protocol === "https:";
  const isLocalHttp =
    parsed.protocol === "http:" && (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost");
  if (!isHttps && !isLocalHttp) {
    throw new Error("Endpoint URL must use https:// or local http://127.0.0.1 / http://localhost");
  }
  const pathname = parsed.pathname.replace(/\/+$/, "");
  return `${parsed.origin}${pathname}`;
}

export function validatePdfLinkUrl(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) {
    throw new Error("Missing PDF URL");
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error("Invalid PDF URL");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Unsupported URL scheme: ${parsed.protocol}`);
  }
  return parsed.toString();
}

export function hasPdfMagicHeader(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength < PDF_MAGIC_BYTES.length) {
    return false;
  }
  const limit = Math.min(bytes.byteLength, PDF_MAGIC_WINDOW) - PDF_MAGIC_BYTES.length;
  for (let offset = 0; offset <= limit; offset += 1) {
    let matched = true;
    for (let idx = 0; idx < PDF_MAGIC_BYTES.length; idx += 1) {
      if (bytes[offset + idx] !== PDF_MAGIC_BYTES[idx]) {
        matched = false;
        break;
      }
    }
    if (matched) {
      return true;
    }
  }
  return false;
}

export function derivePdfFilename(urlString) {
  try {
    const parsed = new URL(urlString);
    const segment = decodeURIComponent(parsed.pathname.split("/").filter(Boolean).pop() || "");
    const cleaned = segment.replace(/[^A-Za-z0-9._-]/g, "_").replace(/^\.+/, "");
    if (cleaned) {
      return cleaned.toLowerCase().endsWith(".pdf") ? cleaned.slice(0, 120) : `${cleaned.slice(0, 116)}.pdf`;
    }
  } catch {
    // Fall through to default safe filename.
  }
  return "document.pdf";
}

export function badgeForVerdict(verdict) {
  const normalized = typeof verdict === "string" ? verdict.trim().toUpperCase() : "";
  return BADGE_STYLES[normalized] || BADGE_STYLES.ERROR;
}

export async function readApiKeyFromSession() {
  if (typeof chrome === "undefined" || !chrome.storage?.session?.get) {
    return "";
  }
  try {
    const data = await chrome.storage.session.get("apiKey");
    return typeof data?.apiKey === "string" ? data.apiKey.trim() : "";
  } catch {
    return "";
  }
}

export async function readStoredSettings() {
  const defaults = {
    endpointUrl: DEFAULT_ENDPOINT_URL,
    lang: "vi",
    theme: "system",
    lastScan: null,
  };
  let local = defaults;
  if (typeof chrome !== "undefined" && chrome.storage?.local?.get) {
    try {
      const stored = await chrome.storage.local.get(["endpointUrl", "lang", "theme", "lastScan"]);
      local = {
        endpointUrl:
          typeof stored?.endpointUrl === "string" && stored.endpointUrl.trim()
            ? stored.endpointUrl.trim()
            : DEFAULT_ENDPOINT_URL,
        lang: normalizeLang(stored?.lang),
        theme: stored?.theme === "light" || stored?.theme === "dark" ? stored.theme : "system",
        lastScan: stored?.lastScan && typeof stored.lastScan === "object" ? stored.lastScan : null,
      };
    } catch {
      local = defaults;
    }
  }
  const apiKey = await readApiKeyFromSession();
  return { ...local, apiKey };
}

export async function persistLastScan(summary) {
  if (typeof chrome === "undefined" || !chrome.storage?.local?.set) {
    return;
  }
  await chrome.storage.local.set({ lastScan: summary });
}

export async function updateActionBadge(verdict, detailLabel = "") {
  if (typeof chrome === "undefined" || !chrome.action) {
    return;
  }
  const style = badgeForVerdict(verdict);
  try {
    if (chrome.action.setBadgeText) {
      await chrome.action.setBadgeText({ text: style.text });
    }
    if (chrome.action.setBadgeBackgroundColor) {
      await chrome.action.setBadgeBackgroundColor({ color: style.color });
    }
    if (chrome.action.setBadgeTextColor) {
      await chrome.action.setBadgeTextColor({ color: "#ffffff" });
    }
    if (chrome.action.setTitle) {
      const title = detailLabel
        ? `MalPDF DeepDetection: ${style.text} (${detailLabel})`
        : `MalPDF DeepDetection: ${style.text}`;
      await chrome.action.setTitle({ title });
    }
  } catch {
    // Ignore badge update failures in constrained test environments.
  }
}

export function compactScanSummary(payload, extras = {}) {
  const rawTaxonomy =
    payload?.threat_taxonomy && typeof payload.threat_taxonomy === "object" ? payload.threat_taxonomy : null;
  const mlPredictions = Array.isArray(rawTaxonomy?.ml_label_predictions)
    ? rawTaxonomy.ml_label_predictions.slice(0, 12).map((item) => ({
        id: String(item?.id || item?.analyzer || ""),
        analyzer: String(item?.analyzer || item?.id || ""),
        label_vi: typeof item?.label_vi === "string" ? item.label_vi : "",
        evidence_status: typeof item?.evidence_status === "string" ? item.evidence_status : "",
        probability_pct: Number.isFinite(Number(item?.probability_pct)) ? Number(item.probability_pct) : null,
        detected: Boolean(item?.detected),
        model_flagged: Boolean(item?.model_flagged),
      }))
    : [];

  const compactTaxonomy = rawTaxonomy
    ? {
        threat_label: typeof rawTaxonomy.threat_label === "string" ? rawTaxonomy.threat_label : "",
        threat_title_vi: typeof rawTaxonomy.threat_title_vi === "string" ? rawTaxonomy.threat_title_vi : "",
        detected_count: Number.isFinite(Number(rawTaxonomy.detected_count)) ? Number(rawTaxonomy.detected_count) : 0,
        ml_label_predictions: mlPredictions,
        heads: rawTaxonomy.heads && typeof rawTaxonomy.heads === "object" ? rawTaxonomy.heads : undefined,
        scores: rawTaxonomy.scores && typeof rawTaxonomy.scores === "object" ? rawTaxonomy.scores : undefined,
      }
    : null;

  const rawConformal = payload?.conformal && typeof payload.conformal === "object" ? payload.conformal : null;
  const compactConformal = rawConformal
    ? {
        prediction_set: Array.isArray(rawConformal.prediction_set)
          ? rawConformal.prediction_set.map((item) => String(item))
          : [],
        conformal_state: typeof rawConformal.conformal_state === "string" ? rawConformal.conformal_state : "",
        p_benign: Number.isFinite(Number(rawConformal.p_benign)) ? Number(rawConformal.p_benign) : null,
        p_malicious: Number.isFinite(Number(rawConformal.p_malicious)) ? Number(rawConformal.p_malicious) : null,
        confidence: Number.isFinite(Number(rawConformal.confidence)) ? Number(rawConformal.confidence) : null,
        reject_for_cdr: Boolean(rawConformal.reject_for_cdr),
      }
    : null;

  return {
    sha256: typeof payload?.sha256 === "string" ? payload.sha256 : "",
    file_name:
      typeof payload?.file_name === "string" && payload.file_name.trim()
        ? payload.file_name.trim()
        : extras.fileName || "document.pdf",
    file_size_bytes: Number.isFinite(Number(payload?.file_size_bytes))
      ? Number(payload.file_size_bytes)
      : extras.fileSizeBytes || 0,
    verdict: typeof payload?.verdict === "string" ? payload.verdict.trim().toUpperCase() : "UNAVAILABLE",
    malware_probability:
      payload?.malware_probability === null || payload?.malware_probability === undefined
        ? null
        : Number.isFinite(Number(payload.malware_probability))
          ? Number(payload.malware_probability)
          : null,
    raw_model_probability:
      payload?.raw_model_probability === null || payload?.raw_model_probability === undefined
        ? null
        : Number.isFinite(Number(payload.raw_model_probability))
          ? Number(payload.raw_model_probability)
          : null,
    score_source: typeof payload?.score_source === "string" ? payload.score_source : "",
    policy_override: payload?.policy_override ?? null,
    confidence: typeof payload?.confidence === "string" ? payload.confidence : "",
    is_ood: typeof payload?.is_ood === "boolean" ? payload.is_ood : null,
    ood_score:
      payload?.ood_score === null || payload?.ood_score === undefined
        ? null
        : Number.isFinite(Number(payload.ood_score))
          ? Number(payload.ood_score)
          : null,
    latency_ms: Number.isFinite(Number(payload?.latency_ms)) ? Number(payload.latency_ms) : null,
    conformal: compactConformal,
    threat_taxonomy: compactTaxonomy,
    forensic_summary:
      typeof payload?.forensic_summary === "string"
        ? payload.forensic_summary.slice(0, 600)
        : payload?.forensic_summary && typeof payload.forensic_summary === "object"
          ? payload.forensic_summary
          : null,
    siem: {
      cef: typeof payload?.siem?.cef === "string" ? payload.siem.cef.slice(0, 4096) : "",
    },
    sourceUrl: typeof extras.sourceUrl === "string" ? extras.sourceUrl : "",
    scannedAt: extras.scannedAt || new Date().toISOString(),
    error: null,
  };
}

export async function fetchBoundedPdfBytes(rawUrl, fetchImpl = fetch) {
  const safeUrl = validatePdfLinkUrl(rawUrl);
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    const response = await fetchImpl(safeUrl, {
      method: "GET",
      credentials: "omit",
      signal: controller.signal,
    });
    if (!response.ok) {
      throw new Error(`Failed to download PDF (HTTP ${response.status})`);
    }
    const contentLengthHeader = response.headers?.get?.("content-length");
    if (contentLengthHeader) {
      const declaredSize = Number(contentLengthHeader);
      if (Number.isFinite(declaredSize) && declaredSize > MAX_PDF_BYTES) {
        throw new Error("PDF exceeds 25 MiB limit");
      }
    }

    let bytes;
    if (response.body && typeof response.body.getReader === "function") {
      const reader = response.body.getReader();
      const chunks = [];
      let total = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
        total += chunk.byteLength;
        if (total > MAX_PDF_BYTES) {
          await reader.cancel();
          throw new Error("PDF exceeds 25 MiB limit");
        }
        chunks.push(chunk);
      }
      bytes = new Uint8Array(total);
      let offset = 0;
      for (const chunk of chunks) {
        bytes.set(chunk, offset);
        offset += chunk.byteLength;
      }
    } else {
      const buffer = await response.arrayBuffer();
      if (buffer.byteLength > MAX_PDF_BYTES) {
        throw new Error("PDF exceeds 25 MiB limit");
      }
      bytes = new Uint8Array(buffer);
    }

    if (bytes.byteLength === 0) {
      throw new Error("Downloaded PDF is empty");
    }
    if (!hasPdfMagicHeader(bytes)) {
      throw new Error("Target file is not a valid PDF (missing magic header)");
    }
    return {
      bytes,
      fileName: derivePdfFilename(safeUrl),
      url: safeUrl,
    };
  } finally {
    clearTimeout(timeoutId);
  }
}

export async function scanPdfBytesViaApi(options, fetchImpl = fetch) {
  const { bytes, fileName, endpointUrl, apiKey = "", sourceUrl = "" } = options;
  if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0) {
    throw new Error("Empty PDF payload");
  }
  if (bytes.byteLength > MAX_PDF_BYTES) {
    throw new Error("PDF exceeds 25 MiB limit");
  }
  if (!hasPdfMagicHeader(bytes)) {
    throw new Error("File is not a valid PDF (missing magic header)");
  }
  const baseUrl = normalizeEndpointUrl(endpointUrl);
  const formData = new FormData();
  const safeName = typeof fileName === "string" && fileName.trim() ? fileName.trim() : "document.pdf";
  formData.append("file", new Blob([bytes], { type: "application/pdf" }), safeName);

  const headers = {};
  if (typeof apiKey === "string" && apiKey.trim()) {
    headers["X-API-Key"] = apiKey.trim();
  }

  const response = await fetchImpl(`${baseUrl}/api/v1/scan`, {
    method: "POST",
    headers,
    body: formData,
    credentials: "omit",
  });

  if (!response.ok) {
    let detail = `HTTP ${response.status}`;
    try {
      const errBody = await response.json();
      if (typeof errBody?.detail === "string" && errBody.detail.trim()) {
        detail = `${detail}: ${errBody.detail.trim()}`;
      }
    } catch {
      // Non-JSON error body.
    }
    throw new Error(`Scan request failed (${detail})`);
  }

  const payload = await response.json();
  const summary = compactScanSummary(payload, {
    fileName: safeName,
    fileSizeBytes: bytes.byteLength,
    sourceUrl,
  });
  await updateActionBadge(summary.verdict, summary.file_name);
  await persistLastScan(summary);
  return summary;
}

export async function pingCapabilities(endpointUrl, apiKey = "", fetchImpl = fetch) {
  const baseUrl = normalizeEndpointUrl(endpointUrl);
  const headers = {};
  if (typeof apiKey === "string" && apiKey.trim()) {
    headers["X-API-Key"] = apiKey.trim();
  }
  const response = await fetchImpl(`${baseUrl}/api/v1/capabilities`, {
    method: "GET",
    headers,
    credentials: "omit",
  });
  if (!response.ok) {
    throw new Error(`Capabilities check failed (HTTP ${response.status})`);
  }
  return await response.json();
}

export async function handleScanUrl(rawUrl, overrides = {}, fetchImpl = fetch) {
  const settings = await readStoredSettings();
  const endpointUrl = overrides.endpointUrl || settings.endpointUrl;
  const apiKey = typeof overrides.apiKey === "string" ? overrides.apiKey : settings.apiKey;
  await updateActionBadge("SCANNING", derivePdfFilename(rawUrl || ""));
  try {
    const downloaded = await fetchBoundedPdfBytes(rawUrl, fetchImpl);
    const result = await scanPdfBytesViaApi(
      {
        bytes: downloaded.bytes,
        fileName: downloaded.fileName,
        endpointUrl,
        apiKey,
        sourceUrl: downloaded.url,
      },
      fetchImpl,
    );
    return { ok: true, result };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    await updateActionBadge("ERROR", message);
    const errorRecord = {
      file_name: derivePdfFilename(rawUrl || ""),
      verdict: "ERROR",
      sourceUrl: typeof rawUrl === "string" ? rawUrl : "",
      scannedAt: new Date().toISOString(),
      error: message,
    };
    await persistLastScan(errorRecord);
    return { ok: false, error: message };
  }
}

export async function registerContextMenu() {
  if (typeof chrome === "undefined" || !chrome.contextMenus?.create) {
    return;
  }
  try {
    if (chrome.contextMenus.removeAll) {
      await new Promise((resolve) => {
        let settled = false;
        const finish = () => {
          if (!settled) {
            settled = true;
            resolve();
          }
        };
        try {
          const maybePromise = chrome.contextMenus.removeAll(finish);
          if (maybePromise && typeof maybePromise.catch === "function") {
            maybePromise.catch(() => {}).finally(finish);
          }
        } catch {
          finish();
        }
      });
    }
  } catch {
    // Ignore removeAll errors when menu list is already empty.
  }
  chrome.contextMenus.create({
    id: CONTEXT_MENU_ID,
    title: "Scan PDF with MalPDF DeepDetection",
    contexts: ["link"],
    targetUrlPatterns: ["http://*/*.pdf*", "https://*/*.pdf*"],
  });
}

async function onInstalledHandler() {
  if (typeof chrome !== "undefined" && chrome.storage?.local?.get && chrome.storage?.local?.set) {
    try {
      const current = await chrome.storage.local.get(["endpointUrl", "lang"]);
      const updates = {};
      if (typeof current?.endpointUrl !== "string" || !current.endpointUrl.trim()) {
        updates.endpointUrl = DEFAULT_ENDPOINT_URL;
      }
      if (typeof current?.lang !== "string" || !current.lang.trim()) {
        updates.lang = "vi";
      }
      if (Object.keys(updates).length > 0) {
        await chrome.storage.local.set(updates);
      }
    } catch {
      // Ignore storage init errors.
    }
  }
  await registerContextMenu();
}

async function onContextMenuClickHandler(info) {
  if (!info || info.menuItemId !== CONTEXT_MENU_ID) {
    return;
  }
  await handleScanUrl(info.linkUrl);
}

function onRuntimeMessageHandler(message, _sender, sendResponse) {
  (async () => {
    try {
      if (!message || typeof message !== "object") {
        sendResponse({ ok: false, error: "Invalid message" });
        return;
      }
      if (message.type === "SCAN_URL") {
        const outcome = await handleScanUrl(message.url, {
          endpointUrl: message.endpointUrl,
          apiKey: message.apiKey,
        });
        sendResponse(outcome);
        return;
      }
      if (message.type === "SET_BADGE") {
        await updateActionBadge(message.verdict, message.fileName || "");
        sendResponse({ ok: true });
        return;
      }
      if (message.type === "PING_CAPABILITIES") {
        const settings = await readStoredSettings();
        const data = await pingCapabilities(
          message.endpointUrl || settings.endpointUrl,
          typeof message.apiKey === "string" ? message.apiKey : settings.apiKey,
        );
        sendResponse({ ok: true, capabilities: data });
        return;
      }
      if (message.type === "GET_STATE") {
        const settings = await readStoredSettings();
        sendResponse({
          ok: true,
          endpointUrl: settings.endpointUrl,
          lang: settings.lang,
          theme: settings.theme,
          lastScan: settings.lastScan,
          hasApiKey: Boolean(settings.apiKey),
        });
        return;
      }
      sendResponse({ ok: false, error: `Unknown message type: ${String(message.type)}` });
    } catch (error) {
      const errMsg = error instanceof Error ? error.message : String(error);
      sendResponse({ ok: false, error: errMsg });
    }
  })();
  return true;
}

if (typeof chrome !== "undefined" && chrome.runtime) {
  if (chrome.runtime.onInstalled?.addListener) {
    chrome.runtime.onInstalled.addListener(onInstalledHandler);
  }
  if (chrome.contextMenus?.onClicked?.addListener) {
    chrome.contextMenus.onClicked.addListener(onContextMenuClickHandler);
  }
  if (chrome.runtime.onMessage?.addListener) {
    chrome.runtime.onMessage.addListener(onRuntimeMessageHandler);
  }
}

export {
  BADGE_STYLES,
  CONTEXT_MENU_ID,
  DEFAULT_ENDPOINT_URL,
  MAX_PDF_BYTES,
  onContextMenuClickHandler,
  onInstalledHandler,
  onRuntimeMessageHandler,
  PDF_MAGIC_BYTES,
  PDF_MAGIC_WINDOW,
};
