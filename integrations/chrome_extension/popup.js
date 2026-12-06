(() => {
  const HF_ENDPOINT = "https://drstone113-malpdfdetection.hf.space";
  const LOCAL_ENDPOINT = "http://127.0.0.1:7860";
  const MAX_PDF_BYTES = 25 * 1024 * 1024;
  const PDF_MAGIC_WINDOW = 1024;
  const PDF_MAGIC_BYTES = [0x25, 0x50, 0x44, 0x46, 0x2d];

  const TAXONOMY_HEADS = [
    { id: "auto_open_trigger", vi: "Tự chạy khi mở", en: "Auto-Open" },
    { id: "obfuscated_payload", vi: "Mã làm rối", en: "Obfuscated" },
    { id: "js_script_exec", vi: "Thực thi JS", en: "JS Exec" },
    { id: "active_form_or_exploit", vi: "XFA / Lỗ hổng", en: "XFA / Exploit" },
    { id: "embedded_dropper_or_launch", vi: "Tệp nhúng / Launch", en: "Dropper / Launch" },
    { id: "buffer_loop_staging", vi: "Vòng lặp Heap", en: "Heap Staging" },
    { id: "suspicious_uri_redirect", vi: "Liên kết đáng ngờ", en: "Suspicious URI" },
    { id: "structural_parser_evasion", vi: "Né trình phân tích", en: "Parser Evasion" },
  ];

  const I18N = {
    vi: {
      brand_subtitle: "Bảo vệ & Làm sạch tệp PDF",
      health_check_aria: "Kiểm tra trạng thái máy chủ",
      theme_toggle_aria: "Chuyển giao diện sáng tối",
      lang_toggle_aria: "Chuyển ngôn ngữ sang tiếng Anh",
      lang_toggle_label: "EN",
      endpoint_section_title: "Kết nối API v1",
      endpoint_preset_label: "Chọn máy chủ",
      preset_hf: "HF Space Live",
      preset_local: "Local (127.0.0.1:7860)",
      preset_custom: "URL tùy chỉnh",
      btn_ping: "Kiểm tra",
      btn_refresh_aria: "Kiểm tra kết nối",
      endpoint_url_label: "Địa chỉ máy chủ",
      api_key_label: "Khóa API (tùy chọn)",
      api_key_session_only: "Chỉ lưu phiên",
      api_key_placeholder: "X-API-Key (không lưu ổ đĩa)",
      scan_section_title: "Quét tệp PDF",
      dropzone_title: "Kéo thả PDF hoặc bấm chọn tệp",
      dropzone_sub: "Phân tích tĩnh không mở tệp · POST /api/v1/scan",
      btn_scan_active_tab: "Quét PDF từ tab hiện tại",
      kpi_prob_label: "Xác suất hiệu chuẩn",
      kpi_conformal_label: "Tập Conformal",
      kpi_confidence_label: "Độ tin cậy / OOD",
      taxonomy_heading: "Phân loại 8 nhánh mối đe dọa",
      btn_copy_cef: "Sao chép CEF",
      btn_copied_cef: "Đã sao chép CEF",
      btn_disarm_pdf: "Làm sạch & Tải PDF (CDR)",
      btn_disarming: "Đang làm sạch...",
      open_dashboard: "Mở Bảng điều khiển Pháp y Đầy đủ",
      health_online: "ONLINE",
      health_offline: "OFFLINE",
      health_checking: "...",
      capabilities_checking: "Đang kiểm tra...",
      capabilities_offline: "Không kết nối được",
      auth_public: "Công khai",
      auth_key: "Cần API Key",
      verdict_BENIGN: "AN TOÀN (BENIGN)",
      verdict_MALICIOUS: "NGUY HIỂM (MALICIOUS)",
      verdict_UNAVAILABLE: "KHÓA / CHƯA RÕ",
      verdict_ERROR: "LỖI QUÉT",
      ood_in: "Trong phân phối",
      ood_out: "Ngoài phân phối (OOD)",
      ood_na: "Chưa đo OOD",
      conformal_na: "Chưa có tập",
      status_scanning: 'Đang quét "{name}"...',
      status_scan_done: 'Hoàn tất quét "{name}" — Kết luận: {verdict}.',
      status_disarming: 'Đang làm sạch CDR cho "{name}"...',
      status_disarm_done: 'Đã làm sạch & tải xuống "{name}".',
      status_quarantine:
        "Cách ly an toàn (422 CDR): Không tải xuống vì không vượt qua kiểm định sau làm sạch ({detail}).",
      status_cef_copied: "Đã sao chép dòng nhật ký CEF vào bộ nhớ tạm.",
      status_cef_failed: "Không thể sao chép CEF vào bộ nhớ tạm.",
      status_invalid_endpoint:
        "URL máy chủ không hợp lệ. Chỉ chấp nhận https:// hoặc http://127.0.0.1 / http://localhost.",
      status_not_pdf: "Tệp không hợp lệ: không tìm thấy chữ ký %PDF- trong 1024 byte đầu.",
      status_too_large: "Tệp vượt quá giới hạn 25 MiB.",
      status_empty_file: "Tệp PDF trống.",
      status_no_active_tab_pdf:
        "Tab hiện tại không phải đường dẫn PDF (http/https). Hãy mở tệp PDF hoặc chuột phải vào liên kết PDF.",
      status_need_file_for_disarm: "Hãy chọn lại tệp PDF cục bộ hoặc quét từ tab để chạy làm sạch CDR.",
      status_api_error: "Yêu cầu API thất bại: {detail}",
      meta_flagged: "{count}/8 dấu hiệu",
    },
    en: {
      brand_subtitle: "PDF Threat Guard & CDR",
      health_check_aria: "Check server capabilities",
      theme_toggle_aria: "Toggle light and dark theme",
      lang_toggle_aria: "Switch interface language to Vietnamese",
      lang_toggle_label: "VI",
      endpoint_section_title: "API v1 Connection",
      endpoint_preset_label: "Endpoint preset",
      preset_hf: "HF Space Live",
      preset_local: "Local (127.0.0.1:7860)",
      preset_custom: "Custom URL",
      btn_ping: "Check",
      btn_refresh_aria: "Refresh connection",
      endpoint_url_label: "Endpoint URL",
      api_key_label: "API Key (optional)",
      api_key_session_only: "Session only",
      api_key_placeholder: "X-API-Key (never saved to disk)",
      scan_section_title: "Scan PDF",
      dropzone_title: "Drop a PDF or choose a file",
      dropzone_sub: "Static inspection without opening · POST /api/v1/scan",
      btn_scan_active_tab: "Scan Active Tab PDF",
      kpi_prob_label: "Calibrated Prob.",
      kpi_conformal_label: "Mondrian Set",
      kpi_confidence_label: "Confidence / OOD",
      taxonomy_heading: "8-Head Threat Taxonomy",
      btn_copy_cef: "Copy CEF",
      btn_copied_cef: "Copied CEF",
      btn_disarm_pdf: "Disarm & Download Safe PDF",
      btn_disarming: "Disarming...",
      open_dashboard: "Open Full Forensic Dashboard",
      health_online: "ONLINE",
      health_offline: "OFFLINE",
      health_checking: "...",
      capabilities_checking: "Checking...",
      capabilities_offline: "Unreachable",
      auth_public: "Public",
      auth_key: "API Key",
      verdict_BENIGN: "BENIGN",
      verdict_MALICIOUS: "MALICIOUS",
      verdict_UNAVAILABLE: "UNAVAILABLE",
      verdict_ERROR: "ERROR",
      ood_in: "In-Distribution",
      ood_out: "Out-of-Distribution",
      ood_na: "OOD N/A",
      conformal_na: "Unavailable",
      status_scanning: 'Scanning "{name}"...',
      status_scan_done: 'Scan complete for "{name}" — Verdict: {verdict}.',
      status_disarming: 'Running fail-closed CDR on "{name}"...',
      status_disarm_done: 'Disarmed & downloaded "{name}".',
      status_quarantine:
        "Fail-closed quarantine (422 CDR): Download blocked because post-CDR verification failed ({detail}).",
      status_cef_copied: "Copied CEF telemetry line to clipboard.",
      status_cef_failed: "Unable to copy CEF telemetry to clipboard.",
      status_invalid_endpoint:
        "Invalid endpoint URL. Only https:// or local http://127.0.0.1 / http://localhost are allowed.",
      status_not_pdf: "Invalid file: missing %PDF- magic header within the first 1024 bytes.",
      status_too_large: "PDF exceeds the 25 MiB size limit.",
      status_empty_file: "Selected PDF file is empty.",
      status_no_active_tab_pdf: "Active tab is not an http(s) PDF URL. Open a PDF tab or right-click a PDF link.",
      status_need_file_for_disarm: "Re-select the local PDF or scan an active PDF tab before running CDR disarm.",
      status_api_error: "API request failed: {detail}",
      meta_flagged: "{count}/8 flagged",
    },
  };

  const state = {
    lang: "vi",
    theme: "system",
    endpointUrl: HF_ENDPOINT,
    apiKey: "",
    capabilities: null,
    capabilitiesOnline: null,
    lastScan: null,
    currentFile: null,
    busy: false,
    statusState: null,
  };

  function el(id) {
    return document.getElementById(id);
  }

  function t(key, vars = {}) {
    const dict = I18N[state.lang] || I18N.vi;
    const raw = dict[key] ?? I18N.en[key] ?? key;
    return String(raw).replace(/\{(\w+)\}/g, (_match, name) => (vars[name] !== undefined ? String(vars[name]) : ""));
  }

  function normalizeLang(value) {
    return typeof value === "string" && value.trim().toLowerCase() === "en" ? "en" : "vi";
  }

  function normalizeEndpointUrl(rawUrl) {
    const candidate = typeof rawUrl === "string" && rawUrl.trim() ? rawUrl.trim() : HF_ENDPOINT;
    let parsed;
    try {
      parsed = new URL(candidate);
    } catch {
      return null;
    }
    if (parsed.username || parsed.password) {
      return null;
    }
    const isHttps = parsed.protocol === "https:";
    const isLocalHttp =
      parsed.protocol === "http:" && (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost");
    if (!isHttps && !isLocalHttp) {
      return null;
    }
    const pathname = parsed.pathname.replace(/\/+$/, "");
    return `${parsed.origin}${pathname}`;
  }

  function presetForUrl(url) {
    if (url === HF_ENDPOINT) {
      return "hf";
    }
    if (url === LOCAL_ENDPOINT) {
      return "local";
    }
    return "custom";
  }

  function hasPdfMagicHeader(bytes) {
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

  function formatBytes(size) {
    const n = Number(size);
    if (!Number.isFinite(n) || n <= 0) {
      return "0 B";
    }
    if (n < 1024) {
      return `${n} B`;
    }
    if (n < 1024 * 1024) {
      return `${(n / 1024).toFixed(1)} KiB`;
    }
    return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
  }

  function sanitizeDownloadName(fileName) {
    const base = String(fileName || "document.pdf")
      .split(/[\\/]/)
      .pop()
      .replace(/[^A-Za-z0-9._-]/g, "_")
      .replace(/^\.+/, "");
    const core = base || "document.pdf";
    const withExt = core.toLowerCase().endsWith(".pdf") ? core : `${core}.pdf`;
    return withExt.toLowerCase().startsWith("sanitized_") ? withExt : `sanitized_${withExt}`;
  }

  async function storageLocalGet(keys) {
    if (typeof chrome !== "undefined" && chrome.storage?.local?.get) {
      try {
        return await chrome.storage.local.get(keys);
      } catch {
        return {};
      }
    }
    return {};
  }

  async function storageLocalSet(payload) {
    if (typeof chrome !== "undefined" && chrome.storage?.local?.set) {
      try {
        await chrome.storage.local.set(payload);
      } catch {
        // Ignore storage errors in constrained shims.
      }
    }
  }

  async function storageSessionGetApiKey() {
    if (typeof chrome !== "undefined" && chrome.storage?.session?.get) {
      try {
        const res = await chrome.storage.session.get("apiKey");
        return typeof res?.apiKey === "string" ? res.apiKey : "";
      } catch {
        return "";
      }
    }
    return "";
  }

  async function storageSessionSetApiKey(value) {
    if (typeof chrome !== "undefined" && chrome.storage?.session?.set) {
      try {
        await chrome.storage.session.set({ apiKey: String(value || "") });
      } catch {
        // Never fall back to chrome.storage.local for API keys.
      }
    }
  }

  async function notifyBadge(verdict, fileName) {
    if (typeof chrome !== "undefined" && chrome.runtime?.sendMessage) {
      try {
        await chrome.runtime.sendMessage({ type: "SET_BADGE", verdict, fileName });
      } catch {
        // Ignore if service worker listener is unavailable in standalone popup tests.
      }
    }
  }

  function setStatus(tone, key, vars = {}) {
    state.statusState = key ? { tone, key, vars } : null;
    renderStatus();
  }

  function renderStatus() {
    const banner = el("status-banner");
    if (!banner) {
      return;
    }
    if (!state.statusState) {
      banner.hidden = true;
      banner.textContent = "";
      banner.removeAttribute("data-tone");
      return;
    }
    banner.hidden = false;
    banner.setAttribute("data-tone", state.statusState.tone || "info");
    banner.textContent = t(state.statusState.key, state.statusState.vars);
  }

  function applyTheme(theme) {
    const normalized = theme === "light" || theme === "dark" ? theme : "system";
    state.theme = normalized;
    document.documentElement.setAttribute("data-theme", normalized);
  }

  function updateDashboardLink() {
    const link = el("link-open-dashboard");
    if (!link) {
      return;
    }
    const valid = normalizeEndpointUrl(state.endpointUrl) || HF_ENDPOINT;
    link.setAttribute("href", `${valid}/ui`);
  }

  function renderCapabilities() {
    const badge = el("health-badge");
    const text = el("health-text");
    const meta = el("capabilities-meta");
    if (!badge || !text || !meta) {
      return;
    }
    if (state.capabilitiesOnline === true && state.capabilities) {
      badge.setAttribute("data-state", "online");
      text.textContent = t("health_online");
      const version = state.capabilities.model_version ? String(state.capabilities.model_version) : "v4";
      const authLabel = state.capabilities.auth_mode === "api_key_required" ? t("auth_key") : t("auth_public");
      meta.textContent = `${version} · ${authLabel}`;
      badge.setAttribute("title", `${state.endpointUrl} (${version})`);
      return;
    }
    if (state.capabilitiesOnline === false) {
      badge.setAttribute("data-state", "offline");
      text.textContent = t("health_offline");
      meta.textContent = t("capabilities_offline");
      badge.setAttribute("title", state.endpointUrl);
      return;
    }
    badge.setAttribute("data-state", "checking");
    text.textContent = t("health_checking");
    meta.textContent = t("capabilities_checking");
  }

  function extractHeadMap(taxonomy) {
    const map = new Map();
    if (!taxonomy || typeof taxonomy !== "object") {
      return map;
    }
    if (Array.isArray(taxonomy.ml_label_predictions)) {
      for (const item of taxonomy.ml_label_predictions) {
        const key = String(item?.id || item?.analyzer || "").trim();
        if (!key) {
          continue;
        }
        const rawPct =
          item?.probability_pct !== undefined && item?.probability_pct !== null
            ? Number(item.probability_pct)
            : item?.probability !== undefined && item?.probability !== null
              ? Number(item.probability) * 100
              : Number.NaN;
        const active =
          Boolean(item?.detected) ||
          Boolean(item?.model_flagged) ||
          String(item?.evidence_status || "").toLowerCase() === "observed";
        map.set(key, {
          active,
          pct: Number.isFinite(rawPct) ? rawPct : null,
        });
      }
    }
    const dictSource =
      (taxonomy.heads && typeof taxonomy.heads === "object" && taxonomy.heads) ||
      (taxonomy.scores && typeof taxonomy.scores === "object" && taxonomy.scores) ||
      null;
    if (dictSource) {
      for (const [key, val] of Object.entries(dictSource)) {
        if (map.has(key)) {
          continue;
        }
        if (typeof val === "number" && Number.isFinite(val)) {
          const pct = val <= 1 ? val * 100 : val;
          map.set(key, { active: pct >= 50, pct });
        } else if (val && typeof val === "object") {
          const rawProb = Number(val.probability_pct ?? val.probability ?? val.score);
          const pct = Number.isFinite(rawProb)
            ? rawProb <= 1 && val.probability_pct === undefined
              ? rawProb * 100
              : rawProb
            : null;
          map.set(key, {
            active: Boolean(val.detected || val.flagged || (pct !== null && pct >= 50)),
            pct,
          });
        }
      }
    }
    return map;
  }

  function formatConformalDisplay(scan) {
    const conformal = scan?.conformal;
    if (conformal && typeof conformal === "object") {
      const predSet = Array.isArray(conformal.prediction_set) ? conformal.prediction_set : [];
      const setText = predSet.length > 0 ? `{${predSet.join(", ")}}` : "{}";
      const stateText =
        typeof conformal.conformal_state === "string" && conformal.conformal_state
          ? conformal.conformal_state
          : t("conformal_na");
      return { value: setText, sub: stateText };
    }
    if (typeof scan?.conformal_label === "string" && scan.conformal_label) {
      return { value: scan.conformal_label, sub: "Mondrian" };
    }
    return { value: "--", sub: t("conformal_na") };
  }

  function buildFallbackCef(scan) {
    const escHeader = (val) =>
      String(val ?? "")
        .replace(/\\/g, "\\\\")
        .replace(/\|/g, "\\|");
    const escExt = (val) =>
      String(val ?? "")
        .replace(/\\/g, "\\\\")
        .replace(/=/g, "\\=")
        .replace(/[\r\n]+/g, " ");
    const verdict = String(scan?.verdict || "UNAVAILABLE").toUpperCase();
    const severity = verdict === "MALICIOUS" ? 8 : verdict === "UNAVAILABLE" ? 5 : 1;
    const prob = Number.isFinite(Number(scan?.malware_probability))
      ? Number(scan.malware_probability).toFixed(4)
      : "na";
    const fname = escExt(scan?.file_name || "document.pdf");
    const sha = escExt(scan?.sha256 || "");
    return `CEF:0|MalPDFDeepDetection|Scanner|4.2|${escHeader(verdict)}|PDF Scan ${escHeader(verdict)}|${severity}|fname=${fname} fileHash=${sha} cs1=${escExt(prob)} cs1Label=MalwareProbability`;
  }

  function renderVerdictCard() {
    const card = el("verdict-card");
    if (!card) {
      return;
    }
    const scan = state.lastScan;
    if (!scan || typeof scan !== "object") {
      card.hidden = true;
      return;
    }
    card.hidden = false;

    const verdict = String(scan.verdict || "UNAVAILABLE").toUpperCase();
    const filenameEl = el("verdict-filename");
    const metaEl = el("verdict-meta");
    const badgeEl = el("verdict-badge");

    filenameEl.textContent = scan.file_name || "document.pdf";
    const metaParts = [];
    if (Number.isFinite(Number(scan.file_size_bytes)) && Number(scan.file_size_bytes) > 0) {
      metaParts.push(formatBytes(scan.file_size_bytes));
    }
    if (Number.isFinite(Number(scan.latency_ms))) {
      metaParts.push(`${Number(scan.latency_ms).toFixed(1)} ms`);
    }
    if (typeof scan.sha256 === "string" && scan.sha256.length >= 12) {
      metaParts.push(`SHA256:${scan.sha256.slice(0, 12)}`);
    }
    metaEl.textContent = metaParts.join(" · ");

    badgeEl.setAttribute("data-verdict", verdict);
    badgeEl.textContent = t(`verdict_${verdict}`);

    const probEl = el("metric-probability");
    const sourceEl = el("metric-score-source");
    if (
      scan.malware_probability !== null &&
      scan.malware_probability !== undefined &&
      Number.isFinite(Number(scan.malware_probability))
    ) {
      probEl.textContent = `${(Number(scan.malware_probability) * 100).toFixed(1)}%`;
    } else {
      probEl.textContent = "--";
    }
    sourceEl.textContent = scan.score_source ? String(scan.score_source) : "--";

    const conformalDisplay = formatConformalDisplay(scan);
    el("metric-conformal").textContent = conformalDisplay.value;
    el("metric-conformal-state").textContent = conformalDisplay.sub;

    el("metric-confidence").textContent = scan.confidence ? String(scan.confidence) : "--";
    const oodEl = el("metric-ood");
    if (scan.is_ood === true) {
      oodEl.textContent = t("ood_out");
    } else if (scan.is_ood === false) {
      oodEl.textContent = t("ood_in");
    } else {
      oodEl.textContent = t("ood_na");
    }

    const headMap = extractHeadMap(scan.threat_taxonomy);
    const pillsContainer = el("taxonomy-pills");
    const fragment = document.createDocumentFragment();
    let flaggedCount = 0;

    for (const head of TAXONOMY_HEADS) {
      const info = headMap.get(head.id) || { active: false, pct: null };
      if (info.active) {
        flaggedCount += 1;
      }
      const pill = document.createElement("span");
      pill.className = "taxonomy-pill";
      pill.setAttribute("data-head", head.id);
      pill.setAttribute("data-active", info.active ? "true" : "false");

      const labelSpan = document.createElement("span");
      labelSpan.textContent = state.lang === "en" ? head.en : head.vi;
      pill.appendChild(labelSpan);

      if (info.pct !== null && Number.isFinite(info.pct)) {
        const scoreSpan = document.createElement("span");
        scoreSpan.className = "taxonomy-pill-score";
        scoreSpan.textContent = `${Math.round(info.pct)}%`;
        pill.appendChild(scoreSpan);
      }

      fragment.appendChild(pill);
    }

    pillsContainer.replaceChildren(fragment);
    el("taxonomy-count").textContent = t("meta_flagged", { count: flaggedCount });
  }

  function applyLocalization() {
    document.documentElement.lang = state.lang;
    const textNodes = document.querySelectorAll("[data-i18n]");
    for (const node of textNodes) {
      const key = node.getAttribute("data-i18n");
      if (key) {
        node.textContent = t(key);
      }
    }
    const ariaNodes = document.querySelectorAll("[data-i18n-aria]");
    for (const node of ariaNodes) {
      const key = node.getAttribute("data-i18n-aria");
      if (key) {
        node.setAttribute("aria-label", t(key));
      }
    }
    const placeholderNodes = document.querySelectorAll("[data-i18n-placeholder]");
    for (const node of placeholderNodes) {
      const key = node.getAttribute("data-i18n-placeholder");
      if (key) {
        node.setAttribute("placeholder", t(key));
      }
    }
    const langBtn = el("btn-lang-toggle");
    if (langBtn) {
      langBtn.textContent = t("lang_toggle_label");
    }
    renderCapabilities();
    renderVerdictCard();
    renderStatus();
  }

  function setBusy(busy) {
    state.busy = busy;
    const controls = [el("btn-scan-active-tab"), el("btn-disarm-pdf"), el("btn-check-health")];
    for (const btn of controls) {
      if (btn) {
        btn.disabled = busy;
      }
    }
  }

  function buildAuthHeaders() {
    const headers = {};
    if (state.apiKey && state.apiKey.trim()) {
      headers["X-API-Key"] = state.apiKey.trim();
    }
    return headers;
  }

  async function checkCapabilities() {
    const valid = normalizeEndpointUrl(state.endpointUrl);
    if (!valid) {
      state.capabilities = null;
      state.capabilitiesOnline = false;
      renderCapabilities();
      setStatus("error", "status_invalid_endpoint");
      return false;
    }
    state.endpointUrl = valid;
    updateDashboardLink();
    state.capabilitiesOnline = null;
    renderCapabilities();
    try {
      const response = await fetch(`${valid}/api/v1/capabilities`, {
        method: "GET",
        headers: buildAuthHeaders(),
        credentials: "omit",
      });
      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }
      state.capabilities = await response.json();
      state.capabilitiesOnline = true;
      renderCapabilities();
      return true;
    } catch {
      state.capabilities = null;
      state.capabilitiesOnline = false;
      renderCapabilities();
      return false;
    }
  }

  async function saveEndpointUrl(rawValue, shouldPing = true) {
    const normalized = normalizeEndpointUrl(rawValue);
    if (!normalized) {
      setStatus("error", "status_invalid_endpoint");
      return false;
    }
    state.endpointUrl = normalized;
    const input = el("input-endpoint-url");
    const select = el("select-endpoint-preset");
    if (input) {
      input.value = normalized;
    }
    if (select) {
      select.value = presetForUrl(normalized);
    }
    updateDashboardLink();
    await storageLocalSet({ endpointUrl: normalized });
    if (shouldPing) {
      await checkCapabilities();
    }
    return true;
  }

  async function scanLocalBytes(bytes, fileName, sourceUrl = "") {
    if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0) {
      setStatus("error", "status_empty_file");
      return;
    }
    if (bytes.byteLength > MAX_PDF_BYTES) {
      setStatus("error", "status_too_large");
      return;
    }
    if (!hasPdfMagicHeader(bytes)) {
      setStatus("error", "status_not_pdf");
      return;
    }
    const validEndpoint = normalizeEndpointUrl(state.endpointUrl);
    if (!validEndpoint) {
      setStatus("error", "status_invalid_endpoint");
      return;
    }

    setBusy(true);
    setStatus("info", "status_scanning", { name: fileName });
    try {
      const formData = new FormData();
      formData.append("file", new Blob([bytes], { type: "application/pdf" }), fileName);
      const response = await fetch(`${validEndpoint}/api/v1/scan`, {
        method: "POST",
        headers: buildAuthHeaders(),
        body: formData,
        credentials: "omit",
      });

      if (!response.ok) {
        let detail = `HTTP ${response.status}`;
        try {
          const errJson = await response.json();
          if (typeof errJson?.detail === "string" && errJson.detail.trim()) {
            detail = `${detail}: ${errJson.detail.trim()}`;
          }
        } catch {
          // Non-JSON error body.
        }
        throw new Error(detail);
      }

      const payload = await response.json();
      const summary = {
        ...payload,
        file_name: payload?.file_name || fileName,
        file_size_bytes: payload?.file_size_bytes ?? bytes.byteLength,
        sourceUrl,
        scannedAt: new Date().toISOString(),
      };
      state.currentFile = { bytes, name: summary.file_name };
      state.lastScan = summary;
      await storageLocalSet({ lastScan: summary });
      await notifyBadge(summary.verdict, summary.file_name);
      renderVerdictCard();
      const verdictText = t(`verdict_${String(summary.verdict || "UNAVAILABLE").toUpperCase()}`);
      setStatus(summary.verdict === "MALICIOUS" ? "warning" : "success", "status_scan_done", {
        name: summary.file_name,
        verdict: verdictText,
      });
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      await notifyBadge("ERROR", fileName);
      setStatus("error", "status_api_error", { detail });
    } finally {
      setBusy(false);
    }
  }

  async function handlePickedFile(file) {
    if (!file) {
      return;
    }
    if (file.size === 0) {
      setStatus("error", "status_empty_file");
      return;
    }
    if (file.size > MAX_PDF_BYTES) {
      setStatus("error", "status_too_large");
      return;
    }
    const buffer = await file.arrayBuffer();
    const bytes = new Uint8Array(buffer);
    await scanLocalBytes(bytes, file.name || "document.pdf", "");
  }

  async function fetchBoundedUrlBytes(url) {
    const response = await fetch(url, { method: "GET", credentials: "omit" });
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    const contentLength = Number(response.headers.get("content-length"));
    if (Number.isFinite(contentLength) && contentLength > MAX_PDF_BYTES) {
      throw new Error("PDF exceeds 25 MiB limit");
    }
    const buffer = await response.arrayBuffer();
    if (buffer.byteLength > MAX_PDF_BYTES) {
      throw new Error("PDF exceeds 25 MiB limit");
    }
    const bytes = new Uint8Array(buffer);
    if (!hasPdfMagicHeader(bytes)) {
      throw new Error("Missing %PDF- header");
    }
    return bytes;
  }

  function isCandidatePdfTabUrl(rawUrl) {
    if (typeof rawUrl !== "string" || !rawUrl.trim()) {
      return false;
    }
    try {
      const parsed = new URL(rawUrl);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        return false;
      }
      return parsed.pathname.toLowerCase().includes(".pdf") || parsed.search.toLowerCase().includes(".pdf");
    } catch {
      return false;
    }
  }

  function filenameFromUrl(rawUrl) {
    try {
      const parsed = new URL(rawUrl);
      const last = decodeURIComponent(parsed.pathname.split("/").filter(Boolean).pop() || "");
      const safe = last.replace(/[^A-Za-z0-9._-]/g, "_").replace(/^\.+/, "");
      if (safe) {
        return safe.toLowerCase().endsWith(".pdf") ? safe : `${safe}.pdf`;
      }
    } catch {
      // Fallback below.
    }
    return "tab_document.pdf";
  }

  async function handleScanActiveTab() {
    if (typeof chrome === "undefined" || !chrome.tabs?.query) {
      setStatus("warning", "status_no_active_tab_pdf");
      return;
    }
    let tabs = [];
    try {
      tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    } catch {
      setStatus("warning", "status_no_active_tab_pdf");
      return;
    }
    const activeUrl = tabs?.[0]?.url || "";
    if (!isCandidatePdfTabUrl(activeUrl)) {
      setStatus("warning", "status_no_active_tab_pdf");
      return;
    }

    const validEndpoint = normalizeEndpointUrl(state.endpointUrl);
    if (!validEndpoint) {
      setStatus("error", "status_invalid_endpoint");
      return;
    }

    const fileName = filenameFromUrl(activeUrl);
    setBusy(true);
    setStatus("info", "status_scanning", { name: fileName });
    try {
      if (chrome.runtime?.sendMessage) {
        let swResponse = null;
        try {
          swResponse = await chrome.runtime.sendMessage({
            type: "SCAN_URL",
            url: activeUrl,
            endpointUrl: validEndpoint,
            apiKey: state.apiKey,
          });
        } catch {
          swResponse = null;
        }
        if (swResponse && typeof swResponse === "object") {
          if (swResponse.ok && swResponse.result) {
            state.lastScan = swResponse.result;
            state.currentFile = null;
            renderVerdictCard();
            const verdictText = t(`verdict_${String(swResponse.result.verdict || "UNAVAILABLE").toUpperCase()}`);
            setStatus(swResponse.result.verdict === "MALICIOUS" ? "warning" : "success", "status_scan_done", {
              name: swResponse.result.file_name || fileName,
              verdict: verdictText,
            });
            return;
          }
          if (swResponse.ok === false && swResponse.error) {
            throw new Error(swResponse.error);
          }
        }
      }
      const bytes = await fetchBoundedUrlBytes(activeUrl);
      setBusy(false);
      await scanLocalBytes(bytes, fileName, activeUrl);
      return;
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      setStatus("error", "status_api_error", { detail });
    } finally {
      setBusy(false);
    }
  }

  async function handleCopyCef() {
    if (!state.lastScan) {
      return;
    }
    const cefLine =
      typeof state.lastScan?.siem?.cef === "string" && state.lastScan.siem.cef.trim()
        ? state.lastScan.siem.cef.trim()
        : buildFallbackCef(state.lastScan);

    let copied = false;
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(cefLine);
        copied = true;
      }
    } catch {
      copied = false;
    }

    if (!copied) {
      const area = document.createElement("textarea");
      area.value = cefLine;
      area.setAttribute("readonly", "");
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      try {
        copied = document.execCommand("copy");
      } catch {
        copied = false;
      } finally {
        area.remove();
      }
    }

    const labelEl = el("btn-copy-cef-label");
    if (copied) {
      setStatus("success", "status_cef_copied");
      if (labelEl) {
        labelEl.textContent = t("btn_copied_cef");
        setTimeout(() => {
          labelEl.textContent = t("btn_copy_cef");
        }, 1800);
      }
    } else {
      setStatus("error", "status_cef_failed");
    }
  }

  async function handleDisarmPdf() {
    const validEndpoint = normalizeEndpointUrl(state.endpointUrl);
    if (!validEndpoint) {
      setStatus("error", "status_invalid_endpoint");
      return;
    }

    let bytes = state.currentFile?.bytes || null;
    const fileName = state.currentFile?.name || state.lastScan?.file_name || "document.pdf";

    if (!bytes && state.lastScan?.sourceUrl && isCandidatePdfTabUrl(state.lastScan.sourceUrl)) {
      try {
        bytes = await fetchBoundedUrlBytes(state.lastScan.sourceUrl);
      } catch (error) {
        const detail = error instanceof Error ? error.message : String(error);
        setStatus("error", "status_api_error", { detail });
        return;
      }
    }

    if (!bytes) {
      setStatus("warning", "status_need_file_for_disarm");
      return;
    }

    setBusy(true);
    const labelEl = el("btn-disarm-label");
    if (labelEl) {
      labelEl.textContent = t("btn_disarming");
    }
    setStatus("info", "status_disarming", { name: fileName });

    try {
      const formData = new FormData();
      formData.append("file", new Blob([bytes], { type: "application/pdf" }), fileName);

      const response = await fetch(`${validEndpoint}/api/v1/disarm?response_format=pdf`, {
        method: "POST",
        headers: buildAuthHeaders(),
        body: formData,
        credentials: "omit",
      });

      if (response.status === 422) {
        let detail = "quarantine_recommended";
        try {
          const errJson = await response.json();
          detail = errJson?.detail || errJson?.reason || detail;
        } catch {
          // Keep default detail.
        }
        setStatus("quarantine", "status_quarantine", { detail });
        return;
      }

      if (!response.ok) {
        let detail = `HTTP ${response.status}`;
        try {
          const errJson = await response.json();
          if (typeof errJson?.detail === "string" && errJson.detail.trim()) {
            detail = `${detail}: ${errJson.detail.trim()}`;
          }
        } catch {
          // Non-JSON error.
        }
        throw new Error(detail);
      }

      const cleanBuffer = await response.arrayBuffer();
      const cleanBytes = new Uint8Array(cleanBuffer);
      if (cleanBytes.byteLength === 0 || !hasPdfMagicHeader(cleanBytes)) {
        setStatus("quarantine", "status_quarantine", { detail: "invalid_pdf_output" });
        return;
      }

      const downloadName = sanitizeDownloadName(fileName);
      const blob = new Blob([cleanBytes], { type: "application/pdf" });
      const blobUrl = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = blobUrl;
      anchor.download = downloadName;
      anchor.style.display = "none";
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(blobUrl), 5000);

      setStatus("success", "status_disarm_done", { name: downloadName });
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      setStatus("error", "status_api_error", { detail });
    } finally {
      setBusy(false);
      if (labelEl) {
        labelEl.textContent = t("btn_disarm_pdf");
      }
    }
  }

  function wireEvents() {
    el("btn-lang-toggle")?.addEventListener("click", async () => {
      state.lang = state.lang === "vi" ? "en" : "vi";
      await storageLocalSet({ lang: state.lang });
      applyLocalization();
    });

    el("btn-theme-toggle")?.addEventListener("click", async () => {
      const prefersDark =
        typeof window.matchMedia === "function" && window.matchMedia("(prefers-color-scheme: dark)").matches;
      const effectiveDark = state.theme === "dark" || (state.theme === "system" && prefersDark);
      const nextTheme = effectiveDark ? "light" : "dark";
      applyTheme(nextTheme);
      await storageLocalSet({ theme: nextTheme });
    });

    el("health-badge")?.addEventListener("click", async () => {
      await checkCapabilities();
    });

    el("btn-check-health")?.addEventListener("click", async () => {
      const inputVal = el("input-endpoint-url")?.value || state.endpointUrl;
      await saveEndpointUrl(inputVal, true);
    });

    el("select-endpoint-preset")?.addEventListener("change", async (event) => {
      const value = event.target.value;
      if (value === "hf") {
        await saveEndpointUrl(HF_ENDPOINT, true);
      } else if (value === "local") {
        await saveEndpointUrl(LOCAL_ENDPOINT, true);
      } else {
        el("input-endpoint-url")?.focus();
      }
    });

    el("input-endpoint-url")?.addEventListener("change", async (event) => {
      await saveEndpointUrl(event.target.value, true);
    });

    el("input-api-key")?.addEventListener("input", async (event) => {
      state.apiKey = String(event.target.value || "").trim();
      await storageSessionSetApiKey(state.apiKey);
    });

    const fileInput = el("file-input");
    fileInput?.addEventListener("change", async (event) => {
      const file = event.target.files?.[0];
      if (file) {
        await handlePickedFile(file);
      }
      event.target.value = "";
    });

    const dropzone = el("dropzone");
    if (dropzone) {
      dropzone.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          fileInput?.click();
        }
      });
      dropzone.addEventListener("dragover", (event) => {
        event.preventDefault();
        dropzone.classList.add("is-dragover");
      });
      dropzone.addEventListener("dragleave", () => {
        dropzone.classList.remove("is-dragover");
      });
      dropzone.addEventListener("drop", async (event) => {
        event.preventDefault();
        dropzone.classList.remove("is-dragover");
        const file = event.dataTransfer?.files?.[0];
        if (file) {
          await handlePickedFile(file);
        }
      });
    }

    el("btn-scan-active-tab")?.addEventListener("click", async () => {
      await handleScanActiveTab();
    });

    el("btn-copy-cef")?.addEventListener("click", async () => {
      await handleCopyCef();
    });

    el("btn-disarm-pdf")?.addEventListener("click", async () => {
      await handleDisarmPdf();
    });

    if (typeof chrome !== "undefined" && chrome.storage?.onChanged?.addListener) {
      chrome.storage.onChanged.addListener((changes, areaName) => {
        if (areaName === "local" && changes?.lastScan?.newValue) {
          state.lastScan = changes.lastScan.newValue;
          renderVerdictCard();
        }
      });
    }
  }

  async function init() {
    const stored = await storageLocalGet(["endpointUrl", "lang", "theme", "lastScan"]);
    state.lang = normalizeLang(stored?.lang);
    applyTheme(stored?.theme);
    const normalizedEndpoint = normalizeEndpointUrl(stored?.endpointUrl) || HF_ENDPOINT;
    state.endpointUrl = normalizedEndpoint;
    state.apiKey = await storageSessionGetApiKey();
    state.lastScan = stored?.lastScan && typeof stored.lastScan === "object" ? stored.lastScan : null;

    const urlInput = el("input-endpoint-url");
    const presetSelect = el("select-endpoint-preset");
    const keyInput = el("input-api-key");
    if (urlInput) {
      urlInput.value = state.endpointUrl;
    }
    if (presetSelect) {
      presetSelect.value = presetForUrl(state.endpointUrl);
    }
    if (keyInput) {
      keyInput.value = state.apiKey;
    }

    updateDashboardLink();
    applyLocalization();
    wireEvents();
    await checkCapabilities();
  }

  document.addEventListener("DOMContentLoaded", () => {
    void init();
  });
})();
