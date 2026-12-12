export const appState = {
  lang: "vi",
  currentScanResult: null,
  currentCDRAudit: null,
  selectedGraphNode: null,
  ablatedGraphNodeIds: new Set(),
  activeTab: "scan",
  dagGraphDirty: false,
  diffViewMode: "side",
  diffSplitPercent: 50,
  isDraggingDiffSplit: false,
  totalDiffPages: 1,
  currentDiffPage: 0,
  activeScanToken: 0,
  maxUploadBytes: null,
  gzipScanUpload: false,
  activeScanXhr: null,
  previewRequest: null,
  historyRequest: 0,
  disarmingScans: new Set(),
  unconfirmedCDR: new Map(),
  visualDiffCache: new Map(),
  lastHealthData: null,
  lastJobsList: null,
  lastMailInspection: null,
  lastMailHistory: null,
  lastSiemData: null,
  lastQuarantineList: null,
  lastAblationResult: null,
  liveOverlayState: null,
  pipelineTasks: [],
  pipelineSeq: 0,
  pipelineWaveMulti: false,
  pipelineWaveRenderedFirst: false,
  pipelineUserSelectedDuringWave: false,
};

const assetPaths = new Set([
  "/assets/vis-network-10.1.5.min.js",
  "/assets/marked-18.3.0.min.js",
  "/assets/purify-3.5.0.min.js",
]);
const optionalScripts = new Map();
let policies;

export function initTrustedTypes() {
  if (policies) return policies;
  const trustedTypes = globalThis.trustedTypes ?? { createPolicy: (_name, rules) => rules };
  policies = {
    scriptUrlPolicy: trustedTypes.createPolicy("malpdf-script-url", {
      createScriptURL(value) {
        const url = new URL(value, window.location.origin);
        if (
          url.origin !== window.location.origin ||
          !assetPaths.has(url.pathname) ||
          url.username ||
          url.password ||
          url.hash ||
          (url.search && !/^\?v=[\w.-]+$/.test(url.search))
        ) {
          throw new TypeError("Invalid optional dashboard asset");
        }
        return url.href;
      },
    }),
    htmlPolicy: trustedTypes.createPolicy("malpdf-html", { createHTML: _escTax }),
  };
  return policies;
}

export function dom(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value == null || value === false) continue;
    if (key === "class") el.className = value;
    else if (key === "dataset") Object.assign(el.dataset, value);
    else el.setAttribute(key, value === true ? "" : String(value));
  }
  for (const child of children.flat()) {
    if (child == null || child === false) continue;
    if (child instanceof Node) el.append(child);
    else {
      const text = document.createTextNode("");
      text.textContent = String(child);
      el.append(text);
    }
  }
  return el;
}

const MORPH_SVG_NS = "http://www.w3.org/2000/svg";
let morphRuntime = null;
const morphInstances = new WeakMap();

export function registerMorphIconsRuntime(runtime) {
  morphRuntime = runtime && typeof runtime.createMorph === "function" && runtime.iconPaths ? runtime : null;
}

export function setIcon(el, iconName, options) {
  if (!el) return;
  const prevIcon = el.dataset.icon || "";
  el.dataset.icon = iconName;
  el.setAttribute("aria-hidden", "true");
  const targetPath = morphRuntime?.iconPaths?.[iconName];
  const entry = morphInstances.get(el);
  if (!morphRuntime || !targetPath) {
    entry?.morph.destroy();
    morphInstances.delete(el);
    delete el.dataset.morphReady;
    el.textContent = "";
    return;
  }
  const animate = options?.animate !== false;
  if (entry && entry.svg.parentNode === el) {
    el.dataset.morphReady = "true";
    if (animate) entry.morph.morphTo(targetPath, "snappy");
    else entry.morph.set(targetPath);
    return;
  }
  entry?.morph.destroy();
  const doc = el.ownerDocument || document;
  const svg = doc.createElementNS(MORPH_SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.8");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");
  const path = doc.createElementNS(MORPH_SVG_NS, "path");
  svg.appendChild(path);
  const prevPath = prevIcon && prevIcon !== iconName ? morphRuntime.iconPaths[prevIcon] : null;
  el.replaceChildren(svg);
  el.dataset.morphReady = "true";
  const morph = morphRuntime.createMorph(path, prevPath && animate ? prevPath : targetPath, {
    reducedMotion: "user",
    strokeWidth: 1.8,
  });
  morphInstances.set(el, { svg, path, morph });
  if (prevPath && animate) morph.morphTo(targetPath, "snappy");
}

export function icon(name, classes = "") {
  const el = dom("span", { class: "material-symbols-outlined " + classes });
  setIcon(el, name);
  return el;
}

export function prefersReducedMotion() {
  return window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;
}

export function loadOptionalScript(src) {
  const { scriptUrlPolicy } = initTrustedTypes();
  const trustedSrc = scriptUrlPolicy.createScriptURL(src);
  const key = String(trustedSrc);
  if (!optionalScripts.has(key)) {
    const script = document.createElement("script");
    script.src = trustedSrc;
    const pending = new Promise((resolve, reject) => {
      script.addEventListener("load", resolve, { once: true });
      script.addEventListener(
        "error",
        () => {
          optionalScripts.delete(key);
          script.remove();
          reject(new Error(appState.lang === "en" ? "Failed to load UI asset" : "Không tải được tài nguyên giao diện"));
        },
        { once: true },
      );
    });
    optionalScripts.set(key, pending);
    document.head.append(script);
  }
  return optionalScripts.get(key);
}

export function syncGraphPopover(open) {
  const toggle = document.getElementById("btn-graph-controls-toggle");
  if (!toggle) return;
  toggle.setAttribute("aria-expanded", String(open));
  const chevron = document.getElementById("graph-controls-chevron");
  if (chevron) {
    setIcon(chevron, open ? "arrow_upward" : "expand_more");
    if (chevron.dataset.morphReady) chevron.classList.remove("rotate-180");
    else chevron.classList.toggle("rotate-180", open);
  }
  if (open && !CSS.supports("top", "anchor(bottom)")) {
    const popover = document.getElementById("graph-controls-popover");
    const anchor = toggle.getBoundingClientRect();
    const left = Math.max(8, Math.min(anchor.left, window.innerWidth - popover.offsetWidth - 8));
    const below = anchor.bottom + 8;
    const top =
      below + popover.offsetHeight <= window.innerHeight ? below : Math.max(8, anchor.top - popover.offsetHeight - 8);
    popover.style.setProperty("--graph-popover-left", left + "px");
    popover.style.setProperty("--graph-popover-top", top + "px");
  }
}

export function updateTabs(tablist, selected, untilFound = false) {
  const useUntilFound = Boolean(
    untilFound && typeof HTMLElement !== "undefined" && "onbeforematch" in HTMLElement.prototype,
  );
  for (const tab of tablist.querySelectorAll('[role="tab"]')) {
    const active = tab.dataset.tab === selected;
    tab.setAttribute("aria-selected", String(active));
    tab.tabIndex = active ? 0 : -1;
    const panel = document.getElementById(tab.getAttribute("aria-controls"));
    if (!panel) continue;
    panel.classList.toggle("hidden", !active && !useUntilFound);
    if (active) panel.removeAttribute("hidden");
    else panel.setAttribute("hidden", useUntilFound ? "until-found" : "");
  }
}

export function showToast(message, type = "info", duration = 3500) {
  const container = document.getElementById("toast-container");
  if (!container) return;
  const tones = {
    success: ["check_circle", "text-tertiary"],
    error: ["error", "text-error"],
    warning: ["warning", "text-amber-800"],
    info: ["info", "text-primary-container"],
  };
  const [name, tone] = Object.hasOwn(tones, type) ? tones[type] : tones.info;
  const msg = String(message ?? "");
  let previousFocus = document.activeElement;
  const close = dom(
    "button",
    {
      type: "button",
      class: "text-outline hover:text-on-surface shrink-0 toast-close",
      "aria-label": appState.lang === "en" ? "Close notification" : "Đóng thông báo",
    },
    icon("close", "text-[16px]"),
  );
  const progress = dom("div", { class: "toast-progress " + tone, "aria-hidden": "true" });
  const toast = dom(
    "div",
    {
      class: "glass-card pointer-events-auto p-3.5 rounded-xl flex items-start gap-3 overflow-hidden toast-enter",
    },
    icon(name, "text-[20px] shrink-0 mt-0.5 " + tone),
    dom("div", { class: "flex-1 min-w-0 toast-message text-xs text-on-surface font-semibold leading-relaxed" }, msg),
    close,
    progress,
  );
  container.append(toast);
  if (container.hasAttribute("popover")) {
    let shown = false;
    if (typeof container.showPopover === "function") {
      try {
        if (!container.matches(":popover-open")) container.showPopover();
        shown = container.matches(":popover-open");
      } catch {
        shown = false;
      }
    }
    if (!shown) container.removeAttribute("popover");
  }

  if (typeof document.body?.ariaNotify === "function") document.body.ariaNotify(msg);
  else {
    const announcer = document.getElementById("sr-announcer");
    if (announcer) {
      announcer.textContent = "";
      requestAnimationFrame(() => {
        announcer.textContent = msg;
      });
    }
  }

  let remaining = Math.max(0, duration);
  let deadline;
  let timer;
  let hovered = false;
  let focused = false;
  let dismissed = false;
  const countdown = prefersReducedMotion()
    ? null
    : progress.animate?.([{ transform: "scaleX(1)" }, { transform: "scaleX(0)" }], {
        duration: remaining,
        fill: "forwards",
      });
  function dismiss() {
    dismissed = true;
    clearTimeout(timer);
    countdown?.cancel();
    const restore = toast.contains(document.activeElement);
    const next =
      toast.nextElementSibling?.querySelector(".toast-close") ??
      toast.previousElementSibling?.querySelector(".toast-close");
    toast.remove();
    if (!container.childElementCount && container.hasAttribute("popover")) {
      try {
        container.hidePopover?.();
      } catch {}
    }
    if (restore) (next ?? previousFocus)?.focus({ preventScroll: true });
  }
  function syncTimer() {
    if (dismissed) return;
    if (hovered || focused) {
      if (timer === undefined) return;
      remaining = Math.max(0, deadline - performance.now());
      clearTimeout(timer);
      timer = undefined;
      countdown?.pause();
      return;
    }
    if (timer !== undefined) return;
    deadline = performance.now() + remaining;
    timer = setTimeout(dismiss, remaining);
    countdown?.play();
  }
  close.addEventListener("click", dismiss);
  toast.addEventListener("pointerenter", () => {
    hovered = true;
    syncTimer();
  });
  toast.addEventListener("pointerleave", () => {
    hovered = false;
    syncTimer();
  });
  toast.addEventListener("focusin", (event) => {
    if (event.relatedTarget && !container.contains(event.relatedTarget)) previousFocus = event.relatedTarget;
    focused = true;
    syncTimer();
  });
  toast.addEventListener("focusout", (event) => {
    focused = toast.contains(event.relatedTarget);
    syncTimer();
  });
  syncTimer();
}

const copyTimers = new WeakMap();

export async function copyText(elementId, btnElement = null) {
  const en = appState.lang === "en";
  const text = document.getElementById(elementId)?.textContent.trim();
  if (!text || text === "--") {
    showToast(en ? "No SHA-256 hash available to copy." : "Chưa có mã SHA-256 để sao chép.", "info");
    return;
  }
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    showToast(en ? "Could not copy SHA-256 hash." : "Không sao chép được mã SHA-256.", "error");
    return;
  }
  showToast((en ? "Copied SHA-256: " : "Đã sao chép mã SHA-256: ") + text.slice(0, 20) + "…", "success");
  if (!btnElement) return;
  const previous = copyTimers.get(btnElement);
  clearTimeout(previous?.timer);
  const children = previous?.children ?? Array.from(btnElement.childNodes);
  btnElement.classList.add("copy-confirmed");
  btnElement.replaceChildren(icon("check", "text-[13px]"), en ? " Copied" : " Đã chép");
  const timer = setTimeout(() => {
    btnElement.classList.remove("copy-confirmed");
    btnElement.replaceChildren(appState.lang === "en" ? "Copy" : "Sao chép");
    copyTimers.delete(btnElement);
  }, 1800);
  copyTimers.set(btnElement, { timer, children });
}

export function animateValue(id, start, end, duration, decimals = 0, suffix = "") {
  const obj = typeof id === "string" ? document.getElementById(id) : id;
  if (!obj) return;
  if (window.matchMedia?.("(prefers-reduced-motion: reduce)").matches) {
    obj.textContent = Number(end.toFixed(decimals)).toLocaleString() + suffix;
    return;
  }
  let startTimestamp = null;
  const step = (timestamp) => {
    if (!startTimestamp) startTimestamp = timestamp;
    const progress = Math.min((timestamp - startTimestamp) / duration, 1);
    const ease = 1 - (1 - progress) ** 3;
    const val = (start + (end - start) * ease).toFixed(decimals);
    obj.textContent = Number(val).toLocaleString() + suffix;
    if (progress < 1) window.requestAnimationFrame(step);
  };
  window.requestAnimationFrame(step);
}

export function formatBytesVi(bytes) {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n <= 0) return "0 B";
  if (n < 1024) return `${Math.round(n)} B`;
  if (Math.round((n / 1024) * 10) < 10240) return `${(n / 1024).toFixed(1)} KB`;
  if (Math.round((n / (1024 * 1024)) * 10) < 10240) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatTransferRate(bytesPerSec) {
  const bps = Number(bytesPerSec);
  if (!Number.isFinite(bps) || bps <= 0) return "";
  if (bps < 1024) return `${Math.max(1, Math.round(bps))} B/s`;
  if (Math.round((bps / 1024) * 10) < 10240) return `${(bps / 1024).toFixed(1)} KB/s`;
  if (Math.round((bps / (1024 * 1024)) * 10) < 10240) return `${(bps / (1024 * 1024)).toFixed(1)} MB/s`;
  return `${(bps / (1024 * 1024 * 1024)).toFixed(2)} GB/s`;
}

export function formatEtaDuration(etaSec, lang = appState.lang) {
  const sec = Number(etaSec);
  if (!Number.isFinite(sec) || sec < 1 || sec > 86400) return "";
  const s = Math.ceil(sec);
  const en = lang === "en";
  if (s < 60) return en ? `~${s}s left` : `còn ~${s}s`;
  if (s < 3600) {
    const m = Math.floor(s / 60);
    const r = s % 60;
    return en ? (r > 0 ? `~${m}m ${r}s left` : `~${m}m left`) : r > 0 ? `còn ~${m}p ${r}s` : `còn ~${m}p`;
  }
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  return en ? (m > 0 ? `~${h}h ${m}m left` : `~${h}h left`) : m > 0 ? `còn ~${h}g ${m}p` : `còn ~${h}g`;
}

export const _API_ERROR_VI = {
  empty_upload: "Tệp tải lên bị rỗng.",
  empty_eml_upload: "Tệp email tải lên bị rỗng.",
  invalid_scan_upload_gzip: "Dữ liệu tệp nén tải lên bị hỏng hoặc không hợp lệ.",
  unsupported_scan_upload_encoding: "Định dạng mã hóa tải lên không được hỗ trợ.",
  invalid_multipart_upload: "Dữ liệu biểu mẫu tải lên bị lỗi định dạng hoặc thiếu biên phân tách.",
  missing_file_field: "Yêu cầu tải lên chưa đính kèm trường tệp PDF cần kiểm tra.",
  form_field_too_large: "Trường biểu mẫu đi kèm vượt quá giới hạn dung lượng cho phép.",
  too_many_batch_files: "Số lượng tệp tải lên cùng lúc vượt quá giới hạn 128 tệp mỗi lượt.",
  size_limit_exceeded: "Tệp vượt quá giới hạn dung lượng cho phép.",
  not_a_pdf_missing_header: "Tệp không có phần mở đầu PDF (%PDF-).",
  pdf_parse_failed: "Không đọc được cấu trúc PDF (tệp có thể bị hỏng hoặc đặt mật khẩu).",
  scan_job_not_found: "Không tìm thấy phiên kiểm tra này (phiên có thể đã hết hạn).",
  no_document_staged_upload_first: "Chưa có tệp PDF đang mở; vui lòng tải lên một tệp trước.",
  question_empty: "Vui lòng nhập nội dung câu hỏi.",
  question_too_long: "Câu hỏi vượt quá giới hạn độ dài cho phép.",
  no_scan_data_for_ai_analysis: "Chưa có dữ liệu kết quả quét để giải thích.",
  cloud_ai_unavailable: "Cloud AI hiện chưa khả dụng trên máy chủ này.",
  no_sanitized_output_run_disarm_first: "Chưa có bản đã xử lý; hãy chạy Làm sạch tệp trước.",
  eml_job_not_found: "Không tìm thấy phiên kiểm tra email này.",
  email_held_for_review: "Email có tệp đính kèm chưa thể chấm điểm tự động nên không xuất bản tải về.",
  quarantine_item_not_found: "Không tìm thấy tệp trong danh sách cách ly.",
  no_scan_result_available: "Chưa có kết quả kiểm tra để xuất báo cáo.",
  cdr_resource_traversal_limit:
    "Tài liệu có cấu trúc tài nguyên quá lớn hoặc lồng quá sâu, vượt giới hạn duyệt an toàn khi làm sạch.",
  cdr_action_traversal_limit: "Cấu trúc hành động PDF vượt quá giới hạn duyệt an toàn khi làm sạch.",
  cdr_preserved_navigation_verification_failed:
    "Không xác minh được đích điều hướng giữ lại sau khi làm sạch nên đã hủy xuất tệp.",
  cdr_password_protected_requires_quarantine:
    "Tệp PDF đang đặt mật khẩu bảo vệ nên cần cách ly hoặc nhập đúng mật khẩu trước khi làm sạch.",
  cdr_active_key_verification_failed: "Xác minh sau làm sạch vẫn còn khóa thực thi nên đã hủy xuất tệp.",
  cdr_page_content_or_resources_changed: "Nội dung hiển thị hoặc tài nguyên trang bị thay đổi nên đã hủy xuất tệp.",
  cdr_visual_similarity_degraded: "Bố cục hiển thị trang sau làm sạch bị sai lệch so với bản gốc nên đã hủy xuất tệp.",
  cdr_extracted_text_changed: "Văn bản trích xuất sau làm sạch không khớp bản gốc nên đã hủy xuất tệp.",
  cdr_output_requires_quarantine:
    "Tệp sau xử lý vẫn còn cảnh báo an toàn nên được chuyển sang cách ly thay vì tải xuống.",
  invalid_disarm_mode: "Chế độ làm sạch tệp không hợp lệ.",
  ssim_requires_matching_nonempty_images: "Không thể đối chiếu hình ảnh trang trước và sau khi làm sạch.",
  browser_session_capacity_reached:
    "Máy chủ đang đạt giới hạn số phiên làm việc đồng thời. Vui lòng thử lại sau ít phút.",
  browser_session_context_required: "Không khởi tạo được phiên làm việc của trình duyệt. Hãy tải lại trang.",
  ablation_target_not_observed: "Thành phần này không tồn tại ở dạng khóa có thể cắt thử.",
  "Trained model weights unavailable": "Mô hình chấm điểm chưa sẵn sàng trên máy chủ.",
  "ONNX model weights unavailable": "Mô hình ONNX chưa sẵn sàng trên máy chủ.",
  "Ablation unavailable: training feature contract unverified":
    "Chưa thể thử gỡ đối chứng vì thiếu thông số hợp đồng đặc trưng.",
  "Ablation rescoring unavailable": "Chưa thể chấm điểm lại cho phép thử này.",
};

export const _API_ERROR_EN = {
  empty_upload: "Uploaded file is empty.",
  empty_eml_upload: "Uploaded email file is empty.",
  invalid_scan_upload_gzip: "Compressed upload payload is corrupted or invalid.",
  unsupported_scan_upload_encoding: "Unsupported upload content encoding.",
  invalid_multipart_upload: "Multipart upload payload is malformed or missing its boundary.",
  missing_file_field: "Upload request is missing the required PDF file field.",
  form_field_too_large: "Form field value exceeds the maximum allowed size.",
  too_many_batch_files: "Batch upload exceeds the maximum limit of 128 files per request.",
  size_limit_exceeded: "File exceeds the maximum allowed upload size.",
  not_a_pdf_missing_header: "File does not contain a valid PDF header (%PDF-).",
  pdf_parse_failed: "Unable to parse PDF structure (file may be corrupted or password-protected).",
  scan_job_not_found: "Scan session not found (it may have expired).",
  no_document_staged_upload_first: "No active PDF document is open; upload a PDF first.",
  question_empty: "Please enter a question.",
  question_too_long: "Question exceeds the maximum allowed length.",
  no_scan_data_for_ai_analysis: "No scan data available for AI analysis.",
  cloud_ai_unavailable: "Cloud AI is currently unavailable on this server.",
  no_sanitized_output_run_disarm_first: "No sanitized output yet; run CDR Disarm first.",
  eml_job_not_found: "Email inspection job not found.",
  email_held_for_review: "Email contains an unverified attachment and is held from download.",
  quarantine_item_not_found: "Item not found in the quarantine vault.",
  no_scan_result_available: "No scan result available to export.",
  cdr_resource_traversal_limit:
    "Document resource structure is too large or deeply nested, exceeding the safe CDR traversal limit.",
  cdr_action_traversal_limit: "PDF action graph exceeded the safe traversal limit during CDR.",
  cdr_preserved_navigation_verification_failed:
    "Preserved navigation destination could not be verified after CDR; output blocked.",
  cdr_password_protected_requires_quarantine:
    "PDF is password-protected and requires quarantine or its password before CDR sanitization.",
  cdr_active_key_verification_failed: "Post-CDR check still found active triggers; output blocked.",
  cdr_page_content_or_resources_changed: "Page contents or resources changed unexpectedly; output blocked.",
  cdr_visual_similarity_degraded: "Post-CDR visual page layout diverged from the original; output blocked.",
  cdr_extracted_text_changed: "Post-CDR extracted text diverged from original; output blocked.",
  cdr_output_requires_quarantine:
    "Sanitized output still triggered safety checks and was routed to quarantine instead of download.",
  invalid_disarm_mode: "Invalid CDR sanitization mode.",
  ssim_requires_matching_nonempty_images: "Unable to compare rendered page images before and after CDR.",
  browser_session_capacity_reached:
    "Server reached its concurrent browser session limit. Please retry in a few minutes.",
  browser_session_context_required: "Could not initialize browser session context. Please reload the page.",
  ablation_target_not_observed: "This component is not present as an excisable key.",
  "Trained model weights unavailable": "Scoring model weights are not available on the server.",
  "ONNX model weights unavailable": "ONNX model weights are not available on the server.",
  "Ablation unavailable: training feature contract unverified":
    "Counterfactual ablation is unavailable because the feature contract is unverified.",
  "Ablation rescoring unavailable": "Unable to rescore this ablation test.",
};

export function _formatApiErrorVi(status, detail) {
  const en = appState.lang === "en";
  const clean = String(detail || "").trim();
  const table = en ? _API_ERROR_EN : _API_ERROR_VI;
  if (clean && table[clean]) return table[clean];
  if (status === 404) {
    return en
      ? "Session expired or data not found. Please upload the file again."
      : "Phiên làm việc đã hết hạn hoặc không tìm thấy dữ liệu. Hãy tải tệp lại.";
  }
  if (status === 403) {
    return en
      ? "Request rejected due to an invalid access origin."
      : "Yêu cầu bị từ chối vì không đúng nguồn truy cập hợp lệ.";
  }
  if (status === 502 || status === 504) {
    return en
      ? "Server timed out while processing the request. Please try again."
      : "Máy chủ phản hồi quá thời gian chờ. Vui lòng thử lại.";
  }
  return clean || (en ? `Error code ${status}` : `Mã lỗi ${status}`);
}

export function _formatScanErrorVi(status, detail) {
  const en = appState.lang === "en";
  if (detail === "invalid_scan_upload_gzip" || detail === "unsupported_scan_upload_encoding") {
    return en
      ? "Server could not decode the compressed upload. Please scan again."
      : "Máy chủ không đọc được tệp đã nén khi gửi. Hãy thử kiểm tra lại.";
  }
  if (status === 413 || detail === "size_limit_exceeded") {
    if (detail === "size_limit_exceeded" && appState.maxUploadBytes) {
      return en
        ? `File exceeds the upload limit (${formatBytesVi(appState.maxUploadBytes)}).`
        : `Tệp vượt quá giới hạn tải lên (${formatBytesVi(appState.maxUploadBytes)}).`;
    }
    return en
      ? "Server rejected the file because it exceeds the upload size limit."
      : "Máy chủ từ chối vì tệp vượt quá giới hạn tải lên.";
  }
  if (status === 415 || detail === "not_a_pdf_missing_header") {
    return en ? "File does not contain a valid PDF header (%PDF-)." : "Tệp không có phần mở đầu PDF (%PDF-).";
  }
  if (detail === "pdf_parse_failed") {
    return en
      ? "Unable to read PDF structure (file is corrupted or password-protected)."
      : "Không đọc được cấu trúc PDF (tệp bị hỏng hoặc được bảo vệ bằng mật khẩu).";
  }
  if (status === 502 || status === 504) {
    return en
      ? "Server timed out while analyzing a large file. Please try again."
      : "Máy chủ phản hồi quá thời gian chờ khi xử lý tệp lớn. Vui lòng thử lại.";
  }
  return _formatApiErrorVi(status, detail);
}
export function _escTax(val) {
  return String(val ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export const _INDICATOR_VI = {
  unescape_decode: "Giải mã chuỗi %u (unescape)",
  from_char_code: "Ghép mã ký tự (String.fromCharCode)",
  heap_spray_pattern: "Chuỗi ký tự %uXXXX",
  long_hex_sequence: "Chuỗi byte thập lục phân dài (\\xNN)",
  util_printf_overflow: "Gọi util.printf()",
  eval_exec: "Chạy mã động (eval)",
  app_doc_payload: "Gọi API trình đọc (app/doc)",
  document_write_exec: "Ghi nội dung qua document.write()",
};

export const _INDICATOR_EN = {
  unescape_decode: "%u string decoding (unescape)",
  from_char_code: "Character code assembly (String.fromCharCode)",
  heap_spray_pattern: "UTF-16 escape sequence (%uXXXX)",
  long_hex_sequence: "Long hex byte sequence (\\xNN)",
  util_printf_overflow: "util.printf() call",
  eval_exec: "Dynamic code evaluation (eval)",
  app_doc_payload: "PDF viewer API call (app/doc)",
  document_write_exec: "DOM write via document.write()",
  function_constructor_exec: "Dynamic Function() constructor",
  base64_atob_call: "Base64 decode (atob)",
  prototype_constructor_exec: "Prototype constructor invocation",
  metadata_payload_staging: "Document metadata staging (this.info)",
  dynamic_bracket_exec: "Dynamic global property lookup",
};

export function _confidenceVi(conf) {
  const en = appState.lang === "en";
  const upper = String(conf || "").toUpperCase();
  if (upper === "HIGH") return en ? "High" : "Cao";
  if (upper === "MEDIUM") return en ? "Medium" : "Trung bình";
  if (upper === "LOW") return en ? "Low" : "Thấp";
  return "--";
}

export function _cleanEvidenceTextVi(rawText) {
  const s = String(rawText || "");
  if (!s) return "";
  if (appState.lang === "en") {
    return s
      .replace(/➔/g, "→")
      .replace(/\(unescape_percent_decode\)/gi, "(%u / unescape decode)")
      .replace(/unescape_percent_decode/gi, "%u / unescape decode")
      .replace(/\(fromCharCode_decode\)/gi, "(String.fromCharCode assembly)")
      .replace(/fromCharCode_decode/gi, "String.fromCharCode assembly")
      .replace(/\(hex_escape_decode\)/gi, "(hex escape \\xNN)")
      .replace(/hex_escape_decode/gi, "hex escape \\xNN")
      .replace(/\(unicode_escape_decode\)/gi, "(Unicode escape \\uNNNN)")
      .replace(/unicode_escape_decode/gi, "Unicode escape \\uNNNN")
      .replace(/\(string_concat_fold\)/gi, "(fragmented string concatenation)")
      .replace(/string_concat_fold/gi, "fragmented string concatenation")
      .replace(/\beval_exec\b/gi, "eval() call")
      .replace(/\bunescape_decode\b/gi, "unescape() call")
      .replace(/\bfrom_char_code\b/gi, "String.fromCharCode() call");
  }
  return s
    .replace(/➔/g, "→")
    .replace(/\(unescape_percent_decode\)/gi, "(giải mã %u / unescape)")
    .replace(/unescape_percent_decode/gi, "giải mã %u / unescape")
    .replace(/\(fromCharCode_decode\)/gi, "(ghép ký tự String.fromCharCode)")
    .replace(/fromCharCode_decode/gi, "ghép ký tự String.fromCharCode")
    .replace(/\(hex_escape_decode\)/gi, "(chuỗi thoát thập lục phân \\xNN)")
    .replace(/hex_escape_decode/gi, "chuỗi thoát thập lục phân \\xNN")
    .replace(/\(unicode_escape_decode\)/gi, "(chuỗi thoát Unicode \\uNNNN)")
    .replace(/unicode_escape_decode/gi, "chuỗi thoát Unicode \\uNNNN")
    .replace(/\(string_concat_fold\)/gi, "(nối chuỗi phân mảnh)")
    .replace(/string_concat_fold/gi, "nối chuỗi phân mảnh")
    .replace(/\beval_exec\b/gi, "gọi hàm eval()")
    .replace(/\bunescape_decode\b/gi, "gọi hàm unescape()")
    .replace(/\bfrom_char_code\b/gi, "gọi String.fromCharCode()")
    .replace(/\(obj_(\d+)\s+0\s+R\)/gi, "(Đối tượng PDF #$1)")
    .replace(/obj_(\d+)\s+0\s+R/gi, "Đối tượng PDF #$1")
    .replace(/\(action:open_action\)/gi, "(Khóa /OpenAction)")
    .replace(/action:open_action\/JS/gi, "Mã JavaScript tại /OpenAction → /JS")
    .replace(/script:action:open_action/gi, "Mã JavaScript trong /OpenAction")
    .replace(/\(action:aa\)/gi, "(Khóa /AA)")
    .replace(/action:aa\/JS/gi, "Mã JavaScript tại /AA → /JS")
    .replace(/script:action:aa/gi, "Mã JavaScript trong /AA")
    .replace(/script:names_js/gi, "Danh mục JavaScript (/Names/JavaScript)");
}

export function _formatReadableCodeSnippet(rawSnippet) {
  const en = appState.lang === "en";
  const s = String(rawSnippet || "").trim();
  if (!s) return en ? "No script content extracted." : "Chưa trích xuất được nội dung đoạn mã.";
  const lines = s.split(/\r?\n/);
  const formattedSections = lines
    .map((line) => {
      const cleanLine = line.trim();
      if (!cleanLine) return "";
      let header = "";
      let body = cleanLine;
      const deobMatch = cleanLine.match(/^\[DEOBFUSCATED\s*\(([^)]+)\)\]:\s*(.*)$/i);
      const rawMatch = cleanLine.match(/^\[RAW\]:\s*(.*)$/i);
      if (deobMatch) {
        header = en
          ? `// Automatically deobfuscated (${_cleanEvidenceTextVi(deobMatch[1])}):`
          : `// Bản đã giải mã tự động (${_cleanEvidenceTextVi(deobMatch[1])}):`;
        body = deobMatch[2];
      } else if (rawMatch) {
        header = en ? "// Raw script in PDF:" : "// Mã gốc trong tệp PDF:";
        body = rawMatch[1];
      }
      const prettyBody = body
        .replace(/;\s*/g, ";\n")
        .replace(/\{\s*/g, "{\n  ")
        .replace(/\s*\}\s*/g, "\n}\n")
        .split("\n")
        .map((l) => l.trimEnd())
        .filter(Boolean)
        .join("\n");
      return header ? `${header}\n${prettyBody}` : prettyBody;
    })
    .filter(Boolean);
  return formattedSections.join("\n\n");
}

export function _formatAttackPathStepVi(step, isMal = true) {
  const en = appState.lang === "en";
  const s = String(step || "").trim();
  if (!s) return en ? "PDF Component" : "Thành phần PDF";
  if (s.includes("Catalog") || s.includes("/Trailer/Root") || s === "catalog:root") {
    return en ? "Document Root (/Catalog)" : "Khung gốc tài liệu (/Catalog)";
  }
  if (s.includes("Pages") || s === "pages:root") return en ? "Page Tree (/Pages)" : "Danh sách trang (/Pages)";
  if (s.startsWith("Page (")) {
    const m = s.match(/Kids\[(\d+)\]/i) || s.match(/\((\d+)\)/);
    if (en) return m ? `Document Page #${Number(m[1]) + 1}` : "Document Page";
    return m ? `Trang tài liệu số ${Number(m[1]) + 1}` : "Trang tài liệu";
  }
  if (s.includes("action:open_action/JS") || s.includes("script:action:open_action")) {
    return en ? "JavaScript at /OpenAction → /JS" : "Mã JavaScript tại /OpenAction → /JS";
  }
  if (s.includes("action:aa/JS") || s.includes("script:action:aa")) {
    return en ? "JavaScript at /AA → /JS" : "Mã JavaScript tại /AA → /JS";
  }
  if (s.includes("/Names/JavaScript") || s.includes("names_js")) {
    return en ? "JavaScript Name Tree (/Names/JavaScript)" : "Danh mục JavaScript (/Names/JavaScript)";
  }
  if (s.includes("/OpenAction") || s.includes("open_action")) {
    return en ? "Auto-Open Action (/OpenAction)" : "Hành động khi mở (/OpenAction)";
  }
  if (s.includes("/Catalog/AA") || s.includes("Action (/AA)") || s === "action:aa") {
    return en
      ? isMal
        ? "Additional Auto-Action (/AA)"
        : "Event Action (/AA)"
      : isMal
        ? "Hành động tự động (/AA)"
        : "Thiết lập sự kiện (/AA)";
  }
  if (s.includes("Annot") || s.includes("annot_")) {
    return en ? "Page Annotation / Link (/Annot)" : "Vùng tương tác / Liên kết trên trang";
  }
  if (s.startsWith("Script (")) {
    return en ? _cleanEvidenceTextVi(s) : _cleanEvidenceTextVi(s.replace("Script (", "Mã JavaScript ("));
  }
  if (s.startsWith("Action (")) {
    return en ? _cleanEvidenceTextVi(s) : _cleanEvidenceTextVi(s.replace("Action (", "Hành động ("));
  }
  return _cleanEvidenceTextVi(s);
}
export function scanAssessment(data) {
  const en = appState.lang === "en";
  if (data.verdict === "MALICIOUS") {
    return {
      tone: "danger",
      code: "malicious",
      title: en ? "Malware Warning Detected" : "Có cảnh báo mã độc",
      guidance: en
        ? "Do not open the original file. Create a sanitized copy via CDR if you need to read this document."
        : "Đừng mở bản gốc. Nếu cần đọc tài liệu, hãy tạo bản đã làm sạch.",
    };
  }
  const lockedGap = Boolean(
    data.forensic_dossier?.encryption_analysis?.password_locked ||
      data.forensic_dossier?.encryption_analysis?.is_password_locked,
  );
  if (lockedGap) {
    return {
      tone: "caution",
      code: "password_locked",
      title: en ? "Password-Locked PDF — Content Uninspected" : "Tệp bị khóa mật khẩu — chưa kiểm tra được nội dung",
      guidance: en
        ? "This PDF is password-protected, so internal structure and JavaScript could not be inspected. Do not open without verifying the sender or rescanning with its password."
        : "Tệp PDF được đặt mật khẩu nên chưa thể phân tích cấu trúc hay JavaScript bên trong. Đừng mở nếu chưa xác minh, hoặc nhập mật khẩu để quét sâu.",
    };
  }
  const taxonomy = data.threat_taxonomy ?? data.forensic_dossier?.threat_taxonomy;
  const heads = taxonomy?.ml_label_predictions;
  if (heads?.some((head) => head.evidence_status === "observed")) {
    return {
      tone: "caution",
      code: "observed_caution",
      title: en ? "Suspicious Indicators Observed" : "Có dấu hiệu đáng ngờ",
      guidance: en
        ? "Avoid opening the original file. Create a sanitized copy via CDR before viewing."
        : "Tránh mở bản gốc. Nếu cần đọc tài liệu, hãy tạo bản đã làm sạch.",
    };
  }
  const detectedCount = taxonomy?.detected_count ?? 0;
  const rawScripts = data.forensic_dossier?.threat_scripts;
  const verifiedBenignJs =
    data.forensic_dossier?.js_semantics?.is_verified_benign_js === true &&
    Boolean(rawScripts?.length) &&
    rawScripts.every((s) => s && s.is_verified_benign === true);
  const hasThreatScripts = Boolean(rawScripts?.length) && !verifiedBenignJs;
  const staticCheckClear =
    heads?.length &&
    detectedCount === 0 &&
    !hasThreatScripts &&
    heads.every((head) => head.evidence_status === "not_observed");
  if (!data.prediction_available || data.verdict !== "BENIGN" || data.is_ood !== false || !staticCheckClear) {
    return {
      tone: "caution",
      code: "review_caution",
      title: en ? "Review Recommended Before Opening" : "Cần lưu ý trước khi mở tệp",
      guidance: en
        ? "Hold off opening the original file. Uncommon structure or unverified signals were observed. Consider running CDR before viewing."
        : "Tạm thời đừng mở bản gốc. Hệ thống ghi nhận cấu trúc ít gặp hoặc tín hiệu chưa được xác minh. Cân nhắc làm sạch tệp trước khi đọc.",
    };
  }
  return {
    tone: "clear",
    code: "clear",
    title: en ? "No Malicious Indicators Detected" : "Chưa phát hiện dấu hiệu độc hại",
    guidance: en
      ? "Result applies to the static and model checks completed for this file."
      : "Kết quả áp dụng cho các phép kiểm tra đã hoàn tất.",
  };
}
export async function consumeCloudStream(response, onDelta, onReady) {
  const reader = response.body?.getReader();
  if (!reader) throw new Error("cloud_ai_invalid_response");
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let pending = "";
  let fullReply = "";
  let completed = false;
  try {
    while (!completed) {
      const { value, done } = await reader.read();
      pending = (pending + decoder.decode(value, { stream: !done })).replace(/\r\n/g, "\n");
      for (let boundary = pending.indexOf("\n\n"); boundary !== -1; boundary = pending.indexOf("\n\n")) {
        const frame = pending.slice(0, boundary);
        pending = pending.slice(boundary + 2);
        const event = frame.match(/^event: ?(.*)$/m)?.[1]?.trim();
        const fields = frame.split("\n").filter((line) => line.startsWith("data:"));
        if (!fields.length) continue;
        const data = JSON.parse(fields.map((line) => line.slice(5).replace(/^ /, "")).join("\n"));
        if (!data || typeof data !== "object") throw new Error("cloud_ai_invalid_response");
        if (event === "error") throw new Error(String(data.detail || "cloud_ai_provider_error"));
        if (event === "ready" && data.mode === "cloud") onReady?.();
        if (event === "delta") {
          if (typeof data.text !== "string" || fullReply.length + data.text.length > 16000) {
            throw new Error("cloud_ai_invalid_response");
          }
          fullReply += data.text;
          if (fullReply.trim()) onDelta(fullReply);
        } else if (event === "done") {
          if (data.mode !== "cloud" || !fullReply.trim()) throw new Error("cloud_ai_invalid_response");
          completed = true;
          break;
        }
      }
      if (pending.length > 65536) throw new Error("cloud_ai_invalid_response");
      if (done && !completed) throw new Error("cloud_ai_stream_interrupted");
    }
    return fullReply.trim();
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}
const MAIL_ACTION_LABELS = {
  HELD_FOR_REVIEW: "Cần kiểm tra thêm",
  QUARANTINED_PASSWORD_LOCKED: "Đã cách ly tệp khóa mật khẩu",
  QUARANTINED_ATTACHMENT: "Đã cách ly tệp đính kèm",
  DISARMED_AND_QUARANTINED: "Đã làm sạch và cách ly bản gốc",
  PASSED: "Đã kiểm tra email",
};

const MAIL_ACTION_LABELS_EN = {
  HELD_FOR_REVIEW: "Held for review",
  QUARANTINED_PASSWORD_LOCKED: "Quarantined password-locked PDF",
  QUARANTINED_ATTACHMENT: "Attachment quarantined",
  DISARMED_AND_QUARANTINED: "Disarmed & original quarantined",
  PASSED: "Email verified",
};

export function mailOutcome(data) {
  const en = appState.lang === "en";
  const raw = data.action_taken || data.action;
  const action =
    data.unavailable_attachments > 0
      ? "HELD_FOR_REVIEW"
      : raw === "SANITIZED_ATTACHMENT"
        ? "DISARMED_AND_QUARANTINED"
        : raw === "DELIVERED_CLEAN"
          ? "PASSED"
          : raw;
  const tone = action === "PASSED" ? "success" : "warning";
  const table = en ? MAIL_ACTION_LABELS_EN : MAIL_ACTION_LABELS;
  return {
    action,
    tone,
    label: table[action] || (en ? "Unknown processing status" : "Chưa xác định trạng thái xử lý"),
  };
}

export function mailSenderOrSource(data) {
  if (data.source === "generated_from_pdf") return appState.lang === "en" ? "Generated from PDF" : "Tạo từ PDF";
  return data.sender_full || data.sender || "--";
}

export function renderEMLInspectionResult(data) {
  if (!data) return;
  const en = appState.lang === "en";
  const { action, tone, label } = mailOutcome(data);
  const attachments = Array.isArray(data.attachments) ? data.attachments : [];
  const sanitized = attachments.filter((attachment) => attachment.disarmed === true).length;
  const quarantined = attachments.filter((attachment) => attachment.quarantine_path && !attachment.disarmed).length;
  const details = [];
  if (quarantined) {
    details.push(
      en
        ? `${quarantined} file(s) quarantined with replacement notice`
        : `${quarantined} tệp bị cách ly, có thông báo thay thế`,
    );
  }
  if (sanitized) details.push(en ? `${sanitized} file(s) sanitized` : `Đã làm sạch ${sanitized} tệp`);
  let result = details.join(". ") || label;
  if (action === "HELD_FOR_REVIEW") {
    result = en
      ? `Unverified attachment — manual review required${details.length ? ". " + result : ""}`
      : `Có tệp đính kèm chưa xác minh — cần kiểm tra thêm${details.length ? ". " + result : ""}`;
  } else if (action === "PASSED") {
    result =
      data.total_attachments > 0
        ? en
          ? "No PDF attachment exceeded threshold"
          : "Không có tệp PDF vượt ngưỡng"
        : en
          ? "No PDF attachment to inspect"
          : "Không có PDF đính kèm để kiểm tra";
  }
  const badgeCls =
    tone === "success"
      ? "px-2.5 py-0.5 rounded-md text-xs font-bold bg-emerald-50 text-tertiary border border-emerald-200"
      : "px-2.5 py-0.5 rounded-md text-xs font-bold bg-amber-100 text-amber-800";

  const tabCard = document.getElementById("mail-tab-result-card");
  if (tabCard) {
    tabCard.classList.remove("hidden");
    document.getElementById("mail-tab-res-subject").textContent = data.subject || "--";
    document.getElementById("mail-tab-res-sender").textContent = mailSenderOrSource(data);
    document.getElementById("mail-tab-res-attachments").textContent = en
      ? `${data.total_attachments || 0} attachment(s)`
      : `${data.total_attachments || 0} tệp đính kèm`;
    const threatsEl = document.getElementById("mail-tab-res-threats");
    if (threatsEl) {
      threatsEl.textContent = result;
      threatsEl.className = tone === "success" ? "text-xs font-bold text-tertiary" : "text-xs font-bold text-amber-800";
    }
    const tabBadge = document.getElementById("mail-tab-action-badge");
    if (tabBadge) {
      tabBadge.textContent = label;
      tabBadge.className = badgeCls;
    }
    const tabDlBtn = document.getElementById("btn-mail-tab-download-eml");
    if (tabDlBtn) {
      const canDownload = action !== "HELD_FOR_REVIEW" && data.has_sanitized_eml !== false && Boolean(data.eml_job_id);
      tabDlBtn.classList.toggle("hidden", !canDownload);
      if (!canDownload) tabDlBtn.removeAttribute("href");
      else tabDlBtn.href = `/api/gateway/download/eml/${encodeURIComponent(data.eml_job_id)}`;
    }
  }
}
