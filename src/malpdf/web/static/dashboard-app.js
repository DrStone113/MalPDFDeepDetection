import {
  cancelActiveChat,
  evaluateClientAIHardware,
  relocalizeAIChatWelcome,
  renderAIExplainer,
  switchAITab,
  wireAIChatEvents,
} from "./dashboard-ai.js";
import {
  _cleanEvidenceTextVi,
  _confidenceVi,
  _formatApiErrorVi,
  _formatAttackPathStepVi,
  _formatReadableCodeSnippet,
  _formatScanErrorVi,
  _INDICATOR_EN,
  _INDICATOR_VI,
  animateValue,
  appState,
  copyText,
  dom,
  formatBytesVi,
  formatEtaDuration,
  formatTransferRate,
  icon as iconNode,
  initTrustedTypes,
  mailOutcome,
  mailSenderOrSource,
  prefersReducedMotion,
  registerMorphIconsRuntime,
  renderEMLInspectionResult,
  scanAssessment,
  setIcon,
  showToast,
  syncGraphPopover,
  updateTabs,
} from "./dashboard-core.js";
import {
  applyStaticI18n,
  buildModelAttributionRows,
  buildStaticBehaviorChain,
  buildXaiProofSummary,
  isEn,
  normalizeLang,
  syncTableMobileLabels,
  t,
  translateBehaviorTag,
  translateCdrField,
  translateMitreItem,
  translateSiemAction,
  translateSiemEventType,
  translateSiemVerdict,
  translateTaxonomyCategory,
  translateTaxonomyFamily,
  translateTaxonomyHead,
  translateTaxonomyOverview,
} from "./dashboard-i18n.js";
import { loadIntegrationsHub, relocalizeIntegrationsHub, wireIntegrationsHub } from "./dashboard-integrations.js";
import { createMorph, defineMorphIcon } from "./morphicons-2.0.2.min.js";

const MORPH_ICON_PATHS = {
  account_tree: "M10 3h4v4h-4zM3 17h4v4H3zM10 17h4v4h-4zM17 17h4v4h-4zM12 7v10M5 17v-5h14v5",
  analytics: "M4 4h16v16H4zM8 16v-3m4 3V8m4 8v-5",
  animation: "M12 3h7l2 5-2 5h-7L9 8zM5 9l-3 5 3 5h7l3-5",
  arrow_downward: "M12 4v15m-6-6 6 6 6-6",
  arrow_forward: "M4 12h15m-6-6 6 6-6 6",
  arrow_upward: "M12 20V5m-6 6 6-6 6 6",
  auto_awesome_motion: "M4 8V4h4m8 0h4v4M4 16v4h4m8 0h4v-4M12 7l1.5 3.5L17 12l-3.5 1.5L12 17l-1.5-3.5L7 12l3.5-1.5z",
  bolt: "M13 2 5 13h6l-1 9 9-12h-6z",
  check: "m4 12 5 5L20 6",
  check_circle: "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0zM8 12l3 3 5-6",
  checklist: "m3 7 2 2 3-4m2 3h11M3 15l2 2 3-4m2 3h11",
  cleaning_services: "M13 3h3v8h-3zM8 11h10l3 9H3l2-6zM8 17l-1 3m6-3v3m4-3 1 3",
  close: "m6 6 12 12M18 6 6 18",
  cloud_done: "M6 18a4 4 0 0 1-1-7.9A6 6 0 0 1 16.5 8a5 5 0 0 1 1.5 10zM9 12l2 2 4-4",
  cloud_upload: "M6 18a4 4 0 0 1-1-7.9A6 6 0 0 1 16.5 8a5 5 0 0 1 1.5 10M12 19v-8m-3 3 3-3 3 3",
  compare: "M9 4H4v16h5m6-16h5v16h-5M12 3v18m-5-5 2-3m6-4 3 4",
  content_cut:
    "M5.5 4a2.5 2.5 0 1 1 0 5 2.5 2.5 0 0 1 0-5zm0 11a2.5 2.5 0 1 1 0 5 2.5 2.5 0 0 1 0-5zM8 8l12 12M8 16 20 4",
  dark_mode: "M20.9 14A9 9 0 0 1 10 3.1 9 9 0 1 0 20.9 14Z",
  description: "M5 3h9l5 5v13H5zM14 3v5h5M8 12h8m-8 4h8",
  document_scanner: "M3 7V3h4m10 0h4v4M3 17v4h4m10 0h4v-4M8 6h6l2 2v10H8zm2 6h4m-4 3h4",
  download: "M12 3v12m-5-5 5 5 5-5M4 16v4h16v-4",
  error: "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0zM12 7v6m0 4h.01",
  expand_more: "m5 9 7 7 7-7",
  fact_check: "M4 5h16v14H4zM7 9h4m-4 5h4m2-2 2 2 3-4",
  filter_alt: "M3 4h18l-7 8v6l-4 2v-8z",
  find_in_page: "M8 21H5V3h9l5 5v3m-5-8v5h5m-1 6a3.5 3.5 0 1 1-7 0 3.5 3.5 0 0 1 7 0zm-1 3 4 4",
  fit_screen: "M3 8V4h5m8 0h5v4M3 16v4h5m8 0h5v-4M7 8h10v8H7z",
  forum: "M3 4h14v11H7l-4 3zm17 5h1v12l-3-3h-7",
  forward_to_inbox: "M12 18H3V5h18v7M3 6l9 7 9-7m-6 11h7m-3-3 3 3-3 3",
  gpp_maybe: "M12 3l8 3v5c0 5-3 8-8 10-5-2-8-5-8-10V6zm0 5v5m0 3h.01",
  healing: "m4 9 5-5 11 11-5 5zM9 15l6-6m-4 3h.01m2-2h.01m0 4h.01m2-2h.01",
  help: "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0zM9 9a3 3 0 1 1 5 2c-1 1-2 1.5-2 3m0 3h.01",
  help_clinic: "M5 20V7h14v13zM9 7V4h6v3m-3 4v5m-2.5-2.5h5",
  history: "M3 4v5h5M3.5 9a9 9 0 1 1 .1 6M12 8v5l3 2",
  hub: "M8 12a4 4 0 1 0 8 0 4 4 0 1 0-8 0zm4-4V3m0 18v-5m-4-4H3m18 0h-5M12 3h.01m0 18h.01M3 12h.01m18 0h.01",
  info: "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0zM12 11v6m0-10h.01",
  language:
    "M12 2a10 10 0 1 0 0 20 10 10 0 1 0 0-20zM2 12h20M12 2c2.5 2.7 4 6.2 4 10s-1.5 7.3-4 10c-2.5-2.7-4-6.2-4-10s1.5-7.3 4-10z",
  light_mode:
    "M16 12a4 4 0 1 1-8 0 4 4 0 0 1 8 0zM12 2v2m0 16v2M2 12h2m16 0h2M4.9 4.9l1.4 1.4m11.4 11.4 1.4 1.4m0-14.2-1.4 1.4M6.3 17.7l-1.4 1.4",
  lightbulb: "M9 18v-2a6 6 0 1 1 6 0v2zm1 3h4",
  lock: "M5 10h14v11H5zM8 10V7a4 4 0 1 1 8 0v3m-4 4v3",
  manage_search: "M3 6h12M3 10h6m-6 4h5m10 0a4 4 0 1 1-8 0 4 4 0 0 1 8 0zm-1 3 4 4",
  mark_email_read: "M12 19H3V5h18v8M3 6l9 7 9-7m-6 12 2 2 4-4",
  memory: "M6 6h12v12H6zM9 9h6v6H9zm0-6v3m6-3v3m-6 12v3m6-3v3M3 9h3m-3 6h3m12-6h3m-3 6h3",
  pending: "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0zM8 12h.01m4 0h.01m4 0h.01",
  picture_as_pdf: "M6 3h8l4 4v14H6zm8 0v4h4M9 16c3-2 4-5 3-6-1-1 0 5 3 6 2 1 1-3-4-1-2 1-3 2-2 1z",
  progress_activity: "M12 3a9 9 0 1 1-9 9",
  psychology: "M9 21v-3H5v-4H3l2-4a8 8 0 1 1 11 8v3m-6-10a3 3 0 1 0 6 0 3 3 0 1 0-6 0z",
  radio_button_unchecked: "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0z",
  receipt_long: "M6 3l2 1.5L10 3l2 1.5L14 3l2 1.5L18 3v18l-2-1.5L14 21l-2-1.5L10 21l-2-1.5L6 21zM9 8h6m-6 4h6m-6 4h4",
  refresh: "M20 4v5h-5m5-.5a8 8 0 1 0 0 6.5",
  restart_alt: "M12 3v5m-3-2 3 2 3-2m-7 1a7.5 7.5 0 1 0 8 0",
  route: "M6 4a2 2 0 1 1 0 4 2 2 0 0 1 0-4zm12 12a2 2 0 1 1 0 4 2 2 0 0 1 0-4zM6 8v7a3 3 0 0 0 6 0V9a3 3 0 0 1 6 0v7",
  schedule: "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0zM12 6v6l4 2",
  security_update_warning: "M6 3h12v18H6zM12 7v5m0 3h.01M10 18h4",
  send: "m3 4 18 8-18 8 3-8zM6 12h15",
  shield: "M12 3l8 3v5c0 5-3 8-8 10-5-2-8-5-8-10V6z",
  surgical: "m3 18 8-8 3 3-8 8H3zm8-8 6-7c2-1 4 1 4 3l-7 7",
  swap_vert: "M8 19V5m-4 4 4-4 4 4m4-4v14m-4-4 4 4 4-4",
  terminal: "M3 5h18v14H3zm4 4 3 3-3 3m6 0h4",
  touch_app: "M9 13V8a2 2 0 0 1 4 0v4l5 2v5l-2 2h-5l-6-7 2-2zm-3-5a5 5 0 0 1 10 0",
  tune: "M3 6h4m4 0h10M3 12h10m4 0h4M3 18h4m4 0h10M7 4v4m6 2v4m-6 2v4",
  upload_file: "M5 3h9l5 5v13H5zm9 0v5h5m-7 10v-6m-3 3 3-3 3 3",
  verified: "m12 3 3 2 3 .5.5 3 2 3.5-2 3-.5 3-3 .5-3 2-3-2-3-.5-.5-3-2-3 2-3.5.5-3L9 5zM8.5 12l2.5 2.5 4.5-5",
  verified_user: "M12 3l8 3v5c0 5-3 8-8 10-5-2-8-5-8-10V6zm-4 9 3 3 5-6",
  vertical_split: "M3 5h18v14H3zM11 5v14m3-10h4m-4 4h4m-4 3h4",
  view_column: "M3 5h18v14H3zM9 5v14m6-14v14",
  warning: "M12 3 2.5 20h19zM12 9v5m0 3h.01",
};

function syncBrandShieldTone(tone) {
  const shield = document.getElementById("brand-shield-icon");
  if (!shield || typeof shield.morphTo !== "function") return;
  const iconKey = tone === "danger" ? "gpp_maybe" : tone === "clear" ? "verified_user" : "shield";
  const nextPath = MORPH_ICON_PATHS[iconKey];
  if (nextPath && shield.dataset.activeIcon !== iconKey) {
    shield.dataset.activeIcon = iconKey;
    shield.morphTo(nextPath, "snappy");
  }
}

function hydrateInitialMorphIcons() {
  const shield = document.getElementById("brand-shield-icon");
  if (shield) shield.dataset.activeIcon = "verified_user";
  for (const id of [
    "lang-toggle-icon",
    "theme-toggle-icon",
    "status-icon",
    "graph-controls-chevron",
    "btn-toggle-analyzers-icon",
    "cdr-disarm-icon",
    "mail-active-job-icon",
    "queue-more-pdf-icon",
  ]) {
    const el = document.getElementById(id);
    if (el) setIcon(el, el.dataset.icon || "info", { animate: false });
  }
  for (const ind of document.querySelectorAll(".sort-indicator")) {
    setIcon(ind, ind.dataset.icon || "swap_vert", { animate: false });
  }
}

const MAIL_ACTIVE_JOB_LABEL = "Kiểm tra qua Email với PDF đang mở";
const PRIMARY_TAB_ORDER = ["scan", "graph", "cdr", "mail", "siem", "integrations"];
let redrawAmbientCanvas = null;

function mailActiveJobLabel() {
  return isEn() ? t("mail_active_btn") : MAIL_ACTIVE_JOB_LABEL;
}

const colorSchemeMeta = document.querySelector('meta[name="color-scheme"]');
const systemDarkScheme = window.matchMedia("(prefers-color-scheme: dark)");

function hasStagedScanJob() {
  return Boolean(appState.currentScanResult?.scan_id);
}

function setUnreadyActionState(button, ready, titleWhenUnready) {
  if (!button) return;
  const unready = !ready && !button.disabled;
  button.classList.toggle("is-unready", unready);
  if (unready) {
    button.setAttribute("aria-disabled", "true");
    if (titleWhenUnready) {
      button.title = titleWhenUnready;
      button.dataset.unreadyTitle = titleWhenUnready;
    }
  } else {
    button.removeAttribute("aria-disabled");
    if (button.dataset.unreadyTitle && button.title === button.dataset.unreadyTitle) {
      button.removeAttribute("title");
    }
    delete button.dataset.unreadyTitle;
  }
}

function syncWorkbenchState({ scanning = false } = {}) {
  const hasJob = hasStagedScanJob();
  const overview = document.getElementById("scan-pipeline-overview");
  const resultsPanel = document.getElementById("results-panel");
  if (overview) overview.classList.toggle("hidden", hasJob || scanning);
  if (resultsPanel) resultsPanel.classList.toggle("hidden", !hasJob);
  setUnreadyActionState(document.getElementById("btn-execute-disarm"), hasJob, t("cdr_btn_unready"));
  setUnreadyActionState(document.getElementById("btn-inspect-active-job-mail"), hasJob, t("mail_active_unready"));
  if (graphModule?.syncGraphNodeReadiness) {
    graphModule.syncGraphNodeReadiness();
  } else {
    setUnreadyActionState(
      document.getElementById("btn-ablate-node"),
      Boolean(appState.selectedGraphNode),
      t("ablation_btn_unready"),
    );
  }
}

function isDarkScheme() {
  return colorSchemeMeta.content === "dark" || (colorSchemeMeta.content === "light dark" && systemDarkScheme.matches);
}

function updateThemeToggle() {
  document.documentElement.toggleAttribute("data-system-dark", systemDarkScheme.matches);
  const isDark = isDarkScheme();
  const label = isDark ? t("theme_to_light") : t("theme_to_dark");
  const button = document.getElementById("btn-theme-toggle");
  setIcon(document.getElementById("theme-toggle-icon"), isDark ? "light_mode" : "dark_mode");
  document.getElementById("theme-toggle-text").textContent = isDark ? t("theme_light") : t("theme_dark");
  button.setAttribute("aria-label", label);
  button.title = label;
  redrawAmbientCanvas?.();
}

function syncThemeMetaFromStorage() {
  let scheme = "light";
  try {
    const saved = localStorage.getItem("color-scheme");
    if (saved === "light" || saved === "dark") scheme = saved;
  } catch {
    // Storage can be unavailable in embedded or restricted browser sessions.
  }
  colorSchemeMeta.content = scheme;
  updateThemeToggle();
}

function toggleColorScheme() {
  const next = isDarkScheme() ? "light" : "dark";
  colorSchemeMeta.content = next;
  updateThemeToggle();
  try {
    if (next === "light") localStorage.removeItem("color-scheme");
    else localStorage.setItem("color-scheme", "dark");
  } catch {
    // The theme still applies for the current page if storage is blocked.
  }
}

function syncVisualDiffLocale() {
  const indicator = document.getElementById("diff-page-indicator");
  if (indicator) {
    indicator.textContent = t("cdr_page_indicator", {
      cur: (appState.currentDiffPage || 0) + 1,
      total: appState.totalDiffPages || 1,
    });
  }
  const status = document.getElementById("diff-status");
  if (status && Number.isInteger(appState.lastVisualDiffErrorPage)) {
    const p = appState.lastVisualDiffErrorPage + 1;
    status.textContent = isEn() ? `Could not render page ${p} preview yet.` : `Chưa tải được ảnh xem trước trang ${p}.`;
  }
}

function syncLiveOverlayLocale() {
  const state = appState.liveOverlayState;
  const step1Label = document.getElementById("scan-step-1-label");
  const step2Label = document.getElementById("scan-step-2-label");
  const addMoreBtn = document.getElementById("btn-queue-more-pdf");
  if (addMoreBtn) addMoreBtn.title = t("btn_queue_more_pdf_aria");
  if (!state) {
    if (step1Label) step1Label.textContent = t("scan_step_1_upload");
    if (step2Label) step2Label.textContent = t("scan_step_2");
    const mailBtn = document.getElementById("btn-inspect-active-job-mail");
    const mailText = document.getElementById("mail-active-job-text");
    if (mailText) {
      mailText.textContent = mailBtn?.disabled
        ? isEn()
          ? "Packaging & inspecting via Mail Gateway..."
          : "Đang đóng gói & quét qua Cổng Email..."
        : mailActiveJobLabel();
    }
    return;
  }
  const phaseBadge = document.getElementById("scan-phase-badge");
  const text = document.getElementById("scan-spinner-text");
  const subtext = document.getElementById("scan-spinner-subtext");
  const sizeText = document.getElementById("scan-file-size");
  const en = isEn();
  if (state.mode === "parallel") {
    const bothActive = state.uploadingCount > 0 && state.scanningCount > 0;
    if (phaseBadge) {
      if (bothActive) {
        phaseBadge.className =
          "inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-bold bg-blue-50 text-primary-container border border-blue-200";
        phaseBadge.replaceChildren(
          iconNode("bolt", "text-[14px]"),
          dom("span", {}, t("scan_phase_parallel_both", { done: state.settledCount, total: state.totalCount })),
        );
      } else if (state.uploadingCount > 0) {
        phaseBadge.className =
          "inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-bold bg-sky-50 text-sky-700 border border-sky-200";
        phaseBadge.replaceChildren(
          iconNode("cloud_upload", "text-[14px]"),
          dom("span", {}, t("scan_phase_parallel_upload", { up: state.uploadingCount })),
        );
      } else {
        phaseBadge.className =
          "inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-bold bg-blue-50 text-primary-container border border-blue-200";
        phaseBadge.replaceChildren(
          iconNode("document_scanner", "text-[14px]"),
          dom("span", {}, t("scan_phase_parallel_scan", { done: state.settledCount, total: state.totalCount })),
        );
      }
    }
    if (sizeText) {
      sizeText.textContent = en
        ? `${state.settledCount}/${state.totalCount} files`
        : `${state.settledCount}/${state.totalCount} tệp`;
    }
    if (text) {
      if (bothActive && state.primaryUploadName && state.primaryScanName) {
        text.textContent = en
          ? `Uploading "${state.primaryUploadName}" • Scanning "${state.primaryScanName}"`
          : `Đang tải "${state.primaryUploadName}" • Đang quét "${state.primaryScanName}"`;
      } else if (state.uploadingCount > 0) {
        text.textContent = en
          ? `Uploading ${state.uploadingCount} PDFs in parallel (${state.settledCount}/${state.totalCount} done)...`
          : `Đang tải song song ${state.uploadingCount} tệp PDF (${state.settledCount}/${state.totalCount} xong)...`;
      } else {
        text.textContent = en
          ? `Scanning ${state.scanningCount} PDFs in parallel (${state.settledCount}/${state.totalCount} done)...`
          : `Đang quét song song ${state.scanningCount} tệp PDF (${state.settledCount}/${state.totalCount} xong)...`;
      }
    }
    if (subtext) {
      const ratePart = formatTransferRate(state.totalBps || 0);
      const parts = en
        ? [
            state.uploadingCount > 0 ? `Upload: ${state.uploadingCount}${ratePart ? ` (${ratePart})` : ""}` : "",
            state.scanningCount > 0 ? `Scan: ${state.scanningCount}` : "",
            state.queuedCount > 0 ? `Queued: ${state.queuedCount}` : "",
            state.settledCount > 0 ? `Done: ${state.settledCount}/${state.totalCount}` : "",
          ]
        : [
            state.uploadingCount > 0 ? `Tải: ${state.uploadingCount}${ratePart ? ` (${ratePart})` : ""}` : "",
            state.scanningCount > 0 ? `Quét: ${state.scanningCount}` : "",
            state.queuedCount > 0 ? `Chờ: ${state.queuedCount}` : "",
            state.settledCount > 0 ? `Xong: ${state.settledCount}/${state.totalCount}` : "",
          ];
      subtext.textContent = parts.filter(Boolean).join(" • ");
    }
    if (step1Label) {
      step1Label.textContent =
        state.uploadedCount >= state.totalCount
          ? en
            ? `1. Uploaded ${state.totalCount}/${state.totalCount}`
            : `1. Đã tải ${state.totalCount}/${state.totalCount} tệp`
          : en
            ? `1. Uploading (${state.uploadedCount}/${state.totalCount})`
            : `1. Tải lên (${state.uploadedCount}/${state.totalCount})`;
    }
    if (step2Label) {
      step2Label.textContent = en
        ? `2. Parallel scan (${state.settledCount}/${state.totalCount})`
        : `2. Quét song song (${state.settledCount}/${state.totalCount})`;
    }
    return;
  }
  if (step2Label) step2Label.textContent = t("scan_step_2");
  if (state.phase === "scanning") {
    if (phaseBadge) {
      phaseBadge.className =
        "inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-bold bg-blue-50 text-primary-container border border-blue-200";
      phaseBadge.replaceChildren(
        iconNode("document_scanner", "text-[14px]"),
        dom("span", {}, t("scan_phase_2_analyze")),
      );
    }
    if (text) text.textContent = t("scan_uploaded_title", { name: state.fileName });
    if (subtext) {
      subtext.textContent = en
        ? `Uploaded (${state.uploadSec.toFixed(1)}s) • Extracting structure graph and scoring...`
        : `Đã tải lên (${state.uploadSec.toFixed(1)}s) • Đang phân tích cấu trúc và chấm điểm...`;
    }
    if (step1Label) {
      step1Label.textContent = en
        ? `1. Uploaded (${state.uploadSec.toFixed(1)}s)`
        : `1. Đã tải lên (${state.uploadSec.toFixed(1)}s)`;
    }
  } else {
    if (phaseBadge) {
      phaseBadge.className =
        "inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-bold bg-sky-50 text-sky-700 border border-sky-200";
      phaseBadge.replaceChildren(
        iconNode("cloud_upload", "text-[14px]"),
        dom("span", {}, state.phase === "preparing" ? t("scan_phase_1_prep") : t("scan_phase_1_upload")),
      );
    }
    if (text) {
      text.textContent =
        state.phase === "preparing"
          ? t("scan_preparing_title", { name: state.fileName })
          : t("scan_uploading_title", { name: state.fileName });
    }
    if (subtext) {
      if (state.phase === "preparing") {
        subtext.textContent = t("scan_preparing_sub");
      } else if (Number.isFinite(state.loaded) && Number.isFinite(state.total) && state.total > 0) {
        const payloadTotal =
          Number.isFinite(state.transferBytes) && state.transferBytes > 0 ? state.transferBytes : state.total;
        const displayLoaded =
          state.loaded >= state.total
            ? payloadTotal
            : Math.min(payloadTotal, Math.round((state.loaded / state.total) * payloadTotal));
        const sentPart = en
          ? `Sent ${formatBytesVi(displayLoaded)} / ${formatBytesVi(payloadTotal)}`
          : `Đã gửi ${formatBytesVi(displayLoaded)} / ${formatBytesVi(payloadTotal)}`;
        const ratePart = formatTransferRate(Number.isFinite(state.bps) ? state.bps : (state.mbps || 0) * 1024 * 1024);
        const etaPart = formatEtaDuration(state.etaSec, appState.lang);
        subtext.textContent = [sentPart, ratePart, etaPart].filter(Boolean).join(" • ");
      } else {
        subtext.textContent = en
          ? `Uploading ${formatBytesVi(state.transferBytes ?? state.fileSize)} to server...`
          : `Đang truyền ${formatBytesVi(state.transferBytes ?? state.fileSize)} lên máy chủ...`;
      }
    }
    if (step1Label) {
      step1Label.textContent =
        Number.isFinite(state.pct) && state.pct > 0
          ? en
            ? `1. Uploading (${state.pct}%)`
            : `1. Đang tải lên (${state.pct}%)`
          : t("scan_step_1_upload");
    }
  }
}

function applyLanguage(nextLang, { persist = false } = {}) {
  const norm = normalizeLang(nextLang);
  appState.lang = norm;
  if (persist) {
    try {
      if (norm === "vi") localStorage.removeItem("malpdf-lang");
      else localStorage.setItem("malpdf-lang", norm);
    } catch {
      // Language still applies for this session if storage is blocked.
    }
  }
  applyStaticI18n(norm);
  updateThemeToggle();
  syncWorkbenchState({ scanning: Boolean(document.getElementById("dropzone")?.dataset.scanning) });
  syncLiveOverlayLocale();
  if (appState.lastHealthData) renderHealthTelemetry(appState.lastHealthData);
  if (appState.lastJobsList) renderVerticalQueue(appState.lastJobsList);
  if (appState.currentScanResult) {
    renderScanResult(appState.currentScanResult, appState.currentCDRAudit, { relocalizeOnly: true });
  } else {
    resetCDRAfterCard();
  }
  if (appState.lastMailInspection) renderEMLInspectionResult(appState.lastMailInspection);
  if (appState.lastMailHistory) renderMailGatewayHistory(appState.lastMailHistory);
  if (appState.lastSiemData) renderSiemLogs(appState.lastSiemData);
  if (appState.lastQuarantineList) renderQuarantineVault(appState.lastQuarantineList);
  syncVisualDiffLocale();
  if (graphModule?.refreshGraphLocale) {
    graphModule.refreshGraphLocale();
  } else if (appState.graphLoadState === "module_error") {
    const gStatus = document.getElementById("graph-load-status");
    if (gStatus) {
      gStatus.textContent = isEn()
        ? "Could not load graph view. Click the Structure Graph tab again to retry."
        : "Không tải được sơ đồ. Bấm lại tab Sơ đồ cấu trúc để thử lại.";
    }
  }
  evaluateClientAIHardware();
  relocalizeAIChatWelcome();
  relocalizeIntegrationsHub();
  for (const table of document.querySelectorAll("table[id]")) {
    syncTableMobileLabels(table);
    if (table.tBodies?.[0]) resortActiveTable(table.tBodies[0]);
  }
}

function syncLangFromStorage() {
  let lang = "vi";
  try {
    const saved = localStorage.getItem("malpdf-lang");
    if (saved === "en" || saved === "vi") lang = saved;
  } catch {
    // Storage can be unavailable in embedded or restricted browser sessions.
  }
  applyLanguage(lang, { persist: false });
}

function toggleLanguage() {
  applyLanguage(isEn() ? "vi" : "en", { persist: true });
}

window.addEventListener("storage", (event) => {
  if (!event.key || event.key === "color-scheme") syncThemeMetaFromStorage();
  if (!event.key || event.key === "malpdf-lang") syncLangFromStorage();
});
systemDarkScheme.addEventListener("change", updateThemeToggle);

function initAmbientCyberCanvas() {
  const canvas = document.getElementById("ambient-cyber-canvas");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
  let rafId = 0;
  let w = window.innerWidth;
  let h = window.innerHeight;
  canvas.width = w;
  canvas.height = h;

  const nodes = [];
  const count = Math.min(46, Math.max(24, Math.floor((w * h) / 36000)));
  const lightPalette = ["0, 82, 168", "71, 85, 105", "2, 132, 199"];
  const darkPalette = ["142, 197, 255", "148, 163, 184", "56, 189, 248"];

  for (let i = 0; i < count; i++) {
    nodes.push({
      rx: Math.random(),
      ry: Math.random(),
      vx: (Math.random() - 0.5) * 0.00018,
      vy: (Math.random() - 0.5) * 0.00018,
      radius: Math.random() * 2.2 + 1.6,
      colorIdx: i % 3,
      baseAlpha: Math.random() * 0.18 + 0.12,
      phase: Math.random() * Math.PI * 2,
    });
  }

  function renderCyberNetwork(ts, advance = true) {
    ctx.clearRect(0, 0, w, h);
    const dark = isDarkScheme();
    const palette = dark ? darkPalette : lightPalette;
    const edgeRgb = dark ? "148, 163, 184" : "100, 116, 139";
    const packetRgb = dark ? "142, 197, 255" : "0, 82, 168";
    const timeSec = (ts || 0) * 0.001;
    const maxDist = 210;

    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      if (advance) {
        n.rx += n.vx;
        n.ry += n.vy;
        if (n.rx < 0.02 || n.rx > 0.98) n.vx *= -1;
        if (n.ry < 0.02 || n.ry > 0.98) n.vy *= -1;
      }

      const rgb = palette[n.colorIdx];
      const nx = n.rx * w;
      const ny = n.ry * h;
      const pulse = 0.85 + 0.15 * Math.sin(timeSec * 1.6 + n.phase);

      ctx.beginPath();
      ctx.arc(nx, ny, n.radius * 2.6, 0, Math.PI * 2);
      ctx.fillStyle = `rgba(${rgb}, ${n.baseAlpha * 0.16 * pulse})`;
      ctx.fill();

      ctx.beginPath();
      ctx.arc(nx, ny, n.radius, 0, Math.PI * 2);
      ctx.fillStyle = `rgba(${rgb}, ${n.baseAlpha * pulse})`;
      ctx.fill();

      for (let j = i + 1; j < nodes.length; j++) {
        const m = nodes[j];
        const mx = m.rx * w;
        const my = m.ry * h;
        const d = Math.hypot(nx - mx, ny - my);
        if (d < maxDist) {
          const alpha = (1 - d / maxDist) * (dark ? 0.14 : 0.11);
          ctx.beginPath();
          ctx.moveTo(nx, ny);
          ctx.lineTo(mx, my);
          ctx.strokeStyle = `rgba(${edgeRgb}, ${alpha})`;
          ctx.lineWidth = 1.0;
          ctx.stroke();

          if ((i + j) % 5 === 0 && d < maxDist * 0.78) {
            const t = (((timeSec * 0.35 + i * 0.17) % 1) + 1) % 1;
            const px = nx + (mx - nx) * t;
            const py = ny + (my - ny) * t;
            ctx.beginPath();
            ctx.arc(px, py, 1.7, 0, Math.PI * 2);
            ctx.fillStyle = `rgba(${packetRgb}, ${alpha * 1.6})`;
            ctx.fill();
          }
        }
      }
    }
  }

  let resizeTimer = null;
  window.addEventListener(
    "resize",
    () => {
      if (resizeTimer) clearTimeout(resizeTimer);
      resizeTimer = setTimeout(() => {
        w = canvas.width = window.innerWidth;
        h = canvas.height = window.innerHeight;
        if (!document.hidden && reducedMotion.matches) renderCyberNetwork(0, false);
      }, 120);
    },
    { passive: true },
  );

  function renderFrame(ts) {
    rafId = 0;
    if (document.hidden || reducedMotion.matches) return;
    renderCyberNetwork(ts, true);
    rafId = requestAnimationFrame(renderFrame);
  }

  function syncAnimation() {
    if (document.hidden || reducedMotion.matches) {
      if (rafId) cancelAnimationFrame(rafId);
      rafId = 0;
      if (!document.hidden) renderCyberNetwork(0, false);
    } else if (!rafId) {
      rafId = requestAnimationFrame(renderFrame);
    }
  }

  redrawAmbientCanvas = () => {
    if (!document.hidden) renderCyberNetwork(0, false);
  };

  document.addEventListener("visibilitychange", syncAnimation);
  reducedMotion.addEventListener("change", syncAnimation);
  syncAnimation();
}

function setDiffViewMode(mode, persist = true) {
  if (mode !== "side" && mode !== "slider") return;
  appState.diffViewMode = mode;
  const sideBtn = document.getElementById("diff-mode-side");
  const sliderBtn = document.getElementById("diff-mode-slider");
  const sideView = document.getElementById("diff-side-by-side-view");
  const sliderView = document.getElementById("diff-split-slider-view");
  if (!sideBtn || !sliderBtn || !sideView || !sliderView) return;
  sideBtn.setAttribute("aria-pressed", String(mode === "side"));
  sliderBtn.setAttribute("aria-pressed", String(mode === "slider"));
  if (persist) {
    const url = new URL(location.href);
    if (mode === "slider") url.searchParams.set("diff", mode);
    else url.searchParams.delete("diff");
    history.replaceState(history.state, "", url);
  }

  if (mode === "side") {
    sideBtn.className =
      "px-3 py-1 rounded-md bg-primary-container text-white font-bold transition shadow-xs flex items-center gap-1 active:scale-95";
    sliderBtn.className =
      "px-3 py-1 rounded-md text-on-surface-variant hover:text-on-surface transition font-semibold flex items-center gap-1 active:scale-95";
    sideView.classList.remove("hidden");
    sliderView.classList.add("hidden");
  } else {
    sliderBtn.className =
      "px-3 py-1 rounded-md bg-primary-container text-white font-bold transition shadow-xs flex items-center gap-1 active:scale-95";
    sideBtn.className =
      "px-3 py-1 rounded-md text-on-surface-variant hover:text-on-surface transition font-semibold flex items-center gap-1 active:scale-95";
    sliderView.classList.remove("hidden");
    sideView.classList.add("hidden");
    updateSplitSliderPosition(appState.diffSplitPercent);
  }
}

function updateSplitSliderPosition(percent) {
  appState.diffSplitPercent = Math.max(2, Math.min(98, percent));
  const origImg = document.getElementById("diff-split-orig-img");
  const wrap = document.getElementById("diff-split-clean-wrap");
  const handle = document.getElementById("diff-split-handle");
  if (origImg) origImg.style.clipPath = `inset(0 ${100 - appState.diffSplitPercent}% 0 0)`;
  if (wrap) {
    wrap.style.width = "100%";
    wrap.style.clipPath = `inset(0 0 0 ${appState.diffSplitPercent}%)`;
  }
  if (handle) {
    handle.style.left = `${appState.diffSplitPercent}%`;
    handle.setAttribute("aria-valuenow", String(Math.round(appState.diffSplitPercent)));
  }
}

function initSplitSliderEvents() {
  const box = document.getElementById("diff-split-box");
  if (!box) return;
  const handle = document.getElementById("diff-split-handle");
  handle.addEventListener("keydown", (event) => {
    const positions = {
      ArrowLeft: appState.diffSplitPercent - 5,
      ArrowRight: appState.diffSplitPercent + 5,
      Home: 2,
      End: 98,
    };
    if (!Object.hasOwn(positions, event.key)) return;
    event.preventDefault();
    updateSplitSliderPosition(positions[event.key]);
  });
  let frame = 0;
  let latestX;
  const onMove = (clientX) => {
    latestX = clientX;
    if (frame) return;
    frame = requestAnimationFrame(() => {
      frame = 0;
      const rect = box.getBoundingClientRect();
      if (rect.width) updateSplitSliderPosition(((latestX - rect.left) / rect.width) * 100);
    });
  };
  box.addEventListener("pointerdown", (e) => {
    appState.isDraggingDiffSplit = true;
    if (box.setPointerCapture) {
      try {
        box.setPointerCapture(e.pointerId);
      } catch (_err) {}
    }
    onMove(e.clientX);
  });
  box.addEventListener("pointermove", (e) => {
    if (appState.isDraggingDiffSplit) onMove(e.clientX);
  });
  const stopDrag = (e) => {
    appState.isDraggingDiffSplit = false;
    if (e && e.pointerId !== undefined && box.releasePointerCapture) {
      try {
        box.releasePointerCapture(e.pointerId);
      } catch (_err) {}
    }
  };
  box.addEventListener("pointerup", stopDrag);
  box.addEventListener("pointercancel", stopDrag);
  window.addEventListener("mouseup", () => {
    appState.isDraggingDiffSplit = false;
  });
}

async function quickSwitchAndDisarm(event) {
  const scanId = appState.currentScanResult?.scan_id;
  if (!scanId) {
    showToast(
      isEn() ? "Upload and scan a PDF file before running CDR." : "Tải tệp PDF lên kiểm tra trước khi làm sạch.",
      "warning",
    );
    return;
  }
  event?.currentTarget.focus({ preventScroll: true });
  await switchTab("cdr");
  if (appState.currentScanResult?.scan_id !== scanId) return;
  await executeLiveCDR();
}

const MAX_CONCURRENT_UPLOADS = 2;
const MAX_IN_FLIGHT_SCANS = 4;
const MAX_PRECOMPRESS_AHEAD = 2;

let _pipelineElapsedTimer = null;
let _pipelineQueueRefreshTimer = null;

function isTaskActive(task) {
  return (
    task.phase === "queued" || task.phase === "preparing" || task.phase === "uploading" || task.phase === "scanning"
  );
}

function hasActivePipelineTasks() {
  return appState.pipelineTasks.some(isTaskActive);
}

function scheduleVerticalQueueRefresh(immediate = false) {
  if (immediate) {
    if (_pipelineQueueRefreshTimer) {
      clearTimeout(_pipelineQueueRefreshTimer);
      _pipelineQueueRefreshTimer = null;
    }
    renderVerticalQueue(appState.lastJobsList || []);
    return;
  }
  if (_pipelineQueueRefreshTimer) return;
  _pipelineQueueRefreshTimer = setTimeout(() => {
    _pipelineQueueRefreshTimer = null;
    renderVerticalQueue(appState.lastJobsList || []);
  }, 120);
}

function setDualStepState(step1Mode, step2Mode) {
  const configs = [
    [document.getElementById("scan-step-1"), step1Mode],
    [document.getElementById("scan-step-2"), step2Mode],
  ];
  for (const [el, mode] of configs) {
    if (!el) continue;
    const icon = el.querySelector(".material-symbols-outlined");
    if (mode === "done") {
      el.className = "flex items-center gap-1.5 text-tertiary font-semibold transition-colors";
      el.dataset.stepState = "done";
      if (icon) {
        setIcon(icon, "check_circle");
        icon.classList.remove("animate-spin");
      }
    } else if (mode === "active") {
      el.className = "flex items-center gap-1.5 text-primary-container font-semibold transition-colors";
      el.dataset.stepState = "active";
      if (icon) {
        setIcon(icon, "progress_activity");
        icon.classList.add("animate-spin");
      }
    } else {
      el.className = "flex items-center gap-1.5 text-outline transition-colors";
      el.dataset.stepState = "idle";
      if (icon) {
        setIcon(icon, "radio_button_unchecked");
        icon.classList.remove("animate-spin");
      }
    }
  }
}

function stopPipelineOverlayIfIdle() {
  if (hasActivePipelineTasks()) return false;
  if (_pipelineElapsedTimer) {
    clearInterval(_pipelineElapsedTimer);
    _pipelineElapsedTimer = null;
  }
  const tasks = appState.pipelineTasks;
  const completedCount = tasks.filter((item) => item.phase === "done").length;
  const failedCount = tasks.filter((item) => item.phase === "failed").length;
  const wasMulti = appState.pipelineWaveMulti && tasks.length > 1;
  appState.pipelineTasks = [];
  appState.pipelineWaveMulti = false;
  appState.pipelineWaveRenderedFirst = false;
  appState.pipelineUserSelectedDuringWave = false;
  appState.activeScanXhr = null;
  appState.liveOverlayState = null;

  const dropzone = document.getElementById("dropzone");
  const idleBox = document.getElementById("dropzone-idle");
  const overlay = document.getElementById("scanning-overlay");
  const scanStage = document.getElementById("doc-scan-stage");
  const uploadBadge = document.getElementById("doc-upload-badge");
  const laser = document.getElementById("scan-laser-line");
  const step1Label = document.getElementById("scan-step-1-label");
  const step2Label = document.getElementById("scan-step-2-label");

  if (dropzone) delete dropzone.dataset.scanning;
  if (scanStage) scanStage.dataset.phase = "idle";
  if (uploadBadge) {
    uploadBadge.classList.add("hidden");
    uploadBadge.classList.remove("flex");
  }
  if (laser) laser.classList.add("hidden");
  const restoreUploadFocus = overlay?.contains(document.activeElement);
  if (overlay) overlay.classList.add("hidden");
  if (idleBox) idleBox.classList.remove("hidden");
  if (restoreUploadFocus) document.getElementById("btn-select-pdf")?.focus({ preventScroll: true });
  if (step1Label) step1Label.textContent = t("scan_step_1_upload");
  if (step2Label) step2Label.textContent = t("scan_step_2");
  syncWorkbenchState({ scanning: false });
  if (wasMulti && completedCount > 0) {
    const en = isEn();
    const summary =
      failedCount > 0
        ? en
          ? `Parallel scan finished: ${completedCount} succeeded, ${failedCount} failed.`
          : `Quét song song hoàn tất: ${completedCount} thành công, ${failedCount} lỗi.`
        : en
          ? `Completed parallel upload & scan of ${completedCount} PDF files.`
          : `Đã hoàn tất tải lên và quét song song ${completedCount} tệp PDF.`;
    showToast(summary, failedCount > 0 ? "warning" : "success", 3800);
  }
  scheduleVerticalQueueRefresh(true);
  return true;
}

function syncPipelineOverlayUI() {
  if (!hasActivePipelineTasks()) {
    stopPipelineOverlayIfIdle();
    return;
  }
  const dropzone = document.getElementById("dropzone");
  const idleBox = document.getElementById("dropzone-idle");
  const overlay = document.getElementById("scanning-overlay");
  const scanStage = document.getElementById("doc-scan-stage");
  const uploadBadge = document.getElementById("doc-upload-badge");
  const laser = document.getElementById("scan-laser-line");
  const sizeText = document.getElementById("scan-file-size");
  const progressTrack = document.getElementById("scan-progress-track");
  const progressBar = document.getElementById("scan-progress-bar");
  const progressPct = document.getElementById("scan-progress-pct");

  if (dropzone) dropzone.dataset.scanning = "1";
  const wasOverlayHidden = overlay?.classList.contains("hidden");
  const moveFocusToCancel = wasOverlayHidden && idleBox?.contains(document.activeElement);
  if (idleBox) idleBox.classList.add("hidden");
  if (overlay) overlay.classList.remove("hidden");
  if (moveFocusToCancel) document.getElementById("btn-cancel-scan")?.focus({ preventScroll: true });

  const tasks = appState.pipelineTasks.filter((item) => item.phase !== "cancelled");
  if (!appState.pipelineWaveMulti && tasks.length === 1) {
    const task = tasks[0];
    if (task.phase === "scanning") {
      if (scanStage) scanStage.dataset.phase = "scanning";
      if (uploadBadge) {
        uploadBadge.classList.add("hidden");
        uploadBadge.classList.remove("flex");
      }
      if (laser) laser.classList.remove("hidden");
      if (sizeText) sizeText.textContent = formatBytesVi(task.transferBytes ?? task.fileSize);
      if (progressTrack) progressTrack.setAttribute("aria-valuenow", "100");
      if (progressBar) {
        progressBar.className = "h-2 bg-primary-container shimmer-bar rounded-full transition-all duration-200";
        progressBar.style.width = "100%";
      }
      const elapsedS = task.scanStartedAt > 0 ? Math.max(0, (performance.now() - task.scanStartedAt) / 1000) : 0;
      if (progressPct) {
        progressPct.className = "text-xs font-mono font-bold text-primary-container num w-12 text-right shrink-0";
        progressPct.textContent = `${elapsedS.toFixed(1)}s`;
      }
      appState.liveOverlayState = {
        mode: "single",
        phase: "scanning",
        fileName: task.fileName,
        fileSize: task.fileSize,
        transferBytes: task.transferBytes ?? task.fileSize,
        uploadSec: task.uploadSec,
      };
      syncLiveOverlayLocale();
      setDualStepState("done", "active");
      if (!_pipelineElapsedTimer) {
        _pipelineElapsedTimer = setInterval(() => {
          if (!hasActivePipelineTasks() || appState.pipelineWaveMulti) return;
          const active = appState.pipelineTasks.find((item) => item.phase === "scanning");
          if (!active) return;
          const secs = active.scanStartedAt > 0 ? Math.max(0, (performance.now() - active.scanStartedAt) / 1000) : 0;
          const pctEl = document.getElementById("scan-progress-pct");
          if (pctEl) pctEl.textContent = `${secs.toFixed(1)}s`;
        }, 200);
      }
    } else {
      if (_pipelineElapsedTimer) {
        clearInterval(_pipelineElapsedTimer);
        _pipelineElapsedTimer = null;
      }
      const uiPhase = task.phase === "preparing" ? "preparing" : "uploading";
      if (scanStage) scanStage.dataset.phase = "uploading";
      if (uploadBadge) {
        uploadBadge.classList.remove("hidden");
        uploadBadge.classList.add("flex");
      }
      if (laser) laser.classList.add("hidden");
      if (sizeText) sizeText.textContent = formatBytesVi(task.transferBytes ?? task.fileSize);
      if (progressTrack) progressTrack.setAttribute("aria-valuenow", String(task.pct));
      if (progressBar) {
        progressBar.className = "h-2 bg-sky-500 rounded-full transition-all duration-150";
        progressBar.style.width = `${task.pct}%`;
      }
      if (progressPct) {
        progressPct.className = "text-xs font-mono font-bold text-sky-700 num w-12 text-right shrink-0";
        progressPct.textContent = `${task.pct}%`;
      }
      appState.liveOverlayState = {
        mode: "single",
        phase: uiPhase,
        fileName: task.fileName,
        fileSize: task.fileSize,
        transferBytes: task.transferBytes ?? task.fileSize,
        loaded: task.loaded,
        total: task.total,
        pct: task.pct,
        bps: task.bps,
        mbps: task.bps / (1024 * 1024),
        etaSec: task.etaSec,
        uploadSec: task.uploadSec,
      };
      syncLiveOverlayLocale();
      setDualStepState("active", "idle");
    }
    return;
  }

  if (_pipelineElapsedTimer) {
    clearInterval(_pipelineElapsedTimer);
    _pipelineElapsedTimer = null;
  }
  const uploadingTasks = tasks.filter((item) => item.phase === "preparing" || item.phase === "uploading");
  const scanningTasks = tasks.filter((item) => item.phase === "scanning");
  const queuedTasks = tasks.filter((item) => item.phase === "queued");
  const settledTasks = tasks.filter((item) => item.phase === "done" || item.phase === "failed");
  const totalCount = tasks.length;
  const uploadedCount = scanningTasks.length + settledTasks.length;
  const totalBps = uploadingTasks.reduce((acc, item) => acc + (Number.isFinite(item.bps) ? item.bps : 0), 0);

  let weightedUnits = 0;
  for (const item of tasks) {
    if (item.phase === "done" || item.phase === "failed") weightedUnits += 1;
    else if (item.phase === "scanning") weightedUnits += 0.65;
    else if (item.phase === "uploading") weightedUnits += 0.5 * Math.max(0, Math.min(1, (item.pct || 0) / 100));
    else if (item.phase === "preparing") weightedUnits += 0.05;
  }
  const compositePct = totalCount > 0 ? Math.min(99, Math.round((weightedUnits / totalCount) * 100)) : 0;
  const anyScanning = scanningTasks.length > 0;
  if (scanStage) scanStage.dataset.phase = anyScanning ? "scanning" : "uploading";
  if (uploadBadge) {
    uploadBadge.classList.toggle("hidden", anyScanning);
    uploadBadge.classList.toggle("flex", !anyScanning);
  }
  if (laser) laser.classList.toggle("hidden", !anyScanning);
  if (progressTrack) progressTrack.setAttribute("aria-valuenow", String(compositePct));
  if (progressBar) {
    progressBar.className = anyScanning
      ? "h-2 bg-primary-container shimmer-bar rounded-full transition-all duration-200"
      : "h-2 bg-sky-500 rounded-full transition-all duration-150";
    progressBar.style.width = `${compositePct}%`;
  }
  if (progressPct) {
    progressPct.className = anyScanning
      ? "text-xs font-mono font-bold text-primary-container num w-12 text-right shrink-0"
      : "text-xs font-mono font-bold text-sky-700 num w-12 text-right shrink-0";
    progressPct.textContent = `${compositePct}%`;
  }
  appState.liveOverlayState = {
    mode: "parallel",
    totalCount,
    uploadingCount: uploadingTasks.length,
    scanningCount: scanningTasks.length,
    queuedCount: queuedTasks.length,
    settledCount: settledTasks.length,
    uploadedCount,
    totalBps,
    primaryUploadName: uploadingTasks[0]?.fileName || "",
    primaryScanName: scanningTasks[0]?.fileName || "",
  };
  syncLiveOverlayLocale();
  const step1Mode = uploadingTasks.length > 0 || queuedTasks.length > 0 ? "active" : "done";
  const step2Mode = scanningTasks.length > 0 ? "active" : settledTasks.length > 0 ? "done" : "idle";
  setDualStepState(step1Mode, step2Mode);
}

function startPipelineTask(task) {
  const file = task.file;
  const xhr = new XMLHttpRequest();
  task.xhr = xhr;
  if (!appState.pipelineWaveMulti) appState.activeScanXhr = xhr;

  const enterTaskScanPhase = () => {
    if (task.phase === "scanning" || task.phase === "done" || task.phase === "failed" || task.phase === "cancelled") {
      return;
    }
    task.phase = "scanning";
    task.pct = 100;
    task.bps = 0;
    task.etaSec = 0;
    task.scanStartedAt = performance.now();
    task.uploadSec = task.uploadStartedAt > 0 ? Math.max(0, (task.scanStartedAt - task.uploadStartedAt) / 1000) : 0;
    syncPipelineOverlayUI();
    scheduleVerticalQueueRefresh(true);
    pumpScanPipeline();
  };

  xhr.open("POST", "/api/scan", true);
  xhr.upload.onprogress = (e) => {
    if (task.phase !== "uploading") return;
    if (e.lengthComputable && e.total > 0) {
      const pct = Math.min(99, Math.round((e.loaded / e.total) * 100));
      const elapsedSec = Math.max(0.05, (performance.now() - task.uploadStartedAt) / 1000);
      const bps = e.loaded > 0 ? e.loaded / elapsedSec : 0;
      const remainBytes = Math.max(0, e.total - e.loaded);
      const etaSec = bps >= 1 && remainBytes > 0 ? remainBytes / bps : 0;
      task.loaded = e.loaded;
      task.total = e.total;
      task.pct = pct;
      task.bps = bps;
      task.etaSec = etaSec;
      syncPipelineOverlayUI();
      scheduleVerticalQueueRefresh(false);
    }
  };
  xhr.upload.onload = () => {
    enterTaskScanPhase();
  };
  xhr.onload = () => {
    task.xhr = null;
    if (appState.activeScanXhr === xhr) appState.activeScanXhr = null;
    if (task.cancelledByUser || task.phase === "cancelled") {
      task.resolve(null);
      syncPipelineOverlayUI();
      pumpScanPipeline();
      return;
    }
    let payload = null;
    try {
      payload = JSON.parse(xhr.responseText || "{}");
    } catch {}
    if (xhr.status >= 200 && xhr.status < 300 && payload) {
      task.phase = "done";
      task.scanId = payload.scan_id || null;
      task.result = payload;
      const isSingleMode = !appState.pipelineWaveMulti;
      const shouldFocus =
        isSingleMode ||
        task.forceFocusOnComplete ||
        (!appState.pipelineWaveRenderedFirst && !appState.pipelineUserSelectedDuringWave);
      if (shouldFocus) {
        appState.pipelineWaveRenderedFirst = true;
        const assessment = renderScanResult(payload);
        showToast(`${payload.file_name} · ${assessment.title}`, assessment.tone === "clear" ? "success" : "warning");
      } else {
        const assessment = scanAssessment(payload);
        if (assessment.tone === "danger") {
          showToast(`${payload.file_name} · ${assessment.title}`, "warning");
        }
        fetchScanHistory();
      }
      task.resolve(task.scanId);
      scheduleVerticalQueueRefresh(true);
      pumpScanPipeline();
      syncPipelineOverlayUI();
      return;
    }
    const detail = payload && typeof payload.detail === "string" ? payload.detail : "";
    const msg = _formatScanErrorVi(xhr.status, detail);
    task.phase = "failed";
    task.errorMsg = msg;
    showToast(
      (isEn() ? `Could not scan "${file.name}": ` : `Không thể kiểm tra "${file.name}": `) + msg,
      "error",
      5000,
    );
    task.resolve(null);
    scheduleVerticalQueueRefresh(true);
    pumpScanPipeline();
    syncPipelineOverlayUI();
  };
  xhr.onerror = () => {
    task.xhr = null;
    if (appState.activeScanXhr === xhr) appState.activeScanXhr = null;
    if (task.cancelledByUser || task.phase === "cancelled") {
      task.resolve(null);
      syncPipelineOverlayUI();
      pumpScanPipeline();
      return;
    }
    const msg = isEn()
      ? "Network connection was interrupted while uploading the file."
      : "Kết nối mạng bị gián đoạn khi tải tệp lên máy chủ.";
    task.phase = "failed";
    task.errorMsg = msg;
    showToast(
      (isEn() ? `Could not scan "${file.name}": ` : `Không thể kiểm tra "${file.name}": `) + msg,
      "error",
      5000,
    );
    task.resolve(null);
    scheduleVerticalQueueRefresh(true);
    pumpScanPipeline();
    syncPipelineOverlayUI();
  };
  xhr.onabort = () => {
    task.xhr = null;
    if (appState.activeScanXhr === xhr) appState.activeScanXhr = null;
    task.phase = "cancelled";
    task.resolve(null);
    if (!task.silentCancel) {
      showToast(isEn() ? `Cancelled "${file.name}".` : `Đã hủy tải lên và quét "${file.name}".`, "info", 2400);
    }
    scheduleVerticalQueueRefresh(true);
    pumpScanPipeline();
    syncPipelineOverlayUI();
  };

  const send = (body) => {
    task.prepAbort = null;
    xhr._uploadPreparation = null;
    if (task.cancelledByUser || task.phase === "cancelled") {
      xhr.onabort();
      return;
    }
    task.phase = "uploading";
    task.transferBytes = Number.isFinite(body?.size) && body.size >= 0 ? body.size : file.size;
    if (body !== file) xhr.setRequestHeader("X-MalPDF-Upload-Encoding", "gzip");
    syncPipelineOverlayUI();
    scheduleVerticalQueueRefresh(true);
    const formData = new FormData();
    formData.append("file", body, file.name);
    task.uploadStartedAt = performance.now();
    xhr.send(formData);
  };

  const canGzip = appState.gzipScanUpload && typeof CompressionStream === "function" && file.size >= 2 * 1024 * 1024;
  if (task.prepPromise) {
    task.phase = "preparing";
    xhr._uploadPreparation = task.prepAbort;
    syncPipelineOverlayUI();
    task.prepPromise.then(send).catch(() => send(file));
  } else if (canGzip) {
    const preparation = new AbortController();
    task.prepAbort = preparation;
    xhr._uploadPreparation = preparation;
    task.phase = "preparing";
    syncPipelineOverlayUI();
    compressScanUpload(file, preparation.signal)
      .catch(() => file)
      .then(send);
  } else {
    send(file);
  }
}

function pumpScanPipeline() {
  const canPrecompress = appState.gzipScanUpload && typeof CompressionStream === "function";
  if (canPrecompress) {
    let precompressing = appState.pipelineTasks.filter(
      (item) => item.phase === "queued" && item.prepPromise !== null,
    ).length;
    for (const item of appState.pipelineTasks) {
      if (precompressing >= MAX_PRECOMPRESS_AHEAD) break;
      if (item.phase === "queued" && item.prepPromise === null && item.file.size >= 2 * 1024 * 1024) {
        item.prepAbort = new AbortController();
        item.prepPromise = compressScanUpload(item.file, item.prepAbort.signal).catch(() => item.file);
        precompressing += 1;
      }
    }
  }

  let uploadingNow = appState.pipelineTasks.filter(
    (item) => item.phase === "preparing" || item.phase === "uploading",
  ).length;
  let inFlightNow = uploadingNow + appState.pipelineTasks.filter((item) => item.phase === "scanning").length;

  for (const item of appState.pipelineTasks) {
    if (uploadingNow >= MAX_CONCURRENT_UPLOADS || inFlightNow >= MAX_IN_FLIGHT_SCANS) break;
    if (item.phase !== "queued") continue;
    uploadingNow += 1;
    inFlightNow += 1;
    startPipelineTask(item);
  }
}

function enqueueScanFiles(files, { forceFocusOnComplete = false } = {}) {
  const validFiles = [];
  const results = [];
  for (const file of files) {
    if (!file) {
      results.push(Promise.resolve(null));
      continue;
    }
    if (appState.maxUploadBytes !== null && file.size > appState.maxUploadBytes) {
      showToast(
        isEn()
          ? `File "${file.name}" (${formatBytesVi(file.size)}) exceeds upload limit (${formatBytesVi(appState.maxUploadBytes)}).`
          : `Tệp "${file.name}" (${formatBytesVi(file.size)}) vượt quá giới hạn tải lên (${formatBytesVi(appState.maxUploadBytes)}).`,
        "error",
        5000,
      );
      results.push(Promise.resolve(null));
      continue;
    }
    validFiles.push({ file, slotIdx: results.length });
    results.push(null);
  }
  if (validFiles.length === 0) return results;

  const wasIdle = !hasActivePipelineTasks();
  if (wasIdle) {
    appState.pipelineTasks = [];
    appState.pipelineWaveMulti = validFiles.length > 1;
    appState.pipelineWaveRenderedFirst = false;
    appState.pipelineUserSelectedDuringWave = false;
    ++appState.activeScanToken;
    cancelActiveChat();
  } else {
    appState.pipelineWaveMulti = true;
  }

  syncWorkbenchState({ scanning: true });
  for (const { file, slotIdx } of validFiles) {
    const { promise, resolve } = Promise.withResolvers();
    const task = {
      tempId: `pending-${++appState.pipelineSeq}`,
      file,
      fileName: file.name,
      fileSize: file.size,
      transferBytes: file.size,
      phase: "queued",
      loaded: null,
      total: null,
      pct: 0,
      bps: 0,
      etaSec: 0,
      uploadStartedAt: 0,
      uploadSec: 0,
      scanStartedAt: 0,
      xhr: null,
      prepAbort: null,
      prepPromise: null,
      scanId: null,
      result: null,
      errorMsg: null,
      cancelledByUser: false,
      silentCancel: false,
      forceFocusOnComplete,
      promise,
      resolve,
    };
    appState.pipelineTasks.push(task);
    results[slotIdx] = promise;
  }

  syncPipelineOverlayUI();
  scheduleVerticalQueueRefresh(true);
  pumpScanPipeline();
  return results;
}

async function handleFileList(fileList) {
  if (!fileList || fileList.length === 0) return;
  const files = Array.from(fileList);
  const inputEl = document.getElementById("file-input");
  if (inputEl) inputEl.value = "";
  const promises = enqueueScanFiles(files);
  await Promise.all(promises);
}

function cancelPipelineTask(event, tempId) {
  if (event) {
    event.stopPropagation();
    event.preventDefault();
  }
  const task = appState.pipelineTasks.find((item) => item.tempId === tempId);
  if (!task || !isTaskActive(task)) return;
  task.cancelledByUser = true;
  task.prepAbort?.abort();
  if (task.xhr) {
    task.xhr._cancelledByUser = true;
    task.xhr._uploadPreparation?.abort();
    task.xhr.abort();
  } else {
    task.phase = "cancelled";
    task.resolve(null);
    showToast(isEn() ? `Cancelled "${task.fileName}".` : `Đã hủy "${task.fileName}".`, "info", 2200);
    scheduleVerticalQueueRefresh(true);
    pumpScanPipeline();
    syncPipelineOverlayUI();
  }
}

function cancelActiveScan(event) {
  if (event) {
    event.stopPropagation();
    event.preventDefault();
  }
  const active = appState.pipelineTasks.filter(isTaskActive);
  if (active.length === 0) return;
  const multiCancel = active.length > 1;
  for (const task of active) {
    task.cancelledByUser = true;
    task.silentCancel = multiCancel;
    task.prepAbort?.abort();
    if (task.xhr) {
      task.xhr._cancelledByUser = true;
      task.xhr._uploadPreparation?.abort();
      task.xhr.abort();
    } else {
      task.phase = "cancelled";
      task.resolve(null);
    }
  }
  if (multiCancel) {
    showToast(
      isEn() ? `Cancelled ${active.length} queued/active uploads.` : `Đã hủy ${active.length} tệp đang tải và quét.`,
      "info",
    );
  }
  scheduleVerticalQueueRefresh(true);
  syncPipelineOverlayUI();
}

async function compressScanUpload(file, signal) {
  const gzip = (blob) => new Response(blob.stream().pipeThrough(new CompressionStream("gzip"), { signal })).blob();
  const startedAt = performance.now();
  const worthwhile = (original, compressed) => {
    const preparationSeconds = (performance.now() - startedAt) / 1000;
    return original.size - compressed.size >= Math.max(original.size * 0.2, preparationSeconds * 10 * 1024 * 1024);
  };
  const sampleBytes = 64 * 1024;
  const midpoint = Math.floor(file.size / 2);
  const sample = new Blob([
    file.slice(0, sampleBytes),
    file.slice(midpoint, midpoint + sampleBytes),
    file.slice(-sampleBytes),
  ]);
  if (!worthwhile(sample, await gzip(sample))) return file;
  const compressed = await gzip(file);
  return worthwhile(file, compressed) ? compressed : file;
}

async function handleFileSelect(file) {
  if (!file) return null;
  const [promise] = enqueueScanFiles([file], { forceFocusOnComplete: true });
  return promise;
}

let _analyzerBtnShowLabel = "Xem chi tiết nhóm kiểm tra";
let _analyzerBtnHideLabel = "Ẩn chi tiết nhóm kiểm tra";

function toggleAnalyzerGrid() {
  const wrap = document.getElementById("tax-analyzers-wrap");
  const btn = document.getElementById("btn-toggle-analyzers");
  const lbl = document.getElementById("btn-toggle-analyzers-label");
  if (!wrap) return;
  const isNowHidden = wrap.classList.toggle("hidden");
  if (btn) btn.setAttribute("aria-expanded", isNowHidden ? "false" : "true");
  setIcon(document.getElementById("btn-toggle-analyzers-icon"), isNowHidden ? "fact_check" : "expand_more");
  if (lbl) lbl.textContent = isNowHidden ? _analyzerBtnShowLabel : _analyzerBtnHideLabel;
}

function renderThreatTaxonomy(data, { preserveExpanded = false } = {}) {
  const tax = data.threat_taxonomy || data.forensic_dossier?.threat_taxonomy || null;
  const card = document.getElementById("taxonomy-intel-card");
  if (!card) return;
  if (!tax) {
    card.classList.add("hidden");
    return;
  }
  card.classList.remove("hidden");

  const en = isEn();
  const detCnt = (tax.ml_label_predictions || []).filter((h) => h.evidence_status === "observed").length;
  const totCnt = Number(tax.total_analyzers || 0);
  const isFlagged = detCnt > 0 || data.verdict === "MALICIOUS";

  const ring = document.getElementById("tax-score-ring");
  const ratioEl = document.getElementById("tax-detected-ratio");
  if (ratioEl) ratioEl.textContent = `${detCnt}/${totCnt}`;
  if (ring) {
    ring.className = isFlagged
      ? "w-14 h-14 rounded-lg flex flex-col items-center justify-center font-extrabold text-xs shrink-0 border border-error/40 bg-error/10 text-error neu-icon-well"
      : "w-14 h-14 rounded-lg flex flex-col items-center justify-center font-extrabold text-xs shrink-0 border border-tertiary/40 bg-tertiary/10 text-tertiary neu-icon-well";
    const subSpans = ring.querySelectorAll("span");
    if (subSpans.length > 1) subSpans[1].textContent = t("tax_ring_label");
  }

  const hasProvenance = tax.ml_label_predictions?.some((head) => head.evidence_status);
  const overview = translateTaxonomyOverview(tax, data.verdict === "MALICIOUS");

  const titleViEl = document.getElementById("tax-threat-title-vi");
  if (titleViEl) {
    titleViEl.textContent = hasProvenance ? overview.title : en ? "Legacy scan record" : "Kết quả quét cũ";
    titleViEl.className = isFlagged
      ? "font-bold text-sm sm:text-base text-error"
      : "font-bold text-sm sm:text-base text-tertiary";
  }

  const labelEl = document.getElementById("tax-threat-label");
  if (labelEl) {
    labelEl.textContent = tax.threat_label || "--";
    labelEl.className = isFlagged
      ? "px-2 py-0.5 rounded-md font-mono font-semibold text-xs bg-error/10 text-error truncate"
      : "px-2 py-0.5 rounded-md font-mono font-semibold text-xs bg-tertiary/10 text-tertiary truncate";
  }

  const sumEl = document.getElementById("tax-summary-vi");
  if (sumEl)
    sumEl.textContent = hasProvenance
      ? overview.summary
      : en
        ? "Rescan this file to refresh per-analyzer breakdown details."
        : "Quét lại tệp để cập nhật chi tiết từng nhóm kiểm tra.";

  _analyzerBtnShowLabel = en
    ? `Inspect ${totCnt} analyzers (${detCnt}/${totCnt} static signals)`
    : `Xem chi tiết ${totCnt} nhóm (${detCnt}/${totCnt} có dấu hiệu tĩnh)`;
  _analyzerBtnHideLabel = en
    ? `Hide ${totCnt} analyzers (${detCnt}/${totCnt} static signals)`
    : `Ẩn chi tiết ${totCnt} nhóm (${detCnt}/${totCnt} có dấu hiệu tĩnh)`;
  const wrapEl = document.getElementById("tax-analyzers-wrap");
  const keepOpen = preserveExpanded && wrapEl && !wrapEl.classList.contains("hidden");
  if (wrapEl && !keepOpen) wrapEl.classList.add("hidden");
  const btnLabel = document.getElementById("btn-toggle-analyzers-label");
  const toggleBtn = document.getElementById("btn-toggle-analyzers");
  if (btnLabel) btnLabel.textContent = keepOpen ? _analyzerBtnHideLabel : _analyzerBtnShowLabel;
  if (toggleBtn) toggleBtn.setAttribute("aria-expanded", keepOpen ? "true" : "false");
  setIcon(document.getElementById("btn-toggle-analyzers-icon"), keepOpen ? "expand_more" : "fact_check", {
    animate: false,
  });

  const catsVi = hasProvenance && Array.isArray(tax.categories_vi) ? tax.categories_vi : [];
  const famsVi = hasProvenance && Array.isArray(tax.families_vi) ? tax.families_vi : [];
  const btagsVi = hasProvenance && Array.isArray(tax.behavior_tags_vi) ? tax.behavior_tags_vi : [];
  const mitre = hasProvenance && Array.isArray(tax.mitre_attack) ? tax.mitre_attack : [];

  const tagsStrip = document.getElementById("tax-tags-strip");
  const hasSubstantiveTags = isFlagged || famsVi.length > 0 || mitre.length > 0 || btagsVi.some((tg) => tg.is_risk);
  if (tagsStrip) tagsStrip.classList.toggle("hidden", !hasSubstantiveTags);

  const catsEl = document.getElementById("tax-categories");
  if (catsEl) {
    catsEl.replaceChildren(
      ...(catsVi.length
        ? catsVi.map((c) =>
            dom(
              "span",
              {
                title: c.code,
                class: `px-2 py-0.5 rounded-md font-bold text-[11px] ${c.code === "clean" ? "bg-tertiary/15 text-tertiary" : "bg-error/15 text-error"}`,
              },
              translateTaxonomyCategory(c),
            ),
          )
        : [dom("span", { class: "text-outline" }, "--")]),
    );
  }

  const famsEl = document.getElementById("tax-families");
  if (famsEl) {
    famsEl.replaceChildren(
      ...(famsVi.length
        ? famsVi.map((f) =>
            dom(
              "span",
              {
                title: f.code,
                class:
                  "px-2 py-0.5 rounded-md font-semibold text-[11px] bg-blue-50 text-primary-container border border-blue-200",
              },
              translateTaxonomyFamily(f),
            ),
          )
        : [
            dom(
              "span",
              { class: "text-outline italic text-[11px]" },
              en ? "No threat behavior families observed" : "Không có nhóm dấu hiệu nào được ghi nhận",
            ),
          ]),
    );
  }

  const tagsEl = document.getElementById("tax-behavior-tags");
  if (tagsEl) {
    tagsEl.replaceChildren(
      ...btagsVi.map((tg) => {
        const cls = tg.is_risk
          ? "bg-amber-50 text-amber-800 border border-amber-200 font-semibold"
          : "bg-slate-100 text-on-surface-variant border border-slate-200";
        return dom(
          "span",
          { title: tg.code, class: `px-2 py-0.5 rounded-md text-[11px] ${cls}` },
          translateBehaviorTag(tg),
        );
      }),
    );
  }

  const mitreEl = document.getElementById("tax-mitre-list");
  if (mitreEl) {
    mitreEl.replaceChildren(
      ...(mitre.length
        ? mitre.map((m) => {
            const loc = translateMitreItem(m);
            return dom(
              "span",
              {
                title: `${loc.tactic} — ${_cleanEvidenceTextVi(m.evidence || "")}`,
                class: "px-2 py-0.5 rounded-md text-[11px] font-semibold bg-slate-800 text-white cursor-help",
              },
              `${loc.name} (${loc.id})`,
            );
          })
        : [
            dom(
              "span",
              { class: "text-outline italic text-[11px]" },
              en ? "No mapped MITRE techniques" : "Chưa có kỹ thuật tương ứng",
            ),
          ]),
    );
  }

  const gridEl = document.getElementById("tax-analyzers-grid");
  if (gridEl) {
    const heads =
      Array.isArray(tax.ml_label_predictions) && tax.ml_label_predictions.length
        ? tax.ml_label_predictions
        : Array.isArray(tax.analyzer_detections)
          ? tax.analyzer_detections
          : [];
    gridEl.replaceChildren(
      ...heads.map((h) => {
        const det = h.evidence_status === "observed";
        const score =
          h.evidence_status && Number.isFinite(h.probability_pct)
            ? h.probability_pct.toFixed(2) + "%"
            : en
              ? "N/A"
              : "chưa có";
        const locHead = translateTaxonomyHead(h);
        const name = en ? locHead.label : h.label_vi || h.analyzer || locHead.label;
        const cleanEv = en
          ? h.evidence_status === "observed"
            ? locHead.desc || _cleanEvidenceTextVi(h.evidence || "")
            : h.evidence_status
              ? "No direct static artifact observed for this analyzer head."
              : "Legacy scan record without provenance metadata."
          : _cleanEvidenceTextVi(h.evidence_status ? h.evidence : "Dữ liệu từ lần quét cũ");
        const status = det
          ? en
            ? "Static signal observed"
            : "Có dấu hiệu tĩnh"
          : h.model_flagged
            ? en
              ? "Model alert (no direct static artifact)"
              : "Mô hình cảnh báo (chưa có bằng chứng tĩnh)"
            : en
              ? "Not observed"
              : "Chưa ghi nhận";
        return dom(
          "div",
          {
            class: `p-3 rounded-lg border ${det ? "border-error/30 bg-red-50/40" : "border-slate-200 bg-white"} flex flex-col gap-1.5 neu-raised-tile`,
          },
          dom(
            "div",
            { class: "flex items-center justify-between gap-2" },
            dom("span", { class: "font-bold text-on-surface truncate" }, name),
            dom("span", { class: "text-[11px] text-outline shrink-0" }, `${en ? "Score" : "Điểm"}: ${score}`),
          ),
          dom("span", { class: "font-semibold text-[11px]" }, status),
          dom("div", { class: "text-[11px] text-on-surface-variant leading-snug", title: cleanEv }, cleanEv),
        );
      }),
    );
  }
}

function formatRatioPercent(value) {
  return Number.isFinite(value) ? (value * 100).toFixed(2) + "%" : "--";
}

function renderConformalAnalysis(analysis, data = null) {
  const en = isEn();
  const states = en
    ? {
        CERTIFIED_BENIGN: "{benign}",
        CERTIFIED_MALICIOUS: "{malicious}",
        AMBIGUOUS_BOTH: "{benign, malicious}",
        DRIFT_OOD_EMPTY: "∅",
      }
    : {
        CERTIFIED_BENIGN: "{lành tính}",
        CERTIFIED_MALICIOUS: "{độc hại}",
        AMBIGUOUS_BOTH: "{lành tính, độc hại}",
        DRIFT_OOD_EMPTY: "∅",
      };
  const state = analysis?.conformal_state;
  const hasState = Object.hasOwn(states, state);
  const badge = document.getElementById("conformal-state-badge");
  const note = document.getElementById("conformal-note");
  document.getElementById("conformal-status").hidden = !hasState;
  badge.dataset.state = hasState ? state : "";
  badge.textContent = hasState ? `${en ? "Conformal prediction set" : "Tập dự đoán conformal"}: ${states[state]}` : "";

  let message = "";
  if (hasState && analysis.policy_override === true) {
    message = en ? "Disagreement between model and static checks" : "Bất đồng giữa mô hình và kiểm tra tĩnh";
    if (analysis.policy_reject_for_cdr) message += en ? " · CDR recommended" : " · Cần làm sạch";
  } else if (
    (state === "CERTIFIED_BENIGN" && data?.verdict === "MALICIOUS") ||
    (state === "CERTIFIED_MALICIOUS" && data?.verdict === "BENIGN")
  ) {
    message = en ? "Differs from threshold decision" : "Khác với kết quả tại ngưỡng quyết định";
  } else if (state === "DRIFT_OOD_EMPTY" && data?.verdict === "BENIGN" && data?.is_ood === false) {
    message = en ? "Below alert threshold · Review recommended" : "Điểm dưới ngưỡng cảnh báo · Cần xem xét thêm";
  } else if (state === "AMBIGUOUS_BOTH" || state === "DRIFT_OOD_EMPTY") {
    message = en ? "Review recommended or run CDR" : "Cần xem xét thêm hoặc làm sạch tệp";
  }
  note.textContent = message;
  note.hidden = !message;
}

function applyJsThreatHighlights(container, extraIndicators = []) {
  CSS.highlights?.clear();
  const tokens = [
    "this.exportDataObject",
    "app.alert",
    "eval",
    "unescape",
    "launchURL",
    "exportDataObject",
    "submitForm",
    "getAnnots",
    "fromCharCode",
    "ActiveXObject",
    "WScript",
    "Collab",
    "printf",
    ...extraIndicators
      .filter((value) => typeof value === "string")
      .map((value) => value.trim())
      .filter((value) => /^[a-z0-9]{3,}$/i.test(value)),
  ];
  const pattern = tokens.map((token) => token.replaceAll(".", "\\.")).join("|");
  const identifier = "\\p{ID_Continue}$\\u200c\\u200d";
  const tokenPattern = new RegExp("(?<![" + identifier + "])(?:" + pattern + ")(?![" + identifier + "])", "giu");
  const useHighlight = CSS.highlights && typeof globalThis.Highlight === "function";
  const walker = document.createTreeWalker(container, NodeFilter.SHOW_TEXT);
  const textNodes = [];
  const ranges = [];
  for (let node = walker.nextNode(); node; node = walker.nextNode()) textNodes.push(node);
  for (const node of textNodes) {
    const matches = Array.from(node.data.matchAll(tokenPattern));
    if (!matches.length) continue;
    if (useHighlight) {
      for (const match of matches) {
        const range = new Range();
        range.setStart(node, match.index);
        range.setEnd(node, match.index + match[0].length);
        ranges.push(range);
      }
    } else {
      const fragment = document.createDocumentFragment();
      let offset = 0;
      for (const match of matches) {
        fragment.append(document.createTextNode(node.data.slice(offset, match.index)));
        fragment.append(dom("mark", { class: "js-threat-mark" }, match[0]));
        offset = match.index + match[0].length;
      }
      fragment.append(document.createTextNode(node.data.slice(offset)));
      node.replaceWith(fragment);
    }
  }
  if (useHighlight && ranges.length > 0) CSS.highlights.set("malpdf-js-threat", new Highlight(...ranges));
}

function renderThreatSnippet(threats, jsSemantics = null) {
  const en = isEn();
  const snippetEl = document.getElementById("threat-code-snippet");
  const indicatorsEl = document.getElementById("threat-indicators");
  const isVerifiedBenign = (script) =>
    (Boolean(jsSemantics?.is_verified_benign_js) || Boolean(script.is_verified_benign)) &&
    (script.dangerous_indicators || []).length === 0;
  const threat = threats.find((script) => !isVerifiedBenign(script)) || threats[0];
  const allVerifiedBenign = threats.length > 0 && threats.every(isVerifiedBenign);
  document.getElementById("js-threat-count").textContent = en
    ? `${threats.length} script(s)${allVerifiedBenign ? " (verified benign)" : ""}`
    : `${threats.length} đoạn mã${allVerifiedBenign ? " hợp lệ" : ""}`;
  document.getElementById("threat-code-empty").classList.toggle("hidden", Boolean(threat));
  document.getElementById("threat-code-box").classList.toggle("hidden", !threat);
  if (threat) {
    snippetEl.textContent = _formatReadableCodeSnippet(threat.code_snippet || threat.snippet);
    document.getElementById("threat-entropy").textContent = (threat.entropy || 0).toFixed(2);
    if (isVerifiedBenign(threat)) {
      CSS.highlights?.clear();
      const intent = en
        ? "Verified benign document utility JavaScript (no exploit or obfuscation patterns)"
        : threat.intent_label_vi ||
          jsSemantics?.intent_summary_vi ||
          jsSemantics?.js_verdict_summary_vi ||
          "Mã JavaScript hợp lệ (không có hành vi khai thác hay làm rối)";
      indicatorsEl.replaceChildren(
        dom(
          "span",
          {
            class:
              "inline-block px-2 py-0.5 rounded-md font-semibold bg-emerald-50 text-tertiary border border-emerald-200",
          },
          en ? "Verified Benign" : "Đã xác minh hợp lệ",
        ),
        " ",
        dom("span", { class: "font-medium text-tertiary" }, intent),
      );
    } else {
      const indicators = threat.dangerous_indicators || [];
      const table = en ? _INDICATOR_EN : _INDICATOR_VI;
      applyJsThreatHighlights(snippetEl, indicators);
      indicatorsEl.textContent = indicators.length
        ? indicators.map((ind) => table[ind] || ind).join(", ")
        : en
          ? "Unverified embedded JavaScript"
          : jsSemantics?.js_verdict_summary_vi || "Mã JavaScript chưa xác minh an toàn";
    }
  } else {
    CSS.highlights?.clear();
    snippetEl.textContent = "";
    document.getElementById("threat-entropy").textContent = "--";
    indicatorsEl.textContent = t("js_indicators_none");
  }
}

function renderScanResult(data, cdrAudit = null, { relocalizeOnly = false } = {}) {
  const en = isEn();
  if (!relocalizeOnly) {
    if (data.scan_id !== appState.currentScanResult?.scan_id) {
      cancelActiveChat();
      appState.selectedGraphNode = null;
    }
    clearVisualDiff();
    appState.currentScanResult = data;
    appState.currentCDRAudit = null;
    resetCDRAfterCard(data.file_name);
    if (cdrAudit) applyCDRAuditToUI(cdrAudit);
    if (appState.disarmingScans.has(data.scan_id)) setCDRPending(true);
    appState.ablatedGraphNodeIds.clear();
    const resetAblBtn = document.getElementById("btn-reset-ablation");
    if (resetAblBtn) resetAblBtn.classList.add("hidden");
  } else {
    if (cdrAudit) applyCDRAuditToUI(cdrAudit);
    else resetCDRAfterCard(data.file_name);
    if (appState.disarmingScans.has(data.scan_id)) setCDRPending(true);
  }
  syncWorkbenchState({ scanning: hasActivePipelineTasks() });

  const topLat = document.getElementById("telemetry-latency");
  const topDot = document.getElementById("telemetry-dot");
  const topLabel = document.getElementById("telemetry-status-label");
  if (topDot)
    topDot.className = data.prediction_available
      ? "w-2 h-2 rounded-full bg-tertiary"
      : "w-2 h-2 rounded-full bg-amber-500";
  if (topLabel)
    topLabel.textContent = data.prediction_available
      ? en
        ? "File inspected"
        : "Đã kiểm tra tệp"
      : en
        ? "Partial inspection"
        : "Chỉ kiểm tra được một phần";
  const latVal = Number.isFinite(data.latency_ms) ? data.latency_ms : data.inference_latency_ms;
  if (topLat && Number.isFinite(latVal)) {
    if (relocalizeOnly) topLat.textContent = `${latVal.toFixed(1)} ms`;
    else animateValue("telemetry-latency", 0, latVal, 500, 1, " ms");
  }

  const isMal = data.verdict === "MALICIOUS";
  const ribbon = document.getElementById("status-ribbon");
  const icon = document.getElementById("status-icon");
  const headline = document.getElementById("status-headline");
  const subtext = document.getElementById("status-subtext");
  const assessment = scanAssessment(data);
  const styles = {
    danger: ["neu-tone-danger", "text-error", "security_update_warning"],
    caution: ["neu-tone-caution", "text-amber-900", "info"],
    clear: ["neu-tone-clear", "text-tertiary", "verified"],
  };
  const [surfaceClass, textClass, iconName] = styles[assessment.tone];
  ribbon.className = `glass-card rounded-2xl p-4 flex flex-wrap items-center justify-between gap-4 ${surfaceClass} reveal-stagger-1`;
  setIcon(icon, iconName);
  syncBrandShieldTone(assessment.tone);
  icon.className = `material-symbols-outlined text-[28px] ${textClass} shrink-0 mt-0.5 sm:mt-0`;
  headline.textContent = assessment.title;
  headline.className = `font-bold text-lg sm:text-xl ${textClass} leading-snug break-words`;
  subtext.textContent = data.file_name;
  document.getElementById("status-action").textContent = assessment.guidance;
  renderConformalAnalysis(data.forensic_dossier?.conformal_analysis, data);

  renderThreatTaxonomy(data, { preserveExpanded: relocalizeOnly });

  const verdictEl = document.getElementById("card-verdict");
  if (isMal) {
    verdictEl.textContent = en ? "Malicious" : "Nguy hiểm";
    verdictEl.className = "text-2xl font-bold tracking-tight text-error";
  } else if (assessment.tone === "clear") {
    verdictEl.textContent = en ? "Benign" : "Lành tính";
    verdictEl.className = "text-2xl font-bold tracking-tight text-tertiary";
  } else if (!data.prediction_available && assessment.code === "review_caution") {
    verdictEl.textContent = en ? "Unavailable" : "Chưa xác định";
    verdictEl.className = "text-2xl font-bold tracking-tight text-amber-700";
  } else {
    verdictEl.textContent = en ? "Review Needed" : "Cần lưu ý";
    verdictEl.className = "text-2xl font-bold tracking-tight text-amber-700";
  }

  const thrPct = Number.isFinite(data.decision_threshold) ? Number((data.decision_threshold * 100).toFixed(2)) : null;
  const thrLabelEl = document.getElementById("card-threshold-label");
  if (thrLabelEl) {
    thrLabelEl.textContent =
      thrPct === null ? (en ? "No threshold" : "Chưa có ngưỡng") : t("kpi_threshold_label", { val: `${thrPct}%` });
  }
  document.getElementById("card-confidence").textContent = _confidenceVi(data.confidence);

  const probPct = Number.isFinite(data.malware_probability)
    ? Number((data.malware_probability * 100).toFixed(2))
    : null;
  const rawScore = document.getElementById("card-model-score");
  const adjusted = data.score_source && data.score_source !== "neural_calibrated";
  document.getElementById("card-score-label").textContent = adjusted
    ? en
      ? "Policy-adjusted score"
      : "Điểm sau điều chỉnh"
    : data.score_source === "neural_calibrated"
      ? en
        ? "Malware probability"
        : "Điểm phân loại độc hại"
      : t("kpi_score_label");
  rawScore.textContent =
    adjusted && Number.isFinite(data.raw_model_probability)
      ? `${en ? "Raw model score" : "Điểm mô hình ban đầu"}: ${(data.raw_model_probability * 100).toFixed(2)}%`
      : "";
  rawScore.hidden = !rawScore.textContent;
  const probEl = document.getElementById("card-prob");
  probEl.className = isMal
    ? "text-3xl font-extrabold text-error font-mono num animate-pulse-subtle"
    : "text-3xl font-extrabold text-tertiary font-mono num";
  if (probPct === null) {
    probEl.textContent = "--";
    probEl.className = "text-3xl font-extrabold text-slate-400 font-mono num";
  } else if (relocalizeOnly) {
    probEl.textContent = `${probPct.toFixed(2)}%`;
  } else {
    animateValue("card-prob", 0, probPct, 750, 2, "%");
  }

  const barProb = document.getElementById("bar-prob");
  barProb.style.width = (probPct ?? 0) + "%";
  barProb.className = isMal
    ? "bg-error shimmer-bar h-2 rounded-full transition-all duration-700"
    : "bg-tertiary shimmer-bar h-2 rounded-full transition-all duration-700";

  const oodAvailable = Number.isFinite(data.ood_score);
  const oodThr = Number.isFinite(data.ood_threshold) ? data.ood_threshold.toFixed(2) : null;
  const oodDotEl = document.getElementById("ood-status-dot");
  if (oodDotEl) {
    oodDotEl.className = !oodAvailable
      ? "w-2 h-2 rounded-full bg-slate-400"
      : data.is_ood
        ? "w-2 h-2 rounded-full bg-amber-500 animate-pulse"
        : "w-2 h-2 rounded-full bg-tertiary";
  }
  const cardOodEl = document.getElementById("card-ood");
  cardOodEl.textContent = !oodAvailable
    ? t("ood_unmeasured")
    : data.is_ood
      ? en
        ? "Unusual (OOD)"
        : "Mẫu lạ (OOD)"
      : en
        ? "In-Distribution"
        : "Mẫu phổ biến";
  cardOodEl.className = !oodAvailable
    ? "text-xl font-bold text-outline"
    : data.is_ood
      ? "text-xl font-bold text-amber-600"
      : "text-xl font-bold text-on-surface";
  document.getElementById("ood-threshold-label").textContent =
    oodAvailable && oodThr !== null
      ? en
        ? `OOD Score (threshold ${oodThr})`
        : `Chỉ số OOD (ngưỡng ${oodThr})`
      : t("kpi_ood_index");
  document.getElementById("badge-ood").textContent = oodAvailable ? data.ood_score.toFixed(3) : "--";

  if (Number.isFinite(data.latency_ms)) {
    if (relocalizeOnly) document.getElementById("card-latency").textContent = `${data.latency_ms.toFixed(1)} ms`;
    else animateValue("card-latency", 0, data.latency_ms, 500, 1, " ms");
  } else {
    document.getElementById("card-latency").textContent = "--";
  }
  document.getElementById("card-size").textContent = formatBytesVi(data.file_size_bytes || 0);
  const modelTypeEl = document.getElementById("card-model-type");
  if (modelTypeEl) {
    const pageNodesCount = Array.isArray(data.graph_nodes)
      ? data.graph_nodes.filter((n) => n.kind === "page").length
      : 0;
    const pageCnt = data.forensic_dossier?.page_count || data.pages_count || pageNodesCount;
    modelTypeEl.textContent = pageCnt > 0 ? t("pages_unit", { n: pageCnt }) : en ? "PDF File" : "Tệp PDF";
  }

  if (data.forensic_dossier) {
    const weights = data.forensic_dossier.cross_modal_weights || {};
    const modGridEl = document.getElementById("xai-modality-grid");
    const graphLabelEl = document.getElementById("xai-graph-branch-label");
    const tabWrapEl = document.getElementById("xai-tabular-wrap");
    const tabWeightEl = document.getElementById("xai-tabular-weight");
    const tabBarEl = document.getElementById("xai-tabular-bar");
    const irWrapEl = document.getElementById("xai-action-ir-wrap");
    const secLabelEl = document.getElementById("xai-secondary-branch-label");

    const modalitySchema =
      data.forensic_dossier.modality_schema ||
      weights.modality_schema ||
      (data.forensic_dossier.model_generation === "v4" || Number.isFinite(weights.action_ir_weight)
        ? "v4_dag_action_ir_tabular"
        : data.forensic_dossier.model_generation === "v3" || Number.isFinite(weights.tabular_weight)
          ? "v3_tabular_graph"
          : "v2_graph_ast");
    const isV4Schema = modalitySchema === "v4_dag_action_ir_tabular";
    const isV3Schema = modalitySchema === "v3_tabular_graph";
    const hasTabular = Number.isFinite(weights.tabular_weight);

    const roundTenthsSum100 = (vals) => {
      const sum = vals.reduce((a, b) => a + b, 0);
      if (!(sum > 0)) return vals.map(() => 0);
      const scaled = vals.map((v) => (Math.max(0, v) / sum) * 1000);
      const floors = scaled.map((x) => Math.floor(x));
      let rem = 1000 - floors.reduce((a, b) => a + b, 0);
      const order = scaled.map((x, i) => ({ i, frac: x - floors[i] })).sort((a, b) => b.frac - a.frac);
      for (let k = 0; k < order.length && rem > 0; k += 1, rem -= 1) {
        floors[order[k].i] += 1;
      }
      return floors.map((f) => (f / 10).toFixed(1));
    };

    if (isV4Schema) {
      if (modGridEl) modGridEl.className = "grid grid-cols-1 sm:grid-cols-3 gap-4";
      if (graphLabelEl) graphLabelEl.textContent = en ? "PDF Structure Graph (DAG)" : "Đồ thị cấu trúc PDF (DAG)";
      if (tabWrapEl) tabWrapEl.classList.remove("hidden");
      if (irWrapEl) irWrapEl.classList.remove("hidden");
      if (secLabelEl) secLabelEl.textContent = t("modality_action_ir");
      if (Number.isFinite(weights.graph_weight) && hasTabular) {
        const irRaw = Number.isFinite(weights.action_ir_weight) ? weights.action_ir_weight : 0;
        const [gw, tw, irw] = roundTenthsSum100([weights.graph_weight, weights.tabular_weight, irRaw]);
        document.getElementById("xai-graph-weight").textContent = `${gw}%`;
        document.getElementById("xai-graph-bar").style.width = `${gw}%`;
        if (tabWeightEl) tabWeightEl.textContent = `${tw}%`;
        if (tabBarEl) tabBarEl.style.width = `${tw}%`;
        document.getElementById("xai-ast-weight").textContent = `${irw}%`;
        document.getElementById("xai-ast-bar").style.width = `${irw}%`;
      } else {
        document.getElementById("xai-graph-weight").textContent = "--";
        document.getElementById("xai-graph-bar").style.width = "0%";
        if (tabWeightEl) tabWeightEl.textContent = "--";
        if (tabBarEl) tabBarEl.style.width = "0%";
        document.getElementById("xai-ast-weight").textContent = "--";
        document.getElementById("xai-ast-bar").style.width = "0%";
      }
    } else if (isV3Schema) {
      if (modGridEl) modGridEl.className = "grid grid-cols-1 sm:grid-cols-2 gap-4";
      if (graphLabelEl) graphLabelEl.textContent = t("modality_graph");
      if (tabWrapEl) tabWrapEl.classList.add("hidden");
      if (irWrapEl) irWrapEl.classList.remove("hidden");
      if (secLabelEl) secLabelEl.textContent = t("modality_tabular");
      if (hasTabular && Number.isFinite(weights.graph_weight)) {
        const [gw, tw] = roundTenthsSum100([weights.graph_weight, weights.tabular_weight]);
        document.getElementById("xai-graph-weight").textContent = `${gw}%`;
        document.getElementById("xai-graph-bar").style.width = `${gw}%`;
        document.getElementById("xai-ast-weight").textContent = `${tw}%`;
        document.getElementById("xai-ast-bar").style.width = `${tw}%`;
      } else {
        document.getElementById("xai-graph-weight").textContent = "--";
        document.getElementById("xai-graph-bar").style.width = "0%";
        document.getElementById("xai-ast-weight").textContent = "--";
        document.getElementById("xai-ast-bar").style.width = "0%";
      }
    } else {
      const gw = Number.isFinite(weights.graph_weight) ? (weights.graph_weight * 100).toFixed(1) : null;
      const aw = Number.isFinite(weights.ast_weight) ? (weights.ast_weight * 100).toFixed(1) : null;
      if (modGridEl) modGridEl.className = "grid grid-cols-1 sm:grid-cols-2 gap-4";
      if (graphLabelEl) graphLabelEl.textContent = t("modality_graph");
      if (tabWrapEl) tabWrapEl.classList.add("hidden");
      if (irWrapEl) irWrapEl.classList.remove("hidden");
      if (secLabelEl) secLabelEl.textContent = t("modality_ast");
      document.getElementById("xai-graph-weight").textContent = gw === null ? "--" : `${gw}%`;
      document.getElementById("xai-graph-bar").style.width = `${gw ?? 0}%`;
      document.getElementById("xai-ast-weight").textContent = aw === null ? "--" : `${aw}%`;
      document.getElementById("xai-ast-bar").style.width = `${aw ?? 0}%`;
    }

    const pathLabelEl = document.getElementById("attack-path-label");
    const activePath = data.forensic_dossier.attack_path_kind === "observed_active_object";
    if (pathLabelEl)
      pathLabelEl.textContent = activePath ? t("attack_path_label_active") : t("attack_path_label_structure");
    const pathFlowEl = document.getElementById("attack-path-flow");
    pathFlowEl.replaceChildren();
    const pathItems =
      data.forensic_dossier?.attack_path && data.forensic_dossier.attack_path.length > 0
        ? data.forensic_dossier.attack_path
        : [];
    if (pathItems.length === 0) {
      pathFlowEl.replaceChildren(
        dom(
          "span",
          { class: "text-xs text-on-surface-variant italic" },
          en ? "No reference chain recorded." : "Chưa có chuỗi tham chiếu.",
        ),
      );
    } else {
      pathItems.forEach((p, idx) => {
        if (idx > 0) {
          const arr = document.createElement("span");
          arr.className = isMal ? "text-error font-bold text-sm px-0.5" : "text-tertiary font-bold text-sm px-0.5";
          arr.textContent = "→";
          pathFlowEl.appendChild(arr);
        }
        const badge = document.createElement("span");
        badge.className = isMal
          ? "px-2.5 py-1 rounded-md bg-red-50 text-error text-xs font-semibold border border-red-200"
          : "px-2.5 py-1 rounded-md bg-emerald-50 text-tertiary text-xs font-semibold border border-emerald-200";
        badge.title = _cleanEvidenceTextVi(p);
        badge.textContent = _formatAttackPathStepVi(p, activePath);
        pathFlowEl.appendChild(badge);
      });
    }
  }
  renderThreatSnippet(data.forensic_dossier?.threat_scripts || [], data.forensic_dossier?.js_semantics || null);
  renderMitreCascade(data, isMal);
  renderComponentInfluence(data.forensic_dossier, data.graph_nodes || []);

  updateCDRBeforeCard(data, assessment);

  const nCount = Array.isArray(data.graph_nodes) ? data.graph_nodes.length : 0;
  const eCount = Array.isArray(data.graph_edges) ? data.graph_edges.length : 0;
  const gnEl = document.getElementById("graph-node-count");
  const geEl = document.getElementById("graph-edge-count");
  if (gnEl) gnEl.textContent = nCount;
  if (geEl) geEl.textContent = eCount;
  if (!relocalizeOnly) {
    appState.dagGraphDirty = true;
    if (appState.activeTab === "graph") showCurrentGraph();
  }

  const activeAiData = cdrAudit?.ai_threat_explanation || data.ai_threat_explanation;
  const activeAiIsMal = cdrAudit?.ai_threat_explanation ? false : isMal;
  renderAIExplainer(activeAiData, activeAiIsMal, data);
  if (!relocalizeOnly) {
    fetchScanHistory();
    appState.currentDiffPage = 0;
    if (appState.activeTab === "cdr") loadVisualDiff(0);
  }
  return assessment;
}
async function deleteScanJob(event, scanId) {
  if (event) {
    event.stopPropagation();
    event.preventDefault();
  }
  if (!scanId) return;
  try {
    const res = await fetch(`/api/scans/${scanId}`, { method: "DELETE" });
    if (!res.ok) throw new Error(isEn() ? `HTTP ${res.status}` : `Mã lỗi ${res.status}`);
    appState.unconfirmedCDR.delete(scanId);
    if (appState.currentScanResult?.scan_id === scanId) {
      cancelActiveChat();
      appState.currentScanResult = null;
      appState.currentCDRAudit = null;
      appState.selectedGraphNode = null;
      graphModule?.clearGraphStage?.();
      syncBrandShieldTone("caution");
      syncWorkbenchState({ scanning: false });
      resetCDRAfterCard();
      clearVisualDiff();
      if (appState.activeTab !== "scan") switchTab("scan");
    }
    showToast(isEn() ? "Removed file from recent scans." : "Đã xóa tệp khỏi danh sách vừa kiểm tra.", "info", 2200);
    await fetchScanHistory();
  } catch (err) {
    showToast((isEn() ? "Could not delete scan item: " : "Không thể xóa mục này: ") + err.message, "error");
  }
}

function renderVerticalQueue(jobs) {
  const serverJobs = Array.isArray(jobs) ? jobs : [];
  appState.lastJobsList = serverJobs;
  const en = isEn();
  const vContainer = document.getElementById("scan-history-items-vertical");
  const badge = document.getElementById("queue-count-badge");
  if (!vContainer) return;

  const knownScanIds = new Set(serverJobs.map((j) => j.scan_id).filter(Boolean));
  const activeTasks = [];
  const optimisticCompleted = [];
  for (const task of appState.pipelineTasks) {
    if (isTaskActive(task)) {
      activeTasks.push(task);
    } else if (task.phase === "done" && task.scanId && !knownScanIds.has(task.scanId) && task.result) {
      knownScanIds.add(task.scanId);
      optimisticCompleted.push({
        ...task.result,
        has_scan_result: true,
        status: "SCANNED",
      });
    }
  }
  const displayJobs = [...optimisticCompleted, ...serverJobs];
  const totalItems = activeTasks.length + displayJobs.length;

  if (totalItems === 0) {
    vContainer.replaceChildren(
      dom(
        "div",
        { class: "p-3 text-center text-outline text-xs rounded-lg border-dashed neu-flat-row" },
        t("recent_scans_empty"),
      ),
    );
    if (badge) badge.textContent = t("files_count", { n: 0 });
    return;
  }
  if (badge) badge.textContent = t("files_count", { n: totalItems });

  const rowNodes = [];
  for (const task of activeTasks) {
    const isUp = task.phase === "uploading" || task.phase === "preparing";
    const isScan = task.phase === "scanning";
    const pillText =
      task.phase === "uploading"
        ? t("queue_status_uploading", { pct: task.pct || 0 })
        : task.phase === "preparing"
          ? t("queue_status_preparing")
          : task.phase === "scanning"
            ? t("queue_status_scanning")
            : t("queue_status_queued");
    const iconWrapClass = isScan
      ? "bg-blue-50 text-primary-container"
      : isUp
        ? "bg-sky-50 text-sky-700"
        : "bg-slate-100 text-outline";
    const iconCls = isUp || isScan ? "animate-spin" : "";
    const iconName = isUp || isScan ? "progress_activity" : "schedule";
    const pillClass = isScan
      ? "bg-blue-50 text-primary-container border border-blue-200"
      : isUp
        ? "bg-sky-50 text-sky-700 border border-sky-200"
        : "bg-slate-100 text-outline border border-slate-200";
    rowNodes.push(
      dom(
        "div",
        {
          class:
            "p-2.5 rounded-lg border border-blue-200/80 bg-white flex items-center justify-between gap-2 neu-raised-tile",
          dataset: { pipelineTask: task.tempId, pipelinePhase: task.phase },
        },
        dom(
          "div",
          { class: "flex flex-1 items-center gap-2 min-w-0 text-left" },
          iconNode(iconName, `w-6 h-6 rounded-md ${iconWrapClass} text-[14px] font-bold shrink-0 ${iconCls}`),
          dom(
            "span",
            { class: "block min-w-0 flex-1" },
            dom("span", { class: "block text-xs font-bold text-on-surface truncate" }, task.fileName || "document.pdf"),
            dom(
              "span",
              { class: "block text-[10px] text-on-surface-variant truncate num" },
              formatBytesVi(task.fileSize),
            ),
          ),
          dom("span", { class: `px-2 py-0.5 rounded-md text-[10px] font-bold num shrink-0 ${pillClass}` }, pillText),
        ),
        dom(
          "button",
          {
            type: "button",
            title: t("cancel_from_queue"),
            "aria-label": t("cancel_from_queue"),
            class:
              "w-5 h-5 rounded-md hover:bg-red-50 text-outline hover:text-error transition flex items-center justify-center shrink-0",
            dataset: { cancelTask: task.tempId },
          },
          iconNode("close", "text-[13px]"),
        ),
      ),
    );
  }

  displayJobs.slice(0, Math.max(0, 20 - rowNodes.length)).forEach((j) => {
    const hasResult =
      j.has_scan_result === true ||
      ((j.verdict === "BENIGN" || j.verdict === "MALICIOUS" || j.verdict === "UNAVAILABLE") &&
        ("threat_taxonomy" in j || "forensic_dossier" in j));
    const isFailedNoResult = !hasResult && j.status === "FAILED";
    const isPending =
      !hasResult &&
      !isFailedNoResult &&
      (j.status === "PENDING" || j.status === "QUEUED" || j.status === "SCANNING" || j.verdict === "PENDING");
    const qAssess = hasResult ? scanAssessment(j) : null;
    const isUnavail =
      isFailedNoResult ||
      (!hasResult && !isPending && j.verdict !== "BENIGN" && j.verdict !== "MALICIOUS") ||
      (hasResult && j.prediction_available === false && qAssess?.code === "review_caution");
    const qTone = isPending
      ? "pending"
      : isUnavail
        ? "unavail"
        : qAssess
          ? qAssess.tone
          : j.verdict === "MALICIOUS"
            ? "danger"
            : "clear";
    const isDisarmed = j.status === "DISARMED" || j.has_sanitized_pdf;
    const isActive = appState.currentScanResult?.scan_id === j.scan_id;
    const sizeLabel = j.file_size_bytes
      ? `${Math.round(j.file_size_bytes / 1024).toLocaleString(en ? "en-US" : "vi-VN")} KB`
      : "-- KB";
    const pillText =
      qTone === "danger"
        ? en
          ? "Malicious"
          : "Nguy hiểm"
        : qTone === "pending"
          ? en
            ? "Scanning"
            : "Đang quét"
          : isFailedNoResult
            ? en
              ? "Failed"
              : "Lỗi xử lý"
            : qTone === "unavail"
              ? en
                ? "Unavailable"
                : "Chưa xác định"
              : qTone === "caution"
                ? en
                  ? "Review"
                  : "Cần lưu ý"
                : en
                  ? "Benign"
                  : "Lành tính";
    const iconWrapClass =
      qTone === "danger"
        ? "bg-red-50 text-error"
        : qTone === "unavail" || qTone === "caution"
          ? "bg-amber-50 text-amber-800"
          : qTone === "pending"
            ? "bg-slate-100 text-outline"
            : "bg-emerald-50 text-tertiary";
    const iconName =
      qTone === "danger"
        ? "gpp_maybe"
        : qTone === "pending"
          ? "pending"
          : qTone === "unavail"
            ? "help"
            : qTone === "caution"
              ? "info"
              : "check_circle";
    const pillClass =
      qTone === "danger"
        ? "bg-red-50 text-error border border-red-200"
        : qTone === "unavail" || qTone === "caution"
          ? "bg-amber-50 text-amber-800 border border-amber-200"
          : qTone === "pending"
            ? "bg-slate-100 text-outline"
            : "bg-emerald-50 text-tertiary border border-emerald-200";

    const item = document.createElement("div");
    item.dataset.jobRow = j.scan_id;
    item.className = `p-2.5 rounded-lg border transition cursor-pointer flex items-center justify-between gap-2 active:scale-98 group neu-raised-tile ${
      isActive
        ? "border-primary-container bg-blue-50/70 ring-1 ring-primary-container"
        : "border-slate-200 bg-white hover:border-slate-300"
    }`;
    const open = dom(
      "button",
      {
        type: "button",
        class: "flex flex-1 items-center gap-2 min-w-0 text-left",
        "aria-current": isActive ? "true" : null,
        dataset: { scanJob: j.scan_id },
      },
      iconNode(iconName, `w-6 h-6 rounded-md ${iconWrapClass} text-[14px] font-bold shrink-0`),
      dom(
        "span",
        { class: "block min-w-0 flex-1" },
        dom(
          "span",
          { class: `block text-xs font-bold text-on-surface truncate ${isActive ? "text-primary-container" : ""}` },
          j.file_name || "document.pdf",
        ),
        dom(
          "span",
          { class: "block text-[10px] text-on-surface-variant truncate num" },
          sizeLabel + (isDisarmed ? (en ? " · Sanitized copy ready" : " · Có bản đã làm sạch") : ""),
        ),
      ),
    );
    const remove = dom(
      "button",
      {
        type: "button",
        title: t("delete_from_list"),
        "aria-label": t("delete_from_list"),
        class:
          "w-5 h-5 rounded-md hover:bg-red-50 text-outline hover:text-error transition flex items-center justify-center",
        dataset: { deleteScan: j.scan_id },
      },
      iconNode("close", "text-[13px]"),
    );
    open.append(
      dom("span", { class: `px-2 py-0.5 rounded-md text-[10px] font-bold num shrink-0 ${pillClass}` }, pillText),
    );
    item.replaceChildren(open, remove);
    rowNodes.push(item);
  });
  vContainer.replaceChildren(...rowNodes);
}

function renderXaiProofStrip(dossier) {
  const strip = document.getElementById("xai-proof-strip");
  if (!strip) return;
  const summary = buildXaiProofSummary(dossier, appState.lang);
  strip.replaceChildren(
    ...summary.items.map((item) =>
      dom(
        "div",
        { class: "xai-proof-chip", dataset: { xaiMetric: item.key } },
        dom("span", { class: "block text-[10px] font-semibold text-on-surface-variant truncate" }, item.label),
        dom(
          "span",
          {
            class: `block text-xs font-mono font-bold num mt-0.5 ${item.measured ? "text-on-surface" : "text-outline"}`,
          },
          item.valueText,
        ),
      ),
    ),
  );
}

function renderMitreCascade(scanData, isMal) {
  const container = document.getElementById("mitre-cascade-container");
  if (!container) return;
  const chain = buildStaticBehaviorChain(scanData, appState.lang);
  const stages = chain.stages || [];
  container.dataset.staticState = chain.state;

  const badgeEl = document.getElementById("mitre-card-badge");
  const iconEl = document.getElementById("mitre-card-icon");
  const observedFindingCount = stages.filter((st) => String(st.id || "").startsWith("check-")).length;
  if (badgeEl) {
    badgeEl.textContent = chain.state === "unavailable" ? "--" : String(observedFindingCount);
  }
  if (iconEl) {
    const alertState = isMal || observedFindingCount > 0 || chain.state === "limited_coverage";
    setIcon(iconEl, alertState ? "security_update_warning" : "verified_user");
    iconEl.className = alertState
      ? "material-symbols-outlined text-error text-[18px]"
      : "material-symbols-outlined text-tertiary text-[18px]";
  }

  container.replaceChildren();
  stages.forEach((st) => {
    const div = document.createElement("div");
    div.className = "relative group";
    const isCritical = st.severity === "critical";
    const isPrimary = st.severity === "primary";
    const isSecondary = st.severity === "secondary";
    const dotColor = isCritical
      ? "bg-error"
      : isPrimary
        ? "bg-amber-600"
        : isSecondary
          ? "bg-slate-500"
          : "bg-tertiary";
    const tags = (st.tags || []).map((tagText) =>
      dom(
        "span",
        {
          class:
            "px-2 py-0.5 rounded-md bg-slate-100 border border-slate-200 text-on-surface-variant text-[10px] font-semibold",
        },
        tagText,
      ),
    );
    const statusColor = isCritical
      ? "text-error"
      : isPrimary
        ? "text-amber-800"
        : isSecondary
          ? "text-on-surface-variant"
          : "text-tertiary";
    const targetNodeRef = st.targetNodeRef || "";

    div.replaceChildren(
      dom("div", { class: `absolute -left-6 top-1.5 w-4 h-4 rounded-full ${dotColor} ring-4 ring-white shadow-sm` }),
      dom(
        "div",
        {
          class: "p-3.5 rounded-lg bg-slate-50 space-y-1.5 border border-slate-200 neu-raised-tile",
          dataset: { mitreStageCard: "1", staticCheckId: st.id || "" },
        },
        dom(
          "div",
          { class: "flex items-center justify-between gap-2" },
          dom("span", { class: "font-bold text-xs text-on-surface" }, st.title),
          dom("span", { class: `text-xs font-bold shrink-0 ${statusColor}` }, st.badge),
        ),
        dom("p", { class: "text-xs text-on-surface-variant leading-relaxed" }, st.description),
        dom(
          "div",
          { class: "flex flex-wrap items-center justify-between gap-1.5 pt-1" },
          dom("div", { class: "flex flex-wrap items-center gap-1.5" }, tags),
          targetNodeRef &&
            dom(
              "button",
              {
                type: "button",
                dataset: { graphNode: targetNodeRef },
                class: "px-2.5 py-1 rounded-md text-[10px] font-bold text-primary-container neu-raised-control",
              },
              t("ev_view_on_graph_arrow"),
            ),
        ),
      ),
    );
    container.appendChild(div);
  });
}

function renderComponentInfluence(dossier, graphNodes = []) {
  renderXaiProofStrip(dossier);
  const tbody = document.getElementById("cross-matrix-body");
  if (!tbody) return;
  tbody.replaceChildren();
  const rows = buildModelAttributionRows(dossier, graphNodes, appState.lang);
  if (!rows.length) {
    tbody.replaceChildren(
      dom(
        "tr",
        {},
        dom("td", { colspan: 4, class: "p-4 text-center text-on-surface-variant text-xs" }, t("ev_no_attribution")),
      ),
    );
    return;
  }
  for (const row of rows) {
    const actionCell =
      row.actionType === "graph" && row.nodeId
        ? dom(
            "button",
            {
              type: "button",
              dataset: { graphNode: row.nodeId },
              class:
                "px-3 py-1 rounded-md text-[11px] font-bold bg-slate-100 hover:bg-primary-container hover:text-white neu-raised-control whitespace-nowrap",
            },
            t("ev_view_on_graph"),
          )
        : dom(
            "span",
            { class: "inline-block px-2 py-0.5 rounded-md text-[10px] font-mono text-on-surface-variant bg-slate-100" },
            row.inspectText || "--",
          );
    const scoreChildren = [dom("div", { class: "font-mono font-bold text-on-surface text-xs" }, row.scoreText)];
    if (row.scoreSub) {
      scoreChildren.push(dom("div", { class: "text-[10px] text-on-surface-variant" }, row.scoreSub));
    }
    const tr = dom(
      "tr",
      { class: "hover:bg-slate-50 transition", dataset: { xaiBranch: row.branch } },
      dom(
        "td",
        { class: "p-3 align-middle" },
        dom("div", { class: "font-bold text-on-surface text-xs" }, row.title),
        dom("div", { class: "text-[11px] text-on-surface-variant font-mono" }, row.sub),
      ),
      dom("td", { class: "p-3 align-middle text-xs text-on-surface-variant" }, row.methodLabel),
      dom(
        "td",
        {
          class: "p-3 text-right align-middle num",
          dataset: { sortValue: Number.isFinite(row.sortValue) ? row.sortValue : "" },
        },
        ...scoreChildren,
      ),
      dom("td", { class: "p-3 text-right align-middle" }, actionCell),
    );
    labelTableCells(tbody, tr);
    tbody.appendChild(tr);
  }
  resortActiveTable(tbody);
}

function updateCDRBeforeCard(data, assessment) {
  const en = isEn();
  const isMal = assessment.tone === "danger";
  const needsReview = assessment.tone === "caution";
  const beforeCard = document.getElementById("card-cdr-before");
  const badgeBefore = document.getElementById("badge-cdr-before");

  beforeCard.className = isMal
    ? "glass-card rounded-2xl p-4 sm:p-5 neu-tone-danger flex flex-col justify-between"
    : needsReview
      ? "glass-card rounded-2xl p-4 sm:p-5 neu-tone-caution flex flex-col justify-between"
      : "glass-card rounded-2xl p-4 sm:p-5 neu-tone-clear flex flex-col justify-between";
  badgeBefore.textContent = isMal
    ? en
      ? "ALERT"
      : "CÓ CẢNH BÁO"
    : needsReview
      ? en
        ? "REVIEW"
        : "CẦN XEM XÉT"
      : en
        ? "SCANNED"
        : "ĐÃ KIỂM TRA";
  badgeBefore.className = isMal
    ? "px-2.5 py-0.5 rounded-md text-[10px] font-bold bg-red-50 text-error border border-red-200"
    : needsReview
      ? "px-2.5 py-0.5 rounded-md text-[10px] font-bold bg-amber-50 text-amber-800 border border-amber-200"
      : "px-2.5 py-0.5 rounded-md text-[10px] font-bold bg-emerald-50 text-tertiary border border-emerald-200";

  document.getElementById("cdr-orig-filename").textContent = data.file_name;
  document.getElementById("cdr-orig-verdict").textContent = assessment.title;
  document.getElementById("cdr-orig-verdict").className = isMal
    ? "font-bold text-error text-right"
    : needsReview
      ? "font-bold text-amber-800 text-right"
      : "font-bold text-tertiary text-right";

  const scripts = data.forensic_dossier?.threat_scripts ? data.forensic_dossier.threat_scripts.length : 0;
  const observedObjects = (data.forensic_dossier?.trigger_objects || []).filter(
    (item) => item.is_threat_trigger,
  ).length;
  document.getElementById("cdr-orig-triggers").textContent = en
    ? `${observedObjects} flagged object(s) · ${scripts} JavaScript block(s)`
    : `${observedObjects} đối tượng có dấu hiệu · ${scripts} đoạn JavaScript`;
  document.getElementById("cdr-orig-pages").textContent = `${((data.file_size_bytes || 0) / 1024).toFixed(1)} KB`;
  document.getElementById("cdr-clean-filename").textContent = `sanitized_${data.file_name}`;

  const shaShort = (data.sha256 || "").substring(0, 16);
  document.getElementById("cdr-orig-sha-short").textContent = shaShort ? `${shaShort}...` : "--";
  const origStatus = document.getElementById("cdr-orig-status");
  if (origStatus) {
    origStatus.textContent =
      isMal || needsReview
        ? en
          ? "Avoid opening original"
          : "Tránh mở bản gốc"
        : en
          ? "Open only from trusted sender"
          : "Chỉ mở nếu tin nguồn gửi";
    origStatus.className = isMal
      ? "text-error font-semibold"
      : needsReview
        ? "text-amber-800 font-semibold"
        : "text-tertiary font-semibold";
  }
  document.getElementById("hash-ingress").textContent = data.sha256 || "--";
}
async function handleCDRFileUpload(file) {
  if (!file) return;
  document.getElementById("cdr-file-input").value = "";
  const scanId = await handleFileSelect(file);
  if (!scanId || appState.currentScanResult?.scan_id !== scanId) return;
  switchTab("cdr");
  await executeLiveCDR();
}

function resetCDRAfterCard(fileName = "document.pdf") {
  const en = isEn();
  setCDRPending(false);
  const cardAfter = document.getElementById("card-cdr-after");
  if (cardAfter)
    cardAfter.className = "glass-card rounded-2xl p-4 sm:p-5 neu-tone-neutral flex flex-col justify-between";
  const badgeAfter = document.getElementById("badge-cdr-after");
  if (badgeAfter) {
    badgeAfter.textContent = t("cdr_after_waiting");
    badgeAfter.className =
      "px-2.5 py-0.5 rounded-md text-[10px] font-bold bg-slate-100 text-on-surface-variant border border-slate-200";
  }
  const cleanNameEl = document.getElementById("cdr-clean-filename");
  if (cleanNameEl) cleanNameEl.textContent = `sanitized_${fileName || "document.pdf"}`;
  const cleanVerdictEl = document.getElementById("cdr-clean-verdict");
  if (cleanVerdictEl) {
    cleanVerdictEl.textContent = t("cdr_not_run");
    cleanVerdictEl.className = "font-bold text-on-surface-variant text-right";
  }
  const strippedEl = document.getElementById("cdr-stripped-count");
  if (strippedEl) strippedEl.textContent = t("cdr_not_run");
  const pagesEl = document.getElementById("cdr-pages-preserved");
  if (pagesEl) pagesEl.textContent = "--";
  const textIntEl = document.getElementById("cdr-text-integrity");
  if (textIntEl) textIntEl.textContent = "--";
  document.getElementById("cdr-ssim-metric").textContent = "--";
  const hashSanEl = document.getElementById("hash-sanitized");
  if (hashSanEl) hashSanEl.textContent = "--";
  const footerBox = document.getElementById("cdr-integrity-footer");
  const footerIcon = document.getElementById("cdr-integrity-footer-icon");
  const footerText = document.getElementById("cdr-integrity-footer-text");
  if (footerBox) footerBox.className = "flex items-center gap-1 text-[11px] text-outline font-semibold";
  if (footerIcon) setIcon(footerIcon, "schedule");
  if (footerText) {
    footerText.textContent = en
      ? "Run CDR sanitization to verify preserved content and structure."
      : "Chờ thực hiện làm sạch để đối chiếu nội dung và cấu trúc.";
    footerText.removeAttribute("title");
  }
  const body = document.getElementById("cdr-diff-table-body");
  if (body) {
    body.replaceChildren(
      dom("tr", {}, dom("td", { colspan: 6, class: "p-6 text-center text-outline text-xs" }, t("cdr_diff_empty"))),
    );
  }
  const summary = document.getElementById("cdr-diff-summary");
  if (summary) summary.textContent = t("cdr_diff_summary_zero");
}

function applyCDRAuditToUI(audit) {
  if (!audit?.is_sanitized || audit.quarantine_recommended || audit.scan_id !== appState.currentScanResult?.scan_id)
    return;
  const en = isEn();
  appState.currentCDRAudit = audit;
  const psv = audit.post_scan_verification || {};
  const vAfter = psv.verdict_after;
  const postMal = vAfter === "MALICIOUS";
  const postBenign = vAfter === "BENIGN";

  const ratioPct = audit.size_before > 0 ? ((audit.size_after / audit.size_before) * 100).toFixed(1) : "--";
  const cardAfter = document.getElementById("card-cdr-after");
  if (cardAfter) {
    cardAfter.className = postMal
      ? "glass-card rounded-2xl p-4 sm:p-5 neu-tone-danger flex flex-col justify-between"
      : postBenign
        ? "glass-card rounded-2xl p-4 sm:p-5 neu-tone-clear flex flex-col justify-between"
        : "glass-card rounded-2xl p-4 sm:p-5 neu-tone-caution flex flex-col justify-between";
  }
  const badgeAfter = document.getElementById("badge-cdr-after");
  if (badgeAfter) {
    badgeAfter.textContent = postMal
      ? en
        ? "RECHECK NEEDED"
        : "CẦN KIỂM TRA LẠI"
      : en
        ? "SANITIZED COPY READY"
        : "ĐÃ LƯU BẢN LÀM SẠCH";
    badgeAfter.className = postMal
      ? "px-2.5 py-0.5 rounded-md text-[10px] font-bold bg-red-50 text-error border border-red-200"
      : postBenign
        ? "px-2.5 py-0.5 rounded-md text-[10px] font-bold bg-emerald-50 text-tertiary border border-emerald-200"
        : "px-2.5 py-0.5 rounded-md text-[10px] font-bold bg-amber-50 text-amber-800 border border-amber-200";
  }
  const cleanNameEl = document.getElementById("cdr-clean-filename");
  if (cleanNameEl) cleanNameEl.textContent = `sanitized_${audit.file_name || "document.pdf"}`;
  const cleanVerdictEl = document.getElementById("cdr-clean-verdict");
  if (cleanVerdictEl) {
    cleanVerdictEl.textContent = postMal
      ? en
        ? "Rescan score above threshold"
        : "Điểm kiểm tra lại vượt ngưỡng"
      : postBenign
        ? en
          ? "Rescan score below threshold"
          : "Điểm kiểm tra lại dưới ngưỡng"
        : en
          ? "No rescan result yet"
          : "Chưa có kết quả quét lại";
    cleanVerdictEl.className = postMal
      ? "font-bold text-error text-right"
      : postBenign
        ? "font-bold text-tertiary text-right"
        : "font-bold text-amber-800 text-right";
  }
  const remCount = Array.isArray(audit.removed_triggers) ? audit.removed_triggers.length : 0;
  const strippedEl = document.getElementById("cdr-stripped-count");
  if (strippedEl)
    strippedEl.textContent =
      remCount > 0
        ? en
          ? `Removed ${remCount} policy-flagged item(s)`
          : `Đã gỡ ${remCount} mục theo chính sách`
        : en
          ? "No active triggers required removal"
          : "Không có khóa kích hoạt cần gỡ";
  const pagesEl = document.getElementById("cdr-pages-preserved");
  if (pagesEl) {
    const sizeSuffix = ratioPct !== "--" ? (en ? ` (${ratioPct}% size)` : ` (${ratioPct}% dung lượng)`) : "";
    pagesEl.textContent = en
      ? `Preserved ${audit.sanitized_pages}/${audit.original_pages} page(s)${sizeSuffix}`
      : `Giữ nguyên ${audit.sanitized_pages}/${audit.original_pages} trang${sizeSuffix}`;
  }
  const suffix =
    audit.text_integrity_verified === true
      ? en
        ? " chars (matches original text)"
        : " ký tự (khớp văn bản gốc)"
      : en
        ? " chars"
        : " ký tự";
  const textIntEl = document.getElementById("cdr-text-integrity");
  if (textIntEl)
    textIntEl.textContent = Number(audit.extracted_text_chars || 0).toLocaleString(en ? "en-US" : "vi-VN") + suffix;
  document.getElementById("cdr-ssim-metric").textContent = formatRatioPercent(audit.visual_similarity?.mean_ssim);
  const hashSanEl = document.getElementById("hash-sanitized");
  if (hashSanEl) hashSanEl.textContent = audit.sha256_after || "--";

  const footerBox = document.getElementById("cdr-integrity-footer");
  const footerIcon = document.getElementById("cdr-integrity-footer-icon");
  const footerText = document.getElementById("cdr-integrity-footer-text");
  const intact = Boolean(audit.content_streams_preserved && audit.resources_preserved && !postMal);
  if (footerBox)
    footerBox.className = `flex items-center gap-1 text-[11px] font-semibold ${intact ? "text-tertiary" : "text-amber-800"}`;
  if (footerIcon) setIcon(footerIcon, intact ? "verified_user" : "info");
  if (footerText) {
    footerText.textContent = audit.text_integrity_verified
      ? en
        ? "Page content streams preserved and extracted text verified."
        : "Đã giữ nguyên luồng nội dung trang và đối chiếu văn bản trích xuất."
      : en
        ? "Sanitized copy saved with active triggers removed; extracted text not fully verified."
        : "Đã lưu bản sao loại bỏ khóa hành động; chưa đối chiếu hết văn bản trích xuất.";
    const modes = {
      full: "Full CDR",
      minimal_cut: "CF-CDR",
      full_fallback: en ? "Fell back from CF-CDR to Full CDR" : "Đã chuyển từ CF-CDR sang Full CDR",
    };
    const preserved = audit.preserved_interactive_elements;
    if (Object.hasOwn(modes, audit.sanitization_mode))
      footerText.textContent += " " + modes[audit.sanitization_mode] + ".";
    if (Array.isArray(preserved)) {
      footerText.textContent += en
        ? ` Preserved ${preserved.length} interactive element(s).`
        : ` Giữ lại ${preserved.length} thành phần tương tác.`;
      footerText.title = preserved.join(", ");
    } else {
      footerText.removeAttribute("title");
    }
  }

  renderCDRDiffMatrix(audit);
  setCDRPending(appState.disarmingScans.has(audit.scan_id));
}

function selectedCDRMode() {
  return document.getElementById("cdr-mode-select")?.value === "minimal_cut" ? "minimal_cut" : "full";
}

function hasCompletedCDRMode(scanId, mode) {
  const audit = appState.currentCDRAudit;
  return Boolean(scanId && audit?.scan_id === scanId && (audit.sanitization_mode ?? "full") === mode);
}

function setCDRPending(pending) {
  const en = isEn();
  const scanId = appState.currentScanResult?.scan_id;
  const completed = !pending && !appState.unconfirmedCDR.has(scanId) && hasCompletedCDRMode(scanId, selectedCDRMode());
  const button = document.getElementById("btn-execute-disarm");
  button.disabled = pending;
  button.setAttribute("aria-busy", String(pending));
  button.classList.toggle("bg-tertiary", completed);
  button.classList.toggle("bg-primary-container", !completed);
  document.getElementById("cdr-mode-select").disabled = pending;
  document.getElementById("btn-quick-disarm").disabled = pending;
  document.getElementById("btn-download-sanitized").disabled =
    pending || !appState.currentCDRAudit || appState.unconfirmedCDR.has(scanId);
  document.getElementById("cdr-disarm-scan-overlay").classList.toggle("hidden", !pending);
  const icon = document.getElementById("cdr-disarm-icon");
  setIcon(icon, pending ? "progress_activity" : completed ? "verified" : "healing");
  icon.classList.toggle("animate-spin", pending);
  document.getElementById("btn-disarm-text").textContent = pending
    ? en
      ? "Inspecting and sanitizing PDF structure..."
      : "Đang kiểm tra và làm sạch cấu trúc PDF..."
    : completed
      ? en
        ? "Sanitized"
        : "Đã làm sạch tệp"
      : t("cdr_btn_run");
  setUnreadyActionState(button, hasStagedScanJob(), t("cdr_btn_unready"));
}

async function readCDRStatus(scanId) {
  const en = isEn();
  const res = await fetch(`/api/scans/${scanId}?include_preview_images=false`, { cache: "no-store" });
  if (res.status === 404)
    throw new Error(
      en ? "Scan session expired. Please re-upload the PDF." : "Lượt quét đã hết hạn. Hãy chọn lại tệp PDF.",
    );
  if (!res.ok) throw new Error(en ? "Could not confirm scan job status." : "Chưa xác nhận được trạng thái lượt quét.");
  const job = await res.json();
  if (job.status === "DISARMING")
    throw new Error(
      en
        ? "Server is still sanitizing this file. Please retry shortly."
        : "Máy chủ vẫn đang làm sạch. Hãy kiểm tra lại sau.",
    );
  if (job.has_sanitized && job.cdr_audit?.is_sanitized && !job.cdr_audit.quarantine_recommended) {
    return { ...job.cdr_audit, scan_id: job.scan_id };
  }
  return null;
}

function confirmsCDRAttempt(audit, attempt) {
  if (!audit) return false;
  const mode = audit.sanitization_mode ?? "full";
  if (mode !== attempt.mode && !(attempt.mode === "minimal_cut" && mode === "full_fallback")) return false;
  const previous = attempt.previousAudit;
  return (
    !previous ||
    mode !== (previous.sanitization_mode ?? "full") ||
    audit.sha256_after !== previous.sha256_after ||
    audit.disarm_latency_ms !== previous.disarm_latency_ms
  );
}

async function executeLiveCDR() {
  if (!hasStagedScanJob()) {
    showToast(t("cdr_btn_unready") + ".", "warning");
    return;
  }
  const scanId = appState.currentScanResult.scan_id;
  const cdrMode = selectedCDRMode();
  if (appState.disarmingScans.has(scanId)) return;
  if (!appState.unconfirmedCDR.has(scanId) && hasCompletedCDRMode(scanId, cdrMode)) return;
  const previousAudit = appState.currentCDRAudit;
  appState.disarmingScans.add(scanId);
  setCDRPending(true);
  try {
    let audit;
    const unconfirmed = appState.unconfirmedCDR.get(scanId);
    if (unconfirmed) {
      const savedAudit = await readCDRStatus(scanId);
      appState.unconfirmedCDR.delete(scanId);
      if (appState.currentScanResult?.scan_id !== scanId) return;
      if (savedAudit) {
        applyCDRAuditToUI(savedAudit);
        if (
          hasCompletedCDRMode(scanId, cdrMode) ||
          (unconfirmed.mode === cdrMode && confirmsCDRAttempt(savedAudit, unconfirmed))
        ) {
          audit = savedAudit;
        }
      } else if (appState.currentCDRAudit) {
        appState.currentCDRAudit = null;
        resetCDRAfterCard(appState.currentScanResult.file_name);
        setCDRPending(true);
        clearVisualDiff();
      }
    }
    if (!audit) {
      const attempt = { mode: cdrMode, previousAudit: appState.currentCDRAudit };
      const modeQuery = cdrMode === "full" && !attempt.previousAudit ? "" : `mode=${encodeURIComponent(cdrMode)}&`;
      try {
        const res = await fetch(`/api/disarm/${scanId}?${modeQuery}include_preview_images=false`, { method: "POST" });
        if (res.status === 404)
          throw new Error(
            isEn() ? "Scan session expired. Please re-upload the PDF." : "Lượt quét đã hết hạn. Hãy chọn lại tệp PDF.",
          );
        if (!res.ok && res.status < 500) {
          const err = await res.json().catch(() => ({}));
          throw new Error(
            _formatApiErrorVi(res.status, err.detail) || (isEn() ? `HTTP ${res.status}` : `Mã lỗi ${res.status}`),
          );
        }
        if (!res.ok) throw new TypeError(isEn() ? `HTTP ${res.status}` : `Mã lỗi ${res.status}`);
        audit = await res.json();
      } catch (err) {
        if (!(err instanceof TypeError || err instanceof SyntaxError)) throw err;
        appState.unconfirmedCDR.set(scanId, attempt);
        if (appState.currentScanResult?.scan_id !== scanId) return;
        const savedAudit = await readCDRStatus(scanId);
        if (confirmsCDRAttempt(savedAudit, attempt)) audit = savedAudit;
      }
    }
    if (appState.currentScanResult?.scan_id !== scanId) return;
    if (
      appState.currentCDRAudit &&
      audit?.scan_id === scanId &&
      (!audit.is_sanitized || audit.quarantine_recommended)
    ) {
      appState.currentCDRAudit = null;
      clearVisualDiff();
    }
    if (!audit?.is_sanitized || audit.quarantine_recommended || audit.scan_id !== scanId) {
      throw new Error(
        isEn() ? "Sanitized PDF output could not be verified." : "Chưa xác nhận được bản PDF đã làm sạch.",
      );
    }
    appState.unconfirmedCDR.delete(scanId);
    applyCDRAuditToUI(audit);
    const remCount = Array.isArray(audit.removed_triggers) ? audit.removed_triggers.length : 0;
    const cdrDoneMsg = isEn()
      ? remCount > 0
        ? `PDF sanitized: removed ${remCount} active trigger(s) and preserved ${audit.sanitized_pages} page(s).`
        : `PDF sanitized: 0 active triggers required removal, preserved ${audit.sanitized_pages} page(s).`
      : remCount > 0
        ? `Đã làm sạch tệp: gỡ ${remCount} khóa kích hoạt và giữ nguyên ${audit.sanitized_pages} trang.`
        : `Đã làm sạch tệp: không ghi nhận khóa kích hoạt cần gỡ, giữ nguyên ${audit.sanitized_pages} trang.`;
    showToast(cdrDoneMsg, "success");
    if (audit.ai_threat_explanation) renderAIExplainer(audit.ai_threat_explanation, false, appState.currentScanResult);
  } catch (err) {
    if (appState.currentScanResult?.scan_id === scanId) {
      if (!appState.currentCDRAudit) resetCDRAfterCard(appState.currentScanResult.file_name);
      showToast((isEn() ? "Could not sanitize PDF: " : "Không thể làm sạch tệp: ") + err.message, "error");
    }
  } finally {
    appState.disarmingScans.delete(scanId);
    if (appState.currentScanResult?.scan_id === scanId) {
      setCDRPending(false);
      if (previousAudit !== appState.currentCDRAudit) {
        appState.visualDiffCache.clear();
        if (appState.activeTab === "cdr") loadVisualDiff(appState.currentDiffPage);
      }
    }
    fetchScanHistory();
  }
}

function renderCDRDiffMatrix(audit) {
  const en = isEn();
  const body = document.getElementById("cdr-diff-table-body");
  if (!body) return;
  body.replaceChildren();
  const removedList = Array.isArray(audit.removed_triggers) ? audit.removed_triggers : [];
  const summary = document.getElementById("cdr-diff-summary");
  if (summary)
    summary.textContent = en ? `${removedList.length} item(s) removed` : `${removedList.length} mục đã gỡ bỏ`;
  const entries = audit.object_diff_matrix || [];
  const values = entries.map((item) => [
    translateCdrField(item.object_id),
    translateCdrField(item.object_type),
    translateCdrField(item.diagnosis),
    translateCdrField(item.cdr_action),
    translateCdrField(item.status),
    item.visual_impact ? translateCdrField(item.visual_impact) : en ? "Not separately measured" : "Chưa đo riêng",
  ]);
  values.push([
    en ? "Document Pages" : "Các trang tài liệu",
    en ? "Text, images & layout" : "Chữ viết, hình ảnh & bố cục",
    en
      ? `${audit.sanitized_pages}/${audit.original_pages} page(s)`
      : `${audit.sanitized_pages}/${audit.original_pages} trang`,
    audit.content_streams_preserved && audit.resources_preserved
      ? en
        ? "Preserved content streams & resources"
        : "Giữ nguyên luồng nội dung & tài nguyên"
      : en
        ? "Not fully verified"
        : "Chưa xác minh đầy đủ",
    en ? "Preserved" : "Đã giữ nguyên",
    audit.text_integrity_verified === true
      ? en
        ? "Extracted text 100% matched"
        : "Văn bản trích xuất khớp 100%"
      : en
        ? "Text not cross-checked"
        : "Chưa đối chiếu văn bản",
  ]);
  for (const cells of values) {
    const row = document.createElement("tr");
    cells.forEach((value, idx) => {
      const cell = document.createElement("td");
      cell.className = idx === cells.length - 1 ? "p-3 text-xs text-right" : "p-3 text-xs";
      cell.textContent = value ?? "--";
      row.appendChild(cell);
    });
    labelTableCells(body, row);
    body.appendChild(row);
  }
}

function downloadSanitizedPDF() {
  if (
    appState.currentCDRAudit?.is_sanitized &&
    appState.currentCDRAudit.scan_id === appState.currentScanResult?.scan_id
  ) {
    window.location.href = `/api/download/sanitized/${appState.currentCDRAudit.scan_id}`;
  }
}

function renderMailGatewayHistory(data) {
  if (!data) return;
  const en = isEn();
  appState.lastMailHistory = data;
  document.getElementById("mail-total").textContent = data.summary.total_emails;
  document.getElementById("mail-quarantined").textContent = data.summary.intercepted_threats;
  document.getElementById("mail-passed").textContent = data.summary.passed_clean;
  document.getElementById("mail-avg-latency").textContent = Number.isFinite(data.summary.avg_latency_ms)
    ? data.summary.avg_latency_ms.toFixed(1) + " ms"
    : "--";
  const body = document.getElementById("mail-stream-body");
  body.replaceChildren();
  for (const record of data.results || []) {
    const row = document.createElement("tr");
    row.className = "hover:bg-surface-container-low/50 transition";
    const outcome = mailOutcome(record);
    [
      record.msg_id,
      record.subject,
      mailSenderOrSource(record),
      record.attachment,
      outcome.label,
      Number.isFinite(record.latency_ms) ? `${record.latency_ms.toFixed(1)} ms` : "--",
    ].forEach((value, idx) => {
      const cell = document.createElement("td");
      cell.className = idx === 5 ? "p-3 text-xs text-right font-mono num" : "p-3 text-xs";
      cell.textContent = value;
      row.appendChild(cell);
    });
    const dlCell = document.createElement("td");
    dlCell.className = "p-3 text-right";
    if (record.eml_job_id && outcome.action !== "HELD_FOR_REVIEW") {
      dlCell.replaceChildren(
        dom(
          "a",
          {
            href: `/api/gateway/download/eml/${encodeURIComponent(record.eml_job_id)}`,
            class:
              "px-3 py-1 rounded-full text-[11px] font-bold bg-secondary/15 text-secondary hover:bg-secondary hover:text-white transition inline-flex items-center gap-1 neu-raised-control",
          },
          iconNode("download", "text-[13px]"),
          dom("span", {}, en ? "Download processed .eml" : "Tải .eml đã xử lý"),
        ),
      );
    } else {
      dlCell.textContent = "--";
    }
    row.appendChild(dlCell);
    labelTableCells(body, row);
    body.appendChild(row);
  }
  if (!data.results?.length) {
    const row = body.insertRow();
    const cell = row.insertCell();
    cell.colSpan = 7;
    cell.className = "p-5 text-center text-outline text-xs";
    cell.textContent = en
      ? `No emails inspected in this session yet. Click "${t("mail_upload_btn")}" or "${mailActiveJobLabel()}" above.`
      : `Chưa có email nào được kiểm tra trong phiên này. Hãy bấm nút "Tải tệp .eml / .pdf lên kiểm tra" hoặc "${MAIL_ACTIVE_JOB_LABEL}" ở góc trên.`;
  }
}

async function loadMailGatewayHistory() {
  const spinner = document.getElementById("mail-spinner");
  if (spinner) spinner.hidden = false;
  try {
    const response = await fetch("/api/gateway/history");
    if (!response.ok) throw new Error(isEn() ? `HTTP ${response.status}` : `Mã lỗi ${response.status}`);
    const data = await response.json();
    renderMailGatewayHistory(data);
  } catch (error) {
    showToast(
      (isEn() ? "Could not load email gateway history: " : "Không đọc được lịch sử kiểm tra email: ") + error.message,
      "error",
    );
  } finally {
    if (spinner) spinner.hidden = true;
  }
}

function renderSiemLogs(data) {
  if (!data) return;
  const en = isEn();
  appState.lastSiemData = data;
  document.getElementById("siem-total-events").textContent = data.stats.total_events;
  document.getElementById("siem-threats-flagged").textContent = data.stats.threats_flagged;
  document.getElementById("siem-files-disarmed").textContent = data.stats.files_disarmed;
  const avgLatEl = document.getElementById("siem-avg-lat");
  const hasAvgLat = Number.isFinite(data.stats.avg_latency_ms);
  avgLatEl.textContent = hasAvgLat ? data.stats.avg_latency_ms.toFixed(1) + " ms" : t("siem_avg_unmeasured");
  avgLatEl.classList.toggle("font-mono", hasAvgLat);

  const tbody = document.getElementById("siem-stream-body");
  tbody.replaceChildren();
  if (!data.logs || data.logs.length === 0) {
    tbody.replaceChildren(
      dom(
        "tr",
        {},
        dom(
          "td",
          { colspan: 7, class: "p-6 text-center text-outline text-xs" },
          en ? "No activity events recorded in this session yet." : "Chưa có hoạt động nào được ghi nhận.",
        ),
      ),
    );
    return;
  }

  data.logs.forEach((entry) => {
    const row = document.createElement("tr");
    row.className = "hover:bg-surface-container-low/50 transition";
    const detail = entry.details || {};
    const evLabel = translateSiemEventType(entry.event);
    const verLabel = translateSiemVerdict(detail.verdict);
    const rawOutcome = detail.action || detail.status || "";
    const outcomeLabel = entry.event === "EML_INSPECTION" ? mailOutcome(detail).label : translateSiemAction(rawOutcome);
    const cols = [
      entry.event_id || "--",
      (entry.timestamp || "").replace("T", " ").substring(0, 19),
      evLabel,
      detail.source === "generated_from_pdf"
        ? `${detail.file_name || detail.subject || "--"} · ${en ? "Generated from PDF" : "Tạo từ PDF"}`
        : detail.file_name || detail.subject || detail.scan_id || "--",
      verLabel,
      outcomeLabel,
      Number.isFinite(detail.latency_ms) ? detail.latency_ms.toFixed(1) + " ms" : "--",
    ];
    cols.forEach((value, idx) => {
      const cell = document.createElement("td");
      cell.className = idx === 6 ? "p-3 text-xs text-right font-mono num" : "p-3 text-xs";
      if (idx === 6 && Number.isFinite(detail.latency_ms)) cell.dataset.sortValue = detail.latency_ms;
      cell.textContent = value;
      row.appendChild(cell);
    });
    labelTableCells(tbody, row);
    tbody.appendChild(row);
  });
  resortActiveTable(tbody);
}

async function fetchSiemLogs() {
  try {
    const res = await fetch("/api/audit/logs");
    if (!res.ok) throw new Error(isEn() ? `HTTP ${res.status}` : `Mã lỗi ${res.status}`);
    const data = await res.json();
    renderSiemLogs(data);
  } catch (err) {
    console.error("Failed to fetch audit logs:", err);
  }
}

function exportForensicJSON() {
  const scanId = appState.currentScanResult?.scan_id;
  window.location.href = scanId ? `/api/report/export?scan_id=${encodeURIComponent(scanId)}` : "/api/report/export";
}

async function exportSiemJSON() {
  try {
    const res = await fetch("/api/audit/logs");
    if (!res.ok) throw new Error(isEn() ? `HTTP ${res.status}` : `Mã lỗi ${res.status}`);
    const data = await res.json();
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = isEn() ? `malpdf_audit_logs_${Date.now()}.json` : `nhat_ky_kiem_tra_${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  } catch (err) {
    showToast((isEn() ? "Could not download audit logs: " : "Không thể tải xuống nhật ký: ") + err.message, "error");
  }
}

function renderHealthTelemetry(data) {
  const en = isEn();
  const dot = document.getElementById("telemetry-dot");
  const status = document.getElementById("telemetry-status-label");
  const detail = document.getElementById("telemetry-latency");
  const footer = document.getElementById("footer-torch");
  const hint = document.getElementById("upload-max-mb-hint");
  if (!data || data.__error) {
    if (dot) dot.className = "w-2 h-2 rounded-full bg-error";
    if (status) {
      status.textContent = en ? "Server unreachable" : "Chưa xác minh được máy chủ";
      status.className = "text-error font-bold";
    }
    if (detail) detail.textContent = en ? "Status unknown" : "Trạng thái chưa rõ";
    if (footer) footer.textContent = en ? "Could not verify server status" : "Chưa xác minh được trạng thái máy chủ";
    return;
  }
  if (Number.isFinite(data.max_upload_bytes) && data.max_upload_bytes > 0) {
    appState.maxUploadBytes = data.max_upload_bytes;
    if (hint) {
      hint.textContent = en
        ? `Upload limit ${formatBytesVi(appState.maxUploadBytes)}`
        : `Giới hạn tải lên ${formatBytesVi(appState.maxUploadBytes)}`;
      hint.hidden = false;
    }
  }
  const ready = data.status === "healthy" && data.prediction_available === true;
  if (dot) dot.className = ready ? "w-2 h-2 rounded-full bg-tertiary" : "w-2 h-2 rounded-full bg-amber-500";
  if (status) {
    status.textContent = ready
      ? en
        ? "Ready to scan"
        : "Sẵn sàng kiểm tra"
      : en
        ? "Limited mode"
        : "Kiểm tra giới hạn";
    status.className = ready ? "text-tertiary font-bold" : "text-amber-700 font-bold";
  }
  const detailText = ready
    ? en
      ? "Online"
      : "Đang hoạt động"
    : data.prediction_available
      ? en
        ? "Missing analyzer component"
        : "Thiếu thành phần phân tích"
      : t("telemetry_unloaded");
  if (detail) detail.textContent = detailText;
  if (footer) footer.textContent = ready ? (en ? "System operational" : "Hệ thống hoạt động ổn định") : detailText;
}

async function loadHealthTelemetry() {
  try {
    const res = await fetch("/api/health");
    if (!res.ok) throw new Error(isEn() ? `HTTP ${res.status}` : `Mã lỗi ${res.status}`);
    const data = await res.json();
    appState.gzipScanUpload = data.gzip_scan_upload === true;
    appState.lastHealthData = data;
    renderHealthTelemetry(data);
  } catch (err) {
    appState.lastHealthData = { __error: true };
    renderHealthTelemetry(appState.lastHealthData);
    console.warn("Health check unavailable:", err);
  }
}

async function fetchScanHistory() {
  const request = ++appState.historyRequest;
  try {
    const res = await fetch("/api/scans", { cache: "no-store" });
    if (!res.ok) return;
    const jobs = await res.json();
    if (request === appState.historyRequest) renderVerticalQueue(jobs);
  } catch (err) {
    console.warn("Failed to fetch scan history:", err);
  }
}

async function loadScanJob(scanId) {
  if (hasActivePipelineTasks()) appState.pipelineUserSelectedDuringWave = true;
  const scanToken = ++appState.activeScanToken;
  try {
    const res = await fetch(`/api/scans/${scanId}?include_preview_images=false`, { cache: "no-store" });
    if (!res.ok) throw new Error(isEn() ? "Scan result not found" : "Không tìm thấy kết quả này");
    const job = await res.json();
    if (scanToken !== appState.activeScanToken || !job.scan_result) return;
    const audit = job.has_sanitized && job.cdr_audit ? { ...job.cdr_audit, scan_id: job.scan_id } : null;
    renderScanResult({ ...job.scan_result, scan_id: job.scan_id }, audit);
  } catch (err) {
    if (scanToken === appState.activeScanToken)
      showToast(
        (isEn() ? "Could not reopen scan result: " : "Không thể mở lại kết quả kiểm tra: ") + err.message,
        "error",
      );
  }
}

function clearVisualDiff() {
  appState.previewRequest?.abort();
  appState.previewRequest = null;
  appState.visualDiffCache.clear();
  appState.totalDiffPages = 1;
  appState.currentDiffPage = 0;
  appState.lastVisualDiffErrorPage = null;
  syncVisualDiffLocale();
  for (const id of ["diff-orig-img", "diff-clean-img", "diff-split-orig-img", "diff-split-clean-img"]) {
    document.getElementById(id).removeAttribute("src");
  }
  for (const id of ["diff-orig-img", "diff-clean-img", "diff-status", "diff-retry"]) {
    document.getElementById(id).classList.add("hidden");
  }
  for (const id of ["diff-orig-placeholder", "diff-clean-placeholder", "diff-split-placeholder"]) {
    document.getElementById(id).classList.remove("hidden");
  }
}

async function loadVisualDiff(page = 0) {
  const scanId = appState.currentScanResult?.scan_id;
  if (!scanId) return;
  appState.previewRequest?.abort();
  const controller = new AbortController();
  appState.previewRequest = controller;
  appState.currentDiffPage = page;
  appState.lastVisualDiffErrorPage = null;
  const cleanVersion = appState.currentCDRAudit?.sha256_after;
  const cacheKey = `${scanId}:${page}:${cleanVersion || "original"}`;
  const status = document.getElementById("diff-status");
  const retry = document.getElementById("diff-retry");
  status.classList.add("hidden");
  retry.classList.add("hidden");
  try {
    let diff = appState.visualDiffCache.get(cacheKey);
    if (!diff) {
      const res = await fetch(`/api/diff/render/${scanId}?page=${page}`, {
        signal: controller.signal,
        cache: "no-store",
      });
      if (!res.ok) throw new Error(isEn() ? `HTTP ${res.status}` : `Mã lỗi ${res.status}`);
      diff = await res.json();
      if (controller.signal.aborted) return;
      if (diff.scan_id !== scanId || !diff.original_render_uri || (cleanVersion && !diff.sanitized_render_uri)) {
        throw new Error(isEn() ? "Preview not ready" : "Preview chưa sẵn sàng");
      }
      const imageChars = diff.original_render_uri.length + (diff.sanitized_render_uri?.length || 0);
      if (imageChars <= 2_000_000) {
        if (appState.visualDiffCache.size >= 4)
          appState.visualDiffCache.delete(appState.visualDiffCache.keys().next().value);
        appState.visualDiffCache.set(cacheKey, diff);
      }
    }
    appState.totalDiffPages = Math.max(1, Number(diff.total_pages || 1));
    appState.currentDiffPage = Math.max(0, Math.min(appState.totalDiffPages - 1, Number(diff.page || 0)));

    const origImg = document.getElementById("diff-orig-img");
    const cleanImg = document.getElementById("diff-clean-img");
    const origPl = document.getElementById("diff-orig-placeholder");
    const cleanPl = document.getElementById("diff-clean-placeholder");
    syncVisualDiffLocale();

    const splitOrig = document.getElementById("diff-split-orig-img");
    const splitClean = document.getElementById("diff-split-clean-img");
    const splitPl = document.getElementById("diff-split-placeholder");

    if (diff.original_render_uri) {
      if (origImg) {
        origImg.src = diff.original_render_uri;
        origImg.classList.remove("hidden");
      }
      if (origPl) origPl.classList.add("hidden");
      if (splitOrig) splitOrig.src = diff.original_render_uri;
    }
    if (diff.sanitized_render_uri) {
      if (cleanImg) {
        cleanImg.src = diff.sanitized_render_uri;
        cleanImg.classList.remove("hidden");
      }
      if (cleanPl) cleanPl.classList.add("hidden");
      if (splitClean) splitClean.src = diff.sanitized_render_uri;
      if (splitPl) splitPl.classList.add("hidden");
      updateSplitSliderPosition(appState.diffSplitPercent);
    } else {
      if (cleanImg) cleanImg.classList.add("hidden");
      if (cleanPl) cleanPl.classList.remove("hidden");
      if (splitClean) splitClean.removeAttribute("src");
      if (splitPl) splitPl.classList.remove("hidden");
    }
  } catch (_err) {
    if (controller.signal.aborted) return;
    appState.lastVisualDiffErrorPage = page;
    status.classList.remove("hidden");
    syncVisualDiffLocale();
    retry.classList.remove("hidden");
  }
}

function changeDiffPage(delta) {
  loadVisualDiff(Math.max(0, Math.min(appState.totalDiffPages - 1, appState.currentDiffPage + delta)));
}
async function handleEMLUpload(file) {
  if (!file) return;
  const formData = new FormData();
  formData.append("file", file);
  try {
    const res = await fetch("/api/gateway/inspect-eml", { method: "POST", body: formData });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(
        _formatApiErrorVi(res.status, err.detail) || (isEn() ? `HTTP ${res.status}` : `Mã lỗi ${res.status}`),
      );
    }
    const data = await res.json();
    appState.lastMailInspection = data;
    renderEMLInspectionResult(data);
    const outcome = mailOutcome(data);
    showToast(`${outcome.label} · ${data.subject || file.name}`, outcome.tone);
    loadMailGatewayHistory();
  } catch (err) {
    showToast((isEn() ? "Could not inspect email file: " : "Không thể kiểm tra tệp email: ") + err.message, "error");
  } finally {
    const f2 = document.getElementById("mail-tab-file-input");
    if (f2) f2.value = "";
  }
}

async function inspectActiveJobViaMailGateway() {
  if (!hasStagedScanJob()) {
    showToast(t("mail_active_unready") + ".", "warning");
    return;
  }
  const scanId = appState.currentScanResult.scan_id;
  const icon = document.getElementById("mail-active-job-icon");
  const text = document.getElementById("mail-active-job-text");
  const btn = document.getElementById("btn-inspect-active-job-mail");
  if (icon) {
    setIcon(icon, "progress_activity");
    icon.classList.add("animate-spin");
  }
  if (text)
    text.textContent = isEn() ? "Packaging & inspecting via Mail Gateway..." : "Đang đóng gói & quét qua Cổng Email...";
  if (btn) {
    btn.disabled = true;
    btn.setAttribute("aria-busy", "true");
    btn.classList.remove("is-unready");
    btn.removeAttribute("aria-disabled");
  }
  try {
    const url = `/api/gateway/inspect-job/${scanId}`;
    const res = await fetch(url, { method: "POST" });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(_formatApiErrorVi(res.status, err.detail) || t("mail_active_unready"));
    }
    const data = await res.json();
    appState.lastMailInspection = data;
    renderEMLInspectionResult(data);
    await loadMailGatewayHistory();
    const outcome = mailOutcome(data);
    showToast(outcome.label, outcome.tone);
  } catch (err) {
    showToast(
      (isEn() ? "Mail Gateway inspection failed: " : "Không thể kiểm tra qua Email: ") + err.message,
      "warning",
    );
  } finally {
    if (icon) {
      setIcon(icon, "forward_to_inbox");
      icon.classList.remove("animate-spin");
    }
    if (text) text.textContent = mailActiveJobLabel();
    if (btn) {
      btn.disabled = false;
      btn.removeAttribute("aria-busy");
    }
    syncWorkbenchState();
  }
}

function switchSiemSubTab(sub) {
  const btnFeed = document.getElementById("subtab-siem-feed");
  const btnVault = document.getElementById("subtab-siem-vault");
  updateTabs(document.getElementById("siem-tablist"), sub);
  if (sub === "vault") {
    btnFeed.className =
      "px-3.5 py-1.5 rounded-md text-xs font-bold text-on-surface-variant hover:text-on-surface transition";
    btnVault.className = "px-3.5 py-1.5 rounded-md text-xs font-bold bg-error text-white shadow-xs transition";
    fetchQuarantineVault();
  } else {
    btnFeed.className =
      "px-3.5 py-1.5 rounded-md text-xs font-bold bg-white text-primary-container shadow-xs border border-slate-200 transition";
    btnVault.className =
      "px-3.5 py-1.5 rounded-md text-xs font-bold text-on-surface-variant hover:text-on-surface transition";
    fetchSiemLogs();
  }
}

function renderQuarantineVault(list) {
  const en = isEn();
  appState.lastQuarantineList = Array.isArray(list) ? list : [];
  const tbody = document.getElementById("quarantine-stream-body");
  if (!tbody) return;
  tbody.replaceChildren();
  if (!list || list.length === 0) {
    tbody.replaceChildren(
      dom(
        "tr",
        {},
        dom(
          "td",
          { colspan: 5, class: "p-6 text-center text-outline text-xs" },
          en
            ? "No suspicious original files are currently quarantined."
            : "Hiện chưa có tệp đáng ngờ nào trong khu cách ly.",
        ),
      ),
    );
    return;
  }
  list.forEach((q) => {
    const tr = document.createElement("tr");
    tr.className = "hover:bg-red-50/70 transition";
    tr.replaceChildren(
      dom("td", { class: "p-3 font-semibold text-on-surface" }, q.file_name),
      dom("td", { class: "p-3 text-error font-mono font-bold" }, `${q.sha256_prefix ?? ""}…`),
      dom(
        "td",
        { class: "p-3 text-right text-on-surface-variant font-mono num", dataset: { sortValue: q.size_bytes || 0 } },
        formatBytesVi(q.size_bytes || 0),
      ),
      dom("td", { class: "p-3 text-outline text-xs num" }, (q.quarantined_at || "").replace("T", " ").slice(0, 19)),
      dom(
        "td",
        { class: "p-3 text-right" },
        dom(
          "a",
          {
            href: `/api/quarantine/download/${encodeURIComponent(q.stored_name)}`,
            class:
              "px-3 py-1 rounded-md text-xs font-bold bg-red-50 text-error border border-red-200 hover:bg-error hover:text-white transition inline-flex items-center gap-1 neu-raised-control",
          },
          iconNode("download", "text-[14px]"),
          dom("span", {}, en ? "Download original (unsanitized)" : "Tải bản gốc (chưa làm sạch)"),
        ),
      ),
    );
    labelTableCells(tbody, tr);
    tbody.appendChild(tr);
  });
  resortActiveTable(tbody);
}

async function fetchQuarantineVault() {
  try {
    const res = await fetch("/api/quarantine/list");
    const list = await res.json();
    renderQuarantineVault(list);
  } catch (err) {
    console.warn("Failed to fetch quarantine vault:", err);
  }
}

let graphModule;
let graphImport;
let tabTransition;
let tabRequest = 0;

function loadGraphModule() {
  graphImport ??= import("./dashboard-graph.js")
    .then((module) => {
      module.wireGraphControls();
      graphModule = module;
      return module;
    })
    .catch((error) => {
      graphImport = undefined;
      throw error;
    });
  return graphImport;
}

async function showCurrentGraph() {
  try {
    const graph = await loadGraphModule();
    if (appState.activeTab === "graph") await graph.showCurrentGraph();
  } catch {
    appState.graphLoadState = "module_error";
    document.getElementById("graph-load-status").textContent = isEn()
      ? "Could not load graph view. Click the Structure Graph tab again to retry."
      : "Không tải được sơ đồ. Bấm lại tab Sơ đồ cấu trúc để thử lại.";
  }
}

async function inspectAndAblateNode(nodeId) {
  await switchTab("graph");
  if (appState.activeTab === "graph") await graphModule?.inspectAndAblateNode(nodeId);
}

async function switchTab(tab, { updateUrl = true, transition = true, fromTabButton = false } = {}) {
  const tabs = document.getElementById("primary-tablist");
  const button = document.getElementById("tab-" + tab);
  if (!tabs.contains(button)) return;
  const previous = appState.activeTab;
  const previousPanel = document.getElementById("view-" + previous);
  const request = ++tabRequest;
  tabTransition?.skipTransition();
  const apply = () => {
    if (request !== tabRequest) return;
    const restoreFocus = !fromTabButton && previous !== tab && previousPanel.contains(document.activeElement);
    if (previous === "graph" && tab !== "graph") {
      graphModule?._stopGraphCanvasAnimation();
      graphModule?.toggleGraphControlsPopover(false);
    }
    appState.activeTab = tab;
    if (tab !== "cdr") appState.previewRequest?.abort();
    updateTabs(tabs, tab);
    for (const item of tabs.querySelectorAll('[role="tab"]')) {
      item.classList.toggle("nav-tab-active", item === button);
      if (item === button) item.setAttribute("aria-current", "true");
      else item.removeAttribute("aria-current");
    }
    if (typeof button.scrollIntoView === "function") {
      button.scrollIntoView({ block: "nearest", inline: "nearest" });
    }
    if (updateUrl) {
      const url = new URL(location.href);
      if (tab === "scan") url.searchParams.delete("tab");
      else url.searchParams.set("tab", tab);
      history.replaceState(history.state, "", url);
    }
    if (restoreFocus) button.focus({ preventScroll: true });
  };
  if (previous !== tab && transition && document.startViewTransition && !prefersReducedMotion()) {
    const prevIdx = PRIMARY_TAB_ORDER.indexOf(previous);
    const nextIdx = PRIMARY_TAB_ORDER.indexOf(tab);
    if (prevIdx >= 0 && nextIdx >= 0 && prevIdx !== nextIdx) {
      document.documentElement.dataset.vtDir = nextIdx > prevIdx ? "forward" : "backward";
    } else {
      delete document.documentElement.dataset.vtDir;
    }
    const viewTransition = document.startViewTransition(apply);
    tabTransition = viewTransition;
    const clearVtDir = () => {
      if (tabTransition === undefined || tabTransition === viewTransition) {
        delete document.documentElement.dataset.vtDir;
      }
    };
    viewTransition.finished?.then(clearVtDir, clearVtDir);
    await viewTransition.updateCallbackDone;
    if (tabTransition === viewTransition) tabTransition = undefined;
    if (!viewTransition.finished) delete document.documentElement.dataset.vtDir;
  } else {
    delete document.documentElement.dataset.vtDir;
    apply();
  }
  if (request !== tabRequest) return;
  if (tab === "graph") await showCurrentGraph();
  if (tab === "cdr") loadVisualDiff(appState.currentDiffPage || 0);
  if (tab === "mail") loadMailGatewayHistory();
  if (tab === "siem") {
    const selected = document.querySelector('#siem-tablist [aria-selected="true"]').dataset.tab;
    if (selected === "vault") fetchQuarantineVault();
    else fetchSiemLogs();
  }
  if (tab === "integrations") loadIntegrationsHub();
}

function switchEvidenceTab(tab) {
  const tablist = document.getElementById("evidence-tablist");
  updateTabs(tablist, tab, true);
  for (const button of tablist.querySelectorAll('[role="tab"]')) {
    button.className =
      button.dataset.tab === tab
        ? "px-3.5 py-1 rounded-md bg-white text-primary-container shadow-xs border border-slate-200 transition flex items-center gap-1.5 whitespace-nowrap"
        : "px-3.5 py-1 rounded-md text-on-surface-variant hover:text-on-surface transition flex items-center gap-1.5 whitespace-nowrap";
  }
}

function wireTablist(tablistEl, onSelect, { activateOnFocus }) {
  const buttons = Array.from(tablistEl.querySelectorAll('[role="tab"]'));
  const tabFromEvent = (event) => event.target.closest('[role="tab"]');
  const select = (button) => {
    if (button && buttons.includes(button)) onSelect(button.dataset.tab);
  };
  tablistEl.addEventListener("click", (event) => {
    const button = tabFromEvent(event);
    if (!activateOnFocus || button?.getAttribute("aria-selected") !== "true") select(button);
  });
  if (activateOnFocus)
    tablistEl.addEventListener("focusin", (event) => {
      const button = tabFromEvent(event);
      if (button?.getAttribute("aria-selected") === "false") select(button);
    });
  tablistEl.addEventListener("keydown", (event) => {
    const current = tabFromEvent(event);
    const index = buttons.indexOf(current);
    if (index < 0) return;
    const positions = {
      ArrowLeft: (index + buttons.length - 1) % buttons.length,
      ArrowRight: (index + 1) % buttons.length,
      Home: 0,
      End: buttons.length - 1,
    };
    if (!Object.hasOwn(positions, event.key)) return;
    event.preventDefault();
    const next = buttons[positions[event.key]];
    for (const button of buttons) button.tabIndex = button === next ? 0 : -1;
    next.focus();
  });
}

function labelTableCells(tbody, row) {
  const headers = tbody.closest("table").tHead.rows[0].cells;
  row.setAttribute("role", "row");
  for (const cell of row.cells) {
    cell.setAttribute("role", "cell");
    const header = headers[cell.cellIndex];
    cell.dataset.label = header.dataset.colLabel || header.textContent.trim();
  }
}

const tableCollator = new Intl.Collator("vi", { numeric: true, sensitivity: "base" });
const tableCollatorEn = new Intl.Collator("en", { numeric: true, sensitivity: "base" });

function numericSortValue(cell) {
  if (cell.dataset.sortValue !== undefined) return Number(cell.dataset.sortValue);
  const text = cell.textContent.trim();
  const value = Number.parseFloat(text.replace(/[^\d.-]/g, ""));
  const unit = text.slice(-2).toUpperCase();
  return value * (unit === "MB" ? 1024 ** 2 : unit === "KB" ? 1024 : 1);
}

function sortTableRows(tbody, th, direction) {
  const rows = Array.from(tbody.rows).filter((row) => row.cells.length > 1);
  if (rows.length <= 1) return;
  const columnIndex = th.cellIndex;
  const numeric = th.dataset.type === "number";
  const order = direction === "ascending" ? 1 : -1;
  const collator = appState.lang === "en" ? tableCollatorEn : tableCollator;
  const entries = rows.map((row) => {
    const cell = row.cells[columnIndex];
    return { row, value: numeric ? numericSortValue(cell) : cell.textContent.trim() };
  });
  entries.sort((a, b) => {
    if (!numeric) return order * collator.compare(a.value, b.value);
    if (!Number.isFinite(a.value)) return Number.isFinite(b.value) ? 1 : 0;
    if (!Number.isFinite(b.value)) return -1;
    return order * (a.value - b.value);
  });
  const insertRow =
    typeof tbody.moveBefore === "function" ? (row) => tbody.moveBefore(row, null) : (row) => tbody.appendChild(row);
  for (const { row } of entries) insertRow(row);
}

function sortTableByHeader(table, th) {
  const nextDir = th.getAttribute("aria-sort") === "ascending" ? "descending" : "ascending";
  for (const header of table.tHead.querySelectorAll("th[aria-sort]")) {
    header.removeAttribute("aria-sort");
    if (header !== th) setIcon(header.querySelector(".sort-indicator"), "swap_vert");
  }
  th.setAttribute("aria-sort", nextDir);
  setIcon(th.querySelector(".sort-indicator"), nextDir === "ascending" ? "arrow_upward" : "arrow_downward");
  sortTableRows(table.tBodies[0], th, nextDir);
  const en = appState.lang === "en";
  const direction = nextDir === "ascending" ? (en ? "ascending" : "tăng dần") : en ? "descending" : "giảm dần";
  document.getElementById("table-sort-status").textContent = en
    ? `Sorted table by ${th.dataset.colLabel} (${direction})`
    : `Đã sắp xếp bảng theo ${th.dataset.colLabel} (${direction})`;
}

function resortActiveTable(tbody) {
  const header = tbody.closest("table").tHead.querySelector("th[aria-sort]");
  if (header) sortTableRows(tbody, header, header.getAttribute("aria-sort"));
}

function wireSortableTables() {
  const hasInvokerCommands = "commandForElement" in HTMLButtonElement.prototype;
  for (const table of document.querySelectorAll("table[id]")) {
    const buttons = table.tHead?.querySelectorAll('button[command="--sort"]');
    if (!buttons?.length) continue;
    table.addEventListener("command", (event) => {
      if (event.command !== "--sort") return;
      const header = event.source?.closest("th");
      if (header?.closest("thead") === table.tHead) sortTableByHeader(table, header);
    });
    if (!hasInvokerCommands) {
      for (const button of buttons)
        button.addEventListener("click", () => sortTableByHeader(table, button.closest("th")));
    }
  }
}

function wireDeferredVisibilityObservers() {
  const sections = document.querySelectorAll(".deferred-below-fold");
  if (!sections.length) return;
  const supportsNativeVisibility =
    "contentVisibility" in document.documentElement.style &&
    ("oncontentvisibilityautostatechange" in sections[0] || "ContentVisibilityAutoStateChangeEvent" in window);
  if (supportsNativeVisibility) {
    for (const section of sections) {
      section.addEventListener("contentvisibilityautostatechange", (event) => {
        section.dataset.cvSkipped = String(Boolean(event.skipped));
      });
    }
  } else if ("IntersectionObserver" in window) {
    const observer = new IntersectionObserver((entries) => {
      for (const entry of entries) entry.target.dataset.cvSkipped = String(!entry.isIntersecting);
    });
    for (const section of sections) observer.observe(section);
  }
}

function wireScrollFades() {
  if (CSS.supports("animation-timeline", "scroll()") || !("IntersectionObserver" in window)) return;
  for (const scroller of document.querySelectorAll(".scroller-fade")) {
    const start = dom("span", { class: "scroll-sentinel", "aria-hidden": "true" });
    const end = start.cloneNode();
    scroller.prepend(start);
    scroller.append(end);
    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          scroller.classList.toggle(entry.target === start ? "more-start" : "more-end", entry.intersectionRatio < 1);
        }
      },
      { root: scroller, threshold: 1 },
    );
    observer.observe(start);
    observer.observe(end);
  }
}

function wireDashboardEvents() {
  const byId = (id) => document.getElementById(id);
  wireTablist(byId("primary-tablist"), (tab) => switchTab(tab, { fromTabButton: true }), { activateOnFocus: false });
  wireTablist(byId("evidence-tablist"), switchEvidenceTab, { activateOnFocus: true });
  switchEvidenceTab("components");
  wireTablist(byId("ai-tablist"), switchAITab, { activateOnFocus: true });
  wireTablist(byId("siem-tablist"), switchSiemSubTab, { activateOnFocus: true });
  for (const tab of ["components", "timeline"]) {
    byId("ev-view-" + tab).addEventListener("beforematch", () => switchEvidenceTab(tab));
  }
  wireAIChatEvents();
  wireIntegrationsHub({ wireTablist });
  wireScrollFades();
  wireSortableTables();
  wireDeferredVisibilityObservers();
  systemDarkScheme.addEventListener("change", updateThemeToggle);

  const dropzone = byId("dropzone");
  const input = byId("file-input");
  const selectPdf = () => {
    input.click();
  };
  byId("btn-select-pdf").addEventListener("click", selectPdf);
  byId("btn-queue-more-pdf")?.addEventListener("click", (event) => {
    event.stopPropagation();
    selectPdf();
  });
  dropzone.addEventListener("click", (event) => {
    if (!event.target.closest("button, input")) selectPdf();
  });
  input.addEventListener("change", () => handleFileList(input.files));
  byId("cdr-file-input").addEventListener("change", (event) => handleCDRFileUpload(event.target.files[0]));
  byId("cdr-mode-select").addEventListener("change", () => setCDRPending(false));
  byId("mail-tab-file-input").addEventListener("change", (event) => handleEMLUpload(event.target.files[0]));
  for (const name of ["dragenter", "dragover", "dragleave", "drop"]) {
    dropzone.addEventListener(name, (event) => {
      event.preventDefault();
      event.stopPropagation();
      if (name === "drop") handleFileList(event.dataTransfer?.files);
      const entering = name === "dragenter" || name === "dragover";
      dropzone.classList.toggle("dropzone-dragover", entering);
    });
  }

  const actions = {
    "btn-lang-toggle": toggleLanguage,
    "btn-theme-toggle": toggleColorScheme,
    "btn-cancel-scan": cancelActiveScan,
    "btn-quick-disarm": quickSwitchAndDisarm,
    "btn-export-forensics": exportForensicJSON,
    "btn-toggle-analyzers": toggleAnalyzerGrid,
    "btn-select-cdr": () => byId("cdr-file-input").click(),
    "btn-execute-disarm": executeLiveCDR,
    "btn-download-sanitized": downloadSanitizedPDF,
    "diff-mode-side": () => setDiffViewMode("side"),
    "diff-mode-slider": () => setDiffViewMode("slider"),
    "btn-diff-prev": () => changeDiffPage(-1),
    "btn-diff-next": () => changeDiffPage(1),
    "diff-retry": () => loadVisualDiff(appState.currentDiffPage),
    "btn-select-mail": () => byId("mail-tab-file-input").click(),
    "btn-inspect-active-job-mail": inspectActiveJobViaMailGateway,
    "btn-refresh-mail": loadMailGatewayHistory,
    "btn-refresh-siem": () => {
      fetchSiemLogs();
      fetchQuarantineVault();
    },
    "btn-export-siem": exportSiemJSON,
  };
  for (const [id, listener] of Object.entries(actions)) byId(id).addEventListener("click", listener);
  document.addEventListener("click", (event) => {
    const button = event.target.closest("button");
    if (!button) return;
    const { switchTab: tab, copyTarget, scanJob, deleteScan, cancelTask, graphNode } = button.dataset;
    if (tab || graphNode) button.focus({ preventScroll: true });
    if (tab) switchTab(tab);
    if (copyTarget) copyText(copyTarget, button);
    if (scanJob) loadScanJob(scanJob);
    if (deleteScan) deleteScanJob(event, deleteScan);
    if (cancelTask) cancelPipelineTask(event, cancelTask);
    if (graphNode) inspectAndAblateNode(graphNode);
  });
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) graphModule?._stopGraphCanvasAnimation();
    else if (appState.activeTab === "graph") graphModule?._startGraphCanvasAnimation();
  });
  const graphPopover = byId("graph-controls-popover");
  const graphToggle = byId("btn-graph-controls-toggle");
  if (graphPopover) {
    graphPopover.addEventListener("toggle", (event) => syncGraphPopover(event.newState === "open"));
  }
  byId("btn-graph-controls-close")?.addEventListener("click", () =>
    requestAnimationFrame(() => {
      if (appState.activeTab === "graph") graphToggle?.focus({ preventScroll: true });
    }),
  );
}

function initDashboard() {
  initTrustedTypes();
  syncThemeMetaFromStorage();
  defineMorphIcon();
  registerMorphIconsRuntime({ createMorph, iconPaths: MORPH_ICON_PATHS });
  hydrateInitialMorphIcons();
  wireDashboardEvents();
  initSplitSliderEvents();
  syncLangFromStorage();
  const params = new URL(location.href).searchParams;
  setDiffViewMode(params.get("diff") === "slider" ? "slider" : "side", false);
  switchTab(params.get("tab") || "scan", { updateUrl: false, transition: false });
  syncWorkbenchState({ scanning: false });
  loadHealthTelemetry();
  fetchScanHistory();
  initAmbientCyberCanvas();
}

window.__malpdfDebug = { switchTab, inspectAndAblateNode, applyLanguage, toggleLanguage };
initDashboard();
