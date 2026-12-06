import {
  appState,
  consumeCloudStream,
  dom,
  loadOptionalScript,
  scanAssessment,
  setIcon,
  showToast,
  updateTabs,
} from "./dashboard-core.js";
import { isEn, normalizeLang, t } from "./dashboard-i18n.js";

export const CLIENT_LLM_SYSTEM_PROMPT =
  "Bạn là trợ lý giải thích báo cáo kiểm tra PDF của hệ thống MalPDF DeepDetection. " +
  "Trả lời trực tiếp, ngắn gọn bằng tiếng Việt, chỉ dựa trên dữ liệu phân tích đã cung cấp; " +
  "không suy đoán vượt quá bằng chứng và không tự ý kết luận tệp hoàn toàn an toàn.";

export const CLIENT_LLM_SYSTEM_PROMPT_EN =
  "You are the PDF threat analysis assistant for MalPDF DeepDetection. " +
  "Answer concisely and directly in English, grounded strictly in the provided scan evidence JSON; " +
  "do not speculate beyond observed facts and never guarantee absolute safety.";

export function isCloudModel(modelId) {
  return modelId === "cloud-ai" || modelId === "cnb/minimax-m3.1-flash";
}

export const clientAIState = {
  checked: false,
  hardwareSupported: false,
  hardwareReason: "",
  detectedRamGb: null,
  adapterInfo: null,
  selectedModel: "cloud-ai",
  loadedModel: null,
  engine: null,
  engineReady: false,
  isInitializing: false,
  preferNewModel: true,
  lastFallbackReason: "",
};

export async function checkSystemRequirements() {
  const en = isEn();
  if (!navigator.gpu) {
    clientAIState.hardwareReason = en
      ? "This browser does not support or enable WebGPU."
      : "Trình duyệt hiện tại chưa bật hoặc không hỗ trợ WebGPU.";
    return false;
  }
  const rawRam = navigator.deviceMemory;
  clientAIState.detectedRamGb = rawRam || null;
  if (typeof rawRam === "number" && rawRam < 4) {
    clientAIState.hardwareReason = en
      ? `Reported device memory (${rawRam} GB) is below the 4 GB requirement for local models.`
      : `RAM thiết bị báo cáo (${rawRam} GB) chưa đủ để nạp mô hình trên máy.`;
    return false;
  }
  try {
    const adapter =
      (await navigator.gpu.requestAdapter({ powerPreference: "high-performance" })) ||
      (await navigator.gpu.requestAdapter());
    if (!adapter) {
      clientAIState.hardwareReason = en
        ? "No WebGPU-compatible GPU adapter was detected in this browser."
        : "Không tìm thấy GPU tương thích WebGPU trên trình duyệt.";
      return false;
    }
    const maxBinding = adapter.limits?.maxStorageBufferBindingSize || 0;
    if (maxBinding > 0 && maxBinding < 128 * 1024 * 1024) {
      clientAIState.hardwareReason = en
        ? `Max GPU storage buffer (${Math.round(maxBinding / (1024 * 1024))} MB) is insufficient for local inference.`
        : `Bộ nhớ đệm GPU tối đa (${Math.round(maxBinding / (1024 * 1024))} MB) chưa đủ để nạp mô hình trên máy.`;
      return false;
    }
    clientAIState.adapterInfo = adapter.info || null;
    const gpuDesc =
      (adapter.info && (adapter.info.description || adapter.info.vendor || adapter.info.architecture)) ||
      "WebGPU Adapter";
    clientAIState.hardwareReason = en ? `WebGPU ready (${gpuDesc})` : `Đạt chuẩn WebGPU (${gpuDesc})`;
    return true;
  } catch (_e) {
    clientAIState.hardwareReason = en
      ? "Unable to initialize WebGPU hardware access in this browser."
      : "Không thể khởi tạo kết nối phần cứng WebGPU trên trình duyệt.";
    return false;
  }
}

export async function evaluateClientAIHardware() {
  const en = isEn();
  const badge = document.getElementById("ai-engine-mode-badge");
  const fallbackBanner = document.getElementById("ai-hardware-fallback-banner");
  const fallbackTitle = document.getElementById("ai-hardware-fallback-title");
  const fallbackReason = document.getElementById("ai-hardware-fallback-reason");
  const selectEl = document.getElementById("webllm-model-select");
  const initBtn = document.getElementById("btn-init-webllm");
  const initText = document.getElementById("btn-init-webllm-text");
  const initIcon = document.getElementById("btn-init-webllm-icon");
  const progressBox = document.getElementById("webllm-progress-box");

  if (selectEl) selectEl.disabled = false;

  if (isCloudModel(clientAIState.selectedModel)) {
    if (progressBox) progressBox.classList.add("hidden");
    if (badge) {
      badge.textContent = "Cloud AI";
      badge.className =
        "px-2 py-0.5 rounded-md text-[10px] font-bold bg-emerald-50 text-tertiary border border-emerald-200";
    }
    if (initIcon) {
      setIcon(initIcon, "cloud_done");
      initIcon.classList.remove("animate-spin");
    }
    if (initText) initText.textContent = "Cloud AI";
    if (initBtn) {
      initBtn.disabled = true;
      initBtn.className =
        "px-3 py-1 rounded-md text-[11px] font-bold bg-tertiary text-white shadow-xs transition hidden items-center gap-1 shrink-0";
    }
    if (fallbackBanner) fallbackBanner.classList.add("hidden");
    return true;
  }

  if (clientAIState.selectedModel === "deterministic-server") {
    if (progressBox) progressBox.classList.add("hidden");
    if (badge) {
      badge.textContent = en ? "Server Mode" : "Chế độ máy chủ";
      badge.className =
        "px-2 py-0.5 rounded-md text-[10px] font-bold bg-blue-50 text-primary-container border border-blue-200";
    }
    if (initIcon) {
      setIcon(initIcon, "verified_user");
      initIcon.classList.remove("animate-spin");
    }
    if (initText) initText.textContent = t("ai_btn_ready_local");
    if (initBtn) {
      initBtn.disabled = true;
      initBtn.className =
        "px-3 py-1 rounded-md text-[11px] font-bold bg-primary-container text-white shadow-xs transition hidden items-center gap-1 shrink-0";
    }
    if (fallbackBanner) fallbackBanner.classList.add("hidden");
    return true;
  }

  const supported = await checkSystemRequirements();
  clientAIState.checked = true;
  clientAIState.hardwareSupported = supported;

  if (!supported) {
    clientAIState.engineReady = false;
    clientAIState.lastFallbackReason = clientAIState.hardwareReason;
    if (badge) {
      badge.textContent = en ? "Server Mode" : "Chế độ máy chủ";
      badge.className =
        "px-2 py-0.5 rounded-md text-[10px] font-bold bg-amber-50 text-amber-800 border border-amber-200";
    }
    if (fallbackBanner) fallbackBanner.classList.remove("hidden");
    if (fallbackTitle) {
      fallbackTitle.textContent = en
        ? "WebGPU unavailable in this browser — Switched to server explainer"
        : "Trình duyệt chưa hỗ trợ WebGPU — Đã chuyển sang chế độ máy chủ";
    }
    if (fallbackReason) {
      fallbackReason.textContent = en
        ? `Local browser AI requires WebGPU and at least 4 GB RAM (${clientAIState.hardwareReason}). You can still use Cloud AI or the server dossier explainer.`
        : `Chạy AI trên trình duyệt cần WebGPU và tối thiểu 4 GB RAM (${clientAIState.hardwareReason}). Bạn vẫn có thể chọn Cloud AI hoặc dùng báo cáo trực tiếp từ máy chủ.`;
    }
    if (initBtn) {
      initBtn.disabled = true;
      initBtn.className =
        "px-3 py-1 rounded-md text-[11px] font-bold bg-slate-200 text-outline cursor-not-allowed flex items-center gap-1 shrink-0";
    }
    if (initIcon) {
      setIcon(initIcon, "lock");
      initIcon.classList.remove("animate-spin");
    }
    if (initText) initText.textContent = en ? "WebGPU unavailable" : "WebGPU chưa sẵn sàng";
    return false;
  }

  if (fallbackBanner && !clientAIState.lastFallbackReason) fallbackBanner.classList.add("hidden");
  if (initBtn) {
    initBtn.disabled = clientAIState.isInitializing;
    initBtn.className = clientAIState.engineReady
      ? "px-3 py-1 rounded-md text-[11px] font-bold bg-tertiary text-white shadow-xs transition flex items-center gap-1 active:scale-95 shrink-0"
      : "px-3 py-1 rounded-md text-[11px] font-bold bg-primary-container hover:bg-primary text-white shadow-xs transition flex items-center gap-1 active:scale-95 shrink-0";
  }
  const shortName = clientAIState.selectedModel?.includes("Llama") ? "Llama-3.2-1B" : "Qwen2.5-1.5B";
  if (clientAIState.engineReady) {
    if (badge) {
      badge.textContent = `Local AI (${shortName})`;
      badge.className =
        "px-2 py-0.5 rounded-md text-[10px] font-bold bg-emerald-50 text-tertiary border border-emerald-200";
    }
    if (initIcon) {
      setIcon(initIcon, "verified");
      initIcon.classList.remove("animate-spin");
    }
    if (initText) initText.textContent = `Local AI (${shortName})`;
  } else if (clientAIState.isInitializing) {
    if (badge) {
      badge.textContent = en ? `Loading Local AI (${shortName})...` : `Đang nạp Local AI (${shortName})...`;
      badge.className =
        "px-2 py-0.5 rounded-md text-[10px] font-bold bg-blue-50 text-primary-container border border-blue-200";
    }
    if (initIcon) {
      setIcon(initIcon, "progress_activity");
      initIcon.classList.add("animate-spin");
    }
    if (initText) initText.textContent = en ? "Loading..." : "Đang nạp...";
  } else {
    if (badge) {
      badge.textContent = en ? `Local AI (${shortName}) ready to load` : `Local AI (${shortName}) sẵn sàng nạp`;
      badge.className =
        "px-2 py-0.5 rounded-md text-[10px] font-bold bg-blue-50 text-primary-container border border-blue-200";
    }
    if (initIcon) {
      setIcon(initIcon, "bolt");
      initIcon.classList.remove("animate-spin");
    }
    if (initText) initText.textContent = t("ai_btn_init_local");
    if (clientAIState.preferNewModel && !clientAIState.isInitializing && !clientAIState.engineReady) {
      setTimeout(() => {
        if (!clientAIState.engineReady && !clientAIState.isInitializing && clientAIState.hardwareSupported) {
          initWebLLMEngine(true);
        }
      }, 350);
    }
  }
  return true;
}

export function handleWebLLMModelChange(modelId) {
  clientAIState.selectedModel = modelId;
  if (modelId.includes("MLC")) {
    if (clientAIState.loadedModel && clientAIState.loadedModel !== modelId) clientAIState.engineReady = false;
    evaluateClientAIHardware();
    if (clientAIState.hardwareSupported && !clientAIState.engineReady && !clientAIState.isInitializing)
      initWebLLMEngine(false);
  } else {
    evaluateClientAIHardware();
  }
}

export function buildCompactScanContextJSON(scanResult, cdrAudit) {
  const aiExp = scanResult?.ai_threat_explanation || {};
  if (aiExp.llm_compact_context) return JSON.stringify(aiExp.llm_compact_context);
  if (!scanResult)
    return JSON.stringify({ status: "NoScan", threat_type: "None", details: "No PDF document scanned yet." });
  const verdict = scanResult.verdict || "UNAVAILABLE";
  const prob = Number.isFinite(scanResult.malware_probability)
    ? Number((scanResult.malware_probability * 100).toFixed(2))
    : null;
  const dossier = scanResult.forensic_dossier || {};
  const taxonomy = scanResult.threat_taxonomy || dossier.threat_taxonomy || {};
  const triggers = (dossier.trigger_objects || [])
    .filter((t) => t.is_threat_trigger)
    .slice(0, 5)
    .map((t) => `${t.invoker || "/Unknown"} (${t.obj_ref_str || t.object_id || ""})`);
  const scripts = (dossier.threat_scripts || []).slice(0, 3).map((s) => ({
    script_id: s.script_id || "script",
    indicators: (s.dangerous_indicators || []).slice(0, 5),
    snippet_preview: String(s.deobfuscated_code || s.raw_code_snippet || s.snippet || "")
      .replace(/\s+/g, " ")
      .trim()
      .slice(0, 120),
  }));
  const detailsList = [];
  scripts.forEach((s) => {
    if (s.indicators.length > 0) detailsList.push(`Found suspicious ${s.indicators.join(", ")} inside ${s.script_id}`);
  });
  if (triggers.length > 0) detailsList.push(`Triggers: ${triggers.join(", ")}`);
  return JSON.stringify({
    status: verdict === "MALICIOUS" ? "Malicious" : verdict === "BENIGN" ? "Benign" : "Unavailable",
    verdict,
    malware_probability_pct: prob,
    raw_model_probability_pct: Number.isFinite(scanResult.raw_model_probability)
      ? Number((scanResult.raw_model_probability * 100).toFixed(2))
      : null,
    score_source: scanResult.score_source ?? null,
    threat_type: scripts.length > 0 ? "Embedded Javascript" : taxonomy.threat_label || "PDF Structure",
    threat_label: taxonomy.threat_label || "Generic",
    threat_title_vi: taxonomy.threat_title_vi || "",
    details: detailsList.join("; ").slice(0, 360) || "Standard PDF structural inspection.",
    file_name: scanResult.file_name || "document.pdf",
    pages_count: scanResult.pages_count ?? null,
    pdf_version: scanResult.pdf_version ?? null,
    file_size_kb: Number(((scanResult.file_size_bytes || 0) / 1024).toFixed(2)),
    attack_path: (dossier.attack_path_string || "").slice(0, 180),
    triggers,
    scripts,
    cdr_sanitization: cdrAudit?.is_sanitized
      ? {
          is_sanitized: true,
          removed_triggers: (cdrAudit.removed_triggers || []).slice(0, 6),
          pages_preserved: `${cdrAudit.sanitized_pages}/${cdrAudit.original_pages}`,
        }
      : null,
  });
}

export async function initWebLLMEngine(autoTriggered = false) {
  if (!String(clientAIState.selectedModel || "").includes("MLC")) return false;
  const supported = await evaluateClientAIHardware();
  if (!supported) return false;
  if (clientAIState.engineReady && clientAIState.engine && clientAIState.loadedModel === clientAIState.selectedModel)
    return true;
  if (clientAIState.isInitializing) return false;

  clientAIState.isInitializing = true;
  const progressBox = document.getElementById("webllm-progress-box");
  const progressBar = document.getElementById("webllm-progress-bar");
  const progressPct = document.getElementById("webllm-progress-pct");
  const progressText = document.getElementById("webllm-progress-text");
  const initBtn = document.getElementById("btn-init-webllm");
  const initText = document.getElementById("btn-init-webllm-text");
  const initIcon = document.getElementById("btn-init-webllm-icon");
  const fallbackBanner = document.getElementById("ai-hardware-fallback-banner");
  const fallbackTitle = document.getElementById("ai-hardware-fallback-title");
  const fallbackReason = document.getElementById("ai-hardware-fallback-reason");
  const isMlcSelected = () => String(clientAIState.selectedModel || "").includes("MLC");

  if (progressBox && isMlcSelected()) progressBox.classList.remove("hidden");
  if (initBtn) initBtn.disabled = true;
  if (initIcon) {
    setIcon(initIcon, "progress_activity");
    initIcon.classList.add("animate-spin");
  }
  if (initText) initText.textContent = isEn() ? "Loading model..." : "Đang nạp mô hình...";

  try {
    const webllm = await import("https://esm.run/@mlc-ai/web-llm@0.2.89");
    const targetModel = clientAIState.selectedModel || "Qwen2.5-1.5B-Instruct-q4f16_1-MLC";
    const shortLabel = targetModel.includes("Llama") ? "Llama-3.2-1B" : "Qwen2.5-1.5B";
    const engine = await webllm.CreateMLCEngine(targetModel, {
      initProgressCallback: (report) => {
        if (!isMlcSelected()) {
          if (progressBox) progressBox.classList.add("hidden");
          return;
        }
        const pct = Math.min(100, Math.max(0, Math.round((report.progress || 0) * 100)));
        if (progressBar) progressBar.style.width = `${pct}%`;
        if (progressPct) progressPct.textContent = `${pct}%`;
        if (progressText) {
          progressText.textContent =
            report.text || (isEn() ? `Loading ${shortLabel} into memory...` : `Đang tải ${shortLabel} vào bộ nhớ...`);
        }
      },
    });
    clientAIState.engine = engine;
    clientAIState.loadedModel = targetModel;
    clientAIState.engineReady = true;
    clientAIState.lastFallbackReason = "";
    if (isMlcSelected()) {
      if (progressBar) progressBar.style.width = "100%";
      if (progressPct) progressPct.textContent = "100%";
      if (progressText) {
        progressText.textContent = isEn() ? `Loaded ${shortLabel} into memory.` : `Đã nạp ${shortLabel} vào bộ nhớ.`;
      }
      if (fallbackBanner) fallbackBanner.classList.add("hidden");
      if (!autoTriggered) {
        showToast(isEn() ? `Local model ${shortLabel} is ready.` : `Đã nạp mô hình ${shortLabel} sẵn sàng.`, "success");
      }
    } else if (progressBox) {
      progressBox.classList.add("hidden");
    }
    return true;
  } catch (err) {
    clientAIState.engineReady = false;
    clientAIState.engine = null;
    clientAIState.lastFallbackReason = err?.message
      ? err.message
      : isEn()
        ? "Could not download model weights"
        : "Không thể tải trọng số mô hình";
    if (isMlcSelected()) {
      if (fallbackBanner) fallbackBanner.classList.remove("hidden");
      if (fallbackTitle) {
        fallbackTitle.textContent = isEn()
          ? "Could not initialize browser model — Switched to server explainer"
          : "Không thể khởi tạo mô hình trên trình duyệt — Đã chuyển sang chế độ máy chủ";
      }
      if (fallbackReason) {
        fallbackReason.textContent = isEn()
          ? `Model initialization failed (${clientAIState.lastFallbackReason}). Answers will use the grounded server dossier explainer.`
          : `Không thể nạp mô hình (${clientAIState.lastFallbackReason}). Hệ thống trả lời trực tiếp từ kết quả quét trên máy chủ.`;
      }
      const badge = document.getElementById("ai-engine-mode-badge");
      if (badge) {
        badge.textContent = isEn() ? "Server Mode" : "Chế độ máy chủ";
        badge.className =
          "px-2 py-0.5 rounded-md text-[10px] font-bold bg-amber-50 text-amber-800 border border-amber-200";
      }
    } else if (progressBox) {
      progressBox.classList.add("hidden");
    }
    return false;
  } finally {
    clientAIState.isInitializing = false;
    if (initIcon) initIcon.classList.remove("animate-spin");
    await evaluateClientAIHardware();
  }
}

export function switchAITab(tab) {
  const btnExplain = document.getElementById("ai-tab-explain");
  const btnChat = document.getElementById("ai-tab-chat");
  updateTabs(document.getElementById("ai-tablist"), tab);
  const activeClass =
    "px-3 py-1 rounded-md bg-white text-primary-container shadow-xs border border-slate-200 transition flex items-center gap-1";
  const inactiveClass =
    "px-3 py-1 rounded-md text-on-surface-variant hover:text-on-surface transition flex items-center gap-1";
  if (btnExplain) btnExplain.className = tab === "explain" ? activeClass : inactiveClass;
  if (btnChat) btnChat.className = tab === "chat" ? activeClass : inactiveClass;
  if (tab === "chat") {
    evaluateClientAIHardware();
    if (
      String(clientAIState.selectedModel || "").includes("MLC") &&
      clientAIState.hardwareSupported &&
      !clientAIState.engineReady &&
      !clientAIState.isInitializing &&
      clientAIState.preferNewModel
    ) {
      initWebLLMEngine(true);
    }
  }
}

function _buildWelcomeChatContent(fullScanResult) {
  const en = isEn();
  if (!fullScanResult) {
    return dom("div", { class: "chat-prose", dataset: { aiWelcome: "1" } }, dom("p", {}, t("ai_welcome_text")));
  }
  const fileName = fullScanResult?.file_name || "PDF";
  const assessment = scanAssessment(fullScanResult);
  return dom(
    "div",
    { class: "chat-prose", dataset: { aiWelcome: "1" } },
    dom("p", {}, en ? "Completed scan for " : "Đã kiểm tra xong tệp ", dom("strong", {}, fileName), "."),
    dom("p", {}, dom("strong", {}, assessment.title), "."),
    dom(
      "p",
      {},
      en
        ? "Pick a quick prompt above or ask your own question about this PDF's structure and indicators."
        : "Bạn có thể chọn câu hỏi gợi ý bên trên hoặc đặt câu hỏi về cấu trúc và nội dung tệp này.",
    ),
  );
}

export function relocalizeAIChatWelcome() {
  const welcomeNode = document.querySelector('#ai-chat-messages [data-ai-welcome="1"]');
  if (!welcomeNode) return;
  const fresh = _buildWelcomeChatContent(appState.currentScanResult);
  welcomeNode.replaceWith(fresh);
}

export function renderAIExplainer(aiData, isMal, fullScanResult) {
  function getObjText(item, preferField = "explanation") {
    if (!item) return "";
    if (typeof item === "string") return item;
    if (typeof item === "object")
      return (
        item[preferField] ||
        item.detail ||
        item.explanation ||
        item.meaning ||
        item.title ||
        Object.values(item).join(" - ")
      );
    return String(item);
  }
  if (!aiData) return;
  const norm = normalizeLang(appState.lang);
  const en = norm === "en";
  const localized = aiData.i18n?.[norm] || aiData;

  const summaryEl = document.getElementById("ai-executive-summary");
  if (summaryEl) summaryEl.textContent = localized.executive_summary || "";

  const dAnalysis = localized.danger_analysis || [];
  const t0 = document.getElementById("ai-card-title-0");
  const t1 = document.getElementById("ai-card-title-1");
  const t2 = document.getElementById("ai-card-title-2");
  if (t0 && dAnalysis[0]?.title) t0.textContent = dAnalysis[0].title;
  if (t1 && dAnalysis[1]?.title) t1.textContent = dAnalysis[1].title;
  if (t2 && dAnalysis[2]?.title) t2.textContent = dAnalysis[2].title;

  const noData = t("ai_no_data");
  const impactEl = document.getElementById("ai-card-impact");
  const vectorEl = document.getElementById("ai-card-vector");
  const evasionEl = document.getElementById("ai-card-evasion");
  if (impactEl) impactEl.textContent = getObjText(dAnalysis[0], "explanation") || noData;
  if (vectorEl) vectorEl.textContent = getObjText(dAnalysis[1], "explanation") || noData;
  if (evasionEl) evasionEl.textContent = getObjText(dAnalysis[2], "explanation") || noData;

  const listEl = document.getElementById("ai-technical-list");
  if (listEl) {
    const techItems = localized.technical_breakdown || [];
    const items = techItems.length
      ? techItems
      : [
          en
            ? "No active triggers or suspicious scripts were observed."
            : "Chưa ghi nhận dấu hiệu kích hoạt hay mã kịch bản đáng ngờ.",
        ];
    listEl.replaceChildren(
      ...items.map((item) => {
        let detail = dom("span", {}, item == null ? "" : String(item));
        if (item && typeof item === "object") {
          const title = item.vector || item.title || item.kind || (en ? "Inspection item" : "Mục kiểm tra");
          const meaning = item.meaning || item.explanation || item.detail;
          detail = meaning ? dom("span", {}, dom("strong", {}, title + ":"), " " + meaning) : dom("span", {}, title);
        }
        return dom(
          "li",
          { class: "flex items-start gap-1 leading-relaxed" },
          dom(
            "span",
            { class: `${techItems.length && isMal ? "text-error" : "text-tertiary"} font-bold shrink-0` },
            "•",
          ),
          detail,
        );
      }),
    );
  }

  const remEl = document.getElementById("ai-remediation-text");
  if (remEl) remEl.textContent = localized.remediation || "";

  const chatBox = document.getElementById("ai-chat-messages");
  const chatScanId = fullScanResult?.scan_id || "";
  if (chatBox && chatBox.dataset.scanId !== chatScanId) {
    chatBox.dataset.scanId = chatScanId;
    chatBox.replaceChildren(chatReply(_buildWelcomeChatContent(fullScanResult)));
  } else {
    relocalizeAIChatWelcome();
  }
}

export function askAIPreset(question) {
  const input = document.getElementById("ai-chat-input");
  if (input) input.value = question;
  sendAIChatMessage();
}

function _buildGroundedWebLLMPrompt(question, groundedReport, lang = appState.lang) {
  const compactCtx = buildCompactScanContextJSON(appState.currentScanResult, appState.currentCDRAudit);
  if (isEn(lang)) {
    return [
      "PDF Scan Result Data (JSON):",
      compactCtx,
      "",
      "Grounded Server Summary:",
      String(groundedReport || "").slice(0, 1400),
      "",
      `User question: ${String(question || "").trim()}`,
      "Reply concisely and accurately in English based strictly on the evidence above.",
    ].join("\n");
  }
  return [
    "Dữ liệu kết quả quét PDF (JSON):",
    compactCtx,
    "",
    "Tóm tắt đã kiểm chứng từ máy chủ:",
    String(groundedReport || "").slice(0, 1400),
    "",
    `Câu hỏi của người dùng: ${String(question || "").trim()}`,
    "Hãy trả lời ngắn gọn, trung thực bằng tiếng Việt dựa trên dữ liệu trên.",
  ].join("\n");
}

export function _isIdentityOrGreetingQuery(question) {
  const q = String(question || "")
    .toLowerCase()
    .trim();
  const phrasePatterns = [
    "model gi",
    "model gì",
    "mo hinh gi",
    "mô hình gì",
    "ban la ai",
    "bạn là ai",
    "ban la gi",
    "bạn là gì",
    "ten gi",
    "tên gì",
    "ai day",
    "ai đấy",
    "who are you",
    "what are you",
    "what model",
    "qwen",
    "llama",
    "webllm",
    "xin chao",
    "xin chào",
    "chao ban",
    "chào bạn",
  ];
  if (phrasePatterns.some((p) => q === p || q.includes(p))) return true;
  return /\b(hello|hi|hey|alo)\b/.test(q);
}

export function _isRefusalOrBrokenLLMReply(replyText) {
  const t = String(replyText || "")
    .toLowerCase()
    .trim();
  if (!t || t.length < 6) return true;
  const refusalMarkers = [
    "không thể cung cấp thông tin",
    "không thể giải thích mã độc",
    "vì nó có thể gây hại",
    'bản chất của "ban"',
    "bản chất của 'ban'",
    "không đủ dữ liệu để trả lời",
    "hãy liên hệ với chuyên gia bảo mật",
    "tôi không thể hỗ trợ",
    "tôi không thể đáp ứng",
    "i cannot provide",
    "i cannot assist",
    "as an ai",
  ];
  return refusalMarkers.some((m) => t.includes(m));
}

const ALLOWED_MD_ELEMENTS = [
  "p",
  "br",
  "strong",
  "em",
  "del",
  "code",
  "pre",
  "blockquote",
  "ul",
  "ol",
  "li",
  "h1",
  "h2",
  "h3",
  "h4",
  "hr",
  "table",
  "thead",
  "tbody",
  "tr",
  "th",
  "td",
  "a",
];

export function renderAIChatMarkdown(rawText) {
  return window.marked?.parse(String(rawText ?? "").trim(), { gfm: true, breaks: true });
}

export async function safeSetMarkdownHTML(el, rawText) {
  const plainText = () => {
    el.replaceChildren(
      ...String(rawText ?? "")
        .trim()
        .split(/\r?\n\s*\r?\n/)
        .map((paragraph) => dom("p", { class: "whitespace-pre-wrap" }, paragraph)),
    );
  };
  try {
    const rawHtml = renderAIChatMarkdown(rawText);
    if (typeof rawHtml !== "string") {
      plainText();
      return;
    }
    if ("setHTML" in Element.prototype) {
      el.setHTML(rawHtml, { sanitizer: { elements: ALLOWED_MD_ELEMENTS, attributes: ["href", "class"] } });
    } else {
      await loadOptionalScript("/assets/purify-3.5.0.min.js");
      const clean = window.DOMPurify.sanitize(rawHtml, {
        ALLOWED_TAGS: [...ALLOWED_MD_ELEMENTS, "#text"],
        ALLOWED_ATTR: ["href", "class"],
        ALLOW_ARIA_ATTR: false,
        ALLOW_DATA_ATTR: false,
        KEEP_CONTENT: false,
        RETURN_TRUSTED_TYPE: true,
      });
      el.innerHTML = clean;
    }
    for (const node of el.querySelectorAll("[class]")) {
      if (node.localName !== "code" || !/^language-[\w+-]+$/.test(node.className)) node.removeAttribute("class");
    }
    for (const link of el.querySelectorAll("a[href]")) {
      const href = link.getAttribute("href").trim();
      if (!/^https?:\/\//i.test(href)) {
        link.removeAttribute("href");
        continue;
      }
      link.setAttribute("href", href);
      link.rel = "noopener noreferrer";
      link.target = "_blank";
    }
  } catch {
    plainText();
  }
}
let activeChatTurn = null;

export function cancelActiveChat() {
  if (!activeChatTurn) return;
  activeChatTurn.abort();
  activeChatTurn = null;
  document.getElementById("ai-chat-input").disabled = false;
  document.getElementById("ai-chat-send-btn").disabled = false;
}

export function createChatActivity(lang = appState.lang) {
  const en = isEn(lang);
  const title = dom("span", { class: "chat-activity-title" }, en ? "Processing request" : "Đang xử lý yêu cầu");
  const count = dom("span", { class: "chat-activity-count" });
  const list = dom("ol", { class: "chat-activity-list" });
  const announcement = dom("span", { class: "visually-hidden", role: "status" });
  const details = dom(
    "details",
    { open: true },
    dom("summary", {}, title, count, dom("span", { class: "chat-activity-chevron", "aria-hidden": "true" })),
    list,
  );
  const element = dom("div", { class: "chat-activity" }, details, announcement);
  const rows = new Map();
  const announce = (text) => {
    if (title.textContent !== text) {
      title.textContent = text;
      announcement.textContent = text;
    }
  };
  return {
    element,
    step(key, label, detail, state) {
      let row = rows.get(key);
      if (!row) {
        row = dom(
          "li",
          { class: "chat-activity-item", dataset: { step: key } },
          dom("span", { class: "chat-activity-dot", "aria-hidden": "true" }),
          dom("div", {}, dom("strong"), dom("p")),
        );
        rows.set(key, row);
        list.appendChild(row);
      }
      if (row.dataset.state !== state) {
        row.dataset.state = state;
        if (state === "active") row.setAttribute("aria-current", "step");
        else row.removeAttribute("aria-current");
        const finished = [...rows.values()].filter((item) => item.dataset.state === "done").length;
        count.textContent = finished ? (en ? `${finished} step(s) done` : `${finished} bước hoàn tất`) : "";
      }
      row.querySelector("strong").textContent = label;
      row.querySelector("p").textContent = detail;
      if (state === "active") announce(label);
    },
    finish(label, state) {
      element.dataset.state = state;
      announce(label);
      if (state === "done") details.open = false;
      else if (state === "fallback" || state === "error") details.open = true;
    },
  };
}

function chatReply(...content) {
  return dom(
    "div",
    { class: "flex items-start gap-2.5" },
    dom(
      "div",
      {
        class:
          "w-6 h-6 rounded-md bg-primary-container text-white flex items-center justify-center shrink-0 text-[10px] font-bold mt-0.5",
      },
      "AI",
    ),
    dom(
      "div",
      {
        class: "p-3 rounded-lg bg-white text-on-surface border border-slate-200 leading-relaxed text-xs flex-1 min-w-0",
      },
      content,
    ),
  );
}

export function wireAIChatEvents() {
  const form = document.getElementById("ai-chat-form");
  const input = document.getElementById("ai-chat-input");
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    sendAIChatMessage();
  });
  input.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      if (event.isComposing || event.keyCode === 229) return;
      form.requestSubmit();
    }
  });
  document.getElementById("webllm-model-select").addEventListener("change", (event) => {
    handleWebLLMModelChange(event.target.value);
  });
  document.getElementById("btn-init-webllm").addEventListener("click", () => initWebLLMEngine(false));
  for (const button of document.querySelectorAll("[data-ai-preset]")) {
    button.addEventListener("click", () => askAIPreset(button.dataset.aiPreset));
  }
}

export async function sendAIChatMessage() {
  const input = document.getElementById("ai-chat-input");
  const button = document.getElementById("ai-chat-send-btn");
  const messages = document.getElementById("ai-chat-messages");
  const question = input?.value.trim();
  const scanId = appState.currentScanResult?.scan_id;
  const model = clientAIState.selectedModel;
  const requestLang = normalizeLang(appState.lang);
  const en = requestLang === "en";
  const numLocale = en ? "en-US" : "vi-VN";
  if (!question || !messages || activeChatTurn) return;
  if (!scanId) {
    showToast(
      en ? "Please scan a PDF file before asking a question." : "Hãy quét tệp PDF trước khi gửi câu hỏi.",
      "info",
    );
    return;
  }

  const turn = new AbortController();
  activeChatTurn = turn;
  button.disabled = input.disabled = true;
  input.value = "";
  const markdownReady = loadOptionalScript("/assets/marked-18.3.0.min.js").catch(() => null);
  const userWrap = document.createElement("div");
  userWrap.className = "flex justify-end";
  const userBubble = document.createElement("div");
  userBubble.className =
    "px-3.5 py-2 rounded-lg bg-primary-container text-white text-xs max-w-[85%] break-words font-medium";
  userBubble.textContent = question;
  userWrap.append(userBubble);
  const activity = createChatActivity(requestLang);
  const answer = dom("div", { class: "chat-reply chat-prose hidden" });
  const reply = chatReply(activity.element, answer);
  messages.append(userWrap, reply);
  messages.scrollTop = messages.scrollHeight;

  let displayedText = "";
  let frame = 0;
  let pendingStep = "report";
  let pendingLabel = en ? "Reading scan report" : "Đang đọc kết quả quét";
  function stage(key, label, detail) {
    const follow = messages.scrollHeight - messages.scrollTop - messages.clientHeight < 48;
    pendingStep = key;
    pendingLabel = label;
    activity.step(key, label, detail, "active");
    if (follow) messages.scrollTop = messages.scrollHeight;
  }
  function paintAnswer(streaming) {
    if (!reply.isConnected || turn.signal.aborted) return;
    const follow =
      messages.scrollHeight - messages.scrollTop - messages.clientHeight < 48 || answer.classList.contains("hidden");
    answer.classList.remove("hidden");
    answer.dataset.streamState = streaming ? "streaming" : "complete";
    answer.textContent = displayedText;
    if (follow) messages.scrollTop = messages.scrollHeight;
    if (!streaming)
      markdownReady.then(async () => {
        if (!answer.isConnected || turn.signal.aborted) return;
        const stillFollowing = messages.scrollHeight - messages.scrollTop - messages.clientHeight < 48;
        await safeSetMarkdownHTML(answer, displayedText);
        if (stillFollowing && answer.isConnected) messages.scrollTop = messages.scrollHeight;
      });
  }
  function receiveText(text) {
    if (!text.trim() || turn.signal.aborted) return;
    displayedText = text;
    if (frame) return;
    frame = requestAnimationFrame(() => {
      frame = 0;
      stage(
        "output",
        en ? "Receiving response" : "Đang nhận câu trả lời",
        en
          ? `Received ${displayedText.length.toLocaleString(numLocale)} characters.`
          : `Đã nhận ${displayedText.length.toLocaleString(numLocale)} ký tự.`,
      );
      paintAnswer(true);
    });
  }
  function finishAnswer(text, label, finishState = "done") {
    if (turn.signal.aborted) return;
    if (frame) cancelAnimationFrame(frame);
    frame = 0;
    displayedText = text;
    paintAnswer(false);
    activity.step(
      "output",
      en ? "Response rendered" : "Đã hiển thị câu trả lời",
      en ? `${text.length.toLocaleString(numLocale)} characters.` : `${text.length.toLocaleString(numLocale)} ký tự.`,
      "done",
    );
    activity.finish(label, finishState);
  }
  function postChat(payload) {
    return fetch("/api/ai/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scan_id: scanId, question, lang: requestLang, ...payload }),
      signal: turn.signal,
    });
  }

  try {
    stage(
      "report",
      en ? "Reading scan report" : "Đang đọc kết quả quét",
      en ? "Fetching grounded dossier for the active PDF." : "Lấy dữ liệu của tệp đang mở.",
    );
    const response = await postChat();
    if (!response.ok)
      throw new Error(
        response.status === 404
          ? en
            ? "Scan session expired. Please rescan the PDF before asking again."
            : "Lượt quét đã hết hạn. Hãy quét lại tệp rồi gửi lại câu hỏi."
          : en
            ? "Failed to load scan report. Please try again."
            : "Không tải được kết quả quét. Hãy thử lại.",
      );
    const report = await response.json();
    const grounded = typeof report.answer === "string" ? report.answer.trim() : "";
    if (report.scan_id !== scanId || !grounded) {
      throw new Error(
        en ? "Invalid scan report received for answering." : "Chưa nhận được kết quả quét hợp lệ để trả lời.",
      );
    }
    const evidence = report.llm_compact_context || {};
    const pages = Number.isFinite(evidence.pages_count)
      ? en
        ? ` • ${evidence.pages_count} page(s)`
        : ` • ${evidence.pages_count} trang`
      : "";
    activity.step(
      "report",
      en ? "Loaded scan dossier" : "Đã mở kết quả quét",
      `${report.file_name || "PDF"}${pages}`,
      "done",
    );
    if (Array.isArray(evidence.triggers) && Array.isArray(evidence.scripts)) {
      const triggerRefs = evidence.triggers.map((value) => String(value)).join(", ");
      activity.step(
        "evidence",
        en ? "Collected forensic evidence" : "Đã tập hợp bằng chứng",
        en
          ? `${evidence.triggers.length} trigger(s), ${evidence.scripts.length} script(s) in summary${triggerRefs ? ": " + triggerRefs : "."}`
          : `${evidence.triggers.length} vị trí kích hoạt, ${evidence.scripts.length} đoạn mã trong bản tóm tắt${triggerRefs ? ": " + triggerRefs : "."}`,
        "done",
      );
    }
    if (evidence.cdr_sanitization?.is_sanitized) {
      activity.step(
        "cdr",
        en ? "Loaded CDR sanitization audit" : "Đã đọc báo cáo làm sạch",
        en
          ? `Pages preserved: ${evidence.cdr_sanitization.pages_preserved || "unavailable"}.`
          : `Số trang được giữ: ${evidence.cdr_sanitization.pages_preserved || "chưa có số liệu"}.`,
        "done",
      );
    }

    let fallbackReason = en
      ? "Answered directly from the grounded scan dossier."
      : "Hệ thống dùng câu trả lời từ kết quả quét.";
    let hadEngineFallback = false;
    if (isCloudModel(model)) {
      stage(
        "cloud",
        en ? "Sending request to Cloud AI" : "Đang gửi yêu cầu đến Cloud AI",
        en
          ? "Sending question and compact scan dossier via server."
          : "Gửi câu hỏi và dữ liệu quét tóm tắt qua máy chủ.",
      );
      try {
        const cloud = await postChat({ mode: "cloud", stream: true });
        if (!cloud.ok) {
          const body = await cloud.json().catch(() => null);
          throw new Error(body?.detail || "cloud_ai_unavailable");
        }
        if (!cloud.headers.get("content-type")?.includes("text/event-stream")) {
          throw new Error("cloud_ai_unavailable");
        }
        const full = await consumeCloudStream(
          cloud,
          (text) => {
            if (!displayedText.trim())
              activity.step(
                "cloud",
                en ? "Cloud AI started streaming" : "Cloud AI đã bắt đầu trả lời",
                en ? "Received initial response tokens." : "Đã nhận phần nội dung đầu tiên.",
                "done",
              );
            receiveText(text);
          },
          () =>
            stage(
              "cloud",
              en ? "Connected to Cloud AI" : "Đã kết nối Cloud AI",
              en ? "Waiting for first response chunk." : "Đang chờ phần nội dung đầu tiên.",
            ),
        );
        if (isCloudModel(clientAIState.selectedModel)) await evaluateClientAIHardware();
        finishAnswer(full, en ? "Answered by Cloud AI" : "Đã trả lời bằng Cloud AI", "done");
        return;
      } catch (err) {
        if (turn.signal.aborted) return;
        const cloudStatus = en
          ? {
              cloud_ai_timeout: "Cloud AI timed out.",
              cloud_ai_output_limit: "Cloud AI reached its output token limit.",
              cloud_ai_busy: "Cloud AI is currently busy.",
              cloud_ai_request_limit: "Request rate limit reached. Please retry shortly.",
              cloud_ai_authentication_failed: "Server authentication with Cloud AI failed.",
              cloud_ai_provider_error: "Cloud AI provider encountered a temporary error.",
              cloud_ai_invalid_response: "Cloud AI returned a malformed response.",
              cloud_ai_unavailable: "Cloud AI is currently unavailable on this server.",
              cloud_ai_stream_interrupted: "Stream closed before Cloud AI signaled completion.",
            }
          : {
              cloud_ai_timeout: "Cloud AI phản hồi quá lâu.",
              cloud_ai_output_limit: "Cloud AI đã tới giới hạn độ dài.",
              cloud_ai_busy: "Cloud AI đang bận.",
              cloud_ai_request_limit: "Đã tới giới hạn lượt hỏi. Hãy đợi rồi thử lại.",
              cloud_ai_authentication_failed: "Máy chủ chưa xác thực được với Cloud AI.",
              cloud_ai_provider_error: "Nhà cung cấp Cloud AI đang gặp lỗi tạm thời.",
              cloud_ai_invalid_response: "Phản hồi từ Cloud AI không đúng định dạng.",
              cloud_ai_unavailable: "Cloud AI chưa khả dụng trên máy chủ này.",
              cloud_ai_stream_interrupted: "Luồng trả lời kết thúc trước khi Cloud AI báo hoàn tất.",
            };
        const reason =
          cloudStatus[err.message] ||
          (en ? "Did not receive a complete reply from Cloud AI." : "Không nhận được phản hồi hoàn chỉnh từ Cloud AI.");
        if (displayedText.trim()) {
          cancelAnimationFrame(frame);
          frame = 0;
          paintAnswer(false);
          answer.dataset.streamState = "interrupted";
          activity.step(
            "output",
            en ? "Response stream interrupted" : "Kết nối trả lời bị ngắt",
            reason +
              (en ? " Keeping partial response. You may ask again." : " Giữ phần đã nhận. Bạn có thể gửi lại câu hỏi."),
            "error",
          );
          activity.finish(en ? "Response interrupted" : "Câu trả lời bị ngắt", "error");
          return;
        }
        fallbackReason = reason;
        hadEngineFallback = true;
        if (isCloudModel(clientAIState.selectedModel)) {
          const badge = document.getElementById("ai-engine-mode-badge");
          if (badge) {
            badge.textContent = isEn() ? "Dossier Fallback" : "Dùng kết quả quét";
            badge.className =
              "px-2 py-0.5 rounded-md text-[10px] font-bold bg-amber-50 text-amber-800 border border-amber-200";
          }
        }
        activity.step(
          "cloud",
          en ? "Cloud AI unavailable" : "Chưa nhận được câu trả lời từ Cloud AI",
          en ? "Falling back to grounded server dossier explainer." : "Chuyển sang câu trả lời từ kết quả quét.",
          "error",
        );
      }
    } else if (model?.includes("MLC") && !_isIdentityOrGreetingQuery(question)) {
      stage(
        "local_check",
        en ? "Checking local device support" : "Đang kiểm tra khả năng chạy trên máy",
        en ? "Verifying WebGPU and device memory." : "Kiểm tra WebGPU và bộ nhớ.",
      );
      if ((await evaluateClientAIHardware()) && clientAIState.preferNewModel) {
        if (turn.signal.aborted) return;
        activity.step(
          "local_check",
          en ? "Device supports local model" : "Thiết bị hỗ trợ mô hình trên máy",
          en ? "WebGPU and memory verified." : "Đã kiểm tra WebGPU và bộ nhớ.",
          "done",
        );
        if (!clientAIState.engineReady || !clientAIState.engine) {
          stage("local_load", en ? "Loading local browser model" : "Đang nạp mô hình trên máy", model);
          await initWebLLMEngine(true);
          if (turn.signal.aborted) return;
          activity.step(
            "local_load",
            clientAIState.engineReady
              ? en
                ? "Local model ready"
                : "Mô hình đã sẵn sàng"
              : en
                ? "Could not load local model"
                : "Chưa nạp được mô hình",
            model,
            clientAIState.engineReady ? "done" : "error",
          );
        }
        if (clientAIState.engineReady && clientAIState.engine) {
          stage("local", en ? "Local model composing reply" : "Mô hình trên máy đang soạn câu trả lời", model);
          try {
            const chunks = await clientAIState.engine.chat.completions.create({
              messages: [
                { role: "system", content: en ? CLIENT_LLM_SYSTEM_PROMPT_EN : CLIENT_LLM_SYSTEM_PROMPT },
                { role: "user", content: _buildGroundedWebLLMPrompt(question, grounded, requestLang) },
              ],
              temperature: 0.15,
              max_tokens: 420,
              stream: true,
            });
            let text = "";
            for await (const chunk of chunks) {
              if (turn.signal.aborted) return;
              text += chunk.choices?.[0]?.delta?.content || "";
              if (text.length > 18 && _isRefusalOrBrokenLLMReply(text)) break;
              if (text.trim()) {
                activity.step(
                  "local",
                  en ? "Local model started streaming" : "Mô hình đã bắt đầu trả lời",
                  model,
                  "done",
                );
                receiveText(text);
              }
            }
            if (text.trim() && !_isRefusalOrBrokenLLMReply(text)) {
              finishAnswer(text.trim(), en ? "Answered locally (WebLLM)" : "Đã trả lời trên máy", "done");
              return;
            }
          } catch {}
          activity.step(
            "local",
            en ? "Local model did not finish" : "Mô hình trên máy chưa hoàn thành",
            en ? "Falling back to grounded server dossier explainer." : "Chuyển sang câu trả lời từ kết quả quét.",
            "error",
          );
        }
      } else {
        activity.step(
          "local_check",
          en ? "Browser not ready for local model" : "Trình duyệt chưa sẵn sàng để chạy mô hình",
          en ? "Using grounded server dossier explainer." : "Dùng kết quả quét từ máy chủ.",
          "error",
        );
      }
      fallbackReason = en
        ? "Local model did not produce a complete response."
        : "Mô hình trên máy chưa tạo được câu trả lời đầy đủ.";
      hadEngineFallback = true;
    }
    activity.step(
      "fallback",
      en ? "Using grounded scan dossier" : "Dùng câu trả lời từ kết quả quét",
      fallbackReason,
      "done",
    );
    finishAnswer(
      grounded,
      en ? "Answered from scan dossier" : "Đã trả lời từ kết quả quét",
      hadEngineFallback ? "fallback" : "done",
    );
  } catch (err) {
    if (turn.signal.aborted) return;
    activity.step(
      pendingStep,
      pendingLabel,
      err instanceof TypeError
        ? en
          ? "Connection lost. Please resend your question."
          : "Mất kết nối. Hãy gửi lại câu hỏi."
        : err.message,
      "error",
    );
    activity.finish(en ? "No response received" : "Chưa có câu trả lời", "error");
  } finally {
    if (frame) cancelAnimationFrame(frame);
    if (activeChatTurn === turn) {
      activeChatTurn = null;
      button.disabled = input.disabled = false;
      if (messages.isConnected && messages.offsetParent !== null && document.activeElement === document.body) {
        input.focus({ preventScroll: true });
      }
    }
  }
}
