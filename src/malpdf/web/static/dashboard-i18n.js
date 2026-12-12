import { _cleanEvidenceTextVi, _INDICATOR_EN, _INDICATOR_VI, appState } from "./dashboard-core.js";

export function normalizeLang(val) {
  return typeof val === "string" && val.trim().toLowerCase() === "en" ? "en" : "vi";
}

export function isEn(lang = appState.lang) {
  return normalizeLang(lang) === "en";
}

export function isFiniteMetric(val) {
  return typeof val === "number" && Number.isFinite(val);
}

export const AI_PRESETS = {
  vi: [
    {
      label: "Tệp này thuộc loại gì?",
      prompt: "Tệp này thuộc nhóm phân loại nào và có dấu hiệu gì?",
    },
    {
      label: "Mở trực tiếp thì sao?",
      prompt: "Nếu tôi mở tệp bằng Adobe Reader thì sao?",
    },
    {
      label: "Làm sạch có mất chữ không?",
      prompt: "Làm sạch tệp hoạt động thế nào, có mất chữ không?",
    },
    {
      label: "Xử lý an toàn thế nào?",
      prompt: "Làm sao để xử lý an toàn nhất?",
    },
  ],
  en: [
    {
      label: "What type of file is this?",
      prompt: "What threat taxonomy category does this PDF belong to and what indicators were observed?",
    },
    {
      label: "What if I open it?",
      prompt: "What risks apply if I open this PDF directly in a PDF reader?",
    },
    {
      label: "Does CDR lose text?",
      prompt: "How does CDR sanitization work and does it preserve text and pages?",
    },
    {
      label: "Safest next step?",
      prompt: "What is the safest remediation workflow for this file?",
    },
  ],
};

const DICT = {
  vi: {
    page_title: "MalPDF DeepDetection | Kiểm tra an toàn và làm sạch tệp PDF",
    skip_to_main: "Chuyển đến nội dung chính",
    brand_subtitle: "Kiểm tra an toàn & làm sạch tệp PDF",
    nav_aria: "Chức năng chính",
    tab_scan: "Quét tệp PDF",
    tab_graph: "Sơ đồ cấu trúc",
    tab_cdr: "Làm sạch tệp",
    tab_mail: "Kiểm tra Email",
    tab_siem: "Nhật ký & Cách ly",
    tab_integrations: "Tích hợp & API",
    telemetry_checking: "Đang kiểm tra máy chủ",
    telemetry_connecting: "Đang kết nối",
    telemetry_ready: "Hệ thống sẵn sàng",
    telemetry_offline: "Không kết nối được máy chủ",
    telemetry_unloaded: "Chưa nạp mô hình",
    lang_toggle_text: "EN",
    lang_toggle_label: "Chuyển giao diện sang tiếng Anh",
    theme_dark: "Tối",
    theme_light: "Sáng",
    theme_to_dark: "Chuyển sang giao diện tối",
    theme_to_light: "Chuyển sang giao diện sáng",
    dropzone_prompt_prefix: "Kéo thả tệp PDF vào đây, hoặc ",
    dropzone_select_btn: "chọn tệp từ máy tính",
    dropzone_subtext: "Kiểm tra mã độc, lệnh tự động chạy và nội dung ẩn bên trong tệp PDF. ",
    upload_max_hint: "Giới hạn {mb} MB mỗi tệp.",
    upload_badge: "Tải lên",
    btn_cancel: "Hủy",
    btn_queue_more_pdf: "+ Thêm",
    btn_queue_more_pdf_aria: "Thêm tệp PDF để tải lên và quét song song",
    scan_step_1_upload: "1. Tải tệp lên máy chủ",
    scan_step_1_done: "1. Đã tải lên hoàn tất",
    scan_step_2: "2. Phân tích cấu trúc và chấm điểm",
    scan_phase_1_upload: "Giai đoạn 1/2 • Đang tải tệp lên",
    scan_phase_1_prep: "Giai đoạn 1/2 • Đang chuẩn bị tệp",
    scan_phase_2_analyze: "Giai đoạn 2/2 • Đang phân tích trên máy chủ",
    scan_phase_parallel_both: "Tải & quét song song • {done}/{total} xong",
    scan_phase_parallel_upload: "Đang tải song song • {up} tệp",
    scan_phase_parallel_scan: "Đang quét song song • {done}/{total} xong",
    queue_status_queued: "Chờ tải",
    queue_status_preparing: "Chuẩn bị",
    queue_status_uploading: "Tải {pct}%",
    queue_status_scanning: "Đang quét",
    cancel_from_queue: "Hủy tệp này",
    scan_preparing_title: 'Đang chuẩn bị tải tệp "{name}"...',
    scan_preparing_sub: "Nén nhanh tệp PDF trước khi gửi để giảm thời gian tải lên...",
    scan_uploading_title: 'Đang tải tệp "{name}" lên máy chủ...',
    scan_uploading_sub: "Đã gửi {loaded} / {total} • Còn lại khoảng {eta}...",
    scan_uploading_sub_basic: "Đã gửi {loaded} / {total} lên máy chủ...",
    scan_uploaded_title: 'Đang phân tích cấu trúc & chấm điểm "{name}"...',
    scan_uploaded_sub: "Máy chủ đang trích xuất đồ thị đối tượng, kiểm tra mã ẩn và chạy mô hình...",
    scan_uploaded_sub_simple: "Đang gửi tệp lên máy chủ phân tích...",
    recent_scans_title: "Các tệp vừa kiểm tra",
    recent_scans_empty: "Chưa có tệp nào được kiểm tra",
    files_count: "{n} tệp",
    delete_from_list: "Xóa khỏi danh sách",
    pipeline_aria: "Quy trình kiểm tra và làm sạch PDF",
    step1_kicker: "Bước 1 · Phân tích tĩnh",
    step1_title: "Chấm điểm 4 nhánh hợp nhất",
    step1_body:
      "Đọc trực tiếp luồng byte PDF để trích xuất đồ thị đối tượng, đặc trưng thống kê, chuỗi hành động và dấu hiệu JavaScript/XFA mà không mở hay chạy tệp.",
    step2_kicker: "Bước 2 · Giải thích XAI",
    step2_title: "Sơ đồ đối tượng & phép thử gỡ",
    step2_body:
      "Truy vết chuỗi tham chiếu từ /Catalog tới khóa kích hoạt, xem độ ảnh hưởng từng đối tượng và chạy phép thử gỡ trên bản sao độc lập.",
    step3_kicker: "Bước 3 · Làm sạch CDR",
    step3_title: "Phẫu thuật tại chỗ & kiểm tra Email",
    step3_body:
      "Gỡ khóa kích hoạt trực tiếp trên cấu trúc gốc, giữ nguyên số trang và văn bản trích xuất, đối chiếu từng trang ảnh và hỗ trợ lọc tệp đính kèm .eml.",
    btn_quick_disarm: "Làm sạch tệp",
    btn_open_graph: "Mở sơ đồ cấu trúc",
    btn_export_forensics: "Tải báo cáo (.json)",
    kpi_verdict_label: "Kết quả phân loại",
    kpi_confidence_label: "Mức chắc chắn của bộ phân loại",
    kpi_score_label: "Điểm dùng để kết luận",
    kpi_score_label_neural: "Điểm mô hình dùng để kết luận",
    kpi_threshold_label: "Ngưỡng cảnh báo {val}",
    kpi_ood_label: "Độ phổ biến",
    kpi_ood_index: "Chỉ số OOD",
    kpi_file_speed_label: "Thông tin tệp & tốc độ",
    kpi_server_time_unit: "xử lý trên máy chủ",
    pages_unit: "{n} trang",
    verdict_malicious: "Độc hại",
    verdict_benign: "Lành tính",
    verdict_suspicious: "Đáng ngờ",
    verdict_unavailable: "Chưa xác định",
    ood_in_dist: "Quen thuộc",
    ood_out_dist: "Cấu trúc lạ (OOD)",
    ood_unmeasured: "Chưa đo",
    ood_badge_normal: "TRONG PHÂN PHỐI",
    ood_badge_ood: "NGOÀI PHÂN PHỐI",
    ood_badge_na: "CHƯA ĐO",
    tax_ring_label: "DẤU HIỆU",
    tax_toggle_show: "Xem chi tiết nhóm kiểm tra",
    tax_toggle_hide: "Thu gọn nhóm kiểm tra",
    tax_categories_label: "Nhóm dấu hiệu chính",
    tax_families_label: "Nhóm hành vi ghi nhận",
    tax_behavior_label: "Đặc điểm cấu trúc tệp",
    tax_mitre_label: "Kỹ thuật MITRE ATT&CK",
    tax_analyzers_heading: "Chi tiết nhóm kiểm tra (dấu hiệu tĩnh và điểm mô hình)",
    modality_heading: "Mức đóng góp của các nguồn đặc trưng",
    modality_graph: "Đồ thị cấu trúc PDF",
    modality_tabular: "Chỉ số cấu trúc & thống kê tệp",
    modality_action_ir: "Chuỗi hành động & đích thực thi",
    modality_ast: "Cây cú pháp JavaScript (AST)",
    attack_path_label_active: "Chuỗi tham chiếu tới khóa kích hoạt",
    attack_path_label_structure: "Chuỗi tham chiếu cấu trúc PDF",
    js_heading: "Mã JavaScript trích xuất từ tệp",
    js_count_unit: "{n} đoạn mã",
    js_entropy_label: "Độ hỗn loạn (Entropy):",
    js_indicators_label: "Dấu hiệu:",
    js_indicators_none: "Không có",
    js_empty_msg: "Không ghi nhận đoạn mã JavaScript nào trong tệp này.",
    evidence_aria: "Bằng chứng từ tệp PDF",
    ev_tab_components: "Độ ảnh hưởng mô hình (XAI)",
    ev_tab_timeline: "Dấu hiệu tĩnh & Chuỗi hành vi",
    ev_table_caption: "Bảng độ ảnh hưởng định lượng của mô hình theo từng nhánh đặc trưng",
    ev_col_component: "Thành phần / Đặc trưng",
    ev_col_method: "Nhánh & Cách đo",
    ev_col_score: "Độ lớn ảnh hưởng",
    ev_col_action: "Đối chiếu",
    ev_view_on_graph: "Xem trên sơ đồ",
    ev_view_on_graph_arrow: "Xem trên sơ đồ →",
    ev_no_attribution: "Chưa có số đo độ ảnh hưởng định lượng từ mô hình cho lượt quét này.",
    ev_timeline_title: "Dấu hiệu tĩnh đã quan sát & ánh xạ hành vi",
    xai_proof_title: "Chỉ số kiểm định XAI & độ phủ phép đo",
    xai_metric_fidelity: "Độ trung thực (Fidelity)",
    xai_metric_comp: "Giảm điểm khi che (Comp.)",
    xai_metric_sparsity: "Độ thưa (Sparsity)",
    xai_metric_lipschitz: "Độ ổn định (Lipschitz)",
    xai_metric_graph_cov: "Độ phủ nút đồ thị",
    xai_metric_tab_cov: "Độ phủ đặc trưng thống kê",
    not_measured: "Chưa đo",
    not_applicable: "Không áp dụng",
    ai_card_title: "Tóm tắt & Hỏi đáp",
    ai_card_subtitle: "Giải thích kết quả quét và hướng xử lý",
    ai_tablist_aria: "Phân tích và hỏi đáp AI",
    ai_tab_explain: "Giải thích",
    ai_tab_chat: "Hỏi đáp AI",
    ai_exec_heading: "Tóm tắt kết quả",
    ai_exec_placeholder: "Tải tệp PDF lên để xem tóm tắt tình trạng và dấu hiệu cấu trúc của tệp.",
    ai_card_0_default: "Điểm mô hình",
    ai_card_1_default: "Dấu hiệu cấu trúc",
    ai_card_2_default: "Làm sạch tệp (CDR)",
    ai_no_data: "Chưa có dữ liệu.",
    ai_points_heading: "Các điểm chính ghi nhận",
    ai_remediation_heading: "Hướng xử lý",
    ai_remediation_placeholder:
      "Nếu tệp có cảnh báo hoặc dấu hiệu đáng ngờ, hãy chọn Làm sạch tệp để tạo một bản sao đã xử lý.",
    ai_model_select_aria: "Chọn mô hình AI",
    ai_opt_cloud: "Cloud AI",
    ai_opt_qwen: "Local AI (Qwen2.5-1.5B)",
    ai_opt_llama: "Local AI (Llama-3.2-1B)",
    ai_opt_server: "Giải thích theo hồ sơ (máy chủ)",
    ai_btn_init_local: "Nạp Local AI",
    ai_btn_ready_local: "Sẵn sàng",
    ai_progress_loading: "Đang nạp mô hình trên trình duyệt...",
    ai_hw_fallback_title: "Thiết bị của bạn chưa hỗ trợ chạy AI cục bộ — đã chuyển sang chế độ máy chủ",
    ai_hw_fallback_reason:
      "Chế độ AI trên trình duyệt cần WebGPU và tối thiểu 4 GB RAM. Bạn vẫn có thể chọn Cloud AI hoặc chế độ giải thích từ máy chủ.",
    ai_presets_label: "Câu hỏi nhanh:",
    ai_welcome_text: "Chọn một câu hỏi gợi ý bên trên hoặc nhập câu hỏi của bạn về tệp PDF vừa kiểm tra.",
    ai_input_label: "Nhập câu hỏi về tệp PDF",
    ai_input_placeholder: "Nhập câu hỏi của bạn về tệp này...",
    ai_send_btn: "Gửi",
    graph_title: "Sơ đồ cấu trúc & luồng kích hoạt PDF",
    graph_subtitle:
      "Hiển thị cây trang văn bản, luồng nội dung hiển thị, liên kết ngoài và các khóa kích hoạt hoặc JavaScript trong tài liệu.",
    graph_flow_title: "Đối tượng kích hoạt & thành phần cần xem xét",
    graph_flow_no_file: "Chưa có tệp",
    graph_flow_empty: "Tải tệp PDF lên để xem các đối tượng kích hoạt trong đồ thị.",
    legend_catalog: "Khung gốc PDF (/Catalog)",
    legend_trigger: "Lệnh kích hoạt & JavaScript",
    legend_pages: "Danh sách trang & Trang văn bản",
    legend_content: "Nội dung chữ & hình ảnh",
    legend_links: "Liên kết Web / Ghi chú",
    graph_click_hint: "Bấm vào một nút trên sơ đồ để xem thông tin chi tiết ở khung bên phải.",
    graph_total_nodes: "Tổng thành phần:",
    graph_total_edges: "Mối liên kết:",
    graph_controls_btn: "Tùy chỉnh",
    graph_controls_title: "Tùy chỉnh hiển thị sơ đồ",
    graph_controls_close: "Thu gọn bảng tùy chỉnh",
    graph_layout_label: "Kiểu bố cục",
    graph_mode_network: "Mạng lưới",
    graph_mode_tree: "Phân tầng",
    graph_filter_section: "Bộ lọc & bố cục",
    graph_compact_title: "Thu gọn tệp nhiều trang",
    graph_compact_on: "Đang bật · Thu gọn khi nhiều trang",
    graph_compact_off: "Đang tắt · Hiện toàn bộ trang",
    graph_threat_title: "Chỉ hiện nhánh đồ thị nguy hiểm",
    graph_threat_all: "Đang hiển thị toàn bộ nhánh",
    graph_threat_only: "Đang lọc riêng nhánh nguy hiểm",
    graph_threat_only_empty: "Đang bật · Không có nhánh nguy hiểm",
    graph_no_threat_branch_title: "Không có nhánh đồ thị nguy hiểm",
    graph_no_threat_branch_desc:
      "Tài liệu này không ghi nhận nhánh kích hoạt tự động, mã kịch bản hay liên kết đáng ngờ nào trên sơ đồ cấu trúc.",
    graph_no_threat_branch_ablated_desc:
      "Tất cả nhánh nguy hiểm đã được gỡ thử trên bản sao. Tắt bộ lọc để xem lại toàn bộ cấu trúc.",
    graph_show_all_branches_btn: "Tắt bộ lọc nhánh nguy hiểm",
    graph_physics_title: "Tự giãn bố cục (vật lý)",
    graph_physics_on: "Đang bật",
    graph_physics_off: "Đang tắt",
    graph_fit_btn: "Căn giữa",
    graph_fit_aria: "Căn giữa sơ đồ",
    graph_reset_btn: "Mặc định",
    graph_empty_title: "Chưa có sơ đồ để hiển thị",
    graph_empty_desc: 'Tải tệp PDF lên ở mục "Quét tệp PDF" trước để xem sơ đồ cấu trúc các đối tượng trong tài liệu.',
    graph_back_scan: "Quay lại Quét tệp PDF",
    hud_badge_default: "MỤC",
    hud_title_default: "Chi tiết thành phần",
    hud_subtitle_default: "Chọn một nút trên sơ đồ để xem",
    hud_status_default: "THÔNG TIN",
    hud_what_heading: "Thành phần này dùng để làm gì?",
    hud_what_default: "Bấm vào một nút trên sơ đồ bên trái để xem chức năng và vai trò của thành phần đó.",
    hud_role_label: "Vai trò trong tệp",
    hud_size_label: "Dung lượng dữ liệu",
    hud_entropy_label: "Độ hỗn loạn (Entropy)",
    hud_saliency_label: "Điểm ảnh hưởng của đối tượng",
    hud_snippet_heading: "Nội dung đối tượng",
    hud_snippet_preview: "Xem trước",
    hud_snippet_default: "Chọn một nút trên sơ đồ bên trái để xem nội dung bên trong.",
    ablation_heading: "Kiểm tra giả định",
    ablation_reset_btn: "Khôi phục sơ đồ",
    ablation_desc: "Chấm điểm lại sau khi thử gỡ đối tượng trên bản sao PDF hoặc tạm ẩn nút đó trong đầu vào mô hình.",
    ablation_run_btn: "Chạy phép thử",
    ablation_btn_unready: "Hãy bấm chọn một thành phần trên sơ đồ trước khi chạy phép thử",
    ablation_result_title: "Kết quả phép thử",
    ablation_scope_default: "Phạm vi thử nghiệm: --",
    ablation_prob_before: "Điểm ban đầu",
    ablation_prob_after: "Điểm sau phép thử",
    ablation_prob_delta: "Chênh lệch điểm",
    ablation_strip_remaining: "Gỡ thử các khóa còn lại",
    ablation_latency_default: "Thời gian phép thử: -- ms",
    cdr_title: "Làm sạch tệp PDF",
    cdr_subtitle:
      "Gỡ bỏ các khóa kích hoạt và mã thực thi trong cấu trúc PDF, đồng thời kiểm tra lại số trang và văn bản trích xuất trước khi xuất tệp.",
    cdr_select_other: "Chọn tệp PDF khác",
    cdr_mode_label: "Chế độ làm sạch",
    cdr_mode_full: "Làm sạch chuẩn (Full CDR)",
    cdr_mode_minimal: "Cắt tối thiểu đối chứng (CF-CDR)",
    cdr_btn_run: "Làm sạch tệp PDF ngay",
    cdr_btn_unready: "Hãy tải tệp PDF lên trước khi làm sạch tệp",
    cdr_before_heading: "TỆP GỐC",
    cdr_before_waiting: "CHỜ CHỌN TỆP",
    cdr_label_filename: "Tên tệp:",
    cdr_label_assessment: "Đánh giá:",
    cdr_label_triggers: "Thành phần cần xem:",
    cdr_label_size: "Dung lượng:",
    cdr_orig_unselected: "Chưa chọn tệp",
    cdr_after_heading: "BẢN ĐÃ LÀM SẠCH",
    cdr_after_waiting: "CHƯA LÀM SẠCH",
    cdr_label_clean_name: "Tên tệp sau xử lý:",
    cdr_label_rescan: "Kiểm tra lại:",
    cdr_label_removed: "Đã gỡ bỏ:",
    cdr_label_pages: "Số trang:",
    cdr_label_text: "Nội dung chữ:",
    cdr_label_ssim: "Tương đồng thị giác (SSIM):",
    cdr_not_run: "Chưa chạy",
    cdr_footer_waiting: "Chờ làm sạch",
    cdr_btn_download: "Tải PDF đã xử lý",
    cdr_diff_heading: "Danh sách các thành phần đã xử lý",
    cdr_diff_summary_zero: "0 mục đã gỡ",
    cdr_diff_caption: "Thay đổi sau khi làm sạch",
    cdr_col_location: "Vị trí trong tệp",
    cdr_col_type: "Loại thành phần",
    cdr_col_reason: "Lý do xử lý",
    cdr_col_method: "Cách xử lý",
    cdr_col_status: "Trạng thái",
    cdr_col_integrity: "Toàn vẹn hiển thị",
    cdr_diff_empty: 'Bấm "Làm sạch tệp PDF ngay" ở trên để xử lý cấu trúc PDF và xem danh sách các mục đã chỉnh sửa.',
    cdr_sha_heading: "Mã băm toàn vẹn SHA-256",
    cdr_sha_orig: "Tệp gốc:",
    cdr_sha_clean: "Bản đã xử lý:",
    btn_copy: "Sao chép",
    cdr_visual_title: "So sánh trang tài liệu trước và sau khi làm sạch",
    cdr_visual_subtitle: "Đối chiếu từng trang kết xuất để kiểm tra chữ viết, phông chữ và hình ảnh sau khi xử lý.",
    cdr_view_side: "Xem song song",
    cdr_view_slider: "Kéo thanh trượt",
    cdr_prev_page: "◀ Trước",
    cdr_next_page: "Sau ▶",
    cdr_page_indicator: "Trang {cur} / {total}",
    cdr_retry_preview: "Tải lại ảnh xem trước",
    cdr_orig_pane: "Tệp gốc",
    cdr_orig_sub: "Trước khi xử lý",
    cdr_orig_placeholder: "Chưa chọn tệp PDF để xem trước trang gốc.",
    cdr_clean_pane: "Sau khi làm sạch",
    cdr_clean_badge: "Bản đã xử lý",
    cdr_clean_placeholder: 'Bấm "Làm sạch tệp PDF ngay" để xem trang tài liệu sau khi xử lý.',
    cdr_running_overlay: "Đang làm sạch cấu trúc PDF...",
    cdr_slider_aria: "Vị trí so sánh ảnh trước và sau",
    cdr_slider_title: "Kéo thanh trượt để so sánh trước & sau",
    cdr_slider_desc: 'Bấm "Làm sạch tệp PDF ngay" để mở chế độ kéo so sánh trực tiếp trên trang.',
    cdr_slider_orig_tag: "Bản gốc",
    cdr_slider_clean_tag: "Đã làm sạch",
    cdr_slider_hint: "Kéo thanh trượt ◀▶ qua lại để đối chiếu nội dung trang trước và sau khi làm sạch.",
    mail_title: "Kiểm tra & làm sạch Email đính kèm PDF (.eml)",
    mail_subtitle:
      "Tải lên tệp email (.eml) hoặc dùng tệp PDF đang mở để tách tệp đính kèm, chấm điểm rủi ro và làm sạch bản PDF bên trong.",
    mail_upload_btn: "Tải tệp .eml / .pdf lên kiểm tra",
    mail_active_btn: "Kiểm tra qua Email với PDF đang mở",
    mail_active_unready: "Hãy tải tệp PDF lên trước khi kiểm tra qua Email",
    btn_refresh: "Làm mới",
    mail_latest_heading: "Kết quả kiểm tra Email gần nhất",
    mail_latest_badge_default: "ĐÃ XỬ LÝ",
    mail_res_subject: "Tiêu đề:",
    mail_res_sender: "Người gửi / nguồn:",
    mail_res_attachments: "Tệp đính kèm:",
    mail_res_outcome: "Kết quả:",
    mail_download_eml: "Tải thư (.eml) đã xử lý",
    mail_kpi_total: "Tổng số Email đã kiểm tra",
    mail_kpi_flagged: "Email có PDF vượt ngưỡng hoặc khóa mật khẩu",
    mail_kpi_passed: "Email không bị giữ hoặc cách ly",
    mail_kpi_latency: "Thời gian xử lý trung bình",
    mail_table_caption: "Lịch sử kiểm tra email",
    mail_col_id: "Mã thư",
    mail_col_subject: "Tiêu đề thư",
    mail_col_sender: "Người gửi / nguồn",
    mail_col_attachments: "Tệp PDF đính kèm",
    mail_col_result: "Kết quả xử lý",
    mail_col_time: "Thời gian",
    mail_col_download: "Tải thư (.eml)",
    mail_empty_row: "Chưa có email (.eml) nào được kiểm tra trong phiên này.",
    siem_title: "Nhật ký hoạt động & tệp cách ly",
    siem_subtitle:
      "Theo dõi lịch sử các lần kiểm tra, làm sạch tệp, gỡ thử thành phần và danh sách bản gốc bị cách ly trong phiên hiện tại.",
    siem_tablist_aria: "Nhật ký và khu cách ly",
    siem_tab_feed: "Nhật ký hoạt động",
    siem_tab_vault: "Tệp đang cách ly",
    siem_export_btn: "Tải nhật ký (.json)",
    siem_kpi_total: "Tổng số hoạt động",
    siem_kpi_flagged: "Lần vượt ngưỡng cảnh báo",
    siem_kpi_disarmed: "Tệp đã làm sạch",
    siem_kpi_latency: "Thời gian xử lý trung bình",
    siem_avg_unmeasured: "Chưa đo",
    siem_col_id: "Mã ghi nhận",
    siem_col_time: "Thời điểm",
    siem_col_event: "Hoạt động",
    siem_col_file: "Tên tệp",
    siem_col_verdict: "Kết luận",
    siem_col_detail: "Chi tiết",
    siem_col_latency: "Thời gian xử lý",
    vault_col_name: "Tên tệp bị cách ly",
    vault_col_sha: "Mã SHA-256",
    vault_col_size: "Dung lượng",
    vault_col_time: "Thời điểm cách ly",
    vault_col_action: "Thao tác",
    footer_brand: "MalPDF DeepDetection • Kiểm tra an toàn và làm sạch tệp PDF",
    sr_announcer_label: "Thông báo trình đọc màn hình",
    toast_region_aria: "Thông báo hệ thống",
    integ_title: "Trung tâm Tích hợp & API Doanh nghiệp",
    integ_subtitle:
      "Kết nối trực tiếp bộ máy quét PDF-TransGraph v4.2 và làm sạch CDR với REST API v1, SDK, CI/CD SARIF, Cổng Email/ICAP, SIEM và tiện ích trình duyệt.",
    integ_docs_btn: "Tài liệu OpenAPI",
    integ_schema_btn: "Lược đồ JSON",
    integ_channels_heading: "Trạng thái trực tiếp các kênh tích hợp",
    integ_auth_label: "Chế độ xác thực:",
    integ_model_label: "Mô hình:",
    integ_status_checking: "ĐANG KIỂM TRA",
    integ_status_online: "ONLINE",
    integ_status_offline: "OFFLINE",
    integ_auth_public: "Công khai (Public Open)",
    integ_auth_apikey: "Bắt buộc API Key",
    integ_auth_unknown: "Không khả dụng",
    integ_card_rest_title: "REST API v1 & SDK",
    integ_card_rest_desc:
      "Quét không trạng thái, làm sạch PDF tại chỗ và kiểm tra .eml qua HTTP/JSON, Python & JS SDK.",
    integ_card_cli_title: "CLI, Folder Guard & SARIF",
    integ_card_cli_desc: "Quét tự động trong GitHub/GitLab CI xuất SARIF 2.1.0 và giám sát thư mục tự làm sạch.",
    integ_card_daemons_title: "SMTP Relay & ICAP Proxy",
    integ_card_daemons_desc: "Chặn lọc trực tuyến Postfix ESMTP (10025→10026) và máy chủ Squid ICAP RFC 3507 (:1344).",
    integ_card_ext_title: "Chrome MV3, SIEM & Webhook",
    integ_card_ext_desc: "Tiện ích trình duyệt quét liên kết PDF, xuất nhật ký CEF/Syslog/OCSF/STIX và ký HMAC-SHA256.",
    integ_siem_title: "Xuất nhật ký SIEM trực tiếp theo phiên",
    integ_siem_subtitle: "Xem trước và tải xuống các sự kiện kiểm tra của riêng phiên hiện tại theo 4 chuẩn SIEM/SOAR.",
    integ_siem_format_aria: "Chọn định dạng xuất SIEM",
    integ_siem_download: "Tải tệp SIEM",
    integ_siem_copy_aria: "Sao chép dữ liệu xuất SIEM",
    integ_webhook_title: "Thử ký Webhook HMAC-SHA256 (Dry-Run)",
    integ_webhook_subtitle:
      "Tạo thử chữ ký X-MalPDF-Signature-256 và gói tin JSON an toàn (chỉ chạy thử, không lưu khóa vào trình duyệt).",
    integ_webhook_secret_label: "Khóa bí mật HMAC (chỉ dùng trong phiên, không lưu)",
    integ_webhook_secret_placeholder: "malpdf-demo-hmac-key",
    integ_webhook_event_label: "Loại sự kiện Webhook",
    integ_webhook_event_threat: "THREAT_DETECTED — Phát hiện PDF độc hại",
    integ_webhook_event_disarm: "DISARM_COMPLETED — Làm sạch CDR hoàn tất",
    integ_webhook_event_quarantine: "QUARANTINE_ISOLATED — Cách ly tệp gốc",
    integ_webhook_btn: "Chạy thử ký HMAC",
    integ_webhook_sig_label: "Chữ ký X-MalPDF-Signature-256:",
    integ_webhook_copy_aria: "Sao chép gói tin Webhook đã ký",
    integ_webhook_placeholder:
      'Bấm "Chạy thử ký HMAC" để gọi POST /api/v1/webhook/test (dry_run: true) và xem chữ ký X-MalPDF-Signature-256.',
    integ_blueprints_title: "Mẫu cấu hình & mã tích hợp 5 kênh (sẵn sàng sao chép)",
    integ_blueprints_subtitle:
      "Tự động điền địa chỉ máy chủ hiện tại. Chọn từng kênh để sao chép lệnh cURL, SDK, CLI, Postfix/Squid hoặc Chrome MV3.",
    integ_snippets_aria: "Các kênh mẫu mã tích hợp",
    integ_subtab_rest: "REST API v1 & cURL",
    integ_subtab_sdk: "Python & JS SDK",
    integ_subtab_cli: "CLI, Folder Guard & SARIF",
    integ_subtab_daemons: "Postfix SMTP & Squid ICAP",
    integ_subtab_chrome: "Chrome Extension (MV3)",
    integ_copy_rest_aria: "Sao chép lệnh cURL REST API v1",
    integ_copy_sdk_py_aria: "Sao chép mã Python SDK",
    integ_copy_sdk_js_aria: "Sao chép mã JavaScript SDK",
    integ_copy_cli_aria: "Sao chép lệnh CLI, Folder Guard và SARIF",
    integ_copy_daemons_aria: "Sao chép lệnh Postfix SMTP và Squid ICAP",
    integ_copy_chrome_aria: "Sao chép hướng dẫn cài đặt Chrome Extension MV3",
    integ_chrome_steps_title: "Cài đặt nhanh Chrome / Edge Manifest V3",
    integ_chrome_step1:
      "1. Mở chrome://extensions (hoặc edge://extensions) và bật Chế độ nhà phát triển (Developer mode).",
    integ_chrome_step2:
      "2. Chọn Tải tiện ích đã giải nén (Load unpacked) và trỏ tới thư mục integrations/chrome_extension/.",
    integ_chrome_step3:
      "3. Dán địa chỉ máy chủ hiện tại bên dưới vào hộp thoại tiện ích để quét liên kết PDF và làm sạch CDR 1 chạm.",
  },
  en: {
    page_title: "MalPDF DeepDetection | PDF Threat Analysis & CDR Sanitization",
    skip_to_main: "Skip to main content",
    brand_subtitle: "PDF Threat Detection & In-Place CDR",
    nav_aria: "Primary workspace navigation",
    tab_scan: "PDF Scanner",
    tab_graph: "Structure Graph",
    tab_cdr: "CDR Disarm",
    tab_mail: "Mail Gateway",
    tab_siem: "SIEM & Quarantine",
    tab_integrations: "API & SDK",
    telemetry_checking: "Checking server",
    telemetry_connecting: "Connecting",
    telemetry_ready: "Engine Ready",
    telemetry_offline: "Server unreachable",
    telemetry_unloaded: "Model unavailable",
    lang_toggle_text: "VI",
    lang_toggle_label: "Switch interface language to Vietnamese",
    theme_dark: "Dark",
    theme_light: "Light",
    theme_to_dark: "Switch to dark theme",
    theme_to_light: "Switch to light theme",
    dropzone_prompt_prefix: "Drop PDF files here, or ",
    dropzone_select_btn: "browse from your computer",
    dropzone_subtext: "Inspect malware indicators, auto-triggers, and hidden scripts inside PDF files. ",
    upload_max_hint: "Limit {mb} MB per file.",
    upload_badge: "Upload",
    btn_cancel: "Cancel",
    btn_queue_more_pdf: "+ Add",
    btn_queue_more_pdf_aria: "Add more PDF files to upload and scan in parallel",
    scan_step_1_upload: "1. Upload PDF to server",
    scan_step_1_done: "1. Upload complete",
    scan_step_2: "2. Static structure analysis & scoring",
    scan_phase_1_upload: "Phase 1/2 • Uploading PDF",
    scan_phase_1_prep: "Phase 1/2 • Preparing upload",
    scan_phase_2_analyze: "Phase 2/2 • Analyzing on server",
    scan_phase_parallel_both: "Parallel Upload & Scan • {done}/{total} done",
    scan_phase_parallel_upload: "Parallel Upload • {up} files",
    scan_phase_parallel_scan: "Parallel Scan • {done}/{total} done",
    queue_status_queued: "Queued",
    queue_status_preparing: "Preparing",
    queue_status_uploading: "Up {pct}%",
    queue_status_scanning: "Scanning",
    cancel_from_queue: "Cancel this file",
    scan_preparing_title: 'Preparing "{name}" for upload...',
    scan_preparing_sub: "Compressing PDF stream before upload to reduce transfer time...",
    scan_uploading_title: 'Uploading "{name}" to server...',
    scan_uploading_sub: "Sent {loaded} / {total} • ~{eta} remaining...",
    scan_uploading_sub_basic: "Sent {loaded} / {total} to server...",
    scan_uploaded_title: 'Analyzing structure & scoring "{name}"...',
    scan_uploaded_sub: "Extracting PDF object graph, static indicators, and unified 4-modality neural score...",
    scan_uploaded_sub_simple: "Sending file to analysis engine...",
    recent_scans_title: "Recent Scans",
    recent_scans_empty: "No files scanned in this session yet",
    files_count: "{n} files",
    delete_from_list: "Remove from list",
    pipeline_aria: "PDF inspection and sanitization workflow",
    step1_kicker: "Step 1 · Static Analysis",
    step1_title: "Unified 4-Modality Scoring",
    step1_body:
      "Inspects raw PDF byte streams directly to extract object graphs, statistical features, action sequences, and JavaScript/XFA signals without rendering or executing the file.",
    step2_kicker: "Step 2 · Explainable AI",
    step2_title: "Object DAG & Counterfactual Ablation",
    step2_body:
      "Traces structural references from /Catalog to active triggers, quantifies per-branch attribution, and runs counterfactual removal on an isolated copy.",
    step3_kicker: "Step 3 · In-Place CDR",
    step3_title: "Binary Sanitization & Email Gateway",
    step3_body:
      "Strips active triggers directly in place while preserving pages and extracted text, verifies visual page fidelity, and filters .eml attachments.",
    btn_quick_disarm: "Disarm PDF (CDR)",
    btn_open_graph: "Open Structure Graph",
    btn_export_forensics: "Export Report (.json)",
    kpi_verdict_label: "Classification Verdict",
    kpi_confidence_label: "Classifier separation margin",
    kpi_score_label: "Decision Score",
    kpi_score_label_neural: "Neural Decision Score",
    kpi_threshold_label: "Threshold {val}",
    kpi_ood_label: "Distribution Fit",
    kpi_ood_index: "OOD Score",
    kpi_file_speed_label: "File Info & Latency",
    kpi_server_time_unit: "server inference",
    pages_unit: "{n} pages",
    verdict_malicious: "Malicious",
    verdict_benign: "Benign",
    verdict_suspicious: "Suspicious",
    verdict_unavailable: "Unavailable",
    ood_in_dist: "In-Distribution",
    ood_out_dist: "Unusual (OOD)",
    ood_unmeasured: "Unmeasured",
    ood_badge_normal: "IN-DISTRIBUTION",
    ood_badge_ood: "OUT-OF-DISTRIBUTION",
    ood_badge_na: "UNMEASURED",
    tax_ring_label: "SIGNALS",
    tax_toggle_show: "Inspect 8 analyzer heads",
    tax_toggle_hide: "Hide analyzer details",
    tax_categories_label: "Primary Threat Categories",
    tax_families_label: "Observed Behavior Families",
    tax_behavior_label: "Structural File Traits",
    tax_mitre_label: "Mapped MITRE ATT&CK",
    tax_analyzers_heading: "Multi-Label Analyzer Breakdown (Static Signals & Neural Scores)",
    modality_heading: "Feature Modality Contributions",
    modality_graph: "PDF Object Graph (DAG)",
    modality_tabular: "Statistical & Structural Features",
    modality_action_ir: "Action Sequence & Execution IR",
    modality_ast: "JavaScript Syntax Tree (AST)",
    attack_path_label_active: "Observed Static Reference Path to Active Object",
    attack_path_label_structure: "PDF Structural Reference Path",
    js_heading: "Extracted JavaScript Code",
    js_count_unit: "{n} script(s)",
    js_entropy_label: "Entropy:",
    js_indicators_label: "Indicators:",
    js_indicators_none: "None",
    js_empty_msg: "No JavaScript snippets were observed in this PDF.",
    evidence_aria: "PDF forensic evidence views",
    ev_tab_components: "Model Attribution (XAI)",
    ev_tab_timeline: "Static Findings & Behavior Chain",
    ev_table_caption: "Quantitative multi-branch model attribution table",
    ev_col_component: "Component / Feature",
    ev_col_method: "Branch & Measurement",
    ev_col_score: "Attribution Magnitude",
    ev_col_action: "Inspect",
    ev_view_on_graph: "View on graph",
    ev_view_on_graph_arrow: "View on graph →",
    ev_no_attribution: "No quantitative model attribution measurements are available for this scan.",
    ev_timeline_title: "Observed Static Findings & Reference Mappings",
    xai_proof_title: "XAI Faithfulness Metrics & Measurement Coverage",
    xai_metric_fidelity: "Fidelity",
    xai_metric_comp: "Comprehensiveness",
    xai_metric_sparsity: "Sparsity",
    xai_metric_lipschitz: "Lipschitz Stability",
    xai_metric_graph_cov: "Graph Node Coverage",
    xai_metric_tab_cov: "Tabular Coverage",
    not_measured: "Not measured",
    not_applicable: "N/A",
    ai_card_title: "Summary & AI Q&A",
    ai_card_subtitle: "Scan explanation and remediation guidance",
    ai_tablist_aria: "AI explanation and Q&A tabs",
    ai_tab_explain: "Explanation",
    ai_tab_chat: "AI Q&A",
    ai_exec_heading: "Executive Summary",
    ai_exec_placeholder: "Upload a PDF to review its risk assessment and structural evidence summary.",
    ai_card_0_default: "Model Score",
    ai_card_1_default: "Structural Signals",
    ai_card_2_default: "CDR Sanitization",
    ai_no_data: "No data yet.",
    ai_points_heading: "Key Observed Findings",
    ai_remediation_heading: "Recommended Action",
    ai_remediation_placeholder:
      "If warnings or suspicious signals are detected, run CDR Disarm to produce a clean copy before viewing.",
    ai_model_select_aria: "Select AI model",
    ai_opt_cloud: "Cloud AI",
    ai_opt_qwen: "Local AI (Qwen2.5-1.5B)",
    ai_opt_llama: "Local AI (Llama-3.2-1B)",
    ai_opt_server: "Dossier Explainer (Server)",
    ai_btn_init_local: "Load Local AI",
    ai_btn_ready_local: "Ready",
    ai_progress_loading: "Loading browser model...",
    ai_hw_fallback_title: "Local WebLLM is unsupported on this device — switched to server explainer",
    ai_hw_fallback_reason:
      "In-browser AI requires WebGPU and at least 4 GB RAM. You can still use Cloud AI or the server dossier explainer.",
    ai_presets_label: "Quick prompts:",
    ai_welcome_text: "Pick a suggested prompt above or ask your own question about the active PDF scan.",
    ai_input_label: "Ask a question about this PDF",
    ai_input_placeholder: "Ask a question about this PDF...",
    ai_send_btn: "Send",
    graph_title: "PDF Object Structure & Trigger Graph",
    graph_subtitle:
      "Visualizes the page tree, content streams, external links, and active trigger or JavaScript objects inside the document.",
    graph_flow_title: "Active Trigger Objects & Notable Components",
    graph_flow_no_file: "No file loaded",
    graph_flow_empty: "Upload a PDF to inspect active trigger objects in the structure graph.",
    legend_catalog: "PDF Root (/Catalog)",
    legend_trigger: "Active Triggers & JavaScript",
    legend_pages: "Page Tree & Document Pages",
    legend_content: "Text & Image Content",
    legend_links: "Web Links / Annotations",
    graph_click_hint: "Click any node on the graph to inspect its metadata and payload on the right.",
    graph_total_nodes: "Total nodes:",
    graph_total_edges: "Edges:",
    graph_controls_btn: "Controls",
    graph_controls_title: "Graph Display Controls",
    graph_controls_close: "Close display controls",
    graph_layout_label: "Layout Mode",
    graph_mode_network: "Network",
    graph_mode_tree: "Hierarchical",
    graph_filter_section: "Filters & Physics",
    graph_compact_title: "Compact multi-page tree",
    graph_compact_on: "On · Collapse large page trees",
    graph_compact_off: "Off · Show all pages",
    graph_threat_title: "Show suspicious branches only",
    graph_threat_all: "Showing all graph branches",
    graph_threat_only: "Filtering suspicious branches only",
    graph_threat_only_empty: "On · No suspicious branches",
    graph_no_threat_branch_title: "No suspicious graph branches",
    graph_no_threat_branch_desc:
      "No automatic trigger, embedded script, or suspicious link branches were observed in this PDF's structure graph.",
    graph_no_threat_branch_ablated_desc:
      "All suspicious branches were excised on the test copy. Turn off the filter to view the full structure graph.",
    graph_show_all_branches_btn: "Turn off suspicious-branch filter",
    graph_physics_title: "Force-directed physics",
    graph_physics_on: "Enabled",
    graph_physics_off: "Paused",
    graph_fit_btn: "Fit View",
    graph_fit_aria: "Fit graph to viewport",
    graph_reset_btn: "Reset",
    graph_empty_title: "No graph to display yet",
    graph_empty_desc: 'Upload a PDF in the "PDF Scanner" tab first to explore its internal object graph.',
    graph_back_scan: "Back to PDF Scanner",
    hud_badge_default: "OBJ",
    hud_title_default: "Component Inspector",
    hud_subtitle_default: "Select a node on the graph to inspect",
    hud_status_default: "INFO",
    hud_what_heading: "What does this component do?",
    hud_what_default: "Click any node on the left graph to review its role and structural purpose.",
    hud_role_label: "Document Role",
    hud_size_label: "Data Size",
    hud_entropy_label: "Byte Entropy",
    hud_saliency_label: "Node Attribution Score",
    hud_snippet_heading: "Object Payload",
    hud_snippet_preview: "Preview",
    hud_snippet_default: "Select a node on the left graph to inspect its internal content.",
    ablation_heading: "Counterfactual Ablation",
    ablation_reset_btn: "Restore Graph",
    ablation_desc:
      "Rescore the PDF after removing this trigger on an isolated copy or masking the node from model input.",
    ablation_run_btn: "Run Ablation Test",
    ablation_btn_unready: "Select a component node on the graph before running an ablation test",
    ablation_result_title: "Ablation Result",
    ablation_scope_default: "Ablation scope: --",
    ablation_prob_before: "Score before",
    ablation_prob_after: "Score after ablation",
    ablation_prob_delta: "Score delta",
    ablation_strip_remaining: "Test-strip remaining triggers",
    ablation_latency_default: "Ablation latency: -- ms",
    cdr_title: "PDF Content Disarm & Reconstruction (CDR)",
    cdr_subtitle:
      "Removes active triggers and executable scripts directly in place, verifying page count and extracted text integrity before release.",
    cdr_select_other: "Choose another PDF",
    cdr_mode_label: "CDR mode",
    cdr_mode_full: "Standard Disarm (Full CDR)",
    cdr_mode_minimal: "Counterfactual Minimal Cut (CF-CDR)",
    cdr_btn_run: "Disarm PDF Now",
    cdr_btn_unready: "Upload a PDF file before running CDR sanitization",
    cdr_before_heading: "ORIGINAL PDF",
    cdr_before_waiting: "AWAITING FILE",
    cdr_label_filename: "File name:",
    cdr_label_assessment: "Assessment:",
    cdr_label_triggers: "Items to review:",
    cdr_label_size: "File size:",
    cdr_orig_unselected: "No file selected",
    cdr_after_heading: "SANITIZED COPY",
    cdr_after_waiting: "NOT SANITIZED",
    cdr_label_clean_name: "Sanitized file:",
    cdr_label_rescan: "Post-CDR rescan:",
    cdr_label_removed: "Removed items:",
    cdr_label_pages: "Pages preserved:",
    cdr_label_text: "Text integrity:",
    cdr_label_ssim: "Visual similarity (SSIM):",
    cdr_not_run: "Not run",
    cdr_footer_waiting: "Awaiting CDR",
    cdr_btn_download: "Download Sanitized PDF",
    cdr_diff_heading: "Sanitized Object Audit Matrix",
    cdr_diff_summary_zero: "0 items removed",
    cdr_diff_caption: "Post-CDR object modifications",
    cdr_col_location: "PDF Location",
    cdr_col_type: "Component Type",
    cdr_col_reason: "Removal Reason",
    cdr_col_method: "Action Taken",
    cdr_col_status: "Status",
    cdr_col_integrity: "Visual Integrity",
    cdr_diff_empty: 'Click "Disarm PDF Now" above to sanitize the PDF and review the object-level audit table.',
    cdr_sha_heading: "SHA-256 Integrity Digests",
    cdr_sha_orig: "Original:",
    cdr_sha_clean: "Sanitized:",
    btn_copy: "Copy",
    cdr_visual_title: "Before & After Visual Page Comparison",
    cdr_visual_subtitle: "Compare rendered pages side-by-side to verify typography, layout, and images after CDR.",
    cdr_view_side: "Side-by-Side",
    cdr_view_slider: "Split Slider",
    cdr_prev_page: "◀ Prev",
    cdr_next_page: "Next ▶",
    cdr_page_indicator: "Page {cur} / {total}",
    cdr_retry_preview: "Retry Preview Render",
    cdr_orig_pane: "Original PDF",
    cdr_orig_sub: "Before CDR",
    cdr_orig_placeholder: "Select a PDF to preview the original page.",
    cdr_clean_pane: "Sanitized Copy",
    cdr_clean_badge: "Cleaned Output",
    cdr_clean_placeholder: 'Click "Disarm PDF Now" to preview the sanitized page.',
    cdr_running_overlay: "Sanitizing PDF structure...",
    cdr_slider_aria: "Before and after visual split slider",
    cdr_slider_title: "Drag slider to compare before & after",
    cdr_slider_desc: 'Click "Disarm PDF Now" to activate interactive before/after comparison.',
    cdr_slider_orig_tag: "Original",
    cdr_slider_clean_tag: "Sanitized",
    cdr_slider_hint: "Drag the ◀▶ handle across the page to compare original and sanitized renderings.",
    mail_title: "Email Gateway PDF Inspection & CDR (.eml)",
    mail_subtitle:
      "Upload an .eml email or test the currently open PDF inside an email envelope to score attachments and disarm risky PDFs.",
    mail_upload_btn: "Upload .eml / .pdf to inspect",
    mail_active_btn: "Test Mail Gateway with Active PDF",
    mail_active_unready: "Upload a PDF file before running Mail Gateway inspection",
    btn_refresh: "Refresh",
    mail_latest_heading: "Latest Email Inspection Result",
    mail_latest_badge_default: "PROCESSED",
    mail_res_subject: "Subject:",
    mail_res_sender: "Sender / Source:",
    mail_res_attachments: "Attachments:",
    mail_res_outcome: "Outcome:",
    mail_download_eml: "Download Processed Email (.eml)",
    mail_kpi_total: "Total Emails Inspected",
    mail_kpi_flagged: "Emails Flagged or Password-Locked",
    mail_kpi_passed: "Emails Delivered Clean",
    mail_kpi_latency: "Average Processing Latency",
    mail_table_caption: "Email inspection history",
    mail_col_id: "Mail ID",
    mail_col_subject: "Email Subject",
    mail_col_sender: "Sender / Source",
    mail_col_attachments: "PDF Attachments",
    mail_col_result: "Action Taken",
    mail_col_time: "Latency",
    mail_col_download: "Download (.eml)",
    mail_empty_row: "No email (.eml) files have been inspected in this session yet.",
    siem_title: "Activity Audit Log & Quarantine Vault",
    siem_subtitle:
      "Track scans, CDR disarm actions, counterfactual ablations, and quarantined originals from the current browser session.",
    siem_tablist_aria: "Audit logs and quarantine vault",
    siem_tab_feed: "Activity Log",
    siem_tab_vault: "Quarantine Vault",
    siem_export_btn: "Export Logs (.json)",
    siem_kpi_total: "Total Audit Events",
    siem_kpi_flagged: "Threshold Alerts",
    siem_kpi_disarmed: "Files Sanitized",
    siem_kpi_latency: "Average Processing Time",
    siem_avg_unmeasured: "Unmeasured",
    siem_col_id: "Event ID",
    siem_col_time: "Timestamp",
    siem_col_event: "Activity",
    siem_col_file: "File Name",
    siem_col_verdict: "Outcome",
    siem_col_detail: "Details",
    siem_col_latency: "Latency",
    vault_col_name: "Quarantined File",
    vault_col_sha: "SHA-256 Digest",
    vault_col_size: "File Size",
    vault_col_time: "Quarantined At",
    vault_col_action: "Actions",
    footer_brand: "MalPDF DeepDetection • PDF Threat Detection & In-Place CDR",
    sr_announcer_label: "Screen reader announcements",
    toast_region_aria: "System notifications",
    integ_title: "Enterprise Integrations & API Hub",
    integ_subtitle:
      "Connect the PDF-TransGraph v4.2 scanner and in-place CDR engine to REST API v1, SDKs, CI/CD SARIF, SMTP/ICAP gateways, SIEM feeds, and Chrome MV3.",
    integ_docs_btn: "OpenAPI Docs",
    integ_schema_btn: "OpenAPI JSON",
    integ_channels_heading: "Live Integration Channel Status",
    integ_auth_label: "Auth mode:",
    integ_model_label: "Model:",
    integ_status_checking: "CHECKING",
    integ_status_online: "ONLINE",
    integ_status_offline: "OFFLINE",
    integ_auth_public: "Public Open",
    integ_auth_apikey: "API Key Required",
    integ_auth_unknown: "Unavailable",
    integ_card_rest_title: "REST API v1 & SDKs",
    integ_card_rest_desc:
      "Stateless scanning, in-place CDR disarm, and .eml inspection over HTTP/JSON, Python & JS SDKs.",
    integ_card_cli_title: "CLI, Folder Guard & SARIF",
    integ_card_cli_desc: "Automated CI/CD scanning with OASIS SARIF 2.1.0 output and continuous inbox folder watching.",
    integ_card_daemons_title: "SMTP Relay & ICAP Proxy",
    integ_card_daemons_desc:
      "Inline Postfix ESMTP content filter (10025→10026) and RFC 3507 Squid ICAP server (:1344).",
    integ_card_ext_title: "Chrome MV3, SIEM & Webhook",
    integ_card_ext_desc: "Browser extension for PDF link checks, CEF/Syslog/OCSF/STIX feeds, and HMAC-SHA256 webhooks.",
    integ_siem_title: "Live Session SIEM Exporter",
    integ_siem_subtitle:
      "Preview and download audit events isolated to your current browser session in 4 SIEM/SOAR formats.",
    integ_siem_format_aria: "Select SIEM export format",
    integ_siem_download: "Download SIEM",
    integ_siem_copy_aria: "Copy SIEM export output",
    integ_webhook_title: "Dry-Run HMAC-SHA256 Webhook Signer",
    integ_webhook_subtitle:
      "Generate a live X-MalPDF-Signature-256 header and signed JSON payload safely in dry-run mode (secret is never saved to storage).",
    integ_webhook_secret_label: "HMAC signing secret (in-memory only, never stored)",
    integ_webhook_secret_placeholder: "malpdf-demo-hmac-key",
    integ_webhook_event_label: "Webhook event type",
    integ_webhook_event_threat: "THREAT_DETECTED — Malicious PDF flagged",
    integ_webhook_event_disarm: "DISARM_COMPLETED — CDR disarm completed",
    integ_webhook_event_quarantine: "QUARANTINE_ISOLATED — Original quarantined",
    integ_webhook_btn: "Run HMAC Dry-Run",
    integ_webhook_sig_label: "X-MalPDF-Signature-256:",
    integ_webhook_copy_aria: "Copy signed webhook output",
    integ_webhook_placeholder:
      'Click "Run HMAC Dry-Run" to call POST /api/v1/webhook/test (dry_run: true) and inspect X-MalPDF-Signature-256.',
    integ_blueprints_title: "5-Channel Copy-Ready Integration Blueprints",
    integ_blueprints_subtitle:
      "Automatically interpolated with the active server origin. Pick a channel to copy cURL, SDK, CLI, Postfix/Squid, or Chrome MV3 snippets.",
    integ_snippets_aria: "Integration code blueprint channels",
    integ_subtab_rest: "REST API v1 & cURL",
    integ_subtab_sdk: "Python & JS SDK",
    integ_subtab_cli: "CLI, Folder Guard & SARIF",
    integ_subtab_daemons: "Postfix SMTP & Squid ICAP",
    integ_subtab_chrome: "Chrome Extension (MV3)",
    integ_copy_rest_aria: "Copy REST API v1 cURL commands",
    integ_copy_sdk_py_aria: "Copy Python SDK snippet",
    integ_copy_sdk_js_aria: "Copy JavaScript SDK snippet",
    integ_copy_cli_aria: "Copy CLI, Folder Guard and SARIF commands",
    integ_copy_daemons_aria: "Copy Postfix SMTP and Squid ICAP commands",
    integ_copy_chrome_aria: "Copy Chrome Extension MV3 setup snippet",
    integ_chrome_steps_title: "Quick Install for Chrome / Edge Manifest V3",
    integ_chrome_step1: "1. Open chrome://extensions (or edge://extensions) and enable Developer mode.",
    integ_chrome_step2: "2. Click Load unpacked and select the integrations/chrome_extension/ directory.",
    integ_chrome_step3:
      "3. Paste the current server origin below into the extension popup for 1-click PDF scanning and CDR disarm.",
  },
};

export function t(key, vars = null, lang = appState.lang) {
  const norm = normalizeLang(lang);
  let out = DICT[norm]?.[key] ?? DICT.vi[key] ?? key;
  if (vars && typeof vars === "object") {
    for (const [k, v] of Object.entries(vars)) {
      out = out.replaceAll(`{${k}}`, String(v ?? ""));
    }
  }
  return out;
}

export function syncTableMobileLabels(tableEl) {
  if (!tableEl) return;
  const headers = Array.from(tableEl.querySelectorAll("thead th")).map((th) => {
    const label =
      th.dataset.colLabel ||
      th.querySelector(".sort-header-btn > span:first-child")?.textContent ||
      th.textContent ||
      "";
    return label.trim();
  });
  for (const row of tableEl.querySelectorAll("tbody tr")) {
    const cells = row.querySelectorAll("td");
    if (cells.length === 1 && cells[0].hasAttribute("colspan")) continue;
    cells.forEach((td, idx) => {
      if (headers[idx]) td.dataset.label = headers[idx];
    });
  }
}

export function applyStaticI18n(lang = appState.lang) {
  const norm = normalizeLang(lang);
  document.documentElement.lang = norm;
  document.title = t("page_title", null, norm);

  for (const el of document.querySelectorAll("[data-i18n]")) {
    const key = el.dataset.i18n;
    if (!key) continue;
    el.textContent = t(key, null, norm);
  }
  for (const el of document.querySelectorAll("[data-i18n-placeholder]")) {
    const key = el.dataset.i18nPlaceholder;
    if (key) el.setAttribute("placeholder", t(key, null, norm));
  }
  for (const el of document.querySelectorAll("[data-i18n-title]")) {
    const key = el.dataset.i18nTitle;
    if (key) el.setAttribute("title", t(key, null, norm));
  }
  for (const el of document.querySelectorAll("[data-i18n-aria-label]")) {
    const key = el.dataset.i18nAriaLabel;
    if (key) el.setAttribute("aria-label", t(key, null, norm));
  }
  for (const th of document.querySelectorAll("th[data-i18n-col]")) {
    const key = th.dataset.i18nCol;
    if (!key) continue;
    const translated = t(key, null, norm);
    th.dataset.colLabel = translated;
    const labelSpan = th.querySelector(".sort-header-btn > span:first-child");
    if (labelSpan) labelSpan.textContent = translated;
    else th.textContent = translated;
  }
  for (const table of document.querySelectorAll("table")) {
    syncTableMobileLabels(table);
  }

  const langBtn = document.getElementById("btn-lang-toggle");
  const langTxt = document.getElementById("lang-toggle-text");
  if (langTxt) langTxt.textContent = t("lang_toggle_text", null, norm);
  if (langBtn) {
    const lbl = t("lang_toggle_label", null, norm);
    langBtn.setAttribute("aria-label", lbl);
    langBtn.setAttribute("title", lbl);
  }

  const presetButtons = Array.from(document.querySelectorAll("[data-ai-preset]"));
  const presets = AI_PRESETS[norm] || AI_PRESETS.vi;
  presetButtons.forEach((btn, idx) => {
    const item = presets[idx];
    if (!item) return;
    btn.dataset.aiPreset = item.prompt;
    btn.textContent = item.label;
  });
  const welcomeP = document.querySelector('[data-ai-welcome="1"] p');
  if (welcomeP) welcomeP.textContent = t("ai_welcome_text", null, norm);
}

// =========================================================================
// CANONICAL CODE TRANSLATORS (TAXONOMY, FEATURES, AST, CDR, SIEM)
// =========================================================================

const TAXONOMY_HEAD_EN = {
  js_script_exec: {
    label: "Embedded JavaScript",
    category: "JavaScript Code",
    family: "JavaScript-bearing PDF",
    mitreName: "JavaScript Execution",
    mitreTactic: "Execution",
    desc: "Document contains embedded JavaScript inside the PDF object structure.",
  },
  auto_open_trigger: {
    label: "Auto-Open Action",
    category: "Automatic Trigger",
    family: "Auto-Triggered Document",
    mitreName: "User Execution: Malicious File",
    mitreTactic: "Execution",
    desc: "Contains keys configured to trigger automatically on document open or page events.",
  },
  obfuscated_payload: {
    label: "Obfuscated JavaScript",
    category: "Obfuscated Code",
    family: "Encoded / Obfuscated Script",
    mitreName: "Obfuscated Files or Information",
    mitreTactic: "Defense Evasion",
    desc: "Scripts use encoding, character assembly, string folding, or dynamic eval() patterns.",
  },
  buffer_loop_staging: {
    label: "JavaScript Buffer Loop",
    category: "Memory / Buffer Staging",
    family: "Loop-Heavy Script",
    mitreName: "Exploitation for Client Execution",
    mitreTactic: "Execution",
    desc: "Contains repeated string or buffer allocation loops inside JavaScript.",
  },
  active_form_or_exploit: {
    label: "Active XFA Form / Exploit API",
    category: "PDF Reader Exploit Surface",
    family: "XFA Form & Reader API",
    mitreName: "Exploitation for Client Execution",
    mitreTactic: "Execution",
    desc: "Uses dynamic XFA forms or PDF viewer APIs historically linked to reader CVEs.",
  },
  embedded_dropper_or_launch: {
    label: "Embedded File / /Launch",
    category: "Dropper & External Command",
    family: "Embedded Payload or /Launch",
    mitreName: "Embedded Payloads",
    mitreTactic: "Defense Evasion / Execution",
    desc: "Embeds secondary files inside the PDF or invokes external applications via /Launch.",
  },
  suspicious_uri_redirect: {
    label: "Suspicious URI / Form Submit",
    category: "External Link & Credential Phishing",
    family: "URI Redirect / SubmitForm",
    mitreName: "Phishing: Spearphishing Link",
    mitreTactic: "Initial Access",
    desc: "Contains external /URI redirection or /SubmitForm data exfiltration actions.",
  },
  structural_parser_evasion: {
    label: "Structural Parser Anomaly",
    category: "Structural Evasion",
    family: "Malformed Stream / Parser Anomaly",
    mitreName: "Structural Parser Manipulation",
    mitreTactic: "Defense Evasion",
    desc: "Triggered decompression anomalies, excessive expansion ratios, or parser differentials.",
  },
};

const CATEGORY_EN = {
  trojan: "JavaScript Code",
  pdfexp: "Auto-Action / Memory Staging",
  "obfuscated-js": "Obfuscated Script",
  exploit: "PDF Reader Exploit Surface",
  dropper: "Embedded File / External Launch",
  phishing: "External Link & Form Submission",
  "structural-evasion": "Structural Parser Anomaly",
};

const FAMILY_EN = {
  pdfjs: "JavaScript-bearing PDF",
  autoaction: "Auto-Triggered PDF",
  "obfuscated-script": "Obfuscated Script",
  "memory-staging": "Loop / Buffer Staging",
  "reader-exploit": "XFA & Reader API Exploit",
  "dropper-launch": "Embedded Dropper / /Launch",
  "uri-redirect": "URI Redirect / SubmitForm",
  "structural-anomaly": "Malformed / Evasive Stream",
};

const BEHAVIOR_TAG_EN = {
  pdf: "PDF Document",
  "js-embedded": "Contains JavaScript",
  autoaction: "Auto-runs on open",
  "names-js": "JavaScript Catalog (/Names)",
  obfuscated: "Obfuscated strings or code",
  "heap-staging": "JavaScript loop staging",
  "cve-exploit": "Matches reader CVE pattern",
  "launch-action": "External /Launch action",
  "embedded-file": "Embedded file attachment",
  xfa: "Dynamic XFA form",
  acroform: "Interactive AcroForm",
  "submit-form": "Form data submission",
  "uri-links": "Contains web links",
  "object-streams": "Object streams (/ObjStm)",
  encrypted: "Encrypted / Password-protected",
  "stream-anomaly": "Stream decoding anomaly",
  "high-entropy": "High binary entropy",
};

const MITRE_EN = {
  "T1059.007": { name: "JavaScript Execution", tactic: "Execution" },
  "T1204.002": { name: "Malicious File Auto-Trigger", tactic: "Execution" },
  T1027: { name: "Obfuscated Files or Information", tactic: "Defense Evasion" },
  "T1027.006": { name: "Structural Parser Evasion", tactic: "Defense Evasion" },
  "T1027.009": { name: "Embedded Payloads / Launch", tactic: "Defense Evasion" },
  T1203: { name: "Exploitation for Client Execution", tactic: "Execution" },
  "T1566.002": { name: "Spearphishing Link / Form Redirect", tactic: "Initial Access" },
};

export function translateTaxonomyHead(head, lang = appState.lang) {
  if (!head) return { label: "--", desc: "" };
  if (!isEn(lang)) {
    return {
      label: head.label_vi || head.code_name || head.id || "--",
      desc: head.desc_vi || "",
    };
  }
  const entry = TAXONOMY_HEAD_EN[head.id];
  return {
    label: entry?.label || head.code_name || head.id || "--",
    desc: entry?.desc || "",
  };
}

export function translateTaxonomyCategory(cat, lang = appState.lang) {
  if (!isEn(lang)) return cat.label_vi || cat.code || "--";
  const code = String(cat?.code || "").trim();
  if (/^cve-\d{4}-\d+$/i.test(code)) return `${code.toUpperCase()} Vulnerability`;
  return CATEGORY_EN[code] || TAXONOMY_HEAD_EN[code]?.category || cat.label_en || code || "--";
}

export function translateTaxonomyFamily(fam, lang = appState.lang) {
  if (!isEn(lang)) return fam.label_vi || fam.code || "--";
  const code = String(fam?.code || "").trim();
  if (code === "gnn-structural") return "Anomalous PDF Structure";
  if (/^cve-\d{4}-\d+$/i.test(code)) return `${code.toUpperCase()} Exploit`;
  return FAMILY_EN[code] || TAXONOMY_HEAD_EN[code]?.family || fam.label_en || code || "--";
}

export function translateBehaviorTag(tag, lang = appState.lang) {
  const code = typeof tag === "string" ? tag : tag?.code || tag?.tag || "";
  if (!isEn(lang)) return (typeof tag === "object" && tag?.label_vi) || code;
  return BEHAVIOR_TAG_EN[code] || (typeof tag === "object" && tag?.label_en) || code;
}

export function translateMitreItem(m, lang = appState.lang) {
  const id = String(m?.id || m?.technique_id || "").trim();
  if (!isEn(lang)) {
    return {
      id,
      name: m?.name_vi || m?.name || id,
      tactic: m?.tactic_vi || m?.tactic || "",
    };
  }
  const entry = MITRE_EN[id];
  return {
    id,
    name: entry?.name || m?.name_en || m?.name || id,
    tactic: entry?.tactic || m?.tactic_en || m?.tactic || "",
  };
}

export function translateTaxonomyOverview(taxonomy, isMal, lang = appState.lang) {
  if (!taxonomy) return { title: "--", summary: "--" };
  if (!isEn(lang)) {
    return {
      title: taxonomy.threat_title_vi || taxonomy.threat_label || "--",
      summary: _cleanEvidenceTextVi(taxonomy.summary_vi || ""),
    };
  }
  const heads = Array.isArray(taxonomy.ml_label_predictions) ? taxonomy.ml_label_predictions : [];
  const active = heads.filter((h) => h?.detected);
  const observed = heads.filter((h) => h?.evidence_status === "observed");
  const primary = observed[0] || active[0];
  let title;
  if (primary && TAXONOMY_HEAD_EN[primary.id]) {
    title = TAXONOMY_HEAD_EN[primary.id].label;
  } else if (taxonomy.detected_count > 0) {
    title = taxonomy.threat_label || "Multi-Signal PDF Risk";
  } else if (isMal) {
    title = "Elevated Neural Risk Profile";
  } else {
    title = "Standard Clean PDF Structure";
  }

  let summary;
  if (observed.length > 0) {
    const names = observed
      .slice(0, 3)
      .map((h) => translateTaxonomyHead(h, "en").label)
      .join(", ");
    summary = `Observed static indicators across ${observed.length}/${heads.length || 8} analyzer heads: ${names}.`;
  } else if (active.length > 0) {
    const names = active
      .slice(0, 3)
      .map((h) => translateTaxonomyHead(h, "en").label)
      .join(", ");
    summary = `Multi-label model scored ${active.length}/${heads.length || 8} heads above threshold (${names}); verify static observations below.`;
  } else {
    summary = `No active threat taxonomy head exceeded threshold across ${heads.length || 8} static and neural analyzers.`;
  }
  return { title, summary };
}

const TABULAR_FEATURE_LABELS = {
  file_size: ["Dung lượng tệp", "File size"],
  PdfSize: ["Dung lượng tệp", "PDF file size"],
  page_count: ["Số trang tài liệu", "Page count"],
  Pages: ["Số trang tài liệu", "Page count"],
  object_count: ["Tổng số đối tượng PDF", "PDF object count"],
  stream_count: ["Số luồng dữ liệu (stream)", "Stream count"],
  endstream_count: ["Số thẻ đóng luồng", "Endstream count"],
  xref_count: ["Số bảng tham chiếu (xref)", "Cross-reference table count"],
  trailer_count: ["Số phần kết (trailer)", "Trailer count"],
  startxref_count: ["Số thẻ startxref", "startxref marker count"],
  lexical_JS: ["Số khóa /JS", "/JS keyword count"],
  lexical_JavaScript: ["Số khóa /JavaScript", "/JavaScript keyword count"],
  lexical_OpenAction: ["Khóa tự mở /OpenAction", "/OpenAction trigger count"],
  lexical_AA: ["Khóa sự kiện /AA", "/AA additional action count"],
  lexical_Launch: ["Khóa lệnh ngoài /Launch", "/Launch action count"],
  lexical_EmbeddedFile: ["Khóa tệp nhúng /EmbeddedFile", "/EmbeddedFile count"],
  lexical_AcroForm: ["Biểu mẫu /AcroForm", "/AcroForm count"],
  lexical_Acroform: ["Biểu mẫu /AcroForm", "/AcroForm count"],
  lexical_XFA: ["Biểu mẫu động /XFA", "/XFA dynamic form count"],
  lexical_ObjStm: ["Luồng đối tượng /ObjStm", "/ObjStm object stream count"],
  lexical_URI: ["Liên kết ngoài /URI", "/URI link count"],
  lexical_Encrypt: ["Khóa mã hóa /Encrypt", "/Encrypt dictionary count"],
  lexical_JBIG2Decode: ["Bộ lọc ảnh /JBIG2Decode", "/JBIG2Decode filter count"],
  lexical_RichMedia: ["Đa phương tiện /RichMedia", "/RichMedia count"],
  raw_entropy: ["Độ hỗn loạn nhị phân toàn tệp", "Whole-file byte entropy"],
  js_entropy: ["Độ hỗn loạn mã JavaScript", "JavaScript string entropy"],
  js_per_obj: ["Mật độ JavaScript trên đối tượng", "JavaScript per PDF object"],
  density_obj_stream_ratio: ["Tỷ lệ đối tượng trên luồng", "Object-to-stream density"],
  byte_image_file_encoded_ratio: ["Tỷ lệ byte đã mã hóa", "Encoded byte ratio"],
  byte_image_file_persisted_ratio: ["Mật độ lưu trữ luồng nhị phân", "Persisted stream byte ratio"],
  graph_num_nodes: ["Số nút đồ thị đối tượng", "Object graph node count"],
  graph_num_edges: ["Số cạnh liên kết đồ thị", "Object graph edge count"],
  graph_max_depth: ["Độ sâu cây đối tượng", "Object graph max depth"],
  ast_node_count: ["Tổng nút cây cú pháp AST", "JavaScript AST node count"],
  ast_max_depth: ["Độ sâu lồng nhau AST", "JavaScript AST max depth"],
  ast_loop_count: ["Số vòng lặp trong AST", "JavaScript AST loop count"],
  ast_has_loop: ["Cờ vòng lặp JavaScript", "JavaScript loop indicator"],
  js_has_deobf_call: ["Cờ hàm giải mã / làm rối JS", "JS deobfuscation call indicator"],
  raw_escaped_name_candidates: ["Tên khóa thoát mã hex (#XX)", "Hex-escaped PDF name count"],
  effective_uri_count: ["Số liên kết ngoài thực tế", "Effective external URI count"],
  effective_embedded_or_launch: ["Tệp nhúng hoặc /Launch thực tế", "Effective embedded/launch count"],
};

export function translateTabularFeatureName(featureName, lang = appState.lang) {
  const code = String(featureName || "").trim();
  const entry = TABULAR_FEATURE_LABELS[code];
  if (entry) return isEn(lang) ? entry[1] : entry[0];
  const readable = code.replace(/^lexical_/, "/").replace(/_/g, " ");
  return readable || code;
}

const AST_TOKEN_LABELS = {
  CallExpression: ["Lời gọi hàm (CallExpression)", "Function Call (CallExpression)"],
  MemberExpression: ["Truy cập thuộc tính (MemberExpression)", "Property Access (MemberExpression)"],
  Literal: ["Hằng chuỗi / số (Literal)", "String / Numeric Literal"],
  Identifier: ["Định danh biến (Identifier)", "Identifier Reference"],
  VariableDeclarator: ["Khai báo biến (VariableDeclarator)", "Variable Declaration"],
  BinaryExpression: ["Biểu thức ghép / toán tử (BinaryExpression)", "Binary / Concat Expression"],
  AssignmentExpression: ["Phép gán giá trị (AssignmentExpression)", "Assignment Expression"],
  ForStatement: ["Vòng lặp for (ForStatement)", "For Loop (ForStatement)"],
  WhileStatement: ["Vòng lặp while (WhileStatement)", "While Loop (WhileStatement)"],
  IfStatement: ["Rẽ nhánh điều kiện (IfStatement)", "Conditional Branch (IfStatement)"],
  FunctionDeclaration: ["Định nghĩa hàm (FunctionDeclaration)", "Function Declaration"],
  FunctionExpression: ["Biểu thức hàm (FunctionExpression)", "Function Expression"],
  NewExpression: ["Khởi tạo đối tượng (NewExpression)", "Object Instantiation (NewExpression)"],
  ArrayExpression: ["Khởi tạo mảng (ArrayExpression)", "Array Expression"],
  ObjectExpression: ["Khởi tạo từ điển (ObjectExpression)", "Object Literal"],
  EvalCall: ["Thực thi động eval()", "Dynamic eval() Call"],
};

export function translateAstToken(tokenName, lang = appState.lang) {
  const code = String(tokenName || "").trim();
  const entry = AST_TOKEN_LABELS[code];
  if (entry) return isEn(lang) ? entry[1] : entry[0];
  return code || "--";
}

// =========================================================================
// SUBVIEW 1: QUANTITATIVE MODEL ATTRIBUTION (XAI)
// =========================================================================

function formatCoverageRatio(measured, total, lang) {
  if (!Number.isInteger(total) || total < 0) {
    return { text: t("not_measured", null, lang), measured: false };
  }
  if (total === 0) {
    return { text: t("not_applicable", null, lang), measured: false };
  }
  if (!Number.isInteger(measured) || measured < 0 || measured > total) {
    return { text: t("not_measured", null, lang), measured: false };
  }
  const pct = ((measured / total) * 100).toFixed(0);
  return { text: `${measured}/${total} (${pct}%)`, measured: true };
}

export function buildXaiProofSummary(dossier, lang = appState.lang) {
  const norm = normalizeLang(lang);
  const metrics = dossier?.xai_metrics && typeof dossier.xai_metrics === "object" ? dossier.xai_metrics : {};
  const cov = dossier?.xai_coverage && typeof dossier.xai_coverage === "object" ? dossier.xai_coverage : {};

  const fmtUnitRatioPct = (v) =>
    isFiniteMetric(v) && v >= 0 && v <= 1
      ? { text: `${(v * 100).toFixed(1)}%`, measured: true }
      : { text: t("not_measured", null, norm), measured: false };
  const fmtPercentPoints = (v) =>
    isFiniteMetric(v) && v >= 0 && v <= 100
      ? { text: `${v.toFixed(1)}%`, measured: true }
      : { text: t("not_measured", null, norm), measured: false };
  const fmtNonNegativeFloat = (v) =>
    isFiniteMetric(v) && v >= 0
      ? { text: v.toFixed(3), measured: true }
      : { text: t("not_measured", null, norm), measured: false };

  const fid = fmtUnitRatioPct(metrics.fidelity_score);
  const comp = fmtUnitRatioPct(metrics.comprehensiveness_drop);
  const spar = fmtPercentPoints(metrics.sparsity_index);
  const lip = fmtNonNegativeFloat(metrics.lipschitz_stability);
  const nodeCov = formatCoverageRatio(cov.nodes_measured, cov.nodes_total, norm);
  const tabCov = formatCoverageRatio(cov.tabular_features_measured, cov.tabular_features_total, norm);

  const items = [
    { key: "fidelity", label: t("xai_metric_fidelity", null, norm), valueText: fid.text, measured: fid.measured },
    {
      key: "comprehensiveness",
      label: t("xai_metric_comp", null, norm),
      valueText: comp.text,
      measured: comp.measured,
    },
    { key: "sparsity", label: t("xai_metric_sparsity", null, norm), valueText: spar.text, measured: spar.measured },
    { key: "lipschitz", label: t("xai_metric_lipschitz", null, norm), valueText: lip.text, measured: lip.measured },
    {
      key: "graph_cov",
      label: t("xai_metric_graph_cov", null, norm),
      valueText: nodeCov.text,
      measured: nodeCov.measured,
    },
    { key: "tab_cov", label: t("xai_metric_tab_cov", null, norm), valueText: tabCov.text, measured: tabCov.measured },
  ];
  return {
    items,
    hasAnyMeasured: items.some((item) => item.measured),
  };
}

function humanizeGraphNodeRef(refRaw, roleRaw, nodeMeta, lang) {
  const en = isEn(lang);
  const ref = String(refRaw || "").trim();
  const role = String(roleRaw || "").trim();
  const combined = `${ref} ${role}`;

  let title;
  if (combined.includes("names_js") || combined.includes("/Names/JavaScript")) {
    title = en ? "JavaScript Name Tree (/Names/JavaScript)" : "Danh mục kịch bản (/Names/JavaScript)";
  } else if (combined.includes("action:open_action/JS") || combined.includes("script:action:open_action")) {
    title = en ? "JavaScript at /OpenAction → /JS" : "Mã JavaScript tại /OpenAction → /JS";
  } else if (combined.includes("action:aa/JS") || combined.includes("script:action:aa")) {
    title = en ? "JavaScript at /AA → /JS" : "Mã JavaScript tại /AA → /JS";
  } else if (combined.includes("/OpenAction") || combined.includes("open_action")) {
    title = en ? "Auto-Open Action (/OpenAction)" : "Khóa tự động chạy khi mở (/OpenAction)";
  } else if (combined.includes("/AA") || combined.includes("action:aa")) {
    title = en ? "Additional Auto-Action (/AA)" : "Khóa hành động bổ sung (/AA)";
  } else if (combined.includes("Catalog") || combined.includes("/Trailer/Root") || ref === "obj_1 0 R") {
    title = en ? "Document Root (/Catalog)" : "Đối tượng gốc tài liệu (/Catalog)";
  } else if (combined.includes("annot_") || combined.includes("/Annot")) {
    title = en ? "Page Annotation / Link (/Annot)" : "Chú thích / Liên kết trên trang (/Annot)";
  } else {
    title = role || ref || (en ? "PDF Object Node" : "Đối tượng PDF");
  }

  const subParts = [];
  if (ref) subParts.push(ref);
  const byteSize = nodeMeta?.size_bytes ?? nodeMeta?.byte_size;
  if (isFiniteMetric(byteSize)) {
    subParts.push(`${Math.round(byteSize).toLocaleString(en ? "en-US" : "vi-VN")} B`);
  }
  if (nodeMeta && isFiniteMetric(nodeMeta.entropy)) {
    subParts.push(`H=${nodeMeta.entropy.toFixed(2)}`);
  }
  return {
    title,
    sub: subParts.join(" • ") || (en ? "Internal PDF object" : "Thành phần cấu trúc PDF"),
  };
}

function formatRawMetricValue(val) {
  if (!isFiniteMetric(val)) return "--";
  if (Number.isInteger(val)) return String(val);
  if (Math.abs(val) >= 100) return val.toFixed(1);
  return val.toFixed(3);
}

export function buildModelAttributionRows(dossier, graphNodes = [], lang = appState.lang) {
  const norm = normalizeLang(lang);
  const en = norm === "en";
  if (!dossier || typeof dossier !== "object") return [];

  const nodeLookup = new Map();
  if (Array.isArray(graphNodes)) {
    for (const n of graphNodes) {
      if (!n) continue;
      if (n.id) nodeLookup.set(String(n.id), n);
      if (n.obj_ref_str) nodeLookup.set(String(n.obj_ref_str), n);
    }
  }
  if (Array.isArray(dossier.trigger_objects)) {
    for (const tr of dossier.trigger_objects) {
      if (!tr) continue;
      const key = String(tr.object_id || tr.obj_ref_str || "");
      if (key && !nodeLookup.has(key)) nodeLookup.set(key, tr);
    }
  }

  const rows = [];

  // 1. Graph DAG Node Attributions (branchOrder = 3)
  const graphMethod = {
    occlusion: en ? "Graph • Input Occlusion (ONNX)" : "Đồ thị • Che đầu vào (ONNX)",
    gradient_input: en ? "Graph • Input Gradient (PyTorch)" : "Đồ thị • Gradient đầu vào (PyTorch)",
  }[dossier.xai_method];

  if (graphMethod && Array.isArray(dossier.cross_attention_matrix)) {
    for (const row of dossier.cross_attention_matrix) {
      if (!row || !isFiniteMetric(row.attention_score)) continue;
      const pct = Math.max(0, Math.min(100, row.attention_score * 100));
      const meta = nodeLookup.get(String(row.node_id || "")) || nodeLookup.get(String(row.source_obj_ref || ""));
      const info = humanizeGraphNodeRef(row.source_obj_ref, row.source_role, meta, norm);
      rows.push({
        branch: "graph",
        title: info.title,
        sub: info.sub,
        methodLabel: graphMethod,
        scoreText: `${en ? "Saliency" : "Ảnh hưởng nút"} ${pct.toFixed(1)}%`,
        scoreSub: row.impact_tier ? String(row.impact_tier) : "",
        sortValue: 3000 + pct,
        actionType: row.node_id ? "graph" : "metric",
        nodeId: row.node_id || "",
        inspectText: "",
      });
    }
  }

  // 2. Statistical / Tabular Feature Attributions (branchOrder = 2 for normalized share, 1.5 for raw score)
  if (Array.isArray(dossier.tabular_attributions)) {
    const tabItems = dossier.tabular_attributions
      .filter(
        (item) =>
          item && ((isFiniteMetric(item.impact_pct) && item.impact_pct >= 0) || isFiniteMetric(item.attribution_score)),
      )
      .slice(0, 6);
    for (const item of tabItems) {
      const hasShare = isFiniteMetric(item.impact_pct) && item.impact_pct >= 0;
      const dir =
        item.direction === "threat"
          ? en
            ? "+risk"
            : "+rủi ro"
          : item.direction === "benign"
            ? en
              ? "-risk"
              : "-rủi ro"
            : en
              ? "neutral"
              : "trung tính";
      const zStr = isFiniteMetric(item.z_score) ? ` • z=${item.z_score >= 0 ? "+" : ""}${item.z_score.toFixed(2)}` : "";
      const rawStr = isFiniteMetric(item.raw_value) ? `raw=${formatRawMetricValue(item.raw_value)}` : "";
      const meanStr = isFiniteMetric(item.train_mean) ? `μ=${formatRawMetricValue(item.train_mean)}` : "";
      const inspectParts = [rawStr, meanStr].filter(Boolean);
      const pct = hasShare ? Math.max(0, Math.min(100, item.impact_pct)) : 0;
      const rawAttr = isFiniteMetric(item.attribution_score) ? item.attribution_score : 0;
      const rawMag = Math.abs(rawAttr);
      const rawRank = (rawMag / (1 + rawMag)) * 499;
      rows.push({
        branch: "tabular",
        title: translateTabularFeatureName(item.feature_name, norm),
        sub: String(item.feature_name || ""),
        methodLabel: en ? "Tabular • Gradient × Input" : "Thống kê • Gradient × Đầu vào",
        scoreText: hasShare
          ? `${pct.toFixed(1)}% ${en ? "branch share" : "tỷ trọng nhánh"}`
          : `${en ? "Raw attr" : "Ảnh hưởng thô"} ${rawAttr >= 0 ? "+" : ""}${rawAttr.toFixed(4)}`,
        scoreSub: `${dir}${zStr}`,
        sortValue: hasShare ? 2000 + pct : 1500 + rawRank,
        actionType: "metric",
        nodeId: "",
        inspectText: inspectParts.join(" • ") || "--",
      });
    }
  }

  // 3. AST / Action-IR Token Attributions (branchOrder = 1, strictly model_attention measurements only)
  if (dossier.ast_token_attribution_source === "model_attention" && Array.isArray(dossier.ast_token_attributions)) {
    const astMethod = en ? "AST • Attention Weight" : "Cú pháp AST • Trọng số chú ý";
    const astItems = dossier.ast_token_attributions
      .filter(
        (item) =>
          item &&
          ((isFiniteMetric(item.normalized_pct) && item.normalized_pct >= 0) ||
            (isFiniteMetric(item.raw_attention) && item.raw_attention >= 0)),
      )
      .slice(0, 5);
    for (const item of astItems) {
      const pct =
        isFiniteMetric(item.normalized_pct) && item.normalized_pct >= 0
          ? Math.max(0, Math.min(100, item.normalized_pct))
          : Math.max(0, Math.min(100, item.raw_attention * 100));
      const tokenCode = String(item.token_type || item.node_type || item.token || item.name || "ASTNode");
      const countVal = isFiniteMetric(item.count) ? `count=${Math.round(item.count)}` : "";
      rows.push({
        branch: "ast",
        title: translateAstToken(tokenCode, norm),
        sub: tokenCode,
        methodLabel: astMethod,
        scoreText: `${pct.toFixed(1)}% ${en ? "branch share" : "tỷ trọng nhánh"}`,
        scoreSub: en ? "Model attention" : "Chú ý mô hình",
        sortValue: 1000 + pct,
        actionType: "metric",
        nodeId: "",
        inspectText: countVal || "--",
      });
    }
  }

  return rows;
}

// =========================================================================
// SUBVIEW 2: STATIC FINDINGS & BEHAVIOR CHAIN (ZERO XAI SALIENCY OVERLAP)
// =========================================================================

function isSuspiciousTriggerObj(tr) {
  if (!tr || typeof tr !== "object") return false;
  if (
    tr.action_role === "verified_benign_js" ||
    tr.action_role === "destination" ||
    tr.action_role === "benign_navigation" ||
    tr.action_role === "empty_aa"
  ) {
    return false;
  }
  return Boolean(tr.is_threat_trigger) || tr.kind === "script" || tr.kind === "filespec";
}

export function getCoverageLimitations(scanData, dossier, lang = appState.lang) {
  const en = isEn(lang);
  const reasons = [];
  if (!scanData || typeof scanData !== "object") {
    reasons.push(en ? "Scan payload missing" : "Thiếu dữ liệu lượt quét");
    return reasons;
  }
  if (scanData.prediction_available !== true) {
    reasons.push(en ? "Automated scoring unavailable" : "Chấm điểm tự động chưa khả dụng");
  }
  if (Array.isArray(scanData.prediction_blockers) && scanData.prediction_blockers.length > 0) {
    reasons.push(
      en
        ? `Prediction blockers: ${scanData.prediction_blockers.join(", ")}`
        : `Trở ngại phân tích: ${scanData.prediction_blockers.join(", ")}`,
    );
  } else if (!Array.isArray(scanData.prediction_blockers)) {
    reasons.push(en ? "Blocker metadata missing" : "Thiếu trạng thái trở ngại kiểm tra");
  }
  const enc = dossier?.encryption_analysis;
  if (!enc || typeof enc !== "object" || typeof enc.password_locked !== "boolean") {
    reasons.push(en ? "Encryption inspection metadata missing" : "Thiếu thông tin kiểm tra mã hóa tệp");
  } else {
    if (enc.password_locked === true || enc.is_password_locked === true) {
      reasons.push(
        en
          ? "PDF is password-locked (encrypted internal objects could not be inspected)"
          : "Tệp bị khóa mật khẩu (chưa thể giải mã cấu trúc đối tượng bên trong)",
      );
    }
    if (enc.graph_inspected !== true) {
      reasons.push(
        en
          ? "Parser did not confirm full object graph inspection"
          : "Trình phân tích chưa xác nhận đã duyệt đầy đủ đồ thị đối tượng",
      );
    }
    if (Array.isArray(enc.inspection_warnings) && enc.inspection_warnings.length > 0) {
      reasons.push(
        en
          ? `Parser inspection warnings: ${enc.inspection_warnings.join(", ")}`
          : `Cảnh báo trong quá trình duyệt cấu trúc: ${enc.inspection_warnings.join(", ")}`,
      );
    }
  }
  const limits = dossier?.codec_inspection_limits;
  if (Array.isArray(limits) && limits.length > 0) {
    const reasonsList = Array.from(
      new Set(limits.map((item) => String(item?.reason || item?.codec || "limit")).filter(Boolean)),
    ).slice(0, 4);
    const detail = reasonsList.length > 0 ? `: ${reasonsList.join(", ")}` : "";
    reasons.push(
      en
        ? `Resource/codec inspection hit safety limits (${limits.length})${detail}`
        : `Kiểm tra luồng/codec chạm giới hạn an toàn (${limits.length})${detail}`,
    );
  } else if (
    limits &&
    typeof limits === "object" &&
    (limits.truncated === true || (Array.isArray(limits.limit_reasons) && limits.limit_reasons.length > 0))
  ) {
    const detail =
      Array.isArray(limits.limit_reasons) && limits.limit_reasons.length > 0
        ? `: ${limits.limit_reasons.join(", ")}`
        : "";
    reasons.push(
      en ? `Resource/codec inspection truncated${detail}` : `Kiểm tra luồng/codec chạm giới hạn an toàn${detail}`,
    );
  }
  if (!dossier?.qr_analysis || typeof dossier.qr_analysis !== "object") {
    reasons.push(en ? "QR analysis missing" : "Thiếu kết quả kiểm tra mã QR");
  } else if (dossier.qr_analysis.coverage_complete !== true || typeof dossier.qr_analysis.images_scanned !== "number") {
    reasons.push(
      en ? "QR image inspection coverage was incomplete" : "Phạm vi kiểm tra ảnh mã QR chưa hoàn tất toàn bộ",
    );
  }
  const parsedNodeCount = Array.isArray(scanData.graph_nodes) ? scanData.graph_nodes.length : 0;
  if (parsedNodeCount <= 0) {
    reasons.push(en ? "Zero parsed static PDF objects recorded" : "Chưa ghi nhận đối tượng PDF tĩnh đã giải tích");
  }
  const missingChecks = [];
  if (!Array.isArray(dossier?.trigger_objects)) missingChecks.push("trigger_objects");
  if (!Array.isArray(dossier?.threat_scripts)) missingChecks.push("threat_scripts");
  if (!Array.isArray(dossier?.signature_matches)) missingChecks.push("signature_matches");
  if (
    !dossier?.js_semantics ||
    typeof dossier.js_semantics !== "object" ||
    typeof dossier.js_semantics.has_scripts !== "boolean" ||
    typeof dossier.js_semantics.is_verified_benign_js !== "boolean"
  ) {
    missingChecks.push("js_semantics");
  }
  if (!Array.isArray(dossier?.codec_anomalies)) missingChecks.push("codec_anomalies");
  if (!Array.isArray(dossier?.codec_inspection_limits)) missingChecks.push("codec_inspection_limits");
  if (
    !dossier?.differential_analysis ||
    typeof dossier.differential_analysis !== "object" ||
    typeof dossier.differential_analysis.has_differential_evasion !== "boolean" ||
    !Number.isInteger(dossier.differential_analysis.pypdf_pages) ||
    !Number.isInteger(dossier.differential_analysis.pikepdf_pages) ||
    !Array.isArray(dossier.differential_analysis.anomalies)
  ) {
    missingChecks.push("differential_analysis");
  }
  if (
    !dossier?.polyglot_analysis ||
    typeof dossier.polyglot_analysis !== "object" ||
    typeof dossier.polyglot_analysis.has_polyglot_payload !== "boolean" ||
    !Number.isInteger(dossier.polyglot_analysis.incremental_eof_count) ||
    dossier.polyglot_analysis.incremental_eof_count < 1
  ) {
    missingChecks.push("polyglot_analysis");
  }
  if (
    !dossier?.phishing_analysis ||
    typeof dossier.phishing_analysis !== "object" ||
    typeof dossier.phishing_analysis.has_phishing_threat !== "boolean" ||
    !Array.isArray(dossier.phishing_analysis.suspicious_uris)
  ) {
    missingChecks.push("phishing_analysis");
  }
  if (missingChecks.length > 0) {
    reasons.push(
      en
        ? `Incomplete static check metadata (${missingChecks.join(", ")})`
        : `Thiếu dữ liệu hoàn tất kiểm tra tĩnh (${missingChecks.join(", ")})`,
    );
  }
  return reasons;
}

export function hasCompletedStaticChecks(scanData, dossier) {
  if (!scanData || !dossier || typeof dossier !== "object") return false;
  return getCoverageLimitations(scanData, dossier, "en").length === 0;
}

function formatIndicatorList(codes, lang) {
  const table = isEn(lang) ? _INDICATOR_EN : _INDICATOR_VI;
  const unique = Array.from(new Set((codes || []).filter(Boolean).map(String)));
  return unique.map((c) => table[c] || c);
}

export function buildStaticBehaviorChain(scanData, lang = appState.lang) {
  const norm = normalizeLang(lang);
  const en = norm === "en";
  const dossier = scanData?.forensic_dossier;

  // State 1: Unavailable dossier
  if (!scanData || !dossier || typeof dossier !== "object") {
    return {
      state: "unavailable",
      stages: [
        {
          id: "static-unavailable",
          badge: en ? "Unavailable" : "Chưa có dữ liệu",
          title: en ? "Static Inspection Dossier Unavailable" : "Chưa có hồ sơ kiểm tra tĩnh chi tiết",
          description: en
            ? "Detailed static inspection records are unavailable for this scan payload."
            : "Chưa có hồ sơ kiểm tra tĩnh chi tiết cho lượt quét này.",
          severity: "secondary",
          tags: [en ? "No dossier" : "Thiếu hồ sơ"],
          targetNodeRef: "",
        },
      ],
    };
  }

  const taxonomy = scanData.threat_taxonomy || dossier.threat_taxonomy || {};
  const stages = [];
  let checkNum = 0;

  // Check 1: Entry & Auto-Triggers (Observed PDF Artifacts)
  const triggers = Array.isArray(dossier.trigger_objects) ? dossier.trigger_objects : [];
  const activeTriggers = triggers.filter(isSuspiciousTriggerObj);
  const benignNavTriggers = triggers.filter((tr) => tr && !isSuspiciousTriggerObj(tr));
  const xfa = dossier.xfa_analysis || {};
  const hasXfa = Boolean(
    xfa.present ||
      xfa.has_xfa ||
      xfa.xfa_present ||
      Number(xfa.javascript_count || 0) > 0 ||
      Number(xfa.formcalc_count || 0) > 0 ||
      (Array.isArray(xfa.scripts) && xfa.scripts.length > 0),
  );
  if (activeTriggers.length > 0 || hasXfa) {
    checkNum += 1;
    const refs = activeTriggers.slice(0, 5).map((tr) => {
      const inv = String(tr.invoker || tr.kind || "/Action");
      const ref = tr.obj_ref_str || tr.object_id || "";
      return ref ? `${inv} (${ref})` : inv;
    });
    const hasActivePath =
      dossier.attack_path_kind === "observed_active_object" &&
      typeof dossier.attack_path_string === "string" &&
      dossier.attack_path_string.includes("->");
    const descParts = [];
    if (activeTriggers.length > 0) {
      descParts.push(
        en
          ? `Observed ${activeTriggers.length} active PDF trigger object(s): ${refs.join(", ")}.`
          : `Ghi nhận ${activeTriggers.length} đối tượng kích hoạt tĩnh trong cấu trúc PDF: ${refs.join(", ")}.`,
      );
    }
    if (hasActivePath) {
      descParts.push(
        en
          ? `Observed static reference path to active object: ${dossier.attack_path_string}.`
          : `Chuỗi tham chiếu tĩnh tới đối tượng kích hoạt: ${dossier.attack_path_string}.`,
      );
    }
    if (hasXfa) {
      descParts.push(
        en
          ? "Dynamic XFA form definition (/AcroForm/XFA) is present in this document."
          : "Tệp chứa biểu mẫu động XFA (/AcroForm/XFA).",
      );
    }
    const tags = [en ? "Observed PDF artifact" : "Hiện vật PDF quan sát được"];
    for (const tr of activeTriggers.slice(0, 3)) {
      if (tr.invoker && !tags.includes(String(tr.invoker))) tags.push(String(tr.invoker));
    }
    if (hasXfa && !tags.includes("/XFA")) tags.push("/XFA");
    const primaryTarget = activeTriggers[0]?.object_id || activeTriggers[0]?.obj_ref_str || "";
    stages.push({
      id: "check-triggers",
      badge: en ? `${activeTriggers.length || 1} trigger(s)` : `${activeTriggers.length || 1} khóa kích hoạt`,
      title: en
        ? `Static Check ${checkNum}: Entry & Auto-Triggers`
        : `Hạng mục ${checkNum}: Khóa kích hoạt & Tự động chạy`,
      description: descParts.join(" "),
      severity: "critical",
      tags,
      targetNodeRef: primaryTarget,
    });
  }

  // Check 2: Script Deobfuscation & API Behavior (Observed Scripts)
  const scripts = Array.isArray(dossier.threat_scripts) ? dossier.threat_scripts : [];
  const jsSem = dossier.js_semantics && typeof dossier.js_semantics === "object" ? dossier.js_semantics : {};
  const verifiedBenignJs =
    jsSem.is_verified_benign_js === true &&
    scripts.length > 0 &&
    scripts.every((s) => s && s.is_verified_benign === true);
  if (scripts.length > 0) {
    checkNum += 1;
    const totalChars = scripts.reduce(
      (acc, s) =>
        acc +
        Number(
          s?.length_chars ?? s?.length ?? String(s?.raw_code_snippet || s?.raw_snippet || s?.snippet || "").length,
        ),
      0,
    );
    const entropies = scripts.map((s) => s?.entropy).filter(isFiniteMetric);
    const maxEnt = entropies.length > 0 ? Math.max(...entropies) : null;
    const indCodes = scripts.flatMap((s) =>
      Array.isArray(s?.dangerous_indicators)
        ? s.dangerous_indicators
        : Array.isArray(s?.indicators)
          ? s.indicators
          : [],
    );
    const indLabels = formatIndicatorList(indCodes, norm);
    const deobTechs = Array.from(
      new Set(scripts.flatMap((s) => (Array.isArray(s?.deobfuscation_techniques) ? s.deobfuscation_techniques : []))),
    );
    const descParts = [];
    if (verifiedBenignJs) {
      descParts.push(
        en
          ? `Extracted ${scripts.length} script(s) (${totalChars.toLocaleString("en-US")} chars) classified as verified benign document utility JavaScript.`
          : `Trích xuất ${scripts.length} đoạn mã (${totalChars.toLocaleString("vi-VN")} ký tự) được xác minh là JavaScript tiện ích lành tính của tài liệu.`,
      );
    } else {
      descParts.push(
        en
          ? `Extracted ${scripts.length} embedded JavaScript block(s) totaling ${totalChars.toLocaleString("en-US")} chars${maxEnt !== null ? ` (max entropy ${maxEnt.toFixed(2)})` : ""}.`
          : `Trích xuất ${scripts.length} đoạn mã JavaScript với tổng ${totalChars.toLocaleString("vi-VN")} ký tự${maxEnt !== null ? ` (entropy tối đa ${maxEnt.toFixed(2)})` : ""}.`,
      );
    }
    if (deobTechs.length > 0) {
      descParts.push(
        en
          ? `Static deobfuscation layers unpacked: ${deobTechs.map((x) => _cleanEvidenceTextVi(x)).join(", ")}.`
          : `Lớp làm rối đã bóc tách tĩnh: ${deobTechs.map((x) => _cleanEvidenceTextVi(x)).join(", ")}.`,
      );
    }
    if (indLabels.length > 0) {
      descParts.push(
        en ? `Observed API patterns: ${indLabels.join(", ")}.` : `Mẫu API quan sát được: ${indLabels.join(", ")}.`,
      );
    }
    const tags = [
      verifiedBenignJs
        ? en
          ? "Verified benign JS"
          : "JavaScript lành tính"
        : en
          ? "Observed script payload"
          : "Mã kịch bản quan sát được",
    ];
    if (maxEnt !== null) tags.push(`Entropy ${maxEnt.toFixed(2)}`);
    for (const c of Array.from(new Set(indCodes)).slice(0, 3)) tags.push(String(c));
    stages.push({
      id: "check-scripts",
      badge: verifiedBenignJs
        ? en
          ? "Benign JS"
          : "JS lành tính"
        : en
          ? `${scripts.length} script(s)`
          : `${scripts.length} đoạn mã`,
      title: en
        ? `Static Check ${checkNum}: Script Deobfuscation & API Behavior`
        : `Hạng mục ${checkNum}: Mã kịch bản & Hành vi API`,
      description: descParts.join(" "),
      severity: verifiedBenignJs ? "normal" : "critical",
      tags,
      targetNodeRef: scripts[0]?.parent_id || scripts[0]?.object_id || scripts[0]?.source_node_id || "",
    });
  }

  // Check 3: Signature Rules (Observed) & Mapped Reference Frameworks (CVE / MITRE)
  const sigMatches = Array.isArray(dossier.signature_matches) ? dossier.signature_matches : [];
  const cves = Array.isArray(taxonomy.matched_cves) ? taxonomy.matched_cves : [];
  const mitre = Array.isArray(taxonomy.mitre_attack) ? taxonomy.mitre_attack : [];
  if (sigMatches.length > 0 || cves.length > 0 || mitre.length > 0) {
    checkNum += 1;
    const descParts = [];
    if (sigMatches.length > 0) {
      const ruleIds = sigMatches
        .slice(0, 4)
        .map((m) => String(m?.rule_id || m?.id || m?.name || m))
        .join(", ");
      descParts.push(
        en
          ? `Static signature rules matched (${sigMatches.length}): ${ruleIds}.`
          : `Khớp ${sigMatches.length} quy tắc chữ ký tĩnh: ${ruleIds}.`,
      );
    }
    if (cves.length > 0) {
      const cveIds = cves
        .slice(0, 4)
        .map((c) => String(c?.cve_id || c?.id || c))
        .join(", ");
      descParts.push(
        en
          ? `Mapped CVE pattern references (not confirmed runtime exploitation): ${cveIds}.`
          : `Tham chiếu ánh xạ mẫu CVE (không phải bằng chứng thực thi thực tế): ${cveIds}.`,
      );
    }
    if (mitre.length > 0) {
      const mitreStr = mitre
        .slice(0, 4)
        .map((m) => {
          const loc = translateMitreItem(m, norm);
          return loc.id ? `${loc.id} (${loc.name})` : loc.name;
        })
        .join(", ");
      descParts.push(
        en
          ? `Mapped MITRE ATT&CK reference techniques: ${mitreStr}.`
          : `Kỹ thuật MITRE ATT&CK ánh xạ tham chiếu: ${mitreStr}.`,
      );
    }
    const tags = [];
    if (sigMatches.length > 0) tags.push(en ? "Static rule match" : "Khớp quy tắc tĩnh");
    if (cves.length > 0 || mitre.length > 0) tags.push(en ? "Mapped reference" : "Tham chiếu ánh xạ");
    for (const c of cves.slice(0, 2)) tags.push(String(c?.cve_id || c?.id || c));
    for (const m of mitre.slice(0, 2)) {
      const mid = String(m?.id || m?.technique_id || "");
      if (mid) tags.push(mid);
    }
    stages.push({
      id: "check-signatures",
      badge:
        sigMatches.length > 0
          ? en
            ? `${sigMatches.length} rule(s)`
            : `${sigMatches.length} quy tắc`
          : en
            ? "Mapped reference"
            : "Ánh xạ tham chiếu",
      title: en
        ? `Static Check ${checkNum}: Signature Rules & Mapped References`
        : `Hạng mục ${checkNum}: Quy tắc chữ ký & Khung tham chiếu`,
      description: descParts.join(" "),
      severity: sigMatches.length > 0 || cves.length > 0 ? "critical" : "primary",
      tags,
      targetNodeRef: "",
    });
  }

  // Check 4: External Links, QR Codes & Structural / Codec Anomalies
  const qr = dossier.qr_analysis || {};
  const qrUris =
    Array.isArray(qr.suspicious_uris) && qr.suspicious_uris.length > 0
      ? qr.suspicious_uris
      : Array.isArray(qr.decoded_uris)
        ? qr.decoded_uris
        : [];
  const phish = dossier.phishing_analysis || {};
  const suspUris = Array.isArray(phish.suspicious_uris) ? phish.suspicious_uris : [];
  const hasPhishing = Boolean(phish.has_phishing_threat) || suspUris.length > 0;
  const totalUris = Number(phish.total_uris ?? (Array.isArray(phish.uris) ? phish.uris.length : 0));
  const poly = dossier.polyglot_analysis || {};
  const isPolyglot = Boolean(
    poly.has_polyglot_payload || poly.is_polyglot || poly.outer_envelope_detected || poly.has_polyglot,
  );
  const codecAnoms = Array.isArray(dossier.codec_anomalies) ? dossier.codec_anomalies : [];
  const diffAnom = dossier.differential_analysis || {};
  const hasDiffDiscrepancy = Boolean(
    diffAnom.has_differential_evasion ||
      diffAnom.has_discrepancy ||
      diffAnom.parser_mismatch ||
      (Array.isArray(diffAnom.anomalies) && diffAnom.anomalies.length > 0),
  );
  const enc = dossier.encryption_analysis || {};
  const isEncrypted = Boolean(enc.is_encrypted || enc.encrypted || enc.password_locked || enc.is_password_locked);

  if (qrUris.length > 0 || hasPhishing || isPolyglot || codecAnoms.length > 0 || hasDiffDiscrepancy || isEncrypted) {
    checkNum += 1;
    const descParts = [];
    const tags = [en ? "Observed structural signal" : "Tín hiệu cấu trúc quan sát được"];
    if (qrUris.length > 0) {
      descParts.push(
        en
          ? `Decoded ${qrUris.length} QR code URI(s) embedded in document images.`
          : `Giải mã được ${qrUris.length} đường dẫn từ mã QR nhúng trong ảnh tài liệu.`,
      );
      tags.push("QR URI");
    }
    if (hasPhishing) {
      descParts.push(
        suspUris.length > 0
          ? en
            ? `Flagged ${suspUris.length} suspicious external URI(s) out of ${totalUris || suspUris.length} link(s).`
            : `Ghi nhận ${suspUris.length} liên kết ngoài đáng ngờ trên tổng ${totalUris || suspUris.length} liên kết.`
          : en
            ? "Phishing or suspicious credential redirection indicators were observed in document links."
            : "Ghi nhận dấu hiệu liên kết chuyển hướng hoặc thu thập thông tin đáng ngờ trong tài liệu.",
      );
      tags.push("/URI");
    }
    if (isEncrypted) {
      const locked = Boolean(enc.password_locked || enc.is_password_locked);
      descParts.push(
        locked
          ? en
            ? "PDF requires a user password; encrypted object streams cannot be unpacked."
            : "Tệp PDF yêu cầu mật khẩu người dùng; không thể giải mã các luồng đối tượng."
          : en
            ? "PDF uses encryption metadata (/Encrypt) unlocked with an empty or supplied password."
            : "Tệp PDF có từ điển mã hóa (/Encrypt) đã được mở bằng mật khẩu trống hoặc mật khẩu cung cấp.",
      );
      tags.push("/Encrypt");
    }
    if (isPolyglot) {
      descParts.push(
        en
          ? "Polyglot or outer non-PDF file signature detected around the PDF byte stream."
          : "Phát hiện cấu trúc đa định dạng (polyglot) hoặc phần đầu tệp lạ bao ngoài luồng PDF.",
      );
      tags.push("Polyglot");
    }
    if (codecAnoms.length > 0) {
      descParts.push(
        en
          ? `Detected ${codecAnoms.length} embedded media/font/codec anomaly(ies).`
          : `Phát hiện ${codecAnoms.length} bất thường trong luồng ảnh, phông chữ hoặc codec.`,
      );
      tags.push("Codec");
    }
    if (hasDiffDiscrepancy) {
      descParts.push(
        en
          ? "Parser differential check observed structural discrepancies between PDF parsers."
          : "Kiểm tra chênh lệch trình phân tích ghi nhận sai khác cấu trúc PDF.",
      );
      tags.push("Differential");
    }
    const severe = qrUris.length > 0 || hasPhishing || isPolyglot || codecAnoms.length > 0 || hasDiffDiscrepancy;
    stages.push({
      id: "check-external-structural",
      badge: severe ? (en ? "Anomaly observed" : "Có bất thường") : en ? "Structural note" : "Lưu ý cấu trúc",
      title: en
        ? `Static Check ${checkNum}: External Links, QR & Structural Anomalies`
        : `Hạng mục ${checkNum}: Liên kết ngoài, QR & Bất thường cấu trúc`,
      description: descParts.join(" "),
      severity: severe ? "primary" : "secondary",
      tags,
      targetNodeRef: "",
    });
  }

  // Coverage limitation check (always appended when incomplete, never hiding observed findings)
  const limitations = getCoverageLimitations(scanData, dossier, norm);
  if (limitations.length > 0) {
    stages.push({
      id: "static-coverage-limit",
      badge: en ? "Limited coverage" : "Kiểm tra giới hạn",
      title: en ? "Static Inspection Coverage Notice" : "Phạm vi kiểm tra tĩnh bị giới hạn",
      description: en
        ? `Some static checks were incomplete or blocked, so absence of other triggers cannot be certified: ${limitations.join("; ")}.`
        : `Một số hạng mục kiểm tra tĩnh chưa hoàn tất hoặc bị giới hạn nên chưa thể xác nhận sạch toàn phần: ${limitations.join("; ")}.`,
      severity: "primary",
      tags: [en ? "Coverage limit" : "Giới hạn độ phủ"],
      targetNodeRef: "",
    });
    return { state: "limited_coverage", stages };
  }

  // All required static checks completed with valid object coverage!
  if (stages.length > 0) {
    return { state: "observed_findings", stages };
  }

  const nodesTotal = Array.isArray(scanData.graph_nodes) ? scanData.graph_nodes.length : 0;
  const pagesCount = Number(scanData.pages_count || 1);
  const pdfVer = scanData.pdf_version ? `PDF ${scanData.pdf_version}` : "PDF";
  const navNote =
    benignNavTriggers.length > 0
      ? en
        ? ` (${benignNavTriggers.length} benign navigation/page destination key(s) only)`
        : ` (chỉ có ${benignNavTriggers.length} khóa điều hướng trang lành tính)`
      : "";

  if (scanData.verdict === "BENIGN") {
    return {
      state: "verified_clean",
      stages: [
        {
          id: "static-verified-clean",
          badge: en ? "Verified clean" : "Đã kiểm chứng sạch",
          title: en ? "Completed Static Structural Inspection" : "Hoàn tất kiểm tra cấu trúc tĩnh",
          description: en
            ? `Inspected ${nodesTotal} graph object(s) (${pagesCount} page(s), ${pdfVer}): 0 active auto-triggers${navNote}, 0 threat scripts, 0 signature rule matches, and 0 QR/polyglot/codec anomalies recorded across completed static checks.`
            : `Đã kiểm tra ${nodesTotal} đối tượng đồ thị (${pagesCount} trang, ${pdfVer}): ghi nhận 0 khóa tự chạy nguy hiểm${navNote}, 0 mã kịch bản độc hại, 0 quy tắc chữ ký khớp và 0 bất thường QR/polyglot/codec qua các bước kiểm tra tĩnh đã hoàn tất.`,
          severity: "normal",
          tags: [en ? "Completed checks" : "Kiểm tra đầy đủ", `${nodesTotal} ${en ? "objects" : "đối tượng"}`, pdfVer],
          targetNodeRef: "",
        },
      ],
    };
  }

  // Full coverage completed, 0 static triggers, but non-BENIGN verdict
  const verdictText =
    scanData.verdict === "MALICIOUS"
      ? t("verdict_malicious", null, norm)
      : scanData.verdict === "SUSPICIOUS"
        ? t("verdict_suspicious", null, norm)
        : String(scanData.verdict || t("verdict_unavailable", null, norm));
  const isNeuralSource = scanData.score_source === "neural_calibrated";
  const nonNeuralSourceLabel = scanData.score_source ? String(scanData.score_source) : "";
  const description = isNeuralSource
    ? en
      ? `Completed static inspection across ${nodesTotal} PDF objects with 0 active auto-triggers, 0 threat scripts, and 0 signature hits. The "${verdictText}" verdict is driven by calibrated neural structural/statistical features — inspect Model Attribution (XAI) for top contributors.`
      : `Đã hoàn tất kiểm tra tĩnh trên ${nodesTotal} đối tượng PDF: ghi nhận 0 khóa tự chạy, 0 đoạn mã nguy hiểm và 0 mẫu chữ ký khớp. Kết luận "${verdictText}" đến từ đặc trưng đồ thị/thống kê của mô hình — hãy đối chiếu thêm ở tab Độ ảnh hưởng mô hình (XAI).`
    : en
      ? `Completed static inspection across ${nodesTotal} PDF objects with 0 active auto-triggers, 0 threat scripts, and 0 signature hits. Recorded verdict is "${verdictText}"${nonNeuralSourceLabel ? ` (score source: ${nonNeuralSourceLabel})` : ""}.`
      : `Đã hoàn tất kiểm tra tĩnh trên ${nodesTotal} đối tượng PDF: ghi nhận 0 khóa tự chạy, 0 đoạn mã nguy hiểm và 0 mẫu chữ ký khớp. Kết luận được ghi nhận là "${verdictText}"${nonNeuralSourceLabel ? ` (nguồn quyết định: ${nonNeuralSourceLabel})` : ""}.`;
  const tags = [en ? "Completed checks" : "Kiểm tra đầy đủ"];
  if (isNeuralSource) {
    tags.push(en ? "Model-driven verdict" : "Kết luận từ đặc trưng mô hình");
  } else if (nonNeuralSourceLabel) {
    tags.push(nonNeuralSourceLabel);
  }
  return {
    state: "completed_no_static_triggers",
    stages: [
      {
        id: "static-no-triggers-non-benign",
        badge: en ? "No static triggers" : "Không có khóa kích hoạt tĩnh",
        title: en
          ? "Completed Static Checks — No Explicit Triggers Observed"
          : "Hoàn tất kiểm tra tĩnh — Không có khóa kích hoạt rõ ràng",
        description,
        severity: "primary",
        tags,
        targetNodeRef: "",
      },
    ],
  };
}

// =========================================================================
// CDR & SIEM TRANSLATORS
// =========================================================================

const CDR_TEXT_MAP_EN = {
  "Đã gỡ": "Removed",
  "Đã gỡ bỏ": "Removed",
  "Đã giữ": "Preserved",
  "Giữ nguyên": "Preserved",
  "Đã giữ nguyên": "Preserved",
  "An toàn": "Clean",
  "Cần kiểm tra": "Review",
  Đạt: "Verified",
  "Nguyên vẹn": "Intact",
  "Khóa kích hoạt": "Active Trigger",
  "Mã JavaScript": "JavaScript",
  "Tệp đính kèm": "Embedded File",
  "Liên kết đáng ngờ": "Suspicious URI",
  "Biểu mẫu XFA": "XFA Form",
  "Danh mục /Names": "/Names Catalog",
  "Biểu mẫu /AcroForm": "/AcroForm Dictionary",
  "Hành động tự chạy (/OpenAction)": "Auto-Open Action (/OpenAction)",
  "Tự chạy khi mở tệp PDF": "Configured to trigger on PDF open",
  "Gỡ bỏ hành động tự chạy": "Removed auto-open action",
  "Hành động tự động (/AA)": "Additional Auto-Action (/AA)",
  "Tự kích hoạt khi mở, đóng hoặc thao tác tệp": "Triggers on document open, close, or interaction events",
  "Gỡ bỏ hành động tự động": "Removed automatic action",
  "Danh mục JavaScript (/Names/JavaScript)": "JavaScript Name Tree (/Names/JavaScript)",
  "Lưu danh sách mã JavaScript trong tệp": "Stores document-level JavaScript entries",
  "Xóa danh mục JavaScript": "Removed JavaScript name tree",
  "Tệp đính kèm (/EmbeddedFiles)": "Embedded Files (/EmbeddedFiles)",
  "Tệp nhúng bên trong tài liệu PDF": "Embedded file payload inside PDF",
  "Gỡ bỏ tệp đính kèm": "Removed embedded files",
  "Biểu mẫu động (/XFA)": "Dynamic XFA Form (/XFA)",
  "Biểu mẫu XML động có thể kèm kịch bản": "Dynamic XML form that may carry executable scripts",
  "Loại bỏ biểu mẫu XFA": "Removed XFA form definition",
  "Hành động tự động trên trang (/AA)": "Page Auto-Action (/AA)",
  "Gỡ bỏ hành động trên trang": "Removed page auto-action",
  "Chú thích chứa tệp đính kèm hoặc nội dung đa phương tiện": "Annotation containing embedded files or media",
  "Gỡ bỏ chú thích khỏi trang": "Removed annotation from page",
  "Liên kết phủ nội dung trực quan (/URI)": "Visual Lure Overlay Link (/URI)",
  "Liên kết ngoài phủ vùng lớn trên trang ít văn bản": "External link covering a low-text visual lure region",
  "Gỡ bỏ hành động mở liên kết": "Removed external link action",
  "Vùng tương tác có gắn mã hoặc lệnh thực thi": "Interactive region bound to script or execution command",
  "Gỡ bỏ lệnh khỏi vùng tương tác": "Removed action from interactive region",
  "Mã JavaScript (/JS)": "JavaScript Entry (/JS)",
  "Đoạn mã JavaScript nhúng trong đối tượng": "JavaScript code embedded in PDF object",
  "Xóa đoạn mã JavaScript": "Removed embedded JavaScript",
  "Lệnh khởi chạy ngoài (/Launch)": "External Launch Action (/Launch)",
  "Lệnh khởi chạy ứng dụng ngoài trình đọc PDF (/Launch)": "External application launch command (/Launch)",
  "Xóa lệnh khởi chạy (/Launch)": "Removed /Launch command",
  "Khóa kích hoạt lồng nhau": "Nested Active Trigger Key",
  "Khóa kích hoạt nằm trong cấu trúc lồng nhau": "Active trigger key inside nested PDF structure",
  "Gỡ bỏ khóa kích hoạt": "Removed active trigger key",
  "Dữ liệu ngoài cấu trúc PDF": "Outer Non-PDF Payload",
  "Gỡ bỏ dữ liệu ngoài phần PDF khi ghi lại tệp": "Stripped outer non-PDF bytes during rewrite",
};

export function translateCdrField(val, lang = appState.lang) {
  const s = String(val || "").trim();
  if (!s || !isEn(lang)) return s || "--";
  if (CDR_TEXT_MAP_EN[s]) return CDR_TEXT_MAP_EN[s];
  const pageMatch = s.match(/^Trang\s+(\d+)$/i);
  if (pageMatch) return `Page ${pageMatch[1]}`;
  const pageTrigMatch = s.match(/^Tự kích hoạt khi mở hoặc chuyển trang\s+(\d+)$/i);
  if (pageTrigMatch) return `Triggers when opening or navigating page ${pageTrigMatch[1]}`;
  const regionMatch = s.match(/^Vùng tương tác trang\s+(\d+)$/i);
  if (regionMatch) return `Interactive region (Page ${regionMatch[1]})`;
  const annotTypeMatch = s.match(/^Chú thích\s*\((.+)\)$/i);
  if (annotTypeMatch) return `Annotation (${annotTypeMatch[1]})`;
  const regionTypeMatch = s.match(/^Vùng tương tác gắn hành động\s*\((.+)\)$/i);
  if (regionTypeMatch) return `Interactive Action (${regionTypeMatch[1]})`;
  if (/removed|stripped|excised/i.test(s)) return s;
  if (/gỡ khóa|xóa khóa/i.test(s)) return s.replace(/Đã gỡ khóa|Gỡ khóa|Xóa khóa/gi, "Removed key");
  if (/nguyên vẹn/i.test(s)) return "Intact";
  return s;
}

const SIEM_EVENT_EN = {
  SCAN_COMPLETED: "PDF Scan Completed",
  DISARM_COMPLETED: "CDR Sanitization Completed",
  QUARANTINE_ISOLATED: "Original File Quarantined",
  XAI_ABLATION: "Counterfactual Ablation Test",
  EML_INSPECTION: "Email Gateway Inspection (.eml)",
  JOB_CREATED: "Upload Job Received",
  STATUS_CHANGED: "Processing Status Updated",
  JOB_DELETED: "Removed from Recent Scans",
  PDF_SCAN: "PDF Scan",
  CDR_DISARM: "CDR Sanitization",
  EML_INSPECT: "Email Inspection",
  XAI_ABLATE: "Component Ablation",
  EMAIL_INSPECT: "Email Gateway Check",
  QUARANTINE: "Quarantine Action",
};

const SIEM_EVENT_VI = {
  SCAN_COMPLETED: "Kiểm tra tệp PDF",
  DISARM_COMPLETED: "Làm sạch tệp PDF (CDR)",
  QUARANTINE_ISOLATED: "Lưu bản gốc vào khu cách ly",
  XAI_ABLATION: "Gỡ thử thành phần trên bản sao",
  EML_INSPECTION: "Kiểm tra & làm sạch Email (.eml)",
  JOB_CREATED: "Tiếp nhận tệp tải lên",
  STATUS_CHANGED: "Cập nhật trạng thái xử lý",
  JOB_DELETED: "Xóa tệp khỏi danh sách",
  PDF_SCAN: "Kiểm tra tệp PDF",
  CDR_DISARM: "Làm sạch tệp PDF",
  EML_INSPECT: "Kiểm tra tệp Email",
  XAI_ABLATE: "Thử tách thành phần",
  EMAIL_INSPECT: "Kiểm tra Email",
  QUARANTINE: "Cách ly bản gốc",
};

const SIEM_VERDICT_EN = {
  MALICIOUS: "Above Threshold",
  BENIGN: "Below Threshold",
  PENDING: "Processing",
  UNAVAILABLE: "No Score",
  NOT_SCANNED: "No PDF to Inspect",
};

const SIEM_VERDICT_VI = {
  MALICIOUS: "Vượt ngưỡng",
  BENIGN: "Dưới ngưỡng",
  PENDING: "Đang xử lý",
  UNAVAILABLE: "Chưa có điểm",
  NOT_SCANNED: "Không có PDF để kiểm tra",
};

const SIEM_ACTION_EN = {
  CREATED: "Received",
  SCANNING: "Scanning",
  SCANNED: "Scanned",
  DISARMING: "Sanitizing",
  DISARMED: "Sanitized",
  ABLATED: "Ablated",
  DELETED: "Removed from Session",
  "Đang chờ kiểm tra": "Queued for scan",
  "Đang kiểm tra tệp": "Scanning PDF",
  "Đã kiểm tra xong": "Scan completed",
  "Đang làm sạch tệp": "Sanitizing PDF",
  "Đã làm sạch xong": "Sanitization completed",
  "Xử lý thất bại": "Processing failed",
  "Vượt ngưỡng cảnh báo": "Above alert threshold",
  "Dưới ngưỡng cảnh báo": "Below alert threshold",
  "Chưa có điểm đánh giá": "Score unavailable",
  "Không có khóa cần gỡ; đã xuất lại bản sạch": "0 triggers needed removal; clean copy saved",
  "Đã lưu vào khu cách ly": "Saved original to quarantine",
  "Đã xóa khỏi lịch sử": "Removed from scan history",
};

const SIEM_ACTION_VI = {
  CREATED: "Đã tiếp nhận",
  SCANNING: "Đang kiểm tra",
  SCANNED: "Đã kiểm tra",
  DISARMING: "Đang làm sạch",
  DISARMED: "Đã làm sạch",
  ABLATED: "Đã gỡ thử thành phần",
  DELETED: "Đã xóa khỏi phiên",
};

export function translateSiemEventType(evType, lang = appState.lang) {
  const code = String(evType || "").trim();
  return (isEn(lang) ? SIEM_EVENT_EN[code] : SIEM_EVENT_VI[code]) || code || "--";
}

export function translateSiemVerdict(verdict, lang = appState.lang) {
  const code = String(verdict || "").trim();
  return (isEn(lang) ? SIEM_VERDICT_EN[code] : SIEM_VERDICT_VI[code]) || code || "--";
}

export function translateSiemAction(action, lang = appState.lang) {
  const code = String(action || "").trim();
  if (!code) return "--";
  if (!isEn(lang)) return SIEM_ACTION_VI[code] || code;
  if (SIEM_ACTION_EN[code]) return SIEM_ACTION_EN[code];
  const removedMatch = code.match(/^Đã gỡ\s+(\d+)\s+khóa kích hoạt$/i);
  if (removedMatch) return `Removed ${removedMatch[1]} active trigger(s)`;
  const exciseMatch = code.match(/^Gỡ thử trên bản sao:\s*(.+?)\s*\(([+-]?[\d.]+)\s*điểm %\)$/i);
  if (exciseMatch) return `Excised on copy: ${exciseMatch[1]} (${exciseMatch[2]} pp)`;
  const maskMatch = code.match(/^Che nút trong mô hình:\s*(.+?)\s*\(([+-]?[\d.]+)\s*điểm %\)$/i);
  if (maskMatch) return `Masked node in model: ${maskMatch[1]} (${maskMatch[2]} pp)`;
  const statusMatch = code.match(/^Trạng thái:\s*(.+)$/i);
  if (statusMatch) return `Status: ${SIEM_ACTION_EN[statusMatch[1].trim()] || statusMatch[1].trim()}`;
  return code;
}
