# MalPDF DeepDetection — Thư mục Triển khai Production (ONNX Runtime)

Thư mục `production/` đóng gói dịch vụ kiểm tra PDF hợp nhất 4 phương thức (**PDF-TransGraph v4.2** `0` quy tắc ghi đè hậu kỳ `policy_fusion` + **PDFMultiLabelThreatNet v4** 8 nhãn + **PDFURILexicalHead v4** + **Mondrian Conformal v4** `alpha = 0,01`), giải thích XAI, làm sạch tệp tại chỗ với `pikepdf` (CDR & CF-CDR) và cổng kiểm tra Email (`.eml`) chạy hoàn toàn trên ONNX Runtime (không phụ thuộc `torch`).

> Tài liệu hướng dẫn triển khai và xử lý sự cố: [`docs/deployment_huggingface_and_onnx.md`](../docs/deployment_huggingface_and_onnx.md).

## 1. Cấu trúc thư mục

- `models/pdf_transgraph_v4.onnx`: Mô hình nhị phân hợp nhất 4 phương thức **PDF-TransGraph v4.2** (`Opset 17`, `14` đầu vào phi rẽ nhánh, `3,60 MiB` / `3.771.676` byte, `959.992` tham số: đồ thị DAG Shortest-Path Graphormer `23D` + `ActionSubgraphIR` `24D` + `29D` Regime-B Tabular + kênh chú ý chéo ngữ nghĩa `28D` `build_semantic_evidence_vector`; `score_source = "neural_calibrated"`, `raw_model_probability == malware_probability`, không dùng quy tắc ghi đè `policy_fusion`).
- `models/multilabel_threat_net_v4.onnx`: Mô hình phân loại đa nhãn **PDFMultiLabelThreatNet v4** (`Opset 17`, `3,84 MiB` / `4.022.990` byte, `988.721` tham số: đồ thị DAG `23D`, `ActionSubgraphIR` `24D`, `29D` Regime-B `log1p`-RobustScaled và `16` chỉ báo phụ bị chặn log).
- `models/uri_lexical_head_v4.onnx`: Đầu phân loại từ vựng URI **PDFURILexicalHead v4** (`Opset 17`, `186,3 KiB` / `190.723` byte, `46.977` tham số, `t_low = 0,5`, `t_high = 0,991`). Tổng dung lượng trọng số 3 mô hình ONNX là `7,62 MiB` (`7,70 MiB` trọn gói kèm hợp đồng).
- `configs/transgraph_v4_contract.json` & `configs/conformal_calibration_v4.json`: Khóa toàn vẹn mô hình `v4.2` (`T = 1,125508`, ngưỡng `0,146149`, LF SHA-256 `3c4ee6e9...`) và hiệu chuẩn Mondrian Conformal `v4` (`alpha = 0,01`, LF SHA-256 `b5cc81e7...`).
- `configs/onnx_manifest.json`: Bảng đối chiếu SHA-256 mô hình/hợp đồng, sai số logit so với PyTorch (`< 1e-5`) và số liệu suy luận thực tế.
- `configs/multilabel_threat_v4_contract.json`, `configs/uri_lexical_head_v4_contract.json` & `configs/tabular_scaler.json`: Hợp đồng chuẩn hóa log-Robust, ngưỡng kiểm soát FPR của 8 đầu dự đoán `v4` và đầu từ vựng URI `36D`.
- `onnx_engine.py`: Bộ máy suy luận `ONNXMalPDFScannerEngine` (trích xuất DAG/Action-IR/`28D` semantic thuần NumPy không cần PyTorch, tính XAI occlusion trên ONNX Runtime và làm sạch nhị phân tại chỗ bằng `pikepdf`).
- `onnx_taxonomy.py`: Bộ phân loại hành vi 8 nhãn `ONNXThreatTaxonomyClassifier`.
- `sidecar_9router.py` & `9router_space/hf_supervisor.mjs`: Sidecar loopback `9Router` tùy chọn phục vụ trợ lý Cloud AI kèm đồng bộ trạng thái mã hóa AES-256-GCM.
- `web_service.py`: Dịch vụ FastAPI (`production_router` và `app`) phục vụ giao diện web và API `/api/scan`, `/api/disarm`, `/api/xai/ablate`, `/api/gateway/inspect-eml`, `/favicon.ico`, `/env-config.js`.
- `app.py`: Điểm khởi chạy tương thích với **Hugging Face Spaces (ZeroGPU & CPU)** và Uvicorn độc lập.
- `Dockerfile` & `requirements.txt`: Cấu hình đóng gói container chỉ dùng `onnxruntime`.

## 2. Độ khớp ONNX Runtime (`PDF-TransGraph v4.2`)

- **Kiến trúc nhánh phẳng (`0` nút điều khiển rẽ nhánh `If`/`Loop`/`Scan`):** toàn bộ luồng đồ thị DAG, ma trận đường đi ngắn nhất, `ActionSubgraphIR` và khối chú ý chéo ngữ nghĩa `28D` chạy thuần trên toán tử ma trận Opset 17 (`14` đầu vào).
- **Độ khớp số học & hiệu năng CPU:** sai lệch logit cực đại so với PyTorch là `2,86e-6 < 1e-5` trên bộ đối chứng và 20 biến thể Phase 2 Byte Stress; suy luận tensor chuẩn hóa trên CPU đạt trung vị **`1,662 ms`** so với `5,502 ms` trên PyTorch (nhanh hơn **`3,31×`**), trùng khớp phán quyết và trạng thái Mondrian Conformal với PyTorch.

## 3. Chạy thử trực tiếp tại máy (Local)

```powershell
cd C:\Project\MalPDFDeepDetection

# Xuất lại mô hình ONNX (nếu cập nhật trọng số .npz/.pt mới)
.\.venv-windows-dev\Scripts\python.exe scripts\deploy\export_onnx_models.py

# Khởi chạy dịch vụ Production ONNX tại cổng 7860
.\.venv-windows-dev\Scripts\uvicorn.exe web_service:app --app-dir production --host 127.0.0.1 --port 7860
```

## 4. Đóng gói & Đẩy lên Hugging Face Spaces (`DrStone113/malpdfdetection`)

`production/app.py` đã khắc phục triệt để lỗi `No @spaces.GPU function detected during startup` trên hạ tầng **ZeroGPU** thông qua decorator `@spaces.GPU` cấp module kết hợp chu trình `demo.launch(prevent_thread_lock=True, ssr_mode=False)` chuẩn của Gradio và gắn `production_router.routes` lên đầu `demo.server_app`, đồng thời xử lý triệt để các đường dẫn `/favicon.ico`, `/env-config.js` và cảnh báo `TransformerEncoder`.

### Cách A: Chạy lệnh từ thư mục gốc `C:\Project\MalPDFDeepDetection` (Khuyên dùng)

```powershell
cd C:\Project\MalPDFDeepDetection
.\.venv-windows-dev\Scripts\python.exe scripts\deploy\prepare_hf_space.py --target-dir ..\malpdfdetection

cd ..\malpdfdetection
git lfs install
git add -A
git commit -m "Deploy ONNX Runtime production engine and fix ZeroGPU startup"
git push
```

### Cách B: Nếu đang đứng trong thư mục `C:\Project\malpdfdetection`

> Lưu ý: Không gọi trực tiếp `.\.venv\Scripts\python.exe` khi đang đứng ở `C:\Project\malpdfdetection` vì `.venv` nằm ở `C:\Project\MalPDFDeepDetection`.

```powershell
cd C:\Project\malpdfdetection
..\MalPDFDeepDetection\.venv-windows-dev\Scripts\python.exe ..\MalPDFDeepDetection\scripts\deploy\prepare_hf_space.py --target-dir .
git lfs install
git add -A
git commit -m "Deploy ONNX Runtime production engine and fix ZeroGPU startup"
git push
```
