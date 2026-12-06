# MalPDF DeepDetection Guard — Chrome / Edge Extension (Manifest V3)

Browser extension for static PDF threat scanning, Mondrian Conformal verdict inspection, 8-head taxonomy visibility, 1-click CEF telemetry copy, and fail-closed CDR sanitization against any MalPDF DeepDetection `/api/v1` server (Hugging Face Space Live or local deployment).

## Features

- **Right-click PDF link scanning (`contextMenus`):** Right-click any `http://` or `https://` `.pdf` link and select **Scan PDF with MalPDF DeepDetection**. Enforces `http:`/`https:` scheme checks, a `25 MiB` bounded download cap, and `%PDF-` magic header validation before calling `POST /api/v1/scan`. Updates the toolbar badge (`SAFE`, `RISK`, `LOCK`, or `ERR`).
- **Bilingual Soft-UI Popup (`VI` / `EN`, Light / Dark):**
  - Endpoint preset switcher (`HF Space Live`, `Local http://127.0.0.1:7860`, or custom `https://` / loopback URL) with live `GET /api/v1/capabilities` health status.
  - Optional `X-API-Key` stored strictly in `chrome.storage.session` (cleared when the browser closes; never written to `chrome.storage.local`).
  - Local PDF drag-and-drop / file picker and **Scan Active Tab PDF** button.
  - Verdict card showing calibrated probability, Mondrian Conformal prediction set, OOD status, 8-head threat taxonomy pills, **Copy CEF**, and **1-click Disarm & Download Safe PDF (CDR)** (`POST /api/v1/disarm?response_format=pdf`) with fail-closed `422` quarantine handling.
  - Direct link to `${endpoint}/ui` (**Open Full Forensic Dashboard**).

## Load Unpacked in Chrome or Microsoft Edge

1. Open `chrome://extensions` (Chrome) or `edge://extensions` (Edge).
2. Enable **Developer mode**.
3. Click **Load unpacked** and select `integrations/chrome_extension/`.
4. Click the extension toolbar icon to check connectivity against `https://drstone113-malpdfdetection.hf.space` or switch to your local `http://127.0.0.1:7860` server.

## Permissions & Security Design

| Manifest Field | Scope | Why It Is Needed |
| --- | --- | --- |
| `storage` | `chrome.storage.local` + `chrome.storage.session` | Stores non-sensitive preferences (`endpointUrl`, `lang`, `theme`, compact `lastScan`) in `local` and optional `apiKey` exclusively in ephemeral `session` storage. |
| `contextMenus` | Link context (`http://*/*.pdf*`, `https://*/*.pdf*`) | Adds the right-click **Scan PDF with MalPDF DeepDetection** menu item for PDF links. |
| `activeTab` | Active tab on user click | Reads the current tab URL when you click **Scan Active Tab PDF**. |
| `host_permissions` | `https://drstone113-malpdfdetection.hf.space/*`, `http://127.0.0.1/*`, `http://localhost/*` | Least-privilege API access for live Hugging Face Space and local `/api/v1/*` endpoints. |

- **Manifest V3 strict CSP:** No inline scripts, no inline event handlers, no `eval()`, and no `innerHTML` with untrusted content.
- **Ephemeral Service Worker:** Zero mutable module-level state; all async listeners use `async/await`, and `chrome.runtime.onMessage` returns `true` for async responses.
- **Zero `.png` binary assets:** Uses Chrome's default toolbar icon (omitting `"icons"`/`"default_icon"` per MV3 rules) and crisp inline SVG icons inside `popup.html`.
- **Cross-origin PDF links:** Because `host_permissions` is intentionally scoped to least-privilege API hosts, scanning a remote third-party PDF link directly requires that server to allow CORS or be fetched via a local download + drag-and-drop in the popup.

## Automated Verification

```powershell
# Standalone Playwright verification (in-process /api/v1 mock + real PDF fixtures)
node scripts/verify_chrome_extension.cjs

# Verification against a live MalPDF /api/v1 server
$env:MALPDF_API_BASE = "http://127.0.0.1:7860"
node scripts/verify_chrome_extension.cjs

# Full Python + MV3 manifest + service-worker + Playwright test suite
pytest tests/test_chrome_extension_mv3.py -q
```
