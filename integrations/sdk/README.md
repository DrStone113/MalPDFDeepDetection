# MalPDF DeepDetection SDKs (REST API v1)

Zero-dependency client libraries for the stateless MalPDF DeepDetection `/api/v1/*` service.

## Authentication

When the server sets `MALPDF_API_KEYS` (comma-separated keys), pass `api_key` / `apiKey` to send `X-API-Key` (or send `Authorization: Bearer <key>` directly over HTTP). When `MALPDF_API_KEYS` is unset, `/api/v1/*` operates in `public_open` mode and forces webhook `dry_run=true` with no outbound requests.

## Python SDK (stdlib-only)

File: `integrations/sdk/python/malpdf_client.py`

```python
from malpdf_client import MalPDFClient, MalPDFAPIError

client = MalPDFClient("http://127.0.0.1:7860", api_key=None, timeout=60.0)

caps = client.capabilities()
scan = client.scan_file("invoice.pdf")
print(scan["verdict"], scan["malware_probability"], scan["siem"]["cef"])

# Fail-closed CDR: returns verified BENIGN PDF bytes or raises MalPDFAPIError(422)
clean_pdf = client.disarm_file("invoice.pdf", output_path="invoice_clean.pdf")

# Email gateway & SIEM exports ("cef" | "syslog" | "ocsf" | "stix")
eml_report = client.inspect_eml_bytes(open("message.eml", "rb").read())
cef_lines = client.export_siem("cef", limit=50)
stix_bundle = client.export_siem("stix", limit=50)
```

## JavaScript / ESM SDK (Native `fetch`)

File: `integrations/sdk/js/malpdf-client.mjs`

```js
import { MalPDFClient } from "./malpdf-client.mjs";

const client = new MalPDFClient("http://127.0.0.1:7860", { apiKey: null });

const caps = await client.capabilities();
const scan = await client.scanFile("./invoice.pdf");
console.log(scan.verdict, scan.malware_probability, scan.siem.cef);

const cleanBytes = await client.disarmFile("./invoice.pdf", { responseFormat: "pdf" });
const stixBundle = await client.exportSiem("stix", { limit: 50 });
```

## Webhook Signature Verification

Outgoing webhooks include `X-MalPDF-Timestamp` and `X-MalPDF-Signature-256: sha256=<hex>`, computed as:

```text
HMAC-SHA256(secret, f"{timestamp}." + raw_request_body)
```
