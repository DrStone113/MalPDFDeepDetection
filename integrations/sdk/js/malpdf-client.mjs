export class MalPDFAPIError extends Error {
  constructor(statusCode, detail, payload = null) {
    super(`MalPDF API HTTP ${statusCode}: ${detail}`);
    this.name = "MalPDFAPIError";
    this.statusCode = statusCode;
    this.detail = detail;
    this.payload = payload;
  }
}

function toBlob(data, mimeType) {
  if (data instanceof Blob) {
    return data;
  }
  if (data instanceof Uint8Array || data instanceof ArrayBuffer) {
    return new Blob([data], { type: mimeType });
  }
  throw new TypeError("Expected Uint8Array, ArrayBuffer, or Blob");
}

async function readFileInput(fileOrPath, fallbackName, mimeType) {
  if (typeof fileOrPath === "string") {
    const { readFile } = await import("node:fs/promises");
    const { basename } = await import("node:path");
    const buf = await readFile(fileOrPath);
    return {
      blob: new Blob([buf], { type: mimeType }),
      filename: basename(fileOrPath) || fallbackName,
    };
  }
  if (fileOrPath instanceof Blob) {
    const name = typeof fileOrPath.name === "string" && fileOrPath.name ? fileOrPath.name : fallbackName;
    return { blob: fileOrPath, filename: name };
  }
  throw new TypeError("Expected file path string, File, or Blob");
}

export class MalPDFClient {
  constructor(baseUrl, { apiKey = null, timeoutMs = 60000, fetchImpl = globalThis.fetch } = {}) {
    const cleaned = String(baseUrl || "")
      .trim()
      .replace(/\/+$/, "");
    let parsed;
    try {
      parsed = new URL(cleaned);
    } catch {
      throw new Error("baseUrl must be a valid http:// or https:// URL");
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error("baseUrl must use http:// or https://");
    }
    if (typeof fetchImpl !== "function") {
      throw new Error("fetch implementation is required");
    }
    this.baseUrl = cleaned;
    this.apiKey = apiKey;
    this.timeoutMs = Number(timeoutMs) || 60000;
    this.fetchImpl = fetchImpl;
  }

  _headers(extra = {}) {
    const headers = { ...extra };
    if (this.apiKey) {
      headers["X-API-Key"] = this.apiKey;
    }
    return headers;
  }

  async _request(path, { method = "GET", params = null, body = null, headers = {}, expect = "json" } = {}) {
    const url = new URL(`${this.baseUrl}${path}`);
    if (params) {
      for (const [key, value] of Object.entries(params)) {
        if (value !== null && value !== undefined) {
          url.searchParams.set(key, String(value));
        }
      }
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    let response;
    try {
      response = await this.fetchImpl(url.toString(), {
        method,
        headers: this._headers(headers),
        body,
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }

    if (!response.ok) {
      let payload = null;
      let detail = response.statusText || "request_failed";
      const text = await response.text();
      try {
        payload = JSON.parse(text);
        if (payload && typeof payload === "object" && payload.detail) {
          detail = String(payload.detail);
        }
      } catch {
        if (text.trim()) {
          detail = text.trim().slice(0, 256);
        }
      }
      throw new MalPDFAPIError(response.status, detail, payload);
    }

    if (expect === "bytes") {
      return new Uint8Array(await response.arrayBuffer());
    }
    if (expect === "text") {
      return response.text();
    }
    return response.json();
  }

  async capabilities() {
    return this._request("/api/v1/capabilities");
  }

  async scanBytes(pdfBytes, { filename = "document.pdf", explain = false, password = null } = {}) {
    const form = new FormData();
    form.append("file", toBlob(pdfBytes, "application/pdf"), filename);
    form.append("explain", explain ? "true" : "false");
    if (password !== null && password !== undefined) {
      form.append("password", String(password));
    }
    return this._request("/api/v1/scan", { method: "POST", body: form, expect: "json" });
  }

  async scanFile(fileOrPath, options = {}) {
    const { blob, filename } = await readFileInput(fileOrPath, "document.pdf", "application/pdf");
    return this.scanBytes(blob, { ...options, filename: options.filename || filename });
  }

  async disarmBytes(
    pdfBytes,
    { filename = "document.pdf", mode = "full", responseFormat = "pdf", includeBytes = false, password = null } = {},
  ) {
    const form = new FormData();
    form.append("file", toBlob(pdfBytes, "application/pdf"), filename);
    form.append("mode", mode);
    form.append("response_format", responseFormat);
    form.append("include_bytes", includeBytes ? "true" : "false");
    if (password !== null && password !== undefined) {
      form.append("password", String(password));
    }
    const expect = String(responseFormat).toLowerCase() === "json" ? "json" : "bytes";
    return this._request("/api/v1/disarm", { method: "POST", body: form, expect });
  }

  async disarmFile(fileOrPath, options = {}) {
    const { blob, filename } = await readFileInput(fileOrPath, "document.pdf", "application/pdf");
    return this.disarmBytes(blob, { ...options, filename: options.filename || filename });
  }

  async inspectEmlBytes(emlBytes, { filename = "inbound.eml", responseFormat = "json", includeEml = false } = {}) {
    const form = new FormData();
    form.append("file", toBlob(emlBytes, "message/rfc822"), filename);
    form.append("response_format", responseFormat);
    form.append("include_eml", includeEml ? "true" : "false");
    const expect = String(responseFormat).toLowerCase() === "eml" ? "bytes" : "json";
    return this._request("/api/v1/gateway/inspect-eml", { method: "POST", body: form, expect });
  }

  async exportSiem(format = "cef", { limit = 100 } = {}) {
    const normalized = String(format || "cef")
      .trim()
      .toLowerCase();
    const expect = normalized === "stix" ? "json" : "text";
    return this._request("/api/v1/siem/export", {
      method: "GET",
      params: { format: normalized, limit },
      expect,
    });
  }

  async testWebhook({ targetUrl = null, secret = null, eventType = "THREAT_DETECTED", dryRun = true } = {}) {
    return this._request("/api/v1/webhook/test", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        target_url: targetUrl,
        secret,
        event_type: eventType,
        dry_run: dryRun,
      }),
      expect: "json",
    });
  }
}
