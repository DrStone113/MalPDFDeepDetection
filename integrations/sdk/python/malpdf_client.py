from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import ProxyHandler, Request, build_opener, urlopen
import uuid


class MalPDFAPIError(RuntimeError):
    def __init__(
        self,
        status_code: int,
        detail: str,
        *,
        payload: Any = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(f"MalPDF API HTTP {status_code}: {detail}")
        self.status_code = int(status_code)
        self.detail = detail
        self.payload = payload
        self.headers = headers or {}


def _encode_multipart(
    file_field: str,
    filename: str,
    file_bytes: bytes,
    content_type: str,
    fields: dict[str, str] | None = None,
) -> tuple[bytes, str]:
    boundary = f"----MalPDFBoundary{uuid.uuid4().hex}"
    safe_name = Path(filename or "document.pdf").name.replace('"', "").replace("\r", "").replace("\n", "")
    parts: list[bytes] = []
    for key, val in (fields or {}).items():
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n{val}\r\n'.encode("utf-8"))
    parts.append(
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{file_field}"; filename="{safe_name}"\r\n'
        f"Content-Type: {content_type}\r\n\r\n".encode("utf-8")
    )
    parts.append(file_bytes)
    parts.append(f"\r\n--{boundary}--\r\n".encode("utf-8"))
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


class MalPDFClient:
    def __init__(self, base_url: str, api_key: str | None = None, timeout: float = 60.0) -> None:
        cleaned = str(base_url or "").strip().rstrip("/")
        parsed = urlsplit(cleaned)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("base_url must use http:// or https:// with a valid host")
        self.base_url = cleaned
        self.api_key = api_key
        self.timeout = float(timeout)
        self._is_loopback = (parsed.hostname or "").lower() in {"127.0.0.1", "localhost", "::1"}
        self._opener = build_opener(ProxyHandler({})) if self._is_loopback else None

    def _base_headers(self) -> dict[str, str]:
        headers = {"User-Agent": "malpdf-python-sdk/1.0"}
        if self.api_key:
            headers["X-API-Key"] = self.api_key
        return headers

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[bytes, dict[str, str]]:
        url = f"{self.base_url}{path}"
        if params:
            filtered = {k: str(v) for k, v in params.items() if v is not None}
            if filtered:
                url = f"{url}?{urlencode(filtered)}"
        req_headers = self._base_headers()
        if headers:
            req_headers.update(headers)
        req = Request(url, data=body, headers=req_headers, method=method)
        open_fn = self._opener.open if self._opener is not None else urlopen
        try:
            with open_fn(req, timeout=self.timeout) as resp:
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                return resp.read(), resp_headers
        except HTTPError as exc:
            try:
                raw_err = exc.read()
            except OSError:
                raw_err = b""
            err_headers = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
            payload: Any = None
            detail = exc.reason or "request_failed"
            try:
                payload = json.loads(raw_err.decode("utf-8"))
                if isinstance(payload, dict) and payload.get("detail"):
                    detail = str(payload["detail"])
            except Exception:
                text = raw_err.decode("utf-8", errors="replace").strip()
                if text:
                    detail = text[:256]
            raise MalPDFAPIError(exc.code, detail, payload=payload, headers=err_headers) from None

    def capabilities(self) -> dict[str, Any]:
        raw, _ = self._request("GET", "/api/v1/capabilities")
        return json.loads(raw.decode("utf-8"))

    def scan_bytes(
        self,
        pdf_bytes: bytes,
        *,
        filename: str = "document.pdf",
        explain: bool = False,
        password: str | None = None,
    ) -> dict[str, Any]:
        fields: dict[str, str] = {"explain": "true" if explain else "false"}
        if password is not None:
            fields["password"] = password
        body, content_type = _encode_multipart("file", filename, pdf_bytes, "application/pdf", fields=fields)
        raw, _ = self._request("POST", "/api/v1/scan", body=body, headers={"Content-Type": content_type})
        return json.loads(raw.decode("utf-8"))

    def scan_file(
        self,
        path: str | Path,
        *,
        explain: bool = False,
        password: str | None = None,
    ) -> dict[str, Any]:
        file_path = Path(path)
        return self.scan_bytes(
            file_path.read_bytes(),
            filename=file_path.name,
            explain=explain,
            password=password,
        )

    def disarm_bytes(
        self,
        pdf_bytes: bytes,
        *,
        filename: str = "document.pdf",
        mode: str = "full",
        response_format: str = "pdf",
        include_bytes: bool = False,
        password: str | None = None,
    ) -> bytes | dict[str, Any]:
        fields: dict[str, str] = {
            "mode": mode,
            "response_format": response_format,
            "include_bytes": "true" if include_bytes else "false",
        }
        if password is not None:
            fields["password"] = password
        body, content_type = _encode_multipart("file", filename, pdf_bytes, "application/pdf", fields=fields)
        raw, _ = self._request("POST", "/api/v1/disarm", body=body, headers={"Content-Type": content_type})
        if response_format.strip().lower() == "json":
            return json.loads(raw.decode("utf-8"))
        return raw

    def disarm_file(
        self,
        path: str | Path,
        *,
        output_path: str | Path | None = None,
        mode: str = "full",
        response_format: str = "pdf",
        include_bytes: bool = False,
        password: str | None = None,
    ) -> bytes | dict[str, Any]:
        file_path = Path(path)
        result = self.disarm_bytes(
            file_path.read_bytes(),
            filename=file_path.name,
            mode=mode,
            response_format=response_format,
            include_bytes=include_bytes,
            password=password,
        )
        if output_path is not None and isinstance(result, bytes):
            out = Path(output_path)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(result)
        return result

    def inspect_eml_bytes(
        self,
        eml_bytes: bytes,
        *,
        filename: str = "inbound.eml",
        response_format: str = "json",
        include_eml: bool = False,
    ) -> dict[str, Any] | bytes:
        fields = {
            "response_format": response_format,
            "include_eml": "true" if include_eml else "false",
        }
        body, content_type = _encode_multipart("file", filename, eml_bytes, "message/rfc822", fields=fields)
        raw, _ = self._request("POST", "/api/v1/gateway/inspect-eml", body=body, headers={"Content-Type": content_type})
        if response_format.strip().lower() == "eml":
            return raw
        return json.loads(raw.decode("utf-8"))

    def export_siem(self, fmt: str = "cef", *, limit: int = 100) -> str | dict[str, Any]:
        normalized = fmt.strip().lower()
        raw, _ = self._request("GET", "/api/v1/siem/export", params={"format": normalized, "limit": int(limit)})
        text = raw.decode("utf-8")
        if normalized == "stix":
            return json.loads(text)
        return text

    def test_webhook(
        self,
        *,
        target_url: str | None = None,
        secret: str | None = None,
        event_type: str = "THREAT_DETECTED",
        dry_run: bool = True,
    ) -> dict[str, Any]:
        payload = {
            "target_url": target_url,
            "secret": secret,
            "event_type": event_type,
            "dry_run": dry_run,
        }
        body = json.dumps(payload).encode("utf-8")
        raw, _ = self._request(
            "POST",
            "/api/v1/webhook/test",
            body=body,
            headers={"Content-Type": "application/json"},
        )
        return json.loads(raw.decode("utf-8"))
