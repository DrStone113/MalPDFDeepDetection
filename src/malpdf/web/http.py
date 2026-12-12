import asyncio
import codecs
from collections.abc import Callable
from dataclasses import dataclass
import hashlib
from pathlib import Path
import secrets
from urllib.parse import quote, unquote
import zlib

from fastapi import APIRouter, HTTPException, Request, Response, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.routing import APIRoute
from python_multipart.exceptions import FormParserError
from python_multipart.multipart import MultipartParser, parse_options_header

PDF_MAGIC = b"%PDF-"
PDF_MAGIC_SEARCH_WINDOW = 1024
_FAST_FAIL_DRAIN_CAP_BYTES = 65536
_MAX_FORM_FIELD_BYTES = 65536
_MAX_BATCH_FILES = 128

STATIC_DIR = Path(__file__).parent / "static"
GRAPH_ASSET_PATH = "/assets/vis-network-10.1.5.min.js"
STATIC_ASSETS: dict[str, tuple[str, str, bool]] = {
    "/assets/dashboard.css": ("dashboard.css", "text/css", False),
    "/assets/dashboard-theme.css": ("dashboard-theme.css", "text/css", False),
    "/assets/dashboard-core.js": ("dashboard-core.js", "text/javascript", False),
    "/assets/dashboard-i18n.js": ("dashboard-i18n.js", "text/javascript", False),
    "/assets/dashboard-ai.js": ("dashboard-ai.js", "text/javascript", False),
    "/assets/dashboard-graph.js": ("dashboard-graph.js", "text/javascript", False),
    "/assets/dashboard-integrations.js": ("dashboard-integrations.js", "text/javascript", False),
    "/assets/dashboard-app.js": ("dashboard-app.js", "text/javascript", False),
    "/assets/morphicons-2.0.2.min.js": ("morphicons-2.0.2.min.js", "text/javascript", True),
    GRAPH_ASSET_PATH: ("vis-network-10.1.5.min.js", "text/javascript", True),
    "/assets/marked-18.3.0.min.js": ("marked-18.3.0.min.js", "text/javascript", True),
    "/assets/purify-3.5.0.min.js": ("purify-3.5.0.min.js", "text/javascript", True),
}
ASSET_VERSION_FILES = (
    "dashboard.css",
    "dashboard-theme.css",
    "dashboard-core.js",
    "dashboard-i18n.js",
    "dashboard-ai.js",
    "dashboard-graph.js",
    "dashboard-integrations.js",
    "dashboard-app.js",
)
API_CSP = "default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"


def compute_asset_version() -> str:
    digest = hashlib.sha256()
    for name in ASSET_VERSION_FILES:
        path = STATIC_DIR / name
        if path.is_file():
            digest.update(name.encode("utf-8") + b"\0")
            digest.update(path.read_bytes())
    return digest.hexdigest()[:12]


def build_html_csp(nonce: str) -> str:
    return (
        "default-src 'self'; "
        f"script-src 'self' 'nonce-{nonce}' 'strict-dynamic' 'wasm-unsafe-eval' 'report-sample'; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "form-action 'self'; "
        "frame-ancestors 'self' https://huggingface.co https://*.hf.space; "
        "img-src 'self' data: blob:; "
        "style-src 'self' 'unsafe-inline'; "
        "font-src 'self' data:; "
        "connect-src 'self' https://huggingface.co https://*.hf.co https://*.huggingface.co "
        "https://raw.githubusercontent.com https://esm.run https://cdn.jsdelivr.net; "
        "worker-src 'self' blob:; "
        "require-trusted-types-for 'script'; "
        "trusted-types malpdf-html malpdf-script-url dompurify"
    )


def apply_security_headers(
    headers: list[tuple[bytes, bytes]], *, secure: bool, default_csp: str | None = None
) -> list[tuple[bytes, bytes]]:
    defaults = [
        (b"x-content-type-options", b"nosniff"),
        (b"referrer-policy", b"strict-origin-when-cross-origin"),
        (b"permissions-policy", b"camera=(), geolocation=(), microphone=(), payment=(), usb=()"),
        (b"cross-origin-resource-policy", b"same-origin"),
    ]
    if default_csp is not None:
        defaults.append((b"content-security-policy", default_csp.encode("ascii")))
    if secure:
        defaults.append((b"strict-transport-security", b"max-age=31536000; includeSubDomains"))
    names = {name.lower() for name, _ in headers}
    return [*headers, *((name, value) for name, value in defaults if name not in names)]


def render_dashboard_html_response(template_text: str) -> HTMLResponse:
    nonce = secrets.token_urlsafe(18)
    rendered = template_text.replace("__MALPDF_CSP_NONCE__", nonce).replace(
        "__MALPDF_ASSET_VERSION__", compute_asset_version()
    )
    return HTMLResponse(
        content=rendered,
        headers={
            "Content-Security-Policy": build_html_csp(nonce),
            "Cross-Origin-Opener-Policy": "same-origin-allow-popups",
        },
    )


def _decode_scan_gzip(content: bytes, max_bytes: int) -> bytes:
    decoder = zlib.decompressobj(wbits=16 + zlib.MAX_WBITS)
    try:
        decoded = decoder.decompress(content, max_bytes + 1)
    except zlib.error as exc:
        raise HTTPException(status_code=400, detail="invalid_scan_upload_gzip") from exc
    if len(decoded) > max_bytes:
        raise HTTPException(status_code=413, detail="size_limit_exceeded")
    if not decoder.eof or decoder.unused_data:
        raise HTTPException(status_code=400, detail="invalid_scan_upload_gzip")
    return decoded


async def read_scan_upload(file: UploadFile, max_bytes: int, encoding: str | None) -> bytes:
    if encoding not in {None, "gzip"}:
        raise HTTPException(status_code=415, detail="unsupported_scan_upload_encoding")
    content = await file.read(max_bytes + 1)
    if len(content) > max_bytes:
        raise HTTPException(status_code=413, detail="size_limit_exceeded")
    if encoding == "gzip":
        return await run_in_threadpool(_decode_scan_gzip, content, max_bytes)
    return content


@dataclass(frozen=True)
class StreamedScanPayload:
    content: bytes
    sha256: str
    filename: str
    form_fields: dict[str, str]


def parse_optional_bool_flag(raw: object) -> bool | None:
    if raw is None:
        return None
    if isinstance(raw, bool):
        return raw
    text = str(raw).strip().lower()
    if not text:
        return None
    if text in {"1", "true", "yes", "on"}:
        return True
    if text in {"0", "false", "no", "off"}:
        return False
    return None


def _safe_decode_header(raw: bytes, charset: str) -> str:
    try:
        return raw.decode(charset)
    except (UnicodeDecodeError, LookupError):
        return raw.decode("latin-1", errors="replace")


def _extract_part_filename(options: dict[bytes, bytes], charset: str, default: str = "uploaded_document.pdf") -> str:
    if b"filename*" in options:
        raw_ext = _safe_decode_header(options[b"filename*"], "latin-1").strip()
        if "''" in raw_ext:
            enc_part, _, value_part = raw_ext.partition("''")
            enc_name = enc_part.strip() or "utf-8"
            try:
                raw_name = unquote(value_part, encoding=enc_name, errors="replace")
            except LookupError:
                raw_name = unquote(value_part, encoding="utf-8", errors="replace")
        else:
            raw_name = unquote(raw_ext, encoding="utf-8", errors="replace")
    elif b"filename" in options:
        raw_name = _safe_decode_header(options[b"filename"], charset)
    else:
        return default
    cleaned = raw_name.replace("\r", "").replace("\n", "").replace("\\", "/").strip()
    leaf = Path(cleaned).name if cleaned else ""
    return leaf if leaf and leaf not in {".", ".."} else default


def _parse_multipart_boundary_and_charset(content_type: str) -> tuple[bytes, str]:
    _, params = parse_options_header(content_type.encode("latin-1"))
    raw_charset = params.get(b"charset", b"utf-8")
    charset_str = raw_charset.decode("latin-1") if isinstance(raw_charset, bytes) else str(raw_charset)
    try:
        charset = codecs.lookup(charset_str).name
    except LookupError:
        charset = "utf-8"
    boundary = params.get(b"boundary")
    if not boundary:
        raise HTTPException(status_code=400, detail="invalid_multipart_upload")
    return boundary, charset


class _IncrementalPdfBuffer:
    def __init__(self, max_bytes: int, *, gzip_encoded: bool = False) -> None:
        self.max_bytes = max_bytes
        self.gzip_encoded = gzip_encoded
        self._decoder = zlib.decompressobj(wbits=16 + zlib.MAX_WBITS) if gzip_encoded else None
        self._hasher = hashlib.sha256()
        self._buf = bytearray()
        self._raw_bytes = 0
        self._deferred_error: HTTPException | None = None
        self._header_checked = False

    def feed(self, data: bytes) -> None:
        if not data:
            return
        self._raw_bytes += len(data)
        if self._deferred_error is not None:
            if self._raw_bytes > _FAST_FAIL_DRAIN_CAP_BYTES:
                raise self._deferred_error
            return
        if self._raw_bytes > self.max_bytes:
            raise HTTPException(status_code=413, detail="size_limit_exceeded")
        if self._decoder is not None:
            remaining = self.max_bytes - len(self._buf)
            try:
                decoded = self._decoder.decompress(data, remaining + 1)
            except zlib.error as exc:
                self._deferred_error = HTTPException(status_code=400, detail="invalid_scan_upload_gzip")
                if self._raw_bytes > _FAST_FAIL_DRAIN_CAP_BYTES:
                    raise self._deferred_error from exc
                return
        else:
            decoded = data
        if decoded:
            if len(self._buf) + len(decoded) > self.max_bytes:
                raise HTTPException(status_code=413, detail="size_limit_exceeded")
            self._buf.extend(decoded)
            self._hasher.update(decoded)
            if not self._header_checked and len(self._buf) >= PDF_MAGIC_SEARCH_WINDOW:
                self._header_checked = True
                if PDF_MAGIC not in self._buf[:PDF_MAGIC_SEARCH_WINDOW]:
                    self._deferred_error = HTTPException(status_code=415, detail="not_a_pdf_missing_header")
                    if self._raw_bytes > _FAST_FAIL_DRAIN_CAP_BYTES:
                        raise self._deferred_error

    def finish(self) -> tuple[bytes, str]:
        if self._deferred_error is not None:
            raise self._deferred_error
        if self._decoder is not None:
            remaining = self.max_bytes - len(self._buf)
            try:
                tail = self._decoder.flush(remaining + 1)
            except zlib.error as exc:
                raise HTTPException(status_code=400, detail="invalid_scan_upload_gzip") from exc
            if tail:
                if len(self._buf) + len(tail) > self.max_bytes:
                    raise HTTPException(status_code=413, detail="size_limit_exceeded")
                self._buf.extend(tail)
                self._hasher.update(tail)
            if not self._decoder.eof or self._decoder.unused_data:
                raise HTTPException(status_code=400, detail="invalid_scan_upload_gzip")
        if not self._buf:
            raise HTTPException(status_code=400, detail="empty_upload")
        if PDF_MAGIC not in self._buf[:PDF_MAGIC_SEARCH_WINDOW]:
            raise HTTPException(status_code=415, detail="not_a_pdf_missing_header")
        return bytes(self._buf), self._hasher.hexdigest()


async def stream_scan_upload_request(
    request: Request,
    max_bytes: int,
    encoding: str | None,
) -> StreamedScanPayload:
    if encoding not in {None, "gzip"}:
        raise HTTPException(status_code=415, detail="unsupported_scan_upload_encoding")
    gzip_encoded = encoding == "gzip"
    content_type = request.headers.get("content-type") or ""

    if not content_type.lower().startswith("multipart/form-data"):
        buf = _IncrementalPdfBuffer(max_bytes=max_bytes, gzip_encoded=gzip_encoded)
        async for chunk in request.stream():
            if chunk:
                buf.feed(chunk)
        content, sha256_hex = buf.finish()
        raw_hdr = (
            (request.headers.get("x-malpdf-filename") or "").replace("\r", "").replace("\n", "").replace("\\", "/")
        )
        filename = Path(raw_hdr.strip()).name if raw_hdr.strip() else "uploaded_document.pdf"
        if filename in {"", ".", ".."}:
            filename = "uploaded_document.pdf"
        return StreamedScanPayload(content=content, sha256=sha256_hex, filename=filename, form_fields={})

    boundary, charset = _parse_multipart_boundary_and_charset(content_type)
    form_fields: dict[str, str] = {}
    file_buf: _IncrementalPdfBuffer | None = None
    file_name = "uploaded_document.pdf"
    file_seen = False

    part_header_name = bytearray()
    part_header_val = bytearray()
    part_disposition = b""
    part_field_name = ""
    part_is_file = False
    part_text_buf = bytearray()

    def on_part_begin() -> None:
        nonlocal part_disposition, part_field_name, part_is_file
        part_header_name.clear()
        part_header_val.clear()
        part_disposition = b""
        part_field_name = ""
        part_is_file = False
        part_text_buf.clear()

    def on_header_field(data: bytes, start: int, end: int) -> None:
        part_header_name.extend(data[start:end])

    def on_header_value(data: bytes, start: int, end: int) -> None:
        part_header_val.extend(data[start:end])

    def on_header_end() -> None:
        nonlocal part_disposition
        if bytes(part_header_name).lower() == b"content-disposition":
            part_disposition = bytes(part_header_val)
        part_header_name.clear()
        part_header_val.clear()

    def on_headers_finished() -> None:
        nonlocal part_field_name, part_is_file, file_buf, file_name, file_seen
        _, options = parse_options_header(part_disposition)
        part_field_name = _safe_decode_header(options.get(b"name", b""), charset)
        is_upload = (b"filename" in options or b"filename*" in options) and part_field_name in {"file", ""}
        if is_upload and not file_seen:
            part_is_file = True
            file_seen = True
            file_name = _extract_part_filename(options, charset)
            file_buf = _IncrementalPdfBuffer(max_bytes=max_bytes, gzip_encoded=gzip_encoded)
        else:
            part_is_file = False

    def on_part_data(data: bytes, start: int, end: int) -> None:
        piece = data[start:end]
        if part_is_file:
            if file_buf is not None:
                file_buf.feed(piece)
        elif part_field_name:
            if len(part_text_buf) + len(piece) > _MAX_FORM_FIELD_BYTES:
                raise HTTPException(status_code=413, detail="form_field_too_large")
            part_text_buf.extend(piece)

    def on_part_end() -> None:
        if not part_is_file and part_field_name:
            form_fields[part_field_name] = _safe_decode_header(bytes(part_text_buf), charset)

    parser = MultipartParser(
        boundary,
        {
            "on_part_begin": on_part_begin,
            "on_header_field": on_header_field,
            "on_header_value": on_header_value,
            "on_header_end": on_header_end,
            "on_headers_finished": on_headers_finished,
            "on_part_data": on_part_data,
            "on_part_end": on_part_end,
        },
    )
    try:
        async for chunk in request.stream():
            if chunk:
                parser.write(chunk)
        parser.finalize()
    except FormParserError as exc:
        raise HTTPException(status_code=400, detail="invalid_multipart_upload") from exc

    if file_buf is None:
        raise HTTPException(status_code=422, detail="missing_file_field")
    content, sha256_hex = file_buf.finish()
    return StreamedScanPayload(content=content, sha256=sha256_hex, filename=file_name, form_fields=form_fields)


async def stream_batch_scan_request(
    request: Request,
    max_bytes: int,
    encoding: str | None,
    on_part_complete: Callable[[int, str, bytes | None, str | None, Exception | None], None],
) -> int:
    if encoding not in {None, "gzip"}:
        raise HTTPException(status_code=415, detail="unsupported_scan_upload_encoding")
    gzip_encoded = encoding == "gzip"
    content_type = request.headers.get("content-type") or ""
    if not content_type.lower().startswith("multipart/form-data"):
        raise HTTPException(status_code=400, detail="invalid_multipart_upload")

    boundary, charset = _parse_multipart_boundary_and_charset(content_type)
    part_count = 0
    completed_in_chunk = 0

    part_header_name = bytearray()
    part_header_val = bytearray()
    part_disposition = b""
    part_is_file = False
    part_filename = "uploaded_document.pdf"
    part_buf: _IncrementalPdfBuffer | None = None
    part_error: Exception | None = None

    def on_part_begin() -> None:
        nonlocal part_disposition, part_is_file, part_filename, part_buf, part_error
        part_header_name.clear()
        part_header_val.clear()
        part_disposition = b""
        part_is_file = False
        part_filename = "uploaded_document.pdf"
        part_buf = None
        part_error = None

    def on_header_field(data: bytes, start: int, end: int) -> None:
        part_header_name.extend(data[start:end])

    def on_header_value(data: bytes, start: int, end: int) -> None:
        part_header_val.extend(data[start:end])

    def on_header_end() -> None:
        nonlocal part_disposition
        if bytes(part_header_name).lower() == b"content-disposition":
            part_disposition = bytes(part_header_val)
        part_header_name.clear()
        part_header_val.clear()

    def on_headers_finished() -> None:
        nonlocal part_is_file, part_filename, part_buf, part_error
        _, options = parse_options_header(part_disposition)
        field_name = _safe_decode_header(options.get(b"name", b""), charset)
        if (b"filename" in options or b"filename*" in options) and field_name in {"files", "file", ""}:
            if part_count >= _MAX_BATCH_FILES:
                raise HTTPException(status_code=400, detail="too_many_batch_files")
            part_is_file = True
            part_filename = _extract_part_filename(options, charset)
            part_buf = _IncrementalPdfBuffer(max_bytes=max_bytes, gzip_encoded=gzip_encoded)

    def on_part_data(data: bytes, start: int, end: int) -> None:
        nonlocal part_error
        if not part_is_file or part_buf is None or part_error is not None:
            return
        try:
            part_buf.feed(data[start:end])
        except HTTPException as exc:
            part_error = exc

    def on_part_end() -> None:
        nonlocal part_count, completed_in_chunk, part_buf, part_error
        if not part_is_file:
            return
        idx = part_count
        part_count += 1
        completed_in_chunk += 1
        if part_error is not None:
            on_part_complete(idx, part_filename, None, None, part_error)
            part_buf = None
            return
        if part_buf is None:
            on_part_complete(idx, part_filename, None, None, HTTPException(status_code=400, detail="empty_upload"))
            return
        try:
            content, sha256_hex = part_buf.finish()
        except HTTPException as exc:
            on_part_complete(idx, part_filename, None, None, exc)
        else:
            on_part_complete(idx, part_filename, content, sha256_hex, None)
        finally:
            part_buf = None

    parser = MultipartParser(
        boundary,
        {
            "on_part_begin": on_part_begin,
            "on_header_field": on_header_field,
            "on_header_value": on_header_value,
            "on_header_end": on_header_end,
            "on_headers_finished": on_headers_finished,
            "on_part_data": on_part_data,
            "on_part_end": on_part_end,
        },
    )
    try:
        async for chunk in request.stream():
            if not chunk:
                continue
            completed_in_chunk = 0
            parser.write(chunk)
            if completed_in_chunk > 0:
                await asyncio.sleep(0)
        completed_in_chunk = 0
        parser.finalize()
        if completed_in_chunk > 0:
            await asyncio.sleep(0)
    except FormParserError as exc:
        raise HTTPException(status_code=400, detail="invalid_multipart_upload") from exc
    return part_count


class PrivateAPIRoute(APIRoute):
    def get_route_handler(self):
        handler = super().get_route_handler()
        if not self.path.startswith("/api/"):
            return handler

        async def private_response(request: Request) -> Response:
            try:
                response = await handler(request)
            except HTTPException as exc:
                exc.headers = {**(exc.headers or {}), "Cache-Control": "no-store"}
                raise
            response.headers["Cache-Control"] = "no-store"
            return response

        return private_response


def _dashboard_asset(
    filename: str, media_type: str, always_immutable: bool, *, secure: bool = False, v: str | None = None
) -> FileResponse:
    path = STATIC_DIR / filename
    if not path.is_file():
        raise HTTPException(status_code=404, detail="asset_not_found")
    immutable = always_immutable or (v is not None and v == compute_asset_version())
    cache_control = "public, max-age=31536000, immutable" if immutable else "no-cache"
    response = FileResponse(path, media_type=media_type, headers={"Cache-Control": cache_control})
    response.raw_headers[:] = apply_security_headers(response.raw_headers, secure=secure)
    return response


def _dashboard_asset_handler(filename: str, media_type: str, always_immutable: bool):
    def asset(request: Request, v: str | None = None) -> FileResponse:
        return _dashboard_asset(filename, media_type, always_immutable, secure=request.url.scheme == "https", v=v)

    return asset


def register_dashboard_assets(router: APIRouter) -> None:
    for route_path, (filename, media_type, always_immutable) in STATIC_ASSETS.items():
        router.add_api_route(
            route_path,
            _dashboard_asset_handler(filename, media_type, always_immutable),
            methods=["GET"],
            include_in_schema=False,
            route_class_override=APIRoute,
        )


def dashboard_styles() -> FileResponse:
    return _dashboard_asset(*STATIC_ASSETS["/assets/dashboard.css"])


def dashboard_graph() -> FileResponse:
    return _dashboard_asset(*STATIC_ASSETS[GRAPH_ASSET_PATH])


def sanitized_pdf_response(content: bytes, filename: str) -> Response:
    name = quote(f"sanitized_{filename or 'document.pdf'}", safe="")
    return Response(
        content=content,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename*=UTF-8''{name}"},
    )


def omit_preview_images(audit: dict) -> None:
    audit["page_previews"] = [
        {key: value for key, value in page.items() if key != "image_data_uri"}
        for page in audit.get("page_previews", [])
    ]
