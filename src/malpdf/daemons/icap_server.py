from __future__ import annotations

import argparse
import asyncio
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import logging
from pathlib import PurePosixPath
import re
from typing import Any
from urllib.parse import urlsplit

from malpdf.cdr.engine import PDFDisarmer
from malpdf.daemons.runtime_bridge import load_scanner_engine, verify_cdr_invariants

logger = logging.getLogger(__name__)

ICAP_SERVICE_PATH = "/malpdf"
ICAP_ISTAG = '"MalPDF-v4.2"'
ICAP_SERVICE_BANNER = "MalPDF DeepDetection ICAP v4.2"
ICAP_THREAT_NAME = "MalPDF.TransGraph.v4.2"
PDF_MAGIC = b"%PDF-"
PDF_MAGIC_WINDOW = 1024
DEFAULT_MAX_BODY_BYTES = 52_428_800
DEFAULT_PREVIEW_SIZE = 1024
_MAX_ICAP_HEADER_BYTES = 64 * 1024
_MAX_ENCAP_HEADER_BYTES = 256 * 1024
_STREAM_READER_LIMIT = 256 * 1024
_VALID_ENCAP_SECTIONS = {"req-hdr", "res-hdr", "req-body", "res-body", "null-body"}
_BODY_SECTIONS = {"req-body", "res-body", "null-body"}
_FILENAME_RE = re.compile(r'filename="?([^";\r\n]+)"?', re.IGNORECASE)


class _IcapProtocolError(ValueError):
    def __init__(self, status_code: int, reason: str) -> None:
        super().__init__(reason)
        self.status_code = status_code
        self.reason = reason


def _sanitize_header_value(value: str) -> str:
    return value.replace("\r", " ").replace("\n", " ").strip()


def _parse_encapsulated(value: str) -> list[tuple[str, int]]:
    if not value.strip():
        raise _IcapProtocolError(400, "Missing Encapsulated header")
    entries: list[tuple[str, int]] = []
    prev_offset = -1
    for item in value.split(","):
        token = item.strip()
        if "=" not in token:
            raise _IcapProtocolError(400, "Malformed Encapsulated entry")
        name_raw, offset_raw = token.split("=", 1)
        name = name_raw.strip().lower()
        offset_str = offset_raw.strip()
        if name not in _VALID_ENCAP_SECTIONS or not offset_str.isdigit():
            raise _IcapProtocolError(400, "Invalid Encapsulated section")
        offset = int(offset_str)
        if offset < prev_offset:
            raise _IcapProtocolError(400, "Unsorted Encapsulated offsets")
        prev_offset = offset
        entries.append((name, offset))
    if not entries or entries[-1][0] not in _BODY_SECTIONS:
        raise _IcapProtocolError(400, "Encapsulated header missing body terminator")
    if any(name in _BODY_SECTIONS for name, _ in entries[:-1]):
        raise _IcapProtocolError(400, "Encapsulated body section must appear last")
    return entries


def _encode_icap_chunks(payload: bytes, chunk_size: int = 65536) -> bytes:
    if not payload:
        return b"0\r\n\r\n"
    parts: list[bytes] = []
    for offset in range(0, len(payload), chunk_size):
        chunk = payload[offset : offset + chunk_size]
        parts.append(f"{len(chunk):x}\r\n".encode("ascii"))
        parts.append(chunk)
        parts.append(b"\r\n")
    parts.append(b"0\r\n\r\n")
    return b"".join(parts)


def _rewrite_http_headers(
    raw_headers: bytes,
    *,
    set_headers: dict[str, str],
    drop_headers: set[str] | None = None,
) -> bytes:
    normalized = raw_headers.replace(b"\r\n", b"\n").rstrip(b"\n")
    lines = normalized.split(b"\n") if normalized else []
    if not lines:
        start_line = b"HTTP/1.1 200 OK"
        header_lines: list[bytes] = []
    else:
        start_line = lines[0]
        header_lines = lines[1:]

    to_drop = {k.lower() for k in set_headers}
    if drop_headers:
        to_drop.update(k.lower() for k in drop_headers)

    kept: list[bytes] = [start_line]
    skipping = False
    for line in header_lines:
        if line.startswith((b" ", b"\t")):
            if not skipping:
                kept.append(line)
            continue
        colon = line.find(b":")
        if colon != -1:
            hdr_name = line[:colon].decode("latin-1", errors="ignore").strip().lower()
            skipping = hdr_name in to_drop
        else:
            skipping = False
        if not skipping:
            kept.append(line)

    for key, val in set_headers.items():
        clean_val = _sanitize_header_value(val)
        kept.append(f"{key}: {clean_val}".encode("latin-1", errors="replace"))
    return b"\r\n".join(kept) + b"\r\n\r\n"


def _extract_filename_hint(req_hdr: bytes, res_hdr: bytes) -> str:
    for block in (res_hdr, req_hdr):
        if not block:
            continue
        text = block.decode("latin-1", errors="ignore")
        match = _FILENAME_RE.search(text)
        if match:
            candidate = PurePosixPath(match.group(1).replace("\\", "/")).name
            if candidate:
                return candidate[:128]
    if req_hdr:
        first_line = req_hdr.splitlines()[0].decode("latin-1", errors="ignore")
        parts = first_line.split()
        if len(parts) >= 2:
            path_part = urlsplit(parts[1]).path
            name = PurePosixPath(path_part).name
            if name and "." in name:
                return name[:128]
    return "icap_payload.pdf"


class MalPDFIcapServer:
    """RFC 3507 ICAP/1.0 server supporting OPTIONS, RESPMOD, and REQMOD on /malpdf."""

    def __init__(
        self,
        *,
        listen_host: str = "127.0.0.1",
        listen_port: int = 1344,
        mode: str = "disarm",
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
        preview_size: int = DEFAULT_PREVIEW_SIZE,
        service_path: str = ICAP_SERVICE_PATH,
        session_timeout: float = 60.0,
        scanner_engine: Any = None,
        disarmer: PDFDisarmer | None = None,
        backend: str = "auto",
        device: str = "cpu",
    ) -> None:
        if mode not in {"disarm", "block"}:
            raise ValueError(f"Unsupported ICAP mode: {mode!r}")
        if max_body_bytes <= 0:
            raise ValueError("max_body_bytes must be positive")
        if preview_size < 0:
            raise ValueError("preview_size must be non-negative")
        if not (0 <= listen_port <= 65535):
            raise ValueError("listen_port must be in 0..65535")

        self.listen_host = listen_host
        self.listen_port = listen_port
        self.mode = mode
        self.max_body_bytes = max_body_bytes
        self.preview_size = preview_size
        self.service_path = "/" + service_path.strip("/")
        self.session_timeout = session_timeout

        if scanner_engine is not None:
            self.scanner = scanner_engine
            self.backend_name = "injected"
        else:
            self.scanner, self.backend_name = load_scanner_engine(backend=backend, device=device)
        self.disarmer = disarmer if disarmer is not None else PDFDisarmer()

        self._server: asyncio.AbstractServer | None = None
        self._bound_host: str = listen_host
        self._bound_port: int = listen_port
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="malpdf-icap")
        self._client_tasks: set[asyncio.Task[None]] = set()

    @property
    def bound_host(self) -> str:
        return self._bound_host

    @property
    def bound_port(self) -> int:
        return self._bound_port

    @property
    def bound_address(self) -> tuple[str, int]:
        return (self._bound_host, self._bound_port)

    async def start(self) -> None:
        if self._server is not None:
            return
        self._server = await asyncio.start_server(
            self._spawn_client_handler,
            host=self.listen_host,
            port=self.listen_port,
            limit=_STREAM_READER_LIMIT,
        )
        if self._server.sockets:
            sockname = self._server.sockets[0].getsockname()
            self._bound_host = str(sockname[0])
            self._bound_port = int(sockname[1])
        logger.info(
            "MalPDF ICAP/1.0 server listening on %s:%d%s (mode=%s, max_body_bytes=%d)",
            self._bound_host,
            self._bound_port,
            self.service_path,
            self.mode,
            self.max_body_bytes,
        )

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        tasks = list(self._client_tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._client_tasks.clear()
        self._executor.shutdown(wait=False, cancel_futures=True)

    async def serve_forever(self) -> None:
        await self.start()
        assert self._server is not None
        try:
            async with self._server:
                await self._server.serve_forever()
        finally:
            await self.stop()

    async def __aenter__(self) -> MalPDFIcapServer:
        await self.start()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.stop()

    def _spawn_client_handler(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.create_task(self._handle_client(reader, writer))
        self._client_tasks.add(task)
        task.add_done_callback(self._client_tasks.discard)

    async def _send_error(self, writer: asyncio.StreamWriter, status_code: int, reason: str) -> None:
        response = (
            f"ICAP/1.0 {status_code} {reason}\r\nISTag: {ICAP_ISTAG}\r\nEncapsulated: null-body=0\r\n\r\n"
        ).encode("ascii", errors="replace")
        writer.write(response)
        await writer.drain()

    async def _send_204(self, writer: asyncio.StreamWriter) -> None:
        response = (
            f"ICAP/1.0 204 No Modifications\r\nISTag: {ICAP_ISTAG}\r\nEncapsulated: null-body=0\r\n\r\n"
        ).encode("ascii")
        writer.write(response)
        await writer.drain()

    async def _send_options(self, writer: asyncio.StreamWriter) -> None:
        response = (
            "ICAP/1.0 200 OK\r\n"
            "Methods: RESPMOD, REQMOD\r\n"
            f"Service: {ICAP_SERVICE_BANNER}\r\n"
            f"ISTag: {ICAP_ISTAG}\r\n"
            "Max-Connections: 100\r\n"
            "Options-TTL: 3600\r\n"
            "Allow: 204\r\n"
            f"Preview: {self.preview_size}\r\n"
            "Transfer-Complete: *\r\n"
            "Encapsulated: null-body=0\r\n"
            "\r\n"
        ).encode("ascii")
        writer.write(response)
        await writer.drain()

    async def _read_icap_request_head(
        self,
        reader: asyncio.StreamReader,
    ) -> tuple[str, str, dict[str, str]] | None:
        try:
            request_line_raw = await asyncio.wait_for(reader.readline(), timeout=self.session_timeout)
        except asyncio.TimeoutError:
            return None
        except ValueError as exc:
            raise _IcapProtocolError(400, "Request line too long") from exc

        if not request_line_raw:
            return None
        request_line = request_line_raw.rstrip(b"\r\n").decode("latin-1", errors="replace").strip()
        if not request_line:
            return None

        parts = request_line.split()
        if len(parts) != 3:
            raise _IcapProtocolError(400, "Malformed ICAP request line")
        method, uri, version = parts[0].upper(), parts[1], parts[2].upper()
        if version != "ICAP/1.0":
            raise _IcapProtocolError(505, "ICAP Version Not Supported")

        headers: dict[str, str] = {}
        header_bytes = len(request_line_raw)
        while True:
            try:
                line_raw = await asyncio.wait_for(reader.readline(), timeout=self.session_timeout)
            except asyncio.TimeoutError as exc:
                raise _IcapProtocolError(408, "Request Timeout") from exc
            except ValueError as exc:
                raise _IcapProtocolError(400, "Header line too long") from exc

            if not line_raw:
                raise _IcapProtocolError(400, "Unexpected EOF in ICAP headers")
            header_bytes += len(line_raw)
            if header_bytes > _MAX_ICAP_HEADER_BYTES:
                raise _IcapProtocolError(431, "ICAP Header Fields Too Large")
            if line_raw in (b"\r\n", b"\n"):
                break
            decoded = line_raw.rstrip(b"\r\n").decode("latin-1", errors="replace")
            if ":" not in decoded:
                raise _IcapProtocolError(400, "Malformed ICAP header")
            name, val = decoded.split(":", 1)
            key = name.strip().lower()
            value = val.strip()
            headers[key] = f"{headers[key]}, {value}" if key in headers else value
        return method, uri, headers

    async def _read_chunked_segment(
        self,
        reader: asyncio.StreamReader,
        max_bytes: int,
    ) -> tuple[bytes, bool, bool]:
        chunks: list[bytes] = []
        total = 0
        saw_ieof = False
        while True:
            try:
                size_line_raw = await asyncio.wait_for(reader.readline(), timeout=self.session_timeout)
            except asyncio.TimeoutError as exc:
                raise _IcapProtocolError(408, "Chunk read timeout") from exc
            except ValueError as exc:
                raise _IcapProtocolError(400, "Chunk header too long") from exc

            if not size_line_raw:
                raise _IcapProtocolError(400, "Unexpected EOF in chunked body")
            size_line = size_line_raw.rstrip(b"\r\n").decode("ascii", errors="strict").strip()
            if not size_line:
                raise _IcapProtocolError(400, "Empty chunk size line")

            size_part, _, ext_part = size_line.partition(";")
            try:
                chunk_size = int(size_part.strip(), 16)
            except ValueError as exc:
                raise _IcapProtocolError(400, "Invalid chunk size") from exc
            if chunk_size < 0:
                raise _IcapProtocolError(400, "Negative chunk size")

            extensions = {tok.strip().lower() for tok in ext_part.split(";") if tok.strip()}
            if chunk_size == 0:
                saw_ieof = "ieof" in extensions
                for _ in range(16):
                    trailer = await asyncio.wait_for(reader.readline(), timeout=self.session_timeout)
                    if not trailer or trailer in (b"\r\n", b"\n"):
                        break
                return b"".join(chunks), saw_ieof, False

            if total + chunk_size > max_bytes:
                return b"", False, True

            try:
                data = await asyncio.wait_for(reader.readexactly(chunk_size), timeout=self.session_timeout)
                crlf = await asyncio.wait_for(reader.readexactly(2), timeout=self.session_timeout)
            except (asyncio.IncompleteReadError, asyncio.TimeoutError) as exc:
                raise _IcapProtocolError(400, "Truncated chunk payload") from exc
            if crlf != b"\r\n":
                raise _IcapProtocolError(400, "Missing CRLF after chunk payload")

            chunks.append(data)
            total += chunk_size

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                try:
                    head = await self._read_icap_request_head(reader)
                except _IcapProtocolError as exc:
                    await self._send_error(writer, exc.status_code, exc.reason)
                    break

                if head is None:
                    break
                method, uri, headers = head

                req_path = "/" + urlsplit(uri).path.strip("/")
                if req_path != self.service_path:
                    await self._send_error(writer, 404, "ICAP Service Not Found")
                    break

                if method == "OPTIONS":
                    await self._send_options(writer)
                elif method in {"RESPMOD", "REQMOD"}:
                    keep_alive = await self._handle_mod_request(reader, writer, method, headers)
                    if not keep_alive:
                        break
                else:
                    await self._send_error(writer, 405, "Method Not Allowed")
                    break

                if headers.get("connection", "").lower() == "close":
                    break
        except (ConnectionError, asyncio.CancelledError):
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except OSError:
                pass

    async def _handle_mod_request(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        method: str,
        headers: dict[str, str],
    ) -> bool:
        try:
            encap = _parse_encapsulated(headers.get("encapsulated", ""))
        except _IcapProtocolError as exc:
            await self._send_error(writer, exc.status_code, exc.reason)
            return False

        header_block_len = encap[-1][1]
        if header_block_len > _MAX_ENCAP_HEADER_BYTES:
            await self._send_error(writer, 413, "Encapsulated Headers Too Large")
            return False

        try:
            encap_bytes = (
                await asyncio.wait_for(reader.readexactly(header_block_len), timeout=self.session_timeout)
                if header_block_len > 0
                else b""
            )
        except (asyncio.IncompleteReadError, asyncio.TimeoutError):
            await self._send_error(writer, 400, "Truncated Encapsulated Headers")
            return False

        sections: dict[str, bytes] = {}
        for idx in range(len(encap) - 1):
            name, start = encap[idx]
            end = encap[idx + 1][1]
            sections[name] = encap_bytes[start:end]

        req_hdr = sections.get("req-hdr", b"")
        res_hdr = sections.get("res-hdr", b"")
        body_kind = encap[-1][0]

        allow_tokens = {tok.strip() for tok in headers.get("allow", "").split(",") if tok.strip()}
        allow_204 = "204" in allow_tokens

        preview_raw = headers.get("preview")
        preview_declared: int | None = None
        if preview_raw is not None:
            if not preview_raw.strip().isdigit():
                await self._send_error(writer, 400, "Invalid Preview header")
                return False
            preview_declared = int(preview_raw.strip())

        sent_100_continue = False
        body_bytes = b""

        if body_kind != "null-body":
            try:
                if preview_declared is not None:
                    preview_bytes, saw_ieof, exceeded = await self._read_chunked_segment(reader, self.max_body_bytes)
                    if exceeded:
                        await self._send_error(writer, 413, "Request Entity Too Large")
                        return False
                    if saw_ieof:
                        body_bytes = preview_bytes
                    else:
                        if (
                            len(preview_bytes) >= PDF_MAGIC_WINDOW
                            and PDF_MAGIC not in preview_bytes[:PDF_MAGIC_WINDOW]
                            and allow_204
                        ):
                            await self._send_204(writer)
                            return True
                        writer.write(b"ICAP/1.0 100 Continue\r\n\r\n")
                        await writer.drain()
                        sent_100_continue = True
                        rest_bytes, _, exceeded_rest = await self._read_chunked_segment(
                            reader,
                            self.max_body_bytes - len(preview_bytes),
                        )
                        if exceeded_rest:
                            await self._send_error(writer, 413, "Request Entity Too Large")
                            return False
                        body_bytes = preview_bytes + rest_bytes
                else:
                    body_bytes, _, exceeded = await self._read_chunked_segment(reader, self.max_body_bytes)
                    if exceeded:
                        await self._send_error(writer, 413, "Request Entity Too Large")
                        return False
            except _IcapProtocolError as exc:
                await self._send_error(writer, exc.status_code, exc.reason)
                return False

        # RFC 3507 section 4.5 forbids 204 after 100 Continue has been sent.
        can_send_204 = allow_204 and not sent_100_continue

        if PDF_MAGIC not in body_bytes[:PDF_MAGIC_WINDOW]:
            if can_send_204:
                await self._send_204(writer)
                return True
            await self._send_passthrough_200(writer, method, req_hdr, res_hdr, body_kind, body_bytes)
            return True

        file_name = _extract_filename_hint(req_hdr, res_hdr)
        loop = asyncio.get_running_loop()
        try:
            decision = await loop.run_in_executor(
                self._executor,
                self._inspect_and_process_pdf,
                body_bytes,
                file_name,
            )
        except Exception:
            logger.exception("ICAP inspection failed closed")
            sha256 = hashlib.sha256(body_bytes).hexdigest()
            await self._send_block_403(writer, reason="icap_inspection_error", verdict="UNAVAILABLE", sha256=sha256)
            return True

        action = decision["action"]
        if action == "BENIGN":
            if can_send_204:
                await self._send_204(writer)
                return True
            await self._send_passthrough_200(writer, method, req_hdr, res_hdr, body_kind, body_bytes)
            return True

        if action == "DISARMED":
            await self._send_disarmed_200(writer, method, req_hdr, res_hdr, body_kind, decision["sanitized_bytes"])
            return True

        await self._send_block_403(
            writer,
            reason=str(decision.get("reason", "malpdf_policy_block")),
            verdict=str(decision.get("verdict", "MALICIOUS")),
            sha256=str(decision.get("sha256", hashlib.sha256(body_bytes).hexdigest())),
        )
        return True

    def _inspect_and_process_pdf(self, pdf_bytes: bytes, file_name: str) -> dict[str, Any]:
        sha256 = hashlib.sha256(pdf_bytes).hexdigest()
        scan_res = self.scanner.scan_bytes(pdf_bytes, file_name=file_name, explain=False)
        dossier = getattr(scan_res, "forensic_dossier", None) or {}
        password_locked = bool((dossier.get("encryption_analysis") or {}).get("password_locked", False))
        prediction_available = bool(getattr(scan_res, "prediction_available", False))
        verdict = str(getattr(scan_res, "verdict", "UNAVAILABLE"))

        if prediction_available and verdict == "BENIGN" and not password_locked:
            return {"action": "BENIGN", "verdict": "BENIGN", "sha256": sha256}

        if self.mode == "block":
            reason = (
                "password_locked_pdf"
                if password_locked
                else ("prediction_unavailable" if not prediction_available else "malicious_pdf_blocked")
            )
            return {"action": "BLOCKED", "verdict": verdict, "reason": reason, "sha256": sha256}

        if password_locked or not prediction_available:
            reason = "password_locked_pdf" if password_locked else "prediction_unavailable"
            return {"action": "BLOCKED", "verdict": verdict, "reason": reason, "sha256": sha256}

        try:
            sanitized_bytes, audit = self.disarmer.sanitize_bytes(pdf_bytes, file_name=file_name)
            approved, _, cdr_reason = verify_cdr_invariants(
                pdf_bytes,
                sanitized_bytes,
                audit,
                self.scanner,
                file_name=file_name,
            )
        except (ValueError, RuntimeError) as exc:
            return {"action": "BLOCKED", "verdict": verdict, "reason": f"cdr_failed:{exc}", "sha256": sha256}

        if not approved:
            return {"action": "BLOCKED", "verdict": verdict, "reason": cdr_reason, "sha256": sha256}

        return {
            "action": "DISARMED",
            "verdict": verdict,
            "sha256": sha256,
            "sanitized_bytes": sanitized_bytes,
        }

    async def _send_passthrough_200(
        self,
        writer: asyncio.StreamWriter,
        method: str,
        req_hdr: bytes,
        res_hdr: bytes,
        body_kind: str,
        body_bytes: bytes,
    ) -> None:
        if method == "RESPMOD":
            hdr_label = "res-hdr"
            raw_hdr = res_hdr or b"HTTP/1.1 200 OK\r\n\r\n"
            out_body_label = "null-body" if body_kind == "null-body" else "res-body"
        else:
            hdr_label = "req-hdr"
            raw_hdr = req_hdr or b"POST / HTTP/1.1\r\n\r\n"
            out_body_label = "null-body" if body_kind == "null-body" else "req-body"

        updated_hdr = _rewrite_http_headers(
            raw_hdr,
            set_headers={"X-MalPDF-ICAP-Verdict": "BENIGN"},
        )
        icap_head = (
            "ICAP/1.0 200 OK\r\n"
            f"ISTag: {ICAP_ISTAG}\r\n"
            "X-MalPDF-ICAP-Verdict: BENIGN\r\n"
            f"Encapsulated: {hdr_label}=0, {out_body_label}={len(updated_hdr)}\r\n"
            "\r\n"
        ).encode("ascii")

        writer.write(icap_head)
        writer.write(updated_hdr)
        if out_body_label != "null-body":
            writer.write(_encode_icap_chunks(body_bytes))
        await writer.drain()

    async def _send_disarmed_200(
        self,
        writer: asyncio.StreamWriter,
        method: str,
        req_hdr: bytes,
        res_hdr: bytes,
        body_kind: str,
        sanitized_bytes: bytes,
    ) -> None:
        if method == "RESPMOD" or body_kind == "res-body":
            hdr_label = "res-hdr"
            body_label = "res-body"
            raw_hdr = res_hdr or b"HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\n\r\n"
        else:
            hdr_label = "req-hdr"
            body_label = "req-body"
            raw_hdr = req_hdr or b"POST / HTTP/1.1\r\nContent-Type: application/pdf\r\n\r\n"

        updated_hdr = _rewrite_http_headers(
            raw_hdr,
            set_headers={
                "Content-Length": str(len(sanitized_bytes)),
                "X-MalPDF-ICAP-Action": "DISARMED",
            },
            drop_headers={"transfer-encoding"},
        )
        icap_head = (
            "ICAP/1.0 200 OK\r\n"
            f"ISTag: {ICAP_ISTAG}\r\n"
            "X-MalPDF-ICAP-Action: DISARMED\r\n"
            f"X-Infection-Found: Type=0; Resolution=1; Threat={ICAP_THREAT_NAME}\r\n"
            f"Encapsulated: {hdr_label}=0, {body_label}={len(updated_hdr)}\r\n"
            "\r\n"
        ).encode("ascii")

        writer.write(icap_head)
        writer.write(updated_hdr)
        writer.write(_encode_icap_chunks(sanitized_bytes))
        await writer.drain()

    async def _send_block_403(
        self,
        writer: asyncio.StreamWriter,
        *,
        reason: str,
        verdict: str,
        sha256: str,
    ) -> None:
        body_json = json.dumps(
            {
                "error": "malpdf_icap_blocked",
                "action": "BLOCKED",
                "reason": reason,
                "verdict": verdict,
                "threat": ICAP_THREAT_NAME,
                "sha256": sha256,
            },
            separators=(",", ":"),
        ).encode("utf-8")

        http_hdr = (
            "HTTP/1.1 403 Forbidden\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(body_json)}\r\n"
            "X-MalPDF-ICAP-Action: BLOCKED\r\n"
            "\r\n"
        ).encode("ascii")

        icap_head = (
            "ICAP/1.0 200 OK\r\n"
            f"ISTag: {ICAP_ISTAG}\r\n"
            "X-MalPDF-ICAP-Action: BLOCKED\r\n"
            f"X-Infection-Found: Type=0; Resolution=2; Threat={ICAP_THREAT_NAME}\r\n"
            f"Encapsulated: res-hdr=0, res-body={len(http_hdr)}\r\n"
            "\r\n"
        ).encode("ascii")

        writer.write(icap_head)
        writer.write(http_hdr)
        writer.write(_encode_icap_chunks(body_json))
        await writer.drain()


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m malpdf.daemons.icap_server",
        description="Enterprise RFC 3507 ICAP/1.0 server for MalPDF DeepDetection.",
    )
    parser.add_argument("--listen-host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--listen-port", type=int, default=1344, help="Bind port (default: 1344)")
    parser.add_argument(
        "--mode",
        choices=("disarm", "block"),
        default="disarm",
        help="Action on malicious/locked PDFs (default: disarm)",
    )
    parser.add_argument(
        "--max-body-bytes",
        type=int,
        default=DEFAULT_MAX_BODY_BYTES,
        help=f"Maximum HTTP body size in bytes (default: {DEFAULT_MAX_BODY_BYTES})",
    )
    parser.add_argument(
        "--preview-size",
        type=int,
        default=DEFAULT_PREVIEW_SIZE,
        help=f"Advertised ICAP preview bytes (default: {DEFAULT_PREVIEW_SIZE})",
    )
    parser.add_argument("--backend", choices=("auto", "onnx", "pytorch"), default="auto")
    parser.add_argument("--device", default="cpu")
    parser.add_argument("--log-level", default="INFO")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, str(args.log_level).upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    server = MalPDFIcapServer(
        listen_host=args.listen_host,
        listen_port=args.listen_port,
        mode=args.mode,
        max_body_bytes=args.max_body_bytes,
        preview_size=args.preview_size,
        backend=args.backend,
        device=args.device,
    )
    try:
        asyncio.run(server.serve_forever())
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
