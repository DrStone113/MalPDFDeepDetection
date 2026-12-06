from __future__ import annotations

import argparse
import asyncio
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
import logging
from pathlib import Path
import re
import smtplib
import tempfile
from typing import Any

from malpdf.cdr.engine import PDFDisarmer
from malpdf.daemons.runtime_bridge import ENGINE_HEADER_VALUE, create_mail_gateway
from malpdf.gateway.mail_filter import EmailInspectionReport, MailGatewayFilter

logger = logging.getLogger(__name__)

_DEFAULT_MAX_MESSAGE_BYTES = 26_214_400
_DEFAULT_MAX_RECIPIENTS = 100
_STREAM_READER_LIMIT = 256 * 1024
_ESMTP_PARAM_RE = re.compile(r"^([A-Za-z0-9-]+)(?:=([^\s]+))?$")


def _sanitize_header_value(value: str) -> str:
    return value.replace("\r", " ").replace("\n", " ").strip()


def _parse_address_and_params(
    argument: str,
    prefix: str,
    *,
    allow_empty: bool,
) -> tuple[str, dict[str, str | None]] | None:
    stripped = argument.strip()
    if not stripped.upper().startswith(prefix.upper()):
        return None
    rest = stripped[len(prefix) :].lstrip()
    if not rest:
        return None

    if rest.startswith("<"):
        close_idx = rest.find(">")
        if close_idx == -1:
            return None
        addr = rest[1:close_idx].strip()
        remainder = rest[close_idx + 1 :].strip()
    else:
        parts = rest.split(None, 1)
        addr = parts[0].strip()
        remainder = parts[1].strip() if len(parts) > 1 else ""

    if not addr and not allow_empty:
        return None
    if any(ch in addr for ch in ("\r", "\n", "\x00")):
        return None

    params: dict[str, str | None] = {}
    if remainder:
        for token in remainder.split():
            match = _ESMTP_PARAM_RE.match(token)
            if not match:
                return None
            params[match.group(1).upper()] = match.group(2)
    return addr, params


def _prepend_malpdf_headers(raw_email: bytes, headers: list[tuple[str, str]]) -> bytes:
    crlf_idx = raw_email.find(b"\r\n\r\n")
    lf_idx = raw_email.find(b"\n\n")

    if crlf_idx != -1 and (lf_idx == -1 or crlf_idx <= lf_idx):
        sep = b"\r\n\r\n"
        eol = b"\r\n"
        header_block = raw_email[:crlf_idx]
        body_block = raw_email[crlf_idx + 4 :]
    elif lf_idx != -1:
        sep = b"\n\n"
        eol = b"\n"
        header_block = raw_email[:lf_idx]
        body_block = raw_email[lf_idx + 2 :]
    else:
        sep = b""
        eol = b"\r\n" if b"\r\n" in raw_email else b"\n"
        header_block = raw_email
        body_block = b""

    drop_names = {name.lower() for name, _ in headers}
    kept_lines: list[bytes] = []
    skipping = False
    for raw_line in header_block.splitlines(keepends=True):
        if raw_line.startswith((b" ", b"\t")):
            if not skipping:
                kept_lines.append(raw_line)
            continue
        colon_idx = raw_line.find(b":")
        if colon_idx != -1:
            hdr_name = raw_line[:colon_idx].decode("latin-1", errors="ignore").strip().lower()
            skipping = hdr_name in drop_names
        else:
            skipping = False
        if not skipping:
            kept_lines.append(raw_line)

    prepended_lines = [
        f"{name}: {_sanitize_header_value(value)}".encode("ascii", errors="replace") + eol for name, value in headers
    ]
    existing_bytes = b"".join(kept_lines)
    combined_headers = b"".join(prepended_lines) + existing_bytes
    if sep:
        return combined_headers.rstrip(b"\r\n") + sep + body_block
    return combined_headers


def _report_has_password_locked(report: EmailInspectionReport) -> bool:
    if int(getattr(report, "password_locked_attachments", 0) or 0) > 0:
        return True
    return report.action_taken == "QUARANTINED_PASSWORD_LOCKED"


def _status_from_report(report: EmailInspectionReport) -> str:
    if report.action_taken == "PASSED" and report.malicious_attachments == 0 and report.unavailable_attachments == 0:
        return "CLEAN"
    if report.action_taken == "DISARMED_AND_QUARANTINED":
        return "DISARMED"
    return "QUARANTINED"


class MalPDFSmtpRelayServer:
    """RFC 5321 inline ESMTP content-filter relay backed by MailGatewayFilter."""

    def __init__(
        self,
        *,
        listen_host: str = "127.0.0.1",
        listen_port: int = 10025,
        upstream_host: str = "127.0.0.1",
        upstream_port: int = 10026,
        mode: str = "disarm-relay",
        quarantine_dir: Path | str | None = None,
        max_message_bytes: int = _DEFAULT_MAX_MESSAGE_BYTES,
        upstream_timeout: float = 30.0,
        session_timeout: float = 60.0,
        hostname: str = "malpdf-relay.local",
        gateway: MailGatewayFilter | None = None,
        scanner_engine: Any = None,
        disarmer: PDFDisarmer | None = None,
        backend: str = "auto",
        device: str = "cpu",
    ) -> None:
        if mode not in {"disarm-relay", "reject"}:
            raise ValueError(f"Unsupported SMTP relay mode: {mode!r}")
        if max_message_bytes <= 0:
            raise ValueError("max_message_bytes must be positive")
        if not (0 <= listen_port <= 65535):
            raise ValueError("listen_port must be in 0..65535")
        if not (1 <= upstream_port <= 65535):
            raise ValueError("upstream_port must be in 1..65535")

        self.listen_host = listen_host
        self.listen_port = listen_port
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.mode = mode
        self.quarantine_dir = Path(
            quarantine_dir if quarantine_dir is not None else Path(tempfile.gettempdir()) / "malpdf_smtp_quarantine"
        )
        self.max_message_bytes = max_message_bytes
        self.upstream_timeout = upstream_timeout
        self.session_timeout = session_timeout
        self.hostname = hostname

        if gateway is not None:
            self.gateway = gateway
        else:
            self.gateway = create_mail_gateway(
                scanner_engine=scanner_engine,
                disarmer=disarmer,
                quarantine_dir=self.quarantine_dir,
                backend=backend,
                device=device,
            )

        self._server: asyncio.AbstractServer | None = None
        self._bound_host: str = listen_host
        self._bound_port: int = listen_port
        self._scan_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="malpdf-smtp-scan")
        self._relay_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="malpdf-smtp-relay")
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
            "MalPDF SMTP relay listening on %s:%d -> %s:%d (mode=%s, max_bytes=%d)",
            self._bound_host,
            self._bound_port,
            self.upstream_host,
            self.upstream_port,
            self.mode,
            self.max_message_bytes,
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
        self._scan_executor.shutdown(wait=False, cancel_futures=True)
        self._relay_executor.shutdown(wait=False, cancel_futures=True)

    async def serve_forever(self) -> None:
        await self.start()
        assert self._server is not None
        try:
            async with self._server:
                await self._server.serve_forever()
        finally:
            await self.stop()

    async def __aenter__(self) -> MalPDFSmtpRelayServer:
        await self.start()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.stop()

    def _spawn_client_handler(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.create_task(self._handle_client(reader, writer))
        self._client_tasks.add(task)
        task.add_done_callback(self._client_tasks.discard)

    async def _send_line(self, writer: asyncio.StreamWriter, line: str) -> None:
        writer.write((line + "\r\n").encode("ascii", errors="replace"))
        await writer.drain()

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        mail_from: str | None = None
        rcpt_tos: list[str] = []
        try:
            await self._send_line(writer, f"220 {self.hostname} ESMTP MalPDF DeepDetection Relay v4.2")
            while True:
                try:
                    raw_line = await asyncio.wait_for(reader.readline(), timeout=self.session_timeout)
                except asyncio.TimeoutError:
                    await self._send_line(writer, "421 4.4.2 Connection timed out")
                    break
                except ValueError:
                    await self._send_line(writer, "500 5.5.2 Command line too long")
                    break

                if not raw_line:
                    break

                line = raw_line.rstrip(b"\r\n").decode("utf-8", errors="replace").strip()
                if not line:
                    await self._send_line(writer, "500 5.5.2 Empty command")
                    continue

                parts = line.split(None, 1)
                verb = parts[0].upper()
                arg = parts[1].strip() if len(parts) > 1 else ""

                if verb == "EHLO":
                    if not arg:
                        await self._send_line(writer, "501 5.5.4 Syntax: EHLO hostname")
                        continue
                    mail_from = None
                    rcpt_tos.clear()
                    greeting = _sanitize_header_value(arg)
                    await self._send_line(writer, f"250-{self.hostname} Hello {greeting}")
                    await self._send_line(writer, f"250-SIZE {self.max_message_bytes}")
                    await self._send_line(writer, "250-8BITMIME")
                    await self._send_line(writer, "250 ENHANCEDSTATUSCODES")
                elif verb == "HELO":
                    if not arg:
                        await self._send_line(writer, "501 5.5.4 Syntax: HELO hostname")
                        continue
                    mail_from = None
                    rcpt_tos.clear()
                    greeting = _sanitize_header_value(arg)
                    await self._send_line(writer, f"250 {self.hostname} Hello {greeting}")
                elif verb == "NOOP":
                    await self._send_line(writer, "250 2.0.0 OK")
                elif verb == "RSET":
                    mail_from = None
                    rcpt_tos.clear()
                    await self._send_line(writer, "250 2.0.0 OK")
                elif verb == "QUIT":
                    await self._send_line(writer, "221 2.0.0 Bye")
                    break
                elif verb == "MAIL":
                    if mail_from is not None:
                        await self._send_line(writer, "503 5.5.1 Nested MAIL command")
                        continue
                    parsed = _parse_address_and_params(arg, "FROM:", allow_empty=True)
                    if parsed is None:
                        await self._send_line(writer, "501 5.5.4 Syntax: MAIL FROM:<address>")
                        continue
                    addr, params = parsed
                    if "SIZE" in params:
                        size_raw = params["SIZE"]
                        if size_raw is None or not size_raw.isdigit():
                            await self._send_line(writer, "501 5.5.4 Invalid SIZE parameter")
                            continue
                        if int(size_raw) > self.max_message_bytes:
                            await self._send_line(writer, "552 5.3.4 Message size exceeds fixed maximum")
                            continue
                    mail_from = addr
                    rcpt_tos.clear()
                    await self._send_line(writer, "250 2.1.0 OK")
                elif verb == "RCPT":
                    if mail_from is None:
                        await self._send_line(writer, "503 5.5.1 Need MAIL command")
                        continue
                    parsed = _parse_address_and_params(arg, "TO:", allow_empty=False)
                    if parsed is None:
                        await self._send_line(writer, "501 5.5.4 Syntax: RCPT TO:<address>")
                        continue
                    if len(rcpt_tos) >= _DEFAULT_MAX_RECIPIENTS:
                        await self._send_line(writer, "452 4.5.3 Too many recipients")
                        continue
                    addr, _ = parsed
                    rcpt_tos.append(addr)
                    await self._send_line(writer, "250 2.1.5 OK")
                elif verb == "DATA":
                    if mail_from is None or not rcpt_tos:
                        await self._send_line(writer, "503 5.5.1 Need MAIL and RCPT commands")
                        continue
                    current_from = mail_from
                    current_rcpts = list(rcpt_tos)
                    mail_from = None
                    rcpt_tos.clear()
                    keep_open = await self._handle_data_phase(reader, writer, current_from, current_rcpts)
                    if not keep_open:
                        break
                else:
                    await self._send_line(writer, "502 5.5.1 Command not implemented")
        except (ConnectionError, asyncio.CancelledError):
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except OSError:
                pass

    async def _handle_data_phase(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        mail_from: str,
        rcpt_tos: list[str],
    ) -> bool:
        await self._send_line(writer, "354 End data with <CR><LF>.<CR><LF>")
        chunks: list[bytes] = []
        total_bytes = 0
        oversized = False
        drain_limit = max(self.max_message_bytes * 4, 64 * 1024 * 1024)

        while True:
            try:
                raw_line = await asyncio.wait_for(reader.readline(), timeout=self.session_timeout)
            except asyncio.TimeoutError:
                await self._send_line(writer, "421 4.4.2 Data transfer timed out")
                return False
            except ValueError:
                await self._send_line(writer, "552 5.3.4 Message size exceeds fixed maximum")
                return False

            if not raw_line:
                return False
            if raw_line in (b".\r\n", b".\n"):
                break

            unstuffed = raw_line[1:] if raw_line.startswith(b"..") else raw_line
            total_bytes += len(unstuffed)
            if total_bytes > self.max_message_bytes:
                if not oversized:
                    oversized = True
                    chunks.clear()
                if total_bytes > drain_limit:
                    await self._send_line(writer, "552 5.3.4 Message size exceeds fixed maximum")
                    return False
                continue
            chunks.append(unstuffed)

        if oversized:
            await self._send_line(writer, "552 5.3.4 Message size exceeds fixed maximum")
            return True

        raw_email = b"".join(chunks)
        loop = asyncio.get_running_loop()
        try:
            filtered_bytes, report = await loop.run_in_executor(
                self._scan_executor,
                self.gateway.process_email_bytes,
                raw_email,
            )
        except Exception:
            logger.exception("SMTP content filter failed during inspection")
            await self._send_line(writer, "451 4.3.0 Temporary content filter error")
            return True

        password_locked = _report_has_password_locked(report)
        has_violation = report.malicious_attachments > 0 or password_locked or report.unavailable_attachments > 0
        if self.mode == "reject" and has_violation:
            await self._send_line(writer, "554 5.7.1 Malicious or locked PDF rejected by MalPDF policy")
            return True

        status = _status_from_report(report)
        relay_headers = [
            ("X-MalPDF-Engine", ENGINE_HEADER_VALUE),
            ("X-MalPDF-Status", status),
            ("X-MalPDF-Attachments-Scanned", str(report.total_attachments)),
            ("X-MalPDF-Malicious-Attachments", str(report.malicious_attachments)),
            ("X-MalPDF-Latency-Ms", f"{report.processing_latency_ms:.2f}"),
        ]
        outbound_bytes = _prepend_malpdf_headers(filtered_bytes, relay_headers)

        try:
            await loop.run_in_executor(
                self._relay_executor,
                self._relay_upstream,
                mail_from,
                rcpt_tos,
                outbound_bytes,
            )
        except (OSError, smtplib.SMTPException) as exc:
            logger.warning("Upstream MTA relay failed (%s:%d): %s", self.upstream_host, self.upstream_port, exc)
            await self._send_line(writer, "451 4.3.0 Upstream MTA temporarily unavailable")
            return True

        await self._send_line(writer, f"250 2.0.0 Ok: relayed via MalPDF ({status})")
        return True

    def _relay_upstream(self, mail_from: str, rcpt_tos: list[str], payload: bytes) -> None:
        with smtplib.SMTP(self.upstream_host, self.upstream_port, timeout=self.upstream_timeout) as client:
            client.ehlo_or_helo_if_needed()
            refused = client.sendmail(mail_from, rcpt_tos, payload)
            if refused:
                raise smtplib.SMTPRecipientsRefused(refused)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m malpdf.daemons.smtp_relay",
        description="Live inline RFC 5321 ESMTP content-filter relay for MalPDF DeepDetection.",
    )
    parser.add_argument("--listen-host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--listen-port", type=int, default=10025, help="Bind port (default: 10025)")
    parser.add_argument("--upstream-host", default="127.0.0.1", help="Upstream MTA host (default: 127.0.0.1)")
    parser.add_argument("--upstream-port", type=int, default=10026, help="Upstream MTA port (default: 10026)")
    parser.add_argument(
        "--mode",
        choices=("disarm-relay", "reject"),
        default="disarm-relay",
        help="Action on malicious/locked PDFs (default: disarm-relay)",
    )
    parser.add_argument(
        "--quarantine-dir",
        type=Path,
        default=Path(tempfile.gettempdir()) / "malpdf_smtp_quarantine",
        help="Directory for quarantined original attachments",
    )
    parser.add_argument(
        "--max-message-bytes",
        type=int,
        default=_DEFAULT_MAX_MESSAGE_BYTES,
        help=f"Maximum accepted message size in bytes (default: {_DEFAULT_MAX_MESSAGE_BYTES})",
    )
    parser.add_argument("--backend", choices=("auto", "onnx", "pytorch"), default="auto")
    parser.add_argument("--device", default="cpu")
    parser.add_argument("--upstream-timeout", type=float, default=30.0)
    parser.add_argument("--log-level", default="INFO")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, str(args.log_level).upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    server = MalPDFSmtpRelayServer(
        listen_host=args.listen_host,
        listen_port=args.listen_port,
        upstream_host=args.upstream_host,
        upstream_port=args.upstream_port,
        mode=args.mode,
        quarantine_dir=args.quarantine_dir,
        max_message_bytes=args.max_message_bytes,
        upstream_timeout=args.upstream_timeout,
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
