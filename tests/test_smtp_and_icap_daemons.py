from __future__ import annotations

import ast
import asyncio
import email
from email.mime.application import MIMEApplication
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
import io
import json
import os
from pathlib import Path
import smtplib
import socket
import subprocess
import sys
from typing import Any

import pikepdf
import pymupdf as fitz
import pytest

from malpdf.cdr.engine import PDFDisarmer
from malpdf.cdr.fixtures import load_real_benign_bytes, load_real_threat_bytes
from malpdf.daemons.icap_server import MalPDFIcapServer
from malpdf.daemons.icap_server import build_arg_parser as build_icap_parser
from malpdf.daemons.runtime_bridge import load_scanner_engine
from malpdf.daemons.smtp_relay import MalPDFSmtpRelayServer
from malpdf.daemons.smtp_relay import build_arg_parser as build_smtp_parser

REPO_ROOT = Path(__file__).resolve().parents[1]
DAEMONS_DIR = REPO_ROOT / "src" / "malpdf" / "daemons"


@pytest.fixture(scope="module")
def shared_onnx_scanner() -> Any:
    scanner, backend = load_scanner_engine(backend="auto")
    assert backend == "onnx"
    assert getattr(scanner, "weights_loaded", False) is True
    return scanner


def _extract_pdf_pages_and_text(pdf_bytes: bytes) -> tuple[int, str]:
    with fitz.open(stream=pdf_bytes, filetype="pdf") as doc:
        return len(doc), "\n".join(page.get_text("text") for page in doc).strip()


def _assert_cdr_invariants_and_benign_rescan(
    raw_pdf: bytes,
    sanitized_pdf: bytes,
    scanner: Any,
) -> None:
    orig_pages, orig_text = _extract_pdf_pages_and_text(raw_pdf)
    clean_pages, clean_text = _extract_pdf_pages_and_text(sanitized_pdf)

    assert len(sanitized_pdf) > 0.8 * len(raw_pdf)
    assert orig_pages > 0
    assert clean_pages == orig_pages
    assert orig_text and clean_text == orig_text

    rescan = scanner.scan_bytes(sanitized_pdf, file_name="post_cdr_check.pdf", explain=False)
    assert rescan.prediction_available is True
    assert rescan.verdict == "BENIGN"


def _make_password_locked_pdf(source_pdf: bytes, password: str = "SecretVault#2026") -> bytes:
    buf = io.BytesIO()
    with pikepdf.open(io.BytesIO(source_pdf)) as pdf:
        pdf.save(buf, encryption=pikepdf.Encryption(user=password, owner=password, R=6))
    return buf.getvalue()


def _build_test_email(
    attachments: list[tuple[str, bytes]],
    *,
    body_text: str = "Please review the attached PDF.",
    extra_headers: dict[str, str] | None = None,
) -> bytes:
    msg = MIMEMultipart()
    msg["From"] = "sender@corp.example"
    msg["To"] = "recipient@internal.example"
    msg["Subject"] = "MalPDF Live Daemon Test"
    msg["Message-ID"] = "<malpdf-daemon-test@internal.example>"
    for key, value in (extra_headers or {}).items():
        msg[key] = value
    msg.attach(MIMEText(body_text, "plain"))
    for filename, payload in attachments:
        part = MIMEApplication(payload, _subtype="pdf")
        part.add_header("Content-Disposition", "attachment", filename=filename)
        msg.attach(part)
    return msg.as_bytes()


class _AsyncSmtpSinkServer:
    """Minimal RFC 5321 downstream MTA sink capturing relayed envelopes and payloads."""

    def __init__(self) -> None:
        self.received: list[dict[str, Any]] = []
        self._server: asyncio.AbstractServer | None = None
        self.port: int = 0

    async def __aenter__(self) -> _AsyncSmtpSinkServer:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        assert self._server.sockets
        self.port = int(self._server.sockets[0].getsockname()[1])
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        mail_from = ""
        rcpt_tos: list[str] = []
        try:
            writer.write(b"220 sink.local ESMTP ready\r\n")
            await writer.drain()
            while True:
                raw = await reader.readline()
                if not raw:
                    break
                line = raw.rstrip(b"\r\n").decode("utf-8", errors="replace")
                upper = line.upper()
                if upper.startswith("EHLO"):
                    writer.write(b"250-sink.local\r\n250 8BITMIME\r\n")
                elif upper.startswith("HELO"):
                    writer.write(b"250 sink.local\r\n")
                elif upper.startswith("MAIL FROM:"):
                    addr = line.split(":", 1)[1].strip().split()[0].strip("<>")
                    mail_from = addr
                    rcpt_tos = []
                    writer.write(b"250 OK\r\n")
                elif upper.startswith("RCPT TO:"):
                    addr = line.split(":", 1)[1].strip().split()[0].strip("<>")
                    rcpt_tos.append(addr)
                    writer.write(b"250 OK\r\n")
                elif upper == "DATA":
                    writer.write(b"354 Go ahead\r\n")
                    await writer.drain()
                    chunks: list[bytes] = []
                    while True:
                        dline = await reader.readline()
                        if not dline or dline in (b".\r\n", b".\n"):
                            break
                        chunks.append(dline[1:] if dline.startswith(b"..") else dline)
                    self.received.append(
                        {
                            "mail_from": mail_from,
                            "rcpt_tos": list(rcpt_tos),
                            "raw_data": b"".join(chunks),
                        }
                    )
                    writer.write(b"250 Queued\r\n")
                elif upper == "RSET":
                    mail_from = ""
                    rcpt_tos = []
                    writer.write(b"250 OK\r\n")
                elif upper == "NOOP":
                    writer.write(b"250 OK\r\n")
                elif upper == "QUIT":
                    writer.write(b"221 Bye\r\n")
                    await writer.drain()
                    break
                else:
                    writer.write(b"502 Not implemented\r\n")
                await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()


def _encode_chunked(data: bytes) -> bytes:
    if not data:
        return b"0\r\n\r\n"
    return f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n0\r\n\r\n"


async def _read_icap_response(reader: asyncio.StreamReader) -> dict[str, Any]:
    status_raw = await asyncio.wait_for(reader.readline(), timeout=15.0)
    status_line = status_raw.rstrip(b"\r\n").decode("latin-1")
    parts = status_line.split(None, 2)
    status_code = int(parts[1])

    headers: dict[str, str] = {}
    while True:
        line = await asyncio.wait_for(reader.readline(), timeout=15.0)
        if line in (b"\r\n", b"\n", b""):
            break
        k, v = line.rstrip(b"\r\n").decode("latin-1").split(":", 1)
        headers[k.strip().lower()] = v.strip()

    encap_str = headers.get("encapsulated", "")
    encap: list[tuple[str, int]] = []
    if encap_str:
        for item in encap_str.split(","):
            name, off = item.strip().split("=", 1)
            encap.append((name.strip().lower(), int(off.strip())))

    sections: dict[str, bytes] = {}
    body = b""
    if encap:
        hdr_len = encap[-1][1]
        encap_raw = await asyncio.wait_for(reader.readexactly(hdr_len), timeout=15.0) if hdr_len > 0 else b""
        for i in range(len(encap) - 1):
            sections[encap[i][0]] = encap_raw[encap[i][1] : encap[i + 1][1]]
        if encap[-1][0] != "null-body":
            chunks: list[bytes] = []
            while True:
                sz_line = await asyncio.wait_for(reader.readline(), timeout=15.0)
                sz = int(sz_line.strip().split(b";", 1)[0], 16)
                if sz == 0:
                    await asyncio.wait_for(reader.readline(), timeout=15.0)
                    break
                chunks.append(await asyncio.wait_for(reader.readexactly(sz), timeout=15.0))
                assert await asyncio.wait_for(reader.readexactly(2), timeout=15.0) == b"\r\n"
            body = b"".join(chunks)

    return {
        "status_line": status_line,
        "status_code": status_code,
        "headers": headers,
        "sections": sections,
        "body": body,
    }


def _parse_http_header_map(raw_http_hdr: bytes) -> tuple[str, dict[str, str]]:
    lines = raw_http_hdr.decode("latin-1").split("\r\n")
    start_line = lines[0]
    hdrs: dict[str, str] = {}
    for line in lines[1:]:
        if not line:
            break
        k, v = line.split(":", 1)
        hdrs[k.strip().lower()] = v.strip()
    return start_line, hdrs


def test_daemons_torch_free_imports_and_onnx_runtime_bridge() -> None:
    for py_file in sorted(DAEMONS_DIR.glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in tree.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name != "torch" and not alias.name.startswith("torch."), (
                        f"Top-level torch in {py_file}"
                    )
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                assert mod != "torch" and not mod.startswith("torch."), f"Top-level torch in {py_file}"
                assert not mod.startswith("malpdf.scanner.engine"), f"Top-level scanner.engine in {py_file}"

    probe_code = (
        "import sys; "
        "import malpdf.daemons, malpdf.daemons.runtime_bridge, "
        "malpdf.daemons.smtp_relay, malpdf.daemons.icap_server; "
        "assert 'torch' not in sys.modules, 'torch imported at import time'; "
        "scanner, backend = malpdf.daemons.runtime_bridge.load_scanner_engine('auto'); "
        "assert backend == 'onnx', f'unexpected backend: {backend}'; "
        "assert scanner.weights_loaded is True; "
        "assert 'torch' not in sys.modules, 'torch imported during ONNX load'; "
        "print(malpdf.daemons.__file__)"
    )
    env = {**os.environ, "PYTHONPATH": str(REPO_ROOT / "src")}
    proc = subprocess.run(
        [sys.executable, "-c", probe_code],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Subprocess failed:\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}"
    assert Path(proc.stdout.strip()).resolve().is_relative_to(REPO_ROOT.resolve())

    for mod in ("malpdf.daemons.smtp_relay", "malpdf.daemons.icap_server"):
        cli_proc = subprocess.run(
            [sys.executable, "-m", mod, "--help"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert cli_proc.returncode == 0, f"{mod} --help failed: {cli_proc.stderr}"


def test_smtp_relay_benign_disarm_relay_headers_and_dot_unstuffing(
    tmp_path: Path,
    shared_onnx_scanner: Any,
) -> None:
    benign_pdf = load_real_benign_bytes()
    raw_email = _build_test_email(
        [("quarterly_report.pdf", benign_pdf)],
        body_text="Line 1\r\n.leading-dot-payload\r\n..double-dot-payload\r\nEnd.",
        extra_headers={"X-MalPDF-Status": "SPOOFED"},
    )

    async def run() -> None:
        async with _AsyncSmtpSinkServer() as sink:
            async with MalPDFSmtpRelayServer(
                listen_host="127.0.0.1",
                listen_port=0,
                upstream_host="127.0.0.1",
                upstream_port=sink.port,
                mode="disarm-relay",
                quarantine_dir=tmp_path / "quarantine",
                scanner_engine=shared_onnx_scanner,
            ) as relay:

                def send_mail() -> None:
                    with smtplib.SMTP("127.0.0.1", relay.bound_port, timeout=15) as client:
                        code, _ = client.ehlo("test-client.local")
                        assert code == 250
                        assert client.has_extn("size")
                        assert client.has_extn("8bitmime")
                        client.sendmail(
                            "alice@corp.example",
                            ["bob@internal.example", "carol@internal.example"],
                            raw_email,
                        )

                await asyncio.to_thread(send_mail)
            assert len(sink.received) == 1
            delivered = sink.received[0]
            assert delivered["mail_from"] == "alice@corp.example"
            assert delivered["rcpt_tos"] == ["bob@internal.example", "carol@internal.example"]

            parsed = email.message_from_bytes(delivered["raw_data"])
            assert parsed["X-MalPDF-Engine"] == "PDF-TransGraph-v4.2"
            assert parsed.get_all("X-MalPDF-Status") == ["CLEAN"]
            assert parsed["X-MalPDF-Attachments-Scanned"] == "1"
            assert parsed["X-MalPDF-Malicious-Attachments"] == "0"
            assert float(parsed["X-MalPDF-Latency-Ms"]) >= 0.0

            text_parts = [p for p in parsed.walk() if p.get_content_type() == "text/plain"]
            assert text_parts
            decoded_body = (text_parts[0].get_payload(decode=True) or b"").decode("utf-8", errors="replace")
            assert ".leading-dot-payload" in decoded_body
            assert "..double-dot-payload" in decoded_body

            pdf_part = next(p for p in parsed.walk() if p.get_filename())
            assert pdf_part.get_payload(decode=True) == benign_pdf

    asyncio.run(run())


def test_smtp_relay_threat_disarm_relay_enforces_cdr_invariants(
    tmp_path: Path,
    shared_onnx_scanner: Any,
) -> None:
    threat_pdf = load_real_threat_bytes()
    raw_email = _build_test_email([("invoice_threat.pdf", threat_pdf)])
    quarantine_dir = tmp_path / "q_threat"

    async def run() -> None:
        async with _AsyncSmtpSinkServer() as sink:
            async with MalPDFSmtpRelayServer(
                listen_host="127.0.0.1",
                listen_port=0,
                upstream_host="127.0.0.1",
                upstream_port=sink.port,
                mode="disarm-relay",
                quarantine_dir=quarantine_dir,
                scanner_engine=shared_onnx_scanner,
            ) as relay:

                def send_mail() -> None:
                    with smtplib.SMTP("127.0.0.1", relay.bound_port, timeout=20) as client:
                        client.sendmail("attacker@external.example", ["victim@internal.example"], raw_email)

                await asyncio.to_thread(send_mail)

                assert len(sink.received) == 1
                assert len(list(quarantine_dir.glob("*.pdf"))) == 1
                parsed = email.message_from_bytes(sink.received[0]["raw_data"])
                assert parsed["X-MalPDF-Engine"] == "PDF-TransGraph-v4.2"
                assert parsed["X-MalPDF-Status"] == "DISARMED"
                assert parsed["X-MalPDF-Attachments-Scanned"] == "1"
                assert parsed["X-MalPDF-Malicious-Attachments"] == "1"
                assert float(parsed["X-MalPDF-Latency-Ms"]) >= 0.0

                pdf_part = next(p for p in parsed.walk() if p.get_filename())
                disarmed_bytes = pdf_part.get_payload(decode=True)
                assert disarmed_bytes is not None
                _assert_cdr_invariants_and_benign_rescan(threat_pdf, disarmed_bytes, shared_onnx_scanner)

                locked_pdf = _make_password_locked_pdf(load_real_benign_bytes())
                locked_email = _build_test_email([("vault_locked.pdf", locked_pdf)], body_text="No password provided.")

                def send_locked() -> None:
                    with smtplib.SMTP("127.0.0.1", relay.bound_port, timeout=20) as client:
                        client.sendmail("sender@external.example", ["victim@internal.example"], locked_email)

                await asyncio.to_thread(send_locked)
                assert len(sink.received) == 2
                parsed_locked = email.message_from_bytes(sink.received[1]["raw_data"])
                assert parsed_locked["X-MalPDF-Status"] == "QUARANTINED"
                att_locked = next(p for p in parsed_locked.walk() if p.get_filename())
                assert att_locked["X-MalPDF-Quarantined"] == "TRUE"
                assert att_locked.get_filename() == "quarantined_vault_locked.pdf.txt"

    asyncio.run(run())


def test_smtp_relay_reject_mode_blocks_threat_and_password_locked_pdfs(
    tmp_path: Path,
    shared_onnx_scanner: Any,
) -> None:
    threat_pdf = load_real_threat_bytes()
    benign_pdf = load_real_benign_bytes()
    locked_pdf = _make_password_locked_pdf(benign_pdf)

    threat_email = _build_test_email([("malicious.pdf", threat_pdf)])
    locked_email = _build_test_email([("locked.pdf", locked_pdf)], body_text="Encrypted document attached.")
    clean_email = _build_test_email([("clean.pdf", benign_pdf)])

    async def run() -> None:
        async with _AsyncSmtpSinkServer() as sink:
            async with MalPDFSmtpRelayServer(
                listen_host="127.0.0.1",
                listen_port=0,
                upstream_host="127.0.0.1",
                upstream_port=sink.port,
                mode="reject",
                quarantine_dir=tmp_path / "q_reject",
                scanner_engine=shared_onnx_scanner,
            ) as relay:

                def send_expect_554(payload: bytes) -> smtplib.SMTPDataError:
                    with smtplib.SMTP("127.0.0.1", relay.bound_port, timeout=20) as client:
                        with pytest.raises(smtplib.SMTPDataError) as exc_info:
                            client.sendmail("sender@external.example", ["user@internal.example"], payload)
                        return exc_info.value

                err_threat = await asyncio.to_thread(send_expect_554, threat_email)
                assert err_threat.smtp_code == 554
                assert b"Malicious or locked PDF rejected by MalPDF policy" in err_threat.smtp_error

                err_locked = await asyncio.to_thread(send_expect_554, locked_email)
                assert err_locked.smtp_code == 554
                assert b"Malicious or locked PDF rejected by MalPDF policy" in err_locked.smtp_error

                assert len(sink.received) == 0

                def send_clean() -> None:
                    with smtplib.SMTP("127.0.0.1", relay.bound_port, timeout=20) as client:
                        client.sendmail("sender@external.example", ["user@internal.example"], clean_email)

                await asyncio.to_thread(send_clean)
                assert len(sink.received) == 1
                parsed = email.message_from_bytes(sink.received[0]["raw_data"])
                assert parsed["X-MalPDF-Status"] == "CLEAN"

    asyncio.run(run())


def test_smtp_relay_upstream_unavailable_451_and_size_limit_552(
    tmp_path: Path,
    shared_onnx_scanner: Any,
) -> None:
    benign_pdf = load_real_benign_bytes()
    clean_email = _build_test_email([("report.pdf", benign_pdf)])

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        closed_port = int(probe.getsockname()[1])

    async def run() -> None:
        async with MalPDFSmtpRelayServer(
            listen_host="127.0.0.1",
            listen_port=0,
            upstream_host="127.0.0.1",
            upstream_port=closed_port,
            mode="disarm-relay",
            quarantine_dir=tmp_path / "q_down",
            upstream_timeout=3.0,
            scanner_engine=shared_onnx_scanner,
        ) as relay_down:

            def send_upstream_down() -> smtplib.SMTPDataError:
                with smtplib.SMTP("127.0.0.1", relay_down.bound_port, timeout=15) as client:
                    with pytest.raises(smtplib.SMTPDataError) as exc_info:
                        client.sendmail("sender@corp.example", ["dest@internal.example"], clean_email)
                    return exc_info.value

            err_451 = await asyncio.to_thread(send_upstream_down)
            assert err_451.smtp_code == 451
            assert b"Upstream MTA temporarily unavailable" in err_451.smtp_error

        async with _AsyncSmtpSinkServer() as sink:
            async with MalPDFSmtpRelayServer(
                listen_host="127.0.0.1",
                listen_port=0,
                upstream_host="127.0.0.1",
                upstream_port=sink.port,
                mode="disarm-relay",
                quarantine_dir=tmp_path / "q_size",
                max_message_bytes=512,
                scanner_engine=shared_onnx_scanner,
            ) as relay_small:
                reader, writer = await asyncio.open_connection("127.0.0.1", relay_small.bound_port)
                try:
                    greeting = await reader.readline()
                    assert greeting.startswith(b"220 ")

                    writer.write(b"EHLO size-test.local\r\n")
                    await writer.drain()
                    ehlo_lines: list[bytes] = []
                    while True:
                        line = await reader.readline()
                        ehlo_lines.append(line)
                        if line.startswith(b"250 "):
                            break
                    assert any(b"SIZE 512" in line for line in ehlo_lines)
                    assert any(b"8BITMIME" in line for line in ehlo_lines)

                    # Oversized declared MAIL FROM SIZE parameter
                    writer.write(b"MAIL FROM:<a@example.com> SIZE=2048\r\n")
                    await writer.drain()
                    resp_size = await reader.readline()
                    assert resp_size.startswith(b"552 5.3.4 ")

                    # Oversized undeclared DATA stream
                    writer.write(b"MAIL FROM:<a@example.com>\r\n")
                    await writer.drain()
                    assert (await reader.readline()).startswith(b"250 ")

                    writer.write(b"RCPT TO:<b@example.com>\r\n")
                    await writer.drain()
                    assert (await reader.readline()).startswith(b"250 ")

                    writer.write(b"DATA\r\n")
                    await writer.drain()
                    assert (await reader.readline()).startswith(b"354 ")

                    writer.write(b"Subject: Oversize\r\n\r\n" + (b"X" * 1024) + b"\r\n.\r\n")
                    await writer.drain()
                    resp_data = await reader.readline()
                    assert resp_data.startswith(b"552 5.3.4 Message size exceeds fixed maximum")

                    # Session remains healthy for NOOP / RSET / QUIT
                    writer.write(b"NOOP\r\n")
                    await writer.drain()
                    assert (await reader.readline()).startswith(b"250 ")

                    writer.write(b"RSET\r\n")
                    await writer.drain()
                    assert (await reader.readline()).startswith(b"250 ")

                    writer.write(b"QUIT\r\n")
                    await writer.drain()
                    assert (await reader.readline()).startswith(b"221 ")
                finally:
                    writer.close()
                    await writer.wait_closed()
            assert len(sink.received) == 0

    asyncio.run(run())


def test_icap_options_and_respmod_benign_204_and_200(shared_onnx_scanner: Any) -> None:
    benign_pdf = load_real_benign_bytes()

    async def run() -> None:
        async with MalPDFIcapServer(
            listen_host="127.0.0.1",
            listen_port=0,
            mode="disarm",
            scanner_engine=shared_onnx_scanner,
        ) as icap:
            reader, writer = await asyncio.open_connection("127.0.0.1", icap.bound_port)
            try:
                # 1. OPTIONS
                writer.write(
                    f"OPTIONS icap://127.0.0.1:{icap.bound_port}/malpdf ICAP/1.0\r\n"
                    f"Host: 127.0.0.1:{icap.bound_port}\r\n"
                    "\r\n".encode("ascii")
                )
                await writer.drain()
                opt = await _read_icap_response(reader)
                assert opt["status_code"] == 200
                assert opt["headers"]["methods"] == "RESPMOD, REQMOD"
                assert opt["headers"]["service"] == "MalPDF DeepDetection ICAP v4.2"
                assert opt["headers"]["istag"] == '"MalPDF-v4.2"'
                assert opt["headers"]["allow"] == "204"
                assert opt["headers"]["preview"] == "1024"
                assert opt["headers"]["transfer-complete"] == "*"
                assert opt["headers"]["encapsulated"] == "null-body=0"

                # 2. RESPMOD benign with Allow: 204
                req_hdr = b"GET /docs/benign.pdf HTTP/1.1\r\nHost: files.example\r\n\r\n"
                res_hdr = (
                    f"HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\nContent-Length: {len(benign_pdf)}\r\n\r\n"
                ).encode("ascii")
                encap = f"req-hdr=0, res-hdr={len(req_hdr)}, res-body={len(req_hdr) + len(res_hdr)}"
                writer.write(
                    f"RESPMOD icap://127.0.0.1:{icap.bound_port}/malpdf ICAP/1.0\r\n"
                    f"Host: 127.0.0.1:{icap.bound_port}\r\n"
                    "Allow: 204\r\n"
                    f"Encapsulated: {encap}\r\n"
                    "\r\n".encode("ascii")
                    + req_hdr
                    + res_hdr
                    + _encode_chunked(benign_pdf)
                )
                await writer.drain()
                resp_204 = await _read_icap_response(reader)
                assert resp_204["status_code"] == 204
                assert resp_204["headers"]["istag"] == '"MalPDF-v4.2"'
                assert resp_204["headers"]["encapsulated"] == "null-body=0"

                # 3. RESPMOD benign WITHOUT Allow: 204 -> 200 OK + X-MalPDF-ICAP-Verdict: BENIGN
                writer.write(
                    f"RESPMOD icap://127.0.0.1:{icap.bound_port}/malpdf ICAP/1.0\r\n"
                    f"Host: 127.0.0.1:{icap.bound_port}\r\n"
                    f"Encapsulated: {encap}\r\n"
                    "\r\n".encode("ascii")
                    + req_hdr
                    + res_hdr
                    + _encode_chunked(benign_pdf)
                )
                await writer.drain()
                resp_200 = await _read_icap_response(reader)
                assert resp_200["status_code"] == 200
                assert resp_200["headers"]["x-malpdf-icap-verdict"] == "BENIGN"
                _, http_hdrs = _parse_http_header_map(resp_200["sections"]["res-hdr"])
                assert http_hdrs["x-malpdf-icap-verdict"] == "BENIGN"
                assert resp_200["body"] == benign_pdf
            finally:
                writer.close()
                await writer.wait_closed()

    asyncio.run(run())


def test_icap_respmod_disarm_threat_enforces_all_cdr_invariants(shared_onnx_scanner: Any) -> None:
    threat_pdf = load_real_threat_bytes()

    async def run() -> None:
        async with MalPDFIcapServer(
            listen_host="127.0.0.1",
            listen_port=0,
            mode="disarm",
            scanner_engine=shared_onnx_scanner,
        ) as icap:
            reader, writer = await asyncio.open_connection("127.0.0.1", icap.bound_port)
            try:
                req_hdr = b"GET /download/invoice_threat.pdf HTTP/1.1\r\nHost: files.example\r\n\r\n"
                res_hdr = (
                    f"HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\nContent-Length: {len(threat_pdf)}\r\n\r\n"
                ).encode("ascii")
                encap = f"req-hdr=0, res-hdr={len(req_hdr)}, res-body={len(req_hdr) + len(res_hdr)}"
                writer.write(
                    f"RESPMOD icap://127.0.0.1:{icap.bound_port}/malpdf ICAP/1.0\r\n"
                    f"Host: 127.0.0.1:{icap.bound_port}\r\n"
                    "Allow: 204\r\n"
                    f"Encapsulated: {encap}\r\n"
                    "\r\n".encode("ascii")
                    + req_hdr
                    + res_hdr
                    + _encode_chunked(threat_pdf)
                )
                await writer.drain()
                resp = await _read_icap_response(reader)
                assert resp["status_code"] == 200
                assert resp["headers"]["x-malpdf-icap-action"] == "DISARMED"
                assert resp["headers"]["x-infection-found"] == "Type=0; Resolution=1; Threat=MalPDF.TransGraph.v4.2"

                status_line, http_hdrs = _parse_http_header_map(resp["sections"]["res-hdr"])
                assert status_line == "HTTP/1.1 200 OK"
                assert http_hdrs["x-malpdf-icap-action"] == "DISARMED"
                assert int(http_hdrs["content-length"]) == len(resp["body"])

                _assert_cdr_invariants_and_benign_rescan(threat_pdf, resp["body"], shared_onnx_scanner)
            finally:
                writer.close()
                await writer.wait_closed()

    asyncio.run(run())


def test_icap_respmod_block_mode_and_cdr_fail_closed(shared_onnx_scanner: Any) -> None:
    threat_pdf = load_real_threat_bytes()
    locked_pdf = _make_password_locked_pdf(load_real_benign_bytes())

    class _FailingTextIntegrityDisarmer(PDFDisarmer):
        def sanitize_bytes(self, data: bytes, *args: Any, **kwargs: Any) -> tuple[bytes, Any]:
            cleaned, audit = super().sanitize_bytes(data, *args, **kwargs)
            audit.text_integrity_verified = False
            return cleaned, audit

    async def send_respmod(port: int, payload: bytes) -> dict[str, Any]:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            res_hdr = (
                f"HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\nContent-Length: {len(payload)}\r\n\r\n"
            ).encode("ascii")
            writer.write(
                f"RESPMOD icap://127.0.0.1:{port}/malpdf ICAP/1.0\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Encapsulated: res-hdr=0, res-body={len(res_hdr)}\r\n"
                "\r\n".encode("ascii")
                + res_hdr
                + _encode_chunked(payload)
            )
            await writer.drain()
            return await _read_icap_response(reader)
        finally:
            writer.close()
            await writer.wait_closed()

    async def run() -> None:
        # 1. Explicit block mode on threat PDF
        async with MalPDFIcapServer(
            listen_host="127.0.0.1",
            listen_port=0,
            mode="block",
            scanner_engine=shared_onnx_scanner,
        ) as icap_block:
            resp = await send_respmod(icap_block.bound_port, threat_pdf)
            assert resp["status_code"] == 200
            assert resp["headers"]["x-infection-found"] == "Type=0; Resolution=2; Threat=MalPDF.TransGraph.v4.2"
            status_line, http_hdrs = _parse_http_header_map(resp["sections"]["res-hdr"])
            assert status_line == "HTTP/1.1 403 Forbidden"
            assert http_hdrs["content-type"] == "application/json"
            assert int(http_hdrs["content-length"]) == len(resp["body"])
            payload = json.loads(resp["body"].decode("utf-8"))
            assert payload["action"] == "BLOCKED"
            assert payload["verdict"] == "MALICIOUS"

        # 2. Password-locked PDF in disarm mode fails closed to 403
        async with MalPDFIcapServer(
            listen_host="127.0.0.1",
            listen_port=0,
            mode="disarm",
            scanner_engine=shared_onnx_scanner,
        ) as icap_disarm:
            resp_locked = await send_respmod(icap_disarm.bound_port, locked_pdf)
            assert resp_locked["status_code"] == 200
            assert resp_locked["headers"]["x-infection-found"] == "Type=0; Resolution=2; Threat=MalPDF.TransGraph.v4.2"
            status_line, _ = _parse_http_header_map(resp_locked["sections"]["res-hdr"])
            assert status_line == "HTTP/1.1 403 Forbidden"

        # 3. Failed CDR invariant fails closed to 403
        async with MalPDFIcapServer(
            listen_host="127.0.0.1",
            listen_port=0,
            mode="disarm",
            scanner_engine=shared_onnx_scanner,
            disarmer=_FailingTextIntegrityDisarmer(),
        ) as icap_fail_closed:
            resp_fc = await send_respmod(icap_fail_closed.bound_port, threat_pdf)
            assert resp_fc["status_code"] == 200
            assert resp_fc["headers"]["x-infection-found"] == "Type=0; Resolution=2; Threat=MalPDF.TransGraph.v4.2"
            status_line, _ = _parse_http_header_map(resp_fc["sections"]["res-hdr"])
            assert status_line == "HTTP/1.1 403 Forbidden"
            fc_json = json.loads(resp_fc["body"].decode("utf-8"))
            assert fc_json["reason"] == "cdr_text_integrity_unverified"

    asyncio.run(run())


def test_icap_preview_ieof_and_100_continue_flows(shared_onnx_scanner: Any) -> None:
    threat_pdf = load_real_threat_bytes()
    benign_pdf = load_real_benign_bytes()
    assert len(threat_pdf) > 1024
    assert len(benign_pdf) > 1024

    async def run() -> None:
        async with MalPDFIcapServer(
            listen_host="127.0.0.1",
            listen_port=0,
            mode="disarm",
            scanner_engine=shared_onnx_scanner,
        ) as icap:
            # 1. Preview + 0; ieof on small non-PDF -> 204 No Modifications
            reader, writer = await asyncio.open_connection("127.0.0.1", icap.bound_port)
            try:
                small_html = b"<html><body>Hello world</body></html>"
                res_hdr = (
                    f"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {len(small_html)}\r\n\r\n"
                ).encode("ascii")
                preview_ieof = f"{len(small_html):x}\r\n".encode("ascii") + small_html + b"\r\n0; ieof\r\n\r\n"
                writer.write(
                    f"RESPMOD icap://127.0.0.1:{icap.bound_port}/malpdf ICAP/1.0\r\n"
                    f"Host: 127.0.0.1:{icap.bound_port}\r\n"
                    "Allow: 204\r\n"
                    "Preview: 1024\r\n"
                    f"Encapsulated: res-hdr=0, res-body={len(res_hdr)}\r\n"
                    "\r\n".encode("ascii")
                    + res_hdr
                    + preview_ieof
                )
                await writer.drain()
                resp_ieof = await _read_icap_response(reader)
                assert resp_ieof["status_code"] == 204
            finally:
                writer.close()
                await writer.wait_closed()

            # 2. Preview: 1024 + 100 Continue on threat PDF -> DISARMED 200 OK
            reader, writer = await asyncio.open_connection("127.0.0.1", icap.bound_port)
            try:
                res_hdr = (
                    f"HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\nContent-Length: {len(threat_pdf)}\r\n\r\n"
                ).encode("ascii")
                first_part = threat_pdf[:1024]
                rest_part = threat_pdf[1024:]
                writer.write(
                    f"RESPMOD icap://127.0.0.1:{icap.bound_port}/malpdf ICAP/1.0\r\n"
                    f"Host: 127.0.0.1:{icap.bound_port}\r\n"
                    "Allow: 204\r\n"
                    "Preview: 1024\r\n"
                    f"Encapsulated: res-hdr=0, res-body={len(res_hdr)}\r\n"
                    "\r\n".encode("ascii")
                    + res_hdr
                    + _encode_chunked(first_part)
                )
                await writer.drain()

                cont = await _read_icap_response(reader)
                assert cont["status_line"] == "ICAP/1.0 100 Continue"

                writer.write(_encode_chunked(rest_part))
                await writer.drain()

                final = await _read_icap_response(reader)
                assert final["status_code"] == 200
                assert final["headers"]["x-malpdf-icap-action"] == "DISARMED"
                assert final["headers"]["x-infection-found"] == "Type=0; Resolution=1; Threat=MalPDF.TransGraph.v4.2"
                _assert_cdr_invariants_and_benign_rescan(threat_pdf, final["body"], shared_onnx_scanner)
            finally:
                writer.close()
                await writer.wait_closed()

            # 3. Preview: 1024 + 100 Continue on benign PDF -> 200 OK (RFC 3507 §4.5 forbids 204 after 100)
            reader, writer = await asyncio.open_connection("127.0.0.1", icap.bound_port)
            try:
                res_hdr = (
                    f"HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\nContent-Length: {len(benign_pdf)}\r\n\r\n"
                ).encode("ascii")
                writer.write(
                    f"RESPMOD icap://127.0.0.1:{icap.bound_port}/malpdf ICAP/1.0\r\n"
                    f"Host: 127.0.0.1:{icap.bound_port}\r\n"
                    "Allow: 204\r\n"
                    "Preview: 1024\r\n"
                    f"Encapsulated: res-hdr=0, res-body={len(res_hdr)}\r\n"
                    "\r\n".encode("ascii")
                    + res_hdr
                    + _encode_chunked(benign_pdf[:1024])
                )
                await writer.drain()

                cont = await _read_icap_response(reader)
                assert cont["status_line"] == "ICAP/1.0 100 Continue"

                writer.write(_encode_chunked(benign_pdf[1024:]))
                await writer.drain()

                final = await _read_icap_response(reader)
                assert final["status_code"] == 200
                assert final["headers"]["x-malpdf-icap-verdict"] == "BENIGN"
                assert final["body"] == benign_pdf
            finally:
                writer.close()
                await writer.wait_closed()

            # 4. Preview: 1024 on large non-PDF (>1024B) -> immediate 204 without 100 Continue
            reader, writer = await asyncio.open_connection("127.0.0.1", icap.bound_port)
            try:
                large_text = b"A" * 2048
                res_hdr = (
                    f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len(large_text)}\r\n\r\n"
                ).encode("ascii")
                writer.write(
                    f"RESPMOD icap://127.0.0.1:{icap.bound_port}/malpdf ICAP/1.0\r\n"
                    f"Host: 127.0.0.1:{icap.bound_port}\r\n"
                    "Allow: 204\r\n"
                    "Preview: 1024\r\n"
                    f"Encapsulated: res-hdr=0, res-body={len(res_hdr)}\r\n"
                    "\r\n".encode("ascii")
                    + res_hdr
                    + _encode_chunked(large_text[:1024])
                )
                await writer.drain()
                fast_204 = await _read_icap_response(reader)
                assert fast_204["status_code"] == 204
            finally:
                writer.close()
                await writer.wait_closed()

    asyncio.run(run())


def test_icap_reqmod_and_max_body_bytes_enforcement(shared_onnx_scanner: Any) -> None:
    threat_pdf = load_real_threat_bytes()

    async def run() -> None:
        # 1. REQMOD disarm
        async with MalPDFIcapServer(
            listen_host="127.0.0.1",
            listen_port=0,
            mode="disarm",
            scanner_engine=shared_onnx_scanner,
        ) as icap_disarm:
            reader, writer = await asyncio.open_connection("127.0.0.1", icap_disarm.bound_port)
            try:
                req_hdr = (
                    "POST /upload/report.pdf HTTP/1.1\r\n"
                    "Host: portal.example\r\n"
                    "Content-Type: application/pdf\r\n"
                    f"Content-Length: {len(threat_pdf)}\r\n"
                    "\r\n"
                ).encode("ascii")
                writer.write(
                    f"REQMOD icap://127.0.0.1:{icap_disarm.bound_port}/malpdf ICAP/1.0\r\n"
                    f"Host: 127.0.0.1:{icap_disarm.bound_port}\r\n"
                    f"Encapsulated: req-hdr=0, req-body={len(req_hdr)}\r\n"
                    "\r\n".encode("ascii")
                    + req_hdr
                    + _encode_chunked(threat_pdf)
                )
                await writer.drain()
                resp = await _read_icap_response(reader)
                assert resp["status_code"] == 200
                assert resp["headers"]["x-malpdf-icap-action"] == "DISARMED"
                assert resp["headers"]["x-infection-found"] == "Type=0; Resolution=1; Threat=MalPDF.TransGraph.v4.2"
                start_line, http_hdrs = _parse_http_header_map(resp["sections"]["req-hdr"])
                assert start_line == "POST /upload/report.pdf HTTP/1.1"
                assert int(http_hdrs["content-length"]) == len(resp["body"])
                _assert_cdr_invariants_and_benign_rescan(threat_pdf, resp["body"], shared_onnx_scanner)
            finally:
                writer.close()
                await writer.wait_closed()

        # 2. REQMOD block -> returns encapsulated HTTP 403 response
        async with MalPDFIcapServer(
            listen_host="127.0.0.1",
            listen_port=0,
            mode="block",
            scanner_engine=shared_onnx_scanner,
        ) as icap_block:
            reader, writer = await asyncio.open_connection("127.0.0.1", icap_block.bound_port)
            try:
                req_hdr = (
                    "POST /upload/report.pdf HTTP/1.1\r\n"
                    "Host: portal.example\r\n"
                    f"Content-Length: {len(threat_pdf)}\r\n"
                    "\r\n"
                ).encode("ascii")
                writer.write(
                    f"REQMOD icap://127.0.0.1:{icap_block.bound_port}/malpdf ICAP/1.0\r\n"
                    f"Host: 127.0.0.1:{icap_block.bound_port}\r\n"
                    f"Encapsulated: req-hdr=0, req-body={len(req_hdr)}\r\n"
                    "\r\n".encode("ascii")
                    + req_hdr
                    + _encode_chunked(threat_pdf)
                )
                await writer.drain()
                resp = await _read_icap_response(reader)
                assert resp["status_code"] == 200
                assert resp["headers"]["x-infection-found"] == "Type=0; Resolution=2; Threat=MalPDF.TransGraph.v4.2"
                start_line, _ = _parse_http_header_map(resp["sections"]["res-hdr"])
                assert start_line == "HTTP/1.1 403 Forbidden"
            finally:
                writer.close()
                await writer.wait_closed()

        # 3. max_body_bytes enforcement -> 413 Request Entity Too Large
        async with MalPDFIcapServer(
            listen_host="127.0.0.1",
            listen_port=0,
            mode="disarm",
            max_body_bytes=512,
            scanner_engine=shared_onnx_scanner,
        ) as icap_small:
            reader, writer = await asyncio.open_connection("127.0.0.1", icap_small.bound_port)
            try:
                res_hdr = b"HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\nContent-Length: 2048\r\n\r\n"
                writer.write(
                    f"RESPMOD icap://127.0.0.1:{icap_small.bound_port}/malpdf ICAP/1.0\r\n"
                    f"Host: 127.0.0.1:{icap_small.bound_port}\r\n"
                    f"Encapsulated: res-hdr=0, res-body={len(res_hdr)}\r\n"
                    "\r\n".encode("ascii")
                    + res_hdr
                    + b"800\r\n"
                )
                await writer.drain()
                resp = await _read_icap_response(reader)
                assert resp["status_code"] == 413
            finally:
                writer.close()
                await writer.wait_closed()

    asyncio.run(run())


def test_operator_integration_snippets_and_cli_parsers() -> None:
    postfix_cf = (REPO_ROOT / "integrations" / "postfix" / "master.cf.snippet").read_text(encoding="utf-8")
    postfix_readme = (REPO_ROOT / "integrations" / "postfix" / "README.md").read_text(encoding="utf-8")
    squid_conf = (REPO_ROOT / "integrations" / "icap" / "squid.conf.snippet").read_text(encoding="utf-8")
    icap_readme = (REPO_ROOT / "integrations" / "icap" / "README.md").read_text(encoding="utf-8")

    assert "10025" in postfix_cf and "10026" in postfix_cf
    assert "malpdf.daemons.smtp_relay" in postfix_readme
    assert "icap://127.0.0.1:1344/malpdf" in squid_conf
    assert "bypass=0" in squid_conf
    assert "malpdf.daemons.icap_server" in icap_readme

    smtp_args = build_smtp_parser().parse_args(
        ["--listen-port", "10025", "--upstream-port", "10026", "--mode", "reject", "--max-message-bytes", "1048576"]
    )
    assert smtp_args.listen_port == 10025
    assert smtp_args.upstream_port == 10026
    assert smtp_args.mode == "reject"
    assert smtp_args.max_message_bytes == 1048576

    icap_args = build_icap_parser().parse_args(
        ["--listen-port", "1344", "--mode", "block", "--max-body-bytes", "52428800"]
    )
    assert icap_args.listen_port == 1344
    assert icap_args.mode == "block"
    assert icap_args.max_body_bytes == 52428800
