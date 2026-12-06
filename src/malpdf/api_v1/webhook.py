from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import socket
import ssl
import time
from typing import Any
from urllib.parse import urlsplit

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_DEFAULT_TIMEOUT = 5.0
_DEFAULT_MAX_RESPONSE_BYTES = 65536


class WebhookBlockedError(ValueError):
    pass


def sign_webhook_payload(body_bytes: bytes, secret: str, timestamp: int) -> str:
    signing_input = f"{int(timestamp)}.".encode("ascii") + body_bytes
    digest = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_webhook_signature(body_bytes: bytes, secret: str, timestamp: int, signature: str) -> bool:
    expected = sign_webhook_payload(body_bytes, secret, timestamp)
    return hmac.compare_digest(expected, str(signature or ""))


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if (
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NET:
        return True
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _is_disallowed_ip(ip_obj.ipv4_mapped)
    return False


def _resolve_and_validate_target(target_url: str, *, allow_internal: bool) -> tuple[str, str, int, str, str]:
    cleaned = target_url.strip()
    if not cleaned or any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise WebhookBlockedError("invalid_webhook_url")
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise WebhookBlockedError("invalid_webhook_scheme")
    if parsed.username is not None or parsed.password is not None:
        raise WebhookBlockedError("webhook_url_credentials_disallowed")
    hostname = (parsed.hostname or "").strip()
    if not hostname:
        raise WebhookBlockedError("webhook_hostname_missing")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise WebhookBlockedError("invalid_webhook_port") from exc
    if not (1 <= port <= 65535):
        raise WebhookBlockedError("invalid_webhook_port")

    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    try:
        addrinfo = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise WebhookBlockedError("webhook_dns_resolution_failed") from exc
    if not addrinfo:
        raise WebhookBlockedError("webhook_dns_resolution_failed")

    validated_ips: list[str] = []
    for _family, _socktype, _proto, _canonname, sockaddr in addrinfo:
        raw_ip = str(sockaddr[0])
        zone_stripped = raw_ip.split("%", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(zone_stripped)
        except ValueError as exc:
            raise WebhookBlockedError("webhook_invalid_resolved_ip") from exc
        if not allow_internal and _is_disallowed_ip(ip_obj):
            raise WebhookBlockedError("ssrf_blocked_private_or_internal_ip")
        validated_ips.append(raw_ip)

    return scheme, hostname, port, path, validated_ips[0]


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, pinned_ip: str, port: int, *, timeout: float) -> None:
        super().__init__(pinned_ip, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, pinned_ip: str, port: int, server_hostname: str, *, timeout: float) -> None:
        super().__init__(server_hostname, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip
        self._server_hostname = server_hostname
        self._ssl_context = ssl.create_default_context()

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        try:
            self.sock = self._ssl_context.wrap_socket(raw_sock, server_hostname=self._server_hostname)
        except Exception:
            raw_sock.close()
            raise


def _format_host_header(hostname: str, scheme: str, port: int) -> str:
    host_display = f"[{hostname}]" if ":" in hostname else hostname
    default_port = 443 if scheme == "https" else 80
    return host_display if port == default_port else f"{host_display}:{port}"


def dispatch_webhook(
    event_payload: dict[str, Any],
    *,
    target_url: str | None = None,
    secret: str | None = None,
    auth_mode: str = "public_open",
    dry_run: bool = True,
    timeout: float = _DEFAULT_TIMEOUT,
    max_response_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
) -> dict[str, Any]:
    if auth_mode != "api_key_verified":
        effective_url = (target_url or "").strip()
        effective_secret = secret or ""
    else:
        effective_url = (target_url if target_url is not None else os.environ.get("MALPDF_WEBHOOK_URL", "")).strip()
        effective_secret = secret if secret is not None else os.environ.get("MALPDF_WEBHOOK_SECRET", "")

    body_bytes = json.dumps(event_payload, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")
    ts = int(time.time())
    signature = sign_webhook_payload(body_bytes, effective_secret, ts)
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "User-Agent": "MalPDF-DeepDetection-Webhook/1.0",
        "X-MalPDF-Timestamp": str(ts),
        "X-MalPDF-Signature-256": signature,
        "X-MalPDF-Event": str(event_payload.get("event") or "THREAT_DETECTED"),
    }

    if auth_mode != "api_key_verified":
        return {
            "delivered": False,
            "dry_run": True,
            "reason": "dry_run_in_public_open_mode",
            "target_url": effective_url or None,
            "timestamp": ts,
            "signature": signature,
            "headers": headers,
            "payload": event_payload,
        }

    if dry_run:
        return {
            "delivered": False,
            "dry_run": True,
            "reason": "dry_run_requested",
            "target_url": effective_url or None,
            "timestamp": ts,
            "signature": signature,
            "headers": headers,
            "payload": event_payload,
        }

    if not effective_url:
        raise WebhookBlockedError("webhook_target_url_required")

    allow_internal = os.environ.get("MALPDF_ALLOW_INTERNAL_WEBHOOKS") == "1"
    scheme, hostname, port, path, pinned_ip = _resolve_and_validate_target(effective_url, allow_internal=allow_internal)
    req_headers = {**headers, "Host": _format_host_header(hostname, scheme, port), "Connection": "close"}

    conn: http.client.HTTPConnection
    if scheme == "https":
        conn = _PinnedHTTPSConnection(pinned_ip, port, hostname, timeout=timeout)
    else:
        conn = _PinnedHTTPConnection(pinned_ip, port, timeout=timeout)

    try:
        conn.request("POST", path, body=body_bytes, headers=req_headers)
        resp = conn.getresponse()
        status = int(resp.status)
        resp_body = resp.read(max(1, int(max_response_bytes)))
    finally:
        conn.close()

    is_redirect = 300 <= status < 400
    delivered = 200 <= status < 300
    reason = "ok" if delivered else ("redirect_blocked" if is_redirect else f"http_{status}")
    return {
        "delivered": delivered,
        "dry_run": False,
        "status_code": status,
        "reason": reason,
        "pinned_ip": pinned_ip,
        "target_url": effective_url,
        "timestamp": ts,
        "signature": signature,
        "headers": headers,
        "response_excerpt": resp_body.decode("utf-8", errors="replace")[:512],
        "payload": event_payload,
    }
