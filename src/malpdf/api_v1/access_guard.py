from __future__ import annotations

from collections.abc import Callable, Coroutine
import hashlib
import hmac
import os
from typing import Any

from fastapi import HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from starlette.exceptions import HTTPException as StarletteHTTPException

STATELESS_V1_DEFAULT_CSP = "default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"

STATELESS_V1_HEADERS: dict[str, str] = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Cross-Origin-Resource-Policy": "cross-origin",
    "Referrer-Policy": "no-referrer",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": (
        "Authorization, X-API-Key, Content-Type, X-MalPDF-Filename, X-Webhook-URL, X-Webhook-Secret"
    ),
    "Access-Control-Expose-Headers": (
        "X-MalPDF-Verdict, X-MalPDF-Probability, X-MalPDF-Conformal-Set, "
        "X-MalPDF-Disarmed, X-MalPDF-SHA256, X-MalPDF-Score-Source, Content-Disposition, "
        "X-MalPDF-Verdict-Before, X-MalPDF-Verdict-After"
    ),
}


def _configured_api_keys() -> list[str]:
    raw = os.environ.get("MALPDF_API_KEYS", "")
    return [item.strip() for item in raw.split(",") if item.strip()]


def configured_v1_auth_mode() -> str:
    return "api_key_required" if _configured_api_keys() else "public_open"


def verify_v1_api_key(request: Request) -> tuple[str, str | None]:
    keys = _configured_api_keys()
    if not keys:
        return "public_open", None

    candidate = (request.headers.get("x-api-key") or "").strip()
    if not candidate:
        auth_header = (request.headers.get("authorization") or "").strip()
        parts = auth_header.split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            candidate = parts[1].strip()

    if not candidate:
        raise HTTPException(
            status_code=401,
            detail="invalid_or_missing_api_key",
            headers={"WWW-Authenticate": "Bearer"},
        )

    matched_key: str | None = None
    for configured in keys:
        if hmac.compare_digest(candidate, configured):
            matched_key = configured

    if matched_key is None:
        raise HTTPException(
            status_code=401,
            detail="invalid_or_missing_api_key",
            headers={"WWW-Authenticate": "Bearer"},
        )

    tenant_id = hashlib.sha256(matched_key.encode("utf-8")).hexdigest()[:16]
    return "api_key_verified", tenant_id


def _merge_stateless_headers(existing: dict[str, str] | None) -> dict[str, str]:
    merged: dict[str, str] = {}
    if existing:
        for key, value in existing.items():
            lower = key.lower()
            if lower in {"access-control-allow-credentials", "set-cookie"}:
                continue
            merged[key] = value
    merged.update(STATELESS_V1_HEADERS)
    if not any(k.lower() == "content-security-policy" for k in merged):
        merged["Content-Security-Policy"] = STATELESS_V1_DEFAULT_CSP
    return merged


def _apply_stateless_headers(response: Response) -> None:
    for header_name in ("access-control-allow-credentials", "set-cookie"):
        if header_name in response.headers:
            del response.headers[header_name]
    for key, value in STATELESS_V1_HEADERS.items():
        response.headers[key] = value
    if "content-security-policy" not in response.headers:
        response.headers["Content-Security-Policy"] = STATELESS_V1_DEFAULT_CSP


class StatelessV1Route(APIRoute):
    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        original_handler = super().get_route_handler()

        async def stateless_handler(request: Request) -> Response:
            try:
                response = await original_handler(request)
            except HTTPException as exc:
                return JSONResponse(
                    {"detail": exc.detail},
                    status_code=exc.status_code,
                    headers=_merge_stateless_headers(exc.headers),
                )
            except StarletteHTTPException as exc:
                return JSONResponse(
                    {"detail": exc.detail},
                    status_code=exc.status_code,
                    headers=_merge_stateless_headers(getattr(exc, "headers", None)),
                )
            except RequestValidationError as exc:
                return JSONResponse(
                    {"detail": exc.errors()},
                    status_code=422,
                    headers=_merge_stateless_headers(None),
                )

            _apply_stateless_headers(response)
            return response

        return stateless_handler
