"""Torch-free static page-layout, URI surface, and selective ONNX OCR extractor for Tier-2 PDF triage."""

from __future__ import annotations

import re
import threading
import time
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import numpy as np
import pymupdf as fitz

from malpdf.scanner.uri_lexical import (
    _DUAL_USE_BENIGN_HOSTING_ROOTS,
    _PUBLIC_SHORTENER_DOMAINS,
    _host_matches,
    canonicalize_extracted_uri,
    is_allowlisted_uri,
)

MAX_INSPECT_PAGES = 3
MAX_DENSITY_PAGES = 5
MAX_OCR_PAGES = 2
OCR_TARGET_DPI = 110
OCR_MAX_SIDE_PX = 1400
DEFAULT_WALL_BUDGET_SEC = 1.5

_PEM_KEY_RE = re.compile(
    r"-{3,}\s*(?:BEGIN|END)\s+[A-Z0-9 _-]*PRIVATE\s+KEY(?:\s*-{3,})?",
    re.IGNORECASE,
)
_PDF_HEADER_RE = re.compile(r"%PDF-(?:[0-9]\.[0-9])?", re.IGNORECASE)
_MULTI_SPACE_RE = re.compile(r"[ \t]{2,}")
_MULTI_NEWLINE_RE = re.compile(r"\n{3,}")

_DOI_RE = re.compile(r"\b10\.\d{4,9}/[^\s\"'<>]+", re.IGNORECASE)
_ORCID_RE = re.compile(r"\b\d{4}-\d{4}-\d{4}-\d{3}[\dX]\b", re.IGNORECASE)
_ISSN_ISBN_RE = re.compile(r"\b(?:ISSN|ISBN(?:-1[03])?)[\s:#-]*[0-9X-]{8,20}\b", re.IGNORECASE)
_ISO_DATE_RE = re.compile(r"\b(?:19|20)\d{2}-\d{2}-\d{2}\b")

_TOLL_FREE_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+?1[\s.\-]?)?\(?(?:800|833|844|855|866|877|888)\)?[\s.\-]?\d{3}[\s.\-]?\d{4}(?!\d)"
)
_SUPPORT_CALLBACK_PHONE_RE = re.compile(
    r"(?:helpline|customer\s+(?:support|service|care)|billing\s+support|refund\s+desk|toll[\s\-]?free|"
    r"call\s+(?:us|now|immediately|within)|contact\s+(?:support|billing|help\s*desk))"
    r"[^.\n]{0,42}?(?<!\d)(?:\+\d{1,3}[\s.\-]?)?\(?\d{3}\)?[\s.\-]?\d{3}[\s.\-]?\d{4}(?!\d)",
    re.IGNORECASE,
)

_LURE_CUE_PATTERNS: dict[str, tuple[re.Pattern[str], ...]] = {
    "credential_or_account_verify": (
        re.compile(
            r"\b(?:verify\s+(?:your\s+)?account|confirm\s+(?:your\s+)?identity|account\s+(?:suspended|locked|expired)|"
            r"sign\s+in\s+to\s+(?:view|continue|access)|password\s+(?:expir|reset|required)|"
            r"unusual\s+sign[\s-]?in|security\s+alert|update\s+your\s+credentials)\b",
            re.IGNORECASE,
        ),
    ),
    "cloud_document_share_cta": (
        re.compile(
            r"\b(?:view\s+(?:shared\s+)?document|open\s+(?:shared\s+)?(?:document|file)|"
            r"shared\s+a\s+(?:file|document)\s+with\s+you|review\s+and\s+sign|click\s+(?:here|below)\s+to\s+(?:view|open|sign|access)|"
            r"protected\s+document|docusign|onedrive|sharepoint|adobe\s+sign|wetransfer|dropbox\s+transfer)\b",
            re.IGNORECASE,
        ),
    ),
    "invoice_or_payment_charge": (
        re.compile(
            r"\b(?:auto[\s-]?renew(?:al|ed)|subscription\s+(?:renewed|charged)|"
            r"(?:has|have)\s+been\s+(?:charged|debited)|unauthorized\s+charge|dispute\s+this\s+charge|"
            r"cancel\s+(?:your\s+)?(?:order|subscription)|geek\s*squad|norton\s*lifelock|mcafee\s+total|"
            r"paypal\s+(?:invoice|payment|receipt)|wire\s+transfer\s+urgent|overdue\s+invoice)\b",
            re.IGNORECASE,
        ),
    ),
    "callback_support_scam": (
        re.compile(
            r"\b(?:call\s+(?:us\s+)?immediately|call\s+within\s+\d+\s+hours|call\s+our\s+(?:billing|support|help\s*desk|toll[\s-]?free)|"
            r"to\s+cancel\s+(?:and|or)\s+(?:get\s+a\s+)?refund|if\s+you\s+did\s+not\s+authorize\s+this|"
            r"contact\s+(?:billing|customer)\s+support\s+at)\b",
            re.IGNORECASE,
        ),
    ),
    "archive_password_or_download_cta": (
        re.compile(
            r"\b(?:download\s+(?:attachment|file|invoice|document|update|now)|"
            r"(?:archive|zip|file)\s+password|password\s*:\s*[A-Za-z0-9@#_\-]{3,20}|"
            r"enable\s+(?:macros|content|editing)|click\s+to\s+download)\b",
            re.IGNORECASE,
        ),
    ),
    "qr_scan_cta": (
        re.compile(
            r"\b(?:scan\s+(?:the\s+|this\s+)?qr(?:\s+code)?|use\s+your\s+(?:phone|camera)\s+to\s+scan|"
            r"qr\s+code\s+to\s+(?:verify|sign\s+in|view|access|authenticate))\b",
            re.IGNORECASE,
        ),
    ),
}

_OCR_LOCK = threading.Lock()
_OCR_ENGINE: Any = None
_OCR_INIT_FAILED = False


def visual_ocr_available() -> bool:
    if _OCR_INIT_FAILED:
        return False
    try:
        import rapidocr_onnxruntime  # noqa: F401

        return True
    except Exception:
        return False


def _get_ocr_engine() -> Any:
    global _OCR_ENGINE, _OCR_INIT_FAILED
    if _OCR_ENGINE is not None:
        return _OCR_ENGINE
    if _OCR_INIT_FAILED:
        return None
    with _OCR_LOCK:
        if _OCR_ENGINE is not None:
            return _OCR_ENGINE
        if _OCR_INIT_FAILED:
            return None
        try:
            from rapidocr_onnxruntime import RapidOCR

            _OCR_ENGINE = RapidOCR(
                use_angle_cls=False,
                det_use_cuda=False,
                cls_use_cuda=False,
                rec_use_cuda=False,
                intra_op_num_threads=2,
            )
            return _OCR_ENGINE
        except Exception:
            _OCR_INIT_FAILED = True
            return None


def sanitize_exported_text(text: str, max_chars: int = 1800) -> str:
    if not text:
        return ""
    # Neutralize PEM/PDF magic markers before truncating so boundary slices never trip lab_contract.text_failure.
    cleaned = _PEM_KEY_RE.sub("[REDACTED_PEM_EXAMPLE]", str(text))
    cleaned = _PDF_HEADER_RE.sub("[PDF_HEADER_TOKEN]", cleaned)
    cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
    out_chars: list[str] = []
    for ch in cleaned:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            continue
        if code == 9:
            out_chars.append(" ")
        elif code == 10 or (32 <= code <= 126) or code >= 160:
            out_chars.append(ch)
    normalized = "".join(out_chars)
    normalized = _MULTI_SPACE_RE.sub(" ", normalized)
    normalized = _MULTI_NEWLINE_RE.sub("\n\n", normalized)
    normalized = "\n".join(line.strip() for line in normalized.splitlines()).strip()
    if max_chars > 0 and len(normalized) > max_chars:
        normalized = normalized[:max_chars].rstrip()
    return normalized


def _sanitize_url_skeleton(raw_uri: str) -> tuple[str, str, str]:
    canon = canonicalize_extracted_uri(raw_uri, trim_trailing_punct=True)
    if canon is None:
        return "", "", ""
    clean_uri = canon[0]
    low = clean_uri.lower()
    if low.startswith("mailto:"):
        domain = clean_uri.split("@", 1)[1].split("?", 1)[0].strip().lower() if "@" in clean_uri else ""
        skel = f"mailto:[redacted]@{domain}" if domain else "mailto:[redacted]"
        return "mailto", domain, sanitize_exported_text(skel, max_chars=120)
    if low.startswith("tel:"):
        return "tel", "", sanitize_exported_text(clean_uri[:48], max_chars=48)
    try:
        parts = urlsplit(clean_uri)
    except ValueError:
        return "", "", ""
    scheme = (parts.scheme or "").lower()
    host = (parts.hostname or "").lower().strip("[]").rstrip(".")
    if scheme not in {"http", "https"} or not host:
        return scheme, host, ""
    raw_path = parts.path or "/"
    segments = [seg[:32] for seg in raw_path.split("/") if seg][:5]
    path_skel = "/" + "/".join(segments) if segments else "/"
    q_keys: list[str] = []
    if parts.query:
        for key, _val in parse_qsl(parts.query, keep_blank_values=True)[:6]:
            clean_key = re.sub(r"[^A-Za-z0-9_.-]", "", key)[:24]
            if clean_key and clean_key not in q_keys:
                q_keys.append(clean_key)
    skeleton = f"{scheme}://{host}{path_skel}"
    if q_keys:
        skeleton += "?" + "&".join(q_keys)
    return scheme, host, sanitize_exported_text(skeleton, max_chars=140)


def _extract_callback_phones(text: str) -> list[str]:
    if not text:
        return []
    scrubbed = _DOI_RE.sub(" ", text)
    scrubbed = _ORCID_RE.sub(" ", scrubbed)
    scrubbed = _ISSN_ISBN_RE.sub(" ", scrubbed)
    scrubbed = _ISO_DATE_RE.sub(" ", scrubbed)
    found: list[str] = []
    for pattern in (_TOLL_FREE_PHONE_RE, _SUPPORT_CALLBACK_PHONE_RE):
        for match in pattern.finditer(scrubbed):
            digits = re.sub(r"\D", "", match.group(0))
            if 10 <= len(digits) <= 13:
                masked = f"{digits[:4]}-XXX-{digits[-4:]}" if len(digits) >= 10 else digits
                if masked not in found:
                    found.append(masked)
            if len(found) >= 4:
                return found
    return found


def _extract_lure_cue_categories(text: str) -> list[str]:
    if not text:
        return []
    hits: list[str] = []
    for category, patterns in _LURE_CUE_PATTERNS.items():
        if any(p.search(text) for p in patterns):
            hits.append(category)
    return hits


def _rects_overlap(a: tuple[float, float, float, float], b: tuple[float, float, float, float]) -> bool:
    return not (a[2] <= b[0] or b[2] <= a[0] or a[3] <= b[1] or b[3] <= a[1])


def _select_inspect_pages(pages_count: int, ingest_data: dict[str, Any] | None) -> list[int]:
    if pages_count <= 0:
        return []
    priority: list[int] = []
    if isinstance(ingest_data, dict):
        qr_pages = (ingest_data.get("qr_analysis") or {}).get("qr_pages") or ()
        for p_idx in qr_pages:
            if isinstance(p_idx, int) and 0 <= p_idx < pages_count and p_idx not in priority:
                priority.append(p_idx)
        for item in ingest_data.get("extracted_uris") or ():
            if not isinstance(item, dict):
                continue
            p_idx = item.get("page_index")
            if (
                isinstance(p_idx, int)
                and 0 <= p_idx < pages_count
                and float(item.get("rect_area") or 0.0) >= 8000.0
                and p_idx not in priority
            ):
                priority.append(p_idx)
    selected = list(priority[:2])
    for idx in range(min(pages_count, MAX_INSPECT_PAGES)):
        if idx not in selected:
            selected.append(idx)
        if len(selected) >= MAX_INSPECT_PAGES + 2:
            break
    return sorted(selected)


def _run_ocr_on_page(page: fitz.Page, ocr_engine: Any) -> tuple[str, float | None]:
    rect = page.rect
    max_pt = max(float(abs(rect.width)), float(abs(rect.height)), 1.0)
    dpi = min(OCR_TARGET_DPI, max(60, int(OCR_MAX_SIDE_PX * 72.0 / max_pt)))
    pix = page.get_pixmap(dpi=dpi, colorspace=fitz.csRGB, alpha=False)
    if pix.width <= 0 or pix.height <= 0 or pix.n < 3:
        return "", None
    rgb = np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.height, pix.width, pix.n)
    bgr = np.ascontiguousarray(rgb[:, :, ::-1])
    res, _elapsed = ocr_engine(bgr)
    if not res:
        return "", None
    lines: list[str] = []
    scores: list[float] = []
    for item in res:
        if not isinstance(item, (list, tuple)) or len(item) < 3:
            continue
        txt = str(item[1] or "").strip()
        try:
            score = float(item[2])
        except (TypeError, ValueError):
            score = 0.0
        if txt and score >= 0.45:
            lines.append(txt)
            scores.append(score)
    mean_conf = round(sum(scores) / len(scores), 4) if scores else None
    return "\n".join(lines), mean_conf


def extract_visual_ocr_evidence(
    pdf_bytes: bytes,
    ingest_data: dict[str, Any] | None = None,
    *,
    enable_ocr: bool = True,
    wall_budget_sec: float = DEFAULT_WALL_BUDGET_SEC,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    deadline = t0 + max(0.25, float(wall_budget_sec))
    result: dict[str, Any] = {
        "status": "skipped",
        "pages_count": int((ingest_data or {}).get("pages_count") or 0),
        "inspected_pages": [],
        "native_text_chars": 0,
        "sanitized_native_excerpt": "",
        "image_xobject_count": 0,
        "max_image_page_coverage_ratio": 0.0,
        "vector_drawing_count": 0,
        "external_uri_count": 0,
        "allowlisted_uri_count": 0,
        "untrusted_action_uri_count": 0,
        "dual_use_or_shortener_uri_count": 0,
        "qr_uri_count": 0,
        "mailto_or_tel_uri_count": 0,
        "max_untrusted_link_page_coverage_ratio": 0.0,
        "clickable_overlay_link": False,
        "url_surface_summary": [],
        "ocr_performed": False,
        "ocr_pages_scanned": [],
        "ocr_text_chars": 0,
        "sanitized_ocr_excerpt": "",
        "ocr_mean_confidence": None,
        "native_vs_ocr_hidden_text": False,
        "toll_free_callback_phones": [],
        "lure_cue_categories": [],
        "elapsed_ms": 0.0,
    }
    if not pdf_bytes:
        result["status"] = "empty_bytes"
        return result

    fitz.TOOLS.mupdf_display_errors(False)
    try:
        doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    except Exception:
        result["status"] = "open_failed"
        result["elapsed_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
        return result

    try:
        if doc.needs_pass:
            result["status"] = "password_locked"
            result["elapsed_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
            return result
        pages_count = len(doc)
        result["pages_count"] = pages_count
        inspect_pages = _select_inspect_pages(pages_count, ingest_data)
        result["inspected_pages"] = inspect_pages

        native_chunks: list[str] = []
        ocr_chunks: list[str] = []
        ocr_scores: list[float] = []
        url_skeletons: list[str] = []
        seen_uri_keys: set[str] = set()
        seen_action_untrusted: set[str] = set()
        seen_allowlisted: set[str] = set()
        seen_dual_use: set[str] = set()
        seen_mailto_tel: set[str] = set()

        def _record_uri(raw_uri: str, *, is_action: bool, is_qr: bool = False) -> bool:
            scheme, host, skel = _sanitize_url_skeleton(raw_uri)
            if not skel:
                return False
            if skel not in seen_uri_keys:
                seen_uri_keys.add(skel)
                if len(url_skeletons) < 8:
                    url_skeletons.append(skel)
            if scheme in {"mailto", "tel"}:
                seen_mailto_tel.add(skel)
                return True
            if scheme not in {"http", "https"} or not host:
                return False
            allowlisted = is_allowlisted_uri(raw_uri)
            dual_use = _host_matches(host, _DUAL_USE_BENIGN_HOSTING_ROOTS) or _host_matches(
                host, _PUBLIC_SHORTENER_DOMAINS
            )
            if allowlisted and not dual_use:
                seen_allowlisted.add(skel)
                return False
            if dual_use:
                seen_dual_use.add(skel)
            if is_action or is_qr:
                seen_action_untrusted.add(skel)
            return True

        qr_uris = ((ingest_data or {}).get("qr_analysis") or {}).get("decoded_uris") or ()
        for q_uri in qr_uris:
            if isinstance(q_uri, str):
                _record_uri(q_uri, is_action=True, is_qr=True)
        result["qr_uri_count"] = len(qr_uris)

        for item in (ingest_data or {}).get("extracted_uris") or ():
            if not isinstance(item, dict):
                continue
            uri_val = str(item.get("raw_uri") or item.get("uri") or "")
            src_val = str(item.get("source") or "")
            is_act = src_val != "flate_text_stream"
            _record_uri(uri_val, is_action=is_act, is_qr=(src_val == "qr_image"))

        density_chars = 0
        density_pages = sorted(set(inspect_pages) | set(range(min(pages_count, MAX_DENSITY_PAGES))))
        ocr_candidates: list[tuple[int, float, int]] = []
        total_img_xobjs = 0
        max_img_cov = 0.0
        total_drawings = 0
        max_link_cov = 0.0
        overlay_link = False

        for p_idx in density_pages:
            if time.perf_counter() >= deadline:
                break
            page = doc[p_idx]
            p_text = page.get_text("text") or ""
            p_chars = len(p_text.strip())
            density_chars += p_chars
            if p_idx not in inspect_pages:
                continue
            if p_chars > 0:
                native_chunks.append(p_text)

            p_area = max(float(abs(page.rect.width * page.rect.height)), 1.0)
            img_bboxes: list[tuple[float, float, float, float]] = []
            img_area_sum = 0.0
            try:
                img_infos = page.get_image_info()
            except Exception:
                img_infos = []
            total_img_xobjs += len(img_infos)
            for info in img_infos[:64]:
                bbox = info.get("bbox")
                if bbox and len(bbox) == 4:
                    b_t = (float(bbox[0]), float(bbox[1]), float(bbox[2]), float(bbox[3]))
                    b_area = max(0.0, (b_t[2] - b_t[0]) * (b_t[3] - b_t[1]))
                    if b_area > 0.0:
                        img_bboxes.append(b_t)
                        img_area_sum += b_area
            img_cov = min(1.0, img_area_sum / p_area)
            if img_cov > max_img_cov:
                max_img_cov = img_cov

            drawing_count = 0
            if p_chars < 180 and not img_infos:
                try:
                    drawing_count = len(page.get_drawings())
                except Exception:
                    drawing_count = 0
                total_drawings += drawing_count

            try:
                links = page.get_links()
            except Exception:
                links = []
            for lk in links[:64]:
                uri_val = lk.get("uri")
                if not isinstance(uri_val, str) or not uri_val.strip():
                    continue
                untrusted = _record_uri(uri_val, is_action=True)
                rect = lk.get("from")
                if untrusted and rect is not None:
                    l_area = max(0.0, float(abs(rect.width * rect.height)))
                    l_cov = min(1.0, l_area / p_area)
                    if l_cov > max_link_cov:
                        max_link_cov = l_cov
                    if l_cov >= 0.12:
                        overlay_link = True
                    elif img_cov >= 0.18 and img_bboxes:
                        l_box = (float(rect.x0), float(rect.y0), float(rect.x1), float(rect.y1))
                        if any(
                            _rects_overlap(l_box, ib) and ((ib[2] - ib[0]) * (ib[3] - ib[1]) / p_area) >= 0.12
                            for ib in img_bboxes
                        ):
                            overlay_link = True

            needs_ocr = (p_chars < 180 and (len(img_infos) > 0 or drawing_count >= 12)) or (
                img_cov >= 0.22 and p_chars < 900
            )
            if needs_ocr:
                ocr_candidates.append((p_idx, img_cov, p_chars))

        if enable_ocr and ocr_candidates and time.perf_counter() < deadline:
            ocr_engine = _get_ocr_engine()
            if ocr_engine is not None:
                ocr_candidates.sort(key=lambda row: (-row[1], row[2], row[0]))
                for p_idx, _cov, _chars in ocr_candidates[:MAX_OCR_PAGES]:
                    if time.perf_counter() >= deadline:
                        break
                    try:
                        ocr_txt, mean_c = _run_ocr_on_page(doc[p_idx], ocr_engine)
                    except Exception:
                        continue
                    result["ocr_performed"] = True
                    result["ocr_pages_scanned"].append(p_idx)
                    if ocr_txt.strip():
                        ocr_chunks.append(ocr_txt)
                    if mean_c is not None:
                        ocr_scores.append(mean_c)

        native_joined = "\n".join(native_chunks)
        ocr_joined = "\n".join(ocr_chunks)
        sanitized_native = sanitize_exported_text(native_joined, max_chars=1400)
        sanitized_ocr = sanitize_exported_text(ocr_joined, max_chars=1200)
        combined_text = "\n".join(part for part in (sanitized_native, sanitized_ocr) if part)

        ocr_text_chars = len(sanitized_ocr)
        result.update(
            {
                "status": "complete",
                "native_text_chars": int(density_chars),
                "sanitized_native_excerpt": sanitized_native,
                "image_xobject_count": int(total_img_xobjs),
                "max_image_page_coverage_ratio": round(float(max_img_cov), 4),
                "vector_drawing_count": int(total_drawings),
                "external_uri_count": len(seen_uri_keys),
                "allowlisted_uri_count": len(seen_allowlisted),
                "untrusted_action_uri_count": len(seen_action_untrusted),
                "dual_use_or_shortener_uri_count": len(seen_dual_use),
                "mailto_or_tel_uri_count": len(seen_mailto_tel),
                "max_untrusted_link_page_coverage_ratio": round(float(max_link_cov), 4),
                "clickable_overlay_link": bool(overlay_link),
                "url_surface_summary": url_skeletons,
                "ocr_text_chars": int(ocr_text_chars),
                "sanitized_ocr_excerpt": sanitized_ocr,
                "ocr_mean_confidence": round(sum(ocr_scores) / len(ocr_scores), 4) if ocr_scores else None,
                "native_vs_ocr_hidden_text": bool(ocr_text_chars >= 24 and density_chars < 60),
                "toll_free_callback_phones": _extract_callback_phones(combined_text),
                "lure_cue_categories": _extract_lure_cue_categories(combined_text),
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
        )
        return result
    finally:
        doc.close()
