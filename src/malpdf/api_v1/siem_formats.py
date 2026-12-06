from __future__ import annotations

from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
import json
import re
import socket
from typing import Any
import uuid

_PRODUCT_VENDOR = "MalPDF"
_PRODUCT_NAME = "DeepDetection"
_PRODUCT_VERSION = "4.0"
_STIX_NAMESPACE = uuid.UUID("6ba7b811-9dad-11d1-80b4-00c04fd430c8")
_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _normalize_timestamp(raw: Any) -> str:
    if not raw:
        return _utc_now_iso()
    text = str(raw).strip()
    if not text:
        return _utc_now_iso()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    except ValueError:
        return _utc_now_iso()


def _timestamp_to_epoch_ms(iso_ts: str) -> int:
    try:
        parsed = datetime.fromisoformat(iso_ts.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return int(parsed.timestamp() * 1000)
    except ValueError:
        return int(datetime.now(timezone.utc).timestamp() * 1000)


def _normalize_event(raw: Mapping[str, Any]) -> dict[str, Any]:
    details = raw.get("details") if isinstance(raw.get("details"), Mapping) else {}
    event_name = str(raw.get("event") or details.get("event") or "SCAN_COMPLETED").strip() or "SCAN_COMPLETED"
    verdict = str(raw.get("verdict") or details.get("verdict") or "UNKNOWN").strip().upper()
    if verdict == "UNKNOWN" and event_name == "ENGINE_HEARTBEAT":
        verdict = "BENIGN"
    sha256 = str(raw.get("sha256") or details.get("sha256") or "").strip().lower()
    file_name = str(raw.get("file_name") or details.get("file_name") or details.get("filename") or "").strip()
    prob_raw = raw.get("malware_probability")
    if prob_raw is None:
        prob_raw = details.get("malware_probability")
    try:
        malware_probability = None if prob_raw is None else float(prob_raw)
    except (TypeError, ValueError):
        malware_probability = None
    score_source = str(raw.get("score_source") or details.get("score_source") or "").strip()
    conformal_label = str(raw.get("conformal_label") or details.get("conformal_label") or "").strip()
    disarmed_raw = raw.get("disarmed")
    if disarmed_raw is None:
        disarmed_raw = details.get("disarmed")
    if disarmed_raw is None:
        disarmed = event_name == "DISARM_COMPLETED"
    else:
        disarmed = bool(disarmed_raw)
    lat_raw = raw.get("latency_ms")
    if lat_raw is None:
        lat_raw = details.get("latency_ms")
    try:
        latency_ms = None if lat_raw is None else float(lat_raw)
    except (TypeError, ValueError):
        latency_ms = None
    raw_triggers = raw.get("triggers") if raw.get("triggers") is not None else details.get("triggers")
    triggers = [str(item) for item in raw_triggers] if isinstance(raw_triggers, (list, tuple)) else []
    raw_tags = raw.get("taxonomy_tags") if raw.get("taxonomy_tags") is not None else details.get("taxonomy_tags")
    taxonomy_tags = [str(item) for item in raw_tags] if isinstance(raw_tags, (list, tuple)) else []
    action = str(raw.get("action") or details.get("action") or "").strip()
    return {
        "event_id": str(raw.get("event_id") or uuid.uuid4().hex),
        "event": event_name,
        "timestamp": _normalize_timestamp(raw.get("timestamp") or details.get("timestamp")),
        "sha256": sha256,
        "file_name": file_name,
        "verdict": verdict,
        "malware_probability": malware_probability,
        "score_source": score_source,
        "conformal_label": conformal_label,
        "disarmed": disarmed,
        "latency_ms": latency_ms,
        "triggers": triggers,
        "taxonomy_tags": taxonomy_tags,
        "action": action,
    }


def _escape_cef_header(value: str) -> str:
    cleaned = str(value).replace("\r", " ").replace("\n", " ")
    return cleaned.replace("\\", "\\\\").replace("|", "\\|")


def _escape_cef_ext(value: str) -> str:
    return str(value).replace("\\", "\\\\").replace("=", "\\=").replace("\r", "\\r").replace("\n", "\\n")


def _cef_severity(verdict: str, event_name: str, disarmed: bool) -> int:
    if verdict == "MALICIOUS" or event_name in {"THREAT_DETECTED", "QUARANTINE_ISOLATED"}:
        return 8 if disarmed else 9
    if verdict == "UNAVAILABLE":
        return 5
    if event_name == "ENGINE_HEARTBEAT":
        return 1
    return 2


def format_cef(event: Mapping[str, Any]) -> str:
    ev = _normalize_event(event)
    sig_id = _escape_cef_header(ev["event"])
    name = _escape_cef_header(f"PDF {ev['verdict']} ({ev['event']})")
    severity = _cef_severity(ev["verdict"], ev["event"], ev["disarmed"])

    ext_pairs: list[tuple[str, str]] = [
        ("rt", str(_timestamp_to_epoch_ms(ev["timestamp"]))),
        ("outcome", ev["verdict"]),
        ("cs1", ev["verdict"]),
        ("cs1Label", "Verdict"),
        ("cs4", "true" if ev["disarmed"] else "false"),
        ("cs4Label", "Disarmed"),
    ]
    if ev["file_name"]:
        ext_pairs.append(("fname", ev["file_name"]))
    if ev["sha256"]:
        ext_pairs.append(("fileHash", ev["sha256"]))
    if ev["action"]:
        ext_pairs.append(("act", ev["action"]))
    if ev["score_source"]:
        ext_pairs.append(("cs2", ev["score_source"]))
        ext_pairs.append(("cs2Label", "ScoreSource"))
    if ev["conformal_label"]:
        ext_pairs.append(("cs3", ev["conformal_label"]))
        ext_pairs.append(("cs3Label", "ConformalSet"))
    if ev["malware_probability"] is not None:
        ext_pairs.append(("cfp1", f"{ev['malware_probability']:.6f}"))
        ext_pairs.append(("cfp1Label", "MalwareProbability"))
    if ev["latency_ms"] is not None:
        ext_pairs.append(("cn1", str(int(round(ev["latency_ms"])))))
        ext_pairs.append(("cn1Label", "LatencyMs"))
    if ev["taxonomy_tags"]:
        ext_pairs.append(("cs5", ",".join(ev["taxonomy_tags"])))
        ext_pairs.append(("cs5Label", "TaxonomyTags"))
    if ev["triggers"]:
        ext_pairs.append(("cs6", ",".join(ev["triggers"])))
        ext_pairs.append(("cs6Label", "Triggers"))

    extension = " ".join(f"{key}={_escape_cef_ext(val)}" for key, val in ext_pairs)
    return f"CEF:0|{_PRODUCT_VENDOR}|{_PRODUCT_NAME}|{_PRODUCT_VERSION}|{sig_id}|{name}|{severity}|{extension}"


def _escape_sd_param(value: str) -> str:
    cleaned = str(value).replace("\r", " ").replace("\n", " ")
    return cleaned.replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")


def _sanitize_syslog_token(value: str, fallback: str = "-") -> str:
    token = re.sub(r"[^A-Za-z0-9._:@/-]", "_", str(value or "").strip())
    return token[:48] if token else fallback


def format_syslog_rfc5424(
    event: Mapping[str, Any],
    *,
    app_name: str = "malpdf",
    hostname: str = "malpdf-engine",
    facility: int = 16,
) -> str:
    ev = _normalize_event(event)
    if ev["verdict"] == "MALICIOUS" or ev["event"] in {"THREAT_DETECTED", "QUARANTINE_ISOLATED"}:
        syslog_sev = 2
    elif ev["verdict"] == "UNAVAILABLE":
        syslog_sev = 4
    else:
        syslog_sev = 6
    pri = max(0, min(191, int(facility) * 8 + syslog_sev))
    host_tok = _sanitize_syslog_token(hostname, "malpdf-engine")
    app_tok = _sanitize_syslog_token(app_name, "malpdf")
    msg_id = _sanitize_syslog_token(ev["event"], "MALPDF")

    sd_fields: list[tuple[str, str]] = [
        ("event", ev["event"]),
        ("verdict", ev["verdict"]),
        ("disarmed", "true" if ev["disarmed"] else "false"),
    ]
    if ev["file_name"]:
        sd_fields.append(("file", ev["file_name"]))
    if ev["sha256"]:
        sd_fields.append(("sha256", ev["sha256"]))
    if ev["malware_probability"] is not None:
        sd_fields.append(("prob", f"{ev['malware_probability']:.6f}"))
    if ev["score_source"]:
        sd_fields.append(("score_source", ev["score_source"]))
    if ev["conformal_label"]:
        sd_fields.append(("conformal", ev["conformal_label"]))
    if ev["latency_ms"] is not None:
        sd_fields.append(("latency_ms", f"{ev['latency_ms']:.2f}"))
    if ev["taxonomy_tags"]:
        sd_fields.append(("tags", ",".join(ev["taxonomy_tags"])))

    sd_params = " ".join(f'{k}="{_escape_sd_param(v)}"' for k, v in sd_fields)
    sd_block = f"[malpdf@59999 {sd_params}]"
    summary_file = (ev["file_name"] or "document.pdf").replace("\r", " ").replace("\n", " ")
    msg = f"MalPDF {ev['event']} verdict={ev['verdict']} file={summary_file}"
    if ev["sha256"]:
        msg += f" sha256={ev['sha256'][:16]}"
    return f"<{pri}>1 {ev['timestamp']} {host_tok} {app_tok} - {msg_id} {sd_block} {msg}"


class SyslogForwarder:
    def __init__(self, host: str, port: int = 514, protocol: str = "udp", timeout: float = 3.0) -> None:
        proto = protocol.strip().lower()
        if proto not in {"udp", "tcp"}:
            raise ValueError("unsupported_syslog_protocol")
        self.host = host
        self.port = int(port)
        self.protocol = proto
        self.timeout = float(timeout)
        self._sock: socket.socket | None = None

    def send(self, event_or_line: Mapping[str, Any] | str) -> int:
        line = format_syslog_rfc5424(event_or_line) if isinstance(event_or_line, Mapping) else str(event_or_line)
        payload = line.encode("utf-8")
        if self.protocol == "udp":
            if self._sock is None:
                self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                self._sock.settimeout(self.timeout)
            return self._sock.sendto(payload, (self.host, self.port))
        framed = f"{len(payload)} ".encode("ascii") + payload
        if self._sock is None:
            self._sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        self._sock.sendall(framed)
        return len(framed)

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None


def format_ocsf_event(event: Mapping[str, Any]) -> dict[str, Any]:
    ev = _normalize_event(event)
    if ev["verdict"] == "MALICIOUS" or ev["event"] in {"THREAT_DETECTED", "QUARANTINE_ISOLATED"}:
        severity_id, severity_label = 5, "Critical"
    elif ev["verdict"] == "UNAVAILABLE":
        severity_id, severity_label = 3, "Medium"
    else:
        severity_id, severity_label = 1, "Informational"

    observables: list[dict[str, Any]] = []
    if ev["sha256"]:
        observables.append({"name": "file.hashes.value", "type_id": 8, "value": ev["sha256"]})
    if ev["file_name"]:
        observables.append({"name": "file.name", "type_id": 7, "value": ev["file_name"]})

    return {
        "metadata": {
            "version": "1.1.0",
            "product": {
                "name": f"{_PRODUCT_VENDOR} {_PRODUCT_NAME}",
                "vendor_name": _PRODUCT_VENDOR,
                "version": _PRODUCT_VERSION,
            },
        },
        "category_uid": 2,
        "category_name": "Findings",
        "class_uid": 2001,
        "class_name": "Security Finding",
        "activity_id": 1,
        "activity_name": "Create",
        "type_uid": 200101,
        "time": _timestamp_to_epoch_ms(ev["timestamp"]),
        "severity_id": severity_id,
        "severity": severity_label,
        "status_id": 1,
        "status": "New",
        "message": f"{ev['event']}: {ev['verdict']} ({ev['file_name'] or 'unknown.pdf'})",
        "finding": {
            "uid": ev["event_id"],
            "title": f"MalPDF {ev['verdict']} - {ev['file_name'] or ev['event']}",
            "types": ev["taxonomy_tags"],
        },
        "observables": observables,
        "unmapped": {
            "event": ev["event"],
            "verdict": ev["verdict"],
            "file_name": ev["file_name"],
            "sha256": ev["sha256"],
            "malware_probability": ev["malware_probability"],
            "score_source": ev["score_source"],
            "conformal_label": ev["conformal_label"],
            "disarmed": ev["disarmed"],
            "latency_ms": ev["latency_ms"],
            "triggers": ev["triggers"],
        },
    }


def format_ocsf_ndjson(events: Iterable[Mapping[str, Any]] | Mapping[str, Any]) -> str:
    items = [events] if isinstance(events, Mapping) else list(events)
    if not items:
        return ""
    return "\n".join(json.dumps(format_ocsf_event(item), separators=(",", ":"), ensure_ascii=False) for item in items)


def format_stix_bundle(events: Iterable[Mapping[str, Any]] | Mapping[str, Any]) -> dict[str, Any]:
    items = [events] if isinstance(events, Mapping) else list(events)
    objects: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for raw_item in items:
        ev = _normalize_event(raw_item)
        ts = ev["timestamp"]
        sha256 = ev["sha256"] if _HEX_RE.fullmatch(ev["sha256"]) else ""
        if ev["verdict"] == "MALICIOUS":
            analysis_result = "malicious"
        elif ev["verdict"] == "BENIGN":
            analysis_result = "benign"
        elif ev["verdict"] == "UNAVAILABLE":
            analysis_result = "suspicious"
        else:
            analysis_result = "unknown"

        sample_ref: str | None = None
        if sha256:
            file_id = f"file--{uuid.uuid5(_STIX_NAMESPACE, f'file:{sha256}')}"
            sample_ref = file_id
            if file_id not in seen_ids:
                seen_ids.add(file_id)
                objects.append(
                    {
                        "type": "file",
                        "spec_version": "2.1",
                        "id": file_id,
                        "name": ev["file_name"] or "document.pdf",
                        "hashes": {"SHA-256": sha256},
                    }
                )

        analysis_seed = f"analysis:{ev['event_id']}:{sha256}:{ts}"
        analysis_id = f"malware-analysis--{uuid.uuid5(_STIX_NAMESPACE, analysis_seed)}"
        analysis_obj: dict[str, Any] = {
            "type": "malware-analysis",
            "spec_version": "2.1",
            "id": analysis_id,
            "created": ts,
            "modified": ts,
            "product": f"{_PRODUCT_VENDOR} {_PRODUCT_NAME}",
            "version": _PRODUCT_VERSION,
            "submitted": ts,
            "analysis_ended": ts,
            "result": analysis_result,
            "x_malpdf_event": ev["event"],
            "x_malpdf_verdict": ev["verdict"],
            "x_malpdf_file_name": ev["file_name"],
            "x_malpdf_sha256": sha256 or ev["sha256"],
            "x_malpdf_probability": ev["malware_probability"],
            "x_malpdf_score_source": ev["score_source"],
            "x_malpdf_conformal_label": ev["conformal_label"],
            "x_malpdf_disarmed": ev["disarmed"],
            "x_malpdf_taxonomy_tags": ev["taxonomy_tags"],
        }
        if sample_ref is not None:
            analysis_obj["sample_ref"] = sample_ref
        if analysis_id not in seen_ids:
            seen_ids.add(analysis_id)
            objects.append(analysis_obj)

        if ev["verdict"] == "MALICIOUS" and sha256:
            indicator_id = f"indicator--{uuid.uuid5(_STIX_NAMESPACE, f'indicator:{sha256}')}"
            if indicator_id not in seen_ids:
                seen_ids.add(indicator_id)
                confidence = (
                    max(0, min(100, int(round(ev["malware_probability"] * 100))))
                    if ev["malware_probability"] is not None
                    else 90
                )
                objects.append(
                    {
                        "type": "indicator",
                        "spec_version": "2.1",
                        "id": indicator_id,
                        "created": ts,
                        "modified": ts,
                        "valid_from": ts,
                        "name": f"Malicious PDF: {ev['file_name'] or sha256[:16]}",
                        "pattern": f"[file:hashes.'SHA-256' = '{sha256}']",
                        "pattern_type": "stix",
                        "indicator_types": ["malicious-activity"],
                        "labels": ev["taxonomy_tags"] or ["malicious-pdf"],
                        "confidence": confidence,
                    }
                )

    bundle_seed = "|".join(obj["id"] for obj in objects) or "empty"
    return {
        "type": "bundle",
        "spec_version": "2.1",
        "id": f"bundle--{uuid.uuid5(_STIX_NAMESPACE, f'bundle:{bundle_seed}')}",
        "objects": objects,
    }
