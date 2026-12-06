"""OASIS SARIF 2.1.0 report builder for MalPDF DeepDetection scans."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import json
import os
from pathlib import Path
from typing import Any
from urllib.parse import quote

from malpdf import __version__

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_NAME = "MalPDF DeepDetection"
TOOL_INFORMATION_URI = "https://github.com/DrStone113/MalPDFDeepDetection"

RULE_MALICIOUS_NEURAL = "MALPDF-001"
RULE_PASSWORD_LOCKED = "MALPDF-002"
RULE_SCAN_UNAVAILABLE = "MALPDF-003"

_TAXONOMY_RULE_SPECS: tuple[dict[str, str], ...] = (
    {
        "head_id": "js_script_exec",
        "rule_id": "MALPDF-TAX-js_script_exec",
        "name": "PdfEmbeddedJavaScript",
        "short": "Embedded JavaScript detected in PDF",
        "full": "PDF structure contains embedded JavaScript streams or script action dictionaries.",
        "mitre": "T1059.007",
        "level": "error",
        "severity": "8.2",
    },
    {
        "head_id": "auto_open_trigger",
        "rule_id": "MALPDF-TAX-auto_open_trigger",
        "name": "PdfAutoOpenActionTrigger",
        "short": "Automatic execution trigger (/OpenAction or /AA) detected",
        "full": "PDF catalog or page defines an automatic action triggered on open or user interaction.",
        "mitre": "T1204.002",
        "level": "error",
        "severity": "8.5",
    },
    {
        "head_id": "obfuscated_payload",
        "rule_id": "MALPDF-TAX-obfuscated_payload",
        "name": "PdfObfuscatedJavaScriptPayload",
        "short": "Obfuscated JavaScript payload detected",
        "full": "Extracted JavaScript uses encoding, string folding, unescape, or dynamic eval patterns.",
        "mitre": "T1027",
        "level": "error",
        "severity": "8.4",
    },
    {
        "head_id": "buffer_loop_staging",
        "rule_id": "MALPDF-TAX-buffer_loop_staging",
        "name": "PdfLoopHeapStaging",
        "short": "Suspicious loop or buffer staging in PDF script",
        "full": "Embedded script contains iterative loop constructs consistent with memory or payload staging.",
        "mitre": "T1203",
        "level": "warning",
        "severity": "7.2",
    },
    {
        "head_id": "active_form_or_exploit",
        "rule_id": "MALPDF-TAX-active_form_or_exploit",
        "name": "PdfActiveFormOrReaderExploit",
        "short": "Dynamic XFA form or PDF reader exploit API signature detected",
        "full": "PDF contains dynamic XFA forms or API calls associated with known PDF reader vulnerabilities.",
        "mitre": "T1203",
        "level": "error",
        "severity": "9.0",
    },
    {
        "head_id": "embedded_dropper_or_launch",
        "rule_id": "MALPDF-TAX-embedded_dropper_or_launch",
        "name": "PdfEmbeddedDropperOrLaunch",
        "short": "Embedded file dropper or external /Launch action detected",
        "full": "PDF embeds secondary files or attempts to launch external executables via /Launch actions.",
        "mitre": "T1027.009",
        "level": "error",
        "severity": "8.8",
    },
    {
        "head_id": "suspicious_uri_redirect",
        "rule_id": "MALPDF-TAX-suspicious_uri_redirect",
        "name": "PdfSuspiciousUriOrFormSubmit",
        "short": "Suspicious external URI redirect or form submission detected",
        "full": "PDF contains suspicious external URI links, QR phishing lures, or /SubmitForm actions.",
        "mitre": "T1566.002",
        "level": "warning",
        "severity": "7.5",
    },
    {
        "head_id": "structural_parser_evasion",
        "rule_id": "MALPDF-TAX-structural_parser_evasion",
        "name": "PdfStructuralParserEvasion",
        "short": "PDF stream decoding anomaly or structural parser evasion detected",
        "full": "PDF exhibits malformed stream filters, excessive decompression ratio, or parser evasion traits.",
        "mitre": "T1027.006",
        "level": "warning",
        "severity": "7.0",
    },
)

TAXONOMY_RULE_IDS: dict[str, str] = {spec["head_id"]: spec["rule_id"] for spec in _TAXONOMY_RULE_SPECS}


def build_sarif_rules() -> list[dict[str, Any]]:
    """Return the complete OASIS SARIF 2.1.0 reportingDescriptor rule set."""
    rules: list[dict[str, Any]] = [
        {
            "id": RULE_MALICIOUS_NEURAL,
            "name": "MaliciousPdfNeuralDetection",
            "shortDescription": {"text": "Malicious PDF detected by PDF-TransGraph neural scanner"},
            "fullDescription": {
                "text": (
                    "The PDF-TransGraph neural detection model classified this PDF above the "
                    "calibrated threat decision threshold."
                )
            },
            "helpUri": TOOL_INFORMATION_URI,
            "defaultConfiguration": {"level": "error"},
            "properties": {
                "tags": ["security", "malware", "pdf", "neural-detection"],
                "security-severity": "9.1",
            },
        },
        {
            "id": RULE_PASSWORD_LOCKED,
            "name": "PasswordLockedPdfPolicy",
            "shortDescription": {"text": "Password-locked PDF cannot be fully inspected"},
            "fullDescription": {
                "text": (
                    "This PDF is encrypted with a user password that prevented structural graph, "
                    "script, and stream inspection. Enterprise fail-closed policy requires review "
                    "or unlocking before release."
                )
            },
            "helpUri": TOOL_INFORMATION_URI,
            "defaultConfiguration": {"level": "warning"},
            "properties": {
                "tags": ["security", "pdf", "encryption", "policy"],
                "security-severity": "6.5",
            },
        },
        {
            "id": RULE_SCAN_UNAVAILABLE,
            "name": "PdfScanPredictionUnavailable",
            "shortDescription": {"text": "PDF neural scan prediction unavailable"},
            "fullDescription": {
                "text": (
                    "MalPDF could not produce a verified prediction because the PDF was corrupted, "
                    "unreadable, or failed structural feature contract checks."
                )
            },
            "helpUri": TOOL_INFORMATION_URI,
            "defaultConfiguration": {"level": "warning"},
            "properties": {
                "tags": ["security", "pdf", "availability"],
                "security-severity": "5.5",
            },
        },
    ]

    for spec in _TAXONOMY_RULE_SPECS:
        rules.append(
            {
                "id": spec["rule_id"],
                "name": spec["name"],
                "shortDescription": {"text": spec["short"]},
                "fullDescription": {"text": spec["full"]},
                "helpUri": TOOL_INFORMATION_URI,
                "defaultConfiguration": {"level": spec["level"]},
                "properties": {
                    "tags": ["security", "pdf", "taxonomy", spec["head_id"], spec["mitre"]],
                    "mitre_attack_id": spec["mitre"],
                    "security-severity": spec["severity"],
                },
            }
        )
    return rules


def _to_artifact_uri(file_path: str | Path, base_dir: Path | None = None) -> str:
    raw_path = Path(file_path)
    rel_posix: str
    if base_dir is not None:
        try:
            rel_posix = raw_path.resolve().relative_to(base_dir.resolve()).as_posix()
        except ValueError:
            rel_posix = raw_path.as_posix()
    else:
        rel_posix = raw_path.as_posix()
    if rel_posix.startswith("./"):
        rel_posix = rel_posix[2:]
    return quote(rel_posix, safe="/:._-~")


def _compact_trigger_objects(forensic_dossier: Mapping[str, Any]) -> list[dict[str, Any]]:
    raw_triggers = forensic_dossier.get("trigger_objects") or []
    compact: list[dict[str, Any]] = []
    for item in raw_triggers:
        if not isinstance(item, Mapping):
            continue
        if not item.get("is_threat_trigger"):
            continue
        compact.append(
            {
                "object_id": item.get("object_id"),
                "obj_ref_str": item.get("obj_ref_str"),
                "kind": item.get("kind"),
                "invoker": item.get("invoker"),
                "is_threat_trigger": bool(item.get("is_threat_trigger")),
                "xai_saliency": item.get("xai_saliency"),
            }
        )
    return compact


def _extract_result_properties(entry: Mapping[str, Any]) -> dict[str, Any]:
    scan = entry.get("scan_result")
    scan_dict: Mapping[str, Any] = scan if isinstance(scan, Mapping) else entry
    dossier = scan_dict.get("forensic_dossier")
    dossier_dict: Mapping[str, Any] = dossier if isinstance(dossier, Mapping) else {}
    conformal = dossier_dict.get("conformal_analysis")
    if not isinstance(conformal, Mapping):
        conformal = entry.get("conformal") if isinstance(entry.get("conformal"), Mapping) else {}
    triggers = _compact_trigger_objects(dossier_dict)
    if not triggers and isinstance(entry.get("trigger_objects"), list):
        triggers = [item for item in entry["trigger_objects"] if isinstance(item, Mapping)]
    return {
        "verdict": entry.get("verdict") or scan_dict.get("verdict") or "UNAVAILABLE",
        "malware_probability": (
            entry["malware_probability"] if "malware_probability" in entry else scan_dict.get("malware_probability")
        ),
        "raw_model_probability": (
            entry["raw_model_probability"]
            if "raw_model_probability" in entry
            else scan_dict.get("raw_model_probability")
        ),
        "score_source": entry.get("score_source") or scan_dict.get("score_source"),
        "password_locked": bool(
            entry.get("password_locked")
            or (dossier_dict.get("encryption_analysis") or {}).get("password_locked", False)
        ),
        "conformal": dict(conformal),
        "trigger_objects": triggers,
    }


def _make_sarif_result(
    *,
    rule_id: str,
    level: str,
    message: str,
    artifact_uri: str,
    sha256: str,
    properties: dict[str, Any],
    fingerprint_suffix: str | None = None,
) -> dict[str, Any]:
    fingerprints: dict[str, str] = {"sha256": sha256}
    if fingerprint_suffix:
        fingerprints["ruleId"] = f"{sha256}:{fingerprint_suffix}"
    return {
        "ruleId": rule_id,
        "level": level,
        "message": {"text": message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": artifact_uri,
                    }
                }
            }
        ],
        "partialFingerprints": fingerprints,
        "properties": properties,
    }


def build_sarif_report(
    scan_entries: Sequence[Mapping[str, Any]],
    *,
    base_dir: Path | None = None,
    tool_version: str = __version__,
    include_clean_notes: bool = False,
) -> dict[str, Any]:
    """Convert MalPDF scan entries into an OASIS SARIF 2.1.0 log dictionary."""
    resolved_base = base_dir.resolve() if base_dir is not None else Path.cwd().resolve()
    results: list[dict[str, Any]] = []

    for entry in scan_entries:
        file_path = entry.get("path") or entry.get("file_name") or "unknown.pdf"
        artifact_uri = _to_artifact_uri(file_path, base_dir=resolved_base)
        scan_dict = entry.get("scan_result") if isinstance(entry.get("scan_result"), Mapping) else entry
        sha256 = str(entry.get("sha256") or scan_dict.get("sha256") or "")
        props = _extract_result_properties(entry)
        verdict = str(props["verdict"])
        prob = props["malware_probability"]
        password_locked = bool(props["password_locked"])
        prediction_available = bool(
            entry.get("prediction_available", scan_dict.get("prediction_available", verdict != "UNAVAILABLE"))
        )
        error_text = str(entry.get("error") or "")

        if verdict == "MALICIOUS":
            prob_str = f"{float(prob) * 100.0:.2f}%" if isinstance(prob, (int, float)) else "n/a"
            results.append(
                _make_sarif_result(
                    rule_id=RULE_MALICIOUS_NEURAL,
                    level="error",
                    message=(
                        f"Malicious PDF detected in '{Path(file_path).name}' "
                        f"(probability={prob_str}, score_source={props['score_source'] or 'unknown'})."
                    ),
                    artifact_uri=artifact_uri,
                    sha256=sha256,
                    properties=dict(props),
                    fingerprint_suffix=RULE_MALICIOUS_NEURAL,
                )
            )
        elif password_locked:
            results.append(
                _make_sarif_result(
                    rule_id=RULE_PASSWORD_LOCKED,
                    level="warning",
                    message=(
                        f"Password-locked PDF '{Path(file_path).name}' could not be structurally inspected; "
                        "policy requires password unlock or quarantine."
                    ),
                    artifact_uri=artifact_uri,
                    sha256=sha256,
                    properties=dict(props),
                    fingerprint_suffix=RULE_PASSWORD_LOCKED,
                )
            )
        elif not prediction_available or verdict == "UNAVAILABLE":
            blockers = entry.get("prediction_blockers") or scan_dict.get("prediction_blockers") or []
            detail = error_text or ", ".join(str(b) for b in blockers) or "prediction_unavailable"
            results.append(
                _make_sarif_result(
                    rule_id=RULE_SCAN_UNAVAILABLE,
                    level="warning",
                    message=f"MalPDF scan unavailable for '{Path(file_path).name}': {detail}.",
                    artifact_uri=artifact_uri,
                    sha256=sha256,
                    properties=dict(props),
                    fingerprint_suffix=RULE_SCAN_UNAVAILABLE,
                )
            )
        elif include_clean_notes:
            prob_str = f"{float(prob) * 100.0:.2f}%" if isinstance(prob, (int, float)) else "n/a"
            results.append(
                _make_sarif_result(
                    rule_id=RULE_MALICIOUS_NEURAL,
                    level="note",
                    message=f"PDF '{Path(file_path).name}' scanned BENIGN (probability={prob_str}).",
                    artifact_uri=artifact_uri,
                    sha256=sha256,
                    properties=dict(props),
                    fingerprint_suffix="BENIGN",
                )
            )

        taxonomy = scan_dict.get("threat_taxonomy")
        if not isinstance(taxonomy, Mapping):
            dossier = scan_dict.get("forensic_dossier")
            taxonomy = dossier.get("threat_taxonomy") if isinstance(dossier, Mapping) else None
        if isinstance(taxonomy, Mapping) and not password_locked and prediction_available:
            heads = taxonomy.get("ml_label_predictions") or []
            for head in heads:
                if not isinstance(head, Mapping):
                    continue
                head_id = str(head.get("id") or "")
                rule_id = TAXONOMY_RULE_IDS.get(head_id)
                if not rule_id:
                    continue
                status = str(head.get("evidence_status") or "not_observed")
                detected = bool(head.get("detected")) or status == "observed"
                model_flagged = bool(head.get("model_flagged")) or status == "model_signal"
                if not detected and not (verdict == "MALICIOUS" and model_flagged):
                    continue
                level = "warning" if detected else "note"
                head_prob = head.get("probability")
                prob_note = f"{float(head_prob) * 100.0:.1f}%" if isinstance(head_prob, (int, float)) else "n/a"
                head_props = dict(props)
                head_props["taxonomy_head"] = {
                    "id": head_id,
                    "evidence_status": status,
                    "probability": head_prob,
                    "threshold": head.get("threshold"),
                    "mitre_id": head.get("mitre_id"),
                    "detected": detected,
                    "model_flagged": model_flagged,
                }
                results.append(
                    _make_sarif_result(
                        rule_id=rule_id,
                        level=level,
                        message=(
                            f"Taxonomy signal '{head_id}' ({status}, score={prob_note}) in '{Path(file_path).name}'."
                        ),
                        artifact_uri=artifact_uri,
                        sha256=sha256,
                        properties=head_props,
                        fingerprint_suffix=rule_id,
                    )
                )

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": tool_version,
                        "semanticVersion": tool_version,
                        "informationUri": TOOL_INFORMATION_URI,
                        "rules": build_sarif_rules(),
                    }
                },
                "results": results,
                "invocations": [{"executionSuccessful": True}],
            }
        ],
    }


def write_sarif_report(report: Mapping[str, Any], output_path: Path | str) -> Path:
    """Atomically write a SARIF 2.1.0 JSON report to disk."""
    target = Path(output_path)
    if target.is_symlink():
        raise ValueError("sarif_output_symlink_refused")
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    tmp_path = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    try:
        tmp_path.write_text(payload, encoding="utf-8")
        os.replace(tmp_path, target)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise
    return target
