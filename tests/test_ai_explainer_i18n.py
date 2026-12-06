from __future__ import annotations

import re

from malpdf.scanner.ai_explainer import (
    CLIENT_LLM_SYSTEM_PROMPT,
    CLIENT_LLM_SYSTEM_PROMPT_EN,
    AIThreatExplainer,
    normalize_lang,
)

VIETNAMESE_DIACRITICS_RE = re.compile(
    r"[àáạảãâầấậẩẫăằắặẳẵèéẹẻẽêềếệểễìíịỉĩòóọỏõôồốộổỗơờớợởỡùúụủũưừứựửữỳýỵỷỹđ"
    r"ÀÁẠẢÃÂẦẤẬẨẪĂẰẮẶẲẴÈÉẸẺẼÊỀẾỆỂỄÌÍỊỈĨÒÓỌỎÕÔỒỐỘỔỖƠỜỚỢỞỠÙÚỤỦŨƯỪỨỰỬỮỲÝỴỶỸĐ]"
)


def _sample_malicious_scan() -> dict:
    return {
        "file_name": "invoice_dropper.pdf",
        "verdict": "MALICIOUS",
        "malware_probability": 0.942,
        "raw_model_probability": 0.942,
        "score_source": "neural_calibrated",
        "decision_threshold": 0.0573,
        "confidence": "HIGH",
        "pages_count": 2,
        "file_size_bytes": 49152,
        "pdf_version": "1.7",
        "ood_score": -1.42,
        "ood_threshold": -0.85,
        "is_ood": False,
        "prediction_available": True,
        "prediction_blockers": [],
        "graph_nodes": [
            {
                "id": "catalog:root",
                "obj_ref": "obj_1 0 R",
                "invoker": "/Catalog",
                "size_bytes": 120,
                "size_source": "pdf_object_span",
            },
            {
                "id": "action:open_action",
                "obj_ref": "obj_5 0 R",
                "invoker": "/OpenAction",
                "size_bytes": 84,
                "size_source": "pdf_object_span",
            },
        ],
        "threat_taxonomy": {
            "threat_label": "HEUR:Exploit.PDF.JSAutoRun",
            "threat_title_vi": "Hành động tự động kèm JavaScript",
            "threat_categories": ["trojan", "pdfexp"],
            "behavior_tags": ["autoaction", "js-embedded", "obfuscated"],
            "detected_count": 2,
            "total_analyzers": 8,
            "model_version": "PDFMultiLabelThreatNet v4",
            "matched_cves": [{"cve_id": "CVE-2008-2992"}],
            "mitre_attack": [
                {"id": "T1059.007", "name": "Thực thi mã JavaScript", "evidence": "/OpenAction -> /JS"},
                {"id": "T1204.002", "name": "Tự chạy khi mở", "evidence": "/OpenAction"},
            ],
        },
        "forensic_dossier": {
            "model_generation": "v4",
            "modality_schema": "v4_dag_action_ir_tabular",
            "attack_path_kind": "observed_active_object",
            "attack_path_string": "Catalog -> /OpenAction -> /JS",
            "modality_breakdown": {"graph_pct": 48.0, "action_ir_pct": 31.0, "tabular_pct": 21.0},
            "trigger_objects": [
                {
                    "object_id": "action:open_action",
                    "obj_ref_str": "obj_5 0 R",
                    "invoker": "/OpenAction",
                    "is_threat_trigger": True,
                }
            ],
            "threat_scripts": [
                {
                    "script_id": "script_1",
                    "length_chars": 210,
                    "dangerous_indicators": ["eval_exec", "unescape_decode"],
                    "deobfuscation_applied": True,
                    "deobfuscated_code": "app.alert(1); eval(payload);",
                }
            ],
            "tabular_attributions": [
                {"feature_name": "lexical_JS", "raw_value": 3.0, "z_score": 2.4, "impact_pct": 34.5},
                {"feature_name": "lexical_OpenAction", "raw_value": 1.0, "z_score": 1.8, "impact_pct": 21.0},
            ],
            "cross_attention_matrix": [
                {"source_role": "Action (/OpenAction)", "source_obj_ref": "obj_5 0 R", "attention_score": 0.412}
            ],
            "xai_metrics": {
                "fidelity_score": 0.91,
                "comprehensiveness_drop": 0.62,
                "sparsity_index": 22.5,
                "lipschitz_stability": 0.04,
            },
        },
    }


def _sample_benign_scan() -> dict:
    return {
        "file_name": "report_2026.pdf",
        "verdict": "BENIGN",
        "malware_probability": 0.008,
        "raw_model_probability": 0.008,
        "score_source": "neural_calibrated",
        "decision_threshold": 0.0573,
        "confidence": "HIGH",
        "pages_count": 4,
        "file_size_bytes": 102400,
        "pdf_version": "1.6",
        "is_ood": False,
        "prediction_available": True,
        "prediction_blockers": [],
        "threat_taxonomy": {"detected_count": 0, "total_analyzers": 8},
        "forensic_dossier": {"trigger_objects": [], "threat_scripts": [], "signature_matches": []},
    }


def test_normalize_lang_rules() -> None:
    assert normalize_lang("en") == "en"
    assert normalize_lang("EN") == "en"
    assert normalize_lang(" en ") == "en"
    assert normalize_lang("vi") == "vi"
    assert normalize_lang(None) == "vi"
    assert normalize_lang("") == "vi"
    assert normalize_lang("fr") == "vi"
    assert normalize_lang(123) == "vi"


def test_explain_threat_bilingual_and_non_recursive() -> None:
    explainer = AIThreatExplainer()
    mal = _sample_malicious_scan()

    res_vi = explainer.explain_threat(mal)
    assert res_vi["llm_system_prompt"] == CLIENT_LLM_SYSTEM_PROMPT
    assert "i18n" in res_vi and set(res_vi["i18n"].keys()) == {"vi", "en"}
    assert "i18n" not in res_vi["i18n"]["vi"]
    assert "i18n" not in res_vi["i18n"]["en"]

    en_block = res_vi["i18n"]["en"]
    assert en_block["llm_system_prompt"] == CLIENT_LLM_SYSTEM_PROMPT_EN
    assert en_block["danger_level"] == "HIGH"
    for text_val in [
        en_block["headline"],
        en_block["executive_summary"],
        en_block["remediation"],
        *en_block["technical_breakdown"],
        *(card["title"] for card in en_block["danger_analysis"]),
        *(card["detail"] for card in en_block["danger_analysis"]),
    ]:
        assert not VIETNAMESE_DIACRITICS_RE.search(text_val), f"Vietnamese diacritic leaked in EN: {text_val}"

    res_en = explainer.explain_threat(mal, lang="en")
    assert res_en["executive_summary"] == en_block["executive_summary"]
    assert res_en["llm_system_prompt"] == CLIENT_LLM_SYSTEM_PROMPT_EN


def test_explain_threat_special_states_in_en() -> None:
    explainer = AIThreatExplainer()

    locked = {
        "file_name": "locked.pdf",
        "verdict": "UNAVAILABLE",
        "malware_probability": None,
        "prediction_available": False,
        "prediction_blockers": ["password_locked"],
        "forensic_dossier": {"encryption_analysis": {"password_locked": True}},
    }
    locked_en = explainer.explain_threat(locked, lang="en")
    assert "password-locked" in locked_en["executive_summary"].lower()
    assert not VIETNAMESE_DIACRITICS_RE.search(locked_en["executive_summary"])

    unavail = {
        "file_name": "no_weights.pdf",
        "verdict": "UNAVAILABLE",
        "malware_probability": None,
        "prediction_available": False,
        "prediction_blockers": ["onnx_model_unavailable"],
        "forensic_dossier": {},
    }
    unavail_en = explainer.explain_threat(unavail, lang="en")
    assert "ONNX model artifact unavailable" in unavail_en["danger_analysis"][0]["detail"]
    assert not VIETNAMESE_DIACRITICS_RE.search(unavail_en["remediation"])

    cdr_clean = {
        "is_sanitized": True,
        "removed_triggers": ["/OpenAction", "/JS"],
        "sanitized_pages": 2,
        "original_pages": 2,
        "size_retention_pct": 97.5,
        "text_integrity_verified": True,
        "disarm_latency_ms": 18.2,
        "post_scan_verification": {"prob_before": 0.942, "prob_after": 0.011, "verdict_after": "BENIGN"},
    }
    post_en = explainer.explain_threat(_sample_malicious_scan(), cdr_audit=cdr_clean, lang="en")
    assert "dropped from 94.20% to 1.10%" in post_en["remediation"]
    assert not VIETNAMESE_DIACRITICS_RE.search(post_en["remediation"])

    cdr_quar = {"is_sanitized": False, "quarantine_recommended": True, "residual_qr_anomalies": ["http://evil.test"]}
    quar_en = explainer.explain_threat(_sample_malicious_scan(), cdr_audit=cdr_quar, lang="en")
    assert "Quarantine is recommended" in quar_en["remediation"]

    benign_en = explainer.explain_threat(_sample_benign_scan(), lang="en")
    assert benign_en["danger_level"] == "SAFE"
    assert not VIETNAMESE_DIACRITICS_RE.search(benign_en["executive_summary"])


def test_compact_llm_context_vi_and_en() -> None:
    explainer = AIThreatExplainer()
    mal = _sample_malicious_scan()

    ctx_vi = explainer.build_compact_llm_context(mal)
    assert "threat_title_vi" in ctx_vi
    assert ctx_vi["file_name"] == "invoice_dropper.pdf"

    ctx_en = explainer.build_compact_llm_context(mal, lang="en")
    assert ctx_en["language"] == "en"
    assert not VIETNAMESE_DIACRITICS_RE.search(ctx_en["details"])
    assert not VIETNAMESE_DIACRITICS_RE.search(ctx_en["threat_title"])
    assert any("JavaScript Execution" in m for m in ctx_en["mitre_attack"])


def test_answer_question_vi_defaults_and_en_intent_branches() -> None:
    explainer = AIThreatExplainer()
    mal = _sample_malicious_scan()
    cdr_clean = {
        "is_sanitized": True,
        "removed_triggers": ["/OpenAction"],
        "sanitized_pages": 2,
        "original_pages": 2,
        "size_retention_pct": 98.0,
        "text_integrity_verified": True,
        "disarm_latency_ms": 14.0,
        "post_scan_verification": {"prob_before": 0.942, "prob_after": 0.009, "verdict_after": "BENIGN"},
    }

    for default_lang in (None, "", "fr", "vi"):
        ans_vi = (
            explainer.answer_question(mal, "hello")
            if default_lang is None
            else explainer.answer_question(mal, "hello", lang=default_lang)
        )
        assert "Xin chào" in ans_vi

    en_prompts = [
        ("hello", "Hello"),
        ("What taxonomy and MITRE CVE indicators?", "MITRE ATT&CK"),
        ("Inspect obj_5 0 R and graph structure", "Object graph size"),
        ("Explain JavaScript obfuscation", "Embedded JavaScript"),
        ("Why did the model score this file high?", "Modality contributions"),
        ("Show XAI fidelity and OOD score", "Energy OOD score"),
        ("How did CDR disarm perform?", "PDF CDR Sanitization Result"),
        ("Give me an overall summary please", "Recommendation"),
    ]
    for prompt, expected_token in en_prompts:
        ans_en = explainer.answer_question(mal, prompt, cdr_audit=cdr_clean, lang="en")
        assert expected_token in ans_en, f"Missing {expected_token!r} for prompt {prompt!r}: {ans_en}"
        assert not VIETNAMESE_DIACRITICS_RE.search(ans_en), f"Vietnamese diacritic leaked in EN answer: {ans_en}"

    mal_str_cves = _sample_malicious_scan()
    mal_str_cves["threat_taxonomy"]["matched_cves"] = ["CVE-2010-0188", {"cve_id": "CVE-2013-2729"}]
    ans_cves = explainer.answer_question(mal_str_cves, "What CVE indicators matched?", lang="en")
    assert "CVE-2010-0188" in ans_cves and "CVE-2013-2729" in ans_cves
    assert not VIETNAMESE_DIACRITICS_RE.search(ans_cves)
