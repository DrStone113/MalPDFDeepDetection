from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile

REPO = Path(__file__).resolve().parents[1]
if str(REPO / "src") not in sys.path:
    sys.path.insert(0, str(REPO / "src"))
if str(REPO / "production") not in sys.path:
    sys.path.insert(0, str(REPO / "production"))
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from scripts.lab import eval_system_runtime_and_embedding as runtime_bench
from scripts.lab.eval_system_runtime_and_embedding import (
    DEFAULT_OUT_DIR,
    build_rfc5322_eml_cases,
    measure_contiguous_stages,
)
from scripts.lab.verify_v4_1_real_pdfs import _extract_full_text


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_locked_runtime_embedding_artifact_and_live_smoke() -> None:
    lock_file = DEFAULT_OUT_DIR / "locked_methodology.json"
    metrics_file = DEFAULT_OUT_DIR / "metrics.json"
    assert lock_file.is_file() and metrics_file.is_file()
    lock = json.loads(lock_file.read_text(encoding="utf-8"))
    metrics = json.loads(metrics_file.read_text(encoding="utf-8"))
    assert metrics["locked_methodology_sha256"] == _sha256_file(lock_file)
    assert lock["script_sha256"] == _sha256_file(Path(runtime_bench.__file__).resolve())
    assert metrics["footprint"]["gpu_required"] is False
    assert metrics["footprint"]["all_three_onnx_weights_mib"] == 7.62
    assert metrics["cdr_8_real_threats"]["all_three_steel_invariants_passed"] is True
    assert metrics["bulk_3127_remnux_4worker_pytorch"]["total_files"] == 3127

    benign_bytes = (REPO / "tests/fixtures/real_benign_document.pdf").read_bytes()
    threat_bytes = (REPO / "tests/fixtures/real_threat_document.pdf").read_bytes()

    with tempfile.TemporaryDirectory(prefix="malpdf_smoke_") as tmp_str:
        tmp_dir = Path(tmp_str)
        orig_env = os.environ.get("MALPDF_QUARANTINE_DIR")

        from starlette.testclient import TestClient

        from malpdf.gateway.mail_filter import MailGatewayFilter
        import web_service

        orig_q = web_service.QUARANTINE_DIR
        orig_root = web_service.session_registry.quarantine_root
        with web_service.session_registry._lock:
            orig_sessions = dict(web_service.session_registry._sessions)
            web_service.session_registry.quarantine_root = tmp_dir
            web_service.session_registry._sessions.clear()
        os.environ["MALPDF_QUARANTINE_DIR"] = str(tmp_dir)
        web_service.QUARANTINE_DIR = str(tmp_dir)
        try:
            scanner = web_service.scanner
            disarmer = web_service.disarmer

            stage_ben = measure_contiguous_stages(scanner, benign_bytes)
            res_ben = scanner.scan_bytes(benign_bytes, file_name="benign.pdf", explain=False)
            assert stage_ben["verdict"] == res_ben.verdict == "BENIGN"
            assert abs(stage_ben["malware_probability"] - float(res_ben.malware_probability)) <= 1e-6
            assert stage_ben["ingestion_and_static_ms"] > 0.0 and stage_ben["onnx_policy_conformal_ms"] > 0.0

            orig_pages, orig_text = _extract_full_text(threat_bytes)
            cleaned_bytes, audit = disarmer.sanitize_bytes(threat_bytes, file_name="threat.pdf")
            clean_pages, clean_text = _extract_full_text(cleaned_bytes)
            assert len(cleaned_bytes) > 0.8 * len(threat_bytes)
            assert audit.sanitized_pages == audit.original_pages == orig_pages == clean_pages > 0
            assert len(clean_text) > 0 and clean_text == orig_text

            eml_cases = build_rfc5322_eml_cases(benign_bytes, threat_bytes)
            gw = MailGatewayFilter(scanner_engine=scanner, disarmer=disarmer, quarantine_dir=tmp_dir / "gw")
            _, rep_clean = gw.process_email_bytes(eml_cases["clean_single_pdf"])
            _, rep_mix = gw.process_email_bytes(eml_cases["mixed_benign_and_threat_cdr"])
            _, rep_cue = gw.process_email_bytes(eml_cases["encrypted_with_password_cue"])
            _, rep_lock = gw.process_email_bytes(eml_cases["encrypted_without_password_cue"])
            assert rep_clean.action_taken == "PASSED"
            assert rep_mix.action_taken == "DISARMED_AND_QUARANTINED" and rep_mix.attachments[1].disarmed is True
            assert rep_cue.action_taken == "PASSED" and rep_cue.attachments[0].unlocked_from_email_body is True
            assert rep_lock.action_taken == "QUARANTINED_PASSWORD_LOCKED"

            with TestClient(web_service.app) as client:
                assert client.get("/api/health").status_code == 200
                r_disarm = client.post(
                    "/api/disarm?include_preview_images=false",
                    files={"file": ("threat.pdf", threat_bytes, "application/pdf")},
                )
                assert r_disarm.status_code == 200 and r_disarm.json()["download_ready"] is True
                assert any(tmp_dir.rglob("*"))
        finally:
            with web_service._RENDER_CACHE_LOCK:
                web_service._RENDER_CACHE.clear()
            with web_service.session_registry._lock:
                web_service.session_registry._sessions.clear()
                web_service.session_registry._sessions.update(orig_sessions)
                web_service.session_registry.quarantine_root = orig_root
            web_service.QUARANTINE_DIR = orig_q
            if orig_env is None:
                os.environ.pop("MALPDF_QUARANTINE_DIR", None)
            else:
                os.environ["MALPDF_QUARANTINE_DIR"] = orig_env
