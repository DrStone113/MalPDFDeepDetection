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

import pytest
from scripts.lab.eval_system_runtime_and_embedding import (
    DEFAULT_BULK_SUBDIR,
    DEFAULT_OUT_DIR,
    DEFAULT_RUN_ROOT,
    REQUIRED_BULK_ACCEPTANCE_GATES,
    build_rfc5322_eml_cases,
    measure_contiguous_stages,
    resolve_and_validate_bulk_3127_dir,
)
from scripts.lab.verify_v4_1_real_pdfs import _extract_full_text

POST_BUG048_OUT_DIR = REPO / "reports/experiments/transgraph_v4_2/runtime_embedding_20261205_post_bug048"


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_locked_runtime_embedding_artifact_and_live_smoke() -> None:
    hist_lock = DEFAULT_OUT_DIR / "locked_methodology.json"
    hist_metrics = DEFAULT_OUT_DIR / "metrics.json"
    assert hist_lock.is_file() and hist_metrics.is_file()
    assert json.loads(hist_metrics.read_text(encoding="utf-8"))["locked_methodology_sha256"] == _sha256_file(hist_lock)

    active_dir = POST_BUG048_OUT_DIR if (POST_BUG048_OUT_DIR / "metrics.json").is_file() else DEFAULT_OUT_DIR
    lock_file = active_dir / "locked_methodology.json"
    metrics_file = active_dir / "metrics.json"
    assert lock_file.is_file() and metrics_file.is_file()
    lock = json.loads(lock_file.read_text(encoding="utf-8"))
    metrics = json.loads(metrics_file.read_text(encoding="utf-8"))
    assert metrics["locked_methodology_sha256"] == _sha256_file(lock_file)
    if active_dir == POST_BUG048_OUT_DIR:
        assert isinstance(lock.get("script_sha256"), str) and len(lock["script_sha256"]) == 64
        assert lock.get("selected_bulk_subdir") == "live_publisher_bulk_3127_unified_v4_2_post_bug048"
        inputs_sha = lock.get("inputs_sha256")
        assert isinstance(inputs_sha, dict)
        bulk_dir = DEFAULT_RUN_ROOT / "live_publisher_bulk_3127_unified_v4_2_post_bug048"
        assert inputs_sha.get("bulk_metrics_3127") == _sha256_file(bulk_dir / "metrics.json")
        assert inputs_sha.get("bulk_locked_methodology_3127") == _sha256_file(bulk_dir / "locked_methodology.json")
        assert inputs_sha.get("sealed_export_3127") == _sha256_file(bulk_dir / "sealed_export_3127.json")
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


def test_resolve_and_validate_bulk_3127_dir_provenance_and_strict_gates() -> None:
    default_bundle = resolve_and_validate_bulk_3127_dir(DEFAULT_BULK_SUBDIR)
    assert default_bundle["bulk_subdir"] == DEFAULT_BULK_SUBDIR
    assert len(default_bundle["sealed_3127"]["rows"]) == 3127

    post_bug048_subdir = "live_publisher_bulk_3127_unified_v4_2_post_bug048"
    if (DEFAULT_RUN_ROOT / post_bug048_subdir / "metrics.json").is_file():
        post_bundle = resolve_and_validate_bulk_3127_dir(post_bug048_subdir)
        assert post_bundle["bulk_subdir"] == post_bug048_subdir
        assert post_bundle["bulk_metrics"]["all_3127_population"]["denominator_scored"] == 3127

    with tempfile.TemporaryDirectory(prefix="malpdf_bulk_val_") as tmp_str:
        root = Path(tmp_str)

        def _make_bundle(
            name: str,
            *,
            gates: object,
            tamper_sealed_hash: bool = False,
            tamper_lock_after_metrics: bool = False,
            row_count: int = 3127,
            pred_count: int = 3127,
            denom_scored: int | None = 3127,
            include_all_3127: bool = True,
        ) -> None:
            sub = root / name
            sub.mkdir(parents=True, exist_ok=True)
            sealed_raw = json.dumps({"rows": [{} for _ in range(row_count)]}).encode("utf-8")
            (sub / "sealed_export_3127.json").write_bytes(sealed_raw)
            sealed_sha = hashlib.sha256(sealed_raw).hexdigest()
            lock_doc = {
                "saved_artifact_sha256s": {"sealed_export_3127.json": "0" * 64 if tamper_sealed_hash else sealed_sha}
            }
            lock_raw = json.dumps(lock_doc).encode("utf-8")
            (sub / "locked_methodology.json").write_bytes(lock_raw)
            lock_sha = hashlib.sha256(lock_raw).hexdigest()
            metrics_doc: dict[str, object] = {
                "locked_methodology_sha256": lock_sha,
                "coverage": {"prediction_available_count": pred_count},
                "acceptance_gates": gates,
            }
            if include_all_3127:
                metrics_doc["all_3127_population"] = {"denominator_scored": denom_scored}
            (sub / "metrics.json").write_bytes(json.dumps(metrics_doc).encode("utf-8"))
            if tamper_lock_after_metrics:
                lock_doc["extra_note"] = "post_metrics_mutation"
                (sub / "locked_methodology.json").write_bytes(json.dumps(lock_doc).encode("utf-8"))

        valid_gates = {k: True for k in REQUIRED_BULK_ACCEPTANCE_GATES}
        _make_bundle("good_run", gates=valid_gates)
        ok = resolve_and_validate_bulk_3127_dir("good_run", run_root=root)
        assert ok["bulk_subdir"] == "good_run"

        _make_bundle("missing_denom", gates=valid_gates, include_all_3127=False)
        with pytest.raises(ValueError, match="bulk_cohort_size_not_3127"):
            resolve_and_validate_bulk_3127_dir("missing_denom", run_root=root)

        _make_bundle("short_denom", gates=valid_gates, denom_scored=3126)
        with pytest.raises(ValueError, match="bulk_cohort_size_not_3127"):
            resolve_and_validate_bulk_3127_dir("short_denom", run_root=root)

        _make_bundle("short_rows", gates=valid_gates, row_count=3126)
        with pytest.raises(ValueError, match="bulk_cohort_size_not_3127"):
            resolve_and_validate_bulk_3127_dir("short_rows", run_root=root)

        _make_bundle("short_pred", gates=valid_gates, pred_count=3126)
        with pytest.raises(ValueError, match="bulk_cohort_size_not_3127"):
            resolve_and_validate_bulk_3127_dir("short_pred", run_root=root)

        if os.name == "nt":
            import subprocess

            junc = root / "junction_run"
            res_mk = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(junc), str(root / "good_run")],
                capture_output=True,
                check=False,
            )
            if res_mk.returncode == 0:
                try:
                    with pytest.raises(ValueError, match="invalid_bulk_subdir_escape"):
                        resolve_and_validate_bulk_3127_dir("junction_run", run_root=root)
                finally:
                    os.rmdir(junc)

        _make_bundle("empty_gates", gates={})
        with pytest.raises(ValueError, match="bulk_acceptance_gates_keys_mismatch"):
            resolve_and_validate_bulk_3127_dir("empty_gates", run_root=root)

        missing_one = dict(valid_gates)
        missing_one.pop("all_3127_live_scored")
        _make_bundle("missing_gate", gates=missing_one)
        with pytest.raises(ValueError, match="bulk_acceptance_gates_keys_mismatch"):
            resolve_and_validate_bulk_3127_dir("missing_gate", run_root=root)

        truthy_int = dict(valid_gates)
        truthy_int["all_3127_live_scored"] = 1  # type: ignore[assignment]
        _make_bundle("truthy_non_bool", gates=truthy_int)
        with pytest.raises(ValueError, match="bulk_acceptance_gate_failed"):
            resolve_and_validate_bulk_3127_dir("truthy_non_bool", run_root=root)

        _make_bundle("bad_hash", gates=valid_gates, tamper_sealed_hash=True)
        with pytest.raises(ValueError, match="bulk_sealed_export_sha256_mismatch"):
            resolve_and_validate_bulk_3127_dir("bad_hash", run_root=root)

        _make_bundle("bad_lock_hash", gates=valid_gates, tamper_lock_after_metrics=True)
        with pytest.raises(ValueError, match="bulk_locked_methodology_sha256_mismatch"):
            resolve_and_validate_bulk_3127_dir("bad_lock_hash", run_root=root)

        for bad_name in ("../escape", "./good_run", "good_run/", "good_run\\"):
            with pytest.raises(ValueError, match="invalid_bulk_subdir_escape"):
                resolve_and_validate_bulk_3127_dir(bad_name, run_root=root)
