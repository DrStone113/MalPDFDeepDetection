from __future__ import annotations

import ast
import email
from email.mime.application import MIMEApplication
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any

import pikepdf
import pymupdf as fitz
import pytest
import yaml

from malpdf.cdr.fixtures import load_real_benign_bytes, load_real_threat_bytes
from malpdf.cli import build_parser as build_main_cli_parser
from malpdf.cli import main as main_cli
from malpdf.guard_cli import runner as guard_runner
from malpdf.guard_cli.runner import (
    EXIT_OK,
    EXIT_THREAT_DETECTED,
    EXIT_UNAVAILABLE_OR_LOCKED,
    EXIT_USAGE_OR_IO_ERROR,
    load_scanner_engine,
    validate_watch_directories,
)
from malpdf.guard_cli.runner import (
    main as guard_main,
)
from malpdf.guard_cli.sarif import (
    RULE_MALICIOUS_NEURAL,
    RULE_PASSWORD_LOCKED,
    RULE_SCAN_UNAVAILABLE,
    SARIF_SCHEMA_URI,
    SARIF_VERSION,
    TAXONOMY_RULE_IDS,
    TOOL_NAME,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _extract_all_text(pdf_bytes: bytes) -> str:
    with fitz.open(stream=pdf_bytes, filetype="pdf") as doc:
        return "\n".join(page.get_text() for page in doc).strip()


def _page_count(pdf_bytes: bytes) -> int:
    with fitz.open(stream=pdf_bytes, filetype="pdf") as doc:
        return len(doc)


def _make_encrypted_pdf_bytes(password: str = "secret1234") -> bytes:
    buf = io.BytesIO()
    with pikepdf.open(io.BytesIO(load_real_benign_bytes())) as pdf:
        pdf.save(buf, encryption=pikepdf.Encryption(user=password, owner=f"owner_{password}", R=6))
    return buf.getvalue()


def _build_eml_with_pdf(pdf_bytes: bytes, attachment_name: str) -> bytes:
    msg = MIMEMultipart()
    msg["From"] = "sender@example.invalid"
    msg["To"] = "recipient@example.invalid"
    msg["Subject"] = f"Invoice attachment {attachment_name}"
    msg["Message-ID"] = f"<guard-test-{hashlib.sha256(pdf_bytes).hexdigest()[:10]}@example.invalid>"
    msg.attach(MIMEText("Please review the attached PDF document.", "plain", "utf-8"))
    part = MIMEApplication(pdf_bytes, _subtype="pdf")
    part.add_header("Content-Disposition", "attachment", filename=attachment_name)
    msg.attach(part)
    return msg.as_bytes()


def _try_symlink(link_path: Path, target_path: Path) -> bool:
    try:
        os.symlink(target_path, link_path)
        return True
    except (OSError, NotImplementedError):
        return False


@pytest.fixture(scope="module")
def onnx_scanner() -> Any:
    scanner, backend = load_scanner_engine("onnx")
    assert backend == "onnx"
    assert scanner.weights_loaded is True
    return scanner


@pytest.fixture
def reuse_onnx_scanner(monkeypatch: pytest.MonkeyPatch, onnx_scanner: Any) -> Any:
    monkeypatch.setattr(guard_runner, "load_scanner_engine", lambda backend="auto": (onnx_scanner, "onnx"))
    return onnx_scanner


def test_guard_cli_package_is_strictly_torch_free_at_import_time() -> None:
    guard_dir = REPO_ROOT / "src" / "malpdf" / "guard_cli"
    py_files = sorted(guard_dir.glob("*.py"))
    assert len(py_files) == 4

    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in tree.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name != "torch" and not alias.name.startswith("torch."), py_file
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                assert module != "torch" and not module.startswith("torch."), py_file
                assert module != "malpdf.scanner.engine", py_file

    probe_code = (
        "import importlib.abc, sys\n"
        "class BlockTorch(importlib.abc.MetaPathFinder):\n"
        "    def find_spec(self, fullname, path, target=None):\n"
        "        if fullname == 'torch' or fullname.startswith('torch.'):\n"
        "            raise ImportError('torch_blocked_in_production_test')\n"
        "        return None\n"
        "sys.meta_path.insert(0, BlockTorch())\n"
        "from malpdf.guard_cli.runner import load_scanner_engine\n"
        "scanner, backend = load_scanner_engine('onnx')\n"
        "assert backend == 'onnx' and scanner.weights_loaded is True\n"
        "assert 'torch' not in sys.modules\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe_code],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        env={
            **os.environ,
            "PYTHONPATH": str(REPO_ROOT / "src"),
            "OPENBLAS_NUM_THREADS": "1",
            "OMP_NUM_THREADS": "1",
            "MKL_NUM_THREADS": "1",
        },
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_guard_scan_exit_codes_and_sarif_210_schema(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    reuse_onnx_scanner: Any,
) -> None:
    benign_pdf = tmp_path / "benign.pdf"
    threat_pdf = tmp_path / "threat.pdf"
    locked_pdf = tmp_path / "locked.pdf"
    benign_bytes = load_real_benign_bytes()
    threat_bytes = load_real_threat_bytes()
    locked_bytes = _make_encrypted_pdf_bytes("pass1234")
    benign_pdf.write_bytes(benign_bytes)
    threat_pdf.write_bytes(threat_bytes)
    locked_pdf.write_bytes(locked_bytes)

    sarif_benign = tmp_path / "benign.sarif"
    rc_benign = guard_main(
        ["guard-scan", str(benign_pdf), "--json", "--sarif", str(sarif_benign), "--fail-on-threat", "--backend", "onnx"]
    )
    assert rc_benign == EXIT_OK
    out_benign = json.loads(capsys.readouterr().out)
    assert out_benign["backend"] == "onnx"
    assert out_benign["clean_count"] == 1
    assert out_benign["malicious_count"] == 0
    sarif_benign_doc = json.loads(sarif_benign.read_text(encoding="utf-8"))
    assert sarif_benign_doc["$schema"] == SARIF_SCHEMA_URI
    assert sarif_benign_doc["version"] == SARIF_VERSION
    assert sarif_benign_doc["runs"][0]["results"] == []

    sarif_threat = tmp_path / "threat.sarif"
    rc_threat = guard_main(
        ["guard-scan", str(threat_pdf), "--json", "--sarif", str(sarif_threat), "--fail-on-threat", "--backend", "onnx"]
    )
    assert rc_threat == EXIT_THREAT_DETECTED
    out_threat = json.loads(capsys.readouterr().out)
    assert out_threat["malicious_count"] == 1

    sarif_doc = json.loads(sarif_threat.read_text(encoding="utf-8"))
    assert sarif_doc["$schema"] == SARIF_SCHEMA_URI
    assert sarif_doc["version"] == SARIF_VERSION
    driver = sarif_doc["runs"][0]["tool"]["driver"]
    assert driver["name"] == TOOL_NAME
    assert driver["informationUri"].startswith("https://")
    rule_ids = {rule["id"] for rule in driver["rules"]}
    assert {RULE_MALICIOUS_NEURAL, RULE_PASSWORD_LOCKED, RULE_SCAN_UNAVAILABLE}.issubset(rule_ids)
    assert set(TAXONOMY_RULE_IDS.values()).issubset(rule_ids)

    results = sarif_doc["runs"][0]["results"]
    assert len(results) >= 2
    primary = next(item for item in results if item["ruleId"] == RULE_MALICIOUS_NEURAL)
    assert primary["level"] == "error"
    assert primary["message"]["text"]
    uri = primary["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert "\\" not in uri and uri.endswith("threat.pdf")
    expected_threat_sha = hashlib.sha256(threat_bytes).hexdigest()
    assert primary["partialFingerprints"]["sha256"] == expected_threat_sha
    props = primary["properties"]
    assert isinstance(props["malware_probability"], float) and props["malware_probability"] >= 0.5
    assert props["score_source"]
    assert isinstance(props["conformal"], dict) and "prediction_set" in props["conformal"]
    assert isinstance(props["trigger_objects"], list) and len(props["trigger_objects"]) >= 1
    tax_results = [item for item in results if item["ruleId"].startswith("MALPDF-TAX-")]
    assert len(tax_results) >= 1
    assert all(item["level"] in {"error", "warning", "note"} for item in results)

    sarif_locked = tmp_path / "locked.sarif"
    rc_locked = guard_main(
        ["guard-scan", str(locked_pdf), "--json", "--sarif", str(sarif_locked), "--fail-on-threat", "--backend", "onnx"]
    )
    assert rc_locked == EXIT_UNAVAILABLE_OR_LOCKED
    out_locked = json.loads(capsys.readouterr().out)
    assert out_locked["password_locked_count"] == 1
    sarif_locked_doc = json.loads(sarif_locked.read_text(encoding="utf-8"))
    locked_results = sarif_locked_doc["runs"][0]["results"]
    assert len(locked_results) == 1
    assert locked_results[0]["ruleId"] == RULE_PASSWORD_LOCKED
    assert locked_results[0]["level"] == "warning"
    assert locked_results[0]["partialFingerprints"]["sha256"] == hashlib.sha256(locked_bytes).hexdigest()

    rc_report_only = guard_main(["guard-scan", str(threat_pdf), "--json", "--backend", "onnx"])
    assert rc_report_only == EXIT_OK
    _ = capsys.readouterr()

    rc_missing = guard_main(["guard-scan", str(tmp_path / "does_not_exist.pdf"), "--fail-on-threat"])
    assert rc_missing == EXIT_USAGE_OR_IO_ERROR


def test_guard_scan_recursive_skips_symlinks(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    reuse_onnx_scanner: Any,
) -> None:
    root_dir = tmp_path / "scan_root"
    nested_dir = root_dir / "sub"
    nested_dir.mkdir(parents=True)
    outside_pdf = tmp_path / "outside_threat.pdf"
    outside_pdf.write_bytes(load_real_threat_bytes())
    nested_benign = nested_dir / "nested_benign.pdf"
    nested_benign.write_bytes(load_real_benign_bytes())

    link_path = root_dir / "linked_threat.pdf"
    real_symlink_created = _try_symlink(link_path, outside_pdf)
    if not real_symlink_created:
        link_path.write_bytes(load_real_threat_bytes())
        orig_is_sym = guard_runner._is_symlink_or_reparse
        monkeypatch.setattr(
            guard_runner,
            "_is_symlink_or_reparse",
            lambda p: True if Path(p).name == "linked_threat.pdf" else orig_is_sym(p),
        )

    rc = guard_main(["guard-scan", str(root_dir), "--recursive", "--json", "--fail-on-threat", "--backend", "onnx"])
    assert rc == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["scanned_count"] == 1
    assert payload["clean_count"] == 1
    assert any("linked_threat.pdf" in item for item in payload["skipped_symlinks"])


def test_disarm_enforces_cdr_invariants_and_fail_closed_quarantine(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    reuse_onnx_scanner: Any,
) -> None:
    threat_bytes = load_real_threat_bytes()
    orig_pages = _page_count(threat_bytes)
    orig_text = _extract_all_text(threat_bytes)
    assert orig_pages >= 1 and len(orig_text) > 100

    threat_in = tmp_path / "threat.pdf"
    threat_in.write_bytes(threat_bytes)
    clean_out = tmp_path / "clean_full.pdf"

    rc = guard_main(["disarm", str(threat_in), "-o", str(clean_out), "--mode", "full", "--json", "--backend", "onnx"])
    assert rc == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    assert report["approved"] is True
    assert report["post_scan"]["verdict"] == "BENIGN"
    assert report["post_scan"]["prediction_available"] is True
    assert all(report["checks"].values())
    assert clean_out.is_file()

    clean_bytes = clean_out.read_bytes()
    assert len(clean_bytes) > 0.8 * len(threat_bytes)
    assert _page_count(clean_bytes) == orig_pages
    clean_text = _extract_all_text(clean_bytes)
    assert len(clean_text) > 0
    assert clean_text == orig_text

    minimal_out = tmp_path / "clean_minimal.pdf"
    rc_min = guard_main(
        ["disarm", str(threat_in), "-o", str(minimal_out), "--mode", "minimal_cut", "--json", "--backend", "onnx"]
    )
    assert rc_min == EXIT_OK
    _ = capsys.readouterr()
    min_bytes = minimal_out.read_bytes()
    assert len(min_bytes) > 0.8 * len(threat_bytes)
    assert _page_count(min_bytes) == orig_pages
    assert _extract_all_text(min_bytes) == orig_text

    locked_bytes = _make_encrypted_pdf_bytes("unlock42")
    locked_in = tmp_path / "locked.pdf"
    locked_in.write_bytes(locked_bytes)
    refused_out = tmp_path / "should_not_exist.pdf"
    q_dir = tmp_path / "quarantine"

    rc_locked = guard_main(
        [
            "disarm",
            str(locked_in),
            "-o",
            str(refused_out),
            "--quarantine-dir",
            str(q_dir),
            "--json",
            "--backend",
            "onnx",
        ]
    )
    assert rc_locked == EXIT_UNAVAILABLE_OR_LOCKED
    locked_rep = json.loads(capsys.readouterr().out)
    assert locked_rep["approved"] is False
    assert not refused_out.exists()
    sha_locked = hashlib.sha256(locked_bytes).hexdigest()
    assert (q_dir / f"{sha_locked}.pdf").read_bytes() == locked_bytes
    meta = json.loads((q_dir / f"{sha_locked}.quarantine.json").read_text(encoding="utf-8"))
    assert meta["sha256"] == sha_locked
    assert "password" in meta["reason"].lower()

    unlocked_out = tmp_path / "unlocked_clean.pdf"
    rc_unlocked = guard_main(
        [
            "disarm",
            str(locked_in),
            "-o",
            str(unlocked_out),
            "--password",
            "unlock42",
            "--json",
            "--backend",
            "onnx",
        ]
    )
    assert rc_unlocked == EXIT_OK
    _ = capsys.readouterr()
    assert unlocked_out.is_file()
    assert _page_count(unlocked_out.read_bytes()) == _page_count(load_real_benign_bytes())

    orig_scan = reuse_onnx_scanner.scan_bytes

    def force_residual_malicious(data: bytes, file_name: str = "sample.pdf", explain: bool = True, **kw: Any) -> Any:
        res = orig_scan(data, file_name=file_name, explain=explain, **kw)
        if str(file_name).startswith("sanitized_"):
            res.verdict = "MALICIOUS"
            res.malware_probability = 0.96
        return res

    monkeypatch.setattr(reuse_onnx_scanner, "scan_bytes", force_residual_malicious)
    refused_post = tmp_path / "refused_post_scan.pdf"
    q_dir_post = tmp_path / "quarantine_post"
    rc_post = guard_main(
        [
            "disarm",
            str(threat_in),
            "-o",
            str(refused_post),
            "--quarantine-dir",
            str(q_dir_post),
            "--json",
            "--backend",
            "onnx",
        ]
    )
    assert rc_post == EXIT_UNAVAILABLE_OR_LOCKED
    post_rep = json.loads(capsys.readouterr().out)
    assert post_rep["approved"] is False
    assert "post_scan_benign" in post_rep["failed_checks"]
    assert not refused_post.exists()
    assert (q_dir_post / f"{hashlib.sha256(threat_bytes).hexdigest()}.quarantine.json").is_file()


def test_gateway_eml_disarms_real_threat_attachment(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    reuse_onnx_scanner: Any,
) -> None:
    threat_bytes = load_real_threat_bytes()
    orig_pages = _page_count(threat_bytes)
    orig_text = _extract_all_text(threat_bytes)

    eml_in = tmp_path / "inbound.eml"
    eml_in.write_bytes(_build_eml_with_pdf(threat_bytes, "invoice_payload.pdf"))
    eml_out = tmp_path / "sanitized.eml"
    q_dir = tmp_path / "eml_quarantine"

    rc = guard_main(
        [
            "gateway-eml",
            str(eml_in),
            "-o",
            str(eml_out),
            "--quarantine-dir",
            str(q_dir),
            "--json",
            "--backend",
            "onnx",
        ]
    )
    assert rc == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["backend"] == "onnx"
    assert payload["report"]["action_taken"] == "DISARMED_AND_QUARANTINED"
    assert payload["report"]["malicious_attachments"] == 1
    assert eml_out.is_file()
    assert len(list(q_dir.glob("*.pdf"))) == 1

    parsed = email.message_from_bytes(eml_out.read_bytes())
    assert parsed["X-MalPDF-Inspection"] == "THREATS_DETECTED_AND_DISARMED"
    pdf_part = next(p for p in parsed.walk() if (p.get_filename() or "").endswith(".pdf"))
    cleaned_pdf = pdf_part.get_payload(decode=True)
    assert cleaned_pdf is not None
    assert len(cleaned_pdf) > 0.8 * len(threat_bytes)
    assert _page_count(cleaned_pdf) == orig_pages
    assert _extract_all_text(cleaned_pdf) == orig_text


def test_watch_dir_once_routes_benign_malicious_locked_eml_and_skips_symlinks(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    reuse_onnx_scanner: Any,
) -> None:
    inbox = tmp_path / "inbox"
    clean_out = tmp_path / "clean_out"
    quarantine_out = tmp_path / "quarantine_out"
    audit_log = tmp_path / "audit" / "events.jsonl"
    inbox.mkdir()

    benign_bytes = load_real_benign_bytes()
    threat_bytes = load_real_threat_bytes()
    locked_bytes = _make_encrypted_pdf_bytes("watchlock99")
    eml_bytes = _build_eml_with_pdf(threat_bytes, "attached_threat.pdf")

    (inbox / "benign_doc.pdf").write_bytes(benign_bytes)
    (inbox / "threat_doc.pdf").write_bytes(threat_bytes)
    (inbox / "locked_doc.pdf").write_bytes(locked_bytes)
    (inbox / "inbound_mail.eml").write_bytes(eml_bytes)

    outside_target = tmp_path / "outside_secret.pdf"
    outside_target.write_bytes(benign_bytes)
    sym_entry = inbox / "symlink_doc.pdf"
    real_symlink_created = _try_symlink(sym_entry, outside_target)
    if not real_symlink_created:
        sym_entry.write_bytes(benign_bytes)
        orig_is_sym = guard_runner._is_symlink_or_reparse
        monkeypatch.setattr(
            guard_runner,
            "_is_symlink_or_reparse",
            lambda p: True if Path(p).name == "symlink_doc.pdf" else orig_is_sym(p),
        )

    rc = guard_main(
        [
            "watch-dir",
            "--inbox",
            str(inbox),
            "--clean-out",
            str(clean_out),
            "--quarantine-out",
            str(quarantine_out),
            "--audit-log",
            str(audit_log),
            "--once",
            "--json",
            "--backend",
            "onnx",
        ]
    )
    assert rc == EXIT_OK
    summary = json.loads(capsys.readouterr().out)
    assert summary["cycles"] == 1
    assert summary["processed_count"] == 5

    # Benign PDF copied intact to clean_out and removed from inbox
    assert (clean_out / "benign_doc.pdf").read_bytes() == benign_bytes
    assert not (inbox / "benign_doc.pdf").exists()

    # Malicious PDF disarmed to clean_out + original isolated in quarantine_out
    disarmed_threat = (clean_out / "threat_doc.pdf").read_bytes()
    assert len(disarmed_threat) > 0.8 * len(threat_bytes)
    assert _page_count(disarmed_threat) == _page_count(threat_bytes)
    assert _extract_all_text(disarmed_threat) == _extract_all_text(threat_bytes)
    assert reuse_onnx_scanner.scan_bytes(disarmed_threat, explain=False).verdict == "BENIGN"
    assert (quarantine_out / "threat_doc.pdf").read_bytes() == threat_bytes
    assert not (inbox / "threat_doc.pdf").exists()

    # Password-locked PDF quarantined with .quarantine.txt notice, never written to clean_out
    assert not (clean_out / "locked_doc.pdf").exists()
    assert (quarantine_out / "locked_doc.pdf").read_bytes() == locked_bytes
    notice_file = quarantine_out / "locked_doc.pdf.quarantine.txt"
    assert notice_file.is_file()
    assert hashlib.sha256(locked_bytes).hexdigest() in notice_file.read_text(encoding="utf-8")
    assert not (inbox / "locked_doc.pdf").exists()

    # EML sanitized to clean_out
    sanitized_eml = clean_out / "inbound_mail.eml"
    assert sanitized_eml.is_file()
    assert (
        email.message_from_bytes(sanitized_eml.read_bytes())["X-MalPDF-Inspection"] == "THREATS_DETECTED_AND_DISARMED"
    )
    assert not (inbox / "inbound_mail.eml").exists()

    # Symlink skipped without touching or deleting it
    assert not (clean_out / "symlink_doc.pdf").exists()
    assert not (quarantine_out / "symlink_doc.pdf").exists()
    assert sym_entry.exists() or sym_entry.is_symlink()

    # Audit JSONL contains one valid record per handled event
    lines = [json.loads(line) for line in audit_log.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(lines) == 5
    events_by_file = {item["file_name"]: item for item in lines}
    assert events_by_file["benign_doc.pdf"]["event"] == "FILE_PASSED_CLEAN"
    assert events_by_file["threat_doc.pdf"]["event"] == "FILE_DISARMED_AND_QUARANTINED"
    assert events_by_file["locked_doc.pdf"]["event"] == "FILE_QUARANTINED"
    assert events_by_file["inbound_mail.eml"]["event"] == "EML_PROCESSED"
    assert events_by_file["symlink_doc.pdf"]["event"] == "SYMLINK_SKIPPED"


def test_watch_dir_rejects_overlapping_and_nested_directories(tmp_path: Path) -> None:
    base = tmp_path / "watch"
    inbox = base / "inbox"
    clean = base / "clean"
    quar = base / "quarantine"

    for args in (
        (inbox, inbox, quar),
        (inbox, inbox / "clean_nested", quar),
        (inbox, clean, clean / "quar_nested"),
        (quar / "inbox_nested", clean, quar),
    ):
        with pytest.raises(ValueError, match="overlapping_watch_directories"):
            validate_watch_directories(*args)

        rc = guard_main(
            [
                "watch-dir",
                "--inbox",
                str(args[0]),
                "--clean-out",
                str(args[1]),
                "--quarantine-out",
                str(args[2]),
                "--once",
            ]
        )
        assert rc == EXIT_USAGE_OR_IO_ERROR

    with pytest.raises(ValueError, match="audit_log_cannot_reside_inside_inbox"):
        validate_watch_directories(inbox, clean, quar, audit_log=inbox / "events.jsonl")


def test_unified_malpdf_cli_preserves_legacy_subcommands_and_exposes_guard_commands(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    reuse_onnx_scanner: Any,
) -> None:
    parser = build_main_cli_parser()
    subparsers_action = next(action for action in parser._actions if action.dest == "command")
    registered = set(subparsers_action.choices.keys())
    assert {"inspect", "scan", "extract", "export", "code-inspect", "dynamic"}.issubset(registered)
    assert {"guard-scan", "disarm", "gateway-eml", "watch-dir"}.issubset(registered)

    assert main_cli(["--seed", "7"]) == 0
    assert capsys.readouterr().out == "malpdf ready (seed=7)\n"

    benign_pdf = tmp_path / "cli_benign.pdf"
    benign_pdf.write_bytes(load_real_benign_bytes())
    assert main_cli(["guard-scan", str(benign_pdf), "--json", "--fail-on-threat", "--backend", "onnx"]) == EXIT_OK
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["clean_count"] == 1

    proc = subprocess.run(
        [sys.executable, "-m", "malpdf.guard_cli", "--version"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        env={
            **os.environ,
            "PYTHONPATH": str(REPO_ROOT / "src"),
            "OPENBLAS_NUM_THREADS": "1",
            "OMP_NUM_THREADS": "1",
            "MKL_NUM_THREADS": "1",
        },
        check=False,
    )
    assert proc.returncode == 0
    assert "malpdf-guard" in proc.stdout


def test_enterprise_cicd_and_docker_templates_are_valid_yaml() -> None:
    ci_dir = REPO_ROOT / "integrations" / "ci_cd"
    gh_workflow = yaml.safe_load((ci_dir / "github-actions-sarif.yml").read_text(encoding="utf-8"))
    assert "jobs" in gh_workflow
    gh_steps = gh_workflow["jobs"]["malpdf-sarif-scan"]["steps"]
    assert any(step.get("uses") == "github/codeql-action/upload-sarif@v3" for step in gh_steps)
    assert any("guard-scan" in str(step.get("run", "")) and "--sarif" in str(step.get("run", "")) for step in gh_steps)

    gl_ci = yaml.safe_load((ci_dir / "gitlab-ci.yml").read_text(encoding="utf-8"))
    assert "malpdf_guard_scan" in gl_ci
    assert gl_ci["malpdf_guard_scan"]["artifacts"]["reports"]["sast"] == "malpdf.sarif"

    compose = yaml.safe_load((ci_dir / "docker-compose.enterprise.yml").read_text(encoding="utf-8"))
    services = compose["services"]
    assert {"malpdf-api", "malpdf-smtp-relay", "malpdf-icap", "malpdf-folder-guard"} == set(services.keys())
    assert "malpdf.daemons.smtp_relay" in services["malpdf-smtp-relay"]["command"]
    assert "malpdf.daemons.icap_server" in services["malpdf-icap"]["command"]
    assert "watch-dir" in services["malpdf-folder-guard"]["command"]
    assert (ci_dir / "README.md").is_file()
