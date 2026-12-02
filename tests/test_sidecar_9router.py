from __future__ import annotations

import io
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import sys

from fastapi.testclient import TestClient
import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
PROD_DIR = REPO_ROOT / "production"
DEPLOY_DIR = REPO_ROOT / "scripts" / "deploy"
if str(PROD_DIR) not in sys.path:
    sys.path.insert(0, str(PROD_DIR))
if str(DEPLOY_DIR) not in sys.path:
    sys.path.insert(0, str(DEPLOY_DIR))

import deploy_9router_hf_space as deploy_9router

from malpdf.cdr.fixtures import load_real_benign_bytes
from malpdf.web import cloud_chat
from malpdf.web.cloud_chat import CloudProviderConfig, register_sidecar_provider
import sidecar_9router


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_sidecar_disabled_by_default(monkeypatch) -> None:
    monkeypatch.delenv("MALPDF_ENABLE_9ROUTER_SIDECAR", raising=False)
    health = sidecar_9router.get_sidecar_health()
    assert health["enabled"] is False
    assert health["ready"] is False
    assert health["state"] == "disabled"


def test_download_verified_bytes_rejects_wrong_digests(monkeypatch) -> None:
    class FakeOpener:
        def open(self, request, timeout):
            return io.BytesIO(b"trusted-payload")

    monkeypatch.setattr(sidecar_9router, "build_opener", lambda *_: FakeOpener())

    with pytest.raises(ValueError, match="artifact_sha256_mismatch"):
        sidecar_9router.download_verified_bytes("https://example.com/file.tgz", expected_sha256="0" * 64)

    with pytest.raises(ValueError, match="artifact_sha512_mismatch"):
        sidecar_9router.download_verified_bytes("https://example.com/file.tgz", expected_sha512_b64="AAAA")


def test_supervisor_filters_sensitive_parent_env_from_child(tmp_path: Path) -> None:
    env_dump_file = tmp_path / "child_env.json"
    mock_child = tmp_path / "env_probe_child.mjs"
    mock_child.write_text(
        f"""
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import {{ DatabaseSync }} from 'node:sqlite';

fs.writeFileSync({json.dumps(str(env_dump_file))}, JSON.stringify(process.env));
const dataDir = process.env.DATA_DIR;
fs.mkdirSync(path.join(dataDir, 'db'), {{ recursive: true }});
const db = new DatabaseSync(path.join(dataDir, 'db', 'data.sqlite'));
db.exec(`
  CREATE TABLE IF NOT EXISTS settings (id INTEGER PRIMARY KEY, data TEXT);
  CREATE TABLE IF NOT EXISTS apiKeys (id TEXT PRIMARY KEY, key TEXT, name TEXT, machineId TEXT, isActive INTEGER, createdAt TEXT, accessRestricted INTEGER, accessAllow TEXT);
  CREATE TABLE IF NOT EXISTS combos (id TEXT PRIMARY KEY, name TEXT, kind TEXT, models TEXT, createdAt TEXT, updatedAt TEXT);
`);
const srv = http.createServer((req, res) => {{
  res.writeHead(200, {{'Content-Type': 'application/json'}});
  res.end(JSON.stringify({{requireLogin: true}}));
}});
process.on('SIGTERM', () => srv.close(() => process.exit(0)));
srv.listen(Number(process.env.PORT), '127.0.0.1');
""",
        encoding="utf-8",
    )
    pub_p, int_p = _free_port(), _free_port()
    sup_uri = (PROD_DIR / "9router_space" / "hf_supervisor.mjs").resolve().as_uri()
    js = f"""
const mod = await import({json.dumps(sup_uri)});
const sup = mod.createSupervisor({{
  dataDir: {json.dumps(str(tmp_path / "data"))},
  publicHost: '127.0.0.1',
  publicPort: {pub_p},
  internalPort: {int_p},
  serverArgs: [{json.dumps(str(mock_child))}],
  serverCwd: {json.dumps(str(tmp_path))},
  bootstrapApiKey: '9r_secret_bootstrap_test',
}});
await sup.start();
await sup.stop('SIGTERM');
"""
    env = {
        "PATH": subprocess.os.environ.get("PATH", ""),
        "SYSTEMROOT": subprocess.os.environ.get("SYSTEMROOT", ""),
        "HF_SYNC_TOKEN": "hf_sensitive_sync_token_must_not_leak",
        "STATE_ENCRYPTION_KEY": "state_enc_secret_must_not_leak",
        "VILAO_API_KEY": "vilao_secret_must_not_leak",
        "BOOTSTRAP_API_KEY": "9r_secret_bootstrap_test",
        "INITIAL_PASSWORD": "allowed_admin_password",
    }
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", js], env=env, capture_output=True, text=True, timeout=20
    )
    assert proc.returncode == 0, proc.stderr
    child_env = json.loads(env_dump_file.read_text(encoding="utf-8"))
    assert "HF_SYNC_TOKEN" not in child_env
    assert "STATE_ENCRYPTION_KEY" not in child_env
    assert "VILAO_API_KEY" not in child_env
    assert "BOOTSTRAP_API_KEY" not in child_env
    assert child_env.get("INITIAL_PASSWORD") == "allowed_admin_password"
    assert child_env.get("HOSTNAME") == "127.0.0.1"


def test_sidecar_routing_switch_falls_back_to_vilao_until_ready_and_bypasses_proxy(monkeypatch) -> None:
    for key in (
        "CLOUD_AI_API_KEY",
        "CLOUD_AI_URL",
        "CLOUD_AI_MODEL",
        "CLOUD_AI_ALLOW_LOOPBACK",
        "MALPDF_PUBLIC_ORIGIN",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("VILAO_API_KEY", "vilao-test-fallback-key")
    monkeypatch.setenv("MALPDF_ROUTE_CLOUD_AI_TO_9ROUTER", "1")

    import production.web_service as ws

    observed_handlers: list[list[str]] = []
    observed_urls: list[str] = []

    class RecordingTransport:
        def open(self, request, timeout):
            observed_urls.append(request.full_url)
            return io.BytesIO(
                json.dumps({"choices": [{"finish_reason": "stop", "message": {"content": "Trả lời hợp lệ."}}]}).encode(
                    "utf-8"
                )
            )

    def fake_build_opener(*handlers):
        observed_handlers.append([type(h).__name__ for h in handlers])
        return RecordingTransport()

    monkeypatch.setattr(cloud_chat, "build_opener", fake_build_opener)

    try:
        register_sidecar_provider(lambda: None)
        client = TestClient(ws.app, base_url="https://testserver")
        health = client.get("/api/health")
        assert health.status_code == 200
        assert "router_sidecar" in health.json()

        scan_resp = client.post(
            "/api/scan", files={"file": ("benign.pdf", load_real_benign_bytes(), "application/pdf")}
        )
        scan_id = scan_resp.json()["scan_id"]

        cold_resp = client.post("/api/ai/chat", json={"scan_id": scan_id, "question": "Tóm tắt", "mode": "cloud"})
        assert cold_resp.status_code == 200
        assert cold_resp.json()["model"] == cloud_chat.CLOUD_MODEL
        assert observed_urls[-1] == "https://api.vilao.ai/v1/chat/completions"
        assert "ProxyHandler" not in observed_handlers[-1]

        register_sidecar_provider(
            lambda: CloudProviderConfig(
                api_key="9r_loopback_key",
                endpoint_url="http://127.0.0.1:20128/v1/chat/completions",
                model="malpdf-default",
                bypass_proxy=True,
            )
        )
        warm_resp = client.post("/api/ai/chat", json={"scan_id": scan_id, "question": "Tóm tắt", "mode": "cloud"})
        assert warm_resp.status_code == 200
        assert warm_resp.json()["model"] == "malpdf-default"
        assert observed_urls[-1] == "http://127.0.0.1:20128/v1/chat/completions"
        assert "ProxyHandler" in observed_handlers[-1]
    finally:
        register_sidecar_provider(None)


def test_bootstrap_secrets_defaults_legacy_upgrade_custom_and_migration(tmp_path: Path, monkeypatch) -> None:
    priv_dir = tmp_path / "priv"
    cache_path = priv_dir / "9router_space_bootstrap.json"
    legacy_path = tmp_path / "legacy_bootstrap.json"
    monkeypatch.setattr(deploy_9router, "SECRETS_CACHE_PATH", cache_path)
    monkeypatch.setattr(deploy_9router, "LEGACY_SECRETS_CACHE_PATH", legacy_path)

    legacy_payload = {
        "INITIAL_PASSWORD": "pw_legacy_keep",
        "JWT_SECRET": "jwt_legacy_keep",
        "API_KEY_SECRET": "api_legacy_keep",
        "MACHINE_ID_SALT": "salt_legacy_keep",
        "STATE_ENCRYPTION_KEY": "enc_legacy_keep",
        "BOOTSTRAP_API_KEY": "9r_legacy_keep",
        "BOOTSTRAP_COMBO_NAME": "malpdf-default",
        "BOOTSTRAP_COMBO_MODELS": deploy_9router.LEGACY_COMBO_MODELS,
    }
    legacy_path.write_text(json.dumps(legacy_payload), encoding="utf-8")

    migrated = deploy_9router._load_or_create_bootstrap_secrets()
    assert not legacy_path.exists()
    assert cache_path.is_file()
    assert migrated["STATE_ENCRYPTION_KEY"] == "enc_legacy_keep"
    assert migrated["BOOTSTRAP_API_KEY"] == "9r_legacy_keep"
    assert migrated["BOOTSTRAP_COMBO_MODELS"] == deploy_9router.DEFAULT_COMBO_MODELS

    custom_models = "cx/gpt-5.6-luna,qd/auto"
    migrated["BOOTSTRAP_COMBO_MODELS"] = custom_models
    deploy_9router._save_bootstrap_secrets(migrated)
    reloaded = deploy_9router._load_or_create_bootstrap_secrets()
    assert reloaded["BOOTSTRAP_COMBO_MODELS"] == custom_models


@pytest.mark.skipif(os.name != "nt", reason="Windows NTFS ACL verification test")
def test_windows_strict_private_acl_rejects_extra_sid_and_strips_it(tmp_path: Path, monkeypatch) -> None:
    target_dir = deploy_9router._ensure_strict_private_dir(tmp_path / "priv_acl")
    deploy_9router._verify_strict_private_path(target_dir, is_dir=True)

    grant_everyone_ps = r"""
$ErrorActionPreference = 'Stop'
$info = [System.IO.DirectoryInfo]::new($env:MALPDF_ACL_PATH)
$sec = $info.GetAccessControl([System.Security.AccessControl.AccessControlSections]::Access)
$inh = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
$rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
    [System.Security.Principal.SecurityIdentifier]::new('S-1-1-0'),
    [System.Security.AccessControl.FileSystemRights]::ReadAndExecute,
    $inh,
    [System.Security.AccessControl.PropagationFlags]::None,
    [System.Security.AccessControl.AccessControlType]::Allow
)
$sec.AddAccessRule($rule)
$info.SetAccessControl($sec)
"""
    env = {
        "PATH": os.environ.get("PATH", ""),
        "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
        "PATHEXT": os.environ.get("PATHEXT", ""),
        "MALPDF_ACL_PATH": str(target_dir),
    }
    subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", grant_everyone_ps],
        env=env,
        check=True,
        capture_output=True,
    )
    with pytest.raises(RuntimeError, match="private_path_acl_verification_failed"):
        deploy_9router._verify_strict_private_path(target_dir, is_dir=True)

    deploy_9router._ensure_strict_private_dir(target_dir)
    deploy_9router._verify_strict_private_path(target_dir, is_dir=True)

    cache_file = target_dir / "cache.json"
    cache_file.write_text(json.dumps({"STATE_ENCRYPTION_KEY": "k"}), encoding="utf-8")
    grant_file_ps = r"""
$ErrorActionPreference = 'Stop'
$info = [System.IO.FileInfo]::new($env:MALPDF_ACL_PATH)
$sec = $info.GetAccessControl([System.Security.AccessControl.AccessControlSections]::Access)
$rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
    [System.Security.Principal.SecurityIdentifier]::new('S-1-1-0'),
    [System.Security.AccessControl.FileSystemRights]::Read,
    [System.Security.AccessControl.AccessControlType]::Allow
)
$sec.AddAccessRule($rule)
$info.SetAccessControl($sec)
"""
    subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", grant_file_ps],
        env={**env, "MALPDF_ACL_PATH": str(cache_file)},
        check=True,
        capture_output=True,
    )
    monkeypatch.setattr(deploy_9router, "SECRETS_CACHE_PATH", cache_file)
    with pytest.raises(RuntimeError, match="private_path_acl_verification_failed"):
        deploy_9router._load_or_create_bootstrap_secrets()


def test_import_connections_preserves_flat_11_row_backup_inventory(tmp_path: Path) -> None:
    db_path = tmp_path / "data.sqlite"
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE providerConnections ("
        "id TEXT PRIMARY KEY, provider TEXT, authType TEXT, name TEXT, email TEXT, "
        "priority INTEGER, isActive INTEGER, data TEXT, createdAt TEXT, updatedAt TEXT)"
    )
    conn.close()

    rows = []
    for idx in range(4):
        rows.append(
            {
                "id": f"cx-active-{idx}",
                "provider": "codex",
                "authType": "oauth",
                "name": f"acct-active-{idx}",
                "email": f"active{idx}@example.test",
                "priority": idx + 5,
                "isActive": True,
                "accessToken": f"tok-{idx}",
                "refreshToken": f"ref-{idx}",
                "idToken": f"idt-{idx}",
                "providerSpecificData": {"chatgptPlanType": "team" if idx == 3 else "plus"},
                "modelLock_gpt-5.6-terra": None,
                "createdAt": "2026-11-28T00:00:00Z",
                "updatedAt": "2026-11-28T00:00:00Z",
            }
        )
    for idx in range(4):
        rows.append(
            {
                "id": f"cx-free-{idx}",
                "provider": "codex",
                "authType": "oauth",
                "priority": idx + 1,
                "isActive": False,
                "accessToken": f"ftok-{idx}",
                "refreshToken": f"fref-{idx}",
                "providerSpecificData": {"chatgptPlanType": "free"},
                "errorCode": 429,
            }
        )
    for idx in range(2):
        rows.append(
            {"id": f"compat-{idx}", "provider": "openai-compatible-chat-x", "authType": "apikey", "isActive": False}
        )
    rows.append({"id": "qoder-0", "provider": "qoder", "authType": "oauth", "isActive": False})

    json_path = tmp_path / "backup.json"
    json_path.write_text(json.dumps({"providerConnections": rows, "combos": []}), encoding="utf-8")

    imported = deploy_9router._import_connections_into_sqlite(db_path, json_path)
    assert len(imported) == 11
    assert sum(1 for _, _, active in imported if active == 1) == 4
    assert sum(1 for _, _, active in imported if active == 0) == 7

    ro = sqlite3.connect(db_path)
    stored_active = ro.execute("SELECT COUNT(*) FROM providerConnections WHERE isActive = 1").fetchone()[0]
    first_data = json.loads(ro.execute("SELECT data FROM providerConnections WHERE id = 'cx-active-0'").fetchone()[0])
    ro.close()
    assert stored_active == 4
    assert first_data["accessToken"] == "tok-0"
    assert first_data["providerSpecificData"]["chatgptPlanType"] == "plus"


def test_stage_local_onboarding_invalidates_prior_approval_and_blocks_locked_cleanup(
    tmp_path: Path, monkeypatch
) -> None:
    priv = tmp_path / "priv"
    cache_path = priv / "bootstrap.json"
    staging_root = priv / "staging"
    lock_path = priv / "deploy.lock"
    monkeypatch.setattr(deploy_9router, "PRIVATE_LOCAL_DIR", priv)
    monkeypatch.setattr(deploy_9router, "SECRETS_CACHE_PATH", cache_path)
    monkeypatch.setattr(deploy_9router, "LOCAL_ADMIN_ROOT", staging_root)
    monkeypatch.setattr(deploy_9router, "DEPLOY_LOCK_PATH", lock_path)
    monkeypatch.setattr(deploy_9router, "_CLEANUP_RETRIES", 2)
    monkeypatch.setattr(deploy_9router, "_CLEANUP_DELAY_SEC", 0.05)

    secrets_doc = deploy_9router._load_or_create_bootstrap_secrets()
    secrets_doc["APPROVED_STATE_COMMIT"] = "a" * 40
    deploy_9router._save_bootstrap_secrets(secrets_doc)

    backup_json = tmp_path / "backup.json"
    backup_json.write_text(
        json.dumps({"providerConnections": [{"id": "c1", "provider": "codex", "isActive": True}]}),
        encoding="utf-8",
    )

    locked_handle = None

    class FakeProc:
        def __init__(self) -> None:
            self.pid = 999999
            self.returncode = None

        def poll(self):
            return self.returncode

        def terminate(self) -> None:
            self.returncode = 0

        def kill(self) -> None:
            self.returncode = 0

        def wait(self, timeout=None) -> int:
            self.returncode = 0
            return 0

    orig_popen = subprocess.Popen

    def fake_popen(cmd, *args, **kwargs):
        nonlocal locked_handle
        if not (isinstance(cmd, (list, tuple)) and cmd and str(cmd[-1]).endswith("hf_supervisor.mjs")):
            return orig_popen(cmd, *args, **kwargs)
        env = kwargs.get("env") or {}
        data_dir = Path(env["DATA_DIR"])
        db_dir = data_dir / "db"
        db_dir.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(db_dir / "data.sqlite")
        conn.execute("CREATE TABLE settings (id INTEGER PRIMARY KEY, data TEXT)")
        conn.execute(
            "CREATE TABLE providerConnections ("
            "id TEXT PRIMARY KEY, provider TEXT, authType TEXT, name TEXT, email TEXT, "
            "priority INTEGER, isActive INTEGER, data TEXT, createdAt TEXT, updatedAt TEXT)"
        )
        conn.execute(
            "CREATE TABLE combos (id TEXT PRIMARY KEY, name TEXT, kind TEXT, models TEXT, createdAt TEXT, updatedAt TEXT)"
        )
        conn.execute(
            "INSERT INTO combos VALUES('cb1', ?, NULL, ?, 'now', 'now')",
            (
                deploy_9router.DEFAULT_COMBO_NAME,
                json.dumps(deploy_9router._parse_combo_models_list(deploy_9router.DEFAULT_COMBO_MODELS)),
            ),
        )
        conn.commit()
        conn.close()
        lock_file = data_dir / "locked_evidence.txt"
        lock_file.write_text("locked", encoding="utf-8")
        locked_handle = lock_file.open("r+", encoding="utf-8")
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(locked_handle.fileno(), msvcrt.LK_NBLCK, 1)
        return FakeProc()

    def fake_hf_request(method, path_or_url, token=None, **kwargs):
        if "/api/health" in path_or_url:
            return 200, json.dumps({"status": "healthy", "router_sidecar": {"enabled": False}}).encode("utf-8")
        if "/_supervisor/status" in path_or_url:
            return 200, json.dumps({"ok": True}).encode("utf-8")
        if "/v1/chat/completions" in path_or_url:
            return 429, b'{"error":"rate_limited"}'
        if "/_supervisor/stop" in path_or_url:
            return 200, b'{"ok":true}'
        return 404, b""

    monkeypatch.setattr(deploy_9router, "_resolve_hf_token", lambda: "hf_tok")
    monkeypatch.setattr(deploy_9router, "_ensure_private_dataset", lambda _tok: {"private": True, "siblings": []})
    monkeypatch.setattr(deploy_9router, "_hf_request", fake_hf_request)
    monkeypatch.setattr(deploy_9router, "_port_closed", lambda _port, timeout_sec=5.0: True)
    monkeypatch.setattr(sidecar_9router, "ensure_node_binary", lambda _d: "node")
    monkeypatch.setattr(sidecar_9router, "ensure_router_package", lambda _d: tmp_path)
    monkeypatch.setattr(deploy_9router.subprocess, "Popen", fake_popen)

    try:
        if os.name == "nt":
            with pytest.raises(RuntimeError, match="local_staging_failed_and_cleanup_failed"):
                deploy_9router.stage_local_onboarding(import_db=backup_json)
        else:
            with pytest.raises(RuntimeError, match="local_combo_completion_failed:HTTP_429"):
                deploy_9router.stage_local_onboarding(import_db=backup_json)

        refreshed = deploy_9router._load_or_create_bootstrap_secrets()
        assert refreshed.get("APPROVED_STATE_COMMIT", "") == ""
        with pytest.raises(RuntimeError, match="missing_approved_state_commit"):
            deploy_9router.deploy_secrets_and_configure_sidecar()
    finally:
        if locked_handle is not None:
            if os.name == "nt":
                import msvcrt

                try:
                    locked_handle.seek(0)
                    msvcrt.locking(locked_handle.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
            locked_handle.close()
        shutil.rmtree(staging_root / "data", ignore_errors=True)


def test_deploy_secrets_blocks_hosted_restored_commit_mismatch(tmp_path: Path, monkeypatch) -> None:
    priv = tmp_path / "priv"
    monkeypatch.setattr(deploy_9router, "PRIVATE_LOCAL_DIR", priv)
    monkeypatch.setattr(deploy_9router, "SECRETS_CACHE_PATH", priv / "bootstrap.json")
    monkeypatch.setattr(deploy_9router, "DEPLOY_LOCK_PATH", priv / "deploy.lock")

    secrets_doc = deploy_9router._load_or_create_bootstrap_secrets()
    approved_sha = "a" * 40
    secrets_doc["APPROVED_STATE_COMMIT"] = approved_sha
    deploy_9router._save_bootstrap_secrets(secrets_doc)

    pushed: list[tuple[str, str]] = []
    monkeypatch.setattr(deploy_9router, "_resolve_hf_token", lambda: "hf_tok")
    monkeypatch.setattr(
        deploy_9router,
        "_approved_remote_state_commit",
        lambda *_a, **_kw: (approved_sha, {"active_connections": 4}),
    )
    monkeypatch.setattr(deploy_9router, "_set_space_secret", lambda _t, k, v: pushed.append((k, v)))
    monkeypatch.setattr(deploy_9router, "_wait_for_space_running", lambda _t: {"stage": "RUNNING"})
    monkeypatch.setattr(
        deploy_9router,
        "_hf_request",
        lambda *_a, **_kw: (
            200,
            json.dumps(
                {
                    "status": "healthy",
                    "router_sidecar": {
                        "enabled": True,
                        "routing_enabled": False,
                        "state": "ready",
                        "ready": True,
                        "probe_ok": True,
                        "in_sync": True,
                        "restored_commit": "b" * 40,
                    },
                }
            ).encode("utf-8"),
        ),
    )

    with pytest.raises(RuntimeError, match="hosted_restored_commit_mismatch"):
        deploy_9router.deploy_secrets_and_configure_sidecar()
    assert dict(pushed).get("MALPDF_ROUTE_CLOUD_AI_TO_9ROUTER") == "0"
    assert "APPROVED_STATE_COMMIT" not in dict(pushed)


def test_cutover_routing_rolls_back_when_restart_fails_after_flag_write(tmp_path: Path, monkeypatch) -> None:
    priv = tmp_path / "priv"
    monkeypatch.setattr(deploy_9router, "PRIVATE_LOCAL_DIR", priv)
    monkeypatch.setattr(deploy_9router, "SECRETS_CACHE_PATH", priv / "bootstrap.json")
    monkeypatch.setattr(deploy_9router, "DEPLOY_LOCK_PATH", priv / "deploy.lock")

    secrets_doc = deploy_9router._load_or_create_bootstrap_secrets()
    approved_sha = "c" * 40
    secrets_doc["APPROVED_STATE_COMMIT"] = approved_sha
    deploy_9router._save_bootstrap_secrets(secrets_doc)

    secret_writes: list[tuple[str, str]] = []
    runtime_calls = 0

    def fake_wait_running(_tok: str):
        nonlocal runtime_calls
        runtime_calls += 1
        if runtime_calls == 1:
            raise RuntimeError("space_runtime_failed:BUILD_ERROR")
        return {"stage": "RUNNING"}

    health_phase = 0

    def fake_hf_request(method, url, token=None, **kwargs):
        nonlocal health_phase
        health_phase += 1
        routing_enabled = False
        return (
            200,
            json.dumps(
                {
                    "status": "healthy",
                    "router_sidecar": {
                        "enabled": True,
                        "routing_enabled": routing_enabled,
                        "state": "ready",
                        "ready": True,
                        "probe_ok": True,
                        "in_sync": True,
                        "restored_commit": approved_sha,
                    },
                }
            ).encode("utf-8"),
        )

    monkeypatch.setattr(deploy_9router, "_resolve_hf_token", lambda: "hf_tok")
    monkeypatch.setattr(deploy_9router, "_set_space_secret", lambda _t, k, v: secret_writes.append((k, v)))
    monkeypatch.setattr(deploy_9router, "_wait_for_space_running", fake_wait_running)
    monkeypatch.setattr(deploy_9router, "_hf_request", fake_hf_request)

    with pytest.raises(RuntimeError, match="cutover_failed_rolled_back:space_runtime_failed:BUILD_ERROR"):
        deploy_9router.cutover_routing(enable=True)
    assert secret_writes == [
        ("MALPDF_ROUTE_CLOUD_AI_TO_9ROUTER", "1"),
        ("MALPDF_ROUTE_CLOUD_AI_TO_9ROUTER", "0"),
    ]
    assert runtime_calls == 2


def test_sidecar_health_reports_and_clears_restored_commit(monkeypatch) -> None:
    rt = sidecar_9router._SidecarRuntime()
    monkeypatch.setenv("MALPDF_ENABLE_9ROUTER_SIDECAR", "1")
    rt._restore_state = "restored"
    rt._restored_commit = "d" * 40
    health = rt.get_health()
    assert health["restore_state"] == "restored"
    assert health["restored_commit"] == "d" * 40
    rt.stop()
    assert rt.get_health()["restored_commit"] is None
    monkeypatch.delenv("MALPDF_ENABLE_9ROUTER_SIDECAR", raising=False)
    assert rt.get_health()["restored_commit"] is None


def test_approved_legacy_combo_survives_bootstrap_cache_reload(tmp_path: Path, monkeypatch) -> None:
    priv_dir = tmp_path / "priv_approved"
    cache_path = priv_dir / "bootstrap.json"
    monkeypatch.setattr(deploy_9router, "SECRETS_CACHE_PATH", cache_path)
    monkeypatch.setattr(deploy_9router, "LEGACY_SECRETS_CACHE_PATH", tmp_path / "none.json")

    doc = deploy_9router._load_or_create_bootstrap_secrets()
    doc["BOOTSTRAP_COMBO_MODELS"] = deploy_9router.LEGACY_COMBO_MODELS
    doc["APPROVED_STATE_COMMIT"] = "e" * 40
    deploy_9router._save_bootstrap_secrets(doc)

    reloaded = deploy_9router._load_or_create_bootstrap_secrets()
    assert reloaded["BOOTSTRAP_COMBO_MODELS"] == deploy_9router.LEGACY_COMBO_MODELS
    assert reloaded["APPROVED_STATE_COMMIT"] == "e" * 40


def test_node_preflight_failure_preserves_prior_approved_commit(tmp_path: Path, monkeypatch) -> None:
    priv = tmp_path / "priv_preflight"
    cache_path = priv / "bootstrap.json"
    monkeypatch.setattr(deploy_9router, "PRIVATE_LOCAL_DIR", priv)
    monkeypatch.setattr(deploy_9router, "SECRETS_CACHE_PATH", cache_path)
    monkeypatch.setattr(deploy_9router, "LOCAL_ADMIN_ROOT", priv / "staging")
    monkeypatch.setattr(deploy_9router, "DEPLOY_LOCK_PATH", priv / "deploy.lock")

    doc = deploy_9router._load_or_create_bootstrap_secrets()
    doc["APPROVED_STATE_COMMIT"] = "f" * 40
    deploy_9router._save_bootstrap_secrets(doc)

    monkeypatch.setattr(deploy_9router, "_resolve_hf_token", lambda: "hf_tok")
    monkeypatch.setattr(deploy_9router, "_ensure_private_dataset", lambda _tok: {"private": True, "siblings": []})
    monkeypatch.setattr(
        deploy_9router,
        "_hf_request",
        lambda *_a, **_kw: (
            200,
            json.dumps({"status": "healthy", "router_sidecar": {"enabled": False}}).encode("utf-8"),
        ),
    )
    monkeypatch.setattr(
        sidecar_9router,
        "ensure_node_binary",
        lambda _d: (_ for _ in ()).throw(RuntimeError("compatible_node22_unavailable")),
    )

    with pytest.raises(RuntimeError, match="compatible_node22_unavailable"):
        deploy_9router.stage_local_onboarding()

    preserved = deploy_9router._load_or_create_bootstrap_secrets()
    assert preserved["APPROVED_STATE_COMMIT"] == "f" * 40


def test_interactive_onboarding_waits_for_explicit_completion_and_adopts_custom_combo(
    tmp_path: Path, monkeypatch
) -> None:
    import threading

    priv = tmp_path / "priv_interactive"
    cache_path = priv / "bootstrap.json"
    staging_root = priv / "staging"
    monkeypatch.setattr(deploy_9router, "PRIVATE_LOCAL_DIR", priv)
    monkeypatch.setattr(deploy_9router, "SECRETS_CACHE_PATH", cache_path)
    monkeypatch.setattr(deploy_9router, "LOCAL_ADMIN_ROOT", staging_root)
    monkeypatch.setattr(deploy_9router, "DEPLOY_LOCK_PATH", priv / "deploy.lock")

    synced_sha = "9" * 40
    custom_combo = ["cx/gpt-6.2-sol", "qd/auto"]
    observed_env: dict[str, str] = {}

    class FakeProc:
        def __init__(self) -> None:
            self.pid = 888888
            self.returncode = None

        def poll(self):
            return self.returncode

        def terminate(self) -> None:
            self.returncode = 0

        def kill(self) -> None:
            self.returncode = 0

        def wait(self, timeout=None) -> int:
            self.returncode = 0
            return 0

    orig_popen = subprocess.Popen

    def fake_popen(cmd, *args, **kwargs):
        if not (isinstance(cmd, (list, tuple)) and cmd and str(cmd[-1]).endswith("hf_supervisor.mjs")):
            return orig_popen(cmd, *args, **kwargs)
        env = kwargs.get("env") or {}
        observed_env.update({k: str(v) for k, v in env.items()})
        data_dir = Path(env["DATA_DIR"])
        db_dir = data_dir / "db"
        db_dir.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(db_dir / "data.sqlite")
        conn.execute("CREATE TABLE settings (id INTEGER PRIMARY KEY, data TEXT)")
        conn.execute(
            "INSERT INTO settings VALUES(1, ?)",
            (json.dumps({"requireLogin": False, "requireApiKey": True, "comboStrategy": "fallback"}),),
        )
        conn.execute(
            "CREATE TABLE providerConnections ("
            "id TEXT PRIMARY KEY, provider TEXT, authType TEXT, name TEXT, email TEXT, "
            "priority INTEGER, isActive INTEGER, data TEXT, createdAt TEXT, updatedAt TEXT)"
        )
        conn.execute("INSERT INTO providerConnections VALUES('p1','codex','oauth','a','a@b',1,1,'{}','now','now')")
        conn.execute(
            "CREATE TABLE combos (id TEXT PRIMARY KEY, name TEXT, kind TEXT, models TEXT, createdAt TEXT, updatedAt TEXT)"
        )
        conn.execute(
            "INSERT INTO combos VALUES('cb1', ?, NULL, ?, 'now', 'now')",
            (deploy_9router.DEFAULT_COMBO_NAME, json.dumps(custom_combo)),
        )
        conn.commit()
        conn.close()
        return FakeProc()

    def fake_hf_request(method, path_or_url, token=None, **kwargs):
        if "/api/health" in path_or_url:
            return 200, json.dumps({"status": "healthy", "router_sidecar": {"enabled": False}}).encode("utf-8")
        if "/_supervisor/status" in path_or_url:
            return 200, json.dumps({"ok": True}).encode("utf-8")
        if "/v1/chat/completions" in path_or_url:
            return (
                200,
                json.dumps({"choices": [{"finish_reason": "stop", "message": {"content": "OK"}}]}).encode("utf-8"),
            )
        if "/_supervisor/sync" in path_or_url:
            return 200, json.dumps({"ok": True, "inSync": True, "parentCommit": synced_sha}).encode("utf-8")
        if "/_supervisor/stop" in path_or_url:
            return 200, b'{"ok":true}'
        return 404, b""

    monkeypatch.setattr(deploy_9router, "_resolve_hf_token", lambda: "hf_tok")
    monkeypatch.setattr(deploy_9router, "_ensure_private_dataset", lambda _tok: {"private": True, "siblings": []})
    monkeypatch.setattr(deploy_9router, "_hf_request", fake_hf_request)
    monkeypatch.setattr(deploy_9router, "_port_closed", lambda _port, timeout_sec=5.0: True)
    monkeypatch.setattr(sidecar_9router, "ensure_node_binary", lambda _d: "node")
    monkeypatch.setattr(sidecar_9router, "ensure_router_package", lambda _d: tmp_path)
    monkeypatch.setattr(deploy_9router.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(
        deploy_9router,
        "_approved_remote_state_commit",
        lambda *_a, **kw: (
            synced_sha,
            {
                "active_connections": 1,
                "total_connections": 1,
                "combo_models": kw["expected_combo_models"],
                "combo_strategy": "fallback",
                "require_login": True,
                "require_api_key": True,
            },
        ),
    )

    signaler_errors: list[BaseException] = []

    def complete_after_meta() -> None:
        try:
            meta = staging_root / deploy_9router._ACTIVE_ONBOARDING_META
            for _ in range(160):
                if meta.is_file():
                    res = deploy_9router.complete_local_onboarding()
                    assert res["signaled"] is True
                    return
                import time as _t

                _t.sleep(0.05)
            raise AssertionError("active_onboarding.json never appeared")
        except BaseException as exc:
            signaler_errors.append(exc)

    t = threading.Thread(target=complete_after_meta, daemon=True)
    t.start()
    summary = deploy_9router.stage_local_onboarding(interactive_wait_sec=10)
    t.join(timeout=5)
    assert not signaler_errors, signaler_errors[0]
    assert observed_env.get("LOCAL_INTERACTIVE_STAGING") == "1"
    assert summary["approved_state_commit"] == synced_sha
    assert summary["combo_models"] == custom_combo
    assert not (staging_root / deploy_9router._ACTIVE_ONBOARDING_META).exists()

    reloaded = deploy_9router._load_or_create_bootstrap_secrets()
    assert reloaded["APPROVED_STATE_COMMIT"] == synced_sha
    assert reloaded["BOOTSTRAP_COMBO_MODELS"] == ",".join(custom_combo)
