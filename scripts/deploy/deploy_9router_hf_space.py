from __future__ import annotations

import argparse
from collections.abc import Callable, Iterator
from contextlib import contextmanager
import csv
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import stat
import subprocess
import sys
import threading
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener, urlopen

REPO_ROOT = Path(__file__).resolve().parents[2]
PROD_DIR = REPO_ROOT / "production"
SUPERVISOR_MJS = PROD_DIR / "9router_space" / "hf_supervisor.mjs"
LEGACY_SECRETS_CACHE_PATH = REPO_ROOT / "artifacts" / "tmp" / "9router_space_bootstrap.json"


def _default_private_local_dir() -> Path:
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA", "").strip()
        root = Path(base) if base else (Path.home() / "AppData" / "Local")
        return root / "MalPDFDeepDetection" / "9router_deploy"
    xdg = os.environ.get("XDG_DATA_HOME", "").strip()
    root = Path(xdg) if xdg else (Path.home() / ".local" / "share")
    return root / "malpdf-9router-deploy"


PRIVATE_LOCAL_DIR = _default_private_local_dir()
SECRETS_CACHE_PATH = PRIVATE_LOCAL_DIR / "9router_space_bootstrap.json"
LOCAL_ADMIN_ROOT = PRIVATE_LOCAL_DIR / "staging"
DEPLOY_LOCK_PATH = PRIVATE_LOCAL_DIR / "deploy.lock"

OWNER = "DrStone113"
STATE_DATASET_NAME = "malpdf-9router-state"
STATE_DATASET_REPO = f"{OWNER}/{STATE_DATASET_NAME}"
MALPDF_SPACE_REPO = f"{OWNER}/malpdfdetection"
MALPDF_PUBLIC_ORIGIN = "https://drstone113-malpdfdetection.hf.space"
DEFAULT_COMBO_NAME = "malpdf-default"
DEFAULT_COMBO_MODELS = "cx/gpt-6-luna,cx/gpt-6.1-terra,cx/gpt-5.6-luna,cx/gpt-5.6-terra,qd/auto"
LEGACY_COMBO_MODELS = "cx/gpt-6.2-sol,cx/gpt-6-sol,qd/auto"
HF_API_BASE = "https://huggingface.co"
LOCAL_ADMIN_PORT = 20130
_SHA_HEX_RE = re.compile(r"^[0-9a-f]{40}$")
_SIGNAL_NAME_RE = re.compile(r"^complete-\d+-\d+\.signal$")
_ACTIVE_ONBOARDING_META = "active_onboarding.json"
_SYSTEM_SID = "S-1-5-18"
_CLEANUP_RETRIES = 6
_CLEANUP_DELAY_SEC = 0.35

BOOTSTRAP_SPACE_SECRET_KEYS = (
    "INITIAL_PASSWORD",
    "JWT_SECRET",
    "API_KEY_SECRET",
    "MACHINE_ID_SALT",
    "STATE_ENCRYPTION_KEY",
    "BOOTSTRAP_API_KEY",
    "BOOTSTRAP_COMBO_NAME",
    "BOOTSTRAP_COMBO_MODELS",
)

_WINDOWS_USER_SID_CACHE: str | None = None

_PS_HARDEN_ACL = r"""
$ErrorActionPreference = 'Stop'
$target = $env:MALPDF_ACL_PATH
$userSid = [System.Security.Principal.SecurityIdentifier]::new($env:MALPDF_ACL_SID)
$sysSid = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$isDir = $env:MALPDF_ACL_IS_DIR -eq '1'
$rights = [System.Security.AccessControl.FileSystemRights]::FullControl
$allow = [System.Security.AccessControl.AccessControlType]::Allow
$prop = [System.Security.AccessControl.PropagationFlags]::None
if ($isDir) {
    $sec = [System.Security.AccessControl.DirectorySecurity]::new()
    $inh = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
} else {
    $sec = [System.Security.AccessControl.FileSecurity]::new()
    $inh = [System.Security.AccessControl.InheritanceFlags]::None
}
$sec.SetAccessRuleProtection($true, $false)
$sec.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($userSid, $rights, $inh, $prop, $allow))
$sec.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($sysSid, $rights, $inh, $prop, $allow))
if ($isDir) {
    if (-not (Test-Path -LiteralPath $target)) {
        [void][System.IO.Directory]::CreateDirectory($target, $sec)
    } else {
        [System.IO.DirectoryInfo]::new($target).SetAccessControl($sec)
    }
} else {
    [System.IO.FileInfo]::new($target).SetAccessControl($sec)
}
"""

_PS_VERIFY_ACL = r"""
$ErrorActionPreference = 'Stop'
$target = $env:MALPDF_ACL_PATH
$acl = Get-Acl -LiteralPath $target
$rules = @($acl.Access | ForEach-Object {
    [pscustomobject]@{
        sid = $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
        type = $_.AccessControlType.ToString()
        rights = $_.FileSystemRights.ToString()
        inheritance = $_.InheritanceFlags.ToString()
        inherited = [bool]$_.IsInherited
    }
})
[pscustomobject]@{
    protected = [bool]$acl.AreAccessRulesProtected
    rules = $rules
} | ConvertTo-Json -Compress -Depth 4
"""


def _current_windows_user_sid() -> str:
    global _WINDOWS_USER_SID_CACHE
    if _WINDOWS_USER_SID_CACHE:
        return _WINDOWS_USER_SID_CACHE
    proc = subprocess.run(
        ["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True, text=True, check=True, timeout=10
    )
    row = next(csv.reader(io.StringIO(proc.stdout.strip())), [])
    if len(row) < 2 or not row[1].strip().startswith("S-1-"):
        raise RuntimeError("windows_user_sid_unavailable")
    _WINDOWS_USER_SID_CACHE = row[1].strip()
    return _WINDOWS_USER_SID_CACHE


def _run_acl_powershell(script: str, target: Path, *, is_dir: bool, user_sid: str) -> str:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
        "PATHEXT": os.environ.get("PATHEXT", ""),
        "MALPDF_ACL_PATH": str(target),
        "MALPDF_ACL_SID": user_sid,
        "MALPDF_ACL_IS_DIR": "1" if is_dir else "0",
    }
    proc = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError("private_path_acl_command_failed")
    return proc.stdout.strip()


def _reject_symlink_chain(target: Path) -> None:
    if target.is_symlink():
        raise RuntimeError("private_path_symlink_rejected")
    for parent in target.parents:
        if parent.is_symlink():
            raise RuntimeError("private_path_symlink_rejected")


def _verify_strict_private_path(target: Path, *, is_dir: bool) -> None:
    _reject_symlink_chain(target)
    if is_dir and not target.is_dir():
        raise RuntimeError("private_dir_missing")
    if not is_dir and not target.is_file():
        raise RuntimeError("private_file_missing")

    if os.name == "nt":
        user_sid = _current_windows_user_sid()
        raw = _run_acl_powershell(_PS_VERIFY_ACL, target, is_dir=is_dir, user_sid=user_sid)
        try:
            doc = json.loads(raw)
        except ValueError as err:
            raise RuntimeError("private_path_acl_verification_failed") from err
        rules = doc.get("rules")
        if doc.get("protected") is not True or not isinstance(rules, list) or not rules:
            raise RuntimeError("private_path_acl_verification_failed")
        allowed_sids = {user_sid, _SYSTEM_SID}
        user_full = False
        for rule in rules:
            if not isinstance(rule, dict):
                raise RuntimeError("private_path_acl_verification_failed")
            sid = str(rule.get("sid") or "")
            if rule.get("type") != "Allow" or rule.get("inherited") is True or sid not in allowed_sids:
                raise RuntimeError("private_path_acl_verification_failed")
            rights = str(rule.get("rights") or "")
            inheritance = str(rule.get("inheritance") or "")
            if sid == user_sid and "FullControl" in rights:
                if not is_dir or ("ContainerInherit" in inheritance and "ObjectInherit" in inheritance):
                    user_full = True
        if not user_full:
            raise RuntimeError("private_path_acl_verification_failed")
        return

    st = target.lstat()
    if (stat.S_IMODE(st.st_mode) & 0o077) != 0:
        raise RuntimeError("private_path_acl_verification_failed")
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise RuntimeError("private_path_acl_verification_failed")


def _ensure_strict_private_dir(target: Path) -> Path:
    _reject_symlink_chain(target)
    if os.name == "nt":
        user_sid = _current_windows_user_sid()
        _run_acl_powershell(_PS_HARDEN_ACL, target, is_dir=True, user_sid=user_sid)
    else:
        target.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(target, 0o700)
    _verify_strict_private_path(target, is_dir=True)
    return target


def _ensure_strict_private_file(target: Path) -> Path:
    _reject_symlink_chain(target)
    if not target.is_file():
        raise RuntimeError("private_file_missing")
    if os.name == "nt":
        user_sid = _current_windows_user_sid()
        _run_acl_powershell(_PS_HARDEN_ACL, target, is_dir=False, user_sid=user_sid)
    else:
        os.chmod(target, 0o600)
    _verify_strict_private_path(target, is_dir=False)
    return target


@contextmanager
def _deploy_lock() -> Iterator[None]:
    lock_dir = _ensure_strict_private_dir(DEPLOY_LOCK_PATH.parent)
    lock_file = lock_dir / DEPLOY_LOCK_PATH.name
    _reject_symlink_chain(lock_file)
    if not lock_file.exists():
        fd = os.open(str(lock_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, b"0")
        finally:
            os.close(fd)
    _ensure_strict_private_file(lock_file)

    fh = lock_file.open("r+b")
    locked = False
    try:
        if fh.seek(0, os.SEEK_END) == 0:
            fh.write(b"0")
            fh.flush()
        fh.seek(0)
        if os.name == "nt":
            import msvcrt

            try:
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError as err:
                raise RuntimeError("deploy_9router_lock_busy") from err
        else:
            import fcntl

            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as err:
                raise RuntimeError("deploy_9router_lock_busy") from err
        locked = True
        yield
    finally:
        if locked:
            try:
                fh.seek(0)
                if os.name == "nt":
                    import msvcrt

                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
        fh.close()


def _resolve_hf_token() -> str:
    env_tok = os.environ.get("HF_TOKEN", "").strip()
    if env_tok:
        return env_tok
    proc = subprocess.run(
        ["git", "credential", "fill"],
        input="protocol=https\nhost=huggingface.co\n\n",
        text=True,
        capture_output=True,
        timeout=10,
        check=False,
    )
    for line in proc.stdout.splitlines():
        if line.startswith("password=") and line.split("=", 1)[1].strip():
            return line.split("=", 1)[1].strip()
    raise RuntimeError("hf_token_unavailable")


def _hf_request(
    method: str,
    path_or_url: str,
    token: str | None = None,
    *,
    json_body: Any = None,
    raw_body: bytes | None = None,
    content_type: str = "application/json",
    timeout: float = 30.0,
    bypass_proxy: bool = False,
) -> tuple[int, bytes]:
    url = path_or_url if path_or_url.startswith("http") else f"{HF_API_BASE}{path_or_url}"
    headers = {"User-Agent": "MalPDFDeepDetection-Deploy/1.0"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = raw_body
    if json_body is not None:
        data = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = content_type
    elif raw_body is not None:
        headers["Content-Type"] = content_type
    req = Request(url, data=data, method=method, headers=headers)
    opener = build_opener(ProxyHandler({})) if bypass_proxy else None
    try:
        resp_ctx = opener.open(req, timeout=timeout) if opener is not None else urlopen(req, timeout=timeout)
        with resp_ctx as resp:
            return resp.status, resp.read()
    except HTTPError as err:
        body = err.read()
        err.close()
        return err.code, body
    except (URLError, TimeoutError, OSError):
        return 0, b""


def _write_private_json_atomic(target: Path, payload: dict[str, Any]) -> None:
    parent = _ensure_strict_private_dir(target.parent)
    if target.exists():
        _reject_symlink_chain(target)
    tmp_path = parent / f".{target.name}.{os.getpid()}.{time.time_ns()}.tmp"
    _reject_symlink_chain(tmp_path)
    try:
        fd_init = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd_init)
        _ensure_strict_private_file(tmp_path)
        encoded = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
        fd = os.open(str(tmp_path), os.O_WRONLY | os.O_TRUNC, 0o600)
        try:
            os.write(fd, encoded)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, target)
        _verify_strict_private_path(target, is_dir=False)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def _normalize_combo_models(raw: str | None) -> str:
    cleaned = (raw or "").strip()
    if not cleaned or cleaned == LEGACY_COMBO_MODELS:
        return DEFAULT_COMBO_MODELS
    return cleaned


def _parse_combo_models_list(raw: str) -> list[str]:
    return [part.strip() for part in raw.split(",") if part.strip()]


def _load_or_create_bootstrap_secrets() -> dict[str, str]:
    existing: dict[str, str] = {}
    migrated_legacy = False

    if SECRETS_CACHE_PATH.exists():
        _verify_strict_private_path(SECRETS_CACHE_PATH.parent, is_dir=True)
        _verify_strict_private_path(SECRETS_CACHE_PATH, is_dir=False)
        existing = json.loads(SECRETS_CACHE_PATH.read_text(encoding="utf-8"))
    else:
        _ensure_strict_private_dir(SECRETS_CACHE_PATH.parent)
        if LEGACY_SECRETS_CACHE_PATH.is_file() and not LEGACY_SECRETS_CACHE_PATH.is_symlink():
            existing = json.loads(LEGACY_SECRETS_CACHE_PATH.read_text(encoding="utf-8"))
            migrated_legacy = True

    approved_commit = str(existing.get("APPROVED_STATE_COMMIT") or "").strip()
    combo_name = str(existing.get("BOOTSTRAP_COMBO_NAME") or "").strip() or DEFAULT_COMBO_NAME
    raw_combo_models = str(existing.get("BOOTSTRAP_COMBO_MODELS") or "").strip()
    if _SHA_HEX_RE.fullmatch(approved_commit) and raw_combo_models:
        combo_models = raw_combo_models
    else:
        combo_models = _normalize_combo_models(raw_combo_models or None)
    generated: dict[str, str] = {
        "INITIAL_PASSWORD": str(existing.get("INITIAL_PASSWORD") or "") or secrets.token_urlsafe(24),
        "JWT_SECRET": str(existing.get("JWT_SECRET") or "") or secrets.token_hex(32),
        "API_KEY_SECRET": str(existing.get("API_KEY_SECRET") or "") or secrets.token_hex(32),
        "MACHINE_ID_SALT": str(existing.get("MACHINE_ID_SALT") or "") or secrets.token_hex(24),
        "STATE_ENCRYPTION_KEY": str(existing.get("STATE_ENCRYPTION_KEY") or "") or secrets.token_hex(32),
        "BOOTSTRAP_API_KEY": str(existing.get("BOOTSTRAP_API_KEY") or "") or ("9r_" + secrets.token_urlsafe(32)),
        "BOOTSTRAP_COMBO_NAME": combo_name,
        "BOOTSTRAP_COMBO_MODELS": combo_models,
    }
    if approved_commit:
        generated["APPROVED_STATE_COMMIT"] = approved_commit

    if migrated_legacy or not SECRETS_CACHE_PATH.exists() or generated != existing:
        _write_private_json_atomic(SECRETS_CACHE_PATH, generated)

    if migrated_legacy and LEGACY_SECRETS_CACHE_PATH.exists():
        LEGACY_SECRETS_CACHE_PATH.unlink()
        if LEGACY_SECRETS_CACHE_PATH.exists():
            raise RuntimeError("legacy_bootstrap_cache_cleanup_failed")
    return generated


def _save_bootstrap_secrets(payload: dict[str, str]) -> None:
    if SECRETS_CACHE_PATH.exists():
        _verify_strict_private_path(SECRETS_CACHE_PATH.parent, is_dir=True)
        _verify_strict_private_path(SECRETS_CACHE_PATH, is_dir=False)
    else:
        _ensure_strict_private_dir(SECRETS_CACHE_PATH.parent)
    _write_private_json_atomic(SECRETS_CACHE_PATH, payload)


def _ensure_private_dataset(token: str) -> dict[str, Any]:
    status, body = _hf_request(
        "POST",
        "/api/repos/create",
        token,
        json_body={"type": "dataset", "name": STATE_DATASET_NAME, "private": True},
    )
    if status not in {200, 201, 409}:
        raise RuntimeError(f"hf_dataset_create_failed:HTTP_{status}:{body[:200]!r}")
    meta_code, meta_raw = _hf_request("GET", f"/api/datasets/{STATE_DATASET_REPO}", token)
    if meta_code != 200:
        raise RuntimeError(f"state_dataset_metadata_failed:HTTP_{meta_code}")
    meta = json.loads(meta_raw.decode("utf-8"))
    if meta.get("private") is not True:
        raise RuntimeError("state_dataset_must_be_private")
    return meta


def _set_space_secret(token: str, key: str, value: str) -> None:
    status, _ = _hf_request(
        "POST",
        f"/api/spaces/{MALPDF_SPACE_REPO}/secrets",
        token,
        json_body={"key": key, "value": value},
    )
    if status not in {200, 201}:
        raise RuntimeError(f"hf_set_secret_failed:{key}:HTTP_{status}")


def _wait_for_space_running(token: str, timeout_sec: int = 420) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_sec
    last_stage = "UNKNOWN"
    while time.monotonic() < deadline:
        status, raw = _hf_request("GET", f"/api/spaces/{MALPDF_SPACE_REPO}/runtime", token)
        if status == 200:
            info = json.loads(raw.decode("utf-8"))
            last_stage = str(info.get("stage") or "UNKNOWN")
            if last_stage == "RUNNING":
                return info
            if "ERROR" in last_stage or "STOPPED" in last_stage:
                raise RuntimeError(f"space_runtime_failed:{last_stage}")
        time.sleep(5)
    raise TimeoutError(f"space_runtime_timeout:last_stage={last_stage}")


def _decrypt_persisted_sqlite_bytes(
    hf_token: str,
    commit_sha: str,
    state_encryption_key: str,
    *,
    node_bin: str | None = None,
) -> bytes:
    code, enc_bytes = _hf_request(
        "GET",
        f"/datasets/{STATE_DATASET_REPO}/resolve/{commit_sha}/state.enc",
        hf_token,
        timeout=30.0,
    )
    if code != 200:
        raise RuntimeError(f"state_snapshot_download_failed:HTTP_{code}")

    resolved_node = node_bin or shutil.which("node") or "node"
    supervisor_uri = SUPERVISOR_MJS.resolve().as_uri()
    node_script = (
        f"import {{ decryptStateBundle }} from {json.dumps(supervisor_uri)};"
        "import fs from 'node:fs';"
        "const enc = fs.readFileSync(0);"
        "const out = decryptStateBundle(enc, process.env.STATE_KEY);"
        "if (!out.files['db/data.sqlite']) process.exit(2);"
        "process.stdout.write(Buffer.from(out.files['db/data.sqlite'], 'base64'));"
    )
    proc = subprocess.run(
        [resolved_node, "--input-type=module", "-e", node_script],
        input=enc_bytes,
        env={
            "PATH": os.environ.get("PATH", ""),
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
            "STATE_KEY": state_encryption_key,
        },
        capture_output=True,
        check=True,
        timeout=20,
    )
    return proc.stdout


def _inspect_sqlite_conn(conn: sqlite3.Connection, *, combo_name: str) -> dict[str, Any]:
    conn_rows = conn.execute("SELECT id, provider, isActive FROM providerConnections").fetchall()
    connections = sorted((str(row[0]), str(row[1]), 1 if int(row[2] or 0) else 0) for row in conn_rows)
    active_count = sum(1 for _, _, active in connections if active == 1)

    combo_row = conn.execute("SELECT models FROM combos WHERE name = ?", (combo_name,)).fetchone()
    combo_models = json.loads(combo_row[0]) if combo_row and isinstance(combo_row[0], str) else None

    settings_row = conn.execute("SELECT data FROM settings WHERE id = 1").fetchone()
    settings = json.loads(settings_row[0]) if settings_row and isinstance(settings_row[0], str) else {}
    combo_strategy = str(settings.get("comboStrategy") or "fallback")

    return {
        "connections": connections,
        "total_connections": len(connections),
        "active_connections": active_count,
        "combo_models": combo_models,
        "combo_strategy": combo_strategy,
        "require_login": settings.get("requireLogin") is True,
        "require_api_key": settings.get("requireApiKey") is True,
    }


def _verify_sqlite_state(
    conn: sqlite3.Connection,
    *,
    combo_name: str,
    expected_combo_models: list[str],
    expected_connections: list[tuple[str, str, int]] | None = None,
    require_locked_auth: bool = True,
) -> dict[str, Any]:
    info = _inspect_sqlite_conn(conn, combo_name=combo_name)
    if info["active_connections"] < 1:
        raise RuntimeError("state_verification_no_active_connections")
    if info["combo_models"] != expected_combo_models:
        raise RuntimeError(f"state_verification_combo_mismatch:{info['combo_models']!r}")
    if info["combo_strategy"] != "fallback":
        raise RuntimeError(f"state_verification_strategy_mismatch:{info['combo_strategy']!r}")
    if require_locked_auth and not (info["require_login"] and info["require_api_key"]):
        raise RuntimeError("state_verification_auth_not_locked")
    if expected_connections is not None and info["connections"] != sorted(expected_connections):
        raise RuntimeError("state_verification_inventory_mismatch")
    return info


def _verify_persisted_state(
    hf_token: str,
    commit_sha: str,
    state_encryption_key: str,
    *,
    combo_name: str,
    expected_combo_models: list[str],
    expected_connections: list[tuple[str, str, int]] | None = None,
    node_bin: str | None = None,
) -> dict[str, Any]:
    db_bytes = _decrypt_persisted_sqlite_bytes(
        hf_token,
        commit_sha,
        state_encryption_key,
        node_bin=node_bin,
    )
    conn = sqlite3.connect(":memory:")
    try:
        conn.deserialize(db_bytes)
        return _verify_sqlite_state(
            conn,
            combo_name=combo_name,
            expected_combo_models=expected_combo_models,
            expected_connections=expected_connections,
            require_locked_auth=True,
        )
    finally:
        conn.close()


def _decrypt_persisted_connections_count(
    hf_token: str,
    commit_sha: str,
    state_encryption_key: str,
    *,
    node_bin: str | None = None,
) -> int:
    db_bytes = _decrypt_persisted_sqlite_bytes(
        hf_token,
        commit_sha,
        state_encryption_key,
        node_bin=node_bin,
    )
    conn = sqlite3.connect(":memory:")
    try:
        conn.deserialize(db_bytes)
        row = conn.execute("SELECT COUNT(*) FROM providerConnections WHERE isActive = 1").fetchone()
        return int(row[0]) if row else 0
    finally:
        conn.close()


def _approved_remote_state_commit(
    hf_token: str,
    state_encryption_key: str,
    *,
    combo_name: str = DEFAULT_COMBO_NAME,
    expected_combo_models: list[str] | None = None,
    expected_connections: list[tuple[str, str, int]] | None = None,
    node_bin: str | None = None,
) -> tuple[str | None, dict[str, Any] | None]:
    meta = _ensure_private_dataset(hf_token)
    siblings = meta.get("siblings") or []
    has_state = any(isinstance(item, dict) and item.get("rfilename") == "state.enc" for item in siblings)
    if not has_state:
        return None, None
    head_sha = str(meta.get("sha") or "")
    if not _SHA_HEX_RE.fullmatch(head_sha):
        raise RuntimeError("invalid_dataset_head_sha")
    if expected_combo_models is not None:
        info = _verify_persisted_state(
            hf_token,
            head_sha,
            state_encryption_key,
            combo_name=combo_name,
            expected_combo_models=expected_combo_models,
            expected_connections=expected_connections,
            node_bin=node_bin,
        )
        return head_sha, info
    count = _decrypt_persisted_connections_count(hf_token, head_sha, state_encryption_key, node_bin=node_bin)
    return head_sha, {"active_connections": count}


def _parse_import_rows(source_path: Path) -> list[tuple[Any, ...]]:
    rows: list[tuple[Any, ...]] = []
    if source_path.suffix.lower() in {".sqlite", ".db", ".sqlite3"}:
        src_conn = sqlite3.connect(f"file:{source_path.resolve().as_posix()}?mode=ro", uri=True)
        try:
            rows = src_conn.execute(
                "SELECT id, provider, authType, name, email, priority, isActive, data, createdAt, updatedAt "
                "FROM providerConnections"
            ).fetchall()
        finally:
            src_conn.close()
    else:
        payload = json.loads(source_path.read_text(encoding="utf-8"))
        conns = payload.get("providerConnections") if isinstance(payload, dict) else None
        if not isinstance(conns, list):
            raise ValueError("import_source_missing_providerConnections")
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        excluded = {"id", "provider", "authType", "name", "email", "priority", "isActive", "createdAt", "updatedAt"}
        for item in conns:
            if not isinstance(item, dict) or not item.get("id") or not item.get("provider"):
                continue
            rest = {k: v for k, v in item.items() if k not in excluded}
            active_val = 0 if item.get("isActive") in (False, 0) else 1
            rows.append(
                (
                    str(item["id"]),
                    str(item["provider"]),
                    str(item.get("authType") or "oauth"),
                    item.get("name"),
                    item.get("email"),
                    item.get("priority"),
                    active_val,
                    json.dumps(rest, ensure_ascii=False),
                    str(item.get("createdAt") or now),
                    str(item.get("updatedAt") or now),
                )
            )
    if not rows:
        raise ValueError("no_provider_connections_found_in_import")
    return rows


def _import_connections_into_sqlite(sqlite_db_path: Path, source_path: Path) -> list[tuple[str, str, int]]:
    rows = _parse_import_rows(source_path)
    dst_conn = sqlite3.connect(sqlite_db_path, timeout=10.0)
    try:
        with dst_conn:
            for row in rows:
                dst_conn.execute(
                    "INSERT OR REPLACE INTO providerConnections"
                    "(id, provider, authType, name, email, priority, isActive, data, createdAt, updatedAt) "
                    "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    row,
                )
    finally:
        dst_conn.close()
    return sorted((str(row[0]), str(row[1]), 1 if int(row[6] or 0) else 0) for row in rows)


def _port_closed(port: int, timeout_sec: float = 5.0) -> bool:
    import socket

    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.4)
            if sock.connect_ex(("127.0.0.1", port)) != 0:
                return True
        time.sleep(0.2)
    return False


def _stop_local_router(proc: subprocess.Popen[bytes], base_url: str, api_key: str) -> None:
    if proc.poll() is None:
        _hf_request("POST", f"{base_url}/_supervisor/stop", api_key, json_body={}, timeout=5.0, bypass_proxy=True)
        try:
            proc.wait(timeout=9.0)
        except subprocess.TimeoutExpired:
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    capture_output=True,
                    check=False,
                    timeout=5,
                )
            else:
                proc.kill()
            proc.wait(timeout=3.0)


def _remove_staging_data_verified(data_dir: Path) -> None:
    if not data_dir.exists():
        return
    last_err: OSError | None = None
    for attempt in range(_CLEANUP_RETRIES):
        try:
            shutil.rmtree(data_dir, ignore_errors=False)
            if not data_dir.exists():
                return
        except OSError as err:
            last_err = err
        if attempt < _CLEANUP_RETRIES - 1:
            time.sleep(_CLEANUP_DELAY_SEC)
    if data_dir.exists():
        raise RuntimeError("local_staging_data_cleanup_failed") from last_err


def _poll_space_health(
    predicate: Callable[[dict[str, Any]], bool],
    *,
    timeout_sec: float = 180.0,
    interval_sec: float = 4.0,
    fail_on_health: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_sec
    last_health: dict[str, Any] = {}
    while time.monotonic() < deadline:
        code, raw = _hf_request("GET", f"{MALPDF_PUBLIC_ORIGIN}/api/health", timeout=15.0)
        if code == 200:
            last_health = json.loads(raw.decode("utf-8"))
            if fail_on_health is not None:
                fail_on_health(last_health)
            if predicate(last_health):
                return last_health
        time.sleep(interval_sec)
    raise TimeoutError(f"hosted_health_qualification_timeout:{last_health.get('router_sidecar')}")


def complete_local_onboarding() -> dict[str, Any]:
    _verify_strict_private_path(LOCAL_ADMIN_ROOT, is_dir=True)
    meta_file = LOCAL_ADMIN_ROOT / _ACTIVE_ONBOARDING_META
    _reject_symlink_chain(meta_file)
    if not meta_file.is_file():
        raise RuntimeError("no_active_local_onboarding_session")
    _verify_strict_private_path(meta_file, is_dir=False)
    doc = json.loads(meta_file.read_text(encoding="utf-8"))
    signal_name = str(doc.get("signal_name") or "").strip()
    if not _SIGNAL_NAME_RE.fullmatch(signal_name):
        raise RuntimeError("invalid_onboarding_signal_name")
    signal_file = LOCAL_ADMIN_ROOT / signal_name
    _write_private_json_atomic(signal_file, {"completed_at": time.time()})
    return {"signaled": True, "signal_name": signal_name}


def stage_local_onboarding(*, import_db: Path | None = None, interactive_wait_sec: int = 900) -> dict[str, Any]:
    with _deploy_lock():
        hf_token = _resolve_hf_token()
        _ensure_private_dataset(hf_token)

        confirmed_disabled = False
        for _ in range(6):
            h_code, h_raw = _hf_request("GET", f"{MALPDF_PUBLIC_ORIGIN}/api/health", timeout=10.0)
            if h_code == 200:
                h_doc = json.loads(h_raw.decode("utf-8"))
                sidecar_info = h_doc.get("router_sidecar")
                if sidecar_info is None or sidecar_info.get("enabled") is False:
                    confirmed_disabled = True
                    break
                raise RuntimeError("hosted_sidecar_currently_enabled_stop_it_before_local_onboarding")
            time.sleep(3.0)
        if not confirmed_disabled:
            raise RuntimeError("hosted_sidecar_state_unconfirmed_cannot_start_local_onboarding")

        if str(PROD_DIR) not in sys.path:
            sys.path.insert(0, str(PROD_DIR))
        from sidecar_9router import ensure_node_binary, ensure_router_package

        staging_root = _ensure_strict_private_dir(LOCAL_ADMIN_ROOT)
        runtime_dir = _ensure_strict_private_dir(staging_root / "runtime")
        data_dir = _ensure_strict_private_dir(staging_root / "data")

        # Preflight Node and 9Router runtime before clearing prior approval.
        node_bin = ensure_node_binary(runtime_dir)
        app_dir = ensure_router_package(runtime_dir)

        bootstrap = _load_or_create_bootstrap_secrets()
        bootstrap["APPROVED_STATE_COMMIT"] = ""
        _save_bootstrap_secrets(bootstrap)

        combo_name = bootstrap["BOOTSTRAP_COMBO_NAME"]
        expected_combo_models = _parse_combo_models_list(bootstrap["BOOTSTRAP_COMBO_MODELS"])

        child_bootstrap = {key: bootstrap[key] for key in BOOTSTRAP_SPACE_SECRET_KEYS}
        env = {
            **os.environ,
            **child_bootstrap,
            "PORT": str(LOCAL_ADMIN_PORT),
            "INTERNAL_PORT": str(LOCAL_ADMIN_PORT + 1),
            "HOSTNAME": "127.0.0.1",
            "DATA_DIR": str(data_dir),
            "SERVER_SCRIPT": str(app_dir / "custom-server.js"),
            "SERVER_CWD": str(app_dir),
            "HF_STATE_REPO": STATE_DATASET_REPO,
            "HF_SYNC_TOKEN": hf_token,
            "AUTH_COOKIE_SECURE": "false",
            "SUPERVISOR_AUTO_SYNC": "0",
            **({"LOCAL_INTERACTIVE_STAGING": "1"} if import_db is None else {}),
        }
        proc = subprocess.Popen([node_bin, str(SUPERVISOR_MJS)], env=env)
        base_url = f"http://127.0.0.1:{LOCAL_ADMIN_PORT}"
        api_key = bootstrap["BOOTSTRAP_API_KEY"]

        expected_connections: list[tuple[str, str, int]] | None = None
        synced_commit = ""
        primary_error: BaseException | None = None
        meta_file: Path | None = None
        signal_file: Path | None = None
        try:
            deadline = time.monotonic() + 45.0
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError("local_staging_router_exited_early")
                code, raw = _hf_request(
                    "GET", f"{base_url}/_supervisor/status", api_key, timeout=5.0, bypass_proxy=True
                )
                if code == 200 and json.loads(raw.decode("utf-8")).get("ok") is True:
                    break
                time.sleep(0.5)
            else:
                raise TimeoutError("local_staging_router_boot_timeout")

            sqlite_file = data_dir / "db" / "data.sqlite"
            if import_db is not None:
                expected_connections = _import_connections_into_sqlite(sqlite_file, import_db)
            else:
                signal_name = f"complete-{os.getpid()}-{time.time_ns()}.signal"
                signal_file = staging_root / signal_name
                meta_file = staging_root / _ACTIVE_ONBOARDING_META
                _write_private_json_atomic(
                    meta_file,
                    {"pid": os.getpid(), "signal_name": signal_name, "url": base_url},
                )
                if sys.stdin is not None and sys.stdin.isatty():

                    def _stdin_complete_watcher(target_signal: Path) -> None:
                        try:
                            line = sys.stdin.readline()
                            if line != "":
                                _write_private_json_atomic(target_signal, {"completed_at": time.time()})
                        except Exception:
                            pass

                    threading.Thread(target=_stdin_complete_watcher, args=(signal_file,), daemon=True).start()

                print(
                    f"LOCAL_STAGING_READY url={base_url} "
                    "(connect accounts, then run --complete-local-admin or press Enter)...",
                    flush=True,
                )
                wait_deadline = time.monotonic() + interactive_wait_sec
                while time.monotonic() < wait_deadline:
                    if proc.poll() is not None:
                        raise RuntimeError("local_staging_router_exited_during_onboarding")
                    conn = sqlite3.connect(sqlite_file, timeout=5.0)
                    try:
                        cnt = conn.execute("SELECT COUNT(*) FROM providerConnections WHERE isActive = 1").fetchone()[0]
                    finally:
                        conn.close()
                    if signal_file.is_file():
                        if cnt >= 1:
                            break
                        try:
                            signal_file.unlink()
                        except OSError:
                            pass
                        print("Waiting for at least 1 active provider connection before completing...", flush=True)
                    time.sleep(1.0)
                else:
                    raise TimeoutError("local_onboarding_completion_timeout")

                ro_combo = sqlite3.connect(f"file:{sqlite_file.resolve().as_posix()}?mode=ro", uri=True, timeout=5.0)
                try:
                    c_row = ro_combo.execute("SELECT models FROM combos WHERE name = ?", (combo_name,)).fetchone()
                finally:
                    ro_combo.close()
                raw_models = json.loads(c_row[0]) if c_row and isinstance(c_row[0], str) else None
                if (
                    not isinstance(raw_models, list)
                    or not raw_models
                    or not all(isinstance(m, str) and m.strip() for m in raw_models)
                ):
                    raise RuntimeError("invalid_interactive_combo_models")
                expected_combo_models = [m.strip() for m in raw_models]

            local_conn = sqlite3.connect(f"file:{sqlite_file.resolve().as_posix()}?mode=ro", uri=True, timeout=5.0)
            try:
                _verify_sqlite_state(
                    local_conn,
                    combo_name=combo_name,
                    expected_combo_models=expected_combo_models,
                    expected_connections=expected_connections,
                    require_locked_auth=False,
                )
            finally:
                local_conn.close()

            comp_code, comp_raw = _hf_request(
                "POST",
                f"{base_url}/v1/chat/completions",
                api_key,
                json_body={
                    "model": combo_name,
                    "messages": [{"role": "user", "content": "Trả lời ngắn gọn: OK"}],
                    "max_tokens": 128,
                    "reasoning_effort": "low",
                },
                timeout=40.0,
                bypass_proxy=True,
            )
            if comp_code != 200:
                raise RuntimeError(f"local_combo_completion_failed:HTTP_{comp_code}")
            comp_doc = json.loads(comp_raw.decode("utf-8"))
            choices = comp_doc.get("choices")
            first = choices[0] if isinstance(choices, list) and choices and isinstance(choices[0], dict) else {}
            if first.get("finish_reason") not in {None, "stop"}:
                raise RuntimeError(f"local_combo_non_stop_finish:{first.get('finish_reason')!r}")
            content = (first.get("message") or {}).get("content") if isinstance(first.get("message"), dict) else None
            if not isinstance(content, str) or not content.strip():
                raise RuntimeError("local_combo_empty_completion")

            s_code, s_raw = _hf_request(
                "POST", f"{base_url}/_supervisor/sync", api_key, json_body={}, timeout=30.0, bypass_proxy=True
            )
            if s_code != 200:
                raise RuntimeError(f"local_sync_failed:HTTP_{s_code}")
            s_doc = json.loads(s_raw.decode("utf-8"))
            if not (s_doc.get("ok") is True and s_doc.get("inSync") is True and s_doc.get("parentCommit")):
                raise RuntimeError(f"local_sync_not_confirmed:{s_doc}")
            synced_commit = str(s_doc["parentCommit"])
            if not _SHA_HEX_RE.fullmatch(synced_commit):
                raise RuntimeError("local_sync_invalid_commit_sha")
        except BaseException as exc:
            primary_error = exc
            raise
        finally:
            try:
                for transient in (signal_file, meta_file):
                    if transient is not None and transient.exists():
                        try:
                            transient.unlink()
                        except OSError:
                            pass
                _stop_local_router(proc, base_url, api_key)
                both_closed = _port_closed(LOCAL_ADMIN_PORT) and _port_closed(LOCAL_ADMIN_PORT + 1)
                if proc.poll() is None or not both_closed:
                    raise RuntimeError("local_router_processes_still_active_after_shutdown")
                _remove_staging_data_verified(data_dir)
            except BaseException as cleanup_exc:
                if primary_error is not None:
                    raise RuntimeError(f"local_staging_failed_and_cleanup_failed:{cleanup_exc}") from primary_error
                raise

        final_sha, final_info = _approved_remote_state_commit(
            hf_token,
            bootstrap["STATE_ENCRYPTION_KEY"],
            combo_name=combo_name,
            expected_combo_models=expected_combo_models,
            expected_connections=expected_connections,
            node_bin=node_bin,
        )
        if not final_sha or final_sha != synced_commit or final_info is None:
            raise RuntimeError("post_shutdown_state_verification_failed")

        bootstrap["BOOTSTRAP_COMBO_MODELS"] = ",".join(expected_combo_models)
        bootstrap["APPROVED_STATE_COMMIT"] = final_sha
        _save_bootstrap_secrets(bootstrap)

        return {
            "approved_state_commit": final_sha,
            "persisted_active_connections": final_info["active_connections"],
            "persisted_total_connections": final_info["total_connections"],
            "combo_name": combo_name,
            "combo_models": final_info["combo_models"],
            "combo_strategy": final_info["combo_strategy"],
            "local_processes_stopped": True,
            "local_data_removed": True,
        }


def deploy_secrets_and_configure_sidecar(*, expected_state_commit: str | None = None) -> dict[str, Any]:
    with _deploy_lock():
        hf_token = _resolve_hf_token()
        bootstrap = _load_or_create_bootstrap_secrets()
        approved_sha = bootstrap.get("APPROVED_STATE_COMMIT", "").strip()
        if not _SHA_HEX_RE.fullmatch(approved_sha):
            raise RuntimeError("missing_approved_state_commit")
        if expected_state_commit is not None and expected_state_commit.strip().lower() != approved_sha.lower():
            raise RuntimeError("expected_state_commit_mismatch")

        if str(PROD_DIR) not in sys.path:
            sys.path.insert(0, str(PROD_DIR))
        from sidecar_9router import ensure_node_binary

        node_bin = ensure_node_binary(_ensure_strict_private_dir(LOCAL_ADMIN_ROOT / "runtime"))
        combo_name = bootstrap["BOOTSTRAP_COMBO_NAME"]
        expected_combo_models = _parse_combo_models_list(bootstrap["BOOTSTRAP_COMBO_MODELS"])
        head_sha, verified_info = _approved_remote_state_commit(
            hf_token,
            bootstrap["STATE_ENCRYPTION_KEY"],
            combo_name=combo_name,
            expected_combo_models=expected_combo_models,
            node_bin=node_bin,
        )
        if not head_sha or head_sha != approved_sha or verified_info is None or verified_info["active_connections"] < 1:
            raise RuntimeError("remote_head_does_not_match_approved_state_commit")

        secrets_to_push = {
            **{key: bootstrap[key] for key in BOOTSTRAP_SPACE_SECRET_KEYS},
            "HF_STATE_REPO": STATE_DATASET_REPO,
            "HF_SYNC_TOKEN": hf_token,
            "MALPDF_ROUTE_CLOUD_AI_TO_9ROUTER": "0",
            "MALPDF_ENABLE_9ROUTER_SIDECAR": "1",
        }
        for key, val in secrets_to_push.items():
            _set_space_secret(hf_token, key, val)

        runtime = _wait_for_space_running(hf_token)

        def _check_restored_commit(doc: dict[str, Any]) -> None:
            sc = doc.get("router_sidecar") or {}
            if sc.get("enabled") is not True:
                return
            rc = sc.get("restored_commit")
            if isinstance(rc, str) and rc and rc != approved_sha:
                raise RuntimeError(f"hosted_restored_commit_mismatch:{rc}")

        health_doc = _poll_space_health(
            lambda doc: (
                doc.get("status") == "healthy"
                and (sc := doc.get("router_sidecar") or {}).get("enabled") is True
                and sc.get("routing_enabled") is False
                and sc.get("state") == "ready"
                and sc.get("ready") is True
                and sc.get("probe_ok") is True
                and sc.get("in_sync") is True
                and sc.get("restored_commit") == approved_sha
            ),
            timeout_sec=180.0,
            interval_sec=4.0,
            fail_on_health=_check_restored_commit,
        )

        return {
            "space_repo": MALPDF_SPACE_REPO,
            "runtime_stage": runtime.get("stage"),
            "sidecar_enabled": True,
            "approved_state_commit": approved_sha,
            "persisted_active_connections": verified_info["active_connections"],
            "router_sidecar_health": health_doc.get("router_sidecar"),
        }


def cutover_routing(*, enable: bool) -> dict[str, Any]:
    with _deploy_lock():
        hf_token = _resolve_hf_token()
        if enable:
            bootstrap = _load_or_create_bootstrap_secrets()
            approved_sha = bootstrap.get("APPROVED_STATE_COMMIT", "").strip()
            code, raw = _hf_request("GET", f"{MALPDF_PUBLIC_ORIGIN}/api/health", timeout=15.0)
            if code != 200:
                raise RuntimeError(f"pre_cutover_health_failed:HTTP_{code}")
            sidecar_h = (json.loads(raw.decode("utf-8")).get("router_sidecar")) or {}
            if not (
                sidecar_h.get("enabled") is True
                and sidecar_h.get("state") == "ready"
                and sidecar_h.get("ready") is True
                and sidecar_h.get("probe_ok") is True
                and sidecar_h.get("in_sync") is True
            ):
                raise RuntimeError(f"cutover_blocked_sidecar_not_qualified:{sidecar_h}")
            if _SHA_HEX_RE.fullmatch(approved_sha) and sidecar_h.get("restored_commit") != approved_sha:
                raise RuntimeError(f"cutover_blocked_restored_commit_mismatch:{sidecar_h.get('restored_commit')}")

        t0 = time.monotonic()
        if not enable:
            _set_space_secret(hf_token, "MALPDF_ROUTE_CLOUD_AI_TO_9ROUTER", "0")
            runtime = _wait_for_space_running(hf_token)
            health_doc = _poll_space_health(
                lambda doc: (
                    doc.get("status") == "healthy" and (doc.get("router_sidecar") or {}).get("routing_enabled") is False
                ),
                timeout_sec=180.0,
                interval_sec=3.0,
            )
            return {
                "routing_to_9router": False,
                "runtime_stage": runtime.get("stage"),
                "restart_elapsed_sec": round(time.monotonic() - t0, 2),
                "router_sidecar_health": health_doc.get("router_sidecar"),
            }

        try:
            _set_space_secret(hf_token, "MALPDF_ROUTE_CLOUD_AI_TO_9ROUTER", "1")
            runtime = _wait_for_space_running(hf_token)
            health_doc = _poll_space_health(
                lambda doc: (
                    doc.get("status") == "healthy"
                    and (sc := doc.get("router_sidecar") or {}).get("enabled") is True
                    and sc.get("routing_enabled") is True
                    and sc.get("state") == "ready"
                    and sc.get("ready") is True
                    and sc.get("probe_ok") is True
                    and sc.get("in_sync") is True
                ),
                timeout_sec=180.0,
                interval_sec=3.0,
            )
        except Exception as exc:
            # Keep rollback armed across the flag write, restart wait, and post-switch health polling.
            try:
                _set_space_secret(hf_token, "MALPDF_ROUTE_CLOUD_AI_TO_9ROUTER", "0")
                _wait_for_space_running(hf_token)
                _poll_space_health(
                    lambda doc: (
                        doc.get("status") == "healthy"
                        and (doc.get("router_sidecar") or {}).get("routing_enabled") is False
                    ),
                    timeout_sec=180.0,
                    interval_sec=3.0,
                )
            except Exception as rb_exc:
                raise RuntimeError(f"cutover_and_rollback_failed:{exc}:{rb_exc}") from exc
            raise RuntimeError(f"cutover_failed_rolled_back:{exc}") from exc

        return {
            "routing_to_9router": True,
            "runtime_stage": runtime.get("stage"),
            "restart_elapsed_sec": round(time.monotonic() - t0, 2),
            "router_sidecar_health": health_doc.get("router_sidecar"),
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="Manage in-Space 9Router sidecar, local onboarding, and cutover.")
    parser.add_argument("--stage-local-admin", action="store_true", help="Run local loopback 9Router onboarding")
    parser.add_argument(
        "--wait-sec",
        type=int,
        default=3600,
        help="Max seconds to keep local onboarding UI open awaiting completion (default: 3600)",
    )
    parser.add_argument(
        "--complete-local-admin",
        action="store_true",
        help="Signal completion for an active local loopback 9Router onboarding session",
    )
    parser.add_argument("--import-db", type=Path, help="Import providerConnections from 9Router JSON or SQLite")
    parser.add_argument("--deploy-code-and-secrets", action="store_true", help="Stage Space secrets and sidecar flag")
    parser.add_argument("--expected-state-commit", type=str, help="Optional commit SHA checked against local approval")
    parser.add_argument("--cutover", action="store_true", help="Enable MALPDF_ROUTE_CLOUD_AI_TO_9ROUTER=1")
    parser.add_argument("--rollback", action="store_true", help="Reset MALPDF_ROUTE_CLOUD_AI_TO_9ROUTER=0")
    args = parser.parse_args()

    summary: dict[str, Any] = {}
    if args.complete_local_admin:
        summary["complete_onboarding"] = complete_local_onboarding()
    if args.stage_local_admin or args.import_db is not None:
        summary["onboarding"] = stage_local_onboarding(
            import_db=args.import_db, interactive_wait_sec=max(10, args.wait_sec)
        )
    if args.deploy_code_and_secrets:
        summary["deploy_secrets"] = deploy_secrets_and_configure_sidecar(
            expected_state_commit=args.expected_state_commit
        )
    if args.cutover:
        summary["cutover"] = cutover_routing(enable=True)
    if args.rollback:
        summary["rollback"] = cutover_routing(enable=False)
    if not summary:
        parser.error("Specify an action flag")
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
