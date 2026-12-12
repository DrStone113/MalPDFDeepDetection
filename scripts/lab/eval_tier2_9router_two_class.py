"""Local loopback 9Router two-class evaluation for the Tier-1 (PDF-TransGraph) + Selective Tier-2 (OCR + 9Router) cascade."""

from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
for _cand in (
    REPO_ROOT / "src",
    REPO_ROOT / "scripts" / "lab",
    REPO_ROOT / "scripts" / "deploy",
    REPO_ROOT / "production",
    REPO_ROOT,
):
    if _cand.is_dir() and str(_cand) not in sys.path:
        sys.path.insert(0, str(_cand))

from malpdf.scanner.tier2_triage import (  # noqa: E402
    DEFAULT_TIER2_CONFIDENCE_THRESHOLD,
    TIER2_PROMPT_VERSION,
    NineRouterSemanticTriager,
    Tier2ProviderConfig,
    build_tier2_evidence_payload,
    evaluate_tier2_gate,
    objective_corroboration_signals,
)

DEFAULT_OUT_BASE = REPO_ROOT / "reports" / "experiments" / "tier2_9router_two_class"
DEFAULT_SCRATCH_DIR = Path(r"C:\Users\Khang\.gemini\antigravity\brain\53067341-57f2-46e1-98eb-7c7dacf56e23\scratch")
DEFAULT_CACHE_FILE = DEFAULT_SCRATCH_DIR / "tier2_eval_cache.jsonl"

LOCKED_WILD_RUN_DIR = (
    REPO_ROOT / "reports" / "experiments" / "external_malware_2020_2026" / "run_20261208T113340195882Z_4dd191ae0e38"
)
LOCKED_BENIGN_EXPORT = (
    REPO_ROOT
    / "reports"
    / "experiments"
    / "transgraph_v4_2"
    / "run_20261205T093636091608Z_1d46e41bef90"
    / "live_publisher_bulk_3127_unified_v4_2_post_bug048"
    / "sealed_export_3127.json"
)
COMBINED_BENIGN_MANIFEST = (
    REPO_ROOT
    / "reports"
    / "experiments"
    / "v4_comprehensive_replay"
    / "five_model_complete_20261201"
    / "combined_external_manifest.json"
)
V42_OPERATING_THRESHOLD = 0.19773080174880222


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def _clopper_pearson_ci(k: int, n: int, alpha: float = 0.05) -> list[float]:
    if n <= 0:
        return [0.0, 1.0]
    from scipy.stats import beta

    lo = 0.0 if k <= 0 else float(beta.ppf(alpha / 2.0, k, n - k + 1))
    hi = 1.0 if k >= n else float(beta.ppf(1.0 - alpha / 2.0, k + 1, n - k))
    return [lo, hi]


def _binary_metrics_two_class(
    mal_probs: list[float],
    mal_flags: list[bool],
    ben_probs: list[float],
    ben_flags: list[bool],
) -> dict[str, Any]:
    import numpy as np
    from sklearn.metrics import average_precision_score, roc_auc_score

    tp = sum(1 for f in mal_flags if f)
    fn = len(mal_flags) - tp
    fp = sum(1 for f in ben_flags if f)
    tn = len(ben_flags) - fp
    n_m, n_b = len(mal_flags), len(ben_flags)
    rec = tp / n_m if n_m else 0.0
    fpr = fp / n_b if n_b else 0.0
    spec = tn / n_b if n_b else 0.0
    prec_m = tp / (tp + fp) if (tp + fp) else 0.0
    f1_m = (2 * prec_m * rec / (prec_m + rec)) if (prec_m + rec) else 0.0
    prec_b = tn / (tn + fn) if (tn + fn) else 0.0
    f1_b = (2 * prec_b * spec / (prec_b + spec)) if (prec_b + spec) else 0.0
    y_true = np.asarray([1] * n_m + [0] * n_b, dtype=np.int32)
    y_score = np.asarray(mal_probs + ben_probs, dtype=np.float64)
    return {
        "n_malicious_scored": n_m,
        "n_benign_scored": n_b,
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
        "recall": rec,
        "recall_95_ci": _clopper_pearson_ci(tp, n_m),
        "fpr": fpr,
        "fpr_95_ci": _clopper_pearson_ci(fp, n_b),
        "precision_malicious": prec_m,
        "f1_malicious": f1_m,
        "balanced_accuracy": 0.5 * (rec + spec),
        "macro_f1": 0.5 * (f1_m + f1_b),
        "roc_auc": float(roc_auc_score(y_true, y_score)) if (n_m and n_b) else None,
        "pr_auc": float(average_precision_score(y_true, y_score)) if (n_m and n_b) else None,
    }


def _resolve_latest_run_dir(out_base: Path) -> Path:
    candidates = sorted(
        (p for p in out_base.glob("run_*") if (p / "sealed_tier2_visual_ocr_4727.json.gz").is_file()),
        key=lambda p: p.name,
    )
    if not candidates:
        raise FileNotFoundError(f"no_sealed_tier2_visual_ocr_export_in:{out_base}")
    return candidates[-1]


def _classify_wild_subtype(ref_row: dict[str, Any]) -> str:
    tags = set(ref_row.get("behavior_tags") or [])
    heads = set(ref_row.get("active_behavior_heads") or [])
    if (
        heads
        & {
            "js_script_exec",
            "auto_open_trigger",
            "obfuscated_payload",
            "buffer_loop_staging",
            "embedded_dropper_or_launch",
            "active_form_or_exploit",
        }
        or int(ref_row.get("matched_sig_count") or 0) > 0
    ):
        return "active_script_launch_exploit_or_embedded"
    if (
        "suspicious_uri_redirect" in heads
        or bool(ref_row.get("has_qr_threat"))
        or float(ref_row.get("uri_max_prob") or 0.0) >= 0.5
        or bool(tags & {"uri-links", "qr-code", "uri_phishing", "qr_phishing"})
    ):
        return "uri_or_qr_phishing_lure"
    return "structural_or_minimal_no_active_semantic"


def _load_reference_metadata() -> tuple[set[str], set[str], dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    comb_manifest = json.loads(COMBINED_BENIGN_MANIFEST.read_text(encoding="utf-8"))
    benign_tlsh_shas = {
        str(x["sha256"])
        for x in comb_manifest
        if x.get("cohort") == "publisher_bulk_3127" and x.get("disposition") == "selected"
    }
    wild_tlsh_manifest = json.loads((LOCKED_WILD_RUN_DIR / "tlsh_screening_manifest.json").read_text(encoding="utf-8"))
    wild_tlsh_shas = {str(x["sha256"]) for x in wild_tlsh_manifest if x.get("disposition") == "selected"}

    ben_export_rows = json.loads(LOCKED_BENIGN_EXPORT.read_text(encoding="utf-8"))["rows"]
    benign_ref_by_sha = {str(r["sha256"]): r for r in ben_export_rows}

    with gzip.open(LOCKED_WILD_RUN_DIR / "sealed_export.json.gz", "rt", encoding="utf-8") as fh:
        wild_export = json.load(fh)
    wild_ref_by_sha = {
        str(r["sha256"]): {
            "ref_id": str(r["id"]),
            "subtype": _classify_wild_subtype(r),
            "ort_prediction_available": bool(r.get("ort_prediction_available")),
            "ort_verdict": str(r.get("ort_verdict") or "UNAVAILABLE"),
            "ort_prob": r.get("ort_prob"),
            "ort_raw_prob": r.get("ort_raw_prob"),
            "ort_conformal_state": str(r.get("ort_conformal_state") or "UNAVAILABLE"),
            "ort_latency_ms": float(r.get("ort_latency_ms") or 0.0),
            "password_locked": bool(r.get("password_locked")),
        }
        for r in wild_export["rows"]
    }
    if len(benign_tlsh_shas) != 1228 or len(wild_tlsh_shas) != 1315 or len(wild_ref_by_sha) != 1600:
        raise RuntimeError(
            f"reference_metadata_integrity_mismatch:benign_tlsh={len(benign_tlsh_shas)},"
            f"wild_tlsh={len(wild_tlsh_shas)},wild_ref={len(wild_ref_by_sha)}"
        )
    return benign_tlsh_shas, wild_tlsh_shas, wild_ref_by_sha, benign_ref_by_sha


def _decrypt_full_state_bundle_to_dir(
    *,
    hf_token: str,
    commit_sha: str,
    state_encryption_key: str,
    node_bin: str,
    target_data_dir: Path,
) -> list[str]:
    import deploy_9router_hf_space as d9

    code, enc_bytes = d9._hf_request(
        "GET",
        f"/datasets/{d9.STATE_DATASET_REPO}/resolve/{commit_sha}/state.enc",
        hf_token,
        timeout=30.0,
    )
    if code != 200:
        raise RuntimeError(f"state_snapshot_download_failed:HTTP_{code}")

    supervisor_uri = d9.SUPERVISOR_MJS.resolve().as_uri()
    node_script = (
        f"import {{ decryptStateBundle }} from {json.dumps(supervisor_uri)};"
        "import fs from 'node:fs';"
        "const enc = fs.readFileSync(0);"
        "const out = decryptStateBundle(enc, process.env.STATE_KEY);"
        "process.stdout.write(JSON.stringify(out.files));"
    )
    proc = subprocess.run(
        [node_bin, "--input-type=module", "-e", node_script],
        input=enc_bytes,
        env={
            "PATH": os.environ.get("PATH", ""),
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
            "STATE_KEY": state_encryption_key,
        },
        capture_output=True,
        check=True,
        timeout=25,
    )
    import base64

    files_b64 = json.loads(proc.stdout.decode("utf-8"))
    written: list[str] = []
    for rel_name, b64_val in files_b64.items():
        if ".." in rel_name or rel_name.startswith("/"):
            raise RuntimeError(f"invalid_state_bundle_path:{rel_name}")
        dst = (target_data_dir / rel_name).resolve()
        if not dst.is_relative_to(target_data_dir.resolve()):
            raise RuntimeError(f"escaped_state_bundle_path:{rel_name}")
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(base64.b64decode(b64_val))
        written.append(rel_name)
    return sorted(written)


class _LocalLoopback9Router:
    def __init__(self, *, port: int = 20134) -> None:
        self.port = int(port)
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.api_key = ""
        self.combo_name = "malpdf-default"
        self.restored_commit = ""
        self._proc: subprocess.Popen[bytes] | None = None
        self._stage_root: Path | None = None

    def __enter__(self) -> _LocalLoopback9Router:
        import deploy_9router_hf_space as d9

        from sidecar_9router import ensure_node_binary, ensure_router_package

        hf_token = d9._resolve_hf_token()
        bootstrap = d9._load_or_create_bootstrap_secrets()
        self.api_key = bootstrap["BOOTSTRAP_API_KEY"]
        self.combo_name = bootstrap["BOOTSTRAP_COMBO_NAME"]

        runtime_dir = d9._ensure_strict_private_dir(d9.LOCAL_ADMIN_ROOT / "runtime")
        node_bin = ensure_node_binary(runtime_dir)
        app_dir = ensure_router_package(runtime_dir)

        meta = d9._ensure_private_dataset(hf_token)
        head_sha = str(meta.get("sha") or "")
        if not d9._SHA_HEX_RE.fullmatch(head_sha):
            raise RuntimeError(f"invalid_state_dataset_sha:{head_sha}")
        self.restored_commit = head_sha

        self._stage_root = d9._ensure_strict_private_dir(
            d9.PRIVATE_LOCAL_DIR / f"eval_ro_{os.getpid()}_{int(time.time())}"
        )
        data_dir = d9._ensure_strict_private_dir(self._stage_root / "data")
        written = _decrypt_full_state_bundle_to_dir(
            hf_token=hf_token,
            commit_sha=head_sha,
            state_encryption_key=bootstrap["STATE_ENCRYPTION_KEY"],
            node_bin=node_bin,
            target_data_dir=data_dir,
        )
        print(
            f"[9router] Restored read-only local state ({len(written)} files) from commit {head_sha[:12]}", flush=True
        )

        child_bootstrap = {key: bootstrap[key] for key in d9.BOOTSTRAP_SPACE_SECRET_KEYS}
        env = {
            **os.environ,
            **child_bootstrap,
            "PORT": str(self.port),
            "INTERNAL_PORT": str(self.port + 1),
            "HOSTNAME": "127.0.0.1",
            "DATA_DIR": str(data_dir),
            "SERVER_SCRIPT": str(app_dir / "custom-server.js"),
            "SERVER_CWD": str(app_dir),
            "HF_STATE_REPO": "",
            "HF_SYNC_TOKEN": "",
            "AUTH_COOKIE_SECURE": "false",
            "SUPERVISOR_AUTO_SYNC": "0",
        }
        self._proc = subprocess.Popen(
            [node_bin, str(d9.SUPERVISOR_MJS)],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        deadline = time.monotonic() + 45.0
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                raise RuntimeError(f"local_eval_9router_exited_early:rc={self._proc.returncode}")
            code, raw = d9._hf_request(
                "GET", f"{self.base_url}/_supervisor/status", self.api_key, timeout=5.0, bypass_proxy=True
            )
            if code == 200 and json.loads(raw.decode("utf-8")).get("ok") is True:
                break
            time.sleep(0.5)
        else:
            raise TimeoutError("local_eval_9router_boot_timeout")

        p_code, p_raw = d9._hf_request(
            "POST",
            f"{self.base_url}/v1/chat/completions",
            self.api_key,
            json_body={
                "model": self.combo_name,
                "messages": [{"role": "user", "content": 'Reply with valid JSON: {"ok":true}'}],
                "max_tokens": 64,
                "reasoning_effort": "low",
            },
            timeout=40.0,
            bypass_proxy=True,
        )
        if p_code != 200:
            raise RuntimeError(f"local_eval_9router_probe_failed:HTTP_{p_code}:{p_raw[:200]!r}")
        print(f"[9router] Loopback supervisor ready at {self.base_url} (combo={self.combo_name})", flush=True)
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        import deploy_9router_hf_space as d9

        if self._proc is not None:
            try:
                d9._stop_local_router(self._proc, self.base_url, self.api_key)
            finally:
                self._proc = None
        if self._stage_root is not None:
            try:
                d9._remove_staging_data_verified(self._stage_root)
            except Exception:
                shutil.rmtree(self._stage_root, ignore_errors=True)
            self._stage_root = None


def _cache_key_for_row(sha256: str, model: str, payload: dict[str, Any]) -> str:
    blob = json.dumps(
        {"v": TIER2_PROMPT_VERSION, "m": model, "sha": sha256, "p": payload},
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def _load_cache(cache_path: Path) -> dict[str, dict[str, Any]]:
    cache: dict[str, dict[str, Any]] = {}
    if not cache_path.is_file():
        return cache
    with cache_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
                k = str(rec.get("cache_key") or "")
                parsed = rec.get("parsed")
                if k and isinstance(parsed, dict) and parsed.get("verdict") in {"MALICIOUS", "BENIGN"}:
                    cache[k] = rec
            except ValueError:
                continue
    return cache


def _percentile(vals: list[float], q: float) -> float | None:
    if not vals:
        return None
    import numpy as np

    return float(np.percentile(np.asarray(vals, dtype=np.float64), q))


def _summarize_benign_group(records: list[dict[str, Any]]) -> dict[str, Any]:
    scored = [r for r in records if r["ort_prediction_available"] and r["ort_prob"] is not None]
    t1_fp = [r for r in scored if r["tier1_verdict"] == "MALICIOUS"]
    cas_fp = [r for r in scored if r["cascade_verdict"] == "MALICIOUS"]
    esc = [r for r in scored if r["tier2_escalated"]]
    ocr_ran = [r for r in scored if r["ocr_performed"]]
    t2_promoted = [r for r in scored if r["tier2_promoted"]]
    t2_err = [r for r in esc if r["tier2_error"] is not None]
    t1_lat = [float(r["ort_latency_ms"]) for r in scored]
    cas_lat = [float(r["cascade_latency_ms"]) for r in scored]
    t2_lat = [float(r["tier2_latency_ms"]) for r in esc if r["tier2_latency_ms"] is not None]

    fp_by_source = dict(sorted(Counter(r["source"] for r in cas_fp).items()))
    fp_by_cat = dict(sorted(Counter(str(r["tier2_threat_category"] or "tier1_only") for r in cas_fp).items()))
    n = len(scored)
    return {
        "admitted": len(records),
        "scored": n,
        "tier1_fp": len(t1_fp),
        "tier1_fpr": len(t1_fp) / n if n else 0.0,
        "tier1_fpr_95_ci": _clopper_pearson_ci(len(t1_fp), n),
        "cascade_fp": len(cas_fp),
        "cascade_fpr": len(cas_fp) / n if n else 0.0,
        "cascade_fpr_95_ci": _clopper_pearson_ci(len(cas_fp), n),
        "tier2_promoted_fp": len(t2_promoted),
        "tier2_escalated_count": len(esc),
        "tier2_escalation_rate": len(esc) / n if n else 0.0,
        "tier1_fast_path_rate": (n - len(esc)) / n if n else 0.0,
        "ocr_performed_count": len(ocr_ran),
        "ocr_invocation_rate": len(ocr_ran) / n if n else 0.0,
        "tier2_error_count": len(t2_err),
        "tier1_median_latency_ms": _percentile(t1_lat, 50),
        "cascade_median_latency_ms": _percentile(cas_lat, 50),
        "cascade_p90_latency_ms": _percentile(cas_lat, 90),
        "cascade_p95_latency_ms": _percentile(cas_lat, 95),
        "tier2_only_median_latency_ms": _percentile(t2_lat, 50),
        "cascade_fp_by_source": fp_by_source,
        "cascade_fp_by_category": fp_by_cat,
    }


def _summarize_wild_slice(
    wild_records: list[dict[str, Any]],
    ben_all_scored: list[dict[str, Any]],
    ben_tlsh_scored: list[dict[str, Any]],
) -> dict[str, Any]:
    scored = [r for r in wild_records if r["ort_prediction_available"] and r["ort_prob"] is not None]
    pw_locked = [r for r in wild_records if r["password_locked"]]
    n = len(scored)
    t1_tp = sum(1 for r in scored if r["tier1_verdict"] == "MALICIOUS")
    cas_tp = sum(1 for r in scored if r["cascade_verdict"] == "MALICIOUS")
    t2_promoted = sum(1 for r in scored if r["tier2_promoted"])
    esc = [r for r in scored if r["tier2_escalated"]]
    t2_err = [r for r in esc if r["tier2_error"] is not None]

    subtypes: dict[str, dict[str, Any]] = {}
    for r in scored:
        st = r["wild_subtype"]
        b = subtypes.setdefault(
            st,
            {
                "total": 0,
                "tier1_detected": 0,
                "cascade_detected": 0,
                "tier2_escalated": 0,
                "tier2_promoted": 0,
            },
        )
        b["total"] += 1
        b["tier1_detected"] += int(r["tier1_verdict"] == "MALICIOUS")
        b["cascade_detected"] += int(r["cascade_verdict"] == "MALICIOUS")
        b["tier2_escalated"] += int(r["tier2_escalated"])
        b["tier2_promoted"] += int(r["tier2_promoted"])
    for b in subtypes.values():
        tot = b["total"]
        b["tier1_recall"] = b["tier1_detected"] / tot if tot else 0.0
        b["cascade_recall"] = b["cascade_detected"] / tot if tot else 0.0
        b["recall_gain_pp"] = round((b["cascade_recall"] - b["tier1_recall"]) * 100.0, 2)

    cat_counts = dict(
        sorted(
            Counter(
                str(r["tier2_threat_category"]) for r in scored if r["tier2_promoted"] and r["tier2_threat_category"]
            ).items()
        )
    )

    t1_mal_probs = [float(r["ort_prob"]) for r in scored]
    t1_mal_flags = [r["tier1_verdict"] == "MALICIOUS" for r in scored]
    cas_mal_probs = [float(r["cascade_prob"]) for r in scored]
    cas_mal_flags = [r["cascade_verdict"] == "MALICIOUS" for r in scored]

    t1_ben_all_probs = [float(r["ort_prob"]) for r in ben_all_scored]
    t1_ben_all_flags = [r["tier1_verdict"] == "MALICIOUS" for r in ben_all_scored]
    cas_ben_all_probs = [float(r["cascade_prob"]) for r in ben_all_scored]
    cas_ben_all_flags = [r["cascade_verdict"] == "MALICIOUS" for r in ben_all_scored]

    t1_ben_tlsh_probs = [float(r["ort_prob"]) for r in ben_tlsh_scored]
    t1_ben_tlsh_flags = [r["tier1_verdict"] == "MALICIOUS" for r in ben_tlsh_scored]
    cas_ben_tlsh_probs = [float(r["cascade_prob"]) for r in ben_tlsh_scored]
    cas_ben_tlsh_flags = [r["cascade_verdict"] == "MALICIOUS" for r in ben_tlsh_scored]

    t1_rec = t1_tp / n if n else 0.0
    cas_rec = cas_tp / n if n else 0.0
    return {
        "admitted": len(wild_records),
        "scored": n,
        "password_locked_quarantined": len(pw_locked),
        "tier1_detected": t1_tp,
        "tier1_recall": t1_rec,
        "tier1_recall_95_ci": _clopper_pearson_ci(t1_tp, n),
        "cascade_detected": cas_tp,
        "cascade_recall": cas_rec,
        "cascade_recall_95_ci": _clopper_pearson_ci(cas_tp, n),
        "recall_gain_pp": round((cas_rec - t1_rec) * 100.0, 2),
        "cascade_detected_or_pw_quarantined": cas_tp + len(pw_locked),
        "effective_gateway_interception_rate": (cas_tp + len(pw_locked)) / len(wild_records) if wild_records else 0.0,
        "tier2_escalated_count": len(esc),
        "tier2_escalation_rate": len(esc) / n if n else 0.0,
        "tier2_promoted_count": t2_promoted,
        "tier2_error_count": len(t2_err),
        "tier2_promoted_by_category": cat_counts,
        "by_threat_subtype": subtypes,
        "tier1_two_class_vs_3127_benign": _binary_metrics_two_class(
            t1_mal_probs, t1_mal_flags, t1_ben_all_probs, t1_ben_all_flags
        ),
        "cascade_two_class_vs_3127_benign": _binary_metrics_two_class(
            cas_mal_probs, cas_mal_flags, cas_ben_all_probs, cas_ben_all_flags
        ),
        "tier1_two_class_vs_1228_tlsh_benign": _binary_metrics_two_class(
            t1_mal_probs, t1_mal_flags, t1_ben_tlsh_probs, t1_ben_tlsh_flags
        ),
        "cascade_two_class_vs_1228_tlsh_benign": _binary_metrics_two_class(
            cas_mal_probs, cas_mal_flags, cas_ben_tlsh_probs, cas_ben_tlsh_flags
        ),
    }


def evaluate_run(
    *,
    run_dir: Path,
    cache_file: Path,
    workers: int,
    confidence_threshold: float,
    port: int,
    skip_router: bool,
) -> dict[str, Any]:
    export_path = run_dir / "sealed_tier2_visual_ocr_4727.json.gz"
    if not export_path.is_file():
        raise FileNotFoundError(f"missing_visual_ocr_export:{export_path}")
    export_sha256 = _sha256_bytes(export_path.read_bytes())

    with gzip.open(export_path, "rt", encoding="utf-8") as fh:
        export_doc = json.load(fh)
    raw_rows: list[dict[str, Any]] = list(export_doc["rows"])

    benign_tlsh_shas, wild_tlsh_shas, wild_ref_by_sha, benign_ref_by_sha = _load_reference_metadata()
    for r in raw_rows:
        if r.get("corpus") == "wild_1600":
            r["corpus"] = "wild_2020_2026"
        # Production onnx_engine.py short-circuits Tier-1 MALICIOUS before visual/OCR extraction and
        # conservatively falls back to Tier-1 when OCR times out; preserve locked Tier-1 ONNX scores
        # for rows where the bulk extractor's visual/OCR step raised or timed out (visual_ocr remains None).
        if not r.get("ort_prediction_available"):
            sha = str(r["sha256"])
            if (
                r["corpus"] == "wild_2020_2026"
                and sha in wild_ref_by_sha
                and wild_ref_by_sha[sha]["ort_prediction_available"]
            ):
                wref = wild_ref_by_sha[sha]
                r["ort_prediction_available"] = True
                r["ort_verdict"] = wref["ort_verdict"]
                r["ort_prob"] = wref["ort_prob"]
                r["ort_raw_prob"] = wref["ort_raw_prob"]
                r["ort_conformal_state"] = wref["ort_conformal_state"]
                r["ort_latency_ms"] = wref["ort_latency_ms"]
                r["password_locked"] = wref["password_locked"]
            elif (
                r["corpus"] == "benign_3127"
                and sha in benign_ref_by_sha
                and benign_ref_by_sha[sha].get("prediction_available")
            ):
                bref = benign_ref_by_sha[sha]
                r["ort_prediction_available"] = True
                r["ort_verdict"] = str(bref.get("verdict") or "BENIGN")
                r["ort_prob"] = float(bref["malware_probability"])
                r["ort_raw_prob"] = float(bref.get("raw_model_probability", bref["malware_probability"]))
                r["ort_conformal_state"] = str(bref.get("conformal_state") or "CERTIFIED_BENIGN")
                r["ort_latency_ms"] = float(bref.get("latency_ms") or 0.0)
        else:
            sha = str(r["sha256"])
            if (
                r["corpus"] == "wild_2020_2026"
                and sha in wild_ref_by_sha
                and wild_ref_by_sha[sha]["ort_prediction_available"]
                and wild_ref_by_sha[sha]["ort_prob"] is not None
                and r.get("ort_prob") is not None
                and abs(float(r["ort_prob"]) - float(wild_ref_by_sha[sha]["ort_prob"])) <= 1e-5
            ):
                r["ort_prob"] = float(wild_ref_by_sha[sha]["ort_prob"])
            elif (
                r["corpus"] == "benign_3127"
                and sha in benign_ref_by_sha
                and benign_ref_by_sha[sha].get("prediction_available")
                and r.get("ort_prob") is not None
                and abs(float(r["ort_prob"]) - float(benign_ref_by_sha[sha]["malware_probability"])) <= 1e-5
            ):
                r["ort_prob"] = float(benign_ref_by_sha[sha]["malware_probability"])
    n_ben = sum(1 for r in raw_rows if r["corpus"] == "benign_3127")
    n_wild = sum(1 for r in raw_rows if r["corpus"] == "wild_2020_2026")
    if n_ben != 3127 or n_wild != 1600:
        raise RuntimeError(f"unexpected_corpus_counts:benign={n_ben},wild={n_wild}")

    cache_file.parent.mkdir(parents=True, exist_ok=True)
    cache = _load_cache(cache_file)
    cache_lock = threading.Lock()

    # Step 1: Dynamically evaluate Tier-2 gate and build evidence payloads across all 4,727 rows
    prepared: list[dict[str, Any]] = []
    to_query: list[tuple[int, str, dict[str, Any]]] = []
    model_name = "malpdf-default"

    for idx, row in enumerate(raw_rows):
        pred_avail = bool(row.get("ort_prediction_available"))
        verdict = str(row.get("ort_verdict") or "UNAVAILABLE")
        raw_prob = float(row["ort_raw_prob"]) if pred_avail and row.get("ort_raw_prob") is not None else None
        prob = float(row["ort_prob"]) if pred_avail and row.get("ort_prob") is not None else None
        conf_state = str(row.get("ort_conformal_state") or "UNAVAILABLE")
        pw_locked = bool(row.get("password_locked"))
        uri_max = float(row.get("uri_max_prob") or 0.0)
        vis = row.get("visual_ocr") if isinstance(row.get("visual_ocr"), dict) else {}
        pages_cnt = max(int(row.get("pages_count") or 0), int(vis.get("pages_count") or 0))

        if pred_avail and raw_prob is not None and prob is not None and vis:
            escalated, gate_reasons = evaluate_tier2_gate(
                tier1_verdict=verdict,
                raw_prob=raw_prob,
                conformal_state=conf_state,
                pages_count=pages_cnt,
                uri_max_prob=uri_max,
                visual_ocr=vis,
                password_locked=pw_locked,
            )
        else:
            escalated, gate_reasons = False, ["unscored_or_missing_visual_ocr"]

        payload: dict[str, Any] | None = None
        c_key: str | None = None
        if escalated:
            payload = build_tier2_evidence_payload(
                file_name=f"{row['id']}.pdf",
                pages_count=pages_cnt,
                file_size_bytes=int(row["bytes"]),
                raw_prob=float(raw_prob or 0.0),
                conformal_state=conf_state,
                uri_max_prob=uri_max,
                gate_reasons=gate_reasons,
                visual_ocr=vis,
            )
            c_key = _cache_key_for_row(str(row["sha256"]), model_name, payload)
            if c_key not in cache:
                to_query.append((idx, c_key, payload))

        prepared.append(
            {
                "row": row,
                "vis": vis,
                "escalated": escalated,
                "gate_reasons": gate_reasons,
                "payload": payload,
                "cache_key": c_key,
            }
        )

    esc_ben = sum(1 for p in prepared if p["row"]["corpus"] == "benign_3127" and p["escalated"])
    esc_wild = sum(1 for p in prepared if p["row"]["corpus"] == "wild_2020_2026" and p["escalated"])
    print(
        f"[gate] Escalated benign={esc_ben}/3127 ({esc_ben / 3127 * 100:.2f}%), "
        f"wild={esc_wild}/1600 ({esc_wild / 1600 * 100:.2f}%), "
        f"total={esc_ben + esc_wild}, uncached_to_query={len(to_query)}",
        flush=True,
    )

    router_commit = ""
    errors_by_idx: dict[int, str] = {}
    if to_query and not skip_router:
        with _LocalLoopback9Router(port=port) as router:
            router_commit = router.restored_commit
            cfg = Tier2ProviderConfig(
                api_key=router.api_key,
                endpoint_url=f"{router.base_url}/v1/chat/completions",
                model=router.combo_name,
                bypass_proxy=True,
                provider_label=f"9router/{router.combo_name}",
            )
            triager = NineRouterSemanticTriager(
                confidence_threshold=confidence_threshold,
                timeout_sec=35.0,
                max_retries=2,
                provider_resolver=lambda: cfg,
            )

            done_cnt = 0
            err_cnt = 0
            t_start = time.monotonic()

            def _run_one(
                item: tuple[int, str, dict[str, Any]],
            ) -> tuple[int, str, dict[str, Any] | None, str | None, float]:
                idx_i, key_i, pay_i = item
                t0 = time.perf_counter()
                parsed_i, err_i = triager._call_router(cfg, pay_i)
                lat_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                return idx_i, key_i, parsed_i, err_i, lat_ms

            with ThreadPoolExecutor(max_workers=max(1, int(workers))) as pool:
                futs = [pool.submit(_run_one, item) for item in to_query]
                for fut in as_completed(futs):
                    idx_i, key_i, parsed_i, err_i, lat_ms = fut.result()
                    done_cnt += 1
                    if parsed_i is not None:
                        rec = {
                            "cache_key": key_i,
                            "id": prepared[idx_i]["row"]["id"],
                            "corpus": prepared[idx_i]["row"]["corpus"],
                            "prompt_version": TIER2_PROMPT_VERSION,
                            "model": router.combo_name,
                            "parsed": parsed_i,
                            "latency_ms": lat_ms,
                            "ts_utc": datetime.now(timezone.utc).isoformat(),
                        }
                        with cache_lock:
                            cache[key_i] = rec
                            with cache_file.open("a", encoding="utf-8") as cf:
                                cf.write(json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n")
                    else:
                        err_cnt += 1
                        errors_by_idx[idx_i] = str(err_i or "router_error")
                    if done_cnt % 50 == 0 or done_cnt == len(to_query):
                        elapsed = time.monotonic() - t_start
                        rate = done_cnt / max(0.01, elapsed)
                        print(
                            f"[9router] Progress {done_cnt}/{len(to_query)} "
                            f"(errors={err_cnt}, rate={rate:.2f} req/s, elapsed={elapsed:.1f}s)",
                            flush=True,
                        )

    # Step 2: Assemble per-sample final cascade records
    final_records: list[dict[str, Any]] = []
    for idx, prep in enumerate(prepared):
        row = prep["row"]
        vis = prep["vis"]
        pred_avail = bool(row.get("ort_prediction_available"))
        t1_verdict = str(row.get("ort_verdict") or "UNAVAILABLE")
        ort_prob = float(row["ort_prob"]) if pred_avail and row.get("ort_prob") is not None else None
        ort_raw_prob = float(row["ort_raw_prob"]) if pred_avail and row.get("ort_raw_prob") is not None else None
        conf_state = str(row.get("ort_conformal_state") or "UNAVAILABLE")
        uri_max = float(row.get("uri_max_prob") or 0.0)
        ort_lat = float(row.get("ort_latency_ms") or 0.0)
        ocr_lat = float(vis.get("extraction_ms") or 0.0) if vis else 0.0

        escalated = bool(prep["escalated"])
        c_key = prep["cache_key"]
        cached_rec = cache.get(c_key) if (escalated and c_key) else None

        t2_verdict = "SKIPPED"
        t2_conf: float | None = None
        t2_cat: str | None = None
        t2_rationale: str | None = None
        t2_signals: list[str] = []
        t2_lat: float | None = None
        t2_err: str | None = None
        corrob: list[str] = []
        corrob_ok = False
        promoted = False
        cas_verdict = t1_verdict
        cas_prob = ort_prob

        if escalated:
            if cached_rec is not None:
                parsed = cached_rec["parsed"]
                t2_verdict = str(parsed["verdict"])
                t2_conf = float(parsed["confidence"])
                t2_cat = str(parsed["threat_category"])
                t2_signals = list(parsed.get("observed_signals") or [])
                t2_rationale = str(parsed.get("rationale") or "")
                t2_lat = float(cached_rec.get("latency_ms") or 0.0)
                corrob = objective_corroboration_signals(
                    conformal_state=conf_state,
                    raw_prob=float(ort_raw_prob or 0.0),
                    uri_max_prob=uri_max,
                    visual_ocr=vis,
                )
                corrob_ok = bool(corrob) and t2_conf >= confidence_threshold
                promoted = t2_verdict == "MALICIOUS" and corrob_ok
                if promoted and ort_raw_prob is not None:
                    cas_verdict = "MALICIOUS"
                    cas_prob = max(ort_raw_prob, round(0.50 + 0.45 * t2_conf, 4))
            else:
                t2_verdict = "UNAVAILABLE"
                t2_err = errors_by_idx.get(idx, "skipped_router_uncached" if skip_router else "router_error")

        cas_lat = round(ort_lat + (ocr_lat + float(t2_lat or 0.0) if escalated else 0.0), 2)
        cid = str(row["id"])
        sha = str(row["sha256"])
        corpus = str(row["corpus"])
        is_tlsh = (sha in benign_tlsh_shas) if corpus == "benign_3127" else (sha in wild_tlsh_shas)
        wref = wild_ref_by_sha.get(sha) if corpus == "wild_2020_2026" else None
        if corpus == "wild_2020_2026" and wref is None:
            raise RuntimeError(f"unmatched_wild_sha256_in_reference_export:{cid}:{sha}")
        final_records.append(
            {
                "id": cid,
                "ref_id": wref["ref_id"] if wref is not None else cid,
                "corpus": corpus,
                "source": str(row.get("source") or corpus),
                "cohort_tag": str(row.get("cohort_tag") or ""),
                "first_seen_utc": str(row.get("first_seen_utc") or ""),
                "sha256": sha,
                "bytes": int(row["bytes"]),
                "tlsh_selected": is_tlsh,
                "wild_subtype": wref["subtype"] if wref is not None else "benign",
                "ort_prediction_available": pred_avail,
                "password_locked": bool(row.get("password_locked")),
                "ort_prob": ort_prob,
                "ort_raw_prob": ort_raw_prob,
                "ort_conformal_state": conf_state,
                "ort_latency_ms": ort_lat,
                "tier1_verdict": t1_verdict,
                "ocr_performed": bool(vis.get("ocr_performed", False)) if vis else False,
                "ocr_text_chars": int(vis.get("ocr_text_chars") or 0) if vis else 0,
                "native_text_chars": int(vis.get("native_text_chars") or 0) if vis else 0,
                "tier2_escalated": escalated,
                "tier2_gate_reasons": prep["gate_reasons"],
                "tier2_verdict": t2_verdict,
                "tier2_confidence": t2_conf,
                "tier2_threat_category": t2_cat,
                "tier2_observed_signals": t2_signals,
                "tier2_corroborated_indicators": corrob,
                "tier2_corroboration_passed": corrob_ok,
                "tier2_rationale": t2_rationale,
                "tier2_promoted": promoted,
                "tier2_error": t2_err,
                "tier2_latency_ms": t2_lat,
                "cascade_verdict": cas_verdict,
                "cascade_prob": cas_prob,
                "cascade_latency_ms": cas_lat,
            }
        )

    ben_all = [r for r in final_records if r["corpus"] == "benign_3127"]
    ben_tlsh = [r for r in ben_all if r["tlsh_selected"]]
    ben_all_scored = [r for r in ben_all if r["ort_prediction_available"] and r["ort_prob"] is not None]
    ben_tlsh_scored = [r for r in ben_tlsh if r["ort_prediction_available"] and r["ort_prob"] is not None]

    wild_all = [r for r in final_records if r["corpus"] == "wild_2020_2026"]
    wild_tlsh = [r for r in wild_all if r["tlsh_selected"]]
    act_tlsh_cnt = sum(
        1
        for r in wild_tlsh
        if r["ort_prediction_available"] and r["wild_subtype"] == "active_script_launch_exploit_or_embedded"
    )
    act_raw_cnt = sum(
        1
        for r in wild_all
        if r["ort_prediction_available"] and r["wild_subtype"] == "active_script_launch_exploit_or_embedded"
    )
    if len(ben_tlsh) != 1228 or len(wild_tlsh) != 1315 or act_tlsh_cnt != 93 or act_raw_cnt != 113:
        raise RuntimeError(
            f"joined_cohort_integrity_mismatch:ben_tlsh={len(ben_tlsh)},wild_tlsh={len(wild_tlsh)},"
            f"act_tlsh={act_tlsh_cnt},act_raw={act_raw_cnt}"
        )
    wild_post22_all = [r for r in wild_all if r["first_seen_utc"][:4] >= "2023"]
    wild_post22_tlsh = [r for r in wild_tlsh if r["first_seen_utc"][:4] >= "2023"]
    wild_hist_tlsh = [r for r in wild_tlsh if r["first_seen_utc"][:4] <= "2022"]
    wild_prereg_tlsh = [r for r in wild_tlsh if r["cohort_tag"].startswith("preregistered")]
    wild_prosp_tlsh = [r for r in wild_tlsh if r["cohort_tag"] == "prospective_post_freeze_2026_12"]

    years = sorted({r["first_seen_utc"][:4] for r in wild_all if r["first_seen_utc"]})
    by_year_tlsh = {
        yr: _summarize_wild_slice(
            [r for r in wild_tlsh if r["first_seen_utc"][:4] == yr], ben_all_scored, ben_tlsh_scored
        )
        for yr in years
    }

    # Diagnostic samples for inspection
    benign_fps = [
        {
            "id": r["id"],
            "source": r["source"],
            "tier1_verdict": r["tier1_verdict"],
            "ort_raw_prob": r["ort_raw_prob"],
            "tier2_confidence": r["tier2_confidence"],
            "tier2_threat_category": r["tier2_threat_category"],
            "tier2_gate_reasons": r["tier2_gate_reasons"],
            "tier2_corroborated_indicators": r["tier2_corroborated_indicators"],
            "tier2_rationale": r["tier2_rationale"],
        }
        for r in ben_all_scored
        if r["cascade_verdict"] == "MALICIOUS"
    ]
    wild_missed_reasons = Counter()
    for r in wild_tlsh:
        if r["ort_prediction_available"] and r["cascade_verdict"] != "MALICIOUS":
            if not r["tier2_escalated"]:
                wild_missed_reasons["not_escalated:" + ",".join(r["tier2_gate_reasons"])] += 1
            elif r["tier2_error"]:
                wild_missed_reasons["router_error:" + str(r["tier2_error"])] += 1
            elif r["tier2_verdict"] == "MALICIOUS" and not r["tier2_corroboration_passed"]:
                wild_missed_reasons["malicious_but_corrob_or_conf_failed"] += 1
            else:
                wild_missed_reasons["llm_returned_benign:" + str(r["wild_subtype"])] += 1

    metrics: dict[str, Any] = {
        "schema_version": 1,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "prompt_version": TIER2_PROMPT_VERSION,
        "confidence_threshold": confidence_threshold,
        "tier1_operating_threshold": V42_OPERATING_THRESHOLD,
        "visual_ocr_export_sha256": export_sha256,
        "router_state_commit": router_commit,
        "benign_3127_all": _summarize_benign_group(ben_all),
        "benign_1228_tlsh": _summarize_benign_group(ben_tlsh),
        "wild_2020_2026_tlsh_primary": _summarize_wild_slice(wild_tlsh, ben_all_scored, ben_tlsh_scored),
        "wild_2020_2026_all_raw": _summarize_wild_slice(wild_all, ben_all_scored, ben_tlsh_scored),
        "wild_post_2022_tlsh_primary": _summarize_wild_slice(wild_post22_tlsh, ben_all_scored, ben_tlsh_scored),
        "wild_post_2022_all_raw": _summarize_wild_slice(wild_post22_all, ben_all_scored, ben_tlsh_scored),
        "wild_2020_2022_historical_tlsh": _summarize_wild_slice(wild_hist_tlsh, ben_all_scored, ben_tlsh_scored),
        "wild_preregistered_tlsh": _summarize_wild_slice(wild_prereg_tlsh, ben_all_scored, ben_tlsh_scored),
        "wild_prospective_2026_12_tlsh": _summarize_wild_slice(wild_prosp_tlsh, ben_all_scored, ben_tlsh_scored),
        "by_year_tlsh": by_year_tlsh,
        "diagnostics": {
            "benign_cascade_fps": benign_fps,
            "wild_tlsh_missed_breakdown": dict(sorted(wild_missed_reasons.items())),
        },
    }

    # Save sealed artifacts
    per_sample_bytes = gzip.compress(_canonical_json_bytes({"schema_version": 1, "rows": final_records}))
    per_sample_path = run_dir / "per_sample_tier2_scores.json.gz"
    per_sample_path.write_bytes(per_sample_bytes)

    metrics_bytes = _canonical_json_bytes(metrics)
    metrics_path = run_dir / "metrics.json"
    metrics_path.write_bytes(metrics_bytes)

    methodology = {
        "schema_version": 1,
        "generated_utc": metrics["generated_utc"],
        "tier1_model": "PDF-TransGraph v4.2 unified 4-modality ONNX + Mondrian Conformal alpha=0.01 (100% frozen)",
        "tier2_ocr_engine": "PyMuPDF + rapidocr-onnxruntime==1.4.4 (PP-OCRv4 bundled ONNX, air-gapped extraction inside REMnux)",
        "tier2_semantic_triage": f"9Router combo=malpdf-default, prompt_version={TIER2_PROMPT_VERSION}, confidence_threshold={confidence_threshold}",
        "security_invariants": [
            "Tier-1 static PDF-TransGraph weights and threshold strictly untouched",
            "All 4,727 PDFs (3,127 external benign + 1,600 wild 2020-2026 MalwareBazaar) parsed and OCR-extracted strictly offline inside air-gapped REMnux",
            "Only sanitized JSON metadata/excerpts (zero raw PDF binaries) ever cross to loopback 9Router",
            "Prompt-injection hardened system prompt + objective forensic corroboration gate + strict fail-closed Tier-1 fallback",
            "Zero dynamic PDF reader execution or sandbox dependency",
        ],
        "artifact_sha256s": {
            "sealed_tier2_visual_ocr_4727.json.gz": export_sha256,
            "per_sample_tier2_scores.json.gz": _sha256_bytes(per_sample_bytes),
            "metrics.json": _sha256_bytes(metrics_bytes),
        },
    }
    (run_dir / "locked_methodology.json").write_bytes(_canonical_json_bytes(methodology))
    return metrics


def _print_summary(metrics: dict[str, Any]) -> None:
    b_all = metrics["benign_3127_all"]
    b_tlsh = metrics["benign_1228_tlsh"]
    w_all = metrics["wild_2020_2026_tlsh_primary"]
    w_raw = metrics["wild_2020_2026_all_raw"]
    w_p22 = metrics["wild_post_2022_tlsh_primary"]
    act_tlsh = w_all["by_threat_subtype"].get("active_script_launch_exploit_or_embedded", {})
    act_raw = w_raw["by_threat_subtype"].get("active_script_launch_exploit_or_embedded", {})
    uri_tlsh = w_all["by_threat_subtype"].get("uri_or_qr_phishing_lure", {})
    str_tlsh = w_all["by_threat_subtype"].get("structural_or_minimal_no_active_semantic", {})

    print("\n================ TIER-1 vs TIER-1+TIER-2 (OCR+9ROUTER) SUMMARY ================")
    print(
        f"Benign 3,127 (all) : Tier-1 FP={b_all['tier1_fp']}/{b_all['scored']} ({b_all['tier1_fpr'] * 100:.2f}%) -> "
        f"Cascade FP={b_all['cascade_fp']}/{b_all['scored']} ({b_all['cascade_fpr'] * 100:.2f}%) | "
        f"Tier-2 esc={b_all['tier2_escalated_count']} ({b_all['tier2_escalation_rate'] * 100:.2f}%) | "
        f"err={b_all['tier2_error_count']}"
    )
    print(
        f"Benign 1,228 (TLSH): Tier-1 FP={b_tlsh['tier1_fp']}/{b_tlsh['scored']} ({b_tlsh['tier1_fpr'] * 100:.2f}%) -> "
        f"Cascade FP={b_tlsh['cascade_fp']}/{b_tlsh['scored']} ({b_tlsh['cascade_fpr'] * 100:.2f}%)"
    )
    print(
        f"Wild 2020-2026 TLSH: Tier-1={w_all['tier1_detected']}/{w_all['scored']} ({w_all['tier1_recall'] * 100:.2f}%) -> "
        f"Cascade={w_all['cascade_detected']}/{w_all['scored']} ({w_all['cascade_recall'] * 100:.2f}%, +{w_all['recall_gain_pp']:.2f} pp) | "
        f"err={w_all['tier2_error_count']}"
    )
    print(
        f"Wild Post-2022 TLSH: Tier-1={w_p22['tier1_detected']}/{w_p22['scored']} ({w_p22['tier1_recall'] * 100:.2f}%) -> "
        f"Cascade={w_p22['cascade_detected']}/{w_p22['scored']} ({w_p22['cascade_recall'] * 100:.2f}%, +{w_p22['recall_gain_pp']:.2f} pp)"
    )
    print(
        f"Active-Trigger     : TLSH={act_tlsh.get('cascade_detected', 0)}/{act_tlsh.get('total', 0)} "
        f"({act_tlsh.get('cascade_recall', 0.0) * 100:.2f}%) | "
        f"Raw={act_raw.get('cascade_detected', 0)}/{act_raw.get('total', 0)} "
        f"({act_raw.get('cascade_recall', 0.0) * 100:.2f}%)"
    )
    print(
        f"URI/QR Phishing    : TLSH Tier-1={uri_tlsh.get('tier1_detected', 0)}/{uri_tlsh.get('total', 0)} "
        f"({uri_tlsh.get('tier1_recall', 0.0) * 100:.2f}%) -> "
        f"Cascade={uri_tlsh.get('cascade_detected', 0)}/{uri_tlsh.get('total', 0)} "
        f"({uri_tlsh.get('cascade_recall', 0.0) * 100:.2f}%)"
    )
    print(
        f"Structural/Minimal : TLSH Tier-1={str_tlsh.get('tier1_detected', 0)}/{str_tlsh.get('total', 0)} "
        f"({str_tlsh.get('tier1_recall', 0.0) * 100:.2f}%) -> "
        f"Cascade={str_tlsh.get('cascade_detected', 0)}/{str_tlsh.get('total', 0)} "
        f"({str_tlsh.get('cascade_recall', 0.0) * 100:.2f}%)"
    )
    tc_t1 = w_all["tier1_two_class_vs_3127_benign"]
    tc_cas = w_all["cascade_two_class_vs_3127_benign"]
    tc_p22 = w_p22["cascade_two_class_vs_3127_benign"]
    print(
        f"Two-Class vs 3,127 : Tier-1  ROC={tc_t1['roc_auc']:.4f} PR={tc_t1['pr_auc']:.4f} "
        f"BalAcc={tc_t1['balanced_accuracy'] * 100:.2f}% MacroF1={tc_t1['macro_f1'] * 100:.2f}%"
    )
    print(
        f"Two-Class vs 3,127 : Cascade ROC={tc_cas['roc_auc']:.4f} PR={tc_cas['pr_auc']:.4f} "
        f"BalAcc={tc_cas['balanced_accuracy'] * 100:.2f}% MacroF1={tc_cas['macro_f1'] * 100:.2f}%"
    )
    print(
        f"Post-2022 vs 3,127 : Cascade ROC={tc_p22['roc_auc']:.4f} PR={tc_p22['pr_auc']:.4f} "
        f"BalAcc={tc_p22['balanced_accuracy'] * 100:.2f}% MacroF1={tc_p22['macro_f1'] * 100:.2f}%"
    )
    print(
        f"Benign Latency     : Tier-1 median={b_all['tier1_median_latency_ms']:.1f} ms | "
        f"Cascade median={b_all['cascade_median_latency_ms']:.1f} ms (p95={b_all['cascade_p95_latency_ms']:.1f} ms)"
    )
    print("Missed breakdown   :", metrics["diagnostics"]["wild_tlsh_missed_breakdown"])
    print("Benign FP sources  :", b_all["cascade_fp_by_source"])
    print("===============================================================================\n")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Evaluate Tier-1 + Selective Tier-2 (OCR + 9Router) cascade on 4,727 PDFs."
    )
    parser.add_argument(
        "--run-dir",
        type=Path,
        default=None,
        help="Specific run_* directory containing sealed_tier2_visual_ocr_4727.json.gz",
    )
    parser.add_argument(
        "--cache-file", type=Path, default=DEFAULT_CACHE_FILE, help="Persistent JSONL cache for 9Router triage calls"
    )
    parser.add_argument("--workers", type=int, default=6, help="Concurrent worker threads for loopback 9Router")
    parser.add_argument("--confidence-threshold", type=float, default=DEFAULT_TIER2_CONFIDENCE_THRESHOLD)
    parser.add_argument("--port", type=int, default=20134, help="Loopback port for read-only local 9Router supervisor")
    parser.add_argument(
        "--skip-router", action="store_true", help="Aggregate from existing JSONL cache only without starting 9Router"
    )
    args = parser.parse_args()

    run_dir = args.run_dir if args.run_dir is not None else _resolve_latest_run_dir(DEFAULT_OUT_BASE)
    metrics = evaluate_run(
        run_dir=run_dir,
        cache_file=args.cache_file,
        workers=args.workers,
        confidence_threshold=args.confidence_threshold,
        port=args.port,
        skip_router=args.skip_router,
    )
    _print_summary(metrics)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
