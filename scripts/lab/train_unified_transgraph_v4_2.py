"""Train, select, and calibrate the 5-seed Unified 4-Modality PDF-TransGraph (zero policy_fusion overrides)."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path
import subprocess
import sys
import time
from typing import Any

import numpy as np
from sklearn.metrics import average_precision_score, f1_score, roc_auc_score
import torch
import torch.nn.functional as F

REPO = Path(__file__).resolve().parents[2]
if str(REPO / "src") not in sys.path:
    sys.path.insert(0, str(REPO / "src"))
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from scripts.lab.score_benign_ood import digest, read_json  # noqa: E402
from scripts.lab.score_v4_subset_b import DEFAULT_EXPORT, DEFAULT_REFERENCE, load_subset, score_tracks  # noqa: E402
from scripts.lab.train_eval_transgraph_v3 import (  # noqa: E402
    REGIME_B_INDICES,
    CSRGraphCorpus,
    _load_controls,
    apply_temperature,
    compute_slice_metrics,
    load_pooled_corpus,
    set_all_seeds,
    slice_regime_inputs,
)
from scripts.lab.train_eval_transgraph_v4 import (  # noqa: E402
    DEFAULT_CONTROLS,
    DEFAULT_LABEL_VIEW,
    DEFAULT_POOL,
    DEFAULT_SPLIT_VIEW,
    DEFAULT_STRESS,
    DEFAULT_SUPP,
    DEFAULT_TABULAR,
    LOCKED_V3,
    OFFLINE,
    POOL_ROOT,
    REGRESSION_DISCLOSURE,
    V4_1_MODEL,
    PackedGraph,
    _resource_limit_features,
    build_padded_graph_tensors,
    compare_locked_v3,
    core_metrics,
    load_checkpoint,
    load_stress,
    precompute_corpus,
    predict_v4_custom,
    predict_v4_logits,
    stress_report,
    write_json,
)
from scripts.lab.train_uri_lexical_head_v4 import (  # noqa: E402
    PHIUSIIL_CSV_PATH,
    PHIUSIIL_ZIP_SHA256,
    REALWORLD_BENIGN_CHALLENGE_URLS,
    _domain_grouped_split,
    _load_external_full_url_rows,
    _load_phiusiil_rows,
    _split_canonical_url_key,
    _split_external_aligned,
    compute_phiusiil_split_manifest_sha256,
)

from malpdf.features.contract_v3 import RobustTransform  # noqa: E402
from malpdf.models.pdf_transgraph_v4 import (  # noqa: E402
    PDFTransGraphV4,
    TransGraphV4Config,
    load_v4_weights_npz,
    save_v4_weights_npz,
)
from malpdf.models.v4_graph_numpy import (  # noqa: E402
    SEMANTIC_EVIDENCE_ACTIVE_DIM,
    SEMANTIC_EVIDENCE_V4_DIM,
    SEMANTIC_EVIDENCE_V4_NAMES,
)
from malpdf.scanner.conformal import MondrianConformalEvaluator  # noqa: E402
from malpdf.scanner.uri_head import URILexicalHeadScorer  # noqa: E402
from malpdf.scanner.uri_lexical import is_allowlisted_uri  # noqa: E402

UNIFIED_ARM = "pdf_transgraph_v4_2"
STAGE1_SEED42_RUN = REPO / "reports/experiments/transgraph_v4_1/run_20261201T142056641450Z_6ec88c0624b8"
STAGE1_MULTISEED_RUN = REPO / "reports/experiments/transgraph_v4_1/run_20261201T144944940729Z_6ec88c0624b8"
URI_CONTRACT_PATH = REPO / "configs/uri_lexical_head_v4_contract.json"
URI_NPZ_PATH = REPO / "artifacts/models/uri_lexical_head_v4/uri_lexical_head_v4.npz"


def _load_stage1_seed_record(seed: int) -> tuple[Path, Path, dict[str, Any]]:
    run_dir = STAGE1_SEED42_RUN if seed == 42 else STAGE1_MULTISEED_RUN
    metrics = read_json(run_dir / "metrics.json")
    ckpt = read_json(run_dir / "checkpoint_lock.json", metrics["checkpoint_lock_sha256"])
    rec = next((r for r in ckpt["arms"][V4_1_MODEL] if int(r["seed"]) == seed), None)
    if rec is None:
        raise ValueError(f"missing_stage1_v4_1_seed:{seed}")
    art_dir = REPO / metrics["artifact_directory"]
    return run_dir, art_dir, rec


@torch.inference_mode()
def _extract_structural_latents(
    model: PDFTransGraphV4,
    graphs: list[PackedGraph | None],
    ir: np.ndarray,
    active: np.ndarray,
    tab: np.ndarray,
    indices: np.ndarray,
    device: torch.device,
    *,
    batch_size: int = 128,
) -> dict[str, np.ndarray]:
    model.eval()
    n = len(indices)
    lengths = np.asarray([0 if graphs[int(i)] is None else len(graphs[int(i)][0]) for i in indices], dtype=np.int32)
    order = np.argsort(lengths, kind="stable")
    sorted_idx = indices[order]
    sorted_len = lengths[order]

    e_tab_l, e_graph_l, e_ir_l, mask_l, fused_l = [], [], [], [], []
    s_log_l, t_log_l, g_log_l, i_log_l = [], [], [], []
    start = 0
    while start < n:
        rem_max = int(sorted_len[min(n - 1, start + batch_size - 1)])
        step = 32 if rem_max > 160 else (64 if rem_max > 64 else batch_size)
        b_idx = sorted_idx[start : start + step]
        start += step
        out = model(
            torch.from_numpy(tab[b_idx]).to(device),
            torch.from_numpy(ir[b_idx]).to(device),
            torch.from_numpy(active[b_idx]).to(device),
            *build_padded_graph_tensors([graphs[int(i)] for i in b_idx], device),
        )
        e_tab_l.append(out["tab_emb"].cpu().numpy())
        e_graph_l.append(out["graph_emb"].cpu().numpy())
        e_ir_l.append(out["ir_emb"].cpu().numpy())
        mask_l.append(out["modality_mask"].cpu().numpy())
        fused_l.append(out["fused"].cpu().numpy())
        s_log_l.append(out["struct_logits"].cpu().numpy())
        t_log_l.append(out["tab_aux_logits"].cpu().numpy())
        g_log_l.append(out["graph_aux_logits"].cpu().numpy())
        i_log_l.append(out["ir_aux_logits"].cpu().numpy())

    inv = np.empty_like(order)
    inv[order] = np.arange(n)
    return {
        "e_tab": np.concatenate(e_tab_l)[inv].astype(np.float32, copy=False),
        "e_graph": np.concatenate(e_graph_l)[inv].astype(np.float32, copy=False),
        "e_ir": np.concatenate(e_ir_l)[inv].astype(np.float32, copy=False),
        "mod_mask": np.concatenate(mask_l)[inv].astype(bool, copy=False),
        "fused": np.concatenate(fused_l)[inv].astype(np.float32, copy=False),
        "struct_logits": np.concatenate(s_log_l)[inv].astype(np.float32, copy=False),
        "tab_aux_logits": np.concatenate(t_log_l)[inv].astype(np.float32, copy=False),
        "graph_aux_logits": np.concatenate(g_log_l)[inv].astype(np.float32, copy=False),
        "ir_aux_logits": np.concatenate(i_log_l)[inv].astype(np.float32, copy=False),
    }


def _load_leak_free_url_prob_pools() -> tuple[dict[str, np.ndarray], dict[str, Any]]:
    scorer = URILexicalHeadScorer(contract_path=URI_CONTRACT_PATH, npz_path=URI_NPZ_PATH, prefer_onnx=False)
    if not scorer.model_loaded:
        raise RuntimeError("uri_lexical_head_v4_unavailable")

    challenge_norms = {_split_canonical_url_key(u) for u in REALWORLD_BENIGN_CHALLENGE_URLS}
    phi_rows, csv_sha = _load_phiusiil_rows(PHIUSIIL_CSV_PATH)
    tr_idx, va_idx, te_idx = _domain_grouped_split(phi_rows, seed=42)
    split_sha = compute_phiusiil_split_manifest_sha256(phi_rows, tr_idx, va_idx, te_idx)

    phi_tr = [phi_rows[i] for i in tr_idx if _split_canonical_url_key(phi_rows[i][0]) not in challenge_norms]
    phi_va = [phi_rows[i] for i in va_idx if _split_canonical_url_key(phi_rows[i][0]) not in challenge_norms]
    phi_norm_labels: dict[str, set[int]] = {}
    for u, y, _ in phi_rows:
        phi_norm_labels.setdefault(_split_canonical_url_key(u), set()).add(y)

    ext_rows, ext_meta = _load_external_full_url_rows(challenge_norms)
    ext_tr, ext_va, _ = _split_external_aligned(
        ext_rows,
        phi_tr_doms={d for _, _, d in phi_tr},
        phi_va_doms={d for _, _, d in phi_va},
        phi_te_doms={phi_rows[i][2] for i in te_idx},
        phi_norm_labels=phi_norm_labels,
        seed=42,
    )

    rng_pool = np.random.default_rng(42042)

    def _score_subset(items: list[tuple[str, int, str]], want_y: int, cap: int) -> np.ndarray:
        urls = [u for u, y, _ in items if y == want_y and not is_allowlisted_uri(u)]
        if len(urls) > cap:
            idx = rng_pool.choice(len(urls), size=cap, replace=False)
            urls = [urls[int(i)] for i in idx]
        probs = scorer.score_urls(urls)
        return np.asarray(probs, dtype=np.float32)

    tr_ben = _score_subset(phi_tr + ext_tr, 0, 12000)
    tr_phish = _score_subset(phi_tr + ext_tr, 1, 12000)
    va_ben = _score_subset(phi_va + ext_va, 0, 4000)
    va_phish = _score_subset(phi_va + ext_va, 1, 4000)

    pools = {
        "tr_ben_gated": tr_ben[(tr_ben >= 0.50) & (tr_ben < 0.990)],
        "tr_ben_high": tr_ben[tr_ben >= 0.90],
        "tr_phish_or": tr_phish[tr_phish >= 0.991],
        "tr_phish_mid": tr_phish[(tr_phish >= 0.65) & (tr_phish < 0.991)],
        "va_ben_gated": va_ben[(va_ben >= 0.50) & (va_ben < 0.990)],
        "va_ben_high": va_ben[va_ben >= 0.90],
        "va_phish_or": va_phish[va_phish >= 0.991],
        "va_phish_mid": va_phish[(va_phish >= 0.65) & (va_phish < 0.991)],
    }
    for key, arr in list(pools.items()):
        if len(arr) == 0:
            raise ValueError(f"empty_url_prob_pool:{key}")
    provenance = {
        "phiusiil_zip_sha256": PHIUSIIL_ZIP_SHA256,
        "phiusiil_csv_sha256": csv_sha,
        "phiusiil_split_manifest_sha256": split_sha,
        "uri_contract_sha256": digest(URI_CONTRACT_PATH),
        "uri_weights_npz_sha256": digest(URI_NPZ_PATH),
        **ext_meta,
    }
    return pools, provenance


def _synthesize_multimodal_epoch_dataset(
    latents: dict[str, np.ndarray],
    labels: np.ndarray,
    url_pools: dict[str, np.ndarray],
    rng: np.random.Generator,
    *,
    is_val: bool,
    samples_per_regime: int,
) -> dict[str, np.ndarray]:
    ben_idx = np.flatnonzero(labels == 0)
    mal_idx = np.flatnonzero(labels == 1)
    s_logits = latents["struct_logits"]
    clean_ben_idx = ben_idx[s_logits[ben_idx] < -2.5]
    high_struct_idx = np.flatnonzero(s_logits > 0.5)
    if len(clean_ben_idx) == 0 or len(high_struct_idx) == 0:
        raise ValueError("insufficient_structural_regimes")

    p_prefix = "va" if is_val else "tr"
    ben_gated_pool = url_pools[f"{p_prefix}_ben_gated"]
    ben_high_pool = url_pools[f"{p_prefix}_ben_high"]
    phish_or_pool = url_pools[f"{p_prefix}_phish_or"]
    phish_mid_pool = url_pools[f"{p_prefix}_phish_mid"]

    rows_idx: list[np.ndarray] = []
    sem_list: list[np.ndarray] = []
    act_list: list[np.ndarray] = []
    y_list: list[np.ndarray] = []
    z_override_list: list[np.ndarray | None] = []
    regime_names: list[str] = []

    def add_block(
        name: str,
        chosen_idx: np.ndarray,
        sem_block: np.ndarray,
        y_val: float,
        *,
        active_val: float = 1.0,
        z_override: np.ndarray | None = None,
    ) -> None:
        m = len(chosen_idx)
        rows_idx.append(chosen_idx)
        sem_list.append(sem_block.astype(np.float32, copy=False))
        act_list.append(np.full((m, 1), active_val, dtype=np.float32))
        y_list.append(np.full((m,), y_val, dtype=np.float32))
        z_override_list.append(z_override)
        regime_names.extend([name] * m)

    k = samples_per_regime

    # R0: Neutral clean / standard malicious rows (exact structural pass-through)
    r0_b = rng.choice(ben_idx, size=k // 2, replace=True)
    sem_r0_b = np.zeros((len(r0_b), SEMANTIC_EVIDENCE_V4_DIM), dtype=np.float32)
    sem_r0_b[:, 22] = np.log1p(rng.integers(1, 80, size=len(r0_b)))
    sem_r0_b[:, 23] = np.log1p(rng.integers(0, 30, size=len(r0_b)))
    sem_r0_b[:, 26] = rng.uniform(0.6, 1.0, size=len(r0_b))
    sem_r0_b[:, 27] = 1.0
    add_block("neutral_benign", r0_b, sem_r0_b, 0.0)

    # R1: Verified-benign JS / empty no-op JS rescue (e.g. B06 app.alert, E09 empty "", benign AcroForm format JS)
    r1_a = rng.choice(high_struct_idx, size=k // 2, replace=True)
    r1_b = rng.choice(ben_idx, size=k - len(r1_a), replace=True)
    r1 = np.concatenate((r1_a, r1_b))
    z_r1 = s_logits[r1].copy()
    z_r1[len(r1_a) :] = rng.uniform(-3.0, 5.5, size=len(r1_b)).astype(np.float32)
    sem_r1 = np.zeros((k, SEMANTIC_EVIDENCE_V4_DIM), dtype=np.float32)
    sem_r1[:, 0] = 1.0
    sem_r1[:, 1] = 1.0
    is_noop = rng.random(k) < 0.35
    nc_r1 = np.where(is_noop, rng.integers(0, 2, size=k), rng.integers(3, 55, size=k)).astype(np.float32)
    dp_r1 = np.where(is_noop, np.minimum(nc_r1, 1.0), rng.integers(2, 8, size=k)).astype(np.float32)
    lp_r1 = np.where((~is_noop) & (rng.random(k) < 0.20), rng.integers(1, 3, size=k), 0).astype(np.float32)
    sem_r1[:, 2] = np.minimum(np.log1p(nc_r1), 10.0)
    sem_r1[:, 3] = np.minimum(np.log1p(dp_r1), 6.0)
    sem_r1[:, 4] = np.minimum(np.log1p(lp_r1), 6.0)
    sem_r1[:, 6] = np.where(nc_r1 > 0, rng.uniform(0.0, 0.35, size=k), 0.0)
    sem_r1[:, 21] = np.where(rng.random(k) < 0.30, -1.0, 0.0)
    sem_r1[:, 22] = np.minimum(np.log1p(rng.integers(1, 40, size=k)), 6.0)
    sem_r1[:, 23] = np.minimum(np.log1p(rng.integers(0, 15, size=k)), 6.0)
    sem_r1[:, 25] = rng.uniform(0.0, 0.5, size=k)
    sem_r1[:, 26] = rng.uniform(0.4, 0.8, size=k)
    sem_r1[:, 27] = 1.0
    add_block("rescue_verified_benign_js", r1, sem_r1, 0.0, z_override=z_r1)

    # R2: Verified-passive scriptless XFA (E05) & benign catalog navigation (B07, E10, benign_hex_pdf)
    r2_a = rng.choice(high_struct_idx, size=k // 2, replace=True)
    r2_b = rng.choice(ben_idx, size=k - len(r2_a), replace=True)
    r2 = np.concatenate((r2_a, r2_b))
    z_r2 = s_logits[r2].copy()
    z_r2[len(r2_a) :] = rng.uniform(-7.5, 4.5, size=len(r2_b)).astype(np.float32)
    sem_r2 = np.zeros((k, SEMANTIC_EVIDENCE_V4_DIM), dtype=np.float32)
    mode_r2 = rng.random(k)
    sem_r2[:, 9] = np.where(mode_r2 < 0.55, 1.0, 0.0)
    sem_r2[:, 21] = np.where(mode_r2 >= 0.40, -1.0, 0.0)
    sem_r2[:, 22] = np.minimum(np.log1p(rng.integers(1, 50, size=k)), 6.0)
    sem_r2[:, 23] = np.minimum(np.log1p(rng.integers(0, 20, size=k)), 6.0)
    sem_r2[:, 25] = rng.uniform(0.0, 0.5, size=k)
    sem_r2[:, 26] = rng.uniform(0.6, 1.0, size=k)
    sem_r2[:, 27] = 1.0
    add_block("rescue_passive_xfa_or_nav", r2, sem_r2, 0.0, z_override=z_r2)

    # R3: Uncorroborated passive citation / gated_fusion URLs in clean & multi-reference publisher PDFs (y=0)
    r3 = rng.choice(clean_ben_idx, size=k * 2, replace=True)
    m3 = len(r3)
    sem_r3 = np.zeros((m3, SEMANTIC_EVIDENCE_V4_DIM), dtype=np.float32)
    sub_r3 = rng.random(m3)
    # 3a (40%): gated_fusion-only URL (0.50 <= idx11 < 0.990, idx12 < 0.98, idx13=0, idx14=0) on any clean doc
    m_3a = sub_r3 < 0.40
    # 3b (35%): multi-page (>=6p, >=4 URLs) scholarly/RFC/NIST paper with 1 outlier OR-gate/suspicious citation URL
    m_3b = (sub_r3 >= 0.40) & (sub_r3 < 0.75)
    # 3c (25%): institutional/gov docket notice (2..25p, >=5 URLs, auth_ratio >= 0.20, e.g. fr-962/964) with 1 outlier URL
    m_3c = sub_r3 >= 0.75

    if m_3a.any():
        c_a = int(m_3a.sum())
        p_g = rng.choice(ben_gated_pool, size=c_a, replace=True)
        sem_r3[m_3a, 11] = 0.0
        sem_r3[m_3a, 12] = 0.0
        sem_r3[m_3a, 22] = np.minimum(np.log1p(rng.integers(1, 80, size=c_a)), 6.0)
        sem_r3[m_3a, 23] = np.minimum(np.log1p(rng.integers(1, 60, size=c_a)), 6.0)
        sem_r3[m_3a, 24] = rng.uniform(0.0, 0.8, size=c_a)
        sem_r3[m_3a, 25] = rng.uniform(0.0, 1.0, size=c_a)
        _ = p_g
    if m_3b.any():
        c_b = int(m_3b.sum())
        hi_p = np.where(
            rng.random(c_b) < 0.65,
            rng.choice(phish_or_pool, size=c_b, replace=True),
            np.maximum(rng.choice(ben_high_pool, size=c_b, replace=True), 0.95),
        )
        sem_r3[m_3b, 11] = hi_p
        sem_r3[m_3b, 12] = np.where((hi_p >= 0.991248) & (rng.random(c_b) < 0.75), hi_p, 0.0)
        sem_r3[m_3b, 13] = np.where(rng.random(c_b) < 0.65, 1.0, 0.0)
        sem_r3[m_3b, 22] = np.minimum(np.log1p(rng.integers(6, 120, size=c_b)), 6.0)
        sem_r3[m_3b, 23] = np.minimum(np.log1p(rng.integers(4, 120, size=c_b)), 6.0)
        sem_r3[m_3b, 24] = rng.uniform(0.05, 0.85, size=c_b)
        sem_r3[m_3b, 25] = rng.uniform(0.0, 0.75, size=c_b)
    if m_3c.any():
        c_c = int(m_3c.sum())
        hi_c = np.where(
            rng.random(c_c) < 0.60,
            rng.choice(phish_or_pool, size=c_c, replace=True),
            rng.choice(phish_mid_pool, size=c_c, replace=True),
        )
        sem_r3[m_3c, 11] = np.where(rng.random(c_c) < 0.8, hi_c, 0.0)
        sem_r3[m_3c, 12] = np.where(hi_c >= 0.991, hi_c, 0.0)
        sem_r3[m_3c, 13] = np.where(rng.random(c_c) < 0.75, 1.0, 0.0)
        sem_r3[m_3c, 22] = np.minimum(np.log1p(rng.integers(2, 30, size=c_c)), 6.0)
        sem_r3[m_3c, 23] = np.minimum(np.log1p(rng.integers(5, 45, size=c_c)), 6.0)
        sem_r3[m_3c, 24] = rng.uniform(0.20, 0.90, size=c_c)
        sem_r3[m_3c, 25] = rng.uniform(0.0, 0.60, size=c_c)
    sem_r3[:, 21] = np.where(rng.random(m3) < 0.15, -1.0, 0.0)
    sem_r3[:, 26] = rng.uniform(0.6, 1.0, size=m3)
    sem_r3[:, 27] = 1.0
    add_block("benign_publisher_citation_uris", r3, sem_r3, 0.0)

    # R4: Malicious / unverified JS & 50-page link-padded JS threats (B17, A02, E04, GroupD, eval('1'), next-chain, unavailable JS)
    r4_a = rng.choice(mal_idx, size=k // 2, replace=True)
    r4_b = rng.choice(clean_ben_idx, size=k - len(r4_a), replace=True)
    r4 = np.concatenate((r4_a, r4_b))
    z_r4 = s_logits[r4].copy()
    z_r4[len(r4_a) :] = rng.uniform(-6.5, 0.5, size=len(r4_b)).astype(np.float32)
    sem_r4 = np.zeros((k, SEMANTIC_EVIDENCE_V4_DIM), dtype=np.float32)
    sem_r4[:, 0] = 1.0
    sem_r4[:, 1] = 0.0
    unavail_js = rng.random(k) < 0.12
    tiny_unver_js = (~unavail_js) & (rng.random(k) < 0.25)
    nc_r4 = np.where(
        unavail_js,
        0.0,
        np.where(tiny_unver_js, rng.integers(1, 10, size=k), rng.integers(8, 500, size=k)),
    ).astype(np.float32)
    dp_r4 = np.where(
        unavail_js,
        0.0,
        np.where(tiny_unver_js, rng.integers(1, 5, size=k), rng.integers(3, 25, size=k)),
    ).astype(np.float32)
    sem_r4[:, 2] = np.minimum(np.log1p(nc_r4), 10.0)
    sem_r4[:, 3] = np.minimum(np.log1p(dp_r4), 6.0)
    has_lp = (~unavail_js) & (~tiny_unver_js) & (rng.random(k) < 0.60)
    sem_r4[:, 4] = np.where(has_lp, np.minimum(np.log1p(rng.integers(1, 15, size=k)), 6.0), 0.0)
    sem_r4[:, 5] = np.where(
        (~unavail_js) & (~tiny_unver_js) & (rng.random(k) < 0.60),
        np.minimum(np.log1p(rng.integers(1, 20, size=k)), 6.0),
        0.0,
    )
    sem_r4[:, 6] = np.where(nc_r4 > 0, rng.uniform(0.05, 0.55, size=k), 0.0)
    sem_r4[:, 7] = np.where(
        (~unavail_js) & (rng.random(k) < 0.65),
        np.minimum(np.log1p(rng.integers(1, 6, size=k)), 5.0),
        0.0,
    )
    sem_r4[:, 8] = np.where((~unavail_js) & (rng.random(k) < 0.20), 1.0, 0.0)
    sem_r4[:, 22] = np.minimum(np.log1p(rng.integers(1, 120, size=k)), 6.0)
    sem_r4[:, 23] = np.minimum(np.log1p(rng.integers(0, 160, size=k)), 6.0)
    sem_r4[:, 24] = rng.uniform(0.0, 0.7, size=k)
    sem_r4[:, 25] = rng.uniform(0.0, 0.9, size=k)
    sem_r4[:, 26] = rng.uniform(0.2, 0.9, size=k)
    sem_r4[:, 27] = np.where(unavail_js, 0.0, 1.0)
    add_block("threat_js_and_padded_js", r4, sem_r4, 1.0, z_override=z_r4)

    # R5: Interactive URI / QR / Corroborated Phishing Threats (A03, 6 bare OR-gate links, QR lures, multi-page lures)
    r5 = rng.choice(clean_ben_idx, size=k * 2, replace=True)
    m5 = len(r5)
    sem_r5 = np.zeros((m5, SEMANTIC_EVIDENCE_V4_DIM), dtype=np.float32)
    sub_r5 = rng.random(m5)
    # 5a (55%): 1..5 page non-institutional interactive phishing link (OR-gate >= 0.985 and/or interactive_susp=1)
    m_5a = sub_r5 < 0.55
    # 5b (45%): Corroborated phishing / QR / JS-launchURL / SubmitForm at ANY page count & ANY auth_ratio
    m_5b = ~m_5a

    if m_5a.any():
        c_5a = int(m_5a.sum())
        v_mode = rng.random(c_5a)
        p_or = rng.choice(phish_or_pool, size=c_5a, replace=True)
        # Cover: (i) both OR-gate + interactive_susp (A03), (ii) OR-gate only (gradio.live, malware-loader.biz),
        # (iii) interactive_susp typosquat only with low ML prob (rnicrosoftcloud.org)
        only_or = v_mode < 0.35
        only_susp = (v_mode >= 0.35) & (v_mode < 0.65)
        both_5a = v_mode >= 0.65
        sem_r5[m_5a, 11] = np.where(
            only_susp, np.where(rng.random(c_5a) < 0.4, rng.choice(phish_mid_pool, size=c_5a), 0.0), p_or
        )
        sem_r5[m_5a, 12] = np.where(only_susp, 0.0, p_or)
        sem_r5[m_5a, 13] = np.where(only_or, 0.0, 1.0)
        sem_r5[m_5a, 22] = np.minimum(np.log1p(rng.integers(1, 6, size=c_5a)), 6.0)
        sem_r5[m_5a, 23] = np.minimum(np.log1p(rng.integers(1, 8, size=c_5a)), 6.0)
        sem_r5[m_5a, 24] = 0.0
        sem_r5[m_5a, 25] = rng.uniform(0.0, 0.6, size=c_5a)
        _ = both_5a
    if m_5b.any():
        c_5b = int(m_5b.sum())
        qr_hit = rng.random(c_5b) < 0.35
        sem_r5[m_5b, 14] = np.where(qr_hit & (rng.random(c_5b) < 0.3), 0.0, 1.0)
        sem_r5[m_5b, 15] = np.where(qr_hit, 1.0, 0.0)
        use_gated_b = rng.random(c_5b) < 0.45
        p_b = np.where(
            use_gated_b,
            rng.choice(ben_gated_pool, size=c_5b, replace=True),
            rng.choice(phish_or_pool, size=c_5b, replace=True),
        )
        sem_r5[m_5b, 11] = np.where(rng.random(c_5b) < 0.85, p_b, 0.0)
        sem_r5[m_5b, 12] = np.where((~use_gated_b) & (rng.random(c_5b) < 0.6), p_b, 0.0)
        sem_r5[m_5b, 13] = np.where(rng.random(c_5b) < 0.7, 1.0, 0.0)
        sem_r5[m_5b, 18] = np.where(use_gated_b & (rng.random(c_5b) < 0.5), 1.0, 0.0)
        sem_r5[m_5b, 22] = np.minimum(np.log1p(rng.integers(1, 100, size=c_5b)), 6.0)
        sem_r5[m_5b, 23] = np.minimum(np.log1p(rng.integers(1, 80, size=c_5b)), 6.0)
        sem_r5[m_5b, 24] = rng.uniform(0.0, 0.85, size=c_5b)
        sem_r5[m_5b, 25] = rng.uniform(0.0, 0.8, size=c_5b)
    # Include adversarial co-occurrence with benign JS / passive XFA (20%)
    adv_5 = rng.random(m5) < 0.20
    sem_r5[adv_5, 0] = 1.0
    sem_r5[adv_5, 1] = 0.0
    sem_r5[adv_5, 2] = np.log1p(7.0)
    sem_r5[:, 26] = rng.uniform(0.4, 1.0, size=m5)
    sem_r5[:, 27] = 1.0
    add_block("threat_uri_and_qr_phishing", r5, sem_r5, 1.0)

    # R6: Active Non-JS & Binary/Parser/Codec/Polyglot/HexEscape/XFA/Signature Threats (across both clean and high-struct bases)
    r6_a = rng.choice(clean_ben_idx, size=k, replace=True)
    r6_b = rng.choice(high_struct_idx, size=k, replace=True)
    r6 = np.concatenate((r6_a, r6_b))
    m6 = len(r6)
    z_r6 = s_logits[r6].copy()
    z_r6[len(r6_a) :] = rng.uniform(-5.0, 10.0, size=len(r6_b)).astype(np.float32)
    sem_r6 = np.zeros((m6, SEMANTIC_EVIDENCE_V4_DIM), dtype=np.float32)
    threat_cols = (10, 16, 17, 18, 19, 20, 21)
    chosen_col = rng.choice(threat_cols, size=m6)
    for col_id in threat_cols:
        sem_r6[chosen_col == col_id, col_id] = 1.0
    combo = rng.random(m6) < 0.25
    sem_r6[combo, 21] = 1.0
    adv_js = rng.random(m6) < 0.30
    sem_r6[adv_js, 0] = 1.0
    sem_r6[adv_js, 1] = 0.0
    sem_r6[adv_js, 2] = np.log1p(rng.integers(2, 30, size=m6)).astype(np.float32)[adv_js]
    sem_r6[adv_js, 3] = np.log1p(rng.integers(2, 8, size=m6)).astype(np.float32)[adv_js]
    sem_r6[:, 22] = np.minimum(np.log1p(rng.integers(1, 100, size=m6)), 6.0)
    sem_r6[:, 23] = np.minimum(np.log1p(rng.integers(0, 60, size=m6)), 6.0)
    sem_r6[:, 24] = rng.uniform(0.0, 0.8, size=m6)
    sem_r6[:, 25] = rng.uniform(0.0, 0.8, size=m6)
    sem_r6[:, 26] = rng.uniform(0.2, 1.0, size=m6)
    sem_r6[:, 27] = rng.uniform(0.0, 1.0, size=m6) > 0.15
    add_block("threat_non_js_and_evasion", r6, sem_r6, 1.0, z_override=z_r6)

    cat_idx = np.concatenate(rows_idx)
    cat_sem = np.concatenate(sem_list, axis=0)
    cat_act = np.concatenate(act_list, axis=0)
    cat_y = np.concatenate(y_list, axis=0)

    z_struct_full = latents["struct_logits"][cat_idx].copy()
    offset = 0
    for r_idx_part, z_ov in zip(rows_idx, z_override_list, strict=True):
        m_part = len(r_idx_part)
        if z_ov is not None:
            z_struct_full[offset : offset + m_part] = z_ov
        offset += m_part

    return {
        "e_tab": latents["e_tab"][cat_idx],
        "e_graph": latents["e_graph"][cat_idx],
        "e_ir": latents["e_ir"][cat_idx],
        "mod_mask": latents["mod_mask"][cat_idx],
        "fused": latents["fused"][cat_idx],
        "struct_logits": z_struct_full,
        "tab_aux_logits": latents["tab_aux_logits"][cat_idx],
        "graph_aux_logits": latents["graph_aux_logits"][cat_idx],
        "ir_aux_logits": latents["ir_aux_logits"][cat_idx],
        "sem_x": cat_sem,
        "sem_active": cat_act,
        "y": cat_y,
        "regimes": np.asarray(regime_names),
    }


def _forward_integrator_batch(
    model: PDFTransGraphV4,
    ds: dict[str, np.ndarray],
    batch: np.ndarray,
    device: torch.device,
) -> torch.Tensor:
    assert model.semantic_integrator is not None
    z_uni, _, _ = model.semantic_integrator(
        torch.from_numpy(ds["e_tab"][batch]).to(device),
        torch.from_numpy(ds["e_graph"][batch]).to(device),
        torch.from_numpy(ds["e_ir"][batch]).to(device),
        torch.from_numpy(ds["mod_mask"][batch]).to(device),
        torch.from_numpy(ds["fused"][batch]).to(device),
        torch.from_numpy(ds["struct_logits"][batch]).to(device),
        torch.from_numpy(ds["tab_aux_logits"][batch]).to(device),
        torch.from_numpy(ds["graph_aux_logits"][batch]).to(device),
        torch.from_numpy(ds["ir_aux_logits"][batch]).to(device),
        torch.from_numpy(ds["sem_x"][batch]).to(device),
        torch.from_numpy(ds["sem_active"][batch]).to(device),
    )
    return z_uni


@torch.inference_mode()
def _eval_multimodal_dataset(
    model: PDFTransGraphV4,
    ds: dict[str, np.ndarray],
    temp: float,
    thr: float,
    device: torch.device,
) -> dict[str, Any]:
    model.eval()
    n = len(ds["y"])
    out_logits = np.empty((n,), dtype=np.float32)
    for s in range(0, n, 512):
        b = np.arange(s, min(n, s + 512))
        out_logits[b] = _forward_integrator_batch(model, ds, b, device).cpu().numpy()
    probs = apply_temperature(out_logits, temp)
    y = ds["y"].astype(np.int64)
    preds = (probs >= thr).astype(np.int64)
    per_regime: dict[str, Any] = {}
    for rname in sorted(set(ds["regimes"].tolist())):
        mask = ds["regimes"] == rname
        yr = y[mask]
        pr = probs[mask]
        zr = out_logits[mask]
        per_regime[rname] = {
            "count": int(mask.sum()),
            "accuracy": float((preds[mask] == yr).mean()),
            "mean_prob": float(pr.mean()),
            "min_logit": float(zr.min()),
            "max_logit": float(zr.max()),
        }
    val_bce = float(
        F.binary_cross_entropy_with_logits(
            torch.from_numpy(out_logits) / float(temp),
            torch.from_numpy(ds["y"]),
        ).item()
    )
    return {
        "count": n,
        "accuracy": float((preds == y).mean()),
        "f1_macro": float(f1_score(y, preds, average="macro")),
        "pr_auc": float(average_precision_score(y, probs)),
        "roc_auc": float(roc_auc_score(y, probs)),
        "bce": val_bce,
        "per_regime": per_regime,
    }


def train_unified_seed(
    seed: int,
    stage1_art_dir: Path,
    stage1_rec: dict[str, Any],
    tr_latents: dict[str, np.ndarray],
    tr_labels: np.ndarray,
    va_latents: dict[str, np.ndarray],
    va_labels: np.ndarray,
    url_pools: dict[str, np.ndarray],
    device: torch.device,
    *,
    epochs: int = 28,
    batch_size: int = 256,
    samples_per_regime: int = 2400,
) -> tuple[PDFTransGraphV4, RobustTransform, dict[str, Any]]:
    set_all_seeds(seed)
    stage1_model, transform = load_checkpoint(stage1_art_dir, stage1_rec, device)
    base_cfg_dict = stage1_model.config.to_dict()
    unified_cfg = TransGraphV4Config(
        **base_cfg_dict,
        enable_semantic_modality=True,
        semantic_dim=SEMANTIC_EVIDENCE_V4_DIM,
    )
    model = PDFTransGraphV4(unified_cfg).to(device)
    missing, unexpected = model.load_state_dict(stage1_model.state_dict(), strict=False)
    if unexpected or any(not k.startswith("semantic_integrator.") for k in missing):
        raise ValueError(f"unexpected_state_dict_mismatch:{missing}:{unexpected}")

    for name, param in model.named_parameters():
        param.requires_grad_(name.startswith("semantic_integrator."))

    assert model.semantic_integrator is not None
    opt = torch.optim.AdamW(model.semantic_integrator.parameters(), lr=1.5e-3, weight_decay=1e-4)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=epochs)

    temp = float(stage1_rec["temperature"])
    thr_op = float(stage1_rec["thresholds"]["thr_val_calib"])

    val_rng = np.random.default_rng(seed + 909)
    val_ds = _synthesize_multimodal_epoch_dataset(
        va_latents, va_labels, url_pools, val_rng, is_val=True, samples_per_regime=800
    )

    tr_rng = np.random.default_rng(seed + 505)
    best_score = -np.inf
    best_epoch = 0
    best_state: dict[str, torch.Tensor] | None = None
    best_val_diag: dict[str, Any] = {}

    ben_margin_z = -7.2 * temp
    mal_margin_z = 9.0 * temp

    for epoch in range(1, epochs + 1):
        model.eval()
        model.semantic_integrator.train()
        tr_ds = _synthesize_multimodal_epoch_dataset(
            tr_latents, tr_labels, url_pools, tr_rng, is_val=False, samples_per_regime=samples_per_regime
        )
        n_tr = len(tr_ds["y"])
        perm = tr_rng.permutation(n_tr)
        for s in range(0, n_tr, batch_size):
            b = perm[s : s + batch_size]
            opt.zero_grad(set_to_none=True)
            z_uni = _forward_integrator_batch(model, tr_ds, b, device)
            yb = torch.from_numpy(tr_ds["y"][b]).to(device)
            active_ev = torch.from_numpy(
                np.abs(tr_ds["sem_x"][b, :SEMANTIC_EVIDENCE_ACTIVE_DIM]).sum(axis=1) > 1e-6
            ).to(device)
            bce = F.binary_cross_entropy_with_logits(z_uni / temp, yb)
            ben_mask = (yb < 0.5) & active_ev
            mal_mask = (yb > 0.5) & active_ev
            hinge_ben = (F.relu(z_uni[ben_mask] - ben_margin_z) ** 2).mean() if ben_mask.any() else z_uni.new_zeros(())
            hinge_mal = (F.relu(mal_margin_z - z_uni[mal_mask]) ** 2).mean() if mal_mask.any() else z_uni.new_zeros(())
            loss = bce + 0.08 * hinge_ben + 0.08 * hinge_mal
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.semantic_integrator.parameters(), 1.0, error_if_nonfinite=True)
            opt.step()
        sched.step()

        val_diag = _eval_multimodal_dataset(model, val_ds, temp, thr_op, device)
        score = 0.60 * val_diag["f1_macro"] + 0.40 * val_diag["pr_auc"] - 0.05 * val_diag["bce"]
        if score > best_score:
            best_score = score
            best_epoch = epoch
            best_val_diag = val_diag
            best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}

    assert best_state is not None
    model.load_state_dict(best_state)
    model.eval()

    # Verify exact zero-activity identity property on neutral batch
    neutral_check = np.zeros((16, SEMANTIC_EVIDENCE_V4_DIM), dtype=np.float32)
    neutral_check[:, 22] = 2.0
    neutral_check[:, 26] = 0.8
    neutral_check[:, 27] = 1.0
    with torch.no_grad():
        z_chk, g_chk, s_chk = model.semantic_integrator(
            torch.from_numpy(va_latents["e_tab"][:16]).to(device),
            torch.from_numpy(va_latents["e_graph"][:16]).to(device),
            torch.from_numpy(va_latents["e_ir"][:16]).to(device),
            torch.from_numpy(va_latents["mod_mask"][:16]).to(device),
            torch.from_numpy(va_latents["fused"][:16]).to(device),
            torch.from_numpy(va_latents["struct_logits"][:16]).to(device),
            torch.from_numpy(va_latents["tab_aux_logits"][:16]).to(device),
            torch.from_numpy(va_latents["graph_aux_logits"][:16]).to(device),
            torch.from_numpy(va_latents["ir_aux_logits"][:16]).to(device),
            torch.from_numpy(neutral_check).to(device),
            torch.ones((16, 1), device=device, dtype=torch.float32),
        )
        max_neutral_diff = float((z_chk.cpu() - torch.from_numpy(va_latents["struct_logits"][:16])).abs().max().item())
    if max_neutral_diff != 0.0:
        raise RuntimeError(f"neutral_zero_activity_mask_violated:{max_neutral_diff}")

    return (
        model,
        transform,
        {
            "seed": seed,
            "stage1_best_epoch": stage1_rec["best_epoch"],
            "stage2_best_epoch": best_epoch,
            "val_select_multimodal_score": best_score,
            "val_select_multimodal_diagnostics": best_val_diag,
            "max_neutral_struct_abs_diff": max_neutral_diff,
            "temperature": temp,
            "thresholds": stage1_rec["thresholds"],
            "achieved_val_calib_fpr": stage1_rec["achieved_val_calib_fpr"],
        },
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seeds", type=int, nargs="+", default=[42, 43, 44, 45, 46])
    parser.add_argument("--epochs", type=int, default=28)
    parser.add_argument("--batch-size", type=int, default=256)
    parser.add_argument("--samples-per-regime", type=int, default=2400)
    args = parser.parse_args()

    t0 = time.perf_counter()
    git_rev = subprocess.check_output(["git", "rev-parse", "--short=12", "HEAD"], cwd=REPO, text=True).strip()
    now = datetime.now(timezone.utc)
    run_id = f"run_{now:%Y%m%dT%H%M%S%fZ}_{git_rev}"
    exp_dir = REPO / "reports/experiments/transgraph_v4_2" / run_id
    art_dir = POOL_ROOT / "transgraph_v4_2" / run_id
    exp_dir.mkdir(parents=True, exist_ok=False)
    art_dir.mkdir(parents=True, exist_ok=False)

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    torch.set_num_threads(min(torch.get_num_threads(), 4))
    print(f"[transgraph_v4_2] Starting 5-seed unified training on {device} (run={run_id})...", flush=True)

    pool = DEFAULT_POOL if DEFAULT_POOL.is_file() else POOL_ROOT / "pooled.jsonl.gz"
    paths = {
        "pool": pool,
        "tabular": DEFAULT_TABULAR,
        "label_view": DEFAULT_LABEL_VIEW,
        "split_view": DEFAULT_SPLIT_VIEW,
        "controls": DEFAULT_CONTROLS,
        "benign_supplement": DEFAULT_SUPP,
        "byte_stress": DEFAULT_STRESS,
    }
    hashes = {name: digest(path) for name, path in paths.items()}
    prior_lock = LOCKED_V3 / "locked_methodology.json"
    if prior_lock.is_file():
        for name, expected in read_json(prior_lock)["inputs_sha256"].items():
            if hashes[name] != expected:
                raise ValueError(f"locked_training_input_changed:{name}")
    ood_inputs, ood_hashes = load_subset(DEFAULT_EXPORT, DEFAULT_REFERENCE, hashes)
    hashes.update(ood_hashes)

    url_pools, uri_provenance = _load_leak_free_url_prob_pools()
    stress_rows, stress_raw, stress_graphs = load_stress()
    control_names, control_raw, control_graphs, _ = _load_controls(DEFAULT_CONTROLS)

    corpus: CSRGraphCorpus = load_pooled_corpus(
        pool_path=pool,
        tabular_path=DEFAULT_TABULAR,
        label_view_path=DEFAULT_LABEL_VIEW,
        split_view_path=DEFAULT_SPLIT_VIEW,
        benign_supplement_path=DEFAULT_SUPP,
    )
    scoreable = np.isfinite(corpus.raw_73[:, REGIME_B_INDICES]).all(axis=1)
    train_mask = (corpus.roles == "train") & scoreable
    train_rows = np.flatnonzero(train_mask & (corpus.labels >= 0))
    select_rows = np.flatnonzero(corpus.roles == "val_select")
    calib_rows = np.flatnonzero(corpus.roles == "val_calib")
    test_rows = np.flatnonzero(corpus.roles == "test_internal")

    graphs, ir, active = precompute_corpus(corpus)
    transform_ref = RobustTransform.fit(corpus.raw_73[train_mask], roles=["train"] * int(train_mask.sum()))
    tab, _, _, _ = slice_regime_inputs(*transform_ref.transform(corpus.raw_73), "regime_b")

    stage1_locks: dict[str, Any] = {}
    for seed in args.seeds:
        s1_run, s1_art, s1_rec = _load_stage1_seed_record(seed)
        stage1_locks[str(seed)] = {
            "source_run": s1_run.name,
            "weights_sha256": s1_rec["artifacts"][s1_rec["weights_file"]],
            "scaler_sha256": s1_rec["artifacts"][s1_rec["scaler_file"]],
        }

    methodology = exp_dir / "locked_methodology.json"
    write_json(
        methodology,
        {
            "generated_utc": now.isoformat(),
            "revision": git_rev,
            "device": str(device),
            "program_sha256": digest(Path(__file__)),
            "primary_arm": UNIFIED_ARM,
            "semantic_feature_names": list(SEMANTIC_EVIDENCE_V4_NAMES),
            "semantic_dim": SEMANTIC_EVIDENCE_V4_DIM,
            "semantic_active_dim": SEMANTIC_EVIDENCE_ACTIVE_DIM,
            "inputs_sha256": hashes,
            "stage1_v4_1_checkpoints": stage1_locks,
            "uri_split_provenance": uri_provenance,
            "seeds": args.seeds,
            "epochs": args.epochs,
            "batch_size": args.batch_size,
            "samples_per_regime": args.samples_per_regime,
            "regression_provenance": REGRESSION_DISCLOSURE,
            "selection": "0.60 * F1_macro + 0.40 * PR_AUC - 0.05 * BCE on Val_Select multimodal validation suite",
            "calibration": (
                "Stage-1 temperature and Val_Calib (2,152 rows) Mondrian conformal preserved identically on "
                "neutral files via branchless zero-activity mask; zero policy_fusion overrides."
            ),
        },
    )

    test_y, test_bc = corpus.labels[test_rows], corpus.is_bc[test_rows]
    cal_y = corpus.labels[calib_rows]
    pad_rows = test_rows[test_bc & (test_y == 1)]
    pad_raw = corpus.raw_73[pad_rows].copy()
    _resource_limit_features(pad_raw, np.ones(len(pad_rows), dtype=bool))

    seed_records: list[dict[str, Any]] = []
    for seed in args.seeds:
        _, s1_art, s1_rec = _load_stage1_seed_record(seed)
        s1_model, _ = load_checkpoint(s1_art, s1_rec, device)
        tr_latents = _extract_structural_latents(s1_model, graphs, ir, active, tab, train_rows, device)
        va_latents = _extract_structural_latents(s1_model, graphs, ir, active, tab, select_rows, device)
        ca_latents = _extract_structural_latents(s1_model, graphs, ir, active, tab, calib_rows, device)

        model, saved_transform, meta = train_unified_seed(
            seed,
            s1_art,
            s1_rec,
            tr_latents,
            corpus.labels[train_rows],
            va_latents,
            corpus.labels[select_rows],
            url_pools,
            device,
            epochs=args.epochs,
            batch_size=args.batch_size,
            samples_per_regime=args.samples_per_regime,
        )

        weights_p = art_dir / f"v4_2_seed{seed}.npz"
        config_p = art_dir / f"v4_2_config_seed{seed}.json"
        scaler_p = art_dir / f"robust_transform_seed{seed}.npz"
        save_v4_weights_npz(model, weights_p)
        write_json(config_p, model.config.to_dict())
        np.savez_compressed(
            scaler_p, center=saved_transform.center, scale=saved_transform.scale, available=saved_transform.available
        )

        reloaded = PDFTransGraphV4(TransGraphV4Config(**read_json(config_p))).to(device).eval()
        load_v4_weights_npz(reloaded, weights_p, map_location=device)

        temp = float(meta["temperature"])
        thrs = meta["thresholds"]
        thr_op = float(thrs["thr_val_calib"])

        cal_rng = np.random.default_rng(seed + 1313)
        cal_mm_ds = _synthesize_multimodal_epoch_dataset(
            ca_latents, cal_y, url_pools, cal_rng, is_val=True, samples_per_regime=600
        )
        cal_mm_diag = _eval_multimodal_dataset(reloaded, cal_mm_ds, temp, thr_op, device)

        test_logits, mod_w = predict_v4_logits(reloaded, graphs, ir, active, tab, test_rows, device)
        test_probs = apply_temperature(test_logits, temp)
        control_probs = apply_temperature(
            predict_v4_custom(reloaded, saved_transform, control_raw, control_graphs, device)[0], temp
        )
        stress_probs = apply_temperature(
            predict_v4_custom(reloaded, saved_transform, stress_raw, stress_graphs, device)[0], temp
        )
        pad_probs = apply_temperature(
            predict_v4_custom(reloaded, saved_transform, pad_raw, [None] * len(pad_rows), device)[0], temp
        )

        cal_logits_canon, _ = predict_v4_logits(reloaded, graphs, ir, active, tab, calib_rows, device)
        cal_probs_canon = np.asarray(apply_temperature(cal_logits_canon, temp), dtype=np.float64)
        conf_eval = MondrianConformalEvaluator.fit_from_calibration(cal_probs_canon, cal_y)
        test_conf = [conf_eval.evaluate(float(p)) for p in test_probs]
        singletons = [
            (("MALICIOUS" if int(y) == 1 else "BENIGN") == ev["prediction_set"][0])
            for y, ev in zip(test_y, test_conf, strict=True)
            if len(ev["prediction_set"]) == 1
        ]

        rec = {
            **meta,
            "parameter_count": int(sum(p.numel() for p in reloaded.parameters())),
            "val_calib_multimodal_diagnostics": cal_mm_diag,
            "conformal_test_singleton_rate": len(singletons) / len(test_conf),
            "conformal_test_singleton_accuracy": sum(singletons) / max(len(singletons), 1),
            "artifacts": {p.name: digest(p) for p in (weights_p, config_p, scaler_p)},
            "weights_file": weights_p.name,
            "config_file": config_p.name,
            "scaler_file": scaler_p.name,
            "test_all": compute_slice_metrics(test_y, test_probs, thr_op, thrs["thr_fpr1"]),
            "test_bc": compute_slice_metrics(test_y[test_bc], test_probs[test_bc], thr_op, thrs["thr_fpr1"]),
            "mean_modality_weights_test": mod_w.mean(axis=0).tolist(),
            "reviewed_controls_alerts_thr_f1": int((control_probs >= thr_op).sum()),
            "reviewed_controls": dict(zip(control_names, control_probs.tolist(), strict=True)),
            "byte_stress": stress_report(stress_rows, stress_probs, thr_op),
            "pad_dilute_count": len(pad_rows),
            "pad_dilute_recall": float((pad_probs >= thr_op).mean()),
        }
        seed_records.append(rec)
        print(
            f"[transgraph_v4_2] Seed {seed}: stage2_epoch={meta['stage2_best_epoch']} "
            f"val_mm_acc={meta['val_select_multimodal_diagnostics']['accuracy'] * 100:.2f}% "
            f"test_acc={rec['test_all']['thr_f1_macro']['accuracy'] * 100:.3f}% "
            f"params={rec['parameter_count']:,}",
            flush=True,
        )

    checkpoint_p = exp_dir / "checkpoint_lock.json"
    write_json(
        checkpoint_p,
        {
            "locked_methodology_sha256": digest(methodology),
            "arms": {UNIFIED_ARM: seed_records},
        },
    )

    canonical = next((r for r in seed_records if r["seed"] == 42), seed_records[0])
    ood_model, ood_transform = load_checkpoint(art_dir, canonical, device)
    ood_tracks = score_tracks(ood_model, ood_transform, canonical, ood_inputs, device)

    summaries = [core_metrics(row) for row in seed_records]
    summary = {
        key: {
            "mean": float(np.mean([row[key] for row in summaries])),
            "std": float(np.std([row[key] for row in summaries])),
        }
        for key in summaries[0]
    }
    mm_accs = [r["val_calib_multimodal_diagnostics"]["accuracy"] for r in seed_records]
    mm_f1s = [r["val_calib_multimodal_diagnostics"]["f1_macro"] for r in seed_records]
    summary["val_calib_multimodal_accuracy"] = {"mean": float(np.mean(mm_accs)), "std": float(np.std(mm_accs))}
    summary["val_calib_multimodal_f1_macro"] = {"mean": float(np.mean(mm_f1s)), "std": float(np.std(mm_f1s))}

    metrics_payload = {
        "primary_arm": UNIFIED_ARM,
        "run_directory": exp_dir.relative_to(REPO).as_posix(),
        "artifact_directory": art_dir.relative_to(REPO).as_posix(),
        "locked_methodology_sha256": digest(methodology),
        "checkpoint_lock_sha256": digest(checkpoint_p),
        "elapsed_sec": round(time.perf_counter() - t0, 2),
        "canonical_seed": canonical["seed"],
        "seeds": seed_records,
        "summary": summary,
        "comparison_vs_locked_v3_2b": compare_locked_v3(seed_records),
        "prospective_subset_b": {"seed": canonical["seed"], "tracks": ood_tracks},
    }
    write_json(exp_dir / "metrics.json", metrics_payload)
    (OFFLINE / "current_transgraph_v4_2_run.txt").write_text(exp_dir.relative_to(REPO).as_posix(), encoding="utf-8")
    print(
        f"[transgraph_v4_2] Completed 5-seed run in {metrics_payload['elapsed_sec']:.2f}s -> {exp_dir / 'metrics.json'}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
