"""Zero-retraining node-level forensic localization evaluation for PDF-TransGraph v4.1."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import sys
import tempfile
from typing import Any

import numpy as np
import pikepdf
import torch

REPO = Path(__file__).resolve().parents[2]
if str(REPO / "src") not in sys.path:
    sys.path.insert(0, str(REPO / "src"))
if str(REPO / "production") not in sys.path:
    sys.path.insert(0, str(REPO / "production"))
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from scripts.lab import train_eval_transgraph_v4 as v4
from scripts.lab.run_problem_space_adaptive_attack import BUDGETS, raw_graphs
from scripts.lab.score_benign_ood import digest, read_json
from scripts.lab.verify_v4_1_real_pdfs import (
    PINNED_SAFE_FIXTURE_SHA256S,
    materialize_68_real_pdfs_and_cdr_cases,
)

from malpdf.evaluation.problem_space_attack import (
    _recompute_derived_raw,
    graft_benign_subtree_pair,
)
from malpdf.extraction.numeric_export import MAX_EDGES, NODE_TYPES
from malpdf.models.pdf_transgraph_v4 import PDFTransGraphV4, build_padded_graph_tensors
from malpdf.models.v4_graph_numpy import compute_dag_structural_encodings
from malpdf.scanner.ingestion import REGIME_B_INDICES, InstantPDFIngestion

SEED42_V41_RUN = REPO / "reports/experiments/transgraph_v4_1/run_20261201T142056641450Z_6ec88c0624b8"
SEEDS43_46_V41_RUN = REPO / "reports/experiments/transgraph_v4_1/run_20261201T144944940729Z_6ec88c0624b8"
V40_ABLATION_RUN = REPO / "reports/experiments/transgraph_v4/run_20261125T205245987520Z_ff03f69b39e7"
DEFAULT_OUT_DIR = REPO / "reports/experiments/transgraph_v4_1/topk_localization_20261203"


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _snapshot_protected_files() -> dict[str, str]:
    paths = sorted(
        list((REPO / "production/models").glob("*"))
        + list((REPO / "production/configs").glob("*"))
        + [
            REPO / "configs/transgraph_v4_contract.json",
            REPO / "configs/conformal_calibration_v4.json",
            REPO / "configs/pdf_signature_rules.json",
            REPO / "scripts/lab/score_v4_external_holdout.py",
            REPO / "tests/test_score_v4_external_holdout.py",
        ]
    )
    return {p.relative_to(REPO).as_posix(): _sha256_file(p) for p in paths if p.is_file()}


def _write_json_atomic(path: Path, payload: dict[str, Any]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.stem}_", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
    return hashlib.sha256(raw).hexdigest()


def compute_tie_aware_localization_metrics(
    scores: Sequence[float] | np.ndarray,
    target_indices: Sequence[int],
    ks: tuple[int, ...] = (1, 3, 5),
) -> dict[str, float]:
    arr = np.asarray(scores, dtype=np.float64)
    n = int(arr.shape[0])
    if arr.ndim != 1 or n <= 0 or not np.isfinite(arr).all():
        raise ValueError("invalid_localization_score_vector")
    target_set = {int(idx) for idx in target_indices if 0 <= int(idx) < n}
    t_total = len(target_set)
    if t_total == 0:
        out = {f"hit_at_{k}": 0.0 for k in ks}
        out.update({f"set_recall_at_{k}": 0.0 for k in ks})
        out["mrr"] = 0.0
        return out

    order = np.argsort(-arr, kind="mergesort")
    sorted_scores = arr[order]
    groups: list[tuple[int, int, int]] = []
    pos = 0
    while pos < n:
        end = pos + 1
        while end < n and sorted_scores[end] == sorted_scores[pos]:
            end += 1
        a_rank = pos + 1
        b_rank = end
        t_in_group = sum(1 for idx in order[pos:end].tolist() if idx in target_set)
        groups.append((a_rank, b_rank, t_in_group))
        pos = end

    out: dict[str, float] = {}
    for k in ks:
        k_eff = min(max(int(k), 1), n)
        t_before = 0
        hit_val = 0.0
        rec_val = 0.0
        for a_rank, b_rank, t_b in groups:
            m = b_rank - a_rank + 1
            if k_eff < a_rank:
                break
            if k_eff > b_rank:
                t_before += t_b
                continue
            r = k_eff - a_rank + 1
            if t_before > 0:
                hit_val = 1.0
            elif t_b == 0:
                hit_val = 0.0
            elif r > m - t_b:
                hit_val = 1.0
            else:
                hit_val = 1.0 - (math.comb(m - t_b, r) / math.comb(m, r))
            rec_val = (float(t_before) + float(t_b) * (float(r) / float(m))) / float(t_total)
            break
        out[f"hit_at_{k}"] = float(hit_val)
        out[f"set_recall_at_{k}"] = float(rec_val)

    mrr_val = 0.0
    for a_rank, b_rank, t_b in groups:
        if t_b > 0:
            m = b_rank - a_rank + 1
            denom = math.comb(m, t_b)
            acc = 0.0
            for u in range(m - t_b + 1):
                acc += (math.comb(m - 1 - u, t_b - 1) / denom) * (1.0 / float(a_rank + u))
            mrr_val = acc
            break
    out["mrr"] = float(mrr_val)
    return out


def _rwse_16_np(num_nodes: int, es_v: np.ndarray, ed_v: np.ndarray) -> np.ndarray:
    adj = np.zeros((num_nodes, num_nodes), dtype=np.float32)
    if len(es_v) > 0:
        np.add.at(adj, (es_v, ed_v), 1.0)
    deg = adj.sum(axis=1, keepdims=True)
    transition = np.divide(adj, deg, out=np.zeros_like(adj), where=deg > 0)
    zero_rows = np.where(deg.squeeze(-1) == 0)[0]
    transition[zero_rows, zero_rows] = 1.0
    power = transition.copy()
    diag_steps = np.empty((num_nodes, 16), dtype=np.float32)
    for step_idx in range(16):
        diag_steps[:, step_idx] = np.clip(np.diag(power), 0.0, 1.0)
        if step_idx + 1 < 16:
            power = power @ transition
    return diag_steps


def reproject_mutated_graph_23d(
    nx_raw6: np.ndarray,
    nt: np.ndarray,
    es: np.ndarray,
    ed: np.ndarray,
    er: np.ndarray,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray] | None:
    n = int(len(nt))
    if n <= 0:
        return None
    raw6 = np.asarray(nx_raw6[:, :6], dtype=np.float32)
    nt_arr = np.asarray(nt, dtype=np.int64)
    es_arr = np.asarray(es, dtype=np.int64)
    ed_arr = np.asarray(ed, dtype=np.int64)
    er_arr = np.asarray(er, dtype=np.int64)
    valid = (es_arr >= 0) & (es_arr < n) & (ed_arr >= 0) & (ed_arr < n)
    es_v, ed_v, er_v = es_arr[valid][:MAX_EDGES], ed_arr[valid][:MAX_EDGES], er_arr[valid][:MAX_EDGES]

    in_deg = np.bincount(ed_v, minlength=n) if len(ed_v) > 0 else np.zeros(n, dtype=np.int64)
    orphan = ((in_deg == 0) & (nt_arr != 0)).astype(np.float32)
    rwse = _rwse_16_np(n, es_v, ed_v)
    nx_out = np.zeros((n, 23), dtype=np.float32)
    nx_out[:, :6] = raw6
    nx_out[:, 6] = orphan
    nx_out[:, 7:23] = rwse
    return nx_out, nt_arr, es_v, ed_v, er_v


def build_occluded_single_vertex_graphs(
    graph: tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray],
) -> list[tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray] | None]:
    nx, nt, es, ed, er = graph
    n = int(len(nt))
    occluded: list[tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray] | None] = []
    for rem_idx in range(n):
        if n == 1:
            occluded.append(None)
            continue
        keep = np.arange(n) != rem_idx
        remap = np.full(n, -1, dtype=np.int64)
        remap[keep] = np.arange(n - 1, dtype=np.int64)
        edge_keep = (es != rem_idx) & (ed != rem_idx)
        es_new = remap[es[edge_keep]]
        ed_new = remap[ed[edge_keep]]
        er_new = er[edge_keep]
        occluded.append(reproject_mutated_graph_23d(nx[keep, :6], nt[keep], es_new, ed_new, er_new))
    return occluded


def score_non_neural_baselines(
    graph: tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray],
) -> dict[str, np.ndarray]:
    nx, nt, es, ed, er = graph
    n = int(len(nt))
    valid = (es >= 0) & (es < n) & (ed >= 0) & (ed < n)
    es_v, ed_v = es[valid], ed[valid]
    out_deg = np.bincount(es_v, minlength=n).astype(np.float64) if len(es_v) > 0 else np.zeros(n, dtype=np.float64)
    in_deg = np.bincount(ed_v, minlength=n).astype(np.float64) if len(ed_v) > 0 else np.zeros(n, dtype=np.float64)
    _, _, _, sink_dist = compute_dag_structural_encodings(n, nt, es_v, ed_v, er[valid])
    return {
        "uniform_random": np.zeros(n, dtype=np.float64),
        "degree_size_heuristic": np.log1p(out_deg)
        + np.log1p(in_deg)
        + nx[:, 0].astype(np.float64)
        + nx[:, 2].astype(np.float64),
        "structural_cone_indicator": -sink_dist.astype(np.float64),
    }


def compute_single_pass_readout_candidates(
    h_valid: np.ndarray,
    gate_valid: np.ndarray,
    nt_valid: np.ndarray,
) -> dict[str, np.ndarray]:
    h64 = np.asarray(h_valid, dtype=np.float64)
    w64 = np.asarray(gate_valid, dtype=np.float64)
    nt_arr = np.asarray(nt_valid, dtype=np.int64)
    n_i = int(len(w64))
    if h64.ndim != 2 or h64.shape[0] != n_i or h64.shape[1] <= 0 or len(nt_arr) != n_i:
        raise ValueError("invalid_readout_candidate_inputs")
    col_max = np.max(h64, axis=0, keepdims=True)
    is_max = (h64 == col_max).astype(np.float64)
    col_ties = np.maximum(np.sum(is_max, axis=0, keepdims=True), 1.0)
    max_share = np.mean(is_max / col_ties, axis=1)
    non_root = (nt_arr != 0) & (nt_arr != 1)
    nonroot_gate = np.where(non_root, w64, -1.0)
    return {
        "attn_gate": w64.copy(),
        "neg_attn_gate": (-w64).copy(),
        "nonroot_attn_gate": nonroot_gate.astype(np.float64),
        "max_pool_share": max_share.astype(np.float64),
    }


def compute_neural_readout_and_grad_scores_batch(
    model: PDFTransGraphV4,
    tab_scaled_batch: np.ndarray,
    packed_graphs: list[tuple[np.ndarray, ...]],
    device: torch.device,
    *,
    batch_size: int = 64,
    return_readout_candidates: bool = False,
) -> tuple[list[np.ndarray], list[np.ndarray]] | tuple[list[np.ndarray], list[np.ndarray], list[dict[str, np.ndarray]]]:
    model.eval()
    ir_all, act_all = v4.packed_action_ir(packed_graphs)
    gates_out: list[np.ndarray] = []
    grads_out: list[np.ndarray] = []
    cands_out: list[dict[str, np.ndarray]] = []
    total = len(packed_graphs)
    for start in range(0, total, batch_size):
        end = min(total, start + batch_size)
        bsz = end - start
        sub_graphs = packed_graphs[start:end]
        gt = build_padded_graph_tensors(sub_graphs, device)
        (
            nx_pad,
            nt_pad,
            deg_pad,
            mask_pad,
            spd_pad,
            rel_pad,
            rd_pad,
            sd_pad,
            sum_12,
        ) = gt
        tab_t = torch.from_numpy(np.asarray(tab_scaled_batch[start:end], dtype=np.float32)).to(device)
        ir_t = torch.from_numpy(ir_all[start:end]).to(device)
        act_t = torch.from_numpy(act_all[start:end]).to(device)

        with torch.enable_grad():
            model.zero_grad(set_to_none=True)
            h_nodes, _ = model.graph_encoder.encode_padded_nodes(  # type: ignore[operator]
                nx_pad,
                nt_pad,
                deg_pad,
                mask_pad,
                spd_pad,
                rel_pad,
                rd_pad,
                sd_pad,
            )
            h_nodes.retain_grad()
            e_graph, graph_present, gate_w = model.graph_encoder.pool_encoded_nodes(  # type: ignore[operator]
                h_nodes, mask_pad, sum_12
            )
            if model.config.enable_tab:
                e_tab = model.tab_encoder(tab_t, None)
                has_tab = torch.ones((bsz,), device=device, dtype=torch.bool)
            else:
                e_tab = torch.zeros((bsz, model.config.hidden_dim), device=device, dtype=tab_t.dtype)
                has_tab = torch.zeros((bsz,), device=device, dtype=torch.bool)
            if model.config.enable_action_ir:
                e_ir = model.action_ir_encoder(ir_t)
                ir_present = act_t.to(device=device, dtype=torch.bool) & graph_present
            else:
                e_ir = torch.zeros((bsz, model.config.hidden_dim), device=device, dtype=tab_t.dtype)
                ir_present = torch.zeros((bsz,), device=device, dtype=torch.bool)
            mod_mask = torch.stack((has_tab, graph_present, ir_present), dim=-1)
            fused, _ = model.fusion((e_tab, e_graph, e_ir), mod_mask)
            logits = model.classifier(fused).squeeze(-1)
            logits.sum().backward()
            grad_h = h_nodes.grad
            if grad_h is None:
                raise RuntimeError("missing_post_encoder_gradient")
            h_np = h_nodes.detach().cpu().numpy().astype(np.float64)
            nt_np = nt_pad.detach().cpu().numpy().astype(np.int64)
            grad_prod = (grad_h * h_nodes.detach()).sum(dim=-1).detach().cpu().numpy().astype(np.float64)
            gate_np = gate_w.detach().cpu().numpy().astype(np.float64)
            for b_i, g_item in enumerate(sub_graphs):
                n_i = len(g_item[0])
                gw_i = gate_np[b_i, :n_i].copy()
                gates_out.append(gw_i)
                grads_out.append(grad_prod[b_i, :n_i].copy())
                if return_readout_candidates:
                    cands_out.append(compute_single_pass_readout_candidates(h_np[b_i, :n_i], gw_i, nt_np[b_i, :n_i]))
        model.zero_grad(set_to_none=True)
    if return_readout_candidates:
        return gates_out, grads_out, cands_out
    return gates_out, grads_out


@torch.inference_mode()
def compute_counterfactual_occlusion_scores(
    model: PDFTransGraphV4,
    tab_vec_scaled: np.ndarray,
    base_packed: tuple[np.ndarray, ...],
    occluded_packed: list[tuple[np.ndarray, ...] | None],
    device: torch.device,
    *,
    batch_size: int = 64,
) -> tuple[np.ndarray, np.ndarray]:
    model.eval()
    all_graphs: list[tuple[np.ndarray, ...] | None] = [base_packed, *occluded_packed]
    total = len(all_graphs)
    ir_all, act_all = v4.packed_action_ir(all_graphs)
    tab_rep = np.repeat(np.asarray(tab_vec_scaled[None, :], dtype=np.float32), total, axis=0)

    fused_logits = np.empty(total, dtype=np.float64)
    struct_logits = np.empty(total, dtype=np.float64)
    for start in range(0, total, batch_size):
        end = min(total, start + batch_size)
        gt = build_padded_graph_tensors(all_graphs[start:end], device)
        out = model(
            torch.from_numpy(tab_rep[start:end]).to(device),
            torch.from_numpy(ir_all[start:end]).to(device),
            torch.from_numpy(act_all[start:end]).to(device),
            *gt,
        )
        fused_logits[start:end] = out["logits"].detach().cpu().numpy().astype(np.float64)
        g_aux = out["graph_aux_logits"].detach().cpu().numpy().astype(np.float64)
        i_aux = out["ir_aux_logits"].detach().cpu().numpy().astype(np.float64)
        g_mask = out["modality_mask"][:, 1].detach().cpu().numpy().astype(np.float64)
        i_mask = out["modality_mask"][:, 2].detach().cpu().numpy().astype(np.float64)
        struct_logits[start:end] = g_mask * g_aux + i_mask * i_aux

    delta_struct = struct_logits[0] - struct_logits[1:]
    delta_fused = fused_logits[0] - fused_logits[1:]
    return delta_struct, delta_fused


def load_arm_seed_checkpoint(
    run_dir: Path,
    arm: str,
    seed_val: int,
    device: torch.device,
) -> tuple[dict[str, Any], PDFTransGraphV4, v4.RobustTransform]:
    metrics = read_json(run_dir / "metrics.json")
    _ = read_json(run_dir / "locked_methodology.json", metrics["locked_methodology_sha256"])
    checkpoint = read_json(run_dir / "checkpoint_lock.json", metrics["checkpoint_lock_sha256"])
    seed_rec = next((r for r in checkpoint["arms"][arm] if int(r["seed"]) == int(seed_val)), None)
    if seed_rec is None:
        raise ValueError(f"missing_seed_checkpoint:{arm}:{seed_val}")
    art_dir = REPO / metrics["artifact_directory"]
    model, transform = v4.load_checkpoint(art_dir, seed_rec, device)
    model.to(device).eval()
    return seed_rec, model, transform


def build_mixed_sink_203_cohort(
    corpus: Any,
    bc_mal_indices: np.ndarray,
    train_ben_indices: np.ndarray,
) -> tuple[np.ndarray, list[tuple[np.ndarray, ...]], list[list[int]]]:
    ben_graphs = raw_graphs(corpus, train_ben_indices)
    pool_fs: list[np.ndarray] = []
    pool_act: list[np.ndarray] = []
    pool_ann: list[np.ndarray] = []
    for bg in ben_graphs:
        if bg is None or len(bg[0]) == 0:
            continue
        bnx, bnt = bg[0], bg[1]
        for idx in np.flatnonzero(bnt == 7).tolist():
            pool_fs.append(bnx[idx, :6].copy())
        for idx in np.flatnonzero(bnt == 3).tolist():
            pool_act.append(bnx[idx, :6].copy())
        for idx in np.flatnonzero(bnt == 4).tolist():
            pool_ann.append(bnx[idx, :6].copy())
    if len(pool_fs) < 16 or len(pool_act) < 8 or len(pool_ann) < 8:
        raise RuntimeError("insufficient_benign_sink_donor_pool")

    rng = np.random.default_rng(20261203)
    raw_rows: list[np.ndarray] = []
    graphs_out: list[tuple[np.ndarray, ...]] = []
    targets_out: list[list[int]] = []

    mal_graphs = raw_graphs(corpus, bc_mal_indices)
    for r_idx, g in zip(bc_mal_indices.tolist(), mal_graphs, strict=True):
        if g is None or len(g[0]) == 0:
            continue
        nx, nt, es, ed, er = g
        orig_targets = np.flatnonzero((nt == 3) | (nt == 5)).tolist()
        if not orig_targets or len(nt) > 190:
            continue
        n_orig = len(nt)
        fs_sel = [pool_fs[i] for i in rng.choice(len(pool_fs), size=4, replace=False).tolist()]
        act_sel = [pool_act[i] for i in rng.choice(len(pool_act), size=2, replace=False).tolist()]
        ann_sel = [pool_ann[i] for i in rng.choice(len(pool_ann), size=2, replace=False).tolist()]
        add_raw6 = np.stack([*fs_sel, *act_sel, *ann_sel], axis=0).astype(np.float32)
        add_nt = np.array([7, 7, 7, 7, 3, 3, 4, 4], dtype=np.int64)

        obj_anchors = np.flatnonzero(nt == 8)
        cat_anchors = np.flatnonzero(nt == 0)
        page_anchors = np.flatnonzero(nt == 2)
        fs_parent = (
            int(obj_anchors[0]) if len(obj_anchors) > 0 else (int(cat_anchors[0]) if len(cat_anchors) > 0 else 0)
        )
        page_parent = int(page_anchors[0]) if len(page_anchors) > 0 else fs_parent

        add_es, add_ed, add_er = [], [], []
        for k_fs in range(4):
            add_es.append(fs_parent)
            add_ed.append(n_orig + k_fs)
            add_er.append(7)
        for k_pair in range(2):
            act_node = n_orig + 4 + k_pair
            ann_node = n_orig + 6 + k_pair
            add_es.extend([page_parent, page_parent, ann_node])
            add_ed.extend([ann_node, act_node, act_node])
            add_er.extend([7, 3, 7])

        comb_raw6 = np.concatenate((nx[:, :6], add_raw6), axis=0)
        comb_nt = np.concatenate((nt, add_nt), axis=0)
        comb_es = np.concatenate((es, np.asarray(add_es, dtype=np.int64)))
        comb_ed = np.concatenate((ed, np.asarray(add_ed, dtype=np.int64)))
        comb_er = np.concatenate((er, np.asarray(add_er, dtype=np.int64)))
        reproj = reproject_mutated_graph_23d(comb_raw6, comb_nt, comb_es, comb_ed, comb_er)
        if reproj is None:
            raise RuntimeError("unexpected_empty_reprojection")

        row_raw = np.array(corpus.raw_73[r_idx], dtype=np.float32, copy=True)
        row_raw[v4.IDX["lexical_obj"]] += 8.0
        row_raw[v4.IDX["lexical_endobj"]] += 8.0
        row_raw[v4.IDX["lexical_EmbeddedFile"]] += 4.0
        row_raw[v4.IDX["lexical_URI"]] += 2.0
        row_raw[v4.IDX["raw_size_bytes"]] += float(np.expm1(add_raw6[:, 0]).sum())
        _recompute_derived_raw(row_raw, v4.IDX)

        raw_rows.append(row_raw)
        graphs_out.append(reproj)
        targets_out.append(orig_targets)

    return np.asarray(raw_rows, dtype=np.float32), graphs_out, targets_out


def build_12_multisink_threat_pdfs(work_dir: Path, fixtures_dir: Path) -> list[tuple[str, Path]]:
    thr_path = fixtures_dir / "real_threat_document.pdf"
    if _sha256_file(thr_path) != PINNED_SAFE_FIXTURE_SHA256S["real_threat_document.pdf"]:
        raise ValueError("real_threat_fixture_sha256_mismatch")
    out_dir = work_dir / "multisink_12"
    out_dir.mkdir(parents=True, exist_ok=True)
    cases: list[tuple[str, Path]] = []
    configs = (
        ("M01_uri4_goto2", 4, 2, 0),
        ("M02_uri6_goto2", 6, 2, 0),
        ("M03_uri8_goto4", 8, 4, 0),
        ("M04_uri4_file2", 4, 0, 2),
        ("M05_uri6_file3", 6, 0, 3),
        ("M06_uri8_file4", 8, 0, 4),
        ("M07_uri4_goto2_file2", 4, 2, 2),
        ("M08_uri6_goto3_file3", 6, 3, 3),
        ("M09_uri10_goto2_file2", 10, 2, 2),
        ("M10_uri12_goto2_file2", 12, 2, 2),
        ("M11_uri6_goto4_file2_p2", 6, 4, 2),
        ("M12_uri10_goto4_file2_p2", 10, 4, 2),
    )
    for cid, n_uri, n_goto, n_file in configs:
        dst = out_dir / f"{cid}.pdf"
        with pikepdf.open(thr_path) as pdf:
            n_pages = len(pdf.pages)
            per_page: list[list[Any]] = [[] for _ in range(n_pages)]
            for k in range(n_uri):
                p_i = k % n_pages
                act = pdf.make_indirect(
                    pikepdf.Dictionary(
                        Type=pikepdf.Name.Action,
                        S=pikepdf.Name.URI,
                        URI=pikepdf.String(f"https://example.org/reference/sec-{k + 1}"),
                    )
                )
                ann = pdf.make_indirect(
                    pikepdf.Dictionary(
                        Type=pikepdf.Name.Annot,
                        Subtype=pikepdf.Name.Link,
                        Rect=pikepdf.Array([40, 700 - 14 * k, 180, 712 - 14 * k]),
                        A=act,
                    )
                )
                per_page[p_i].append(ann)
            for k in range(n_goto):
                p_i = (k + 1) % n_pages
                target_page = pdf.pages[(p_i + 1) % n_pages].obj
                act = pdf.make_indirect(
                    pikepdf.Dictionary(
                        Type=pikepdf.Name.Action,
                        S=pikepdf.Name.GoTo,
                        D=pikepdf.Array([target_page, pikepdf.Name.Fit]),
                    )
                )
                ann = pdf.make_indirect(
                    pikepdf.Dictionary(
                        Type=pikepdf.Name.Annot,
                        Subtype=pikepdf.Name.Link,
                        Rect=pikepdf.Array([200, 700 - 16 * k, 320, 712 - 16 * k]),
                        A=act,
                    )
                )
                per_page[p_i].append(ann)
            for k in range(n_file):
                p_i = k % n_pages
                ef_stream = pdf.make_stream(f"Benign appendix note {k + 1}\n".encode("ascii"))
                fs = pdf.make_indirect(
                    pikepdf.Dictionary(
                        Type=pikepdf.Name.Filespec,
                        F=pikepdf.String(f"note_{k + 1}.txt"),
                        UF=pikepdf.String(f"note_{k + 1}.txt"),
                        EF=pikepdf.Dictionary(F=ef_stream),
                    )
                )
                ann = pdf.make_indirect(
                    pikepdf.Dictionary(
                        Type=pikepdf.Name.Annot,
                        Subtype=pikepdf.Name.FileAttachment,
                        Rect=pikepdf.Array([340, 700 - 18 * k, 360, 716 - 18 * k]),
                        FS=fs,
                    )
                )
                per_page[p_i].append(ann)
            for p_i, items in enumerate(per_page):
                if items:
                    pdf.pages[p_i].Annots = pikepdf.Array(items)
            pdf.save(dst, deterministic_id=True)
        cases.append((cid, dst))
    return cases


def extract_live_pdf_graph_and_targets(
    ingestor: InstantPDFIngestion,
    pdf_path: Path,
    case_id: str,
) -> tuple[np.ndarray, tuple[np.ndarray, ...], list[int], dict[str, Any]]:
    raw_bytes = pdf_path.read_bytes()
    ingest_data = ingestor.ingest(raw_bytes)
    proj_records = [r for r in (ingest_data.get("raw_records") or [])[:200] if r.get("kind") in NODE_TYPES]
    nf = ingest_data["node_features"]
    nt = ingest_data["node_types"]
    ei = ingest_data["edge_index"]
    er = ingest_data["edge_rel"]
    nx_np = nf.detach().cpu().numpy() if hasattr(nf, "detach") else np.asarray(nf, dtype=np.float32)
    nt_np = nt.detach().cpu().numpy() if hasattr(nt, "detach") else np.asarray(nt, dtype=np.int64)
    ei_np = ei.detach().cpu().numpy() if hasattr(ei, "detach") else np.asarray(ei, dtype=np.int64)
    er_np = er.detach().cpu().numpy() if hasattr(er, "detach") else np.asarray(er, dtype=np.int64)
    if len(proj_records) != len(nt_np):
        raise RuntimeError(f"projected_record_count_mismatch:{case_id}:{len(proj_records)}!={len(nt_np)}")
    es_np = ei_np[0] if (ei_np.ndim == 2 and ei_np.shape[1] > 0) else np.zeros((0,), dtype=np.int64)
    ed_np = ei_np[1] if (ei_np.ndim == 2 and ei_np.shape[1] > 0) else np.zeros((0,), dtype=np.int64)
    graph = reproject_mutated_graph_23d(nx_np[:, :6], nt_np, es_np, ed_np, er_np)
    if graph is None:
        raise RuntimeError(f"empty_live_graph:{case_id}")

    targets: list[int] = []
    for idx, rec in enumerate(proj_records):
        eid = str(rec.get("evidence_id") or "")
        kind = str(rec.get("kind") or "")
        is_trig = bool(rec.get("is_threat_trigger"))
        if eid.startswith(("filespec:embedded_files", "filespec:annot_file_attachment")):
            continue
        if is_trig or kind == "script":
            targets.append(idx)
    if case_id == "A03_phish_uri_test" and not targets:
        targets = [
            idx
            for idx, rec in enumerate(proj_records)
            if rec.get("kind") == "action" and str(rec.get("action_type") or "") == "/URI"
        ]
    v4_raw_29 = np.asarray(ingest_data["v4_raw_feature_vec"], dtype=np.float32)
    meta = {
        "case_id": case_id,
        "num_vertices": int(len(nt_np)),
        "num_targets": int(len(targets)),
        "target_evidence_ids": [str(proj_records[i]["evidence_id"]) for i in targets],
    }
    return v4_raw_29, graph, targets, meta


def aggregate_metric_rows(rows: list[dict[str, float]], total_denominator: int | None = None) -> dict[str, Any]:
    keys = ("hit_at_1", "hit_at_3", "hit_at_5", "set_recall_at_1", "set_recall_at_3", "set_recall_at_5", "mrr")
    n_cond = len(rows)
    cond = {k: (float(np.mean([r[k] for r in rows])) if n_cond > 0 else 0.0) for k in keys}
    out: dict[str, Any] = {"conditional_count": n_cond, "conditional": cond}
    if total_denominator is not None:
        uncond = {
            k: (float(sum(r[k] for r in rows)) / float(total_denominator) if total_denominator > 0 else 0.0)
            for k in keys
        }
        out["unconditional_denominator"] = int(total_denominator)
        out["unconditional"] = uncond
    return out


def summarize_five_seeds(per_seed: dict[str, dict[str, Any]], section_key: str = "conditional") -> dict[str, Any]:
    keys = ("hit_at_1", "hit_at_3", "hit_at_5", "set_recall_at_1", "set_recall_at_3", "set_recall_at_5", "mrr")
    seeds = sorted(per_seed.keys(), key=int)
    summary: dict[str, Any] = {}
    for k in keys:
        vals = [float(per_seed[s][section_key][k]) for s in seeds]
        summary[k] = {
            "mean": float(np.mean(vals)),
            "sample_sd": float(np.std(vals, ddof=1)) if len(vals) > 1 else 0.0,
            "pop_sd": float(np.std(vals, ddof=0)),
            "min": float(np.min(vals)),
            "max": float(np.max(vals)),
            "by_seed": {s: float(per_seed[s][section_key][k]) for s in seeds},
        }
    return summary


def calibrate_readout_mode_on_val_select(
    corpus: Any,
    models_v41: dict[int, tuple[dict[str, Any], PDFTransGraphV4, v4.RobustTransform]],
    device: torch.device,
) -> tuple[dict[int, str], dict[str, Any]]:
    val_mal_idx = np.flatnonzero((corpus.roles == "val_select") & (corpus.labels == 1) & corpus.graph_present)
    train_ben_idx = np.flatnonzero((corpus.roles == "train") & (corpus.labels == 0) & corpus.graph_present)
    val_graphs_raw = raw_graphs(corpus, val_mal_idx)
    active_pos: list[int] = []
    packed_base: list[tuple[np.ndarray, ...]] = []
    targets_base: list[list[int]] = []
    for pos_i, g in enumerate(val_graphs_raw):
        if g is None or len(g[0]) == 0:
            continue
        t_idx = np.flatnonzero((g[1] == 3) | (g[1] == 5)).tolist()
        if not t_idx:
            continue
        reproj = reproject_mutated_graph_23d(g[0][:, :6], g[1], g[2], g[3], g[4])
        if reproj is None:
            continue
        active_pos.append(int(val_mal_idx[pos_i]))
        packed_base.append(v4.pack_graph(reproj))
        targets_base.append(t_idx)

    val_bc_mal_idx = np.flatnonzero(
        (corpus.roles == "val_select") & (corpus.labels == 1) & corpus.is_bc & corpus.graph_present
    )
    val_mix_raw, val_mix_graphs, val_mix_targets = build_mixed_sink_203_cohort(corpus, val_bc_mal_idx, train_ben_idx)
    packed_mix = [v4.pack_graph(g) for g in val_mix_graphs]

    candidate_names = ("attn_gate", "neg_attn_gate", "nonroot_attn_gate", "max_pool_share")
    selected_by_seed: dict[int, str] = {}
    audit_by_seed: dict[str, Any] = {}
    raw_base_73 = corpus.raw_73[np.asarray(active_pos, dtype=np.int64)]

    for seed_val, (_srec, model, tf) in sorted(models_v41.items()):
        tab_base, _, _, _ = v4.slice_regime_inputs(*tf.transform(raw_base_73), "regime_b")
        tab_mix, _, _, _ = v4.slice_regime_inputs(*tf.transform(val_mix_raw), "regime_b")
        _, _, cands_base = compute_neural_readout_and_grad_scores_batch(
            model, tab_base, packed_base, device, return_readout_candidates=True
        )
        _, _, cands_mix = compute_neural_readout_and_grad_scores_batch(
            model, tab_mix, packed_mix, device, return_readout_candidates=True
        )
        seed_scores: dict[str, Any] = {}
        best_mode = "attn_gate"
        best_tuple = (-1.0, -1.0)
        for c_name in candidate_names:
            b_rows = [
                compute_tie_aware_localization_metrics(c_dict[c_name], t_i)
                for c_dict, t_i in zip(cands_base, targets_base, strict=True)
            ]
            m_rows = [
                compute_tie_aware_localization_metrics(c_dict[c_name], t_i)
                for c_dict, t_i in zip(cands_mix, val_mix_targets, strict=True)
            ]
            b_hit1 = float(np.mean([r["hit_at_1"] for r in b_rows]))
            m_hit1 = float(np.mean([r["hit_at_1"] for r in m_rows]))
            b_mrr = float(np.mean([r["mrr"] for r in b_rows]))
            m_mrr = float(np.mean([r["mrr"] for r in m_rows]))
            composite_hit1 = 0.5 * (b_hit1 + m_hit1)
            composite_mrr = 0.5 * (b_mrr + m_mrr)
            seed_scores[c_name] = {
                "val_select_base_hit_at_1": b_hit1,
                "val_select_base_mrr": b_mrr,
                "val_select_mixed_sink_hit_at_1": m_hit1,
                "val_select_mixed_sink_mrr": m_mrr,
                "composite_hit_at_1": composite_hit1,
                "composite_mrr": composite_mrr,
            }
            if (composite_hit1, composite_mrr) > best_tuple:
                best_tuple = (composite_hit1, composite_mrr)
                best_mode = c_name
        selected_by_seed[seed_val] = best_mode
        audit_by_seed[str(seed_val)] = {
            "selected_mode": best_mode,
            "val_select_conditional_graphs": len(packed_base),
            "val_select_mixed_sink_graphs": len(packed_mix),
            "candidates": seed_scores,
        }
    return selected_by_seed, audit_by_seed


def evaluate_graph_cohort(
    raw_rows_73_or_29: np.ndarray,
    graphs: list[tuple[np.ndarray, ...] | None],
    targets_list: list[list[int]],
    models_v41: dict[int, tuple[dict[str, Any], PDFTransGraphV4, v4.RobustTransform]],
    gin_seed42: tuple[dict[str, Any], PDFTransGraphV4, v4.RobustTransform],
    device: torch.device,
    *,
    val_selected_modes: dict[int, str] | None = None,
    is_29d_direct: bool = False,
    run_occlusion_all_seeds: bool = True,
    unconditional_total: int | None = None,
) -> dict[str, Any]:
    non_neural_rows: dict[str, list[dict[str, float]]] = {
        "uniform_random": [],
        "degree_size_heuristic": [],
        "structural_cone_indicator": [],
    }
    packed_list: list[tuple[np.ndarray, ...] | None] = []
    occluded_packed_cache: list[list[tuple[np.ndarray, ...] | None]] = []
    active_indices: list[int] = []

    for idx, (g, t_idx) in enumerate(zip(graphs, targets_list, strict=True)):
        if g is None or len(g[0]) == 0 or len(t_idx) == 0:
            packed_list.append(None)
            occluded_packed_cache.append([])
            continue
        reproj = reproject_mutated_graph_23d(g[0][:, :6], g[1], g[2], g[3], g[4])
        if reproj is None:
            packed_list.append(None)
            occluded_packed_cache.append([])
            continue
        active_indices.append(idx)
        nn_scores = score_non_neural_baselines(reproj)
        for s_name, s_vec in nn_scores.items():
            non_neural_rows[s_name].append(compute_tie_aware_localization_metrics(s_vec, t_idx))
        packed = v4.pack_graph(reproj)
        packed_list.append(packed)
        occ_raw = build_occluded_single_vertex_graphs(reproj)
        occluded_packed_cache.append([v4.pack_graph(og) if og is not None else None for og in occ_raw])

    def _scaled_29_batch(transform: v4.RobustTransform) -> np.ndarray:
        sub = raw_rows_73_or_29[active_indices]
        if is_29d_direct:
            full_73 = np.zeros((len(active_indices), 73), dtype=np.float32)
            full_73[:, list(REGIME_B_INDICES)] = sub
        else:
            full_73 = np.asarray(sub, dtype=np.float32)
        tab_29, _, _, _ = v4.slice_regime_inputs(*transform.transform(full_73), "regime_b")
        return tab_29

    active_packed = [packed_list[idx] for idx in active_indices]
    assert all(p is not None for p in active_packed)
    active_packed_typed = [p for p in active_packed if p is not None]

    results: dict[str, Any] = {
        name: aggregate_metric_rows(rows, unconditional_total) for name, rows in non_neural_rows.items()
    }

    _, gin_model, gin_tf = gin_seed42
    gin_tabs = _scaled_29_batch(gin_tf)
    _, gin_grads = compute_neural_readout_and_grad_scores_batch(gin_model, gin_tabs, active_packed_typed, device)
    gin_grad_rows = [
        compute_tie_aware_localization_metrics(g_grad, targets_list[idx])
        for idx, g_grad in zip(active_indices, gin_grads, strict=True)
    ]
    gin_occ_rows: list[dict[str, float]] = []
    if run_occlusion_all_seeds:
        for pos_i, idx in enumerate(active_indices):
            g_ds, _ = compute_counterfactual_occlusion_scores(
                gin_model, gin_tabs[pos_i], active_packed_typed[pos_i], occluded_packed_cache[idx], device
            )
            gin_occ_rows.append(compute_tie_aware_localization_metrics(g_ds, targets_list[idx]))
    results["gin_tab_seed42_grad_x_h"] = aggregate_metric_rows(gin_grad_rows, unconditional_total)
    if run_occlusion_all_seeds:
        results["gin_tab_seed42_structural_occlusion"] = aggregate_metric_rows(gin_occ_rows, unconditional_total)

    gate_by_seed: dict[str, dict[str, Any]] = {}
    val_sel_by_seed: dict[str, dict[str, Any]] = {}
    grad_by_seed: dict[str, dict[str, Any]] = {}
    struct_occ_by_seed: dict[str, dict[str, Any]] = {}
    fused_occ_by_seed: dict[str, dict[str, Any]] = {}

    for seed_val, (_srec, model, tf) in sorted(models_v41.items()):
        s_key = str(seed_val)
        tabs_s = _scaled_29_batch(tf)
        gates_s, grads_s, cands_s = compute_neural_readout_and_grad_scores_batch(
            model, tabs_s, active_packed_typed, device, return_readout_candidates=True
        )
        gate_rows = [
            compute_tie_aware_localization_metrics(gw, targets_list[idx])
            for idx, gw in zip(active_indices, gates_s, strict=True)
        ]
        chosen_mode = val_selected_modes.get(seed_val, "attn_gate") if val_selected_modes else "attn_gate"
        val_sel_rows = [
            compute_tie_aware_localization_metrics(c_dict[chosen_mode], targets_list[idx])
            for idx, c_dict in zip(active_indices, cands_s, strict=True)
        ]
        grad_rows = [
            compute_tie_aware_localization_metrics(gxh, targets_list[idx])
            for idx, gxh in zip(active_indices, grads_s, strict=True)
        ]
        s_occ_rows: list[dict[str, float]] = []
        f_occ_rows: list[dict[str, float]] = []
        do_occ = run_occlusion_all_seeds or (seed_val == 42)
        if do_occ:
            for pos_i, idx in enumerate(active_indices):
                d_struct, d_fused = compute_counterfactual_occlusion_scores(
                    model, tabs_s[pos_i], active_packed_typed[pos_i], occluded_packed_cache[idx], device
                )
                s_occ_rows.append(compute_tie_aware_localization_metrics(d_struct, targets_list[idx]))
                f_occ_rows.append(compute_tie_aware_localization_metrics(d_fused, targets_list[idx]))
        gate_by_seed[s_key] = aggregate_metric_rows(gate_rows, unconditional_total)
        val_sel_entry = aggregate_metric_rows(val_sel_rows, unconditional_total)
        val_sel_entry["selected_mode"] = chosen_mode
        val_sel_by_seed[s_key] = val_sel_entry
        grad_by_seed[s_key] = aggregate_metric_rows(grad_rows, unconditional_total)
        if do_occ:
            struct_occ_by_seed[s_key] = aggregate_metric_rows(s_occ_rows, unconditional_total)
            fused_occ_by_seed[s_key] = aggregate_metric_rows(f_occ_rows, unconditional_total)

    results["v4_1_readout_gate"] = {
        "seed_42": gate_by_seed["42"],
        "five_seed_conditional_summary": summarize_five_seeds(gate_by_seed, "conditional"),
        "per_seed": gate_by_seed,
    }
    results["v4_1_readout_val_selected"] = {
        "seed_42": val_sel_by_seed["42"],
        "five_seed_conditional_summary": summarize_five_seeds(val_sel_by_seed, "conditional"),
        "per_seed": val_sel_by_seed,
    }
    results["v4_1_grad_x_h"] = {
        "seed_42": grad_by_seed["42"],
        "five_seed_conditional_summary": summarize_five_seeds(grad_by_seed, "conditional"),
        "per_seed": grad_by_seed,
    }
    results["v4_1_structural_occlusion"] = {
        "seed_42": struct_occ_by_seed["42"],
        "five_seed_conditional_summary": (
            summarize_five_seeds(struct_occ_by_seed, "conditional") if len(struct_occ_by_seed) == 5 else None
        ),
        "per_seed": struct_occ_by_seed,
    }
    results["v4_1_fused_occlusion"] = {
        "seed_42": fused_occ_by_seed["42"],
        "five_seed_conditional_summary": (
            summarize_five_seeds(fused_occ_by_seed, "conditional") if len(fused_occ_by_seed) == 5 else None
        ),
        "per_seed": fused_occ_by_seed,
    }
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    args = parser.parse_args()

    pre_snap = _snapshot_protected_files()
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    torch.set_num_threads(min(torch.get_num_threads(), 4))

    models_v41: dict[int, tuple[dict[str, Any], PDFTransGraphV4, v4.RobustTransform]] = {}
    models_v41[42] = load_arm_seed_checkpoint(SEED42_V41_RUN, v4.V4_1_MODEL, 42, device)
    for s in (43, 44, 45, 46):
        models_v41[s] = load_arm_seed_checkpoint(SEEDS43_46_V41_RUN, v4.V4_1_MODEL, s, device)
    gin_seed42 = load_arm_seed_checkpoint(V40_ABLATION_RUN, "gin_tab_baseline", 42, device)

    pool = v4.DEFAULT_POOL if v4.DEFAULT_POOL.is_file() else v4.POOL_ROOT / "pooled.jsonl.gz"
    corpus = v4.load_pooled_corpus(
        pool_path=pool,
        tabular_path=v4.DEFAULT_TABULAR,
        label_view_path=v4.DEFAULT_LABEL_VIEW,
        split_view_path=v4.DEFAULT_SPLIT_VIEW,
        benign_supplement_path=v4.DEFAULT_SUPP,
    )

    val_selected_modes, val_readout_calibration_audit = calibrate_readout_mode_on_val_select(corpus, models_v41, device)

    # Cohort 1: Locked 218 Bounded-Complete malicious graphs under B=100 passive grafting
    bc_mal_idx = np.flatnonzero(
        (corpus.roles == "test_internal") & (corpus.labels == 1) & corpus.is_bc & corpus.graph_present
    )[:250]
    if len(bc_mal_idx) != 218:
        raise RuntimeError(f"expected_218_bc_malicious_got_{len(bc_mal_idx)}")
    donor_idx = np.flatnonzero((corpus.roles == "train") & (corpus.labels == 0) & corpus.is_bc & corpus.graph_present)[
        :250
    ]
    mal_raw_218 = corpus.raw_73[bc_mal_idx]
    mal_graphs_218 = raw_graphs(corpus, bc_mal_idx)
    donor_raw_250 = corpus.raw_73[donor_idx]
    donor_graphs_250 = raw_graphs(corpus, donor_idx)

    s42_rec, s42_model, s42_tf = models_v41[42]
    s42_temp = float(s42_rec["temperature"])
    s42_thr = float(s42_rec["thresholds"]["thr_val_calib"])

    def _score_adaptive(r_m: np.ndarray, g_m: list[Any]) -> np.ndarray:
        logits = v4.predict_v4_custom(s42_model, s42_tf, r_m, g_m, device, batch_size=64)[0]
        return v4.apply_temperature(logits, s42_temp)

    rng_attack = np.random.default_rng(42)
    n_mal_218 = len(mal_raw_218)
    n_donors_250 = len(donor_raw_250)
    donor_objs = np.maximum(donor_raw_250[:, v4.IDX["lexical_obj"]], 1.0)
    cur_raw = np.array(mal_raw_218, dtype=np.float32, copy=True)
    cur_graphs = list(mal_graphs_218)
    added_objs = np.zeros(n_mal_218, dtype=np.float32)
    for target_b in sorted(set(int(b) for b in BUDGETS)):
        if target_b > 0:
            for _step in range(8):
                need = np.flatnonzero(added_objs < float(target_b))
                if len(need) == 0:
                    break
                cand_raws, cand_graphs, cand_added, cand_meta = [], [], [], []
                for m_pos in need.tolist():
                    remaining = max(1.0, float(target_b) - float(added_objs[m_pos]))
                    pool_cands = rng_attack.choice(n_donors_250, size=min(16, n_donors_250), replace=False)
                    for d_pos in pool_cands.tolist():
                        frac = min(1.0, remaining / float(donor_objs[d_pos]))
                        g_raw, g_graph = graft_benign_subtree_pair(
                            cur_raw[m_pos],
                            cur_graphs[m_pos],
                            donor_raw_250[d_pos],
                            donor_graphs_250[d_pos],
                            v4.IDX,
                            donor_fraction=frac,
                            max_nodes=320,
                        )
                        cand_raws.append(g_raw)
                        cand_graphs.append(g_graph)
                        cand_added.append(max(1.0, float(donor_objs[d_pos]) * frac))
                        cand_meta.append(m_pos)
                probs_c = _score_adaptive(np.stack(cand_raws, axis=0), cand_graphs)
                best_for_m: dict[int, tuple[float, int]] = {}
                for c_idx, m_pos in enumerate(cand_meta):
                    sc = float(probs_c[c_idx])
                    if m_pos not in best_for_m or sc < best_for_m[m_pos][0]:
                        best_for_m[m_pos] = (sc, c_idx)
                for m_pos, (_, best_c) in best_for_m.items():
                    cur_raw[m_pos] = cand_raws[best_c]
                    cur_graphs[m_pos] = cand_graphs[best_c]
                    added_objs[m_pos] += cand_added[best_c]
        _ = _score_adaptive(cur_raw, cur_graphs)
    b100_probs_check = _score_adaptive(cur_raw, cur_graphs)
    if int((b100_probs_check >= s42_thr).sum()) != 216:
        raise RuntimeError(f"b100_replay_detected_count_mismatch:{int((b100_probs_check >= s42_thr).sum())}")
    b100_raw = cur_raw
    b100_graphs = cur_graphs
    targets_218_nt35 = [
        np.flatnonzero((g[1] == 3) | (g[1] == 5)).tolist() if g is not None and len(g[0]) > 0 else []
        for g in mal_graphs_218
    ]
    cohort1_graft218 = evaluate_graph_cohort(
        b100_raw,
        b100_graphs,
        targets_218_nt35,
        models_v41,
        gin_seed42,
        device,
        val_selected_modes=val_selected_modes,
        run_occlusion_all_seeds=True,
        unconditional_total=218,
    )

    # Cohort 2: Full Test_Internal malicious split (1,067 conditional with nt in {3,5} / 1,129 total malicious)
    test_mal_all = np.flatnonzero((corpus.roles == "test_internal") & (corpus.labels == 1))
    if len(test_mal_all) != 1129:
        raise RuntimeError(f"expected_1129_test_malicious_got_{len(test_mal_all)}")
    test_mal_graphs = raw_graphs(corpus, test_mal_all)
    targets_test_nt35 = [
        np.flatnonzero((g[1] == 3) | (g[1] == 5)).tolist() if g is not None and len(g[0]) > 0 else []
        for g in test_mal_graphs
    ]
    cohort2_internal = evaluate_graph_cohort(
        corpus.raw_73[test_mal_all],
        test_mal_graphs,
        targets_test_nt35,
        models_v41,
        gin_seed42,
        device,
        val_selected_modes=val_selected_modes,
        run_occlusion_all_seeds=False,
        unconditional_total=1129,
    )

    # Cohort 3: L-MixedSink203 (203 BC malicious graphs + 8 real Train benign sink/annotation distractors each)
    train_ben_all = np.flatnonzero((corpus.roles == "train") & (corpus.labels == 0) & corpus.graph_present)
    mixed_raw, mixed_graphs, mixed_targets = build_mixed_sink_203_cohort(corpus, bc_mal_idx, train_ben_all)
    cohort3_mixed203 = evaluate_graph_cohort(
        mixed_raw,
        mixed_graphs,
        mixed_targets,
        models_v41,
        gin_seed42,
        device,
        val_selected_modes=val_selected_modes,
        run_occlusion_all_seeds=True,
        unconditional_total=len(mixed_graphs),
    )

    # Cohort 4: Ephemeral real .pdf byte localization (37 live threat cases + 12 multi-sink threat PDFs)
    ingestor = InstantPDFIngestion(as_numpy=True)
    with tempfile.TemporaryDirectory(prefix="malpdf_v41_loc_") as tmp_str:
        tmp_dir = Path(tmp_str)
        cohort_68, _ = materialize_68_real_pdfs_and_cdr_cases(tmp_dir, REPO / "tests/fixtures")
        mal_specs_37 = [item for item in cohort_68 if item["expected_label"] == "MALICIOUS"]
        if len(mal_specs_37) != 37:
            raise RuntimeError(f"expected_37_live_malicious_pdfs_got_{len(mal_specs_37)}")

        raw29_37, graphs_37, targets_37, meta_37 = [], [], [], []
        for item in mal_specs_37:
            r29, g_p, t_p, m_p = extract_live_pdf_graph_and_targets(ingestor, Path(item["path"]), item["case_id"])
            raw29_37.append(r29)
            graphs_37.append(g_p)
            targets_37.append(t_p)
            meta_37.append(m_p)

        neural_mask_36 = [m["case_id"] != "A03_phish_uri_test" for m in meta_37]
        raw29_36 = np.asarray([r for r, keep in zip(raw29_37, neural_mask_36, strict=True) if keep], dtype=np.float32)
        graphs_36 = [g for g, keep in zip(graphs_37, neural_mask_36, strict=True) if keep]
        targets_36 = [t for t, keep in zip(targets_37, neural_mask_36, strict=True) if keep]

        cohort4a_neural36 = evaluate_graph_cohort(
            raw29_36,
            graphs_36,
            targets_36,
            models_v41,
            gin_seed42,
            device,
            val_selected_modes=val_selected_modes,
            is_29d_direct=True,
            run_occlusion_all_seeds=True,
            unconditional_total=37,
        )
        cohort4a_all37 = evaluate_graph_cohort(
            np.asarray(raw29_37, dtype=np.float32),
            graphs_37,
            targets_37,
            models_v41,
            gin_seed42,
            device,
            val_selected_modes=val_selected_modes,
            is_29d_direct=True,
            run_occlusion_all_seeds=True,
            unconditional_total=37,
        )

        ms_cases_12 = build_12_multisink_threat_pdfs(tmp_dir, REPO / "tests/fixtures")
        raw29_12, graphs_12, targets_12, meta_12 = [], [], [], []
        for cid, p_path in ms_cases_12:
            r29, g_p, t_p, m_p = extract_live_pdf_graph_and_targets(ingestor, p_path, cid)
            raw29_12.append(r29)
            graphs_12.append(g_p)
            targets_12.append(t_p)
            meta_12.append(m_p)
        cohort4b_multisink12 = evaluate_graph_cohort(
            np.asarray(raw29_12, dtype=np.float32),
            graphs_12,
            targets_12,
            models_v41,
            gin_seed42,
            device,
            val_selected_modes=val_selected_modes,
            is_29d_direct=True,
            run_occlusion_all_seeds=True,
            unconditional_total=12,
        )

    methodology_doc = {
        "schema_version": 1,
        "experiment": "transgraph_v4_1_zero_retraining_topk_localization",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "program_path": "scripts/lab/eval_v4_1_topk_localization.py",
        "program_sha256": _sha256_file(Path(__file__).resolve()),
        "zero_retraining": True,
        "tie_handling": "exact_hypergeometric_hit_at_k_and_order_statistic_mrr",
        "reprojection_on_mutation": "recompute_is_orphan_and_16step_rwse_plus_dag_spd_and_24d_action_ir",
        "inputs_sha256": {
            "v4_1_seed42_metrics": digest(SEED42_V41_RUN / "metrics.json"),
            "v4_1_seed42_checkpoint_lock": digest(SEED42_V41_RUN / "checkpoint_lock.json"),
            "v4_1_seeds43_46_metrics": digest(SEEDS43_46_V41_RUN / "metrics.json"),
            "v4_1_seeds43_46_checkpoint_lock": digest(SEEDS43_46_V41_RUN / "checkpoint_lock.json"),
            "v4_0_ablation_metrics": digest(V40_ABLATION_RUN / "metrics.json"),
            "v4_0_ablation_checkpoint_lock": digest(V40_ABLATION_RUN / "checkpoint_lock.json"),
            **PINNED_SAFE_FIXTURE_SHA256S,
        },
        "cohorts": {
            "L_Graft218": "218 Bounded-Complete malicious graphs under locked B=100 passive {2,6,8} grafting (203 with explicit nt in {3,5}; 218 unconditional)",
            "L_Internal": "Test_Internal malicious split (1,067 conditional with nt in {3,5}; 1,129 unconditional)",
            "L_MixedSink203": "203 Bounded-Complete malicious graphs augmented with 8 real Train benign distractors (4 filespec nt=7, 2 action nt=3, 2 annotation nt=4)",
            "L_LiveByte": "37 live malicious PDFs from verify_v4_1_real_pdfs.py (36 neural-detected + A03_phish_uri_test lexical URI control) plus 12 multi-sink benign-annotated threat PDFs",
        },
    }
    out_dir = args.out_dir.resolve()
    lock_sha = _write_json_atomic(out_dir / "locked_methodology.json", methodology_doc)

    metrics_doc = {
        "schema_version": 1,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "device": str(device),
        "locked_methodology_sha256": lock_sha,
        "val_select_readout_calibration": val_readout_calibration_audit,
        "cohorts": {
            "L_Graft218_B100": {
                "total_graphs": 218,
                "conditional_graphs_nt35": int(sum(1 for t in targets_218_nt35 if t)),
                "mean_grafted_vertices": float(np.mean([len(g[1]) for g in b100_graphs if g is not None])),
                "results": cohort1_graft218,
            },
            "L_Internal_Test": {
                "total_malicious_records": 1129,
                "nonempty_graphs": int(sum(1 for g in test_mal_graphs if g is not None and len(g[0]) > 0)),
                "conditional_graphs_nt35": int(sum(1 for t in targets_test_nt35 if t)),
                "results": cohort2_internal,
            },
            "L_MixedSink203": {
                "total_graphs": int(len(mixed_graphs)),
                "benign_distractors_per_graph": 8,
                "benign_zero_sink_dist_distractors_per_graph": 6,
                "mean_vertices": float(np.mean([len(g[1]) for g in mixed_graphs])),
                "results": cohort3_mixed203,
            },
            "L_LiveByte_36_NeuralDetected": {
                "conditional_count": 36,
                "unconditional_denominator": 37,
                "excluded_lexical_uri_only_case": "A03_phish_uri_test",
                "results": cohort4a_neural36,
            },
            "L_LiveByte_37_All": {
                "total_live_malicious_pdfs": 37,
                "case_metadata": meta_37,
                "results": cohort4a_all37,
            },
            "L_LiveByte_12_MultiSink": {
                "total_multisink_pdfs": 12,
                "case_metadata": meta_12,
                "results": cohort4b_multisink12,
            },
        },
    }
    metrics_sha = _write_json_atomic(out_dir / "metrics.json", metrics_doc)

    post_snap = _snapshot_protected_files()
    if post_snap != pre_snap:
        raise RuntimeError("protected_files_mutated_during_localization_eval")

    print(
        json.dumps(
            {
                "out_dir": str(out_dir),
                "locked_methodology_sha256": lock_sha,
                "metrics_sha256": metrics_sha,
                "graft218_seed42_struct_occ_hit1": cohort1_graft218["v4_1_structural_occlusion"]["seed_42"][
                    "conditional"
                ]["hit_at_1"],
                "graft218_seed42_grad_hit1": cohort1_graft218["v4_1_grad_x_h"]["seed_42"]["conditional"]["hit_at_1"],
                "mixed203_cone_hit1": cohort3_mixed203["structural_cone_indicator"]["conditional"]["hit_at_1"],
                "mixed203_seed42_struct_occ_hit1": cohort3_mixed203["v4_1_structural_occlusion"]["seed_42"][
                    "conditional"
                ]["hit_at_1"],
                "mixed203_seed42_grad_hit1": cohort3_mixed203["v4_1_grad_x_h"]["seed_42"]["conditional"]["hit_at_1"],
                "live36_seed42_struct_occ_hit1": cohort4a_neural36["v4_1_structural_occlusion"]["seed_42"][
                    "conditional"
                ]["hit_at_1"],
                "live12_multisink_struct_occ_hit1": cohort4b_multisink12["v4_1_structural_occlusion"]["seed_42"][
                    "conditional"
                ]["hit_at_1"],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
