"""Unit tests for tie-aware multi-target Top-k object localization and 23D graph reprojection."""

from __future__ import annotations

from hashlib import file_digest
import json
from pathlib import Path

import numpy as np
from scripts.lab.eval_v4_1_topk_localization import (
    build_occluded_single_vertex_graphs,
    compute_single_pass_readout_candidates,
    compute_tie_aware_localization_metrics,
    reproject_mutated_graph_23d,
)


def _monte_carlo_tie_metrics(
    scores: np.ndarray, targets: list[int], trials: int = 40_000, seed: int = 12345
) -> dict[str, float]:
    rng = np.random.default_rng(seed)
    n = len(scores)
    t_set = set(targets)
    hit1 = hit3 = hit5 = rec1 = rec3 = mrr = 0.0
    for _ in range(trials):
        jitter = rng.permutation(n)
        # Lexsort by (-scores, random_tie_rank)
        order = np.lexsort((jitter, -scores))
        top1 = set(order[: min(1, n)].tolist())
        top3 = set(order[: min(3, n)].tolist())
        top5 = set(order[: min(5, n)].tolist())
        hit1 += 1.0 if (top1 & t_set) else 0.0
        hit3 += 1.0 if (top3 & t_set) else 0.0
        hit5 += 1.0 if (top5 & t_set) else 0.0
        rec1 += len(top1 & t_set) / len(t_set)
        rec3 += len(top3 & t_set) / len(t_set)
        for rank_idx, node_idx in enumerate(order.tolist(), start=1):
            if node_idx in t_set:
                mrr += 1.0 / rank_idx
                break
    return {
        "hit_at_1": hit1 / trials,
        "hit_at_3": hit3 / trials,
        "hit_at_5": hit5 / trials,
        "set_recall_at_1": rec1 / trials,
        "set_recall_at_3": rec3 / trials,
        "mrr": mrr / trials,
    }


def test_tie_aware_metrics_match_exact_combinatorics_and_monte_carlo() -> None:
    # Case 1: n=3, |T|=2, constant scores -> exact MRR = 5/6, Hit@1 = 2/3, SetRecall@1 = 1/3
    exact_c1 = compute_tie_aware_localization_metrics([0.0, 0.0, 0.0], [0, 2])
    assert abs(exact_c1["hit_at_1"] - (2.0 / 3.0)) < 1e-12
    assert abs(exact_c1["set_recall_at_1"] - (1.0 / 3.0)) < 1e-12
    assert abs(exact_c1["mrr"] - (5.0 / 6.0)) < 1e-12

    # Case 2: multi-tie vector with 2 targets in second tie group (ranks 2..6, m=5, t_b=2)
    scores = np.array([9.0, 5.0, 5.0, 5.0, 5.0, 5.0, 1.0, 0.0], dtype=np.float64)
    targets = [2, 5]
    exact_c2 = compute_tie_aware_localization_metrics(scores, targets)
    mc_c2 = _monte_carlo_tie_metrics(scores, targets)
    for key, mc_val in mc_c2.items():
        assert abs(exact_c2[key] - mc_val) < 4e-3, f"{key}: exact={exact_c2[key]} vs mc={mc_val}"

    # Case 3: unique top-1 target achieves 100% Hit@1 and MRR = 1.0 even when |T| = 3
    exact_c3 = compute_tie_aware_localization_metrics([0.1, 4.2, 1.5, 1.5], [1, 2, 3])
    assert exact_c3["hit_at_1"] == 1.0
    assert exact_c3["mrr"] == 1.0
    assert abs(exact_c3["set_recall_at_1"] - (1.0 / 3.0)) < 1e-12


def test_reproject_mutated_graph_updates_orphan_and_rwse_and_handles_singleton() -> None:
    # Graph: 0 (catalog) -> 1 (action) -> 2 (script). Deleting vertex 1 makes vertex 2 an orphan (in_deg == 0, nt != 0).
    raw6 = np.array(
        [
            [4.0, 1.0, 0.0, 0.0, 1.0, 0.0],
            [3.5, 1.0, 0.0, 0.0, 1.0, 0.0],
            [5.2, 1.0, 5.0, 1.0, 1.0, 0.0],
        ],
        dtype=np.float32,
    )
    nt = np.array([0, 3, 5], dtype=np.int64)
    es = np.array([0, 1], dtype=np.int64)
    ed = np.array([1, 2], dtype=np.int64)
    er = np.array([2, 4], dtype=np.int64)
    base = reproject_mutated_graph_23d(raw6, nt, es, ed, er)
    assert base is not None
    assert base[0].shape == (3, 23)
    assert base[0][0, 6] == 0.0  # catalog is never marked orphan
    assert base[0][1, 6] == 0.0
    assert base[0][2, 6] == 0.0

    occluded = build_occluded_single_vertex_graphs(base)
    assert len(occluded) == 3
    occ_mid = occluded[1]
    assert occ_mid is not None
    assert list(occ_mid[1]) == [0, 5]
    assert occ_mid[0][0, 6] == 0.0  # catalog
    assert occ_mid[0][1, 6] == 1.0  # script became orphan after parent action removal
    assert abs(occ_mid[0][1, 7] - 1.0) < 1e-6  # isolated vertex self-loop return probability = 1.0

    # Singleton graph occlusion returns None
    single = reproject_mutated_graph_23d(
        raw6[:1], nt[:1], np.zeros(0, dtype=np.int64), np.zeros(0, dtype=np.int64), np.zeros(0, dtype=np.int64)
    )
    assert single is not None
    assert build_occluded_single_vertex_graphs(single) == [None]


def test_compute_single_pass_readout_candidates_Recovers_max_pool_and_masks_roots() -> None:
    # Vertex 0 = Catalog (type 0) dominates gate_w, Vertex 2 = Script (type 5) dominates max_h channels
    h_valid = np.array(
        [
            [0.2, 0.2, 0.2, 0.2],
            [0.1, 0.1, 0.9, 0.1],
            [0.8, 0.8, 0.9, 0.7],
        ],
        dtype=np.float64,
    )
    gate_valid = np.array([0.70, 0.10, 0.20], dtype=np.float64)
    nt_valid = np.array([0, 2, 5], dtype=np.int64)
    cands = compute_single_pass_readout_candidates(h_valid, gate_valid, nt_valid)
    assert abs(float(cands["max_pool_share"].sum()) - 1.0) < 1e-12
    # Vertex 2 wins 3 channels outright and ties channel 2 with Vertex 1 -> (1 + 1 + 0.5 + 1) / 4 = 0.875
    assert abs(float(cands["max_pool_share"][2]) - 0.875) < 1e-12
    assert compute_tie_aware_localization_metrics(cands["attn_gate"], [2])["hit_at_1"] == 0.0
    assert compute_tie_aware_localization_metrics(cands["neg_attn_gate"], [2])["hit_at_1"] == 0.0
    assert compute_tie_aware_localization_metrics(cands["nonroot_attn_gate"], [2])["hit_at_1"] == 1.0
    assert compute_tie_aware_localization_metrics(cands["max_pool_share"], [2])["hit_at_1"] == 1.0


def test_locked_topk_localization_provenance_and_val_calibration() -> None:
    root = Path(__file__).resolve().parents[1]
    script_path = root / "scripts/lab/eval_v4_1_topk_localization.py"
    out_dir = root / "reports/experiments/transgraph_v4_1/topk_localization_20261203"
    lock_path = out_dir / "locked_methodology.json"
    metrics_path = out_dir / "metrics.json"

    with script_path.open("rb") as f:
        script_sha = file_digest(f, "sha256").hexdigest()
    with lock_path.open("rb") as f:
        lock_sha = file_digest(f, "sha256").hexdigest()

    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
    assert lock["program_sha256"] == script_sha
    assert metrics["locked_methodology_sha256"] == lock_sha
    assert set(metrics["val_select_readout_calibration"].keys()) == {"42", "43", "44", "45", "46"}
    for ck in (
        "L_Internal_Test",
        "L_Graft218_B100",
        "L_MixedSink203",
        "L_LiveByte_36_NeuralDetected",
        "L_LiveByte_12_MultiSink",
    ):
        res = metrics["cohorts"][ck]["results"]
        assert "v4_1_readout_gate" in res and "v4_1_readout_val_selected" in res
