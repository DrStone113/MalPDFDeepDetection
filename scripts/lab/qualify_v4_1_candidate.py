"""Qualify a locked PDF-TransGraph v4.1 candidate across all hard floors and paired 6-model external cohorts."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import gzip
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Any

import numpy as np
from scipy.stats import beta
import torch

REPO = Path(__file__).resolve().parents[2]
if str(REPO / "src") not in sys.path:
    sys.path.insert(0, str(REPO / "src"))
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from scripts.deploy.export_onnx_models import export_candidate_v4_onnx
from scripts.lab import score_v4_subset_b as subset_b
from scripts.lab import train_eval_transgraph_v4 as v4
from scripts.lab.run_problem_space_adaptive_attack import BUDGETS, raw_graphs
from scripts.lab.score_benign_ood import GRAPH_KEYS, digest, graph_arrays, read_json

from malpdf.evaluation.problem_space_attack import (
    evaluate_budgeted_attack_curve,
    run_greedy_adaptive_graft_attack,
)
from malpdf.models.v4_graph_numpy import collate_v4_numpy_feed

EXP = REPO / "reports/experiments"
FIVE_MODEL_COMPLETE = EXP / "v4_comprehensive_replay/five_model_complete_20261201"
FIVE_MODEL_NAPIERONE = EXP / "napierone_v4/five_model_eval_20261201"
PAIRED_RUN = EXP / "v4_external_paired_controls/run_20261130T1103075328859Z_6ec88c0624b8"
BULK_EXPORT = Path(
    r"C:\Project\MalPDFDeepDetection-v4-publisher-bulk\reports\experiments\lab_runs"
    r"\run_20261201T083344991682Z_ae03589087a5\profile_export.json"
)
BULK_EXPORT_SHA256 = "01e1bd1bdb082a54a17f271da7247d7fb541f03a6e9d8ec2a69261a9b9466149"
NAPIERONE_EXPORT = Path(
    r"C:\Project\MalPDFDeepDetection-napierone\reports\experiments\lab_runs"
    r"\run_20261201T061143612642Z_41585486fe0c\profile_export.json"
)
NAPIERONE_EXPORT_SHA256 = "4cc50f6172a09edfa7610b590a5b71c2773166bdadef9c3942975e3de8187cba"
PUB192_INPUTS = PAIRED_RUN / "test_inputs.json.gz"
PUB192_INPUTS_SHA256 = "4c73ef928ab65a0d3b4eb09d549dd2297e25f3c64f23ca42b495a7384781bef6"
COMBINED_MANIFEST_SHA256 = "625a69f9a3aafd3a8ab99e4b175ec89abcc3d0e65dc002933ecf18a9c9f5fe92"
BULK_5M_SHA256 = "c06ce848567ef85a874a93b792addd69aceda42736d96380775c14053705af57"
NAPIERONE_5M_SHA256 = "0ab3b2f9f7c6d433a24c2315115bbe5d4fb83288d2ed55db000d9994329d9dbd"
PUB192_5M_SHA256 = "5f0882f6291a361ca52d3b87675a2c3cada8261fec2faa44f6aacdabf407cdfa"
STANDALONE_FLOOR_FILENAME = "qualification_hard_floors.json"
LOCKED_RUN_FILENAMES = frozenset(
    {
        "metrics.json",
        "locked_methodology.json",
        "checkpoint_lock.json",
        "partial_seed_records.json",
    }
)


def resolve_qualification_paths(
    run: Path,
    out_name: str,
    *,
    arm: str = v4.V4_1_MODEL,
) -> tuple[Path, Path, Path]:
    """Validate standalone report, combined report, and candidate ONNX destinations together."""
    run_resolved = run.resolve()
    prod_root = (REPO / "production").resolve()
    standalone = (run_resolved / STANDALONE_FLOOR_FILENAME).resolve()
    combined = (run_resolved / out_name).resolve()
    onnx_path = (run_resolved / f"candidate_{arm}_seed42.onnx").resolve()
    locked_targets = {(run_resolved / name).resolve() for name in LOCKED_RUN_FILENAMES}
    for target in (standalone, combined, onnx_path):
        if prod_root == target or prod_root in target.parents:
            raise ValueError("qualification_output_under_production")
        if run_resolved != target.parent and run_resolved not in target.parents:
            raise ValueError("qualification_output_outside_run")
        if target in locked_targets:
            raise ValueError(f"qualification_output_collides_with_reserved_artifact:{target.name}")
    if combined == standalone:
        raise ValueError("combined_output_aliases_standalone_hard_floors")
    if len({standalone, combined, onnx_path}) != 3:
        raise ValueError("qualification_outputs_alias_each_other")
    return standalone, combined, onnx_path


def _write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    text = json.dumps(payload, indent=2, allow_nan=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.stem}_", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
            stream.flush()
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def _prepare_graph_rows(rows: list[dict[str, Any]]) -> tuple[list[int], np.ndarray, list[Any]]:
    valid_idx, feats, graphs = [], [], []
    for i, r in enumerate(rows):
        if (
            r["features"] is not None
            and r["graph"] is not None
            and np.isfinite(np.asarray(r["features"], dtype=np.float32)[v4.REGIME_B_INDICES]).all()
        ):
            valid_idx.append(i)
            feats.append(r["features"])
            graphs.append(graph_arrays(dict(zip(GRAPH_KEYS, r["graph"], strict=True), node_feature_dim=23)))
    raw = np.asarray(feats, dtype=np.float32) if feats else np.empty((0, 73), dtype=np.float32)
    return valid_idx, raw, graphs


def _score_rows_probs(
    model: v4.PDFTransGraphV4,
    transform: v4.RobustTransform,
    temp: float,
    rows: list[dict[str, Any]],
    device: torch.device,
) -> list[float | None]:
    valid_idx, raw, graphs = _prepare_graph_rows(rows)
    probs: list[float | None] = [None] * len(rows)
    if valid_idx:
        logits, _ = v4.predict_v4_custom(model, transform, raw, graphs, device, batch_size=64)
        finite_logits = np.isfinite(logits)
        vals = v4.apply_temperature(np.where(finite_logits, logits, 0.0), temp)
        for i, ok, p in zip(valid_idx, finite_logits.tolist(), vals.tolist(), strict=True):
            probs[i] = float(p) if (ok and np.isfinite(p)) else None
    return probs


def _benign_rates(probs: list[float | None], cut: float) -> dict[str, Any]:
    total = len(probs)
    observed = [float(p) for p in probs if p is not None and np.isfinite(p)]
    scored = len(observed)
    events = sum(p >= cut for p in observed)
    missing = total - scored
    worst = events + missing
    return {
        "admitted": total,
        "scored": scored,
        "unscored": missing,
        "observed_events": events,
        "observed_rate": events / scored if scored else None,
        "observed_exact_95_ci": [
            float(beta.ppf(0.025, events, scored - events + 1)) if events else 0.0,
            float(beta.ppf(0.975, events + 1, scored - events)) if events < scored else 1.0,
        ]
        if scored
        else None,
        "rate_bounds_all": [events / total, worst / total] if total else None,
        "one_sided_95_upper_all_worst_case": (
            (float(beta.ppf(0.95, worst + 1, total - worst)) if worst < total else 1.0) if total else None
        ),
    }


# Locked v4 seed-42 worst-case calibrated probability over all 59 distinct scored C1-v2 identities
V4_SEED42_C1_V2_MAX_PROB = 0.026482393769829207


def evaluate_subset_b_hard_floor(
    required_shas: list[str],
    probs_by_sha: dict[str, float | None],
    threshold: float,
    *,
    expected_count: int,
) -> tuple[bool, dict[str, Any]]:
    """Enforce complete, distinct, finite scoring and zero FPs over all locked scored Subset B identities."""
    ordered: list[float | None] = []
    missing_shas: list[str] = []
    nonfinite_shas: list[str] = []
    flagged_shas: list[str] = []
    distinct_count = len(set(required_shas))
    for sha in required_shas:
        val = probs_by_sha.get(sha)
        if val is None:
            missing_shas.append(sha)
            ordered.append(None)
        elif not np.isfinite(val):
            nonfinite_shas.append(sha)
            ordered.append(None)
        else:
            fval = float(val)
            ordered.append(fval)
            if fval >= threshold:
                flagged_shas.append(sha)
    rates = _benign_rates(ordered, threshold)
    complete = (
        len(required_shas) == expected_count
        and distinct_count == expected_count
        and len(missing_shas) == 0
        and len(nonfinite_shas) == 0
        and rates["scored"] == expected_count
        and rates["unscored"] == 0
    )
    max_prob = float(max(v for v in ordered if v is not None)) if complete else None
    passed = complete and rates["observed_events"] == 0
    return passed, {
        **rates,
        "expected_scored": expected_count,
        "distinct_required": distinct_count,
        "complete_finite": complete,
        "missing_count": len(missing_shas),
        "nonfinite_count": len(nonfinite_shas),
        "max_probability": max_prob,
        "flagged_sha256s": flagged_shas,
    }


@torch.inference_mode()
def _val_calib_diagnostics(
    model: v4.PDFTransGraphV4,
    transform: v4.RobustTransform,
    temp: float,
    corpus: Any,
    calib: np.ndarray,
    device: torch.device,
    operating_thr: float,
) -> tuple[np.ndarray, dict[str, Any]]:
    graphs_c = [v4.pack_graph(g) for g in raw_graphs(corpus, calib)]
    ir_c, act_c = v4.packed_action_ir(graphs_c)
    tab_c, _, _, _ = v4.slice_regime_inputs(*transform.transform(corpus.raw_73[calib]), "regime_b")
    fin_l, base_l, all3_l = [], [], []
    for s in range(0, len(calib), 64):
        e = min(len(calib), s + 64)
        gt = v4.build_padded_graph_tensors(graphs_c[s:e], device)
        out = model(
            torch.from_numpy(tab_c[s:e]).to(device),
            torch.from_numpy(ir_c[s:e]).to(device),
            torch.from_numpy(act_c[s:e]).to(device),
            *gt,
        )
        fin_l.append(out["logits"].detach().cpu().numpy())
        base_l.append(out.get("base_logits", out["logits"]).detach().cpu().numpy())
        all3_l.append(out["modality_mask"].all(dim=-1).detach().cpu().numpy())
    raw_fin = np.concatenate(fin_l)
    raw_base = np.concatenate(base_l)
    if not (np.isfinite(raw_fin).all() and np.isfinite(raw_base).all()):
        raise ValueError("val_calib_nonfinite_logits")
    fin_p = v4.apply_temperature(raw_fin, temp).astype(np.float64)
    base_p = v4.apply_temperature(raw_base, temp).astype(np.float64)
    all3 = np.concatenate(all3_l)
    y = corpus.labels[calib]
    diag = {
        "total": int(len(y)),
        "positives_total": int((y == 1).sum()),
        "positives_all_three": int(((y == 1) & all3).sum()),
        "negatives_total": int((y == 0).sum()),
        "negatives_all_three": int(((y == 0) & all3).sum()),
        "positive_detected_base": int(((y == 1) & (base_p >= operating_thr)).sum()),
        "positive_detected_calibrated": int(((y == 1) & (fin_p >= operating_thr)).sum()),
        "positive_flipped_to_miss_by_gate": int(((y == 1) & (base_p >= operating_thr) & (fin_p < operating_thr)).sum()),
        "negative_fp_base": int(((y == 0) & (base_p >= operating_thr)).sum()),
        "negative_fp_calibrated": int(((y == 0) & (fin_p >= operating_thr)).sum()),
        "negative_fp_removed_by_gate": int(((y == 0) & (base_p >= operating_thr) & (fin_p < operating_thr)).sum()),
    }
    if hasattr(model, "consensus_log_scale"):
        raw_scale = torch.nn.functional.softplus(model.consensus_log_scale.detach().float())
        if model.config.consensus_gate_variant == "pbase_weighted":
            raw_scale = torch.clamp(raw_scale, max=3.8)
        diag["consensus_gate_variant"] = model.config.consensus_gate_variant
        diag["consensus_scale_effective"] = float(raw_scale.item())
    return fin_p, diag


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--arm", type=str, default=v4.V4_1_MODEL)
    parser.add_argument("--out-name", type=str, default="qualification_and_external_6model.json")
    args = parser.parse_args()

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    torch.set_num_threads(min(torch.get_num_threads(), 4))
    run, seed_rec, model, transform, methodology = v4.load_run_seed42(args.run, device, arm=args.arm)
    hard_floor_path, out_path, onnx_path = resolve_qualification_paths(run, args.out_name, arm=args.arm)
    temp = float(seed_rec["temperature"])
    thr_op = float(seed_rec["thresholds"]["thr_val_calib"])

    pool = v4.DEFAULT_POOL if v4.DEFAULT_POOL.is_file() else v4.POOL_ROOT / "pooled.jsonl.gz"
    corpus = v4.load_pooled_corpus(
        pool_path=pool,
        tabular_path=v4.DEFAULT_TABULAR,
        label_view_path=v4.DEFAULT_LABEL_VIEW,
        split_view_path=v4.DEFAULT_SPLIT_VIEW,
        benign_supplement_path=v4.DEFAULT_SUPP,
    )
    calib = np.flatnonzero(corpus.roles == "val_calib")
    test = np.flatnonzero(corpus.roles == "test_internal")
    cal_y, test_y = corpus.labels[calib], corpus.labels[test]

    p_cal, val_diag = _val_calib_diagnostics(model, transform, temp, corpus, calib, device, thr_op)
    recomputed_thr_05 = float(v4.threshold_at_fpr(cal_y, p_cal, 0.005))
    persisted_thr_05 = seed_rec["thresholds"].get("thr_fpr_05pct")
    if persisted_thr_05 is not None and abs(float(persisted_thr_05) - recomputed_thr_05) > 1e-6:
        raise ValueError(f"val_calib_thr_05_drift:{persisted_thr_05}!={recomputed_thr_05}")
    thr_05 = float(persisted_thr_05) if persisted_thr_05 is not None else recomputed_thr_05
    thresholds = {"operating": thr_op, "val_target_fpr_0_5pct": thr_05}

    test_graphs = raw_graphs(corpus, test)
    raw_test_logits = v4.predict_v4_custom(model, transform, corpus.raw_73[test], test_graphs, device, batch_size=64)[0]
    if not np.isfinite(raw_test_logits).all():
        raise ValueError("test_internal_nonfinite_logits")
    p_test = v4.apply_temperature(raw_test_logits, temp)
    if len(test_y) != 2027 or int((test_y == 1).sum()) != 1129 or int((test_y == 0).sum()) != 898:
        raise ValueError("test_internal_contract_mismatch")
    if not np.isfinite(p_test).all():
        raise ValueError("test_internal_nonfinite_predictions")
    internal = {}
    for pt, cut in thresholds.items():
        pred = p_test >= cut
        tp = int(((test_y == 1) & pred).sum())
        fn = int(((test_y == 1) & (~pred)).sum())
        fp = int(((test_y == 0) & pred).sum())
        tn = int(((test_y == 0) & (~pred)).sum())
        internal[pt] = {
            "threshold": cut,
            "tp": tp,
            "fn": fn,
            "fp": fp,
            "tn": tn,
            "accuracy": (tp + tn) / len(test_y),
            "val_calib_fp": int(((cal_y == 0) & (p_cal >= cut)).sum()),
        }

    # B-v2 & C1-v2 at BOTH thresholds: verify reference digest, check raw logit finiteness, gate on ALL scored (372 / 59)
    expected_subset_b_counts = {
        "prospective_diverse_publishers_v2": 372,
        "prospective_hard_benign_v2": 59,
    }
    ood_inputs, _ = subset_b.load_subset(
        subset_b.DEFAULT_EXPORT, subset_b.DEFAULT_REFERENCE, methodology["inputs_sha256"]
    )
    ext_ref = read_json(subset_b.DEFAULT_REFERENCE, methodology["inputs_sha256"]["reference_metrics"])
    subset_b_res = {}
    subset_b_pass: dict[str, dict[str, bool]] = {}
    for track, (intake_n, meta, x_raw, g_list) in ood_inputs.items():
        raw_t_logits = v4.predict_v4_custom(model, transform, x_raw, g_list, device, batch_size=64)[0]
        finite_t = np.isfinite(raw_t_logits)
        t_probs = v4.apply_temperature(np.where(finite_t, raw_t_logits, 0.0), temp)
        by_sha: dict[str, float | None] = {}
        for r, ok, p in zip(meta, finite_t.tolist(), t_probs.tolist(), strict=True):
            by_sha[r["sha256"]] = float(p) if (ok and np.isfinite(p)) else float("nan")
        all_scored_shas = [r["sha256"] for r in ext_ref["tracks"][track]["rows"] if r["score_status"] == "scored"]
        rep_shas = [
            r["sha256"]
            for r in ext_ref["tracks"][track]["rows"]
            if r["score_status"] == "scored" and r["representative"]
        ]
        rep_probs = [by_sha.get(sha) for sha in rep_shas]
        all_scored_views = {}
        subset_b_pass[track] = {}
        exp_n = expected_subset_b_counts[track]
        for pt, cut in thresholds.items():
            ok, view = evaluate_subset_b_hard_floor(all_scored_shas, by_sha, cut, expected_count=exp_n)
            subset_b_pass[track][pt] = ok
            all_scored_views[pt] = view
        subset_b_res[track] = {
            "intake": intake_n,
            "scored_all": len(all_scored_shas),
            "scored_representatives": len(rep_shas),
            "all_scored": all_scored_views,
            "representatives": {pt: _benign_rates(rep_probs, cut) for pt, cut in thresholds.items()},
        }

    # Phase-2 Byte Stress at BOTH thresholds
    stress_rows, stress_raw, stress_graphs = v4.load_stress()
    raw_stress_logits = v4.predict_v4_custom(model, transform, stress_raw, stress_graphs, device, batch_size=32)[0]
    if not np.isfinite(raw_stress_logits).all():
        raise ValueError("byte_stress_nonfinite_logits")
    stress_probs = v4.apply_temperature(raw_stress_logits, temp)
    if not np.isfinite(stress_probs).all():
        raise ValueError("byte_stress_nonfinite_predictions")
    byte_stress = {pt: v4.stress_report(stress_rows, stress_probs, cut) for pt, cut in thresholds.items()}

    # Problem-Space Adaptive Attack B=0..100 on exact 218 locked positives
    mal_idx = np.flatnonzero(
        (corpus.roles == "test_internal") & (corpus.labels == 1) & corpus.is_bc & corpus.graph_present
    )[:250]
    if len(mal_idx) != 218:
        raise ValueError(f"adaptive_attack_locked_count_mismatch:{len(mal_idx)}")
    donor_idx = np.flatnonzero((corpus.roles == "train") & (corpus.labels == 0) & corpus.is_bc & corpus.graph_present)[
        :250
    ]
    mal_raw, mal_graphs = corpus.raw_73[mal_idx], raw_graphs(corpus, mal_idx)
    donor_raw, donor_graphs = corpus.raw_73[donor_idx], raw_graphs(corpus, donor_idx)

    def _score_adaptive_batch(r_m: np.ndarray, g_m: list[Any]) -> np.ndarray:
        raw_logits = v4.predict_v4_custom(model, transform, r_m, g_m, device, batch_size=64)[0]
        if not np.isfinite(raw_logits).all():
            raise ValueError("adaptive_attack_nonfinite_logits")
        probs_out = v4.apply_temperature(raw_logits, temp)
        if not np.isfinite(probs_out).all():
            raise ValueError("adaptive_attack_nonfinite_probabilities")
        return probs_out

    attack_raw = run_greedy_adaptive_graft_attack(
        mal_raw,
        mal_graphs,
        donor_raw,
        donor_graphs,
        v4.IDX,
        _score_adaptive_batch,
        decision_threshold=thr_op,
        budgets=BUDGETS,
        beam_candidates=16,
        max_nodes=320,
        seed=42,
    )
    probs_map = {int(k): np.asarray(v, dtype=np.float64) for k, v in attack_raw["probabilities_by_budget"].items()}
    adaptive_attack = {}
    for pt, cut in thresholds.items():
        curve = evaluate_budgeted_attack_curve(probs_map, threshold=cut)
        adaptive_attack[pt] = {"threshold": cut, "budgets": {str(r["budget"]): r for r in curve}}

    # Candidate-only ONNX export inside experiment directory + mixed-batch ORT parity
    tab_sample, _, _, _ = v4.slice_regime_inputs(*transform.transform(stress_raw[:2]), "regime_b")
    sg0 = (
        np.asarray(stress_graphs[0][0], dtype=np.float32),
        *(np.asarray(a, dtype=np.int64) for a in stress_graphs[0][1:5]),
    )
    feed_g = collate_v4_numpy_feed(tab_sample[:1], [sg0])
    feed_e = collate_v4_numpy_feed(tab_sample[1:2], [None])
    feed_m = collate_v4_numpy_feed(tab_sample[:2], [sg0, None])
    try:
        onnx_report = export_candidate_v4_onnx(model, onnx_path, [feed_g, feed_e, feed_m], allowed_root=run)
        onnx_ok = bool(
            onnx_report["opset"] == 17
            and onnx_report["control_flow_ops"] == []
            and np.isfinite(onnx_report["max_logit_diff"])
            and onnx_report["max_logit_diff"] < 1e-5
        )
    except Exception as exc:
        onnx_report = {
            "error": f"{type(exc).__name__}: {exc}",
            "opset": None,
            "control_flow_ops": None,
            "max_logit_diff": None,
        }
        onnx_ok = False

    # Check ALL Contract 4 hard floors (strictly on all locked scored identities)
    b100_op = adaptive_attack["operating"]["budgets"]["100"]["detected_count"]
    b100_05 = adaptive_attack["val_target_fpr_0_5pct"]["budgets"]["100"]["detected_count"]
    c1_all_op = subset_b_res["prospective_hard_benign_v2"]["all_scored"]["operating"]
    c1_tail_pass = bool(
        c1_all_op["complete_finite"]
        and c1_all_op["max_probability"] is not None
        and float(c1_all_op["max_probability"]) < V4_SEED42_C1_V2_MAX_PROB
    )
    floors = {
        "test_internal_fn_le_2": internal["operating"]["fn"] <= 2,
        "test_internal_fp_le_1": internal["operating"]["fp"] <= 1,
        "b_v2_operating_zero_fp": subset_b_pass["prospective_diverse_publishers_v2"]["operating"],
        "c1_v2_operating_zero_fp": subset_b_pass["prospective_hard_benign_v2"]["operating"],
        "c1_v2_val05_zero_fp": subset_b_pass["prospective_hard_benign_v2"]["val_target_fpr_0_5pct"],
        "byte_stress_8of8_threat_tp": byte_stress["operating"]["threat_tp_of_8"] == 8,
        "byte_stress_0of11_benign_fp": byte_stress["operating"]["non_js_benign_fp_of_11"] == 0,
        "b100_operating_ge_213_of_218": b100_op >= 213,
        "b100_val05_ge_215_of_218": b100_05 >= 215,
        "onnx_opset17_branchless_ort_lt_1e5": onnx_ok,
    }
    research_revision_floors = {
        **{k: v for k, v in floors.items() if k != "c1_v2_val05_zero_fp"},
        "c1_v2_max_prob_lt_v4_seed42": c1_tail_pass,
    }

    hard_floor_doc = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "candidate_run": str(run),
        "candidate_arm": args.arm,
        "checkpoint_artifacts_sha256": seed_rec["artifacts"],
        "temperature": temp,
        "thresholds": thresholds,
        "v4_seed42_c1_v2_max_prob_reference": V4_SEED42_C1_V2_MAX_PROB,
        "hard_floors": floors,
        "all_hard_floors_passed": all(floors.values()),
        "research_revision_hard_floors": research_revision_floors,
        "research_revision_all_passed": all(research_revision_floors.values()),
        "val_calib_diagnostics": val_diag,
        "test_internal": internal,
        "subset_b": subset_b_res,
        "phase_2_byte_stress": byte_stress,
        "adaptive_attack_218": adaptive_attack,
        "candidate_onnx": onnx_report,
    }
    _write_json_atomic(hard_floor_path, hard_floor_doc)
    model.to(device).eval()

    # Paired external benign evaluation (post-error-analysis ablation, hash-verified join to ALL 5 frozen baselines)
    bulk_exp = read_json(BULK_EXPORT, BULK_EXPORT_SHA256)
    nap_exp = read_json(NAPIERONE_EXPORT, NAPIERONE_EXPORT_SHA256)
    if digest(PUB192_INPUTS) != PUB192_INPUTS_SHA256:
        raise ValueError("pub192_sha_mismatch")
    with gzip.open(PUB192_INPUTS, "rt", encoding="utf-8") as stream:
        pub192_exp = json.load(stream)

    p_bulk = _score_rows_probs(model, transform, temp, bulk_exp["rows"], device)
    p_nap = _score_rows_probs(model, transform, temp, nap_exp["rows"], device)
    p_pub192 = _score_rows_probs(model, transform, temp, pub192_exp["rows"], device)

    cand_by_sha: dict[str, float | None] = {}
    for rows, probs in ((bulk_exp["rows"], p_bulk), (nap_exp["rows"], p_nap), (pub192_exp["rows"], p_pub192)):
        for r, p in zip(rows, probs, strict=True):
            sha = r["sha256"]
            if sha in cand_by_sha and cand_by_sha[sha] != p:
                raise ValueError(f"duplicate_candidate_sha_score_conflict:{sha}")
            cand_by_sha[sha] = p

    comb_manifest = read_json(FIVE_MODEL_COMPLETE / "combined_external_manifest.json", COMBINED_MANIFEST_SHA256)
    bulk_5m = read_json(FIVE_MODEL_COMPLETE / "scores_publisher_bulk_3127.json", BULK_5M_SHA256)
    nap_5m = read_json(FIVE_MODEL_NAPIERONE / "scores_napierone.json", NAPIERONE_5M_SHA256)
    pub192_5m = read_json(FIVE_MODEL_NAPIERONE / "scores_publisher192.json", PUB192_5M_SHA256)

    baseline_models = (
        "pdf_transgraph_v4",
        "gin_tab_baseline",
        "v3_tab_graph_ssl_inv",
        "v3_tab_only",
        "xgboost_v3",
    )
    base_by_sha: dict[str, dict[str, dict[str, bool | None]]] = {
        "operating": {m: {} for m in baseline_models},
        "val_target_fpr_0_5pct": {m: {} for m in baseline_models},
    }
    for tbl in (bulk_5m, nap_5m, pub192_5m):
        for r in tbl:
            sha = r["sha256"]
            for m in baseline_models:
                op_val = r["operating_fp"][m]
                low_val = r["val_0_5pct_fp"][m]
                if sha in base_by_sha["operating"][m] and base_by_sha["operating"][m][sha] != op_val:
                    raise ValueError(f"duplicate_baseline_sha_conflict:{m}:{sha}")
                if (
                    sha in base_by_sha["val_target_fpr_0_5pct"][m]
                    and base_by_sha["val_target_fpr_0_5pct"][m][sha] != low_val
                ):
                    raise ValueError(f"duplicate_baseline_sha_conflict_low:{m}:{sha}")
                base_by_sha["operating"][m][sha] = op_val
                base_by_sha["val_target_fpr_0_5pct"][m][sha] = low_val

    grand_rows = [
        {"cohort": "publisher_192", "id": r["id"], "source": r["source"], "sha256": r["sha256"]} for r in pub192_5m
    ] + [
        {"cohort": m["cohort"], "id": m["id"], "source": m["source"], "sha256": m["sha256"]}
        for m in comb_manifest
        if m["disposition"] == "selected"
    ]
    grand_shas = [r["sha256"] for r in grand_rows]
    if len(grand_rows) != 2398 or len(set(grand_shas)) != 2398:
        raise ValueError(f"grand_external_count_or_uniqueness_mismatch:{len(grand_rows)}:{len(set(grand_shas))}")
    for sha in grand_shas:
        if sha not in cand_by_sha:
            raise ValueError(f"missing_candidate_external_sha:{sha}")
        for pt_key in ("operating", "val_target_fpr_0_5pct"):
            for m in baseline_models:
                if sha not in base_by_sha[pt_key][m]:
                    raise ValueError(f"missing_baseline_external_sha:{m}:{pt_key}:{sha}")

    bulk_sel_shas = [r["sha256"] for r in bulk_5m if r["disposition"] == "selected"]
    nap_sel_shas = [r["sha256"] for r in nap_5m if r["disposition"] == "selected"]
    pub192_shas = [r["sha256"] for r in pub192_5m]
    nap_all_shas = [r["sha256"] for r in nap_5m]
    bulk_all_shas = [r["sha256"] for r in bulk_5m]

    def _baseline_fp_count(m: str, pt: str, shas: list[str]) -> dict[str, int]:
        mp = base_by_sha[pt][m]
        scored = sum(1 for s in shas if mp.get(s) is not None)
        fps = sum(1 for s in shas if mp.get(s) is True)
        return {"admitted": len(shas), "scored": scored, "observed_events": fps}

    external: dict[str, Any] = {
        "disclosure": "Post-error-analysis benign FPR evidence; external rows never entered training, selection, or calibration."
    }
    for pt, cut in thresholds.items():
        paired_all: dict[str, Any] = {}
        for m in baseline_models:
            b_map = base_by_sha[pt][m]
            rem_src, int_src, ret_src = Counter(), Counter(), Counter()
            both_scored = 0
            for row in grand_rows:
                sha = row["sha256"]
                p = cand_by_sha[sha]
                c_fp = None if p is None else (p >= cut)
                old_fp = b_map.get(sha)
                if c_fp is None or old_fp is None:
                    continue
                both_scored += 1
                if old_fp is True and c_fp is False:
                    rem_src[row["source"]] += 1
                elif old_fp is False and c_fp is True:
                    int_src[row["source"]] += 1
                elif old_fp is True and c_fp is True:
                    ret_src[row["source"]] += 1
            paired_all[m] = {
                "both_scored": both_scored,
                "baseline_fps_removed": int(sum(rem_src.values())),
                "new_fps_introduced": int(sum(int_src.values())),
                "fps_retained": int(sum(ret_src.values())),
                "removed_by_source": dict(sorted(rem_src.items())),
                "introduced_by_source": dict(sorted(int_src.items())),
                "retained_by_source": dict(sorted(ret_src.items())),
            }
        cand_fps = []
        for row in grand_rows:
            p = cand_by_sha[row["sha256"]]
            if p is not None and p >= cut:
                cand_fps.append({"id": row["id"], "source": row["source"], "cohort": row["cohort"], "p": round(p, 4)})
        by_src = defaultdict(list)
        for row in grand_rows:
            by_src[row["source"]].append(cand_by_sha[row["sha256"]])
        six_model_summary = {
            args.arm: {
                "publisher_192": _benign_rates(p_pub192, cut)["observed_events"],
                "napierone_all_999": _benign_rates(p_nap, cut)["observed_events"],
                "publisher_bulk_all_3127": _benign_rates(p_bulk, cut)["observed_events"],
                "grand_external_tlsh_2398": _benign_rates([cand_by_sha[s] for s in grand_shas], cut)["observed_events"],
            }
        }
        for m in baseline_models:
            six_model_summary[m] = {
                "publisher_192": _baseline_fp_count(m, pt, pub192_shas)["observed_events"],
                "napierone_all_999": _baseline_fp_count(m, pt, nap_all_shas)["observed_events"],
                "publisher_bulk_all_3127": _baseline_fp_count(m, pt, bulk_all_shas)["observed_events"],
                "grand_external_tlsh_2398": _baseline_fp_count(m, pt, grand_shas)["observed_events"],
            }
        external[pt] = {
            "threshold": cut,
            "publisher_192": _benign_rates(p_pub192, cut),
            "napierone_all_999": _benign_rates(p_nap, cut),
            "napierone_tlsh_978": _benign_rates([cand_by_sha[s] for s in nap_sel_shas], cut),
            "publisher_bulk_all_3127": _benign_rates(p_bulk, cut),
            "publisher_bulk_tlsh_1229": _benign_rates([cand_by_sha[s] for s in bulk_sel_shas], cut),
            "grand_external_tlsh_2398": _benign_rates([cand_by_sha[s] for s in grand_shas], cut),
            "grand_by_source": {src: _benign_rates(vals, cut) for src, vals in sorted(by_src.items())},
            "six_model_fp_summary": six_model_summary,
            "paired_vs_all_baselines_on_2398": paired_all,
            "paired_vs_v4_on_2398": {
                "v4_fps_removed_by_source": paired_all["pdf_transgraph_v4"]["removed_by_source"],
                "new_fps_introduced_by_source": paired_all["pdf_transgraph_v4"]["introduced_by_source"],
                "fps_retained_by_source": paired_all["pdf_transgraph_v4"]["retained_by_source"],
            },
            "candidate_flagged_rows_2398": cand_fps,
        }

    result = {
        **hard_floor_doc,
        "external_benign_paired": external,
    }
    _write_json_atomic(out_path, result)
    print(
        json.dumps(
            {
                "out_path": str(out_path),
                "all_hard_floors_passed": result["all_hard_floors_passed"],
                "hard_floors": floors,
                "research_revision_all_passed": result["research_revision_all_passed"],
                "research_revision_hard_floors": research_revision_floors,
                "c1_v2_max_prob": c1_all_op["max_probability"],
                "test_internal_op": internal["operating"],
                "b100_op": adaptive_attack["operating"]["budgets"]["100"]["detected_count"],
                "b100_05": adaptive_attack["val_target_fpr_0_5pct"]["budgets"]["100"]["detected_count"],
                "grand_2398_op": external["operating"]["grand_external_tlsh_2398"],
                "grand_2398_05": external["val_target_fpr_0_5pct"]["grand_external_tlsh_2398"],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
