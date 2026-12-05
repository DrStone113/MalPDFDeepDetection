"""Promote Unified 4-Modality PDF-TransGraph (Seed 42), fit Mondrian Conformal, and export branchless 14-input ONNX."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any

import numpy as np
import torch

REPO = Path(__file__).resolve().parents[2]
if str(REPO / "src") not in sys.path:
    sys.path.insert(0, str(REPO / "src"))
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from scripts.deploy.export_onnx_models import export_and_verify, export_candidate_v4_onnx  # noqa: E402
from scripts.lab.eval_loso_malicious_ood import HELD_OUT_OOD_SOURCES, _load_all_pool_corpus  # noqa: E402
from scripts.lab.promote_v4_and_conformal import (  # noqa: E402
    CALIBRATION_V4,
    CANONICAL_WEIGHTS_V4,
    CONTRACT_V4,
    latest_run_dir,
    malicious_ood_metrics,
    sha256,
    sha256_lf,
    summarize_conformal,
)
from scripts.lab.train_eval_transgraph_v3 import REGIME_B_INDICES, REGIME_B_NAMES, apply_temperature  # noqa: E402
from scripts.lab.train_eval_transgraph_v4 import (  # noqa: E402
    DEFAULT_LABEL_VIEW,
    DEFAULT_POOL,
    DEFAULT_SPLIT_VIEW,
    DEFAULT_STRESS,
    DEFAULT_SUPP,
    DEFAULT_TABULAR,
    OFFLINE,
    POOL_ROOT,
    REGRESSION_DISCLOSURE,
    load_checkpoint,
    load_stress,
    pack_graph,
    packed_action_ir,
    predict_v4_custom,
    predict_v4_logits,
    slice_regime_inputs,
)
from scripts.lab.train_unified_transgraph_v4_2 import UNIFIED_ARM  # noqa: E402

from malpdf.models.v4_graph_numpy import SEMANTIC_EVIDENCE_V4_DIM, collate_v4_numpy_feed  # noqa: E402
from malpdf.scanner.conformal import MondrianConformalEvaluator, scaler_arrays_digest  # noqa: E402


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _write_json_lf(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    path.write_bytes(text.encode("utf-8"))


def _archive_prior_v4_1() -> None:
    if not CONTRACT_V4.is_file() or not CANONICAL_WEIGHTS_V4.is_file() or not CALIBRATION_V4.is_file():
        return
    cur_contract = _read_json(CONTRACT_V4)
    if cur_contract.get("model_name") != "pdf_transgraph_v4_1":
        return
    arch_dir = REPO / "artifacts/models/pdf_transgraph_v4/v4_1_archive"
    arch_dir.mkdir(parents=True, exist_ok=True)
    w_dst = arch_dir / "v4_1_seed42.npz"
    c_dst = arch_dir / "transgraph_v4_1_contract.json"
    cal_dst = arch_dir / "conformal_calibration_v4_1.json"
    if not w_dst.is_file():
        shutil.copy2(CANONICAL_WEIGHTS_V4, w_dst)
    if not c_dst.is_file():
        c_dst.write_bytes(CONTRACT_V4.read_bytes().replace(b"\r\n", b"\n"))
    if not cal_dst.is_file():
        cal_dst.write_bytes(CALIBRATION_V4.read_bytes().replace(b"\r\n", b"\n"))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", type=Path, default=None)
    parser.add_argument("--device", choices=("auto", "cpu", "cuda"), default="auto")
    args = parser.parse_args()

    device = torch.device(("cuda" if torch.cuda.is_available() else "cpu") if args.device == "auto" else args.device)
    torch.set_num_threads(min(torch.get_num_threads(), 4))

    if args.run_dir is not None:
        run_dir = args.run_dir.resolve()
    else:
        ptr = OFFLINE / "current_transgraph_v4_2_run.txt"
        run_dir = (
            (REPO / ptr.read_text(encoding="utf-8").strip()).resolve()
            if ptr.is_file()
            else latest_run_dir(REPO / "reports/experiments/transgraph_v4_2")
        )

    metrics = _read_json(run_dir / "metrics.json")
    ckpt_lock = _read_json(run_dir / "checkpoint_lock.json")
    if (
        hashlib.sha256((run_dir / "locked_methodology.json").read_bytes()).hexdigest()
        != ckpt_lock["locked_methodology_sha256"]
    ):
        raise ValueError("locked_methodology_sha256_mismatch")

    seed42_rec = next(r for r in ckpt_lock["arms"][UNIFIED_ARM] if int(r["seed"]) == 42)
    art_dir = REPO / metrics["artifact_directory"]
    model, transform = load_checkpoint(art_dir, seed42_rec, device)
    if not model.config.enable_semantic_modality or int(model.config.semantic_dim) != SEMANTIC_EVIDENCE_V4_DIM:
        raise ValueError("expected_unified_semantic_modality_checkpoint")

    pool = DEFAULT_POOL if DEFAULT_POOL.is_file() else POOL_ROOT / "pooled.jsonl.gz"
    inputs = {
        "pool": pool,
        "tabular": DEFAULT_TABULAR,
        "label_view": DEFAULT_LABEL_VIEW,
        "split_view": DEFAULT_SPLIT_VIEW,
        "benign_supplement": DEFAULT_SUPP,
    }
    input_hashes = {name: sha256(path) for name, path in inputs.items()}

    corpus, _, _, _ = _load_all_pool_corpus(**{f"{name}_path": path for name, path in inputs.items()})
    scoreable = np.isfinite(corpus.raw_73[:, REGIME_B_INDICES]).all(axis=1)
    val = corpus.roles == "val_calib"
    test = corpus.roles == "test_internal"
    source_mask = np.isin(corpus.label_sources, HELD_OUT_OOD_SOURCES) & (corpus.labels == 1)
    selected = np.flatnonzero(val | test | (source_mask & scoreable))

    graphs_sub: list[Any] = [None] * len(corpus.labels)
    for i in selected.tolist():
        if corpus.graph_present[i]:
            n0, n1 = corpus.node_ptr[i : i + 2]
            e0, e1 = corpus.edge_ptr[i : i + 2]
            graphs_sub[i] = pack_graph(
                (
                    corpus.node_x[n0:n1],
                    corpus.node_type[n0:n1],
                    corpus.edge_src[e0:e1],
                    corpus.edge_dst[e0:e1],
                    corpus.edge_rel[e0:e1],
                )
            )
    ir_sel, act_sel = packed_action_ir([graphs_sub[i] for i in selected.tolist()])
    ir_all = np.zeros((len(corpus.labels), 24), dtype=np.float32)
    act_all = np.zeros((len(corpus.labels),), dtype=bool)
    ir_all[selected] = ir_sel
    act_all[selected] = act_sel
    tab_all, _, _, _ = slice_regime_inputs(*transform.transform(corpus.raw_73), "regime_b")

    temperature = float(seed42_rec["temperature"])
    decision_threshold = float(seed42_rec["thresholds"]["thr_val_calib"])
    logits_sel, _ = predict_v4_logits(model, graphs_sub, ir_all, act_all, tab_all, selected, device, batch_size=128)
    probabilities = np.full(len(corpus.labels), np.nan)
    probabilities[selected] = apply_temperature(logits_sel, temperature)

    # Export and verify candidate 14-input ONNX before touching production/
    sample_feeds: list[dict[str, np.ndarray]] = []
    rng_cand = np.random.default_rng(42)
    for idx_c in selected[:8].tolist():
        g_p = graphs_sub[idx_c]
        g_raw = (
            None
            if g_p is None
            else (
                g_p[0],
                g_p[1],
                np.zeros((0,), dtype=np.int64),
                np.zeros((0,), dtype=np.int64),
                np.zeros((0,), dtype=np.int64),
            )
        )
        sem_rand = np.zeros((1, SEMANTIC_EVIDENCE_V4_DIM), dtype=np.float32)
        if idx_c % 2 == 1:
            sem_rand[0, 0] = 1.0
            sem_rand[0, 2] = 3.2
            sem_rand[0, 7] = 1.5
            sem_rand[0, 12] = 0.995
            sem_rand[0, 22] = float(rng_cand.uniform(0.5, 4.0))
        sample_feeds.append(
            collate_v4_numpy_feed(
                tab_all[idx_c : idx_c + 1],
                [g_raw],
                semantic_batch=sem_rand,
                semantic_active_batch=np.ones((1, 1), dtype=np.float32),
            )
        )
    cand_onnx_path = run_dir / f"candidate_{UNIFIED_ARM}_seed42.onnx"
    cand_onnx_meta = export_candidate_v4_onnx(model, cand_onnx_path, sample_feeds, allowed_root=run_dir)
    model.to(device).eval()

    src_weights = art_dir / seed42_rec["weights_file"]
    weight_hash = sha256(src_weights)
    scaler_path = art_dir / seed42_rec["scaler_file"]
    scaler_sha = sha256(scaler_path)
    center_29 = np.asarray(transform.center[REGIME_B_INDICES], dtype=np.float64)
    scale_29 = np.asarray(transform.scale[REGIME_B_INDICES], dtype=np.float64)
    scaler_arr_sha = scaler_arrays_digest(center_29, scale_29)

    conf_metadata = {
        "model": UNIFIED_ARM,
        "training_run": run_dir.name,
        "role": "val_calib",
        "seed": 42,
        "temperature": temperature,
        "decision_threshold": decision_threshold,
        "weights_npz_sha256": weight_hash,
        "onnx_sha256": cand_onnx_meta["onnx_sha256"],
        "scaler_sha256": scaler_sha,
        "scaler_arrays_sha256": scaler_arr_sha,
        "inputs_sha256": input_hashes,
    }
    evaluator = MondrianConformalEvaluator.fit_from_calibration(
        probabilities[val], corpus.labels[val], metadata=conf_metadata
    )

    test_conformal = summarize_conformal(evaluator, probabilities[test], corpus.labels[test])
    stress_rows, stress_raw, stress_graphs = load_stress()
    stress_logits, _ = predict_v4_custom(model, transform, stress_raw, stress_graphs, device)
    stress_probs = apply_temperature(stress_logits, temperature)

    b_tracks = metrics["prospective_subset_b"]["tracks"]
    b_rep = b_tracks["prospective_diverse_publishers_v2"]["independent_representatives"]
    c_rep = b_tracks["prospective_hard_benign_v2"]["independent_representatives"]
    b_fp = int(b_rep.get("false_positives", b_rep.get("alerts", 0)))
    c_fp = int(c_rep.get("false_positives", c_rep.get("alerts", 0)))
    summary = metrics["summary"]
    ir_weight_mean = float(np.mean([r["mean_modality_weights_test"][2] for r in metrics["seeds"]]))
    non_js_fp_all = sum(int(r["byte_stress"]["non_js_benign_fp_of_11"]) for r in metrics["seeds"])
    controls_fp_all = sum(int(r["reviewed_controls_alerts_thr_f1"]) for r in metrics["seeds"])
    seed42_stress_tp = int(seed42_rec["byte_stress"]["threat_tp_of_8"])
    max_neutral_diff = max(float(r["max_neutral_struct_abs_diff"]) for r in metrics["seeds"])

    prior_v41_conf_path = (
        REPO / "artifacts/models/pdf_transgraph_v4/v4_1_archive/conformal_calibration_v4_1.json"
        if (REPO / "artifacts/models/pdf_transgraph_v4/v4_1_archive/conformal_calibration_v4_1.json").is_file()
        else CALIBRATION_V4
    )
    prior_ev = MondrianConformalEvaluator.from_json_file(prior_v41_conf_path)
    max_ncm_diff = max(
        float(np.max(np.abs(np.asarray(evaluator.ncm_benign) - np.asarray(prior_ev.ncm_benign)))),
        float(np.max(np.abs(np.asarray(evaluator.ncm_malicious) - np.asarray(prior_ev.ncm_malicious)))),
    )

    gate_checks = {
        "neutral_zero_activity_exact_0_ulp": max_neutral_diff == 0.0,
        "val_calib_ncm_exact_vs_stage1": max_ncm_diff <= 1e-5,
        "val_calib_multimodal_acc_ge_0998": summary["val_calib_multimodal_accuracy"]["mean"] >= 0.998,
        "test_all_pr_auc_mean_ge_099995": summary["test_all_pr_auc"]["mean"] >= 0.99995,
        "action_ir_weight_gt_010": ir_weight_mean > 0.10,
        "seed42_byte_stress_8_of_8": seed42_stress_tp == 8,
        "all_seeds_non_js_benign_0_fp": non_js_fp_all == 0,
        "all_seeds_controls_0_fp": controls_fp_all == 0,
        "subset_b_track_b_0_fp": b_fp == 0,
        "subset_b_track_c1_le_1_fp": c_fp <= 1,
        "conformal_singleton_acc_eq_1000": (test_conformal["singleton_accuracy"] or 0.0) >= 0.9999,
        "conformal_benign_cov_ge_0985": (test_conformal["coverage"]["benign"] or 0.0) >= 0.985,
        "conformal_malicious_cov_ge_0960": (test_conformal["coverage"]["malicious"] or 0.0) >= 0.960,
        "candidate_onnx_branchless_opset17": cand_onnx_meta["opset"] == 17 and not cand_onnx_meta["control_flow_ops"],
        "candidate_onnx_parity_lt_1e5": cand_onnx_meta["max_logit_diff"] < 1e-5,
    }
    if not all(gate_checks.values()):
        failed = [k for k, v in gate_checks.items() if not v]
        raise RuntimeError(f"unified_v4_2_promotion_gate_failed:{failed}")

    _archive_prior_v4_1()

    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO, text=True).strip()
    now = datetime.now(timezone.utc)
    conf_out = REPO / "reports/experiments/mondrian_conformal_v4" / f"run_{now:%Y%m%dT%H%M%S%fZ}_{revision[:12]}"
    conf_out.mkdir(parents=True, exist_ok=False)

    evaluator.to_json_file(CALIBRATION_V4)
    CALIBRATION_V4.write_bytes(CALIBRATION_V4.read_bytes().replace(b"\r\n", b"\n"))
    cal_lf_sha = sha256_lf(CALIBRATION_V4)

    ood_sources = {}
    for source in HELD_OUT_OOD_SOURCES:
        source_rows = source_mask & (corpus.label_sources == source)
        scored = source_rows & scoreable
        ood_sources[source] = malicious_ood_metrics(evaluator, probabilities[scored], decision_threshold)

    _write_json_lf(
        conf_out / "locked_methodology.json",
        {
            **conf_metadata,
            "generated_utc": now.isoformat(),
            "revision": revision,
            "device": str(device),
            "alpha_benign": evaluator.alpha_benign,
            "alpha_malicious": evaluator.alpha_malicious,
            "calibration_sha256": sha256(CALIBRATION_V4),
            "calibration_lf_sha256": cal_lf_sha,
            "stress_export_sha256": sha256(DEFAULT_STRESS),
            "source_methodology_sha256": hashlib.sha256((run_dir / "locked_methodology.json").read_bytes()).hexdigest(),
            "regression_provenance": REGRESSION_DISCLOSURE,
        },
    )
    _write_json_lf(
        conf_out / "metrics.json",
        {
            "calibration": {"benign_count": len(evaluator.ncm_benign), "malicious_count": len(evaluator.ncm_malicious)},
            "test_internal": test_conformal,
            "loso_malicious_ood_screen": ood_sources,
            "phase_2_byte_stress_probs": [
                {"id": row["id"], "group": row["group"], "probability": float(p)}
                for row, p in zip(stress_rows, stress_probs, strict=True)
            ],
            "candidate_onnx": cand_onnx_meta,
            "promotion_gates": gate_checks,
            "all_gates_passed": True,
        },
    )

    CANONICAL_WEIGHTS_V4.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src_weights, CANONICAL_WEIGHTS_V4)
    if sha256(CANONICAL_WEIGHTS_V4) != weight_hash:
        raise RuntimeError("copied_v4_2_weights_sha256_mismatch")

    subset_run = latest_run_dir(REPO / "reports/experiments/transgraph_v4_subset_b")
    attack_run = latest_run_dir(REPO / "reports/experiments/problem_space_adaptive_attack")
    contract_payload = {
        "contract_version": "pdf-transgraph-v4-regime-b",
        "fitted_on": "clean_split_20261122T064432Z+v32_benign_supplement_b",
        "source_run": run_dir.name,
        "conformal_run": conf_out.name,
        "subset_b_run": subset_run.name,
        "adaptive_attack_run": attack_run.name,
        "model_name": UNIFIED_ARM,
        "model_display_name": "PDF-TransGraph v4.2",
        "regime": "regime_b",
        "seed": 42,
        "parameter_count": int(seed42_rec["parameter_count"]),
        "temperature": temperature,
        "decision_threshold": decision_threshold,
        "weights_npz_sha256": weight_hash,
        "qualified_candidate_onnx_sha256": cand_onnx_meta["onnx_sha256"],
        "scaler_sha256": scaler_sha,
        "scaler_arrays_sha256": scaler_arr_sha,
        "conformal_calibration_filename": CALIBRATION_V4.name,
        "conformal_calibration_sha256": cal_lf_sha,
        "model_config": model.config.to_dict(),
        "feature_names": list(REGIME_B_NAMES),
        "feature_indices_73": REGIME_B_INDICES.tolist(),
        "center": center_29.tolist(),
        "scale": scale_29.tolist(),
    }
    _write_json_lf(CONTRACT_V4, contract_payload)

    # Also write self-contained candidate bundle inside run_dir for air-gapped REMnux Lab verification
    bundle_dir = run_dir / "bundle"
    bundle_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src_weights, bundle_dir / "v4_2_seed42.npz")
    evaluator_bundle = MondrianConformalEvaluator.fit_from_calibration(
        probabilities[val],
        corpus.labels[val],
        metadata={**conf_metadata, "onnx_sha256": cand_onnx_meta["onnx_sha256"]},
    )
    bundle_conf_path = bundle_dir / "conformal_calibration_v4.json"
    evaluator_bundle.to_json_file(bundle_conf_path)
    bundle_conf_path.write_bytes(bundle_conf_path.read_bytes().replace(b"\r\n", b"\n"))
    bundle_conf_sha = sha256_lf(bundle_conf_path)
    _write_json_lf(
        bundle_dir / "transgraph_v4_2_contract.json",
        {
            **contract_payload,
            "onnx_sha256": cand_onnx_meta["onnx_sha256"],
            "conformal_calibration_sha256": bundle_conf_sha,
        },
    )

    manifest = export_and_verify()
    # Update conformal_calibration_v4.json metadata with final production onnx_sha256 as well if needed
    print(
        json.dumps(
            {
                "promoted_run": run_dir.name,
                "conformal_run": conf_out.name,
                "gates": gate_checks,
                "production_binary_onnx": manifest["binary_model"],
                "neural_forward_benchmark_cpu": manifest["neural_forward_benchmark_cpu"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
