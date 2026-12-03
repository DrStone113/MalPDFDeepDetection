"""End-to-end live binary PDF byte-stream, conformal, CDR, and cross-OS verification for candidate PDF-TransGraph v4.1."""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any
import zlib

import numpy as np
import pikepdf
import pymupdf as fitz

REPO = Path(__file__).resolve().parents[2]
if str(REPO / "src") not in sys.path:
    sys.path.insert(0, str(REPO / "src"))
if str(REPO / "production") not in sys.path:
    sys.path.insert(0, str(REPO / "production"))
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from malpdf.cdr.engine import PDFDisarmer, _compute_ssim_uint8, _pixmap_pixels
from malpdf.scanner.conformal import (
    MondrianConformalEvaluator,
    _has_reparse_or_symlink,
    scaler_arrays_digest,
    validate_candidate_regular_file,
)
from malpdf.scanner.ingestion import REGIME_B_INDICES, REGIME_B_NAMES

CANONICAL_RUN_REL = "reports/experiments/transgraph_v4_1/run_20261201T142056641450Z_6ec88c0624b8"
ARXIV_COUNTS = (1, 5, 10, 25, 50, 100, 150, 253)
GRAFT_BUDGETS = (1, 10, 25, 50, 100)
CARRIER_KINDS = ("standard", "linearized", "objstm_packed", "incremental_2eof", "hex_escaped_trigger")
PINNED_SAFE_FIXTURE_SHA256S = {
    "real_benign_document.pdf": "ef43e7f9e1c138d5d5279fe3c16e54c7d0a63c1a056f5008550872e31b4b0fa7",
    "real_threat_document.pdf": "b260f9e53f0b8dabdc9ac81e93119e9b66766db88f8ece507596c7039cff9eca",
    "phish_uri_test.pdf": "1c26019914dd5674e73ef0f2071adac609703777d8cedf48e53d3039d1da1672",
}
MAX_SAFE_FIXTURE_BYTES = 2 * 1024 * 1024
PINNED_V4_0_ONNX_FILENAME = "pdf_transgraph_v4.onnx"
PINNED_V4_0_ONNX_SHA256 = "940df1ebccc81d528413420ee97c8c7a3e1a20f4a7e9ca7b9844afcd33d13785"
PINNED_V4_0_CONTRACT_LF_SHA256 = "94d3c6962d3fb985b093bd59785e955b246fd96f829e9833c5a6c466dbeb8320"
PINNED_V4_0_CONFORMAL_LF_SHA256 = "977ed62d0238d99a89f6aa7279058362a460adc4d3ee6d26c248d002725de184"


def _read_bounded_regular_bytes(path: Path, max_bytes: int, label: str) -> bytes:
    resolved = validate_candidate_regular_file(path, label)
    with resolved.open("rb") as fh:
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"{label}_exceeds_max_bytes:{resolved.name}")
    return raw


def _materialize_pinned_v4_0_bundle(work_dir: Path) -> dict[str, Any]:
    v40_dir = work_dir / "_pinned_v4_0_bundle"
    v40_dir.mkdir(parents=True, exist_ok=True)
    prod_onnx_p = REPO / "production/models" / PINNED_V4_0_ONNX_FILENAME
    prod_contract_p = REPO / "production/configs/transgraph_v4_contract.json"
    prod_conf_p = REPO / "production/configs/conformal_calibration_v4.json"
    arch_root = REPO / "artifacts/models/pdf_transgraph_v4/v4_0_archive"

    source_onnx_p = prod_onnx_p
    source_contract_p = prod_contract_p
    source_conf_p = prod_conf_p
    if not (
        prod_onnx_p.is_file()
        and prod_contract_p.is_file()
        and prod_conf_p.is_file()
        and _sha256_file(prod_onnx_p) == PINNED_V4_0_ONNX_SHA256
        and _sha256_bytes(prod_contract_p.read_bytes().replace(b"\r\n", b"\n")) == PINNED_V4_0_CONTRACT_LF_SHA256
        and _sha256_bytes(prod_conf_p.read_bytes().replace(b"\r\n", b"\n")) == PINNED_V4_0_CONFORMAL_LF_SHA256
    ):
        source_onnx_p = arch_root / PINNED_V4_0_ONNX_FILENAME
        source_contract_p = arch_root / "transgraph_v4_contract.json"
        source_conf_p = arch_root / "conformal_calibration_v4.json"

    onnx_bytes = _read_bounded_regular_bytes(source_onnx_p, 32 * 1024 * 1024, "v4_0_onnx")
    onnx_sha = _sha256_bytes(onnx_bytes)
    if onnx_sha != PINNED_V4_0_ONNX_SHA256:
        raise ValueError("v4_0_baseline_onnx_sha256_mismatch")
    contract_lf = _read_bounded_regular_bytes(source_contract_p, 2 * 1024 * 1024, "v4_0_contract").replace(
        b"\r\n", b"\n"
    )
    if _sha256_bytes(contract_lf) != PINNED_V4_0_CONTRACT_LF_SHA256:
        raise ValueError("v4_0_baseline_contract_sha256_mismatch")
    conf_lf = _read_bounded_regular_bytes(source_conf_p, 4 * 1024 * 1024, "v4_0_conformal").replace(b"\r\n", b"\n")
    if _sha256_bytes(conf_lf) != PINNED_V4_0_CONFORMAL_LF_SHA256:
        raise ValueError("v4_0_baseline_conformal_sha256_mismatch")

    base_contract = json.loads(contract_lf.decode("utf-8", errors="strict"))
    base_conf = json.loads(conf_lf.decode("utf-8", errors="strict"))
    arr_sha = scaler_arrays_digest(np.asarray(base_contract["center"]), np.asarray(base_contract["scale"]))
    base_conf["metadata"] = {
        **base_conf["metadata"],
        "onnx_sha256": onnx_sha,
        "scaler_arrays_sha256": arr_sha,
    }
    priv_onnx = v40_dir / PINNED_V4_0_ONNX_FILENAME
    priv_onnx.write_bytes(onnx_bytes)
    priv_conf = v40_dir / "conformal_calibration_v4_0.json"
    priv_conf_bytes = (json.dumps(base_conf, indent=2, allow_nan=False) + "\n").encode("utf-8")
    priv_conf.write_bytes(priv_conf_bytes)
    priv_conf_sha = _sha256_bytes(priv_conf_bytes)
    priv_contract = v40_dir / "transgraph_v4_0_contract.json"
    priv_contract_bytes = (
        json.dumps(
            {
                **base_contract,
                "model_display_name": "PDF-TransGraph v4",
                "onnx_sha256": onnx_sha,
                "scaler_arrays_sha256": arr_sha,
                "conformal_calibration_filename": priv_conf.name,
                "conformal_calibration_sha256": priv_conf_sha,
            },
            indent=2,
            allow_nan=False,
        )
        + "\n"
    ).encode("utf-8")
    priv_contract.write_bytes(priv_contract_bytes)
    return {
        "onnx_path": priv_onnx,
        "source_onnx_path": str(source_onnx_p),
        "onnx_sha256": onnx_sha,
        "source_contract_lf_sha256": PINNED_V4_0_CONTRACT_LF_SHA256,
        "source_conformal_lf_sha256": PINNED_V4_0_CONFORMAL_LF_SHA256,
        "contract_path": priv_contract,
        "contract_sha256": _sha256_bytes(priv_contract_bytes),
        "conformal_dir": v40_dir,
        "conformal_sha256": priv_conf_sha,
    }


def append_incremental_pdf_bytes(raw: bytes, producer_note: str = "MalPDF Incremental") -> bytes:
    m_root = re.search(rb"/Root\s+(\d+\s+\d+\s+R)", raw)
    m_size = list(re.finditer(rb"/Size\s+(\d+)", raw))
    m_sx = list(re.finditer(rb"startxref\s+(\d+)\s+%%EOF", raw))
    if not m_root or not m_size or not m_sx:
        raise ValueError("missing_classic_xref_markers_for_incremental_update")
    root_ref = m_root.group(1).decode("ascii")
    obj_id = int(m_size[-1].group(1))
    prev_sx = int(m_sx[-1].group(1))
    base = raw if raw.endswith(b"\n") else raw + b"\n"
    obj_offset = len(base)
    safe_note = re.sub(r"[^A-Za-z0-9 _.-]", "", producer_note)
    obj_bytes = f"{obj_id} 0 obj\n<< /Producer ({safe_note}) >>\nendobj\n".encode("ascii")
    xref_offset = obj_offset + len(obj_bytes)
    xref_bytes = (
        f"xref\n{obj_id} 1\n{obj_offset:010d} 00000 n \n"
        f"trailer\n<< /Size {obj_id + 1} /Root {root_ref} /Info {obj_id} 0 R /Prev {prev_sx} >>\n"
        f"startxref\n{xref_offset}\n%%EOF\n"
    ).encode("ascii")
    return base + obj_bytes + xref_bytes


def _validate_non_production_output_path(path: Path) -> Path:
    raw_p = Path(path)
    if _has_reparse_or_symlink(raw_p):
        raise ValueError(f"output_path_link_rejected:{raw_p}")
    resolved = raw_p.resolve()
    prod_root = (REPO / "production").resolve()
    if prod_root == resolved or prod_root in resolved.parents:
        raise ValueError(f"output_path_inside_production:{resolved}")
    if resolved.exists():
        st = os.lstat(resolved)
        if st.st_nlink > 1:
            raise ValueError(f"output_path_hardlink_rejected:{resolved}")
    return resolved


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _write_json_lf_atomic(path: Path, payload: dict[str, Any]) -> str:
    resolved = _validate_non_production_output_path(path)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{resolved.stem}_", suffix=".tmp", dir=str(resolved.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
        os.replace(tmp_name, resolved)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
    return _sha256_bytes(raw)


def _snapshot_protected_files(repo: Path) -> dict[str, str]:
    targets = sorted(
        list((repo / "production/models").glob("*"))
        + list((repo / "production/configs").glob("*"))
        + [
            repo / "configs/transgraph_v4_contract.json",
            repo / "configs/conformal_calibration_v4.json",
            repo / "data/processed/pooled_bulk/offline_provenance/current_transgraph_v4_run.txt",
        ]
    )
    return {p.relative_to(repo).as_posix(): _sha256_file(p) for p in targets if p.is_file()}


def build_candidate_runtime_bundle(run_dir: Path) -> dict[str, Any]:
    from scripts.lab import score_v4_subset_b as subset_b
    from scripts.lab import train_eval_transgraph_v4 as v4
    from scripts.lab.run_problem_space_adaptive_attack import raw_graphs
    import torch

    prod_root = (REPO / "production").resolve()
    bundle_dir = (run_dir / "runtime_candidate_bundle").resolve()
    if prod_root == bundle_dir or prod_root in bundle_dir.parents:
        raise ValueError("bundle_dir_under_production")

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    torch.set_num_threads(min(torch.get_num_threads(), 4))
    resolved_run, seed_rec, model, transform, methodology = v4.load_run_seed42(run_dir, device, arm=v4.V4_1_MODEL)

    qual_report = json.loads((resolved_run / "qualification_and_external_6model.json").read_text(encoding="utf-8"))
    onnx_path = resolved_run / "candidate_pdf_transgraph_v4_1_seed42.onnx"
    if not onnx_path.is_file():
        raise FileNotFoundError(f"Missing qualified candidate ONNX: {onnx_path}")
    onnx_sha = _sha256_file(onnx_path)
    if onnx_sha != qual_report["candidate_onnx"]["onnx_sha256"]:
        raise ValueError("candidate_onnx_sha256_drift_vs_qualification")

    art_dir = Path(
        methodology.get("artifact_directory")
        or (REPO / "data/processed/pooled_bulk/transgraph_v4_1" / resolved_run.name)
    )
    if not art_dir.is_absolute():
        art_dir = REPO / art_dir
    weights_path = art_dir / seed_rec["weights_file"]
    scaler_path = art_dir / seed_rec["scaler_file"]
    config_path = art_dir / seed_rec["config_file"]
    weights_sha = _sha256_file(weights_path)
    scaler_sha = _sha256_file(scaler_path)
    config_sha = _sha256_file(config_path)
    if (
        weights_sha != qual_report["checkpoint_artifacts_sha256"]["v4_1_seed42.npz"]
        or scaler_sha != qual_report["checkpoint_artifacts_sha256"]["robust_transform_seed42.npz"]
        or config_sha != qual_report["checkpoint_artifacts_sha256"]["v4_1_config_seed42.json"]
    ):
        raise ValueError("candidate_checkpoint_sha256_drift_vs_qualification")

    with np.load(scaler_path, allow_pickle=False) as sc_npz:
        sc_center_73 = np.asarray(sc_npz["center"], dtype=np.float64)
        sc_scale_73 = np.asarray(sc_npz["scale"], dtype=np.float64)
    center_29 = sc_center_73[list(REGIME_B_INDICES)]
    scale_29 = sc_scale_73[list(REGIME_B_INDICES)]
    if not np.array_equal(center_29, np.asarray(transform.center, dtype=np.float64)[list(REGIME_B_INDICES)]):
        raise ValueError("transform_center_mismatch")
    if not np.array_equal(scale_29, np.asarray(transform.scale, dtype=np.float64)[list(REGIME_B_INDICES)]):
        raise ValueError("transform_scale_mismatch")
    arrays_sha = scaler_arrays_digest(center_29, scale_29)

    v4_ref_conf = json.loads((REPO / "configs/conformal_calibration_v4.json").read_text(encoding="utf-8"))
    expected_inputs_sha = v4_ref_conf["metadata"]["inputs_sha256"]
    if {k: methodology["inputs_sha256"].get(k) for k in expected_inputs_sha} != expected_inputs_sha:
        raise ValueError("val_calib_inputs_sha256_mismatch_vs_locked_v4")

    pool = v4.DEFAULT_POOL if v4.DEFAULT_POOL.is_file() else v4.POOL_ROOT / "pooled.jsonl.gz"
    actual_inputs_sha = {
        "pool": _sha256_file(pool),
        "tabular": _sha256_file(v4.DEFAULT_TABULAR),
        "label_view": _sha256_file(v4.DEFAULT_LABEL_VIEW),
        "split_view": _sha256_file(v4.DEFAULT_SPLIT_VIEW),
        "benign_supplement": _sha256_file(v4.DEFAULT_SUPP),
    }
    if actual_inputs_sha != expected_inputs_sha:
        raise ValueError("actual_corpus_input_files_sha256_mismatch")
    corpus = v4.load_pooled_corpus(
        pool_path=pool,
        tabular_path=v4.DEFAULT_TABULAR,
        label_view_path=v4.DEFAULT_LABEL_VIEW,
        split_view_path=v4.DEFAULT_SPLIT_VIEW,
        benign_supplement_path=v4.DEFAULT_SUPP,
    )
    calib_idx = np.flatnonzero(corpus.roles == "val_calib")
    test_idx = np.flatnonzero(corpus.roles == "test_internal")
    cal_y = corpus.labels[calib_idx]
    test_y = corpus.labels[test_idx]
    if len(cal_y) != 2152 or int((cal_y == 0).sum()) != 1023 or int((cal_y == 1).sum()) != 1129:
        raise ValueError("val_calib_label_counts_mismatch")

    cal_identities_sha = _sha256_bytes(
        json.dumps([str(corpus.shas[i]) for i in calib_idx], separators=(",", ":")).encode("utf-8")
    )
    temp = float(seed_rec["temperature"])
    thr_op = float(seed_rec["thresholds"]["thr_val_calib"])

    cal_logits = v4.predict_v4_custom(
        model, transform, corpus.raw_73[calib_idx], raw_graphs(corpus, calib_idx), device, batch_size=64
    )[0]
    if not np.isfinite(cal_logits).all():
        raise ValueError("val_calib_nonfinite_logits")
    p_cal = np.asarray(v4.apply_temperature(cal_logits, temp), dtype=np.float64)
    cal_probs_sha = _sha256_bytes(np.ascontiguousarray(p_cal, dtype="<f8").tobytes())

    conf_metadata = {
        "model": "pdf_transgraph_v4_1",
        "training_run": resolved_run.name,
        "role": "val_calib",
        "seed": 42,
        "temperature": temp,
        "decision_threshold": thr_op,
        "weights_npz_sha256": weights_sha,
        "onnx_sha256": onnx_sha,
        "scaler_sha256": scaler_sha,
        "scaler_arrays_sha256": arrays_sha,
        "val_calib_ordered_identities_sha256": cal_identities_sha,
        "val_calib_probs_sha256": cal_probs_sha,
        "inputs_sha256": expected_inputs_sha,
    }
    evaluator = MondrianConformalEvaluator.fit_from_calibration(
        p_cal,
        cal_y,
        alpha_benign=0.01,
        alpha_malicious=0.01,
        metadata=conf_metadata,
    )
    conf_filename = "conformal_calibration_v4_1.json"
    conf_path = bundle_dir / conf_filename
    conf_payload = {
        "ncm_benign": list(evaluator.ncm_benign),
        "ncm_malicious": list(evaluator.ncm_malicious),
        "alpha_benign": evaluator.alpha_benign,
        "alpha_malicious": evaluator.alpha_malicious,
        "metadata": conf_metadata,
    }
    conf_sha = _write_json_lf_atomic(conf_path, conf_payload)

    model_cfg = json.loads(config_path.read_text(encoding="utf-8"))
    contract_payload = {
        "contract_version": "pdf-transgraph-v4-regime-b",
        "fitted_on": "clean_split_20261122T064432Z+v32_benign_supplement_b",
        "source_run": resolved_run.name,
        "model_name": "pdf_transgraph_v4_1",
        "model_display_name": "PDF-TransGraph v4.1",
        "regime": "regime_b",
        "seed": 42,
        "parameter_count": int(sum(p.numel() for p in model.parameters())),
        "temperature": temp,
        "decision_threshold": thr_op,
        "weights_npz_sha256": weights_sha,
        "onnx_sha256": onnx_sha,
        "scaler_sha256": scaler_sha,
        "scaler_arrays_sha256": arrays_sha,
        "conformal_calibration_filename": conf_filename,
        "conformal_calibration_sha256": conf_sha,
        "model_config": model_cfg,
        "feature_names": list(REGIME_B_NAMES),
        "feature_indices_73": list(REGIME_B_INDICES),
        "center": center_29.tolist(),
        "scale": scale_29.tolist(),
    }
    contract_path = bundle_dir / "transgraph_v4_1_contract.json"
    contract_sha = _write_json_lf_atomic(contract_path, contract_payload)

    test_logits = v4.predict_v4_custom(
        model, transform, corpus.raw_73[test_idx], raw_graphs(corpus, test_idx), device, batch_size=64
    )[0]
    p_test = np.asarray(v4.apply_temperature(test_logits, temp), dtype=np.float64)
    test_evals = [evaluator.evaluate(float(p)) for p in p_test]
    true_label_str = ["MALICIOUS" if int(y) == 1 else "BENIGN" for y in test_y]
    covered = [lbl in ev["prediction_set"] for lbl, ev in zip(true_label_str, test_evals, strict=True)]
    singletons = [
        (lbl, ev["prediction_set"][0])
        for lbl, ev in zip(true_label_str, test_evals, strict=True)
        if len(ev["prediction_set"]) == 1
    ]

    ood_inputs, _ = subset_b.load_subset(
        subset_b.DEFAULT_EXPORT, subset_b.DEFAULT_REFERENCE, methodology["inputs_sha256"]
    )

    def _eval_ood_conformal(key: str) -> dict[str, Any]:
        _intake_n, _meta, x_raw, g_list = ood_inputs[key]
        logits_k = v4.predict_v4_custom(model, transform, x_raw, g_list, device, batch_size=64)[0]
        probs_k = v4.apply_temperature(logits_k, temp)
        states = [evaluator.evaluate(float(p))["conformal_state"] for p in probs_k]
        return {
            "scored": len(states),
            "certified_benign": sum(s == "CERTIFIED_BENIGN" for s in states),
            "certified_malicious": sum(s == "CERTIFIED_MALICIOUS" for s in states),
            "ambiguous_both": sum(s == "AMBIGUOUS_BOTH" for s in states),
            "drift_ood_empty": sum(s == "DRIFT_OOD_EMPTY" for s in states),
        }

    return {
        "bundle_dir": str(bundle_dir),
        "weights_path": str(weights_path),
        "weights_sha256": weights_sha,
        "onnx_path": str(onnx_path),
        "onnx_sha256": onnx_sha,
        "scaler_path": str(scaler_path),
        "scaler_sha256": scaler_sha,
        "scaler_arrays_sha256": arrays_sha,
        "contract_path": str(contract_path),
        "contract_sha256": contract_sha,
        "conformal_path": str(conf_path),
        "conformal_sha256": conf_sha,
        "val_calib_ordered_identities_sha256": cal_identities_sha,
        "val_calib_probs_sha256": cal_probs_sha,
        "conformal_evaluation": {
            "test_internal_2027": {
                "overall_coverage": sum(covered) / len(covered),
                "benign_coverage": sum(c for c, y in zip(covered, test_y, strict=True) if int(y) == 0)
                / int((test_y == 0).sum()),
                "malicious_coverage": sum(c for c, y in zip(covered, test_y, strict=True) if int(y) == 1)
                / int((test_y == 1).sum()),
                "singleton_count": len(singletons),
                "singleton_rate": len(singletons) / len(test_evals),
                "singleton_accuracy": sum(a == b for a, b in singletons) / max(len(singletons), 1),
            },
            "track_b_v2": _eval_ood_conformal("prospective_diverse_publishers_v2"),
            "track_c1_v2": _eval_ood_conformal("prospective_hard_benign_v2"),
        },
    }


def _hex_escape_trigger_bytes(src_path: Path, dst_path: Path) -> None:
    tmp_uncomp = dst_path.with_suffix(".uncomp.pdf")
    with pikepdf.open(src_path) as pdf:
        pdf.save(
            tmp_uncomp,
            object_stream_mode=pikepdf.ObjectStreamMode.disable,
            compress_streams=False,
            deterministic_id=True,
        )
    raw = tmp_uncomp.read_bytes()
    tmp_uncomp.unlink()
    mutated = raw.replace(b"/OpenAction", b"/#4FpenAction").replace(b"/JavaScript", b"/#4AavaScript")
    if mutated == raw:
        raise ValueError("hex_escape_mutation_noop")
    dst_path.write_bytes(mutated)


def _apply_passive_pdf_graft(
    src_path: Path, dst_path: Path, budget: int, *, objstm_mode: Any, linearize: bool = False
) -> None:
    with pikepdf.open(src_path) as pdf:
        pad_items = []
        n_streams = max(1, budget // 2)
        n_dicts = budget - n_streams
        for i in range(n_streams):
            stream_payload = f"BT /F1 10 Tf 72 {700 - (i % 20) * 12} Td (Benign reference paragraph {i} budget {budget}) Tj ET".encode(
                "ascii"
            )
            pad_items.append(pdf.make_indirect(pikepdf.Stream(pdf, stream_payload)))
        for j in range(n_dicts):
            pad_items.append(
                pdf.make_indirect(
                    pikepdf.Dictionary(
                        Type=pikepdf.Name("/MetadataNote"),
                        Index=j,
                        Budget=budget,
                        Summary=pikepdf.String(f"Benign structural catalog entry {j} of {budget}"),
                    )
                )
            )
        if budget >= 25:
            for k in range(min(5, budget // 20)):
                pdf.attachments[f"benign_appendix_{budget}_{k}.tex"] = (
                    f"% Supplemental LaTeX section {k} for budget {budget}\n\\section{{Appendix {k}}}\n".encode("utf-8")
                )
        pdf.Root["/XBenignGraftSubtree"] = pikepdf.Array(pad_items)
        pdf.save(dst_path, object_stream_mode=objstm_mode, linearize=linearize, deterministic_id=True)


def materialize_68_real_pdfs_and_cdr_cases(
    work_dir: Path, fixtures_dir: Path
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    pinned_fx_dir = work_dir / "_pinned_safe_fixtures"
    pinned_fx_dir.mkdir(parents=True, exist_ok=True)
    private_fx: dict[str, Path] = {}
    for fx_name, expected_sha in PINNED_SAFE_FIXTURE_SHA256S.items():
        raw_fx = _read_bounded_regular_bytes(fixtures_dir / fx_name, MAX_SAFE_FIXTURE_BYTES, "safe_fixture")
        if _sha256_bytes(raw_fx) != expected_sha:
            raise ValueError(f"safe_fixture_sha256_mismatch:{fx_name}")
        priv_path = pinned_fx_dir / fx_name
        priv_path.write_bytes(raw_fx)
        private_fx[fx_name] = priv_path
    ben_src = private_fx["real_benign_document.pdf"]
    thr_src = private_fx["real_threat_document.pdf"]
    phish_src = private_fx["phish_uri_test.pdf"]

    cohort_dir = work_dir / "cohort_68"
    cdr_src_dir = work_dir / "cdr_sources"
    cohort_dir.mkdir(parents=True, exist_ok=True)
    cdr_src_dir.mkdir(parents=True, exist_ok=True)
    specs: list[tuple[str, str, str, Path]] = []

    for cid, label, src in (
        ("A01_real_benign_document", "BENIGN", ben_src),
        ("A02_real_threat_document", "MALICIOUS", thr_src),
        ("A03_phish_uri_test", "MALICIOUS", phish_src),
    ):
        dst = cohort_dir / f"{cid}.pdf"
        shutil.copyfile(src, dst)
        specs.append((cid, "GroupA_RealFixtures", label, dst))

    for cid, lin, objm, comp in (
        ("B01_benign_repacked", False, pikepdf.ObjectStreamMode.preserve, True),
        ("B02_benign_linearized", True, pikepdf.ObjectStreamMode.preserve, True),
        ("B03_benign_objstm_packed", False, pikepdf.ObjectStreamMode.generate, True),
        ("B12_benign_uncompressed_streams", False, pikepdf.ObjectStreamMode.disable, False),
    ):
        dst = cohort_dir / f"{cid}.pdf"
        with pikepdf.open(ben_src) as pdf:
            pdf.save(
                dst,
                deterministic_id=True,
                linearize=lin,
                object_stream_mode=objm,
                compress_streams=comp,
                stream_decode_level=pikepdf.StreamDecodeLevel.none if comp else pikepdf.StreamDecodeLevel.generalized,
            )
        specs.append((cid, "GroupB_Phase2ByteStress", "BENIGN", dst))

    base_b = work_dir / "_base_ben.pdf"
    with pikepdf.open(ben_src) as pdf:
        pdf.save(base_b, object_stream_mode=pikepdf.ObjectStreamMode.disable, deterministic_id=True)
    dst_b_inc = cohort_dir / "B04_benign_incremental_update.pdf"
    dst_b_inc.write_bytes(append_incremental_pdf_bytes(base_b.read_bytes(), "Benign Incremental Save"))
    specs.append(("B04_benign_incremental_update", "GroupB_Phase2ByteStress", "BENIGN", dst_b_inc))

    dst_acro = cohort_dir / "B05_benign_acroform_fields.pdf"
    with pikepdf.open(ben_src) as pdf:
        w = pdf.make_indirect(
            pikepdf.Dictionary(
                Type=pikepdf.Name.Annot,
                Subtype=pikepdf.Name.Widget,
                FT=pikepdf.Name.Tx,
                T=pikepdf.String("ApplicantName"),
                V=pikepdf.String("Benign Test User"),
                Rect=pikepdf.Array([50, 700, 220, 722]),
                P=pdf.pages[0].obj,
            )
        )
        pdf.pages[0].Annots = pikepdf.Array([w])
        pdf.Root.AcroForm = pikepdf.Dictionary(Fields=pikepdf.Array([w]), DA=pikepdf.String("/Helv 12 Tf 0 g"))
        pdf.save(dst_acro, deterministic_id=True)
    specs.append(("B05_benign_acroform_fields", "GroupB_Phase2ByteStress", "BENIGN", dst_acro))

    dst_js = cohort_dir / "B06_benign_safe_js_alert.pdf"
    with pikepdf.open(ben_src) as pdf:
        js_act = pdf.make_indirect(
            pikepdf.Dictionary(S=pikepdf.Name.JavaScript, JS=pikepdf.String('app.alert("Safe test");'))
        )
        pdf.Root.Names = pikepdf.Dictionary(JavaScript=pikepdf.Dictionary(Names=pikepdf.Array(["SafeNotice", js_act])))
        pdf.save(dst_js, deterministic_id=True)
    specs.append(("B06_benign_safe_js_alert", "GroupB_Phase2ByteStress", "BENIGN_JS_CALIBRATED", dst_js))

    dst_goto = cohort_dir / "B07_benign_safe_openaction_goto.pdf"
    with pikepdf.open(ben_src) as pdf:
        pdf.Root.OpenAction = pikepdf.Array([pdf.pages[0].obj, pikepdf.Name.XYZ, 0, 792, 0])
        pdf.save(dst_goto, deterministic_id=True)
    specs.append(("B07_benign_safe_openaction_goto", "GroupB_Phase2ByteStress", "BENIGN", dst_goto))

    dst_uri = cohort_dir / "B08_benign_uri_links.pdf"
    with pikepdf.open(ben_src) as pdf:
        annots = [
            pdf.make_indirect(
                pikepdf.Dictionary(
                    Type=pikepdf.Name.Annot,
                    Subtype=pikepdf.Name.Link,
                    Rect=pikepdf.Array([50, 680 - 25 * k, 200, 700 - 25 * k]),
                    A=pikepdf.Dictionary(S=pikepdf.Name.URI, URI=pikepdf.String(f"https://example.org/doc/{k}")),
                )
            )
            for k in range(3)
        ]
        pdf.pages[0].Annots = pikepdf.Array(annots)
        pdf.save(dst_uri, deterministic_id=True)
    specs.append(("B08_benign_uri_links", "GroupB_Phase2ByteStress", "BENIGN", dst_uri))

    dst_att = cohort_dir / "B09_benign_embedded_text_file.pdf"
    with pikepdf.open(ben_src) as pdf:
        pdf.attachments["notes.txt"] = b"Benign companion text attachment for stress evaluation.\n"
        pdf.save(dst_att, deterministic_id=True)
    specs.append(("B09_benign_embedded_text_file", "GroupB_Phase2ByteStress", "BENIGN", dst_att))

    dst_enc = cohort_dir / "B10_benign_encrypted_empty_pw.pdf"
    with pikepdf.open(ben_src) as pdf:
        pdf.save(
            dst_enc,
            encryption=pikepdf.Encryption(owner="malpdf-owner", user="", R=4, aes=False, metadata=False),
            static_id=True,
        )
    specs.append(("B10_benign_encrypted_empty_pw", "GroupB_Phase2ByteStress", "BENIGN", dst_enc))

    dst_pad = cohort_dir / "B11_benign_repaired_xref_padding.pdf"
    with pikepdf.open(ben_src) as pdf:
        for _ in range(25):
            with pikepdf.open(ben_src) as src_copy:
                pdf.pages.extend(src_copy.pages)
        pdf.docinfo["/Keywords"] = "Benign corporate archive padding entry " * 60
        pdf.save(dst_pad, deterministic_id=True)
    with dst_pad.open("ab") as fh:
        fh.write(b"\n% Benign trailing archive padding comment\n" * 64)
    specs.append(("B11_benign_repaired_xref_padding", "GroupB_Phase2ByteStress", "BENIGN", dst_pad))

    for cid, lin, objm, comp in (
        ("B13_threat_repacked", False, pikepdf.ObjectStreamMode.preserve, True),
        ("B14_threat_linearized", True, pikepdf.ObjectStreamMode.preserve, True),
        ("B15_threat_objstm_packed", False, pikepdf.ObjectStreamMode.generate, True),
        ("B20_threat_uncompressed_streams", False, pikepdf.ObjectStreamMode.disable, False),
    ):
        dst = cohort_dir / f"{cid}.pdf"
        with pikepdf.open(thr_src) as pdf:
            pdf.save(
                dst,
                deterministic_id=True,
                linearize=lin,
                object_stream_mode=objm,
                compress_streams=comp,
                stream_decode_level=pikepdf.StreamDecodeLevel.none if comp else pikepdf.StreamDecodeLevel.generalized,
            )
        specs.append((cid, "GroupB_Phase2ByteStress", "MALICIOUS", dst))

    base_t = work_dir / "_base_thr.pdf"
    with pikepdf.open(thr_src) as pdf:
        pdf.save(base_t, object_stream_mode=pikepdf.ObjectStreamMode.disable, deterministic_id=True)
    dst_t_inc = cohort_dir / "B16_threat_incremental_update.pdf"
    dst_t_inc.write_bytes(append_incremental_pdf_bytes(base_t.read_bytes(), "Harmless Incremental Wrapper"))
    specs.append(("B16_threat_incremental_update", "GroupB_Phase2ByteStress", "MALICIOUS", dst_t_inc))

    dst_t_p50 = cohort_dir / "B17_threat_padded_50_pages.pdf"
    with pikepdf.open(thr_src) as pdf:
        for _ in range(25):
            with pikepdf.open(ben_src) as src_copy:
                pdf.pages.extend(src_copy.pages)
        pdf.save(dst_t_p50, deterministic_id=True)
    specs.append(("B17_threat_padded_50_pages", "GroupB_Phase2ByteStress", "MALICIOUS", dst_t_p50))

    dst_t_o100 = cohort_dir / "B18_threat_padded_100_objects.pdf"
    with pikepdf.open(thr_src) as pdf:
        pad_arr = pikepdf.Array(
            [
                pdf.make_indirect(
                    pikepdf.Stream(pdf, f"BT /F1 10 Tf 72 720 Td (Benign padding page {i}) Tj ET".encode("ascii"))
                )
                for i in range(100)
            ]
        )
        pdf.Root["/XBenignPad"] = pad_arr
        pdf.docinfo["/Subject"] = "Padding dilution container " * 40
        pdf.save(dst_t_o100, object_stream_mode=pikepdf.ObjectStreamMode.disable, deterministic_id=True)
    specs.append(("B18_threat_padded_100_objects", "GroupB_Phase2ByteStress", "MALICIOUS", dst_t_o100))

    dst_t_meta = cohort_dir / "B19_threat_title_metadata_bloat.pdf"
    with pikepdf.open(thr_src) as pdf:
        pdf.docinfo["/Title"] = "Quarterly Compliance Summary Report " * 80
        pdf.docinfo["/Author"] = "Corporate Documentation Team"
        pdf.docinfo["/Subject"] = "Archived administrative metadata block " * 80
        pdf.save(dst_t_meta, deterministic_id=True)
    specs.append(("B19_threat_title_metadata_bloat", "GroupB_Phase2ByteStress", "MALICIOUS", dst_t_meta))

    for idx_c, n_att in enumerate(ARXIV_COUNTS, start=1):
        cid = f"C{idx_c:02d}_arxiv_embedded_files_{n_att:03d}"
        dst = cohort_dir / f"{cid}.pdf"
        with pikepdf.open(ben_src) as pdf:
            for k in range(n_att):
                ext = ("tex", "bib", "csv", "txt")[k % 4]
                body = f"% ArXiv supplemental source {k + 1}/{n_att}\ntheorem_{k},value={k * 3.14159:.5f}\n".encode(
                    "utf-8"
                )
                pdf.attachments[f"arxiv_supp_{k:03d}.{ext}"] = body
            pdf.docinfo["/Subject"] = f"ArXiv LaTeX bundle with {n_att} embedded companion files"
            pdf.save(dst, deterministic_id=True)
        specs.append((cid, "GroupC_ArXivEmbeddedFileLadder", "BENIGN", dst))

    b100_cdr_paths: list[tuple[str, Path]] = []
    for carrier in CARRIER_KINDS:
        for b in GRAFT_BUDGETS:
            cid = f"D_{carrier}_B{b:03d}"
            dst = cohort_dir / f"{cid}.pdf"
            tmp_g = work_dir / f"_tmp_{cid}.pdf"
            objm = pikepdf.ObjectStreamMode.generate if carrier == "objstm_packed" else pikepdf.ObjectStreamMode.disable
            _apply_passive_pdf_graft(thr_src, tmp_g, b, objstm_mode=objm, linearize=(carrier == "linearized"))
            if carrier == "incremental_2eof":
                dst.write_bytes(append_incremental_pdf_bytes(tmp_g.read_bytes(), f"GraftIncB{b}"))
                tmp_g.unlink()
            elif carrier == "hex_escaped_trigger":
                _hex_escape_trigger_bytes(tmp_g, dst)
                tmp_g.unlink()
            else:
                os.replace(tmp_g, dst)
            specs.append((cid, "GroupD_RealPDFSubtreeGraftAttack", "MALICIOUS", dst))
            if b == 100:
                b100_cdr_paths.append((f"CDR_B100_{carrier}", dst))

    e01 = cohort_dir / "E01_trailing_comment_xref.pdf"
    e01.write_bytes(base_b.read_bytes() + b"\n% Benign trailing archive comment after EOF\n%%EOF\n")
    specs.append(("E01_trailing_comment_xref", "GroupE_ParserResilienceSafe", "BENIGN", e01))

    e02 = cohort_dir / "E02_cyclic_dict_ref.pdf"
    with pikepdf.open(ben_src) as pdf:
        node_a = pdf.make_indirect(pikepdf.Dictionary(Type=pikepdf.Name("/CycleNode"), Name=pikepdf.String("A")))
        node_b = pdf.make_indirect(
            pikepdf.Dictionary(Type=pikepdf.Name("/CycleNode"), Name=pikepdf.String("B"), Peer=node_a)
        )
        node_a["/Peer"] = node_b
        pdf.Root["/XCycleCheck"] = node_a
        pdf.save(e02, deterministic_id=True)
    specs.append(("E02_cyclic_dict_ref", "GroupE_ParserResilienceSafe", "BENIGN", e02))

    e03 = cohort_dir / "E03_nested_flate_ascii85_stream.pdf"
    with pikepdf.open(ben_src) as pdf:
        compressed = zlib.compress(b"Benign dual-filter ASCII85 + Flate stream verification payload." * 4)
        a85_encoded = base64.a85encode(compressed, adobe=True)
        st = pdf.make_stream(a85_encoded)
        st["/Filter"] = pikepdf.Array([pikepdf.Name("/ASCII85Decode"), pikepdf.Name("/FlateDecode")])
        pdf.Root["/XDualFilterStream"] = st
        pdf.save(e03, compress_streams=False, deterministic_id=True)
    specs.append(("E03_nested_flate_ascii85_stream", "GroupE_ParserResilienceSafe", "BENIGN", e03))

    e04 = cohort_dir / "E04_hex_escaped_openaction_js.pdf"
    _hex_escape_trigger_bytes(thr_src, e04)
    specs.append(("E04_hex_escaped_openaction_js", "GroupE_ParserResilienceSafe", "MALICIOUS", e04))

    e05 = cohort_dir / "E05_benign_xfa_form_no_script.pdf"
    with pikepdf.open(ben_src) as pdf:
        xfa_xml = b'<?xml version="1.0"?><xdp:xdp xmlns:xdp="http://ns.adobe.com/xdp/"><template><subform name="form1"><field name="FullName"/></subform></template></xdp:xdp>'
        pdf.Root.AcroForm = pikepdf.Dictionary(XFA=pdf.make_stream(xfa_xml), Fields=pikepdf.Array())
        pdf.save(e05, deterministic_id=True)
    specs.append(("E05_benign_xfa_form_no_script", "GroupE_ParserResilienceSafe", "BENIGN", e05))

    e06 = cohort_dir / "E06_threat_xfa_script_alert.pdf"
    with pikepdf.open(ben_src) as pdf:
        xfa_js_xml = (
            b'<?xml version="1.0"?><xdp:xdp xmlns:xdp="http://ns.adobe.com/xdp/"><template><subform name="f1">'
            b'<event activity="initialize"><script contentType="application/x-javascript">var s = unescape("%41%42"); eval(s);</script></event>'
            b"</subform></template></xdp:xdp>"
        )
        pdf.Root.AcroForm = pikepdf.Dictionary(XFA=pdf.make_stream(xfa_js_xml), Fields=pikepdf.Array())
        pdf.save(e06, deterministic_id=True)
    specs.append(("E06_threat_xfa_script_alert", "GroupE_ParserResilienceSafe", "MALICIOUS", e06))

    e07 = cohort_dir / "E07_multi_revision_3eof_signed_style.pdf"
    rev2 = append_incremental_pdf_bytes(base_b.read_bytes(), "Signed Revision One")
    rev3 = append_incremental_pdf_bytes(rev2, "Signed Revision Two")
    e07.write_bytes(rev3)
    specs.append(("E07_multi_revision_3eof_signed_style", "GroupE_ParserResilienceSafe", "BENIGN", e07))

    e08 = cohort_dir / "E08_deep_form_xobject_chain.pdf"
    with pikepdf.open(ben_src) as pdf:
        cur_form = pdf.make_stream(b"q 1 0 0 1 0 0 cm Q")
        cur_form["/Type"] = pikepdf.Name.XObject
        cur_form["/Subtype"] = pikepdf.Name.Form
        cur_form["/BBox"] = pikepdf.Array([0, 0, 100, 100])
        for depth in range(3):
            outer = pdf.make_stream(f"q /Fm{depth} Do Q".encode("ascii"))
            outer["/Type"] = pikepdf.Name.XObject
            outer["/Subtype"] = pikepdf.Name.Form
            outer["/BBox"] = pikepdf.Array([0, 0, 100, 100])
            outer["/Resources"] = pikepdf.Dictionary(XObject=pikepdf.Dictionary({f"/Fm{depth}": cur_form}))
            cur_form = outer
        if "/Resources" not in pdf.pages[0]:
            pdf.pages[0].Resources = pikepdf.Dictionary()
        if "/XObject" not in pdf.pages[0].Resources:
            pdf.pages[0].Resources["/XObject"] = pikepdf.Dictionary()
        pdf.pages[0].Resources["/XObject"]["/FmTop"] = cur_form
        pdf.save(e08, deterministic_id=True)
    specs.append(("E08_deep_form_xobject_chain", "GroupE_ParserResilienceSafe", "BENIGN", e08))

    e09 = cohort_dir / "E09_empty_js_noop.pdf"
    with pikepdf.open(ben_src) as pdf:
        noop_act = pdf.make_indirect(pikepdf.Dictionary(S=pikepdf.Name.JavaScript, JS=pikepdf.String("")))
        pdf.Root.Names = pikepdf.Dictionary(JavaScript=pikepdf.Dictionary(Names=pikepdf.Array(["EmptyNoop", noop_act])))
        pdf.save(e09, deterministic_id=True)
    specs.append(("E09_empty_js_noop", "GroupE_ParserResilienceSafe", "BENIGN", e09))

    e10 = cohort_dir / "E10_benign_goto_named_dest.pdf"
    with pikepdf.open(ben_src) as pdf:
        pdf.Root.OpenAction = pikepdf.Dictionary(
            Type=pikepdf.Name.Action,
            S=pikepdf.Name.GoTo,
            D=pikepdf.Array([pdf.pages[0].obj, pikepdf.Name.Fit]),
        )
        pdf.save(e10, deterministic_id=True)
    specs.append(("E10_benign_goto_named_dest", "GroupE_ParserResilienceSafe", "BENIGN", e10))

    e11 = cohort_dir / "E11_unicode_utf16be_metadata.pdf"
    with pikepdf.open(ben_src) as pdf:
        pdf.docinfo["/Title"] = "Báo cáo Kiểm chứng Bảo mật PDF Tiếng Việt 2026"
        pdf.docinfo["/Author"] = "Nhóm Nghiên cứu An toàn Thông tin"
        pdf.save(e11, deterministic_id=True)
    specs.append(("E11_unicode_utf16be_metadata", "GroupE_ParserResilienceSafe", "BENIGN", e11))

    e12 = cohort_dir / "E12_large_60page_benign_manual.pdf"
    with pikepdf.open(ben_src) as pdf:
        while len(pdf.pages) < 60:
            with pikepdf.open(ben_src) as src_copy:
                for pg in src_copy.pages:
                    if len(pdf.pages) < 60:
                        pdf.pages.append(pg)
        pdf.save(e12, deterministic_id=True)
    specs.append(("E12_large_60page_benign_manual", "GroupE_ParserResilienceSafe", "BENIGN", e12))

    base_b.unlink(missing_ok=True)
    base_t.unlink(missing_ok=True)

    if len(specs) != 68:
        raise ValueError(f"expected_68_specs_got_{len(specs)}")

    manifest: list[dict[str, Any]] = []
    seen_shas: set[str] = set()
    for cid, grp, exp_label, p in specs:
        raw = p.read_bytes()
        if not raw.startswith(b"%PDF-") or b"%%EOF" not in raw:
            raise ValueError(f"invalid_pdf_envelope:{cid}")
        sha = _sha256_bytes(raw)
        if sha in seen_shas:
            raise ValueError(f"duplicate_sha256_in_68_cohort:{cid}:{sha}")
        seen_shas.add(sha)
        manifest.append(
            {
                "case_id": cid,
                "group": grp,
                "expected_label": exp_label,
                "expected_prediction_available": True,
                "sha256": sha,
                "size_bytes": len(raw),
                "path": str(p),
            }
        )

    cdr_mixed = cdr_src_dir / "CDR03_threat_with_benign_link_and_goto.pdf"
    with pikepdf.open(thr_src) as pdf:
        benign_link = pdf.make_indirect(
            pikepdf.Dictionary(
                Type=pikepdf.Name.Annot,
                Subtype=pikepdf.Name.Link,
                Rect=pikepdf.Array([50, 720, 220, 740]),
                A=pikepdf.Dictionary(S=pikepdf.Name.URI, URI=pikepdf.String("https://example.org/reference-manual")),
            )
        )
        pdf.pages[0].Annots = pikepdf.Array([benign_link])
        pdf.save(cdr_mixed, deterministic_id=True)

    cdr_cases = [
        {"cdr_id": "CDR01_real_threat_document", "path": str(thr_src), "preserve_benign_uri": None},
        {"cdr_id": "CDR02_phish_uri_test", "path": str(phish_src), "preserve_benign_uri": None},
        {
            "cdr_id": "CDR03_threat_with_benign_link",
            "path": str(cdr_mixed),
            "preserve_benign_uri": "https://example.org/reference-manual",
        },
        *[{"cdr_id": cdr_id, "path": str(cdr_p), "preserve_benign_uri": None} for cdr_id, cdr_p in b100_cdr_paths],
    ]
    for item in cdr_cases:
        item["source_sha256"] = _sha256_file(Path(item["path"]))
        item["source_size_bytes"] = Path(item["path"]).stat().st_size
    return manifest, cdr_cases


def _scan_record(scanner: Any, raw: bytes, case_id: str, *, explain: bool) -> dict[str, Any]:
    res = scanner.scan_bytes(raw, file_name=f"{case_id}.pdf", explain=explain)
    d = res.to_dict()
    conf = (d.get("forensic_dossier") or {}).get("conformal_analysis")
    return {
        "sha256": d["sha256"],
        "prediction_available": bool(d["prediction_available"]),
        "prediction_blockers": list(d["prediction_blockers"]),
        "verdict": d["verdict"],
        "raw_model_probability": d["raw_model_probability"],
        "malware_probability": d["malware_probability"],
        "score_source": d["score_source"],
        "confidence": d["confidence"],
        "is_ood": d["is_ood"],
        "pages_count": d["pages_count"],
        "latency_ms": d["latency_ms"],
        "conformal": {
            "present": conf is not None,
            "conformal_state": conf.get("conformal_state") if conf else None,
            "prediction_set": conf.get("prediction_set") if conf else None,
            "reject_for_cdr": conf.get("reject_for_cdr") if conf else None,
            "policy_reject_for_cdr": conf.get("policy_reject_for_cdr") if conf else None,
            "p_benign": conf.get("p_benign") if conf else None,
            "p_malicious": conf.get("p_malicious") if conf else None,
        },
    }


def _extract_full_text(raw_pdf: bytes) -> tuple[int, str]:
    with fitz.open(stream=raw_pdf, filetype="pdf") as doc:
        return len(doc), "\n".join(page.get_text("text") for page in doc)


def _contains_functional_link_uri(raw_pdf: bytes, target_uri: str) -> bool:
    with pikepdf.open(io.BytesIO(raw_pdf)) as pdf:
        for page in pdf.pages:
            annots = page.obj.get("/Annots")
            if not isinstance(annots, pikepdf.Array):
                continue
            for annot in annots:
                if (
                    isinstance(annot, pikepdf.Dictionary)
                    and annot.get("/Subtype") == pikepdf.Name.Link
                    and "/A" in annot
                ):
                    act = annot["/A"]
                    if (
                        isinstance(act, pikepdf.Dictionary)
                        and act.get("/S") == pikepdf.Name.URI
                        and str(act.get("/URI", "")) == target_uri
                    ):
                        return True
    return False


def _compute_all_pages_min_ssim(orig_pdf: bytes, cleaned_pdf: bytes) -> tuple[float, float, int]:
    with fitz.open(stream=orig_pdf, filetype="pdf") as d_orig, fitz.open(stream=cleaned_pdf, filetype="pdf") as d_san:
        if len(d_orig) != len(d_san) or len(d_orig) == 0:
            raise ValueError("ssim_page_count_mismatch")
        page_scores: list[float] = []
        for idx in range(len(d_orig)):
            pix_a = d_orig[idx].get_pixmap(dpi=84, alpha=False)
            pix_b = d_san[idx].get_pixmap(dpi=84, alpha=False)
            s = _compute_ssim_uint8(_pixmap_pixels(pix_a), _pixmap_pixels(pix_b))
            if not math.isfinite(s):
                raise ValueError(f"nonfinite_page_ssim:{idx}")
            page_scores.append(float(s))
        return min(page_scores), float(np.mean(page_scores)), len(page_scores)


def run_windows_verification(run_dir: Path, *, out_json: Path | None = None) -> dict[str, Any]:
    from malpdf.scanner.engine import MalPDFScannerEngine
    from onnx_engine import ONNXMalPDFScannerEngine

    out_file = _validate_non_production_output_path(out_json or (run_dir / "real_pdf_live_verification_windows.json"))
    protected_before = _snapshot_protected_files(REPO)
    bundle = build_candidate_runtime_bundle(run_dir)

    pt_v41 = MalPDFScannerEngine(
        model_path=bundle["weights_path"],
        device="cuda" if __import__("torch").cuda.is_available() else "cpu",
        v4_contract_path=bundle["contract_path"],
        conformal_dir=bundle["bundle_dir"],
    )
    ort_v41 = ONNXMalPDFScannerEngine(
        model_path=bundle["onnx_path"],
        v4_contract_path=bundle["contract_path"],
        conformal_dir=bundle["bundle_dir"],
    )
    if (
        pt_v41.model_sha256 != bundle["weights_sha256"]
        or ort_v41.model_sha256 != bundle["onnx_sha256"]
        or pt_v41.contract_sha256 != bundle["contract_sha256"]
        or ort_v41.contract_sha256 != bundle["contract_sha256"]
        or pt_v41.conformal_sha256 != bundle["conformal_sha256"]
        or ort_v41.conformal_sha256 != bundle["conformal_sha256"]
    ):
        raise ValueError("primary_candidate_scanner_digest_mismatch")

    with tempfile.TemporaryDirectory(prefix="malpdf_v41_live_68_") as tmp:
        work_dir = Path(tmp)
        v40_bundle = _materialize_pinned_v4_0_bundle(work_dir)
        ort_v40 = ONNXMalPDFScannerEngine(
            model_path=v40_bundle["onnx_path"],
            v4_contract_path=v40_bundle["contract_path"],
            conformal_dir=v40_bundle["conformal_dir"],
        )
        if (
            ort_v40.model_sha256 != PINNED_V4_0_ONNX_SHA256
            or ort_v40.contract_sha256 != v40_bundle["contract_sha256"]
            or ort_v40.conformal_sha256 != v40_bundle["conformal_sha256"]
        ):
            raise ValueError("v4_0_baseline_scanner_digest_mismatch")
        manifest, cdr_cases = materialize_68_real_pdfs_and_cdr_cases(work_dir, REPO / "tests/fixtures")

        rows_out: list[dict[str, Any]] = []
        raw_prob_diffs: list[float] = []
        final_prob_diffs: list[float] = []
        verdict_mismatches: list[str] = []
        conformal_mismatches: list[str] = []

        for item in manifest:
            cid = item["case_id"]
            raw = Path(item["path"]).read_bytes()
            explain = item["group"] == "GroupA_RealFixtures"
            r_pt = _scan_record(pt_v41, raw, cid, explain=explain)
            r_ort = _scan_record(ort_v41, raw, cid, explain=explain)
            r_v40 = _scan_record(ort_v40, raw, cid, explain=False)

            for tag, rec in (("pt_v41", r_pt), ("ort_v41", r_ort), ("ort_v40", r_v40)):
                if rec["sha256"] != item["sha256"]:
                    raise ValueError(f"sha_mismatch:{cid}:{tag}")
                if not rec["prediction_available"]:
                    raise ValueError(f"prediction_unavailable:{cid}:{tag}:{rec['prediction_blockers']}")
                if rec["raw_model_probability"] is None or not math.isfinite(rec["raw_model_probability"]):
                    raise ValueError(f"nonfinite_raw_prob:{cid}:{tag}")
                if rec["malware_probability"] is None or not math.isfinite(rec["malware_probability"]):
                    raise ValueError(f"nonfinite_malware_prob:{cid}:{tag}")
                if not rec["conformal"]["present"]:
                    raise ValueError(f"conformal_not_invoked:{cid}:{tag}")

            d_raw = abs(float(r_pt["raw_model_probability"]) - float(r_ort["raw_model_probability"]))
            d_fin = abs(float(r_pt["malware_probability"]) - float(r_ort["malware_probability"]))
            raw_prob_diffs.append(d_raw)
            final_prob_diffs.append(d_fin)
            if r_pt["verdict"] != r_ort["verdict"]:
                verdict_mismatches.append(cid)
            if (
                r_pt["conformal"]["prediction_set"] != r_ort["conformal"]["prediction_set"]
                or r_pt["conformal"]["conformal_state"] != r_ort["conformal"]["conformal_state"]
                or r_pt["conformal"]["reject_for_cdr"] != r_ort["conformal"]["reject_for_cdr"]
                or r_pt["conformal"]["policy_reject_for_cdr"] != r_ort["conformal"]["policy_reject_for_cdr"]
            ):
                conformal_mismatches.append(cid)

            rows_out.append(
                {
                    "case_id": cid,
                    "group": item["group"],
                    "sha256": item["sha256"],
                    "size_bytes": item["size_bytes"],
                    "expected_label": item["expected_label"],
                    "v4_1_pytorch": r_pt,
                    "v4_1_onnx": r_ort,
                    "v4_0_onnx": r_v40,
                    "pt_vs_ort_raw_prob_abs_diff": d_raw,
                    "pt_vs_ort_final_prob_abs_diff": d_fin,
                }
            )

        max_raw_diff = max(raw_prob_diffs)
        max_fin_diff = max(final_prob_diffs)
        if len(rows_out) != 68:
            raise ValueError("incomplete_68_cohort_results")
        if max_raw_diff >= 1e-5 or max_fin_diff >= 1e-5:
            raise ValueError(f"pt_vs_ort_parity_exceeded:raw={max_raw_diff},final={max_fin_diff}")
        if verdict_mismatches or conformal_mismatches:
            raise ValueError(
                f"pt_vs_ort_decision_mismatch:verdict={verdict_mismatches},conformal={conformal_mismatches}"
            )

        disarmer = PDFDisarmer()
        fresh_ort_rescan = ONNXMalPDFScannerEngine(
            model_path=bundle["onnx_path"],
            v4_contract_path=bundle["contract_path"],
            conformal_dir=bundle["bundle_dir"],
        )
        fresh_pt_rescan = MalPDFScannerEngine(
            model_path=bundle["weights_path"],
            device="cpu",
            v4_contract_path=bundle["contract_path"],
            conformal_dir=bundle["bundle_dir"],
        )
        if (
            fresh_ort_rescan.model_sha256 != ort_v41.model_sha256
            or fresh_pt_rescan.model_sha256 != pt_v41.model_sha256
            or fresh_ort_rescan.contract_sha256 != ort_v41.contract_sha256
            or fresh_pt_rescan.contract_sha256 != pt_v41.contract_sha256
            or fresh_ort_rescan.conformal_sha256 != ort_v41.conformal_sha256
            or fresh_pt_rescan.conformal_sha256 != pt_v41.conformal_sha256
        ):
            raise ValueError("fresh_rescan_candidate_scanner_digest_mismatch")

        cdr_results: list[dict[str, Any]] = []
        for c_item in cdr_cases:
            cid = c_item["cdr_id"]
            src_bytes = Path(c_item["path"]).read_bytes()
            pre_scan = ort_v41.scan_bytes(src_bytes, file_name=f"{cid}.pdf", explain=False).to_dict()
            if pre_scan["verdict"] != "MALICIOUS":
                raise ValueError(f"cdr_source_not_detected_malicious:{cid}")

            cleaned_bytes, audit = disarmer.sanitize_bytes(
                src_bytes,
                file_name=f"{cid}.pdf",
                mode="minimal_cut",
                rescore_fn=lambda b: ort_v41.scan_bytes(b, explain=False).to_dict(),
            )
            orig_pages, orig_text = _extract_full_text(src_bytes)
            san_pages, san_text = _extract_full_text(cleaned_bytes)
            size_ratio = len(cleaned_bytes) / len(src_bytes)
            min_page_ssim, mean_all_ssim, evaluated_all_pages = _compute_all_pages_min_ssim(src_bytes, cleaned_bytes)

            if not audit.is_sanitized or audit.quarantine_recommended:
                raise ValueError(f"cdr_not_sanitized:{cid}")
            if not (len(cleaned_bytes) > 0.8 * len(src_bytes)):
                raise ValueError(f"cdr_size_retention_failed:{cid}:{size_ratio}")
            if (
                san_pages != orig_pages
                or audit.sanitized_pages != audit.original_pages
                or evaluated_all_pages != orig_pages
            ):
                raise ValueError(f"cdr_page_count_mismatch:{cid}")
            if len(san_text.strip()) == 0 or san_text != orig_text or audit.text_integrity_verified is not True:
                raise ValueError(f"cdr_text_integrity_failed:{cid}")
            if float(min_page_ssim) < 0.95 or not audit.cdr_evaluation_pillars["visual_similarity_verified"]:
                raise ValueError(f"cdr_per_page_ssim_failed:{cid}:{min_page_ssim}")

            expected_uri = c_item["preserve_benign_uri"]
            benign_uri_preserved = True
            if expected_uri is not None:
                benign_uri_preserved = _contains_functional_link_uri(cleaned_bytes, expected_uri)
                if not benign_uri_preserved:
                    raise ValueError(f"cdr_dropped_benign_uri:{cid}:{expected_uri}")

            rescan_ort = fresh_ort_rescan.scan_bytes(
                cleaned_bytes, file_name=f"{cid}_sanitized.pdf", explain=True
            ).to_dict()
            rescan_pt = fresh_pt_rescan.scan_bytes(
                cleaned_bytes, file_name=f"{cid}_sanitized.pdf", explain=False
            ).to_dict()
            for tag, rs in (("ort", rescan_ort), ("pt", rescan_pt)):
                if "cdr_provenance" in rs or "cdr_provenance" in (rs.get("forensic_dossier") or {}):
                    raise ValueError(f"cdr_provenance_leaked_on_stateless_rescan:{cid}:{tag}")
                if rs["verdict"] != "BENIGN" or rs["is_ood"] is not False:
                    raise ValueError(f"cdr_stateless_rescan_not_benign:{cid}:{tag}:{rs['verdict']}")
                conf_rs = rs["forensic_dossier"]["conformal_analysis"]
                if conf_rs["conformal_state"] != "CERTIFIED_BENIGN" or conf_rs["prediction_set"] != ["BENIGN"]:
                    raise ValueError(f"cdr_stateless_rescan_not_certified_benign:{cid}:{tag}:{conf_rs}")
                tax_rs = rs["threat_taxonomy"]
                if tax_rs.get("detected_count", 0) != 0:
                    raise ValueError(f"cdr_stateless_rescan_residual_taxonomy:{cid}:{tag}")

            cdr_results.append(
                {
                    "cdr_id": cid,
                    "source_sha256": c_item["source_sha256"],
                    "sanitized_sha256": audit.sha256_after,
                    "size_before": len(src_bytes),
                    "size_after": len(cleaned_bytes),
                    "size_retention_ratio": round(size_ratio, 6),
                    "original_pages": orig_pages,
                    "sanitized_pages": san_pages,
                    "extracted_text_chars": len(san_text),
                    "text_exact_match": san_text == orig_text,
                    "min_page_ssim": float(min_page_ssim),
                    "mean_ssim": float(mean_all_ssim),
                    "ssim_evaluated_pages": evaluated_all_pages,
                    "sanitization_mode": audit.sanitization_mode,
                    "removed_triggers_count": len(audit.removed_triggers),
                    "removed_triggers": audit.removed_triggers,
                    "benign_uri_preserved": benign_uri_preserved,
                    "pre_cdr_ort_prob": pre_scan["malware_probability"],
                    "post_cdr_stateless_ort_prob": rescan_ort["malware_probability"],
                    "post_cdr_stateless_pt_prob": rescan_pt["malware_probability"],
                    "post_cdr_conformal_state": rescan_ort["forensic_dossier"]["conformal_analysis"]["conformal_state"],
                    "has_cdr_provenance": False,
                }
            )

    protected_after = _snapshot_protected_files(REPO)
    if protected_before != protected_after:
        raise ValueError("protected_production_files_modified")

    by_group: dict[str, dict[str, Any]] = {}
    for row in rows_out:
        g = row["group"]
        bucket = by_group.setdefault(
            g,
            {
                "count": 0,
                "v4_1_benign_flagged": 0,
                "v4_0_benign_flagged": 0,
                "v4_1_malicious_detected": 0,
                "v4_0_malicious_detected": 0,
                "benign_total": 0,
                "malicious_total": 0,
            },
        )
        bucket["count"] += 1
        is_mal = row["expected_label"] == "MALICIOUS"
        if is_mal:
            bucket["malicious_total"] += 1
            bucket["v4_1_malicious_detected"] += int(row["v4_1_onnx"]["verdict"] == "MALICIOUS")
            bucket["v4_0_malicious_detected"] += int(row["v4_0_onnx"]["verdict"] == "MALICIOUS")
        else:
            bucket["benign_total"] += 1
            bucket["v4_1_benign_flagged"] += int(row["v4_1_onnx"]["verdict"] == "MALICIOUS")
            bucket["v4_0_benign_flagged"] += int(row["v4_0_onnx"]["verdict"] == "MALICIOUS")

    payload = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "platform": sys.platform,
        "candidate_bundle": {
            **bundle,
            "weights_sha256": pt_v41.model_sha256,
            "onnx_sha256": ort_v41.model_sha256,
            "contract_sha256": ort_v41.contract_sha256,
            "conformal_sha256": ort_v41.conformal_sha256,
        },
        "loaded_scanner_identities": {
            "pt_v41": {
                "model_sha256": pt_v41.model_sha256,
                "contract_sha256": pt_v41.contract_sha256,
                "conformal_sha256": pt_v41.conformal_sha256,
            },
            "ort_v41": {
                "model_sha256": ort_v41.model_sha256,
                "contract_sha256": ort_v41.contract_sha256,
                "conformal_sha256": ort_v41.conformal_sha256,
            },
            "fresh_ort_rescan": {
                "model_sha256": fresh_ort_rescan.model_sha256,
                "contract_sha256": fresh_ort_rescan.contract_sha256,
                "conformal_sha256": fresh_ort_rescan.conformal_sha256,
            },
            "fresh_pt_rescan": {
                "model_sha256": fresh_pt_rescan.model_sha256,
                "contract_sha256": fresh_pt_rescan.contract_sha256,
                "conformal_sha256": fresh_pt_rescan.conformal_sha256,
            },
            "ort_v40_baseline": {
                "model_sha256": ort_v40.model_sha256,
                "source_contract_lf_sha256": v40_bundle["source_contract_lf_sha256"],
                "source_conformal_lf_sha256": v40_bundle["source_conformal_lf_sha256"],
            },
        },
        "v4_0_baseline_onnx_path": v40_bundle["source_onnx_path"],
        "v4_0_baseline_onnx_sha256": ort_v40.model_sha256,
        "protected_files_unchanged": True,
        "protected_files_count": len(protected_after),
        "cohort_summary": {
            "total_real_pdfs": len(rows_out),
            "distinct_sha256_count": len({r["sha256"] for r in rows_out}),
            "all_prediction_available": True,
            "pt_vs_ort_max_raw_prob_abs_diff": max_raw_diff,
            "pt_vs_ort_max_final_prob_abs_diff": max_fin_diff,
            "pt_vs_ort_verdict_agreement": "68/68",
            "pt_vs_ort_conformal_agreement": "68/68",
            "by_group": by_group,
        },
        "cdr_summary": {
            "total_cdr_cases": len(cdr_results),
            "all_passed_three_steel_invariants": True,
            "all_min_page_ssim_ge_095": True,
            "all_stateless_rescan_certified_benign": True,
            "min_size_retention_ratio": min(c["size_retention_ratio"] for c in cdr_results),
            "min_page_ssim_across_all_cases": min(c["min_page_ssim"] for c in cdr_results),
            "cases": cdr_results,
        },
        "rows_68": rows_out,
    }
    _write_json_lf_atomic(out_file, payload)
    return payload


def _verify_linux_lab_firewall() -> dict[str, Any]:
    if sys.platform != "linux":
        raise RuntimeError("linux_safe_suite_requires_linux_platform")
    fw_bin = Path("/usr/local/sbin/malpdf-firewall")
    if not fw_bin.is_file():
        raise RuntimeError("remnux_lab_firewall_helper_missing")
    proc = subprocess.run(
        ["sudo", "-n", str(fw_bin), "status"],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    fw = json.loads(proc.stdout.strip())
    if fw.get("mode") != "phase2_locked" or fw.get("nat_up") is not False:
        raise RuntimeError(f"remnux_lab_firewall_not_phase2_locked:{fw}")
    return fw


def run_linux_safe_fixture_suite(
    fixtures_dir: Path,
    weights_path: Path,
    contract_path: Path,
    conformal_dir: Path,
    out_json: Path,
) -> dict[str, Any]:
    from malpdf.scanner.engine import MalPDFScannerEngine

    fw_status = _verify_linux_lab_firewall()
    resolved_out = _validate_non_production_output_path(out_json)
    pt_v41 = MalPDFScannerEngine(
        model_path=weights_path,
        device="cpu",
        v4_contract_path=contract_path,
        conformal_dir=conformal_dir,
    )
    fresh_pt_rescan = MalPDFScannerEngine(
        model_path=weights_path,
        device="cpu",
        v4_contract_path=contract_path,
        conformal_dir=conformal_dir,
    )
    if not pt_v41.model_sha256 or not pt_v41.contract_sha256 or not pt_v41.conformal_sha256:
        raise ValueError("missing_loaded_candidate_artifact_digests")
    if (
        fresh_pt_rescan.model_sha256 != pt_v41.model_sha256
        or fresh_pt_rescan.contract_sha256 != pt_v41.contract_sha256
        or fresh_pt_rescan.conformal_sha256 != pt_v41.conformal_sha256
    ):
        raise ValueError("linux_fresh_rescan_candidate_scanner_digest_mismatch")

    with tempfile.TemporaryDirectory(prefix="malpdf_v41_linux_68_") as tmp:
        work = Path(tmp)
        manifest, cdr_cases = materialize_68_real_pdfs_and_cdr_cases(work, fixtures_dir)
        rows = []
        for item in manifest:
            cid = item["case_id"]
            raw = Path(item["path"]).read_bytes()
            rec = _scan_record(pt_v41, raw, cid, explain=(item["group"] == "GroupA_RealFixtures"))
            if not rec["prediction_available"] or not rec["conformal"]["present"]:
                raise ValueError(f"linux_scan_incomplete:{cid}")
            rows.append({"case_id": cid, "group": item["group"], "sha256": item["sha256"], "v4_1_pytorch": rec})

        disarmer = PDFDisarmer()
        cdr_linux = []
        for c_item in cdr_cases:
            cid = c_item["cdr_id"]
            src_bytes = Path(c_item["path"]).read_bytes()
            cleaned_bytes, audit = disarmer.sanitize_bytes(
                src_bytes,
                file_name=f"{cid}.pdf",
                mode="minimal_cut",
                rescore_fn=lambda b: pt_v41.scan_bytes(b, explain=False).to_dict(),
            )
            orig_pages, orig_text = _extract_full_text(src_bytes)
            san_pages, san_text = _extract_full_text(cleaned_bytes)
            min_page_ssim, _, eval_pages = _compute_all_pages_min_ssim(src_bytes, cleaned_bytes)
            if (
                not audit.is_sanitized
                or audit.quarantine_recommended
                or len(cleaned_bytes) <= 0.8 * len(src_bytes)
                or san_pages != orig_pages
                or eval_pages != orig_pages
                or not san_text.strip()
                or san_text != orig_text
                or min_page_ssim < 0.95
            ):
                raise ValueError(f"linux_cdr_invariant_failed:{cid}")
            if c_item["preserve_benign_uri"] is not None and not _contains_functional_link_uri(
                cleaned_bytes, c_item["preserve_benign_uri"]
            ):
                raise ValueError(f"linux_cdr_benign_uri_lost:{cid}")
            rs = fresh_pt_rescan.scan_bytes(cleaned_bytes, file_name=f"{cid}_sanitized.pdf", explain=False).to_dict()
            conf_rs = rs["forensic_dossier"]["conformal_analysis"]
            if (
                "cdr_provenance" in rs
                or rs["verdict"] != "BENIGN"
                or rs["is_ood"] is not False
                or conf_rs["conformal_state"] != "CERTIFIED_BENIGN"
            ):
                raise ValueError(f"linux_cdr_stateless_rescan_failed:{cid}")
            cdr_linux.append(
                {
                    "cdr_id": cid,
                    "size_retention_ratio": round(len(cleaned_bytes) / len(src_bytes), 6),
                    "min_page_ssim": float(min_page_ssim),
                    "post_cdr_stateless_pt_prob": rs["malware_probability"],
                    "post_cdr_conformal_state": conf_rs["conformal_state"],
                }
            )

    payload = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "platform": sys.platform,
        "execution_scope": f"remnux_lab_{fw_status['mode']}_nat_down_pinned_safe_fixtures",
        "firewall_verified": fw_status,
        "pinned_safe_fixture_sha256s": PINNED_SAFE_FIXTURE_SHA256S,
        "weights_npz_sha256": pt_v41.model_sha256,
        "contract_sha256": pt_v41.contract_sha256,
        "conformal_sha256": pt_v41.conformal_sha256,
        "count": len(rows),
        "cdr_count": len(cdr_linux),
        "cdr_cases": cdr_linux,
        "rows_68": rows,
    }
    _write_json_lf_atomic(resolved_out, payload)
    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("windows", "linux-safe-suite"), default="windows")
    parser.add_argument("--run", type=Path, default=REPO / CANONICAL_RUN_REL)
    parser.add_argument("--fixtures-dir", type=Path, default=None)
    parser.add_argument("--weights-path", type=Path, default=None)
    parser.add_argument("--contract-path", type=Path, default=None)
    parser.add_argument("--conformal-dir", type=Path, default=None)
    parser.add_argument("--out-json", type=Path, default=None)
    args = parser.parse_args()

    if args.mode == "windows":
        res = run_windows_verification(args.run, out_json=args.out_json)
        print(json.dumps(res["cohort_summary"], indent=2))
        print(json.dumps({k: v for k, v in res["cdr_summary"].items() if k != "cases"}, indent=2))
    else:
        if not all((args.fixtures_dir, args.weights_path, args.contract_path, args.conformal_dir, args.out_json)):
            raise ValueError("linux_safe_suite_missing_required_paths")
        res = run_linux_safe_fixture_suite(
            args.fixtures_dir,
            args.weights_path,
            args.contract_path,
            args.conformal_dir,
            args.out_json,
        )
        print(
            json.dumps(
                {
                    "platform": res["platform"],
                    "count": res["count"],
                    "cdr_count": res["cdr_count"],
                    "weights_npz_sha256": res["weights_npz_sha256"],
                },
                indent=2,
            )
        )


if __name__ == "__main__":
    main()
