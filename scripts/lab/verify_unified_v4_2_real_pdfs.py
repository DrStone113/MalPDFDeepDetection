"""End-to-end live 68-PDF & 8-CDR verification for Unified 4-Modality PDF-TransGraph v4.2 (zero policy_fusion)."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import sys
import tempfile
from typing import Any

REPO = Path(__file__).resolve().parents[2]
if str(REPO / "src") not in sys.path:
    sys.path.insert(0, str(REPO / "src"))
if str(REPO / "production") not in sys.path:
    sys.path.insert(0, str(REPO / "production"))
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from scripts.lab.verify_v4_1_real_pdfs import (  # noqa: E402
    _compute_all_pages_min_ssim,
    _contains_functional_link_uri,
    _extract_full_text,
    _scan_record,
    _sha256_file,
    _snapshot_protected_files,
    _write_json_lf_atomic,
    materialize_68_real_pdfs_and_cdr_cases,
)
import torch  # noqa: E402

from malpdf.cdr.engine import PDFDisarmer  # noqa: E402
from malpdf.scanner.engine import MalPDFScannerEngine  # noqa: E402
from onnx_engine import ONNXMalPDFScannerEngine  # noqa: E402

DEFAULT_RUN_REL = "reports/experiments/transgraph_v4_2/run_20261205T093636091608Z_1d46e41bef90"


def _expected_binary_verdict(raw_expected: str) -> str:
    return "MALICIOUS" if "MALICIOUS" in raw_expected.upper() else "BENIGN"


def run_windows_unified_verification(run_dir: Path, *, out_json: Path | None = None) -> dict[str, Any]:
    resolved_run = run_dir.resolve()
    out_file = out_json or (resolved_run / "real_pdf_live_verification_windows.json")
    protected_before = _snapshot_protected_files(REPO)

    pt_prod = MalPDFScannerEngine(device="cuda" if torch.cuda.is_available() else "cpu")
    ort_prod = ONNXMalPDFScannerEngine()
    if not pt_prod.uses_unified_semantic_v4 or not ort_prod.uses_unified_semantic_v4:
        raise RuntimeError("production_scanner_is_not_unified_v4_2")

    with tempfile.TemporaryDirectory(prefix="malpdf_v42_live_68_") as tmp:
        work_dir = Path(tmp)
        manifest, cdr_cases = materialize_68_real_pdfs_and_cdr_cases(work_dir, REPO / "tests/fixtures")

        rows_out: list[dict[str, Any]] = []
        raw_prob_diffs: list[float] = []
        final_prob_diffs: list[float] = []
        by_group: dict[str, dict[str, Any]] = {}

        for item in manifest:
            cid = item["case_id"]
            exp_bin = _expected_binary_verdict(str(item["expected_label"]))
            raw = Path(item["path"]).read_bytes()
            explain = item["group"] == "GroupA_RealFixtures"
            r_pt = _scan_record(pt_prod, raw, cid, explain=explain)
            r_ort = _scan_record(ort_prod, raw, cid, explain=explain)

            for tag, rec in (("pt_v42", r_pt), ("ort_v42", r_ort)):
                if rec["sha256"] != item["sha256"] or not rec["prediction_available"]:
                    raise ValueError(f"scan_failed:{cid}:{tag}")
                if rec["score_source"] != "neural_calibrated":
                    raise ValueError(f"unexpected_non_neural_score_source:{cid}:{tag}:{rec['score_source']}")
                if rec["raw_model_probability"] != rec["malware_probability"]:
                    raise ValueError(f"raw_vs_final_prob_diverged:{cid}:{tag}")
                if not rec["conformal"]["present"]:
                    raise ValueError(f"conformal_missing:{cid}:{tag}")
                if rec["conformal"]["policy_reject_for_cdr"] != rec["conformal"]["reject_for_cdr"]:
                    raise ValueError(f"unexpected_policy_override_on_conformal:{cid}:{tag}")
                if rec["verdict"] != exp_bin:
                    raise ValueError(
                        f"verdict_error:{cid}:{tag}:expected={exp_bin}:got={rec['verdict']}:prob={rec['malware_probability']}"
                    )

            d_raw = abs(float(r_pt["raw_model_probability"]) - float(r_ort["raw_model_probability"]))
            d_fin = abs(float(r_pt["malware_probability"]) - float(r_ort["malware_probability"]))
            if d_raw >= 1e-5 or d_fin >= 1e-5:
                raise ValueError(f"pt_vs_ort_parity_exceeded:{cid}:{d_raw}:{d_fin}")
            if r_pt["conformal"]["conformal_state"] != r_ort["conformal"]["conformal_state"]:
                raise ValueError(f"pt_vs_ort_conformal_mismatch:{cid}")

            raw_prob_diffs.append(d_raw)
            final_prob_diffs.append(d_fin)

            bucket = by_group.setdefault(
                item["group"],
                {
                    "count": 0,
                    "benign_total": 0,
                    "malicious_total": 0,
                    "benign_flagged_fp": 0,
                    "malicious_detected_tp": 0,
                },
            )
            bucket["count"] += 1
            if exp_bin == "MALICIOUS":
                bucket["malicious_total"] += 1
                bucket["malicious_detected_tp"] += int(r_ort["verdict"] == "MALICIOUS")
            else:
                bucket["benign_total"] += 1
                bucket["benign_flagged_fp"] += int(r_ort["verdict"] == "MALICIOUS")

            rows_out.append(
                {
                    "case_id": cid,
                    "group": item["group"],
                    "sha256": item["sha256"],
                    "size_bytes": item["size_bytes"],
                    "expected_binary_label": exp_bin,
                    "v4_2_pytorch": r_pt,
                    "v4_2_onnx": r_ort,
                    "pt_vs_ort_prob_abs_diff": d_fin,
                }
            )

        disarmer = PDFDisarmer()
        fresh_ort = ONNXMalPDFScannerEngine()
        fresh_pt = MalPDFScannerEngine(device="cpu")
        cdr_results: list[dict[str, Any]] = []
        for c_item in cdr_cases:
            cid = c_item["cdr_id"]
            src_bytes = Path(c_item["path"]).read_bytes()
            pre_scan = ort_prod.scan_bytes(src_bytes, file_name=f"{cid}.pdf", explain=False).to_dict()
            if pre_scan["verdict"] != "MALICIOUS":
                raise ValueError(f"cdr_source_not_detected_malicious:{cid}")
            cleaned_bytes, audit = disarmer.sanitize_bytes(
                src_bytes,
                file_name=f"{cid}.pdf",
                mode="minimal_cut",
                rescore_fn=lambda b: ort_prod.scan_bytes(b, explain=False).to_dict(),
            )
            orig_pages, orig_text = _extract_full_text(src_bytes)
            san_pages, san_text = _extract_full_text(cleaned_bytes)
            size_ratio = len(cleaned_bytes) / len(src_bytes)
            min_page_ssim, mean_all_ssim, eval_pages = _compute_all_pages_min_ssim(src_bytes, cleaned_bytes)
            if (
                not audit.is_sanitized
                or audit.quarantine_recommended
                or size_ratio <= 0.8
                or san_pages != orig_pages
                or eval_pages != orig_pages
                or not san_text.strip()
                or san_text != orig_text
                or min_page_ssim < 0.95
            ):
                raise ValueError(f"cdr_steel_invariant_failed:{cid}")
            expected_uri = c_item["preserve_benign_uri"]
            if expected_uri is not None and not _contains_functional_link_uri(cleaned_bytes, expected_uri):
                raise ValueError(f"cdr_dropped_benign_uri:{cid}")
            rs_ort = fresh_ort.scan_bytes(cleaned_bytes, file_name=f"{cid}_sanitized.pdf", explain=True).to_dict()
            rs_pt = fresh_pt.scan_bytes(cleaned_bytes, file_name=f"{cid}_sanitized.pdf", explain=False).to_dict()
            for tag, rs in (("ort", rs_ort), ("pt", rs_pt)):
                conf_rs = rs["forensic_dossier"]["conformal_analysis"]
                if (
                    rs["verdict"] != "BENIGN"
                    or rs["score_source"] != "neural_calibrated"
                    or conf_rs["conformal_state"] != "CERTIFIED_BENIGN"
                    or rs["threat_taxonomy"].get("detected_count", 0) != 0
                ):
                    raise ValueError(f"cdr_stateless_rescan_failed:{cid}:{tag}")
            cdr_results.append(
                {
                    "cdr_id": cid,
                    "source_sha256": c_item["source_sha256"],
                    "sanitized_sha256": audit.sha256_after,
                    "size_retention_ratio": round(size_ratio, 6),
                    "original_pages": orig_pages,
                    "sanitized_pages": san_pages,
                    "text_exact_match": True,
                    "min_page_ssim": float(min_page_ssim),
                    "mean_ssim": float(mean_all_ssim),
                    "pre_cdr_ort_prob": pre_scan["malware_probability"],
                    "post_cdr_stateless_ort_prob": rs_ort["malware_probability"],
                    "post_cdr_stateless_pt_prob": rs_pt["malware_probability"],
                    "post_cdr_conformal_state": "CERTIFIED_BENIGN",
                }
            )

    if _snapshot_protected_files(REPO) != protected_before:
        raise ValueError("protected_production_files_modified")

    mal_tot = sum(b["malicious_total"] for b in by_group.values())
    mal_tp = sum(b["malicious_detected_tp"] for b in by_group.values())
    ben_tot = sum(b["benign_total"] for b in by_group.values())
    ben_fp = sum(b["benign_flagged_fp"] for b in by_group.values())
    if len(rows_out) != 68 or mal_tp != mal_tot or ben_fp != 0:
        raise ValueError(f"unexpected_68_accuracy:{mal_tp}/{mal_tot}:{ben_fp}/{ben_tot}")

    payload = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "platform": sys.platform,
        "model_version": ort_prod.model_version,
        "parameter_count": ort_prod.parameter_count,
        "production_weights_sha256": pt_prod.model_sha256,
        "production_onnx_sha256": _sha256_file(REPO / "production/models/pdf_transgraph_v4.onnx"),
        "cohort_summary": {
            "total_real_pdfs": len(rows_out),
            "accuracy": 1.0,
            "malicious_detected": f"{mal_tp}/{mal_tot}",
            "benign_false_positives": f"{ben_fp}/{ben_tot}",
            "policy_override_count": 0,
            "neural_calibrated_count": len(rows_out),
            "pt_vs_ort_max_raw_prob_abs_diff": max(raw_prob_diffs),
            "pt_vs_ort_max_final_prob_abs_diff": max(final_prob_diffs),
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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, default=REPO / DEFAULT_RUN_REL)
    parser.add_argument("--out-json", type=Path, default=None)
    args = parser.parse_args()
    res = run_windows_unified_verification(args.run, out_json=args.out_json)
    assert math.isclose(res["cohort_summary"]["accuracy"], 1.0)
    print(json.dumps(res["cohort_summary"], indent=2))
    print(json.dumps({k: v for k, v in res["cdr_summary"].items() if k != "cases"}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
