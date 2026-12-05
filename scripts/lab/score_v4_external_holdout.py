"""Evaluate three frozen PDF classifiers on a checked, numeric two-label holdout."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timedelta
import gzip
from hashlib import sha256
import io
import json
from math import isfinite
from pathlib import Path
import re
import sys

import numpy as np
from scipy.stats import beta
import torch
from xgboost import XGBClassifier

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "src")]

from scripts.lab import train_eval_transgraph_v4 as v4  # noqa: E402
from scripts.lab.build_clean_splits import load_fingerprints, native  # noqa: E402
from scripts.lab.score_benign_ood import GRAPH_KEYS, graph_arrays  # noqa: E402
from scripts.lab.train_eval_transgraph_v3 import gather_graph_list_batch, prob_to_logits  # noqa: E402

from malpdf.extraction.tlsh import DISTANCE_LIMIT, TLSH_RE, nearest_distances  # noqa: E402
from malpdf.features.contract_v3 import FEATURES  # noqa: E402
from malpdf.models.pdf_transgraph_v3 import extract_graph_summary_features  # noqa: E402

EXP = ROOT / "reports/experiments"
PAIRED = EXP / "v4_external_paired_controls/run_20261130T1103075328859Z_6ec88c0624b8"
PREVIOUS = EXP / "v4_prospective_benign_holdout/run_20261130T084653753127Z_5639fe42beb7"
EMBER = EXP / "ember2024_pdf_holdout_preflight/run_20261130T0126233755287Z_6ec88c0624b8"
V4 = EXP / "transgraph_v4/run_20261125T205245987520Z_ff03f69b39e7"
EMBER_USED = EXP / "v4_prior_benchmark_overlap/run_20261130T1213325968989Z_6ec88c0624b8/prior_ember_reference.json"
EMBER_USED_SHA256 = "c191e41d5fa94575e02ced950b737c757b4029665f0ea185c178ea12cf6088bd"
NAMES = ("pdf_transgraph_v4", "gin_tab_baseline", "xgboost_v3")
CPU = torch.device("cpu")
MAX_EXPORT_BYTES = 512 * 1024 * 1024
IDENTITY = re.compile(r"[0-9a-f]{64}\Z")
ROW_KEYS = {
    "sha256",
    "tlsh",
    "label",
    "label_basis",
    "source",
    "first_seen_utc",
    "extraction_status",
    "features",
    "graph",
}


def write(path, value):
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, indent=2, allow_nan=False, sort_keys=True)
        stream.write("\n")


def read_export(path, expected):
    if path.suffix not in (".json", ".gz"):
        raise ValueError("expected a JSON numeric export")
    with path.open("rb") as stream:
        payload = stream.read(MAX_EXPORT_BYTES + 1)
    if len(payload) > MAX_EXPORT_BYTES or sha256(payload).hexdigest() != expected:
        raise ValueError("numeric export too large or SHA-256 mismatch")
    if path.suffix == ".gz":
        with gzip.GzipFile(fileobj=io.BytesIO(payload)) as stream:
            payload = stream.read(MAX_EXPORT_BYTES + 1)
        if len(payload) > MAX_EXPORT_BYTES:
            raise ValueError("expanded numeric export too large")
    doc = json.loads(payload)
    if (
        not isinstance(doc, dict)
        or set(doc) != {"schema_version", "feature_order", "rows"}
        or doc["schema_version"] != 1
        or doc["feature_order"] != list(FEATURES)
        or not isinstance(doc["rows"], list)
        or not 0 < len(doc["rows"]) <= 50_000
    ):
        raise ValueError("external input contract mismatch")
    seen = set()
    for row in doc["rows"]:
        if (
            not isinstance(row, dict)
            or set(row) != ROW_KEYS
            or not isinstance(row["sha256"], str)
            or not IDENTITY.fullmatch(row["sha256"])
            or row["sha256"] in seen
            or not isinstance(row["tlsh"], str)
            or not TLSH_RE.fullmatch(row["tlsh"])
            or type(row["label"]) is not int
            or row["label"] not in (0, 1)
        ):
            raise ValueError("missing or invalid label or fingerprint, or duplicate SHA-256")
        for name in ("source", "label_basis", "extraction_status"):
            value = row[name]
            if not isinstance(value, str) or not value.strip() or len(value) > 500:
                raise ValueError(f"invalid {name}")
        date = datetime.fromisoformat(row["first_seen_utc"])
        if date.utcoffset() != timedelta(0):
            raise ValueError("expected a UTC source observation time")
        row["first_seen_utc"] = date.isoformat()
        row["week"] = (date.date() - timedelta(days=(date.weekday() + 1) % 7)).isoformat()
        values = row["features"]
        if values is not None and (
            not isinstance(values, list)
            or len(values) != len(FEATURES)
            or any(v is not None and (type(v) not in (int, float) or not isfinite(v)) for v in values)
        ):
            raise ValueError("malformed table features")
        if row["graph"] is not None:
            fields = dict(zip(GRAPH_KEYS, row["graph"], strict=True))
            graph_arrays({**fields, "node_feature_dim": 23})
        seen.add(row["sha256"])
    return doc["rows"]


def nearest_across_references(engine, references, queries):
    if not references:
        raise ValueError("missing reference fingerprints")
    native_limit = 40_000
    batches = [
        nearest_distances(engine, references[offset : offset + native_limit], queries)
        for offset in range(0, len(references), native_limit)
    ]
    return [min(distances) for distances in zip(*batches, strict=True)]


def build_manifest(rows, distances, clusters, known):
    if (
        len(rows) != len(distances)
        or len(rows) != len(clusters)
        or any(i < 0 or i >= len(rows) or clusters[i] != i for i in clusters)
    ):
        raise ValueError("invalid fingerprint results")
    members = defaultdict(list)
    dispositions = {}
    for i, group in enumerate(clusters):
        members[group].append(i)
    for group in members.values():
        if any(rows[i]["sha256"] in known or distances[i] <= DISTANCE_LIMIT for i in group):
            dispositions.update(dict.fromkeys(group, "study_overlap"))
        elif len({rows[i]["label"] for i in group}) > 1:
            dispositions.update(dict.fromkeys(group, "mixed_labels"))
        else:
            rep = min(group, key=lambda i: (rows[i]["first_seen_utc"], rows[i]["sha256"]))
            dispositions.update(dict.fromkeys(group, "within_cohort_near"))
            dispositions[rep] = "selected"
    strata = defaultdict(set)
    for i, row in enumerate(rows):
        if dispositions[i] == "selected":
            strata[row["source"], row["week"]].add(row["label"])
    if {0, 1} not in strata.values():
        raise ValueError("no common source-week after screening with both labels")
    for i, row in enumerate(rows):
        if dispositions[i] == "selected" and strata[row["source"], row["week"]] != {0, 1}:
            dispositions[i] = "unmatched_source_week"
    excluded = {"features", "graph"}
    return [
        {
            **{k: v for k, v in row.items() if k not in excluded},
            "closest_study_tlsh": distances[i],
            "disposition": dispositions[i],
        }
        for i, row in enumerate(rows)
    ]


def references(protocol):
    preflight = v4.read_json(EMBER / "locked_methodology.json")
    hashes = protocol["references"]
    paths = {name: ROOT / preflight["input_paths"][name] for name in hashes}
    for name, path in paths.items():
        if v4.digest(path) != hashes[name]:
            raise ValueError(f"reference changed: {path.name}")
    with paths["split_view"].open(encoding="utf-8") as stream:
        next(stream)
        study = {row["sha256"]: row["role"] for row in map(json.loads, stream)}
    pool = load_fingerprints(
        paths["reference_fingerprints"],
        additional=paths["additional_fingerprints"],
        additional_sha256=hashes["additional_fingerprints"],
    )
    ids = set(study)
    fingerprints = {
        pool[sha] for sha, role in study.items() if role in ("train", "val_select", "val_calib", "test_internal")
    }
    cycle = v4.read_json(PREVIOUS / "lab_cycle_state.json")
    published = Path(cycle["evidence_dir"]) / "profile_export.json"
    evidence = [
        v4.read_json(paths["benign_supplement"], hashes["benign_supplement"]),
        v4.read_json(paths["historical_benign_intake"], hashes["historical_benign_intake"]),
        v4.read_json(published, protocol["lab_export_sha256"]),
    ]
    for item in evidence:
        ids.update(row["sha256"] for row in item["rows"])
        fingerprints.update(row["tlsh"] for row in item["rows"])
    if None in fingerprints:
        raise ValueError("reference contains unverified fingerprint")
    return ids, sorted(fingerprints), paths


def load_models(protocol, history):
    old_inputs = history["archives_sha256"]
    weight_dir = ROOT / v4.read_json(V4 / "metrics.json", old_inputs["v4_metrics"])["artifact_directory"]
    arms = v4.read_json(V4 / "checkpoint_lock.json", protocol["checkpoint_lock_sha256"])["arms"]
    models = {}
    for name in NAMES[:2]:
        rec = next(r for r in arms[name] if r["seed"] == 42)
        if (
            rec["temperature"] != protocol["temperatures"][name]
            or rec["artifacts"] != protocol["model_artifacts"][name]
        ):
            raise ValueError(f"checkpoint contract mismatch: {name}")
        models[name] = v4.load_checkpoint(weight_dir, rec, CPU)
    contract = v4.read_json(ROOT / "configs/transgraph_v3_contract.json", old_inputs["v3_contract"])
    metrics = EXP / "transgraph_v3" / contract["source_run"] / "metrics.json"
    artifact_dir = ROOT / v4.read_json(metrics, old_inputs["v3_metrics"])["artifact_directory"]
    weights = artifact_dir / "regime_b/xgboost_v3.json"
    if v4.digest(weights) != protocol["model_artifacts"]["xgboost_v3"][weights.name]:
        raise ValueError("XGBoost weights changed")
    xgb = XGBClassifier(n_jobs=3)
    xgb.load_model(weights)
    models["xgboost_v3"] = (xgb, None)
    return models


@torch.inference_mode()
def predict(models, rows, temperatures):
    torch.set_num_threads(3)
    scoreable = [
        i
        for i, row in enumerate(rows)
        if row["features"] is not None
        and row["graph"] is not None
        and np.isfinite(np.asarray(row["features"], dtype=np.float32)[v4.REGIME_B_INDICES]).all()
    ]
    scores = {name: [None] * len(rows) for name in NAMES}
    for start in range(0, len(scoreable), 24):
        indices = scoreable[start : start + 24]
        raw = np.asarray([rows[i]["features"] for i in indices], dtype=np.float32)
        graphs = [rows[i]["graph"] for i in indices]
        _, nodes, edges, _, batch_index = gather_graph_list_batch(graphs, CPU)
        summary = extract_graph_summary_features(nodes, edges, batch_index, batch_size=len(indices)).numpy()
        for name, (model, transform) in models.items():
            if name == "xgboost_v3":
                inputs = np.c_[raw[:, v4.REGIME_B_INDICES], summary]
                logits = prob_to_logits(model.predict_proba(inputs)[:, 1])
            else:
                logits = v4.predict_v4_custom(model, transform, raw, graphs, CPU)[0]
            probabilities = v4.apply_temperature(logits, temperatures[name])
            if not np.isfinite(probabilities).all():
                raise ValueError(f"nonfinite predictions: {name}")
            for i, prob in zip(indices, probabilities, strict=True):
                scores[name][i] = float(prob)
    return scores


def rates(rows, scores, threshold):
    labels = {0: [], 1: []}
    for row, score in zip(rows, scores, strict=True):
        labels[row["label"]].append(score)
    result = {}
    for label, name in ((0, "false_positives"), (1, "true_positives")):
        current = labels[label]
        total = len(current)
        observed = [p for p in current if p is not None]
        scored = len(observed)
        events = sum(p >= threshold for p in observed)
        missing = total - scored
        worst = events + missing
        result[name] = {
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
        }
        if label == 0:
            result[name]["one_sided_95_upper_all_worst_case"] = (
                (float(beta.ppf(0.95, worst + 1, total - worst)) if worst < total else 1.0) if total else None
            )
        else:
            result[name]["one_sided_95_lower_all_worst_case"] = (
                (float(beta.ppf(0.05, events, total - events + 1)) if events else 0.0) if total else None
            )
    result["false_negatives_observed"] = (
        result["true_positives"]["scored"] - result["true_positives"]["observed_events"]
    )
    return result


def run(cohort, expected, output):
    rows = read_export(cohort, expected)
    protocol_path = PAIRED / "locked_methodology.json"
    protocol = v4.read_json(protocol_path, "cd2017d277b2d52a0942073889442a7a1b71f99641f8c8b195b472adfe712de7")
    history = v4.read_json(
        EXP / "frozen_detector_source_status/run_20261130T0037585320159Z_6ec88c0624b8/locked_methodology.json",
        protocol["comparison_protocol_sha256"],
    )
    known, hashes, paths = references(protocol)
    benchmark = v4.read_json(EMBER_USED, EMBER_USED_SHA256)
    prior = benchmark["fingerprint_by_study_id"]
    namespace = benchmark["namespace"]
    known.update(
        row["sha256"] for row in rows if sha256((namespace + row["sha256"]).encode("ascii")).hexdigest() in prior
    )
    hashes = sorted(set(hashes).union(prior.values()))
    candidates = [row["tlsh"] for row in rows]
    distances = nearest_across_references(paths["distance_engine"], hashes, candidates)
    clusters = native(paths["component_engine"], ["--components"], str(len(rows)), candidates)
    manifest = build_manifest(rows, distances, clusters, known)
    selected = [r for r, meta in zip(rows, manifest, strict=True) if meta["disposition"] == "selected"]
    output.mkdir(parents=True, exist_ok=False)
    write(output / "manifest.json", manifest)
    write(
        output / "locked_methodology.json",
        {
            "schema_version": 1,
            "input_sha256": expected,
            "models_protocol_sha256": v4.digest(protocol_path),
            "program_sha256": v4.digest(Path(__file__)),
            "manifest_sha256": v4.digest(output / "manifest.json"),
            "thresholds": protocol["thresholds"],
            "model_artifacts": protocol["model_artifacts"],
            "temperatures": protocol["temperatures"],
            "reference_sha256_count": len(known),
            "reference_tlsh_count": len(hashes),
            "prior_ember_reference_sha256": EMBER_USED_SHA256,
            "previous_ember_scored_references": len(prior),
            "temporal_scope": "Source-week matched. Input dates alone do not establish a forward-in-time split.",
        },
    )

    scores = predict(load_models(protocol, history), selected, protocol["temperatures"])
    paired = [{"sha256": row["sha256"], **{n: scores[n][i] for n in NAMES}} for i, row in enumerate(selected)]
    write(output / "scores.json", paired)
    strata = defaultdict(list)
    for i, row in enumerate(selected):
        strata[(row["source"], row["week"], row["extraction_status"])].append(i)
    results = {
        point: {
            name: {
                "all": rates(selected, scores[name], threshold),
                "by_source_week_and_extraction_status": [
                    {
                        "source": src,
                        "week": week,
                        "extraction_status": status,
                        **rates(
                            [selected[i] for i in idx],
                            [scores[name][i] for i in idx],
                            threshold,
                        ),
                    }
                    for (src, week, status), idx in sorted(strata.items())
                ],
            }
            for name, threshold in thresholds.items()
        }
        for point, thresholds in protocol["thresholds"].items()
    }
    write(
        output / "metrics.json",
        {
            "intake": len(manifest),
            "dispositions": dict(Counter(row["disposition"] for row in manifest)),
            "selected_label_counts": dict(Counter(str(row["label"]) for row in selected)),
            "locked_methodology_sha256": v4.digest(output / "locked_methodology.json"),
            "scores_sha256": v4.digest(output / "scores.json"),
            "results": results,
        },
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cohort", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    run(args.cohort, args.sha256, args.out)
