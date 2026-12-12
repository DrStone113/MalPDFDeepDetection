from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import io
import json
import math
import os
from pathlib import Path
import sys
import time
from typing import Any

import numpy as np
import onnxruntime as ort
import pikepdf

PROD_ROOT = Path(__file__).resolve().parent
REPO_ROOT = PROD_ROOT.parent
for candidate_src in (PROD_ROOT / "src", REPO_ROOT / "src"):
    if candidate_src.is_dir() and str(candidate_src) not in sys.path:
        sys.path.insert(0, str(candidate_src))
if str(PROD_ROOT) not in sys.path:
    sys.path.insert(0, str(PROD_ROOT))

from malpdf.cdr.engine import is_navigation_destination
from malpdf.models.v4_graph_numpy import (
    SEMANTIC_EVIDENCE_ACTIVE_DIM,
    SEMANTIC_EVIDENCE_V4_DIM,
    collate_v4_numpy_feed,
    extract_semantic_evidence_v4_np,
    single_graph_tuple,
)
from malpdf.scanner.conformal import (
    load_conformal_calibration,
    load_strict_candidate_conformal,
    reject_onnx_external_data_bytes,
    validate_candidate_regular_file,
)
from malpdf.scanner.forensic import (
    TRIGGER_FEATURES_V3,
    ForensicAttributionEngine,
    _calibrated_probability,
    _reconcile_semantic_verdict,
    binary_score_source,
    classify_prediction_confidence,
    mark_verified_benign_js_nodes,
    observed_ast_distribution,
    semantic_graph_selection,
    summarize_observed_static_indicators,
)
from malpdf.scanner.ingestion import InstantPDFIngestion
from malpdf.scanner.static_evidence import compute_benign_structural_consistency
from malpdf.scanner.threat_intel import ThreatIntelProvider, inspect_threat_intel
from malpdf.scanner.tier2_triage import NineRouterSemanticTriager, run_tier2_cascade_if_enabled
from malpdf.scanner.uri_head import URILexicalHeadScorer
from onnx_taxonomy import ONNXThreatTaxonomyClassifier

DEFAULT_V4_ONNX_PATH = PROD_ROOT / "models" / "pdf_transgraph_v4.onnx"
DEFAULT_V3_ONNX_PATH = PROD_ROOT / "models" / "pdf_transgraph_v3.onnx"


def _select_default_onnx_path() -> Path:
    if "MALPDF_ONNX_MODEL_PATH" in os.environ:
        return Path(os.environ["MALPDF_ONNX_MODEL_PATH"])
    return DEFAULT_V4_ONNX_PATH if DEFAULT_V4_ONNX_PATH.is_file() else DEFAULT_V3_ONNX_PATH


DEFAULT_ONNX_MODEL_PATH = _select_default_onnx_path()
DEFAULT_SCALER_PATH = PROD_ROOT / "configs" / "tabular_scaler.json"
DEFAULT_MANIFEST_PATH = PROD_ROOT / "configs" / "onnx_manifest.json"
DEFAULT_V3_CONTRACT_PATH = PROD_ROOT / "configs" / "transgraph_v3_contract.json"
DEFAULT_V4_CONTRACT_PATH = PROD_ROOT / "configs" / "transgraph_v4_contract.json"


def _sigmoid_scalar(x: float) -> float:
    clipped = max(-40.0, min(40.0, float(x)))
    return 1.0 / (1.0 + math.exp(-clipped))


def _sigmoid_array(x: np.ndarray) -> np.ndarray:
    clipped = np.clip(x, -40.0, 40.0)
    return 1.0 / (1.0 + np.exp(-clipped))


@dataclass
class ScanResult:
    sha256: str
    file_name: str
    file_size_bytes: int
    verdict: str
    malware_probability: float | None
    confidence: str
    ood_score: float | None
    is_ood: bool | None
    ood_warning: str | None
    latency_ms: float
    forensic_dossier: dict[str, Any]
    graph_nodes: list[dict[str, Any]] = field(default_factory=list)
    graph_edges: list[dict[str, Any]] = field(default_factory=list)
    pdf_version: str | None = None
    pages_count: int = 1
    raw_entropy: float = 0.0
    ood_threshold: float = -0.85
    decision_threshold: float = 0.057277
    prediction_available: bool = True
    prediction_blockers: list[str] = field(default_factory=list)
    threat_taxonomy: dict[str, Any] = field(default_factory=dict)
    raw_model_probability: float | None = None
    score_source: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ONNXMalPDFScannerEngine:
    def __init__(
        self,
        model_path: Path | str | None = None,
        scaler_path: Path | str | None = None,
        manifest_path: Path | str | None = None,
        temperature: float | None = None,
        ood_threshold: float = -0.85,
        intra_op_threads: int = 2,
        decision_threshold: float | None = None,
        threat_intel: ThreatIntelProvider | None = None,
        v4_contract_path: Path | str | None = None,
        conformal_dir: Path | str | None = None,
        enable_tier2_triage: bool | None = None,
        tier2_triager: NineRouterSemanticTriager | None = None,
    ) -> None:
        if conformal_dir is not None and v4_contract_path is None:
            raise ValueError("candidate_conformal_requires_v4_contract")
        if v4_contract_path is not None and model_path is None:
            raise ValueError("candidate_v4_contract_requires_explicit_model_path")
        cand_v4_path = (
            validate_candidate_regular_file(v4_contract_path, "candidate_v4_contract")
            if v4_contract_path is not None
            else None
        )
        raw_cand_contract = cand_v4_path.read_bytes() if cand_v4_path is not None else None
        self.ood_threshold = ood_threshold
        self.device = "onnxruntime-cpu"
        self.threat_intel = threat_intel
        self.enable_tier2_triage = (
            os.environ.get("MALPDF_ENABLE_TIER2_9ROUTER_TRIAGE", "").strip() == "1"
            if enable_tier2_triage is None
            else bool(enable_tier2_triage)
        )
        self.tier2_triager = tier2_triager or NineRouterSemanticTriager()
        self.model_sha256: str | None = None
        self.contract_sha256: str | None = (
            hashlib.sha256(raw_cand_contract).hexdigest() if raw_cand_contract is not None else None
        )
        self.conformal_sha256: str | None = None

        resolved_manifest = Path(manifest_path) if manifest_path is not None else DEFAULT_MANIFEST_PATH
        cand_onnx_bytes: bytes | None = None
        cand_onnx_sha: str | None = None
        if cand_v4_path is not None:
            manifest_data: dict[str, Any] = {}
            binary_meta: dict[str, Any] = {}
            use_manifest = False
            resolved_model = validate_candidate_regular_file(model_path, "candidate_onnx_checkpoint")  # type: ignore[arg-type]
            cand_contract_pre = json.loads(raw_cand_contract.decode("utf-8", errors="strict"))  # type: ignore[union-attr]
            expected_onnx_sha = cand_contract_pre.get("onnx_sha256")
            if not isinstance(expected_onnx_sha, str) or len(expected_onnx_sha) != 64:
                raise ValueError("missing_candidate_onnx_sha256")
            cand_onnx_bytes = resolved_model.read_bytes()
            cand_onnx_sha = hashlib.sha256(cand_onnx_bytes).hexdigest()
            if cand_onnx_sha != expected_onnx_sha:
                raise ValueError("candidate_binary_onnx_sha256_mismatch")
            reject_onnx_external_data_bytes(cand_onnx_bytes)
            self.model_sha256 = cand_onnx_sha
        else:
            manifest_data = (
                json.loads(resolved_manifest.read_text(encoding="utf-8")) if resolved_manifest.is_file() else {}
            )
            binary_meta = manifest_data.get("binary_model") or {}
            use_manifest = model_path is None and "MALPDF_ONNX_MODEL_PATH" not in os.environ
            resolved_model = Path(model_path) if model_path is not None else _select_default_onnx_path()
            if use_manifest and binary_meta.get("filename"):
                candidate_manifest_model = resolved_model.with_name(binary_meta["filename"])
                if candidate_manifest_model.is_file() or binary_meta["filename"] in {
                    "pdf_transgraph_v4.onnx",
                    "pdf_transgraph_v2.onnx",
                }:
                    resolved_model = candidate_manifest_model
            if not resolved_model.is_file():
                raise FileNotFoundError(f"ONNX model checkpoint unavailable: {resolved_model}")
            expected_sha = binary_meta.get("sha256")
            if (
                use_manifest
                and expected_sha
                and hashlib.sha256(resolved_model.read_bytes()).hexdigest() != expected_sha
            ):
                raise ValueError("binary_onnx_sha256_mismatch")

        opts = ort.SessionOptions()
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_BASIC
        opts.intra_op_num_threads = max(1, int(intra_op_threads))
        opts.inter_op_num_threads = 1
        opts.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL

        self.bin_session = ort.InferenceSession(
            cand_onnx_bytes if cand_onnx_bytes is not None else str(resolved_model),
            sess_options=opts,
            providers=["CPUExecutionProvider"],
        )
        input_shapes = {item.name: item.shape for item in self.bin_session.get_inputs()}
        self.node_in_dim = int(input_shapes["node_features"][-1])
        self.tabular_in_features = int(input_shapes["tabular_features"][-1])
        self.is_v4 = "action_ir_features" in input_shapes
        self.uses_unified_semantic_v4 = bool(self.is_v4 and "semantic_features" in input_shapes)
        if self.uses_unified_semantic_v4:
            if "semantic_active" not in input_shapes:
                raise ValueError("missing_semantic_active_onnx_input")
            if int(input_shapes["semantic_features"][-1]) != SEMANTIC_EVIDENCE_V4_DIM:
                raise ValueError("semantic_feature_dim_mismatch")
        if cand_v4_path is not None and not self.is_v4:
            raise ValueError("candidate_v4_contract_requires_v4_onnx")
        self.is_v3 = (not self.is_v4) and (self.tabular_in_features == 29)
        self.uses_regime_b = self.is_v4 or self.is_v3
        self.model_version = (
            "PDF-TransGraph v4" if self.is_v4 else ("PDF-TransGraph v3.2b" if self.is_v3 else "PDF-TransGraph v2")
        )
        self.model_path: Path | None = resolved_model
        self.weights_loaded: bool = True
        self.parameter_count = 783990 if self.is_v4 else (672885 if self.is_v3 else 808323)
        if binary_meta.get("filename") == resolved_model.name:
            self.parameter_count = int(binary_meta.get("parameter_count", self.parameter_count))

        if cand_v4_path is not None:
            self.ingestion = InstantPDFIngestion(
                scaler_path=scaler_path,
                node_in_dim=self.node_in_dim,
                as_numpy=True,
                v4_contract_path=cand_v4_path,
                candidate_v4_only=True,
                v4_contract_bytes=raw_cand_contract,
            )
        else:
            resolved_scaler = Path(scaler_path) if scaler_path is not None else DEFAULT_SCALER_PATH
            if not resolved_scaler.is_file():
                fallback_scaler = REPO_ROOT / "configs" / "tabular_scaler.json"
                if fallback_scaler.is_file():
                    resolved_scaler = fallback_scaler

            v3_path = DEFAULT_V3_CONTRACT_PATH
            if not v3_path.is_file():
                v3_path = REPO_ROOT / "configs" / v3_path.name
            v4_path = DEFAULT_V4_CONTRACT_PATH
            if not v4_path.is_file():
                v4_path = REPO_ROOT / "configs" / v4_path.name
            contract_sha = binary_meta.get("contract_sha256")
            if self.is_v4 and use_manifest and contract_sha:
                raw_contract = v4_path.read_bytes()
                if (
                    hashlib.sha256(raw_contract).hexdigest() != contract_sha
                    and hashlib.sha256(raw_contract.replace(b"\r\n", b"\n")).hexdigest() != contract_sha
                ):
                    raise ValueError("transgraph_v4_contract_sha256_mismatch")
            elif self.is_v3 and use_manifest and contract_sha:
                raw_contract = v3_path.read_bytes()
                if (
                    hashlib.sha256(raw_contract).hexdigest() != contract_sha
                    and hashlib.sha256(raw_contract.replace(b"\r\n", b"\n")).hexdigest() != contract_sha
                ):
                    raise ValueError("transgraph_v3_contract_sha256_mismatch")
            self.ingestion = InstantPDFIngestion(
                scaler_path=resolved_scaler,
                node_in_dim=self.node_in_dim,
                as_numpy=True,
                v3_contract_path=v3_path if self.is_v3 else None,
                v4_contract_path=v4_path if self.is_v4 else None,
            )
        feature_names = (
            self.ingestion.v4_feature_names
            if self.is_v4
            else (self.ingestion.v3_feature_names if self.is_v3 else self.ingestion.feature_names)
        )
        if len(feature_names) != self.tabular_in_features:
            raise ValueError("checkpoint_scaler_feature_count_mismatch")

        contract = self.ingestion.v4_contract if self.is_v4 else (self.ingestion.v3_contract if self.is_v3 else {})
        if self.is_v4:
            expected_sem = bool((contract.get("model_config") or {}).get("enable_semantic_modality", False))
            if expected_sem != self.uses_unified_semantic_v4:
                raise ValueError("v4_contract_semantic_modality_mismatch")
            self.model_version = str(
                contract.get("model_display_name") or binary_meta.get("model_version") or "PDF-TransGraph v4"
            )
            if "parameter_count" in contract:
                self.parameter_count = int(contract["parameter_count"])
        self.temperature = float(contract.get("temperature", 1.0) if temperature is None else temperature)
        self.decision_threshold = float(
            contract.get("decision_threshold", 0.5) if decision_threshold is None else decision_threshold
        )
        if not math.isfinite(self.temperature) or self.temperature <= 0:
            raise ValueError("temperature_must_be_positive_and_finite")
        if not 0.0 < self.decision_threshold < 1.0:
            raise ValueError("decision_threshold_must_be_between_zero_and_one")
        if cand_v4_path is not None:
            resolved_conf_dir = Path(conformal_dir) if conformal_dir is not None else cand_v4_path.parent
            self.conformal, self.conformal_sha256 = load_strict_candidate_conformal(
                resolved_conf_dir,
                contract=contract,
                center=self.ingestion.v4_center,
                scale=self.ingestion.v4_scale,
                temperature=self.temperature,
                onnx_sha256=cand_onnx_sha,
            )
        else:
            expected_conf_sha = (
                (binary_meta.get("conformal_sha256") or contract.get("conformal_calibration_sha256"))
                if use_manifest
                else contract.get("conformal_calibration_sha256")
            )
            enforce_conf = bool(self.is_v4 or (use_manifest and expected_sha and contract_sha))
            self.conformal = load_conformal_calibration(
                PROD_ROOT / "configs",
                REPO_ROOT / "configs",
                weights_sha256=contract.get("weights_npz_sha256") if enforce_conf else None,
                temperature=self.temperature,
                expected_sha256=expected_conf_sha if enforce_conf else None,
            )
            if self.is_v4 and expected_conf_sha and self.conformal is None:
                raise FileNotFoundError("conformal_calibration_v4_unavailable")
        self.forensic = ForensicAttributionEngine()
        self.uri_head = URILexicalHeadScorer(
            manifest_path=resolved_manifest if use_manifest else None,
            prefer_onnx=True,
            intra_op_threads=intra_op_threads,
        )
        self.taxonomy = ONNXThreatTaxonomyClassifier(manifest_path=resolved_manifest, uri_head=self.uri_head)

    def calculate_energy_ood(self, logit: float) -> tuple[float, bool]:
        t = self.temperature
        scaled = logit / (2.0 * t)
        if abs(scaled) > 40.0:
            energy = -abs(scaled) * t
        else:
            energy = -t * math.log(math.exp(-scaled) + math.exp(scaled))
        is_ood = energy >= self.ood_threshold
        return round(energy, 4), is_ood

    @staticmethod
    def _prepare_single_edges(
        ei_np: np.ndarray,
        er_np: np.ndarray,
    ) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray, bool]:
        if ei_np.ndim == 2 and ei_np.shape[1] > 0:
            n_edges = ei_np.shape[1]
            return (
                np.ascontiguousarray(ei_np[0], dtype=np.int64),
                np.ascontiguousarray(ei_np[1], dtype=np.int64),
                np.ascontiguousarray(er_np, dtype=np.int64),
                np.ones((n_edges, 1), dtype=np.float32),
                np.array([1.0], dtype=np.float32),
                True,
            )
        return (
            np.zeros((1,), dtype=np.int64),
            np.zeros((1,), dtype=np.int64),
            np.zeros((1,), dtype=np.int64),
            np.zeros((1, 1), dtype=np.float32),
            np.array([0.0], dtype=np.float32),
            False,
        )

    def _batched_ort_logits(
        self,
        variants: list[tuple[np.ndarray, np.ndarray, np.ndarray]],
        nt_np: np.ndarray,
        ei_np: np.ndarray,
        er_np: np.ndarray,
        graph_present: bool,
        *,
        sem_variants: list[tuple[np.ndarray, np.ndarray]] | None = None,
    ) -> np.ndarray:
        if self.is_v4:
            tab_cat = np.ascontiguousarray(np.concatenate([v[2] for v in variants], axis=0), dtype=np.float32)
            graphs_b = [single_graph_tuple(v[0], nt_np, ei_np, er_np, graph_present) for v in variants]
            sem_cat: np.ndarray | None = None
            act_cat: np.ndarray | None = None
            if self.uses_unified_semantic_v4:
                if sem_variants is not None:
                    sem_cat = np.ascontiguousarray(
                        np.concatenate([sv[0] for sv in sem_variants], axis=0), dtype=np.float32
                    )
                    act_cat = np.ascontiguousarray(
                        np.concatenate([sv[1] for sv in sem_variants], axis=0), dtype=np.float32
                    )
                else:
                    sem_cat = np.zeros((len(variants), SEMANTIC_EVIDENCE_V4_DIM), dtype=np.float32)
                    act_cat = np.zeros((len(variants), 1), dtype=np.float32)
            v4_feed = collate_v4_numpy_feed(
                tab_cat,
                graphs_b,
                semantic_batch=sem_cat,
                semantic_active_batch=act_cat,
            )
            for idx_v, (_nf_v, tok_v, _tab_v) in enumerate(variants):
                if tok_v.size > 0 and int(tok_v.reshape(-1)[0]) == -1:
                    v4_feed["action_ir_features"][idx_v] = 0.0
                    v4_feed["action_ir_active"][idx_v, 0] = 0.0
            logits_v4 = self.bin_session.run(["logits"], v4_feed)[0]
            return np.asarray(logits_v4, dtype=np.float32).reshape(-1)
        batch_size = len(variants)
        n_nodes = variants[0][0].shape[0]
        nf_cat = np.ascontiguousarray(np.concatenate([v[0] for v in variants], axis=0), dtype=np.float32)
        nt_cat = np.ascontiguousarray(np.tile(nt_np, batch_size), dtype=np.int64)
        if ei_np.ndim == 2 and ei_np.shape[1] > 0:
            e_count = ei_np.shape[1]
            offsets = (np.arange(batch_size, dtype=np.int64) * n_nodes)[:, None]
            es_cat = np.ascontiguousarray((ei_np[0][None, :] + offsets).reshape(-1), dtype=np.int64)
            ed_cat = np.ascontiguousarray((ei_np[1][None, :] + offsets).reshape(-1), dtype=np.int64)
            er_cat = np.ascontiguousarray(np.tile(er_np, batch_size), dtype=np.int64)
            em_cat = np.ones((e_count * batch_size, 1), dtype=np.float32)
            he_val = np.array([1.0], dtype=np.float32)
        else:
            es_cat = np.zeros((1,), dtype=np.int64)
            ed_cat = np.zeros((1,), dtype=np.int64)
            er_cat = np.zeros((1,), dtype=np.int64)
            em_cat = np.zeros((1, 1), dtype=np.float32)
            he_val = np.array([0.0], dtype=np.float32)
        b_cat = np.ascontiguousarray(np.repeat(np.arange(batch_size, dtype=np.int64), n_nodes), dtype=np.int64)
        tok_cat = np.ascontiguousarray(np.concatenate([v[1] for v in variants], axis=0), dtype=np.int64)
        tab_cat = np.ascontiguousarray(np.concatenate([v[2] for v in variants], axis=0), dtype=np.float32)

        logits_out = self._run_binary(
            ["logits"],
            {
                "node_features": nf_cat,
                "node_types": nt_cat,
                "edge_src": es_cat,
                "edge_dst": ed_cat,
                "edge_rel": er_cat,
                "edge_mask": em_cat,
                "has_edges": he_val,
                "batch": b_cat,
                "tabular_features": tab_cat,
            },
            tok_cat,
            graph_present,
        )[0]
        return np.asarray(logits_out, dtype=np.float32).reshape(-1)

    def _run_binary(
        self,
        outputs: list[str] | None,
        feed: dict[str, np.ndarray],
        tokens: np.ndarray,
        graph_present: bool,
        *,
        sem_np: np.ndarray | None = None,
        sem_act_np: np.ndarray | None = None,
    ) -> list[np.ndarray]:
        if self.is_v4:
            has_e = float(np.asarray(feed["has_edges"]).reshape(-1)[0]) > 0.5
            if has_e:
                ei_cur = np.vstack([feed["edge_src"], feed["edge_dst"]])
                er_cur = feed["edge_rel"]
            else:
                ei_cur = np.zeros((2, 0), dtype=np.int64)
                er_cur = np.zeros((0,), dtype=np.int64)
            g_tup = single_graph_tuple(feed["node_features"], feed["node_types"], ei_cur, er_cur, graph_present)
            bsz = feed["tabular_features"].shape[0]
            use_sem = (
                (sem_np if sem_np is not None else np.zeros((bsz, SEMANTIC_EVIDENCE_V4_DIM), dtype=np.float32))
                if self.uses_unified_semantic_v4
                else None
            )
            use_act = (
                (sem_act_np if sem_act_np is not None else np.zeros((bsz, 1), dtype=np.float32))
                if self.uses_unified_semantic_v4
                else None
            )
            v4_feed = collate_v4_numpy_feed(
                feed["tabular_features"],
                [g_tup],
                semantic_batch=use_sem,
                semantic_active_batch=use_act,
            )
            raw_outs = self.bin_session.run(outputs, v4_feed)
            if outputs is None and len(raw_outs) == 4:
                pair_attn = np.asarray(raw_outs[2], dtype=np.float32)
                if has_e and graph_present:
                    edge_alpha = pair_attn[0, feed["edge_dst"], feed["edge_src"]]
                else:
                    edge_alpha = np.zeros((1,), dtype=np.float32)
                return [raw_outs[0], raw_outs[1], edge_alpha, raw_outs[3]]
            return raw_outs
        if self.is_v3:
            feed["use_graph_flag"] = np.full((feed["tabular_features"].shape[0], 1), graph_present, dtype=np.float32)
        else:
            feed["ast_tokens"] = tokens
        return self.bin_session.run(outputs, feed)

    def _compute_xai_signals_ort(
        self,
        nf_np: np.ndarray,
        nt_np: np.ndarray,
        ei_np: np.ndarray,
        er_np: np.ndarray,
        tok_np: np.ndarray,
        tab_np: np.ndarray,
        raw_recs: list[dict[str, Any]],
        base_logit: float,
        base_prob: float,
        attn_weights: np.ndarray,
        edge_alpha: np.ndarray,
        ast_token_attn: np.ndarray,
        real_edges: bool,
        graph_present: bool,
        observed_ast: list[float],
        *,
        sem_np: np.ndarray | None = None,
        sem_act_np: np.ndarray | None = None,
    ) -> tuple[list[float | None], list[float], list[float], list[float | None], dict[str, float]]:
        n_nodes = nf_np.shape[0]
        priority_nodes: list[int] = []
        other_nodes: list[int] = []
        for idx_n in range(n_nodes):
            rec = raw_recs[idx_n] if idx_n < len(raw_recs) else {}
            if rec.get("is_threat_trigger") or rec.get("kind") in ("action", "script", "filespec"):
                priority_nodes.append(idx_n)
            else:
                other_nodes.append(idx_n)
        other_nodes.sort(key=lambda idx_n: float(np.linalg.norm(nf_np[idx_n])), reverse=True)
        cand_nodes = (priority_nodes + other_nodes)[:24] if graph_present or not self.uses_regime_b else []

        abs_z = np.abs(tab_np[0])
        active_tab_indices = [int(i) for i in np.argsort(abs_z)[::-1] if float(abs_z[i]) > 0.03][:16]
        if not active_tab_indices:
            active_tab_indices = [int(i) for i in np.argsort(abs_z)[::-1][:8]]

        variants: list[tuple[np.ndarray, np.ndarray, np.ndarray]] = []
        for idx_n in cand_nodes:
            nf_occ = nf_np.copy()
            nf_occ[idx_n] = 0.0
            variants.append((nf_occ, tok_np, tab_np))

        tab_offset = len(variants)
        for idx_t in active_tab_indices:
            tab_occ = tab_np.copy()
            tab_occ[0, idx_t] = 0.0
            variants.append((nf_np, tok_np, tab_occ))

        mod_offset = len(variants)
        variants.append((np.zeros_like(nf_np), tok_np, tab_np))
        variants.append((nf_np, np.full_like(tok_np, -1) if self.is_v4 else np.zeros_like(tok_np), tab_np))
        variants.append((nf_np, tok_np, np.zeros_like(tab_np)))

        noise_offset = len(variants)
        rng = np.random.default_rng(42)
        noise_norms: list[float] = []
        for _ in range(3):
            noise_nf = rng.standard_normal(nf_np.shape, dtype=np.float32) * 0.05
            noise_tab = rng.standard_normal(tab_np.shape, dtype=np.float32) * 0.05
            variants.append((nf_np + noise_nf, tok_np, tab_np + noise_tab))
            noise_norms.append(math.sqrt(float(np.sum(noise_nf * noise_nf)) + float(np.sum(noise_tab * noise_tab))))

        sem_main_vars = (
            [(sem_np, sem_act_np)] * len(variants)
            if (self.uses_unified_semantic_v4 and sem_np is not None and sem_act_np is not None)
            else None
        )
        batch_logits = self._batched_ort_logits(
            variants, nt_np, ei_np, er_np, graph_present, sem_variants=sem_main_vars
        )
        batch_probs = _sigmoid_array(batch_logits / self.temperature)

        raw_node_imp = np.zeros((n_nodes,), dtype=np.float64)
        for pos, idx_n in enumerate(cand_nodes):
            raw_node_imp[idx_n] = abs(base_logit - float(batch_logits[pos]))
        node_imp_sum = float(np.sum(raw_node_imp))
        if node_imp_sum > 1e-9:
            node_saliency = [round(float(v / node_imp_sum), 4) for v in raw_node_imp.tolist()]
        else:
            node_saliency = [0.0 for _ in range(n_nodes)]

        tabular_grad_importance = [0.0 for _ in range(tab_np.shape[1])]
        for pos, idx_t in enumerate(active_tab_indices):
            delta_logit = base_logit - float(batch_logits[tab_offset + pos])
            tabular_grad_importance[idx_t] = round(float(delta_logit), 5)

        edge_attention: list[float] = []
        if real_edges and edge_alpha.size > 0:
            edge_attention = [round(float(x), 4) for x in edge_alpha.reshape(-1).tolist()]

        ast_token_attention = observed_ast
        if not self.uses_regime_b and ast_token_attn.size > 0:
            ast_token_attention = [round(float(x), 4) for x in ast_token_attn.reshape(-1).tolist()]

        kept_nf = nf_np.copy()
        if len(node_saliency) > 2:
            mean_sal = float(np.mean(node_saliency))
            for idx_n, s_val in enumerate(node_saliency):
                if s_val < mean_sal * 0.5:
                    kept_nf[idx_n] = 0.0
        kept_tab = tab_np.copy()
        if len(tabular_grad_importance) > 4:
            abs_tab = [abs(x) for x in tabular_grad_importance]
            nonzero_abs = [x for x in abs_tab if x > 0.0]
            med_tab = float(np.median(nonzero_abs)) if nonzero_abs else 0.0
            for idx_t, t_val in enumerate(abs_tab):
                if t_val < med_tab * 0.5:
                    kept_tab[0, idx_t] = 0.0

        masked_nf = nf_np.copy()
        if len(node_saliency) > 1:
            top_n_indices = np.argsort(node_saliency)[-max(1, len(node_saliency) // 4) :]
            for idx_n in top_n_indices:
                masked_nf[int(idx_n)] = 0.0
        masked_tok = np.zeros_like(tok_np)
        masked_tab = tab_np.copy()
        if tabular_grad_importance:
            top_t_indices = np.argsort([abs(x) for x in tabular_grad_importance])[-4:]
            for idx_t in top_t_indices:
                masked_tab[0, int(idx_t)] = 0.0

        sem_fid_vars = (
            [(sem_np, sem_act_np), (np.zeros_like(sem_np), np.zeros_like(sem_act_np))]
            if (self.uses_unified_semantic_v4 and sem_np is not None and sem_act_np is not None)
            else None
        )
        fid_logits = self._batched_ort_logits(
            [(kept_nf, tok_np, kept_tab), (masked_nf, masked_tok, masked_tab)],
            nt_np,
            ei_np,
            er_np,
            graph_present,
            sem_variants=sem_fid_vars,
        )
        fid_probs = _sigmoid_array(fid_logits / self.temperature)
        suff_prob = float(fid_probs[0])
        occ_prob = float(fid_probs[1])
        fidelity_score = max(0.0, 1.0 - abs(base_prob - suff_prob))
        comprehensiveness_drop = abs(base_prob - occ_prob)

        lip_ratios = [
            abs(base_prob - float(batch_probs[noise_offset + i])) / max(noise_norms[i], 1e-6)
            for i in range(len(noise_norms))
        ]
        lipschitz_val = float(sum(lip_ratios) / max(len(lip_ratios), 1))

        all_abs_attr = [abs(tabular_grad_importance[index]) for index in active_tab_indices]
        all_abs_attr.extend(node_saliency[index] for index in cand_nodes)
        n_dim = len(all_abs_attr)
        if n_dim > 1:
            l1_norm = sum(all_abs_attr)
            l2_norm = math.sqrt(sum(x * x for x in all_abs_attr))
            if l2_norm > 1e-12:
                sqrt_n = math.sqrt(float(n_dim))
                hoyer = (sqrt_n - (l1_norm / l2_norm)) / (sqrt_n - 1.0)
                sparsity_index = max(0.0, min(100.0, hoyer * 100.0))
            else:
                sparsity_index = 0.0
        else:
            sparsity_index = 0.0

        tw, gw, aw = 0.0, 0.5, 0.5
        flat_attn = attn_weights.reshape(-1)
        if flat_attn.size == 3:
            tw, gw, aw = map(float, flat_attn)
        elif flat_attn.size == 2:
            gw, aw = map(float, flat_attn)

        g_latent = abs(base_logit - float(batch_logits[mod_offset])) * (0.5 + gw)
        a_latent = 0.0 if self.is_v3 else abs(base_logit - float(batch_logits[mod_offset + 1])) * (0.5 + aw)
        t_latent = abs(base_logit - float(batch_logits[mod_offset + 2]))
        if self.uses_regime_b:
            t_latent *= 0.5 + tw
        total_latent = g_latent + a_latent + t_latent
        if total_latent > 1e-9:
            graph_branch_pct = round((g_latent / total_latent) * 100.0, 1)
            ast_branch_pct = round((a_latent / total_latent) * 100.0, 1)
            tabular_branch_pct = round(max(0.0, 100.0 - graph_branch_pct - ast_branch_pct), 1)
        else:
            graph_branch_pct = round(gw * 100.0, 1)
            ast_branch_pct = round(aw * 100.0, 1)
            tabular_branch_pct = round(tw * 100.0, 1)

        proof_metrics = {
            "fidelity_score": round(fidelity_score, 4),
            "comprehensiveness_drop": round(comprehensiveness_drop, 4),
            "sparsity_index": round(sparsity_index, 1),
            "lipschitz_stability": round(lipschitz_val, 4),
            "graph_branch_pct": graph_branch_pct,
            "ast_branch_pct": ast_branch_pct,
            "tabular_branch_pct": tabular_branch_pct,
        }
        if self.is_v4:
            proof_metrics["action_ir_branch_pct"] = ast_branch_pct
        measured_nodes = set(cand_nodes)
        measured_tabs = set(active_tab_indices)
        reported_nodes = [value if index in measured_nodes else None for index, value in enumerate(node_saliency)]
        reported_tabs = [
            value if index in measured_tabs else None for index, value in enumerate(tabular_grad_importance)
        ]
        return reported_nodes, edge_attention, ast_token_attention, reported_tabs, proof_metrics

    def scan_bytes(
        self,
        data: bytes,
        file_name: str = "in_memory_sample.pdf",
        explain: bool = True,
        *,
        password: str | None = None,
        tier2_triage: bool | None = None,
    ) -> ScanResult:
        if not self.weights_loaded:
            raise RuntimeError("ONNX model weights unavailable")
        start_time = time.perf_counter()

        ingest_data = self.ingestion.ingest(data, password=password)
        static_dossier = {
            name: ingest_data[name]
            for name in ("encryption_analysis", "qr_analysis", "differential_analysis", "js_semantics")
        }
        if self.threat_intel is not None:
            intel = ingest_data["threat_intel"] = inspect_threat_intel(self.threat_intel, ingest_data)
            if intel["hit"]:
                static_dossier["threat_intel"] = intel
        sha256 = ingest_data["sha256"]
        file_size = ingest_data["size_bytes"]
        pdf_version = ingest_data.get("pdf_version")
        pages_count = int(ingest_data.get("pages_count", 1))
        raw_entropy = float(ingest_data.get("raw_entropy", 0.0))

        model_gen = "v4" if self.is_v4 else ("v3" if self.is_v3 else "v2")
        mod_schema = (
            "v4_dag_action_ir_tabular"
            if model_gen == "v4"
            else ("v3_tabular_graph" if model_gen == "v3" else "v2_graph_ast")
        )
        static_dossier["model_generation"] = model_gen
        static_dossier["model_version"] = self.model_version
        static_dossier["modality_schema"] = mod_schema
        if ingest_data.get("prediction_blockers"):
            dossier = (
                self.forensic.explain(ingest_data, malware_prob=None, model_generation=model_gen)
                if explain
                else static_dossier
            )
            dossier["model_version"] = self.model_version
            taxonomy_info = self.taxonomy.classify(
                raw_pdf_bytes=data,
                ingest_data=ingest_data,
                forensic_dossier=dossier,
                verdict="UNAVAILABLE",
                malware_prob=None,
            )
            if explain:
                dossier["threat_taxonomy"] = taxonomy_info
            records = ingest_data["raw_records"]
            nodes = [
                {
                    "id": record["evidence_id"],
                    "label": record["kind"].capitalize(),
                    "kind": record["kind"],
                    "obj_ref": record.get("obj_ref_str"),
                    "invoker": record.get("invoker"),
                    "filter": record.get("filter"),
                    **record.get("byte_measurements", {"size_bytes": None, "entropy": None}),
                    "action_role": record.get("action_role"),
                    "has_stream": record.get("has_stream"),
                    "offset_hex": record.get("offset_hex"),
                    "hex_dump": record.get("hex_dump", []),
                    "content_preview": record.get("content_preview", ""),
                    "is_threat_trigger": record.get("is_threat_trigger", False),
                    "xai_saliency": None,
                }
                for record in records
            ]
            edges = [
                {
                    "from": edge["source"],
                    "to": edge["target"],
                    "arrows": "to",
                    "relation": "->".join(edge.get("relation", ())),
                    "hgt_attention": None,
                }
                for edge in ingest_data["raw_edges"]
            ]
            return ScanResult(
                sha256=sha256,
                file_name=file_name,
                file_size_bytes=file_size,
                verdict="UNAVAILABLE",
                malware_probability=None,
                confidence="UNAVAILABLE",
                ood_score=None,
                is_ood=None,
                ood_warning="feature_contract_unverified",
                latency_ms=round((time.perf_counter() - start_time) * 1000, 2),
                forensic_dossier=dossier,
                graph_nodes=nodes,
                graph_edges=edges,
                pdf_version=pdf_version,
                pages_count=pages_count,
                raw_entropy=raw_entropy,
                ood_threshold=self.ood_threshold,
                decision_threshold=round(self.decision_threshold, 6),
                prediction_available=False,
                prediction_blockers=ingest_data["prediction_blockers"],
                threat_taxonomy=taxonomy_info,
            )

        if self.is_v4:
            ingest_data["v3_feature_names"] = ingest_data["v4_feature_names"]
            ingest_data["v3_raw_feature_vec"] = ingest_data["v4_raw_feature_vec"]
            ingest_data["v3_tab_features"] = ingest_data["v4_tab_features"]
            ingest_data["v3_scaler_center"] = ingest_data["v4_scaler_center"]
            ingest_data["v3_scaler_scale"] = ingest_data["v4_scaler_scale"]
        nf_np = np.ascontiguousarray(ingest_data["node_features"], dtype=np.float32)
        nt_np = np.ascontiguousarray(ingest_data["node_types"], dtype=np.int64)
        ei_np = np.asarray(ingest_data["edge_index"], dtype=np.int64)
        er_np = np.asarray(ingest_data["edge_rel"], dtype=np.int64)
        b_np = np.ascontiguousarray(ingest_data["batch"], dtype=np.int64)
        tok_np = np.ascontiguousarray(ingest_data["ast_tokens"], dtype=np.int64)
        tab_key = "v4_tab_features" if self.is_v4 else ("v3_tab_features" if self.is_v3 else "tab_features")
        tab_np = np.ascontiguousarray(ingest_data[tab_key], dtype=np.float32)

        graph_present = ingest_data.get("graph_present", True)
        password_locked = bool(ingest_data.get("encryption_analysis", {}).get("password_locked"))
        uri_ml_analysis = self.uri_head.score_pdf_uris(
            () if password_locked else (ingest_data.get("extracted_uris") or ()),
            qr_uris=() if password_locked else ((ingest_data.get("qr_analysis") or {}).get("decoded_uris") or ()),
        )
        ingest_data["uri_ml_analysis"] = uri_ml_analysis
        static_dossier["uri_ml_analysis"] = uri_ml_analysis
        sem_np: np.ndarray | None = None
        sem_act_np: np.ndarray | None = None
        if self.uses_unified_semantic_v4:
            sem_np, sem_act_np = extract_semantic_evidence_v4_np(ingest_data)
            ingest_data["benign_structural_consistency"] = compute_benign_structural_consistency(ingest_data)
            static_summary = {
                "reasons": summarize_observed_static_indicators(ingest_data),
                "overrode_neural_verdict": False,
            }
            ingest_data["static_evidence_summary"] = static_summary
            static_dossier["static_evidence_summary"] = static_summary
        es_np, ed_np, er_feed, em_np, he_np, real_edges = self._prepare_single_edges(ei_np, er_np)
        model_inputs = {
            "node_features": nf_np,
            "node_types": nt_np,
            "edge_src": es_np,
            "edge_dst": ed_np,
            "edge_rel": er_feed,
            "edge_mask": em_np,
            "has_edges": he_np,
            "batch": b_np,
            "tabular_features": tab_np,
        }

        run_bin_kw = (
            {"sem_np": sem_np, "sem_act_np": sem_act_np}
            if getattr(self._run_binary, "__func__", None) is ONNXMalPDFScannerEngine._run_binary
            else {}
        )

        def counterfactual(nodes: list[int], columns: list[int], baselines: list[float]) -> float:
            kept_nodes, kept_edges, edge_index = semantic_graph_selection(len(nf_np), ei_np, nodes)
            edge_src, edge_dst, edge_rel, edge_mask, has_edges, _ = self._prepare_single_edges(
                edge_index, er_np[kept_edges]
            )
            cf_tab = tab_np.copy()
            cf_tab[:, columns] = baselines
            logits = self._run_binary(
                ["logits"],
                {
                    "node_features": nf_np[kept_nodes],
                    "node_types": nt_np[kept_nodes],
                    "edge_src": edge_src,
                    "edge_dst": edge_dst,
                    "edge_rel": edge_rel,
                    "edge_mask": edge_mask,
                    "has_edges": has_edges,
                    "batch": b_np[kept_nodes],
                    "tabular_features": cf_tab,
                },
                np.zeros_like(tok_np) if columns else tok_np,
                graph_present,
                **run_bin_kw,
            )[0]
            return float(logits.reshape(-1)[0])

        request_v4_feed = (
            collate_v4_numpy_feed(tab_np, [single_graph_tuple(nf_np, nt_np, ei_np, er_np, graph_present)])
            if self.is_v4
            else None
        )
        logits_arr, attn_weights_arr, edge_alpha_arr, ast_token_attn_arr = self._run_binary(
            None,
            model_inputs,
            tok_np,
            graph_present,
            **run_bin_kw,
        )
        raw_logit = float(np.asarray(logits_arr).reshape(-1)[0])
        raw_prob = _calibrated_probability(raw_logit, self.temperature)
        if self.uses_unified_semantic_v4:
            if (ingest_data.get("threat_intel") or {}).get("hit"):
                prob = max(raw_prob, min(0.995, max(0.92, self.decision_threshold + 0.35)))
                logit_val = math.log(prob / (1.0 - prob)) * self.temperature
                ingest_data["semantic_verdict_enforcement"] = {
                    "raw_prob": round(raw_prob, 4),
                    "enforced_prob": round(prob, 4),
                    "score_source": "threat_intel_blocklist",
                    "reasons": ["offline_threat_intel"],
                }
            elif password_locked and raw_prob >= self.decision_threshold:
                prob = self.decision_threshold / 2.0
                logit_val = math.log(prob / (1.0 - prob)) * self.temperature
                ingest_data["semantic_verdict_enforcement"] = {
                    "raw_prob": round(raw_prob, 4),
                    "enforced_prob": round(prob, 4),
                    "score_source": "password_locked_policy",
                    "reasons": ["password_locked_structure_uninspected"],
                }
            else:
                logit_val, prob = raw_logit, raw_prob
                if prob < self.decision_threshold:
                    mark_verified_benign_js_nodes(ingest_data)
        else:
            logit_val, prob = _reconcile_semantic_verdict(
                ingest_data,
                raw_logit,
                raw_prob,
                self.decision_threshold,
                self.temperature,
                self.uses_regime_b,
                counterfactual,
            )

        raw_recs = ingest_data.get("raw_records", [])
        verdict = "MALICIOUS" if prob >= self.decision_threshold else "BENIGN"
        enforcement = ingest_data.get("semantic_verdict_enforcement")
        has_policy_enforcement = bool(enforcement)
        if has_policy_enforcement:
            static_dossier["semantic_verdict_enforcement"] = enforcement
        policy_override = (
            verdict == "MALICIOUS" and raw_prob < self.decision_threshold and has_policy_enforcement
        ) or (verdict == "BENIGN" and raw_prob >= self.decision_threshold and has_policy_enforcement)
        energy_score, is_ood = self.calculate_energy_ood(raw_logit if has_policy_enforcement else logit_val)

        ood_warning = "OOD_ANOMALY_DETECTED" if is_ood else None
        confidence = classify_prediction_confidence(prob, self.decision_threshold, is_ood)

        node_saliency: list[float] = []
        edge_attention: list[float] = []
        forensic_dossier: dict[str, Any] = static_dossier
        if explain:
            (
                node_saliency,
                edge_attention,
                ast_token_attention,
                tabular_grad_importance,
                proof_metrics,
            ) = self._compute_xai_signals_ort(
                nf_np=nf_np,
                nt_np=nt_np,
                ei_np=ei_np,
                er_np=er_np,
                tok_np=tok_np,
                tab_np=tab_np,
                raw_recs=raw_recs,
                base_logit=raw_logit,
                base_prob=raw_prob,
                attn_weights=np.asarray(attn_weights_arr),
                edge_alpha=np.asarray(edge_alpha_arr),
                ast_token_attn=np.asarray(ast_token_attn_arr),
                real_edges=real_edges,
                graph_present=graph_present,
                observed_ast=observed_ast_distribution(ingest_data) if self.uses_regime_b else [],
                sem_np=sem_np,
                sem_act_np=sem_act_np,
            )
            forensic_dossier = self.forensic.explain(
                ingest_data,
                cross_modal_attn=np.asarray(attn_weights_arr),
                malware_prob=prob,
                node_saliency=node_saliency,
                edge_attention=edge_attention,
                ast_token_attention=ast_token_attention,
                tabular_grad_importance=tabular_grad_importance,
                xai_proof_metrics=proof_metrics,
                saliency_method="occlusion",
                model_generation=model_gen,
            )
            forensic_dossier["model_version"] = self.model_version
            forensic_dossier["uri_ml_analysis"] = ingest_data["uri_ml_analysis"]

        graph_nodes: list[dict[str, Any]] = []
        for idx, r in enumerate(raw_recs):
            k = r.get("kind", "pdf_object")
            eid = r.get("evidence_id", "")
            is_threat = r.get("is_threat_trigger", False)
            sal_val = node_saliency[idx] if idx < len(node_saliency) else None
            if is_threat or k == "script" and r.get("action_role") != "verified_benign_js":
                color = "#FF3B30"
                shape = "star" if k == "action" else "hexagon"
            elif k == "catalog":
                color = "#0071E3"
                shape = "dot"
            elif k in ("pages", "page"):
                color = "#5856D6"
                shape = "dot"
            elif k == "stream":
                color = "#FF9500"
                shape = "dot"
            else:
                color = "#94A3B8"
                shape = "dot"
            base_sz = 26 if k == "catalog" else 22 if is_threat else 20 if k == "pages" else 16
            sal_rounded = round(float(sal_val), 4) if sal_val is not None else None
            preview_text = r.get("content_preview", "")
            graph_nodes.append(
                {
                    "id": eid,
                    "label": f"{k.capitalize()}\n({eid.split(':')[-1]})",
                    "obj_ref": r.get("obj_ref_str"),
                    "color": color,
                    "shape": shape,
                    "size": base_sz,
                    "kind": k,
                    "invoker": r.get("invoker", "/Root"),
                    "filter": r.get("filter", "Dictionary"),
                    **r.get("byte_measurements", {"size_bytes": None, "entropy": None}),
                    "action_role": r.get("action_role"),
                    "has_stream": bool(r.get("has_stream", False)),
                    "is_threat": bool(is_threat),
                    "is_threat_trigger": bool(is_threat),
                    "offset_hex": r.get("offset_hex"),
                    "hex_dump": r.get("hex_dump", []),
                    "snippet": preview_text,
                    "content_preview": preview_text,
                    "saliency": sal_rounded,
                    "xai_saliency": sal_rounded,
                }
            )

        graph_edges: list[dict[str, Any]] = []
        raw_eds = ingest_data.get("raw_edges", [])
        threat_node_ids = {
            r["evidence_id"]
            for r in raw_recs
            if r.get("is_threat_trigger", False)
            or (r.get("kind") == "script" and r.get("action_role") != "verified_benign_js")
        }
        for e_idx, e in enumerate(raw_eds):
            s = e.get("source", "")
            t = e.get("target", "")
            rel_pair = e.get("relation", ("pdf_object", "pdf_object"))
            rel_label = f"{rel_pair[0]}->{rel_pair[1]}" if isinstance(rel_pair, tuple) and len(rel_pair) == 2 else "ref"
            is_threat_edge = s in threat_node_ids or t in threat_node_ids
            edge_alpha_val = edge_attention[e_idx] if e_idx < len(edge_attention) else None
            graph_edges.append(
                {
                    "from": s,
                    "to": t,
                    "arrows": "to",
                    "relation": rel_label,
                    "is_threat_edge": is_threat_edge,
                    "hgt_attention": round(float(edge_alpha_val), 4) if edge_alpha_val is not None else None,
                    "color": {"color": "#FF3B30" if is_threat_edge else "#CBD5E1"},
                    "width": 3.2 if is_threat_edge else 1.6,
                }
            )

        taxonomy_info = self.taxonomy.classify(
            raw_pdf_bytes=data,
            ingest_data=ingest_data,
            forensic_dossier=forensic_dossier,
            verdict=verdict,
            malware_prob=prob,
            v4_graph_feed=request_v4_feed,
        )
        neural_eval_prob = raw_prob if has_policy_enforcement else prob
        if self.conformal is not None and math.isfinite(neural_eval_prob):
            conformal_res = self.conformal.evaluate(neural_eval_prob, has_observed_threat=False)
            conformal_res["score_source"] = (
                (enforcement.get("score_source") or "policy_override")
                if has_policy_enforcement
                else "neural_calibrated"
            )
            conformal_res["neural_malware_probability"] = round(float(neural_eval_prob), 6)
            conformal_res["policy_override"] = policy_override
            conformal_res["policy_reject_for_cdr"] = bool(conformal_res["reject_for_cdr"] or policy_override)
            forensic_dossier["conformal_analysis"] = conformal_res
        if explain:
            forensic_dossier["threat_taxonomy"] = taxonomy_info

        final_score_source = binary_score_source(ingest_data, raw_prob, prob)
        run_tier2 = self.enable_tier2_triage if tier2_triage is None else bool(tier2_triage)
        if run_tier2:
            conf_state = (forensic_dossier.get("conformal_analysis") or {}).get("conformal_state")
            visual_ocr, tier2_res = run_tier2_cascade_if_enabled(
                triager=self.tier2_triager,
                pdf_bytes=data,
                file_name=file_name,
                pages_count=pages_count,
                file_size_bytes=file_size,
                ingest_data=ingest_data,
                tier1_verdict=verdict,
                raw_prob=raw_prob,
                conformal_state=conf_state,
                password_locked=password_locked,
                threat_intel_hit=bool((ingest_data.get("threat_intel") or {}).get("hit")),
            )
            if visual_ocr is not None:
                forensic_dossier["visual_ocr_analysis"] = visual_ocr
            forensic_dossier["tier2_semantic_triage"] = tier2_res
            if tier2_res.get("promoted_to_malicious") and tier2_res.get("effective_probability") is not None:
                verdict = "MALICIOUS"
                prob = float(tier2_res["effective_probability"])
                final_score_source = "tier2_9router_semantic_triage"
                t2_conf = float(tier2_res.get("triage_confidence") or 0.0)
                confidence = "HIGH" if t2_conf >= 0.88 else "MEDIUM"

        latency_ms = round((time.perf_counter() - start_time) * 1000, 2)

        return ScanResult(
            sha256=sha256,
            file_name=file_name,
            file_size_bytes=file_size,
            verdict=verdict,
            malware_probability=prob,
            raw_model_probability=raw_prob,
            score_source=final_score_source,
            confidence=confidence,
            ood_score=energy_score,
            is_ood=is_ood,
            ood_warning=ood_warning,
            latency_ms=latency_ms,
            forensic_dossier=forensic_dossier,
            graph_nodes=graph_nodes,
            graph_edges=graph_edges,
            pdf_version=pdf_version,
            pages_count=pages_count,
            raw_entropy=raw_entropy,
            ood_threshold=self.ood_threshold,
            decision_threshold=round(self.decision_threshold, 6),
            threat_taxonomy=taxonomy_info,
        )

    def scan_file(
        self,
        file_path: str | Path,
        explain: bool = True,
        *,
        tier2_triage: bool | None = None,
    ) -> ScanResult:
        path = Path(file_path)
        data, _ = self.ingestion.read_bytes(path)
        return self.scan_bytes(data, file_name=path.name, explain=explain, tier2_triage=tier2_triage)

    @staticmethod
    def _excise_pdf_triggers_pikepdf(
        data: bytes,
        target_tokens: set[str],
        excise_all: bool = False,
    ) -> tuple[bytes | None, list[str]]:
        want_open = excise_all or any("open_action" in t or "/OpenAction" in t for t in target_tokens)
        want_aa = excise_all or any(
            t in ("action:aa", "script:action:aa") or ":aa" in t or "/AA" in t for t in target_tokens
        )
        want_names_js = excise_all or any("names_js" in t or "/Names/JavaScript" in t for t in target_tokens)
        want_embedded = excise_all or any(
            "filespec" in t or "embedded" in t or "/EmbeddedFiles" in t for t in target_tokens
        )
        want_xfa = excise_all or any("xfa" in t or "/XFA" in t for t in target_tokens)
        want_annots = excise_all or any("annot" in t or "/Annot" in t for t in target_tokens)
        excised_keys: list[str] = []
        try:
            with pikepdf.open(io.BytesIO(data)) as pdf:
                mutated = False
                root = pdf.Root
                if want_open and "/OpenAction" in root and not is_navigation_destination(root["/OpenAction"]):
                    del root["/OpenAction"]
                    excised_keys.append("/Root/OpenAction")
                    mutated = True
                if want_aa and "/AA" in root:
                    del root["/AA"]
                    excised_keys.append("/Root/AA")
                    mutated = True
                if "/Names" in root and isinstance(root["/Names"], pikepdf.Dictionary):
                    if want_names_js and "/JavaScript" in root["/Names"]:
                        del root["/Names"]["/JavaScript"]
                        excised_keys.append("/Root/Names/JavaScript")
                        mutated = True
                    if want_embedded and "/EmbeddedFiles" in root["/Names"]:
                        del root["/Names"]["/EmbeddedFiles"]
                        excised_keys.append("/Root/Names/EmbeddedFiles")
                        mutated = True
                if want_xfa and "/AcroForm" in root and isinstance(root["/AcroForm"], pikepdf.Dictionary):
                    if "/XFA" in root["/AcroForm"]:
                        del root["/AcroForm"]["/XFA"]
                        excised_keys.append("/Root/AcroForm/XFA")
                        mutated = True
                for p_idx, page in enumerate(pdf.pages):
                    p_obj = page.obj
                    if want_aa and "/AA" in p_obj:
                        del p_obj["/AA"]
                        excised_keys.append(f"/Page[{p_idx}]/AA")
                        mutated = True
                    if want_annots and "/Annots" in p_obj and isinstance(p_obj["/Annots"], pikepdf.Array):
                        for a_idx, annot in enumerate(p_obj["/Annots"]):
                            if isinstance(annot, pikepdf.Dictionary):
                                for ak in ("/A", "/AA"):
                                    if ak not in annot:
                                        continue
                                    if ak == "/A":
                                        action = annot[ak]
                                        if not isinstance(action, pikepdf.Dictionary) or not (
                                            str(action.get("/S", ""))
                                            in (
                                                "/JavaScript",
                                                "/Launch",
                                                "/SubmitForm",
                                                "/ImportData",
                                                "/GoToE",
                                                "/GoToR",
                                                "/URI",
                                            )
                                            or "/JS" in action
                                        ):
                                            continue
                                    if excise_all or any(
                                        token in target_tokens
                                        for token in (
                                            f"action:annot_{p_idx}_{a_idx}",
                                            f"script:action:annot_{p_idx}_{a_idx}",
                                            f"/Annot[{p_idx},{a_idx}]/A",
                                        )
                                    ):
                                        del annot[ak]
                                        excised_keys.append(f"/Page[{p_idx}]/Annots[{a_idx}]{ak}")
                                        mutated = True
                if mutated:
                    out_buf = io.BytesIO()
                    pdf.save(out_buf)
                    return out_buf.getvalue(), excised_keys
        except Exception:
            return None, []
        return None, excised_keys

    def ablate_node(
        self,
        data: bytes,
        target_node_id: str,
        file_name: str = "sample.pdf",
        ablate_mode: str = "auto",
        exclude_node_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        if not self.weights_loaded:
            raise RuntimeError("ONNX model weights unavailable")
        start_time = time.perf_counter()
        ingest_data = self.ingestion.ingest(data)
        if ingest_data.get("prediction_blockers"):
            raise RuntimeError("Ablation unavailable: training feature contract unverified")

        raw_recs = ingest_data.get("raw_records", [])
        if self.is_v4:
            ingest_data["v3_feature_names"] = ingest_data["v4_feature_names"]
            ingest_data["v3_raw_feature_vec"] = ingest_data["v4_raw_feature_vec"]
            ingest_data["v3_tab_features"] = ingest_data["v4_tab_features"]
            ingest_data["v3_scaler_center"] = ingest_data["v4_scaler_center"]
            ingest_data["v3_scaler_scale"] = ingest_data["v4_scaler_scale"]
        nf_np = np.ascontiguousarray(ingest_data["node_features"], dtype=np.float32)
        nt_np = np.ascontiguousarray(ingest_data["node_types"], dtype=np.int64)
        ei_np = np.asarray(ingest_data["edge_index"], dtype=np.int64)
        er_np = np.asarray(ingest_data["edge_rel"], dtype=np.int64)
        b_np = np.ascontiguousarray(ingest_data["batch"], dtype=np.int64)
        tok_np = np.ascontiguousarray(ingest_data["ast_tokens"], dtype=np.int64)
        tab_key = "v4_tab_features" if self.is_v4 else ("v3_tab_features" if self.is_v3 else "tab_features")
        tab_np = np.ascontiguousarray(ingest_data[tab_key], dtype=np.float32)

        graph_present = ingest_data.get("graph_present", True)
        abl_sem_np: np.ndarray | None = None
        abl_sem_act: np.ndarray | None = None
        if self.uses_unified_semantic_v4:
            pw_locked = bool((ingest_data.get("encryption_analysis") or {}).get("password_locked"))
            ingest_data["uri_ml_analysis"] = self.uri_head.score_pdf_uris(
                () if pw_locked else (ingest_data.get("extracted_uris") or ()),
                qr_uris=() if pw_locked else ((ingest_data.get("qr_analysis") or {}).get("decoded_uris") or ()),
            )
            abl_sem_np, abl_sem_act = extract_semantic_evidence_v4_np(ingest_data)
        es_np, ed_np, er_feed, em_np, he_np, _ = self._prepare_single_edges(ei_np, er_np)
        base_logits = self._run_binary(
            ["logits"],
            {
                "node_features": nf_np,
                "node_types": nt_np,
                "edge_src": es_np,
                "edge_dst": ed_np,
                "edge_rel": er_feed,
                "edge_mask": em_np,
                "has_edges": he_np,
                "batch": b_np,
                "tabular_features": tab_np,
            },
            tok_np,
            graph_present,
            sem_np=abl_sem_np,
            sem_act_np=abl_sem_act,
        )[0]
        logit_before = float(np.asarray(base_logits).reshape(-1)[0])
        prob_before = _sigmoid_scalar(logit_before / self.temperature)
        energy_before, _ = self.calculate_energy_ood(logit_before)
        verdict_before = "MALICIOUS" if prob_before >= self.decision_threshold else "BENIGN"

        target_idx = None
        target_rec: dict[str, Any] = {}
        for idx, rec in enumerate(raw_recs[: nf_np.shape[0]]):
            if rec.get("evidence_id") == target_node_id or rec.get("obj_ref_str") == target_node_id:
                target_idx = idx
                target_rec = rec
                break

        if target_idx is None:
            raise ValueError("ablation_target_not_observed")

        ablated_nf = nf_np.copy()
        ablated_tok = tok_np.copy()
        ablated_tab = tab_np.copy()
        masked_indices = {target_idx}

        target_eid = str(target_rec.get("evidence_id", target_node_id))
        target_kind = str(target_rec.get("kind", "pdf_object"))
        is_trigger_node = bool(target_rec.get("is_threat_trigger"))

        extra_ids = [str(x).strip() for x in (exclude_node_ids or []) if str(x).strip()]
        for ex_id in extra_ids:
            for idx, rec in enumerate(raw_recs[: nf_np.shape[0]]):
                if rec.get("evidence_id") == ex_id or rec.get("obj_ref_str") == ex_id:
                    masked_indices.add(idx)

        if is_trigger_node:
            target_tokens: set[str] = {target_eid, str(target_rec.get("invoker", ""))}
            for m_idx in masked_indices:
                if m_idx < len(raw_recs):
                    target_tokens.add(str(raw_recs[m_idx].get("evidence_id", "")))
                    target_tokens.add(str(raw_recs[m_idx].get("invoker", "")))
            for ex_id in extra_ids:
                target_tokens.add(ex_id)

            surgical_bytes, surgical_keys = self._excise_pdf_triggers_pikepdf(data, target_tokens, excise_all=False)
            full_bytes, full_keys = self._excise_pdf_triggers_pikepdf(data, target_tokens, excise_all=True)

            before_eids = [str(r.get("evidence_id")) for r in raw_recs]
            res_surgical = (
                self.scan_bytes(surgical_bytes, file_name=f"surgical_{file_name}", explain=False, tier2_triage=False)
                if surgical_bytes is not None
                else None
            )
            if full_bytes is not None and surgical_keys == full_keys and res_surgical is not None:
                res_full = res_surgical
            elif full_bytes is not None:
                res_full = self.scan_bytes(
                    full_bytes, file_name=f"ablated_{file_name}", explain=False, tier2_triage=False
                )
            else:
                res_full = res_surgical

            if (
                res_surgical is not None
                and res_surgical.malware_probability is not None
                and res_full is not None
                and res_full.malware_probability is not None
            ):
                after_surg_ids = {str(n.get("id")) for n in res_surgical.graph_nodes}
                surg_excised_nodes = [nid for nid in before_eids if nid not in after_surg_ids]
                surg_remaining_threats = [
                    str(n.get("id"))
                    for n in res_surgical.graph_nodes
                    if n.get("is_threat") or n.get("is_threat_trigger") or n.get("kind") in ("script", "filespec")
                ]

                after_full_ids = {str(n.get("id")) for n in res_full.graph_nodes}
                full_excised_nodes = [nid for nid in before_eids if nid not in after_full_ids]
                full_remaining_threats = [
                    str(n.get("id"))
                    for n in res_full.graph_nodes
                    if n.get("is_threat") or n.get("is_threat_trigger") or n.get("kind") in ("script", "filespec")
                ]

                use_surgical = ablate_mode == "surgical"
                chosen_res = res_surgical if use_surgical else res_full
                chosen_keys = surgical_keys if use_surgical else full_keys
                chosen_excised_nodes = surg_excised_nodes if use_surgical else full_excised_nodes
                chosen_remaining_threats = surg_remaining_threats if use_surgical else full_remaining_threats

                if chosen_res.malware_probability is None:
                    raise RuntimeError("Ablation rescoring unavailable")
                prob_after = float(chosen_res.malware_probability)
                verdict_after = chosen_res.verdict
                energy_after = chosen_res.ood_score
                bounded_prob = min(max(prob_after, 1e-7), 1.0 - 1e-7)
                logit_after = math.log(bounded_prob / (1.0 - bounded_prob)) * self.temperature
                prob_delta = round(prob_after - prob_before, 4)
                latency_ms = round((time.perf_counter() - start_time) * 1000.0, 2)
                actual_excised_nodes = len(chosen_excised_nodes)

                surg_prob = float(res_surgical.malware_probability or 0.0)
                full_prob = float(res_full.malware_probability or 0.0)

                return {
                    "file_name": file_name,
                    "target_node_id": target_eid,
                    "obj_ref": target_rec.get("obj_ref_str"),
                    "kind": target_kind,
                    "invoker": target_rec.get("invoker", "/Root"),
                    "is_threat_trigger": is_trigger_node,
                    "ablation_method": "pikepdf_binary_excision",
                    "ablate_mode": "surgical" if use_surgical else "all_triggers",
                    "excised_keys": chosen_keys,
                    "excised_node_ids": chosen_excised_nodes,
                    "remaining_threat_node_ids": chosen_remaining_threats,
                    "excised_node_count": actual_excised_nodes,
                    "masked_node_count": 0,
                    "masked_node_ids": [],
                    "prob_before": round(prob_before, 4),
                    "prob_after": round(prob_after, 4),
                    "prob_delta": prob_delta,
                    "prob_drop_pct": round((prob_before - prob_after) * 100.0, 2),
                    "logit_before": round(logit_before, 4),
                    "logit_after": round(logit_after, 4),
                    "ood_before": energy_before,
                    "ood_after": energy_after,
                    "verdict_before": verdict_before,
                    "verdict_after": verdict_after,
                    "surgical_prob_after": round(surg_prob, 4),
                    "surgical_prob_delta": round(surg_prob - prob_before, 4),
                    "surgical_verdict_after": res_surgical.verdict,
                    "surgical_excised_keys": surgical_keys,
                    "surgical_excised_node_ids": surg_excised_nodes,
                    "surgical_remaining_threat_node_ids": surg_remaining_threats,
                    "full_chain_prob_after": round(full_prob, 4),
                    "full_chain_prob_delta": round(full_prob - prob_before, 4),
                    "full_chain_verdict_after": res_full.verdict,
                    "full_chain_excised_keys": full_keys,
                    "full_chain_excised_node_ids": full_excised_nodes,
                    "latency_ms": latency_ms,
                }

        if is_trigger_node:
            for idx, rec in enumerate(raw_recs[: nf_np.shape[0]]):
                eid = rec.get("evidence_id", "")
                if eid.startswith(f"script:{target_eid}") or (target_kind == "action" and rec.get("kind") == "script"):
                    masked_indices.add(idx)
            ablated_tok = np.zeros_like(tok_np)
            feature_names = ingest_data.get("feature_names", [])
            scaler_mean = ingest_data.get("scaler_mean", [])
            scaler_scale = ingest_data.get("scaler_scale", [])
            trigger_cols = {"JS", "Javascript", "OpenAction", "AA", "Launch", "EmbeddedFiles", "XFA"}
            if self.uses_regime_b:
                feature_names = ingest_data["v3_feature_names"]
                scaler_mean = ingest_data["v3_scaler_center"]
                scaler_scale = ingest_data["v3_scaler_scale"]
                trigger_cols = TRIGGER_FEATURES_V3
            for f_idx, fname in enumerate(feature_names):
                if fname in trigger_cols or fname.startswith("ast_"):
                    if f_idx < ablated_tab.shape[1] and f_idx < len(scaler_mean) and f_idx < len(scaler_scale):
                        sc = scaler_scale[f_idx] if scaler_scale[f_idx] != 0 else 1.0
                        ablated_tab[0, f_idx] = float((0.0 - scaler_mean[f_idx]) / sc)

        for m_idx in masked_indices:
            if m_idx < ablated_nf.shape[0]:
                ablated_nf[m_idx] = 0.0

        if ei_np.ndim == 2 and ei_np.shape[1] > 0:
            keep_mask = np.ones((ei_np.shape[1],), dtype=bool)
            for m_idx in masked_indices:
                keep_mask &= (ei_np[0] != m_idx) & (ei_np[1] != m_idx)
            ablated_ei = ei_np[:, keep_mask]
            ablated_er = er_np[keep_mask]
        else:
            ablated_ei = ei_np
            ablated_er = er_np

        abl_sem_masked = abl_sem_np.copy() if abl_sem_np is not None else None
        if abl_sem_masked is not None:
            total_triggers = sum(1 for r in raw_recs if r.get("is_threat_trigger"))
            if is_trigger_node and (ablate_mode != "surgical" or total_triggers <= 1):
                abl_sem_masked[:, :SEMANTIC_EVIDENCE_ACTIVE_DIM] = 0.0
            elif target_kind == "script":
                abl_sem_masked[:, :9] = 0.0
            elif target_kind == "annotation":
                abl_sem_masked[:, 11:16] = 0.0
            elif target_kind in ("action", "filespec"):
                abl_sem_masked[:, 16:19] = 0.0

        a_es, a_ed, a_er, a_em, a_he, _ = self._prepare_single_edges(ablated_ei, ablated_er)
        abl_logits = self._run_binary(
            ["logits"],
            {
                "node_features": ablated_nf,
                "node_types": nt_np,
                "edge_src": a_es,
                "edge_dst": a_ed,
                "edge_rel": a_er,
                "edge_mask": a_em,
                "has_edges": a_he,
                "batch": b_np,
                "tabular_features": ablated_tab,
            },
            ablated_tok,
            graph_present,
            sem_np=abl_sem_masked,
            sem_act_np=abl_sem_act,
        )[0]
        logit_after = float(np.asarray(abl_logits).reshape(-1)[0])
        prob_after = _sigmoid_scalar(logit_after / self.temperature)
        energy_after, _ = self.calculate_energy_ood(logit_after)
        verdict_after = "MALICIOUS" if prob_after >= self.decision_threshold else "BENIGN"
        prob_delta = round(prob_after - prob_before, 4)
        latency_ms = round((time.perf_counter() - start_time) * 1000.0, 2)

        masked_eids = [
            str(raw_recs[i].get("evidence_id", target_eid)) for i in sorted(masked_indices) if i < len(raw_recs)
        ]
        remaining_threats = [str(r.get("evidence_id")) for r in raw_recs if r.get("is_threat_trigger")]
        return {
            "file_name": file_name,
            "target_node_id": target_eid,
            "obj_ref": target_rec.get("obj_ref_str"),
            "kind": target_kind,
            "invoker": target_rec.get("invoker", "/Root"),
            "is_threat_trigger": is_trigger_node,
            "ablation_method": "graph_tensor_counterfactual_mask",
            "ablate_mode": ablate_mode,
            "excised_keys": [],
            "excised_node_ids": [],
            "masked_node_ids": masked_eids,
            "remaining_threat_node_ids": remaining_threats,
            "excised_node_count": 0,
            "masked_node_count": len(masked_indices),
            "prob_before": round(prob_before, 4),
            "prob_after": round(prob_after, 4),
            "prob_delta": prob_delta,
            "prob_drop_pct": round((prob_before - prob_after) * 100.0, 2),
            "logit_before": round(logit_before, 4),
            "logit_after": round(logit_after, 4),
            "ood_before": energy_before,
            "ood_after": energy_after,
            "verdict_before": verdict_before,
            "verdict_after": verdict_after,
            "surgical_prob_after": round(prob_after, 4),
            "surgical_prob_delta": prob_delta,
            "surgical_verdict_after": verdict_after,
            "surgical_excised_keys": [],
            "surgical_excised_node_ids": [],
            "surgical_remaining_threat_node_ids": remaining_threats,
            "latency_ms": latency_ms,
        }
