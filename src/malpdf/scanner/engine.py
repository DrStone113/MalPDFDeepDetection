from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import io
import math
import os
from pathlib import Path
from threading import RLock
import time
from typing import Any

import numpy as np
import pikepdf
import torch

from malpdf.cdr.engine import is_navigation_destination
from malpdf.models.pdf_transgraph import PDFTransGraph
from malpdf.models.pdf_transgraph_v3 import PDFTransGraphV3, TransGraphV3Config, _segment_softmax, load_v3_weights_npz
from malpdf.models.pdf_transgraph_v4 import PDFTransGraphV4, TransGraphV4Config, load_v4_weights_npz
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
from malpdf.scanner.taxonomy import ThreatTaxonomyClassifier
from malpdf.scanner.threat_intel import ThreatIntelProvider, inspect_threat_intel
from malpdf.scanner.tier2_triage import NineRouterSemanticTriager, run_tier2_cascade_if_enabled
from malpdf.scanner.uri_head import URILexicalHeadScorer

REPO_ROOT = Path(__file__).resolve().parents[3]
CANONICAL_V4_MODEL_PATH = REPO_ROOT / "artifacts/models/pdf_transgraph_v4/pdf_transgraph_v4_regime_b_seed42.npz"
CANONICAL_V3_MODEL_PATH = REPO_ROOT / "artifacts/models/pdf_transgraph_v3/pdf_transgraph_v32b_regime_b_seed42.npz"
CANONICAL_V2_MODEL_PATH = REPO_ROOT / "artifacts/models/pdf_transgraph_v2/pdf_transgraph_v2_23d_best.pt"
FALLBACK_V3_MODEL_PATH = (
    REPO_ROOT
    / "data/processed/pooled_bulk/transgraph_v3"
    / "run_20261122T123421Z_16abd6134688/regime_b/v3_tab_graph_ssl_inv.npz"
)


def _select_default_model_path() -> Path:
    if "MALPDF_MODEL_PATH" in os.environ:
        return Path(os.environ["MALPDF_MODEL_PATH"])
    has_v4_contract = (REPO_ROOT / "configs/transgraph_v4_contract.json").is_file() or (
        REPO_ROOT / "production/configs/transgraph_v4_contract.json"
    ).is_file()
    if CANONICAL_V4_MODEL_PATH.is_file() and has_v4_contract:
        return CANONICAL_V4_MODEL_PATH
    if CANONICAL_V3_MODEL_PATH.is_file():
        return CANONICAL_V3_MODEL_PATH
    return FALLBACK_V3_MODEL_PATH


DEFAULT_MODEL_PATH = _select_default_model_path()
_INITIAL_DEFAULT_MODEL_PATH = DEFAULT_MODEL_PATH
FALLBACK_MODEL_PATH = FALLBACK_V3_MODEL_PATH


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


class MalPDFScannerEngine:
    def __init__(
        self,
        model_path: Path | str | None = None,
        scaler_path: Path | str | None = None,
        device: str = "auto",
        temperature: float | None = None,
        ood_threshold: float = -0.85,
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
        self._model_lock = RLock()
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

        if device == "auto":
            self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        else:
            self.device = torch.device(device)

        resolved_path = None
        dynamic_default = (
            DEFAULT_MODEL_PATH
            if ("MALPDF_MODEL_PATH" not in os.environ and DEFAULT_MODEL_PATH != _INITIAL_DEFAULT_MODEL_PATH)
            else _select_default_model_path()
        )
        if model_path is not None:
            resolved_path = (
                validate_candidate_regular_file(model_path, "candidate_npz_checkpoint")
                if cand_v4_path is not None
                else Path(model_path)
            )
        elif (
            "MALPDF_MODEL_PATH" not in os.environ
            and dynamic_default == FALLBACK_V3_MODEL_PATH
            and not (REPO_ROOT / "configs/transgraph_v3_contract.json").is_file()
            and not (REPO_ROOT / "production/configs/transgraph_v3_contract.json").is_file()
            and CANONICAL_V2_MODEL_PATH.is_file()
        ):
            resolved_path = CANONICAL_V2_MODEL_PATH
        elif "MALPDF_MODEL_PATH" in os.environ or dynamic_default.exists():
            resolved_path = dynamic_default
        elif FALLBACK_MODEL_PATH.exists():
            resolved_path = FALLBACK_MODEL_PATH

        if resolved_path is None or not resolved_path.is_file():
            raise FileNotFoundError(f"Trained model checkpoint unavailable: {resolved_path}")
        is_npz = resolved_path.suffix.lower() == ".npz"
        if cand_v4_path is not None and not is_npz:
            raise ValueError("candidate_v4_contract_requires_npz_checkpoint")
        npz_bytes = resolved_path.read_bytes() if is_npz else b""
        ckpt_sha = hashlib.sha256(npz_bytes).hexdigest() if is_npz else ""
        if is_npz:
            self.model_sha256 = ckpt_sha
        if cand_v4_path is not None:
            self.ingestion = InstantPDFIngestion(
                scaler_path=scaler_path,
                v4_contract_path=cand_v4_path,
                candidate_v4_only=True,
                v4_contract_bytes=raw_cand_contract,
            )
        else:
            self.ingestion = InstantPDFIngestion(scaler_path=scaler_path) if is_npz else None  # type: ignore[assignment]
        v4_sha = (
            self.ingestion.v4_contract.get("weights_npz_sha256") if (is_npz and self.ingestion.v4_contract) else None
        )
        v3_sha = (
            self.ingestion.v3_contract.get("weights_npz_sha256") if (is_npz and self.ingestion.v3_contract) else None
        )
        self.is_v4 = bool(
            is_npz
            and self.ingestion.v4_contract
            and (
                cand_v4_path is not None
                or ckpt_sha == v4_sha
                or (ckpt_sha != v3_sha and "v4" in resolved_path.name.lower())
            )
        )
        self.is_v3 = bool(is_npz and not self.is_v4)
        self.uses_regime_b = self.is_v4 or self.is_v3
        if self.is_v4:
            contract = self.ingestion.v4_contract
            if not contract:
                raise FileNotFoundError("TransGraph v4 inference contract unavailable")
            if ckpt_sha != contract["weights_npz_sha256"]:
                raise ValueError("binary_npz_sha256_mismatch")
            self.model_version = str(contract.get("model_display_name") or "PDF-TransGraph v4")
            config_v4 = TransGraphV4Config(**contract["model_config"])
            self.node_in_dim = config_v4.node_dim
            self.tabular_in_features = config_v4.tab_dim
            self.model: Any = PDFTransGraphV4(config_v4).to(self.device)
            load_v4_weights_npz(self.model, io.BytesIO(npz_bytes), map_location=self.device)
            feature_names = self.ingestion.v4_feature_names
        elif self.is_v3:
            self.model_version = "PDF-TransGraph v3.2b"
            contract = self.ingestion.v3_contract
            if not contract:
                raise FileNotFoundError("TransGraph v3 inference contract unavailable")
            if ckpt_sha != contract["weights_npz_sha256"]:
                raise ValueError("binary_npz_sha256_mismatch")
            config = TransGraphV3Config(**contract["model_config"])
            self.node_in_dim = config.node_dim
            self.tabular_in_features = config.tab_dim
            self.model = PDFTransGraphV3(config).to(self.device)
            load_v3_weights_npz(self.model, io.BytesIO(npz_bytes), map_location=self.device)
            feature_names = self.ingestion.v3_feature_names
        else:
            self.model_version = "PDF-TransGraph v2"
            contract = {}
            state_dict = torch.load(resolved_path, map_location=self.device, weights_only=True)
            self.node_in_dim = int(state_dict["graph_encoder.node_feat_proj.weight"].size(1))
            self.tabular_in_features = int(state_dict["tabular_encoder.input_layer.weight"].size(1))
            self.model = PDFTransGraph(
                node_in_dim=self.node_in_dim,
                num_node_types=9,
                num_relations=8,
                ast_vocab_size=64,
                tabular_in_features=self.tabular_in_features,
                hidden_dim=128,
            ).to(self.device)
            self.model.load_state_dict(state_dict)
            self.ingestion = InstantPDFIngestion(scaler_path=scaler_path, node_in_dim=self.node_in_dim)
            feature_names = self.ingestion.feature_names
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
            )
        else:
            expected_conf_sha = contract.get("conformal_calibration_sha256")
            self.conformal = load_conformal_calibration(
                REPO_ROOT / "production" / "configs",
                REPO_ROOT / "configs",
                weights_sha256=contract.get("weights_npz_sha256"),
                temperature=self.temperature,
                expected_sha256=expected_conf_sha,
            )
            if self.is_v4 and expected_conf_sha and self.conformal is None:
                raise FileNotFoundError("conformal_calibration_v4_unavailable")
        self.model.eval()
        self.uses_unified_semantic_v4 = bool(
            self.is_v4 and getattr(self.model.config, "enable_semantic_modality", False)
        )
        if self.uses_unified_semantic_v4 and int(self.model.config.semantic_dim) != SEMANTIC_EVIDENCE_V4_DIM:
            raise ValueError("semantic_feature_dim_mismatch")
        self.model_path: Path | None = resolved_path
        self.weights_loaded = True
        self.parameter_count: int = int(sum(p.numel() for p in self.model.parameters()))

        if len(feature_names) != self.tabular_in_features:
            raise ValueError("checkpoint_scaler_feature_count_mismatch")
        self.forensic = ForensicAttributionEngine()
        self.uri_head = URILexicalHeadScorer(prefer_onnx=False)
        self.taxonomy = ThreatTaxonomyClassifier(device=self.device, uri_head=self.uri_head)

    def _forward_v4(
        self,
        nf: torch.Tensor,
        nt: torch.Tensor,
        ei: torch.Tensor,
        er: torch.Tensor,
        tab: torch.Tensor,
        graph_present: bool,
        *,
        sem_t: torch.Tensor | None = None,
        sem_act_t: torch.Tensor | None = None,
        return_details: bool = False,
    ) -> dict[str, torch.Tensor]:
        g_tup = single_graph_tuple(nf, nt, ei, er, graph_present)
        feed_np = collate_v4_numpy_feed(tab.detach().cpu().numpy(), [g_tup])
        dev = tab.device
        ir_t = torch.from_numpy(feed_np["action_ir_features"]).to(dev)
        ira_t = torch.from_numpy(feed_np["action_ir_active"].squeeze(-1) > 0.5).to(dev)
        if graph_present and nf.size(0) > 0:
            nx_pad = nf.unsqueeze(0)
        else:
            nx_pad = torch.zeros((1, 1, self.node_in_dim), device=dev, dtype=tab.dtype)
        use_sem = sem_t if self.uses_unified_semantic_v4 else None
        use_act = sem_act_t if self.uses_unified_semantic_v4 else None
        if self.uses_unified_semantic_v4 and use_sem is None:
            use_sem = torch.zeros((tab.size(0), SEMANTIC_EVIDENCE_V4_DIM), device=dev, dtype=tab.dtype)
            use_act = torch.zeros((tab.size(0), 1), device=dev, dtype=tab.dtype)
        return self.model(
            tab,
            ir_t,
            ira_t,
            nx_pad,
            torch.from_numpy(feed_np["node_types"]).to(dev),
            torch.from_numpy(feed_np["deg_features"]).to(dev),
            torch.from_numpy(feed_np["node_pad_mask"] > 0.5).to(dev),
            torch.from_numpy(feed_np["spd"]).to(dev),
            torch.from_numpy(feed_np["direct_rel"]).to(dev),
            torch.from_numpy(feed_np["root_depth"]).to(dev),
            torch.from_numpy(feed_np["sink_dist"]).to(dev),
            torch.from_numpy(feed_np["summary_12"]).to(dev),
            semantic_features=use_sem,
            semantic_active=use_act,
            return_graph_details=return_details,
        )

    def _forward_v3(
        self,
        nf: torch.Tensor,
        nt: torch.Tensor,
        ei: torch.Tensor,
        er: torch.Tensor,
        b: torch.Tensor,
        tab: torch.Tensor,
        graph_present: bool,
    ) -> dict[str, torch.Tensor]:
        if graph_present:
            return self.model(tab, node_x=nf, node_type=nt, edge_index=ei, edge_rel=er, graph_batch=b)
        return self.model(tab)

    def _forward(
        self,
        nf: torch.Tensor,
        nt: torch.Tensor,
        ei: torch.Tensor,
        er: torch.Tensor,
        b: torch.Tensor,
        tok: torch.Tensor,
        tab: torch.Tensor,
        graph_present: bool,
        *,
        sem_t: torch.Tensor | None = None,
        sem_act_t: torch.Tensor | None = None,
    ) -> tuple[torch.Tensor, torch.Tensor]:
        if self.is_v4:
            output = self._forward_v4(nf, nt, ei, er, tab, graph_present, sem_t=sem_t, sem_act_t=sem_act_t)
            return output["logits"], output["weights"]
        if self.is_v3:
            output = self._forward_v3(nf, nt, ei, er, b, tab, graph_present)
            return output["logits"], output["weights"]
        return self.model(nf, nt, ei, er, b, tok, tab)

    def calculate_energy_ood(self, logit: float) -> tuple[float, bool]:
        t = self.temperature
        scaled = logit / (2.0 * t)
        if abs(scaled) > 40.0:
            energy = -abs(scaled) * t
        else:
            energy = -t * math.log(math.exp(-scaled) + math.exp(scaled))

        is_ood = energy >= self.ood_threshold
        return round(energy, 4), is_ood

    def _batched_probs(
        self,
        variants: list[tuple[torch.Tensor, torch.Tensor, torch.Tensor]],
        nt: torch.Tensor,
        ei: torch.Tensor,
        er: torch.Tensor,
        graph_present: bool,
        *,
        sem_variants: list[tuple[torch.Tensor, torch.Tensor]] | None = None,
    ) -> list[float]:
        if self.is_v4:
            tab_cat = torch.cat([v[2] for v in variants], dim=0)
            graphs_b = [single_graph_tuple(v[0], nt, ei, er, graph_present) for v in variants]
            feed_np = collate_v4_numpy_feed(tab_cat.detach().cpu().numpy(), graphs_b)
            dev = tab_cat.device
            sem_cat = (
                torch.cat([sv[0] for sv in sem_variants], dim=0)
                if (self.uses_unified_semantic_v4 and sem_variants is not None)
                else None
            )
            act_cat = (
                torch.cat([sv[1] for sv in sem_variants], dim=0)
                if (self.uses_unified_semantic_v4 and sem_variants is not None)
                else None
            )
            with self._model_lock:
                out = self.model(
                    tab_cat,
                    torch.from_numpy(feed_np["action_ir_features"]).to(dev),
                    torch.from_numpy(feed_np["action_ir_active"].squeeze(-1) > 0.5).to(dev),
                    torch.from_numpy(feed_np["node_features"]).to(dev),
                    torch.from_numpy(feed_np["node_types"]).to(dev),
                    torch.from_numpy(feed_np["deg_features"]).to(dev),
                    torch.from_numpy(feed_np["node_pad_mask"] > 0.5).to(dev),
                    torch.from_numpy(feed_np["spd"]).to(dev),
                    torch.from_numpy(feed_np["direct_rel"]).to(dev),
                    torch.from_numpy(feed_np["root_depth"]).to(dev),
                    torch.from_numpy(feed_np["sink_dist"]).to(dev),
                    torch.from_numpy(feed_np["summary_12"]).to(dev),
                    semantic_features=sem_cat,
                    semantic_active=act_cat,
                )
            return torch.sigmoid(out["logits"] / self.temperature).reshape(-1).cpu().tolist()
        n_nodes = variants[0][0].size(0)
        nf_cat = torch.cat([v[0] for v in variants], dim=0)
        nt_cat = nt.repeat(len(variants))
        if ei.numel() > 0:
            ei_cat = torch.cat([ei + i * n_nodes for i in range(len(variants))], dim=1)
            er_cat = er.repeat(len(variants))
        else:
            ei_cat = ei
            er_cat = er
        b_cat = torch.arange(len(variants), device=nf_cat.device).repeat_interleave(n_nodes)
        tok_cat = torch.cat([v[1] for v in variants], dim=0)
        tab_cat = torch.cat([v[2] for v in variants], dim=0)
        with self._model_lock:
            logits, _ = self._forward(nf_cat, nt_cat, ei_cat, er_cat, b_cat, tok_cat, tab_cat, graph_present)
        return torch.sigmoid(logits / self.temperature).reshape(-1).cpu().tolist()

    def _compute_xai_signals(
        self,
        nf: torch.Tensor,
        nt: torch.Tensor,
        ei: torch.Tensor,
        er: torch.Tensor,
        b: torch.Tensor,
        tok: torch.Tensor,
        tab: torch.Tensor,
        base_prob: float,
        attn_weights: torch.Tensor,
        graph_present: bool,
        observed_ast: list[float],
        *,
        sem_t: torch.Tensor | None = None,
        sem_act_t: torch.Tensor | None = None,
    ) -> tuple[list[float], list[float], list[float], list[float], dict[str, float]]:
        nf_grad = nf.clone().detach().requires_grad_(True)
        tab_grad = tab.clone().detach().requires_grad_(True)

        self.model.zero_grad(set_to_none=True)
        forward_edge_attn = []
        v4_pair_attn: torch.Tensor | None = None
        if self.is_v4:
            result = self._forward_v4(
                nf_grad,
                nt,
                ei,
                er,
                tab_grad,
                graph_present,
                sem_t=sem_t,
                sem_act_t=sem_act_t,
                return_details=True,
            )
            h_tab, h_graph, h_seq = (result[key] for key in ("tab_emb", "graph_emb", "ir_emb"))
            fused_attn, logits_g = result["weights"], result["logits"]
            v4_pair_attn = result.get("pair_attn")
        elif self.is_v3:
            layer = self.model.graph_encoder.layers[-1]
            hook = layer.attn_proj.register_forward_hook(
                lambda _module, _inputs, output: forward_edge_attn.append(output.detach().squeeze(-1))
            )
            try:
                result = self._forward_v3(nf_grad, nt, ei, er, b, tab_grad, graph_present)
            finally:
                hook.remove()
            h_tab, h_graph, h_seq = (result[key] for key in ("tab_emb", "graph_emb", "ast_emb"))
            fused_attn, logits_g = result["weights"], result["logits"]
        else:
            h_graph = self.model.graph_encoder(nf_grad, nt, ei, er, b)
            h_seq = self.model.ast_encoder(tok)
            h_tab = self.model.tabular_encoder(tab_grad)
            z_final, fused_attn = self.model.fusion(h_graph, h_seq, h_tab)
            logits_g = self.model.classifier(z_final).squeeze(-1)
        for embedding in (h_graph, h_seq, h_tab):
            if embedding.requires_grad:
                embedding.retain_grad()
        score = logits_g.sum()
        score.backward()

        node_saliency: list[float] = []
        if nf_grad.grad is not None:
            grad_norm = (nf_grad.grad.detach() * nf.detach()).norm(p=2, dim=-1)
            grad_sum = float(grad_norm.sum().item())
            if grad_sum > 1e-9:
                node_saliency = [round(float(v / grad_sum), 4) for v in grad_norm.cpu().tolist()]
            else:
                node_saliency = [0.0 for _ in range(nf.size(0))]

        tabular_grad_importance: list[float] = []
        if tab_grad.grad is not None:
            t_attr = (tab_grad.grad.detach() * tab.detach()).squeeze(0)
            tabular_grad_importance = [round(float(x), 5) for x in t_attr.cpu().tolist()]

        edge_attention: list[float] = []
        ast_token_attention = observed_ast
        if self.is_v4:
            if graph_present and v4_pair_attn is not None and ei.numel() > 0:
                alpha_e = v4_pair_attn[0, ei[1], ei[0]].detach()
                edge_attention = [round(float(x), 4) for x in alpha_e.cpu().tolist()]
        elif self.is_v3:
            if forward_edge_attn:
                dst = torch.cat((ei[1], ei[0]))
                alpha = _segment_softmax(forward_edge_attn[0], dst, nf.size(0))[: ei.size(1)]
                edge_attention = [round(float(x), 4) for x in alpha.cpu().tolist()]
        else:
            alpha_t = getattr(self.model.graph_encoder.layer2, "last_edge_alpha", None)
            if isinstance(alpha_t, torch.Tensor) and alpha_t.numel() > 0:
                edge_attention = [round(float(x), 4) for x in alpha_t.mean(dim=-1).cpu().tolist()]
            tok_attn = getattr(self.model.ast_encoder, "last_token_attn", None)
            if isinstance(tok_attn, torch.Tensor) and tok_attn.numel() > 0:
                ast_token_attention = [round(float(x), 4) for x in tok_attn.reshape(-1).cpu().tolist()]

        with torch.no_grad():
            kept_nf = nf.clone()
            if len(node_saliency) > 2:
                mean_sal = float(np.mean(node_saliency))
                for idx_n, s_val in enumerate(node_saliency):
                    if s_val < mean_sal * 0.5:
                        kept_nf[idx_n] = 0.0
            kept_tab = tab.clone()
            if len(tabular_grad_importance) > 4:
                abs_tab = [abs(x) for x in tabular_grad_importance]
                med_tab = float(np.median(abs_tab))
                for idx_t, t_val in enumerate(abs_tab):
                    if t_val < med_tab * 0.5:
                        kept_tab[0, idx_t] = 0.0

            masked_nf = nf.clone()
            if len(node_saliency) > 1:
                top_n_indices = np.argsort(node_saliency)[-max(1, len(node_saliency) // 4) :]
                for idx_n in top_n_indices:
                    masked_nf[int(idx_n)] = 0.0
            masked_tok = torch.zeros_like(tok)
            masked_tab = tab.clone()
            if tabular_grad_importance:
                top_t_indices = np.argsort([abs(x) for x in tabular_grad_importance])[-4:]
                for idx_t in top_t_indices:
                    masked_tab[0, int(idx_t)] = 0.0

            gen = torch.Generator(device=nf.device)
            gen.manual_seed(42)
            variants: list[tuple[torch.Tensor, torch.Tensor, torch.Tensor]] = [
                (kept_nf, tok, kept_tab),
                (masked_nf, masked_tok, masked_tab),
            ]
            noise_norms: list[float] = []
            for _ in range(3):
                noise_nf = torch.randn(nf.shape, generator=gen, device=nf.device, dtype=nf.dtype) * 0.05
                noise_tab = torch.randn(tab.shape, generator=gen, device=tab.device, dtype=tab.dtype) * 0.05
                variants.append((nf + noise_nf, tok, tab + noise_tab))
                noise_norms.append(
                    math.sqrt(float(noise_nf.norm(p=2).item()) ** 2 + float(noise_tab.norm(p=2).item()) ** 2)
                )

            sem_variants: list[tuple[torch.Tensor, torch.Tensor]] | None = None
            if self.uses_unified_semantic_v4 and sem_t is not None and sem_act_t is not None:
                sem_variants = [
                    (sem_t, sem_act_t),
                    (torch.zeros_like(sem_t), torch.zeros_like(sem_act_t)),
                    (sem_t, sem_act_t),
                    (sem_t, sem_act_t),
                    (sem_t, sem_act_t),
                ]
            batch_probs = self._batched_probs(variants, nt, ei, er, graph_present, sem_variants=sem_variants)
            suff_prob = batch_probs[0]
            occ_prob = batch_probs[1]
            fidelity_score = max(0.0, 1.0 - abs(base_prob - suff_prob))
            comprehensiveness_drop = abs(base_prob - occ_prob)
            lip_ratios = [
                abs(base_prob - p_val) / max(n_val, 1e-6) for p_val, n_val in zip(batch_probs[2:], noise_norms)
            ]
            lipschitz_val = float(sum(lip_ratios) / max(len(lip_ratios), 1))

        all_abs_attr = [abs(x) for x in tabular_grad_importance] + node_saliency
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
        active_attn = fused_attn if fused_attn is not None else attn_weights
        if active_attn is not None and active_attn.numel() >= 2:
            w_flat = active_attn.squeeze().detach().cpu().tolist()
            if len(w_flat) == 3:
                tw, gw, aw = map(float, w_flat)
            elif len(w_flat) == 2:
                gw, aw = map(float, w_flat)

        g_latent = (
            float((h_graph.grad.detach() * h_graph.detach()).norm(p=2).item()) if h_graph.grad is not None else 0.0
        )
        a_latent = float((h_seq.grad.detach() * h_seq.detach()).norm(p=2).item()) if h_seq.grad is not None else 0.0
        t_latent = float((h_tab.grad.detach() * h_tab.detach()).norm(p=2).item()) if h_tab.grad is not None else 0.0
        weighted_g = g_latent * (0.5 + gw)
        weighted_a = a_latent * (0.5 + aw)
        weighted_t = t_latent * (0.5 + tw) if self.uses_regime_b else t_latent
        total_latent = weighted_g + weighted_a + weighted_t
        if total_latent > 1e-9:
            graph_branch_pct = round((weighted_g / total_latent) * 100.0, 1)
            ast_branch_pct = round((weighted_a / total_latent) * 100.0, 1)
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
        return node_saliency, edge_attention, ast_token_attention, tabular_grad_importance, proof_metrics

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
            raise RuntimeError("Trained model weights unavailable")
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
        nf = ingest_data["node_features"].to(self.device)
        nt = ingest_data["node_types"].to(self.device)
        ei = ingest_data["edge_index"].to(self.device)
        er = ingest_data["edge_rel"].to(self.device)
        b = ingest_data["batch"].to(self.device)
        tok = ingest_data["ast_tokens"].to(self.device)
        tab_key = "v4_tab_features" if self.is_v4 else ("v3_tab_features" if self.is_v3 else "tab_features")
        tab = ingest_data[tab_key].to(self.device)
        graph_present = ingest_data.get("graph_present", True)
        password_locked = bool(ingest_data.get("encryption_analysis", {}).get("password_locked"))
        uri_ml_analysis = self.uri_head.score_pdf_uris(
            () if password_locked else (ingest_data.get("extracted_uris") or ()),
            qr_uris=() if password_locked else ((ingest_data.get("qr_analysis") or {}).get("decoded_uris") or ()),
        )
        ingest_data["uri_ml_analysis"] = uri_ml_analysis
        static_dossier["uri_ml_analysis"] = uri_ml_analysis
        sem_t: torch.Tensor | None = None
        sem_act_t: torch.Tensor | None = None
        if self.uses_unified_semantic_v4:
            sem_np, sem_act_np = extract_semantic_evidence_v4_np(ingest_data)
            sem_t = torch.from_numpy(sem_np).to(self.device)
            sem_act_t = torch.from_numpy(sem_act_np).to(self.device)
            ingest_data["benign_structural_consistency"] = compute_benign_structural_consistency(ingest_data)
            static_summary = {
                "reasons": summarize_observed_static_indicators(ingest_data),
                "overrode_neural_verdict": False,
            }
            ingest_data["static_evidence_summary"] = static_summary
            static_dossier["static_evidence_summary"] = static_summary

        def counterfactual(nodes: list[int], columns: list[int], baselines: list[float]) -> float:
            kept_nodes, kept_edges, edge_index = semantic_graph_selection(len(nf), ei.cpu().numpy(), nodes)
            node_mask = torch.as_tensor(kept_nodes, device=self.device)
            edge_mask = torch.as_tensor(kept_edges, device=self.device)
            cf_tab = tab.clone()
            cf_tab[:, columns] = tab.new_tensor(baselines)
            if getattr(self._forward, "__func__", None) is MalPDFScannerEngine._forward:
                return self._forward(
                    nf[node_mask],
                    nt[node_mask],
                    torch.as_tensor(edge_index, device=self.device),
                    er[edge_mask],
                    b[node_mask],
                    torch.zeros_like(tok) if columns else tok,
                    cf_tab,
                    graph_present,
                    sem_t=sem_t,
                    sem_act_t=sem_act_t,
                )[0].item()
            return self._forward(
                nf[node_mask],
                nt[node_mask],
                torch.as_tensor(edge_index, device=self.device),
                er[edge_mask],
                b[node_mask],
                torch.zeros_like(tok) if columns else tok,
                cf_tab,
                graph_present,
            )[0].item()

        request_v4_feed = (
            collate_v4_numpy_feed(tab.detach().cpu().numpy(), [single_graph_tuple(nf, nt, ei, er, graph_present)])
            if self.is_v4
            else None
        )
        with self._model_lock, torch.no_grad():
            if getattr(self._forward, "__func__", None) is MalPDFScannerEngine._forward:
                logits, attn_weights = self._forward(
                    nf, nt, ei, er, b, tok, tab, graph_present, sem_t=sem_t, sem_act_t=sem_act_t
                )
            else:
                logits, attn_weights = self._forward(nf, nt, ei, er, b, tok, tab, graph_present)
            raw_logit = float(logits.item())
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
            # The encoders record attention on the shared model during a forward pass.
            with self._model_lock:
                (
                    node_saliency,
                    edge_attention,
                    ast_token_attention,
                    tabular_grad_importance,
                    proof_metrics,
                ) = self._compute_xai_signals(
                    nf=nf,
                    nt=nt,
                    ei=ei,
                    er=er,
                    b=b,
                    tok=tok,
                    tab=tab,
                    base_prob=raw_prob,
                    attn_weights=attn_weights,
                    graph_present=graph_present,
                    observed_ast=observed_ast_distribution(ingest_data) if self.uses_regime_b else [],
                    sem_t=sem_t,
                    sem_act_t=sem_act_t,
                )
            forensic_dossier = self.forensic.explain(
                ingest_data,
                cross_modal_attn=attn_weights,
                malware_prob=prob,
                node_saliency=node_saliency,
                edge_attention=edge_attention,
                ast_token_attention=ast_token_attention,
                tabular_grad_importance=tabular_grad_importance,
                xai_proof_metrics=proof_metrics,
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
            edge_alpha = edge_attention[e_idx] if e_idx < len(edge_attention) else None
            graph_edges.append(
                {
                    "from": s,
                    "to": t,
                    "arrows": "to",
                    "relation": rel_label,
                    "is_threat_edge": is_threat_edge,
                    "hgt_attention": round(float(edge_alpha), 4) if edge_alpha is not None else None,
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
            raise RuntimeError("Trained model weights unavailable")
        start_time = time.perf_counter()
        ingest_data = self.ingestion.ingest(data)
        if ingest_data.get("prediction_blockers"):
            raise RuntimeError("Ablation unavailable: training feature contract unverified")
        if self.is_v4:
            ingest_data["v3_feature_names"] = ingest_data["v4_feature_names"]
            ingest_data["v3_raw_feature_vec"] = ingest_data["v4_raw_feature_vec"]
            ingest_data["v3_tab_features"] = ingest_data["v4_tab_features"]
            ingest_data["v3_scaler_center"] = ingest_data["v4_scaler_center"]
            ingest_data["v3_scaler_scale"] = ingest_data["v4_scaler_scale"]
        raw_recs = ingest_data.get("raw_records", [])
        nf = ingest_data["node_features"].to(self.device)
        nt = ingest_data["node_types"].to(self.device)
        ei = ingest_data["edge_index"].to(self.device)
        er = ingest_data["edge_rel"].to(self.device)
        b = ingest_data["batch"].to(self.device)
        tok = ingest_data["ast_tokens"].to(self.device)
        tab_key = "v4_tab_features" if self.is_v4 else ("v3_tab_features" if self.is_v3 else "tab_features")
        tab = ingest_data[tab_key].to(self.device)
        graph_present = ingest_data.get("graph_present", True)
        abl_sem_base: torch.Tensor | None = None
        abl_sem_act: torch.Tensor | None = None
        if self.uses_unified_semantic_v4:
            pw_locked = bool((ingest_data.get("encryption_analysis") or {}).get("password_locked"))
            ingest_data["uri_ml_analysis"] = self.uri_head.score_pdf_uris(
                () if pw_locked else (ingest_data.get("extracted_uris") or ()),
                qr_uris=() if pw_locked else ((ingest_data.get("qr_analysis") or {}).get("decoded_uris") or ()),
            )
            s_np, sa_np = extract_semantic_evidence_v4_np(ingest_data)
            abl_sem_base = torch.from_numpy(s_np).to(self.device)
            abl_sem_act = torch.from_numpy(sa_np).to(self.device)

        with torch.no_grad():
            with self._model_lock:
                base_logits, _ = self._forward(
                    nf, nt, ei, er, b, tok, tab, graph_present, sem_t=abl_sem_base, sem_act_t=abl_sem_act
                )
            prob_before = float(torch.sigmoid(base_logits / self.temperature).item())
            logit_before = float(base_logits.item())

        energy_before, _ = self.calculate_energy_ood(logit_before)
        verdict_before = "MALICIOUS" if prob_before >= self.decision_threshold else "BENIGN"

        target_idx = None
        target_rec: dict[str, Any] = {}
        for idx, rec in enumerate(raw_recs[: nf.size(0)]):
            if rec.get("evidence_id") == target_node_id or rec.get("obj_ref_str") == target_node_id:
                target_idx = idx
                target_rec = rec
                break

        if target_idx is None:
            raise ValueError("ablation_target_not_observed")

        ablated_nf = nf.clone()
        ablated_tok = tok.clone()
        ablated_tab = tab.clone()
        masked_indices = {target_idx}

        target_eid = str(target_rec.get("evidence_id", target_node_id))
        target_kind = str(target_rec.get("kind", "pdf_object"))
        is_trigger_node = bool(target_rec.get("is_threat_trigger"))

        extra_ids = [str(x).strip() for x in (exclude_node_ids or []) if str(x).strip()]
        for ex_id in extra_ids:
            for idx, rec in enumerate(raw_recs[: nf.size(0)]):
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
            for idx, rec in enumerate(raw_recs[: nf.size(0)]):
                eid = rec.get("evidence_id", "")
                if eid.startswith(f"script:{target_eid}") or (target_kind == "action" and rec.get("kind") == "script"):
                    masked_indices.add(idx)
            ablated_tok = torch.zeros_like(tok)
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
                    if f_idx < ablated_tab.size(1) and f_idx < len(scaler_mean) and f_idx < len(scaler_scale):
                        sc = scaler_scale[f_idx] if scaler_scale[f_idx] != 0 else 1.0
                        ablated_tab[0, f_idx] = float((0.0 - scaler_mean[f_idx]) / sc)

        for m_idx in masked_indices:
            if m_idx < ablated_nf.size(0):
                ablated_nf[m_idx] = 0.0

        if ei.numel() > 0:
            keep_mask = torch.ones(ei.size(1), dtype=torch.bool, device=self.device)
            for m_idx in masked_indices:
                keep_mask &= (ei[0] != m_idx) & (ei[1] != m_idx)
            ablated_ei = ei[:, keep_mask]
            ablated_er = er[keep_mask]
        else:
            ablated_ei = ei
            ablated_er = er

        abl_sem_masked = abl_sem_base.clone() if abl_sem_base is not None else None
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

        with torch.no_grad():
            with self._model_lock:
                abl_logits, _ = self._forward(
                    ablated_nf,
                    nt,
                    ablated_ei,
                    ablated_er,
                    b,
                    ablated_tok,
                    ablated_tab,
                    graph_present,
                    sem_t=abl_sem_masked,
                    sem_act_t=abl_sem_act,
                )
            prob_after = float(torch.sigmoid(abl_logits / self.temperature).item())
            logit_after = float(abl_logits.item())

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
