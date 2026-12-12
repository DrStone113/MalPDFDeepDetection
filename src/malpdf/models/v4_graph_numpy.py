"""Torch-free pure-NumPy DAG structural encodings, 24D ActionSubgraphIR, and ONNX batch collation for v4."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import math
from typing import Any
from urllib.parse import unquote, urlsplit

import numpy as np

MULTILABEL_V4_CONTRACT_VERSION = "pdf-multilabel-v4-regime-b"
EXPECTED_MULTILABEL_HEAD_IDS_V4: tuple[str, ...] = (
    "js_script_exec",
    "auto_open_trigger",
    "obfuscated_payload",
    "buffer_loop_staging",
    "active_form_or_exploit",
    "embedded_dropper_or_launch",
    "suspicious_uri_redirect",
    "structural_parser_evasion",
)
EXPECTED_REGIME_B_NAMES_V4: tuple[str, ...] = (
    "lexical_AA",
    "lexical_EmbeddedFile",
    "lexical_Encrypt",
    "lexical_JBIG2Decode",
    "lexical_JS",
    "lexical_JavaScript",
    "lexical_Launch",
    "lexical_ObjStm",
    "lexical_OpenAction",
    "lexical_Resources",
    "lexical_RichMedia",
    "lexical_Root",
    "lexical_URI",
    "lexical_XFA",
    "lexical_endobj",
    "lexical_endstream",
    "lexical_obj",
    "lexical_page_command",
    "lexical_stream",
    "lexical_trailer",
    "lexical_xref",
    "lexical_startxref",
    "raw_size_bytes",
    "raw_entropy",
    "raw_header_offset",
    "js_per_obj",
    "stream_per_obj",
    "obj_endobj_diff",
    "stream_endstream_diff",
)
EXPECTED_MULTILABEL_V4_ONNX_INPUTS: tuple[str, ...] = (
    "tabular_features",
    "action_ir_features",
    "action_ir_active",
    "node_features",
    "node_types",
    "deg_features",
    "node_pad_mask",
    "spd",
    "direct_rel",
    "root_depth",
    "sink_dist",
    "summary_12",
    "aux_telemetry_features",
)
EXPECTED_MULTILABEL_V4_ONNX_OUTPUTS: tuple[str, ...] = ("label_logits", "mal_logit")
EXPECTED_UNIFIED_V4_ONNX_INPUTS: tuple[str, ...] = (
    "tabular_features",
    "action_ir_features",
    "action_ir_active",
    "node_features",
    "node_types",
    "deg_features",
    "node_pad_mask",
    "spd",
    "direct_rel",
    "root_depth",
    "sink_dist",
    "summary_12",
    "semantic_features",
    "semantic_active",
)

NUM_NODE_TYPES = 9
NUM_BASE_RELATIONS = 8
GRAPH_SUMMARY_DIM = 12
MAX_SPD_HOPS = 8
SPD_UNREACHABLE = MAX_SPD_HOPS + 1
ACTION_IR_DIM = 24
AUX_TELEMETRY_V4_DIM = 16
SEMANTIC_EVIDENCE_V4_DIM = 28
SEMANTIC_EVIDENCE_ACTIVE_DIM = 22

SEMANTIC_EVIDENCE_V4_NAMES: tuple[str, ...] = (
    "js_has_scripts",
    "js_verified_benign",
    "js_log1p_ast_nodes",
    "js_log1p_ast_depth",
    "js_log1p_ast_loops",
    "js_log1p_computed_members",
    "js_call_ratio",
    "js_log1p_mal_indicators",
    "js_has_flow_or_launch_url",
    "xfa_verified_passive",
    "xfa_active_or_anomaly",
    "uri_gated_ml_prob",
    "uri_or_eligible_prob",
    "uri_interactive_suspicious_flag",
    "uri_severe_corroboration_flag",
    "qr_suspicious_flag",
    "active_launch_flag",
    "active_gotor_or_unc_flag",
    "active_attach_or_3d_flag",
    "polyglot_or_diff_flag",
    "hex_escape_or_codec_flag",
    "critical_sig_or_benign_nav",
    "doc_log1p_pages",
    "uri_log1p_total_count",
    "uri_auth_institution_ratio",
    "uri_prose_only_ratio",
    "benign_structural_consistency",
    "js_observed",
)

_AUTH_INSTITUTION_EXACT_HOSTS: frozenset[str] = frozenset(
    {
        "ietf.org",
        "rfc-editor.org",
        "iana.org",
        "arxiv.org",
        "doi.org",
        "dx.doi.org",
        "nist.gov",
        "nasa.gov",
        "federalregister.gov",
        "govinfo.gov",
        "regulations.gov",
        "w3.org",
        "iso.org",
        "ieee.org",
        "acm.org",
    }
)
_AUTH_INSTITUTION_SUFFIXES: tuple[str, ...] = (
    ".gov",
    ".mil",
    ".edu",
    ".gov.uk",
    ".europa.eu",
    ".ietf.org",
    ".rfc-editor.org",
    ".arxiv.org",
    ".doi.org",
    ".nist.gov",
    ".nasa.gov",
    ".federalregister.gov",
    ".govinfo.gov",
    ".regulations.gov",
)

AUX_TELEMETRY_V4_NAMES: tuple[str, ...] = (
    "log1p_lexical_acroform",
    "log1p_escaped_name_candidates",
    "ast_observed",
    "log1p_ast_node_count",
    "log1p_ast_max_depth",
    "log1p_ast_loops",
    "log1p_ast_computed_members",
    "ast_call_ratio",
    "ast_has_loop",
    "js_has_deobf_call",
    "js_has_exploit_api",
    "js_has_launch_or_export",
    "has_action_launch_or_gotor",
    "has_action_submit_or_uri",
    "has_embedded_payload",
    "has_parser_or_stream_anomaly",
)

CANONICAL_NODE_TYPES: dict[str, int] = {
    "catalog": 0,
    "pages": 1,
    "page": 2,
    "action": 3,
    "annotation": 4,
    "script": 5,
    "stream": 6,
    "filespec": 7,
    "pdf_object": 8,
}
SINK_NODE_TYPES: tuple[int, int, int] = (3, 5, 7)


def compute_dag_structural_encodings(
    num_nodes: int,
    node_types: np.ndarray,
    edge_src: np.ndarray,
    edge_dst: np.ndarray,
    edge_rel: np.ndarray,
    *,
    max_hops: int = MAX_SPD_HOPS,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """Compute bounded all-pairs shortest path, direct edge relation, root depth, and sink distance."""
    unreachable = max_hops + 1
    if num_nodes <= 0:
        return (
            np.zeros((0, 0), dtype=np.int64),
            np.zeros((0, 0), dtype=np.int64),
            np.zeros((0,), dtype=np.int64),
            np.zeros((0,), dtype=np.int64),
        )

    spd = np.full((num_nodes, num_nodes), unreachable, dtype=np.int64)
    np.fill_diagonal(spd, 0)
    direct_rel = np.zeros((num_nodes, num_nodes), dtype=np.int64)

    es = np.asarray(edge_src, dtype=np.int64)
    ed = np.asarray(edge_dst, dtype=np.int64)
    er = np.asarray(edge_rel, dtype=np.int64)
    valid = (es >= 0) & (es < num_nodes) & (ed >= 0) & (ed < num_nodes)
    es, ed, er = es[valid], ed[valid], er[valid]

    if len(es) > 0:
        non_self = es != ed
        ns_s, ns_d, ns_r = es[non_self], ed[non_self], (er[non_self] % NUM_BASE_RELATIONS) + 1
        # Preserve first-seen direct relation per (s, d) pair by assigning reversed order
        direct_rel[ns_s[::-1], ns_d[::-1]] = ns_r[::-1]
        adj_f = np.zeros((num_nodes, num_nodes), dtype=np.float32)
        adj_f[ns_s, ns_d] = 1.0
        spd[ns_s, ns_d] = 1
        reach = adj_f.copy()
        for hop in range(2, max_hops + 1):
            reach = (reach @ adj_f > 0.5).astype(np.float32)
            newly_reached = (reach > 0.5) & (spd == unreachable)
            if not newly_reached.any():
                break
            spd[newly_reached] = hop

    catalog_nodes = np.flatnonzero(node_types == 0)
    roots = catalog_nodes if len(catalog_nodes) > 0 else np.array([0], dtype=np.int64)
    roots = roots[(roots >= 0) & (roots < num_nodes)]
    root_depth = spd[roots].min(axis=0) if len(roots) > 0 else np.full((num_nodes,), unreachable, dtype=np.int64)

    has_exec_trigger = bool(((node_types == 3) | (node_types == 5)).any())
    sink_mask_enc = (
        ((node_types == 3) | (node_types == 5) | (node_types == 7))
        if has_exec_trigger
        else ((node_types == 3) | (node_types == 5))
    )
    sink_nodes = np.flatnonzero(sink_mask_enc)
    sink_dist = (
        spd[:, sink_nodes].min(axis=1) if len(sink_nodes) > 0 else np.full((num_nodes,), unreachable, dtype=np.int64)
    )

    return spd, direct_rel, root_depth, sink_dist


def extract_single_graph_action_ir_np(
    node_x: np.ndarray | None,
    node_type: np.ndarray | None,
    edge_src: np.ndarray | None,
    edge_dst: np.ndarray | None,
    edge_rel: np.ndarray | None,
    spd: np.ndarray | None = None,
    root_depth: np.ndarray | None = None,
    sink_dist: np.ndarray | None = None,
) -> tuple[np.ndarray, bool]:
    """Compute pure 24D graph-topological ActionSubgraphIR with zero tabular lexical overlap."""
    ir = np.zeros((ACTION_IR_DIM,), dtype=np.float32)
    ir[12] = 1.0
    ir[13] = 1.0
    if node_x is None or node_type is None or len(node_type) == 0:
        return ir, False

    nx = np.asarray(node_x, dtype=np.float32)
    nt = np.asarray(node_type, dtype=np.int64)
    n = int(len(nt))
    es = np.asarray(edge_src if edge_src is not None else (), dtype=np.int64)
    ed = np.asarray(edge_dst if edge_dst is not None else (), dtype=np.int64)
    er = np.asarray(edge_rel if edge_rel is not None else (), dtype=np.int64)
    valid_e = (es >= 0) & (es < n) & (ed >= 0) & (ed < n)
    es, ed, er = es[valid_e], ed[valid_e], er[valid_e]

    if spd is None or root_depth is None or sink_dist is None:
        spd, _, root_depth, sink_dist = compute_dag_structural_encodings(n, nt, es, ed, er)

    n_action = float((nt == 3).sum())
    n_annot = float((nt == 4).sum())
    n_script = float((nt == 5).sum())
    has_exec_trigger = (n_action > 0.0) or (n_script > 0.0)
    sink_mask = ((nt == 3) | (nt == 5) | (nt == 7)) if has_exec_trigger else ((nt == 3) | (nt == 5))
    annot_mask = nt == 4
    in_cone = sink_dist < SPD_UNREACHABLE
    n_cone_stream = float(((nt == 6) & in_cone).sum())
    n_filespec = float((nt == 7).sum())
    n_sinks = float(sink_mask.sum())
    cone_mask = (nt == 0) | (nt == 3) | (nt == 4) | (nt == 5) | (nt == 7) | in_cone
    cone_tot = float(max(int(cone_mask.sum()), 1))

    ir[0] = np.log1p(n_action)
    ir[1] = np.log1p(n_annot)
    ir[2] = np.log1p(n_script)
    ir[3] = np.log1p(n_cone_stream)
    ir[4] = np.log1p(n_filespec) if has_exec_trigger else 0.0
    ir[5] = n_sinks / cone_tot
    ir[6] = n_annot / cone_tot

    orphan_col = nx[:, 6] if nx.shape[1] > 6 else np.zeros(n, dtype=np.float32)
    ir[7] = float(orphan_col[sink_mask].mean()) if sink_mask.any() else 0.0

    if len(er) > 0:
        src_t, dst_t = nt[es], nt[ed]
        trig_dst = (dst_t == 3) | (dst_t == 4) | (dst_t == 5) | (dst_t == 7)
        cat_trig_e = float((((er == 2) | (er == 5)) & trig_dst).sum())
        page_act_e = float(((er == 3) & trig_dst).sum())
        act_scr_e = float(((er == 4) & trig_dst).sum())
        annot_chain_e = float((((src_t == 4) & ((dst_t == 3) | (dst_t == 5))) | ((src_t == 2) & (dst_t == 4))).sum())
    else:
        cat_trig_e = page_act_e = act_scr_e = annot_chain_e = 0.0

    ir[8] = np.log1p(cat_trig_e)
    ir[9] = np.log1p(page_act_e)
    ir[10] = np.log1p(act_scr_e)
    ir[11] = np.log1p(annot_chain_e)

    if sink_mask.any():
        rd_sinks = root_depth[sink_mask]
        ir[12] = float(rd_sinks.min()) / float(SPD_UNREACHABLE)
        ir[14] = float((rd_sinks <= 2).mean())
        if annot_mask.any():
            sub_spd = spd[np.ix_(annot_mask, sink_mask)]
            min_per_sink = sub_spd.min(axis=0)
            ir[13] = float(min_per_sink.min()) / float(SPD_UNREACHABLE)
            ir[15] = float((min_per_sink <= 2).mean())

        phys_obs = sink_mask & (nx[:, 1] > 0.5)
        if phys_obs.any():
            ir[16] = float(nx[phys_obs, 0].max())
            ir[17] = float(nx[phys_obs, 0].mean())
        stream_obs = sink_mask & (nx[:, 3] > 0.5)
        if stream_obs.any():
            ir[18] = float(nx[stream_obs, 2].max())
        ir[19] = float((nx[sink_mask, 3] > 0.5).mean())
        if nx.shape[1] > 5:
            ir[20] = float(nx[sink_mask, 5].max())
        if nx.shape[1] >= 9:
            ir[21] = float(nx[sink_mask, 7:9].mean())
        ir[22] = float(np.log1p(in_cone.sum()))
        if len(es) > 0:
            cone_edges = int((in_cone[es] & in_cone[ed]).sum())
        else:
            cone_edges = 0
        ir[23] = float(np.log1p(cone_edges))
    return ir, True


def collate_v4_numpy_feed(
    tab_batch: np.ndarray,
    graphs_batch: list[tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray] | None],
    *,
    semantic_batch: np.ndarray | None = None,
    semantic_active_batch: np.ndarray | None = None,
) -> dict[str, np.ndarray]:
    """Build branchless ONNX input feed dictionary (always N >= 1) for PDFTransGraphV4."""
    bsz = int(tab_batch.shape[0])
    max_n = max(1, max((len(g[0]) for g in graphs_batch if g is not None and len(g[0]) > 0), default=0))
    nx_pad = np.zeros((bsz, max_n, 23), dtype=np.float32)
    nt_pad = np.zeros((bsz, max_n), dtype=np.int64)
    deg_pad = np.zeros((bsz, max_n, 2), dtype=np.float32)
    mask_pad = np.zeros((bsz, max_n), dtype=np.float32)
    spd_pad = np.full((bsz, max_n, max_n), SPD_UNREACHABLE, dtype=np.int64)
    rel_pad = np.zeros((bsz, max_n, max_n), dtype=np.int64)
    rd_pad = np.full((bsz, max_n), SPD_UNREACHABLE, dtype=np.int64)
    sd_pad = np.full((bsz, max_n), SPD_UNREACHABLE, dtype=np.int64)
    sum_12 = np.zeros((bsz, GRAPH_SUMMARY_DIM), dtype=np.float32)
    ir_batch = np.zeros((bsz, ACTION_IR_DIM), dtype=np.float32)
    ir_batch[:, 12] = 1.0
    ir_batch[:, 13] = 1.0
    ir_active = np.zeros((bsz, 1), dtype=np.float32)

    cached_topo_key: tuple[int, bytes, bytes, bytes, bytes] | None = None
    cached_topo_vals: (
        tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray] | None
    ) = None

    for b_i, g in enumerate(graphs_batch):
        if g is None or len(g[0]) == 0:
            continue
        nx, nt, es, ed, er = g
        n = int(len(nx))
        if n == 0:
            continue
        topo_key = (n, nt.tobytes(), es.tobytes(), ed.tobytes(), er.tobytes())
        if topo_key == cached_topo_key and cached_topo_vals is not None:
            spd, direct_rel, rd, sd, log_out_deg, log_in_deg, sum_12_vec = cached_topo_vals
        else:
            spd, direct_rel, rd, sd = compute_dag_structural_encodings(n, nt, es, ed, er)
            valid_pair = (es >= 0) & (es < n) & (ed >= 0) & (ed < n) if len(es) > 0 else np.zeros((0,), dtype=bool)
            v_es = es[valid_pair] if valid_pair.any() else np.zeros((0,), dtype=np.int64)
            v_ed = ed[valid_pair] if valid_pair.any() else np.zeros((0,), dtype=np.int64)
            out_deg = np.bincount(v_es, minlength=n).astype(np.float32) if len(v_es) > 0 else np.zeros(n, np.float32)
            in_deg = np.bincount(v_ed, minlength=n).astype(np.float32) if len(v_ed) > 0 else np.zeros(n, np.float32)
            log_out_deg = np.log1p(out_deg)
            log_in_deg = np.log1p(in_deg)
            type_cnts = np.bincount(np.clip(nt, 0, NUM_NODE_TYPES - 1), minlength=NUM_NODE_TYPES).astype(np.float32)
            orphan_cnt = float(((out_deg + in_deg) == 0.0).sum())
            sum_12_vec = np.log1p(
                np.array([*type_cnts.tolist(), float(n), float(len(v_es)), orphan_cnt], dtype=np.float32)
            )
            cached_topo_key = topo_key
            cached_topo_vals = (spd, direct_rel, rd, sd, log_out_deg, log_in_deg, sum_12_vec)

        ir_vec, act = extract_single_graph_action_ir_np(nx, nt, es, ed, er, spd, rd, sd)
        ir_batch[b_i] = ir_vec
        ir_active[b_i, 0] = 1.0 if act else 0.0

        nx_pad[b_i, :n] = nx
        nt_pad[b_i, :n] = nt
        mask_pad[b_i, :n] = 1.0
        spd_pad[b_i, :n, :n] = spd
        rel_pad[b_i, :n, :n] = direct_rel
        rd_pad[b_i, :n] = rd
        sd_pad[b_i, :n] = sd
        deg_pad[b_i, :n, 0] = log_out_deg
        deg_pad[b_i, :n, 1] = log_in_deg
        sum_12[b_i] = sum_12_vec

    feed: dict[str, np.ndarray] = {
        "tabular_features": np.ascontiguousarray(tab_batch, dtype=np.float32),
        "action_ir_features": np.ascontiguousarray(ir_batch, dtype=np.float32),
        "action_ir_active": np.ascontiguousarray(ir_active, dtype=np.float32),
        "node_features": np.ascontiguousarray(nx_pad, dtype=np.float32),
        "node_types": np.ascontiguousarray(nt_pad, dtype=np.int64),
        "deg_features": np.ascontiguousarray(deg_pad, dtype=np.float32),
        "node_pad_mask": np.ascontiguousarray(mask_pad, dtype=np.float32),
        "spd": np.ascontiguousarray(spd_pad, dtype=np.int64),
        "direct_rel": np.ascontiguousarray(rel_pad, dtype=np.int64),
        "root_depth": np.ascontiguousarray(rd_pad, dtype=np.int64),
        "sink_dist": np.ascontiguousarray(sd_pad, dtype=np.int64),
        "summary_12": np.ascontiguousarray(sum_12, dtype=np.float32),
    }
    if semantic_batch is not None:
        sem_arr = np.ascontiguousarray(semantic_batch, dtype=np.float32)
        if sem_arr.shape != (bsz, SEMANTIC_EVIDENCE_V4_DIM):
            raise ValueError(f"invalid_semantic_batch_shape:{sem_arr.shape}")
        if semantic_active_batch is None:
            sem_act = np.ones((bsz, 1), dtype=np.float32)
        else:
            sem_act = np.ascontiguousarray(semantic_active_batch, dtype=np.float32).reshape(bsz, 1)
        feed["semantic_features"] = sem_arr
        feed["semantic_active"] = sem_act
    return feed


def single_graph_tuple(
    nf: Any, nt: Any, ei: Any, er: Any, graph_present: bool
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray] | None:
    """Convert ingested single-PDF graph arrays/tensors into the 5-tuple expected by v4 collation."""
    if not graph_present:
        return None
    nx_np = nf.detach().cpu().numpy() if hasattr(nf, "detach") else np.asarray(nf, dtype=np.float32)
    nt_np = nt.detach().cpu().numpy() if hasattr(nt, "detach") else np.asarray(nt, dtype=np.int64)
    if len(nx_np) == 0:
        return None
    ei_np = ei.detach().cpu().numpy() if hasattr(ei, "detach") else np.asarray(ei, dtype=np.int64)
    er_np = er.detach().cpu().numpy() if hasattr(er, "detach") else np.asarray(er, dtype=np.int64)
    if ei_np.ndim == 2 and ei_np.shape[1] > 0:
        es_np, ed_np = ei_np[0], ei_np[1]
    else:
        es_np = np.zeros((0,), dtype=np.int64)
        ed_np = np.zeros((0,), dtype=np.int64)
        er_np = np.zeros((0,), dtype=np.int64)
    return (
        np.asarray(nx_np, dtype=np.float32),
        np.asarray(nt_np, dtype=np.int64),
        np.asarray(es_np, dtype=np.int64),
        np.asarray(ed_np, dtype=np.int64),
        np.asarray(er_np, dtype=np.int64),
    )


def extract_runtime_aux_v4_np(
    *,
    lexical_acroform: float,
    escaped_name_candidates: float,
    ast_observed: bool,
    ast_node_count: float,
    ast_max_depth: float,
    ast_loops: float,
    ast_computed_members: float,
    ast_call_expressions: float,
    ast_has_loop: bool,
    js_has_deobf_call: bool,
    js_has_exploit_api: bool,
    js_has_launch_or_export: bool,
    has_action_launch_or_gotor: bool,
    has_action_submit_or_uri: bool,
    has_embedded_payload: bool,
    has_parser_or_stream_anomaly: bool,
) -> np.ndarray:
    """Build bounded 16D auxiliary telemetry vector [1, 16] with zero linear page/size dependence."""
    out = np.zeros((1, AUX_TELEMETRY_V4_DIM), dtype=np.float32)
    out[0, 0] = float(np.log1p(max(0.0, float(lexical_acroform))))
    out[0, 1] = float(np.log1p(max(0.0, float(escaped_name_candidates))))
    if ast_observed:
        nc = max(0.0, float(ast_node_count))
        out[0, 2] = 1.0
        out[0, 3] = float(np.log1p(nc))
        out[0, 4] = float(np.log1p(max(0.0, float(ast_max_depth))))
        out[0, 5] = float(np.log1p(max(0.0, float(ast_loops))))
        out[0, 6] = float(np.log1p(max(0.0, float(ast_computed_members))))
        out[0, 7] = float(np.clip(max(0.0, float(ast_call_expressions)) / max(nc, 1.0), 0.0, 1.0)) if nc > 0.0 else 0.0
        out[0, 8] = 1.0 if ast_has_loop else 0.0
    out[0, 9] = 1.0 if js_has_deobf_call else 0.0
    out[0, 10] = 1.0 if js_has_exploit_api else 0.0
    out[0, 11] = 1.0 if js_has_launch_or_export else 0.0
    out[0, 12] = 1.0 if has_action_launch_or_gotor else 0.0
    out[0, 13] = 1.0 if has_action_submit_or_uri else 0.0
    out[0, 14] = 1.0 if has_embedded_payload else 0.0
    out[0, 15] = 1.0 if has_parser_or_stream_anomaly else 0.0
    return np.ascontiguousarray(out, dtype=np.float32)


_V4_NODE_KIND_SET: frozenset[str] = frozenset(
    {"catalog", "pages", "page", "action", "script", "stream", "acroform", "filespec", "pdf_object"}
)


def _canonical_23d_node_features_np(ingest_data: dict[str, Any]) -> np.ndarray | None:
    nf = ingest_data.get("node_features")
    if nf is None:
        return None
    nx_np = nf.detach().cpu().numpy() if hasattr(nf, "detach") else np.asarray(nf, dtype=np.float32)
    if nx_np.ndim != 2:
        return None
    if nx_np.shape[1] == 23:
        return np.asarray(nx_np, dtype=np.float32)
    if nx_np.shape[1] != 19:
        return None
    out = np.zeros((nx_np.shape[0], 23), dtype=np.float32)
    if not bool(ingest_data.get("graph_present", True)):
        return out
    recs = [r for r in (ingest_data.get("raw_records") or [])[:200] if r.get("kind") in _V4_NODE_KIND_SET]
    for i in range(nx_np.shape[0]):
        if i < len(recs):
            r = recs[i]
            size_val = float(r.get("phys_span_bytes") or r.get("size_bytes") or 0.0)
            has_s = 1.0 if r.get("has_stream") else 0.0
            log_size = float(np.log1p(max(0.0, size_val)))
            phys_mask = 1.0 if size_val > 0.0 else 0.0
            raw_stream = r.get("raw_stream_bytes")
            stream_val = float(raw_stream) if isinstance(raw_stream, int) and raw_stream >= 0 else size_val
            stream_log = float(np.log1p(max(0.0, stream_val))) if has_s > 0.0 else 0.0
            rep_flag = 1.0 if r.get("is_repaired") else 0.0
            out[i, :6] = (log_size, phys_mask, stream_log, has_s, 1.0, rep_flag)
        else:
            log_size = float(nx_np[i, 0])
            has_s = 1.0 if float(nx_np[i, 1]) > 0.5 else 0.0
            out[i, :6] = (
                log_size,
                1.0 if log_size > 0.0 else 0.0,
                log_size if has_s > 0.0 else 0.0,
                has_s,
                1.0,
                0.0,
            )
        out[i, 6] = nx_np[i, 2]
        out[i, 7:23] = nx_np[i, 3:19]
    return out


def validate_multilabel_v4_contract_np(contract: dict[str, Any]) -> None:
    if contract.get("contract_version") != MULTILABEL_V4_CONTRACT_VERSION:
        raise ValueError("invalid_multilabel_v4_contract_version")
    mcfg = contract.get("model_config")
    if not isinstance(mcfg, dict):
        raise ValueError("invalid_multilabel_v4_model_config")
    hidden_dim = mcfg.get("hidden_dim")
    num_heads = mcfg.get("num_heads")
    num_layers = mcfg.get("num_graph_layers")
    if (
        mcfg.get("tab_dim") != len(EXPECTED_REGIME_B_NAMES_V4)
        or mcfg.get("action_ir_dim") != ACTION_IR_DIM
        or mcfg.get("node_dim") != 23
        or mcfg.get("aux_dim") != AUX_TELEMETRY_V4_DIM
        or mcfg.get("num_labels") != len(EXPECTED_MULTILABEL_HEAD_IDS_V4)
        or mcfg.get("num_node_types") != NUM_NODE_TYPES
        or mcfg.get("num_base_relations") != NUM_BASE_RELATIONS
        or not isinstance(hidden_dim, int)
        or not isinstance(num_heads, int)
        or not isinstance(num_layers, int)
        or hidden_dim <= 0
        or num_heads <= 0
        or num_layers <= 0
        or hidden_dim % num_heads != 0
    ):
        raise ValueError("invalid_multilabel_v4_model_config")
    if tuple(contract.get("tab_feature_names") or ()) != EXPECTED_REGIME_B_NAMES_V4:
        raise ValueError("invalid_multilabel_v4_tab_feature_names")
    if tuple(contract.get("aux_feature_names") or ()) != AUX_TELEMETRY_V4_NAMES:
        raise ValueError("invalid_multilabel_v4_aux_feature_names")
    labels = contract.get("labels") or []
    if tuple(str(item.get("id", "")) for item in labels) != EXPECTED_MULTILABEL_HEAD_IDS_V4:
        raise ValueError("invalid_multilabel_v4_head_order")
    temps = contract.get("label_temperatures") or []
    if len(temps) != len(EXPECTED_MULTILABEL_HEAD_IDS_V4) or not all(
        isinstance(t, (int, float)) and math.isfinite(float(t)) and float(t) > 0.0 for t in temps
    ):
        raise ValueError("invalid_multilabel_v4_label_temperatures")
    mal_t = contract.get("mal_temperature")
    if not isinstance(mal_t, (int, float)) or not math.isfinite(float(mal_t)) or float(mal_t) <= 0.0:
        raise ValueError("invalid_multilabel_v4_mal_temperature")
    center = np.asarray(contract.get("tab29_center") or (), dtype=np.float64)
    scale = np.asarray(contract.get("tab29_scale") or (), dtype=np.float64)
    if (
        center.shape != (len(EXPECTED_REGIME_B_NAMES_V4),)
        or scale.shape != (len(EXPECTED_REGIME_B_NAMES_V4),)
        or not np.isfinite(center).all()
        or not np.isfinite(scale).all()
        or np.any(scale == 0.0)
    ):
        raise ValueError("invalid_multilabel_v4_scaler")
    for item in labels:
        thr = item.get("threshold")
        enabled = item.get("model_flag_enabled", True)
        if not isinstance(enabled, bool):
            raise ValueError("invalid_multilabel_v4_model_flag_enabled")
        if not isinstance(thr, (int, float)) or not math.isfinite(float(thr)) or float(thr) <= 0.0:
            raise ValueError("invalid_multilabel_v4_head_threshold")
        if enabled and float(thr) > 1.0:
            raise ValueError("invalid_multilabel_v4_enabled_threshold_range")


def effective_lexical_tokens(
    raw_tokens: Mapping[str, int] | None,
    *,
    stream_interior_tokens: Mapping[str, int] | None = None,
    evasion_unpack_audit: Mapping[str, Any] | None = None,
    records: Sequence[Mapping[str, Any]] | None = None,
    extracted_scripts: Sequence[Mapping[str, Any]] | None = None,
    xfa_analysis: Mapping[str, Any] | None = None,
    ingest_data: Mapping[str, Any] | None = None,
) -> dict[str, int]:
    if ingest_data is not None:
        if raw_tokens is None:
            raw_tokens = ingest_data.get("raw_tokens") or {}
        if stream_interior_tokens is None:
            stream_interior_tokens = (ingest_data.get("structural_audit") or {}).get("stream_interior_tokens") or {}
        if evasion_unpack_audit is None:
            evasion_unpack_audit = ingest_data.get("evasion_unpack_audit") or {}
        if records is None:
            records = ingest_data.get("raw_records") or ()
        if extracted_scripts is None:
            extracted_scripts = ingest_data.get("extracted_scripts") or ()
        if xfa_analysis is None:
            xfa_analysis = ingest_data.get("xfa_analysis") or {}

    out = {str(k): int(v) for k, v in (raw_tokens or {}).items()}
    if not stream_interior_tokens or bool((evasion_unpack_audit or {}).get("hex_escaped_syntax_evasion")):
        return out

    recs = records or ()
    n_scripts = len(extracted_scripts or ())
    has_names_js = any(r.get("evidence_id") == "script:names_js" for r in recs)
    has_js_act = any(r.get("action_type") == "/JavaScript" or r.get("kind") == "script" for r in recs)
    floors = {
        "JS": max(n_scripts, int(has_js_act and not has_names_js)),
        "JavaScript": int(has_names_js) + sum(1 for r in recs if r.get("action_type") == "/JavaScript"),
        "OpenAction": int(any(r.get("evidence_id") == "action:open_action" for r in recs)),
        "AA": int(any(r.get("evidence_id") == "action:aa" for r in recs)),
        "Launch": sum(1 for r in recs if r.get("action_type") == "/Launch"),
        "EmbeddedFile": sum(1 for r in recs if r.get("kind") == "filespec"),
        "XFA": int(
            bool((xfa_analysis or {}).get("present"))
            or any(r.get("evidence_id") in {"script:acroform_xfa", "pdf_object:acroform_xfa"} for r in recs)
        ),
    }
    for tok in (
        "JS",
        "JavaScript",
        "AA",
        "OpenAction",
        "Launch",
        "EmbeddedFile",
        "XFA",
        "URI",
        "AcroForm",
        "Acroform",
    ):
        sub = int(stream_interior_tokens.get(tok, 0))
        if tok in out and sub > 0:
            out[tok] = max(floors.get(tok, 0), out[tok] - sub)

    sub_obj = int(stream_interior_tokens.get("obj", 0))
    if "obj" in out and sub_obj > 0:
        endobj_c = out.get("endobj", 0)
        if out["obj"] >= endobj_c:
            out["obj"] = max(endobj_c, out["obj"] - sub_obj)

    sub_stream = int(stream_interior_tokens.get("stream", 0))
    if "stream" in out and sub_stream > 0:
        endstream_c = out.get("endstream", 0)
        if out["stream"] >= endstream_c:
            out["stream"] = max(endstream_c, out["stream"] - sub_stream)

    return out


def build_runtime_multilabel_v4_feed_np(
    *,
    raw_pdf_bytes: bytes,
    raw_tokens: dict[str, int],
    ingest_data: dict[str, Any],
    tab29_center: np.ndarray,
    tab29_scale: np.ndarray,
    escaped_names: float,
    has_obfuscated_js: bool,
    all_indicators: set[str],
    matched_cves: list[tuple[str, str]],
    has_export_dropper: bool,
    has_launch: bool,
    has_submit_form: bool,
    has_embedded_file: bool,
    has_stream_anomaly: bool,
    v4_graph_feed: dict[str, np.ndarray] | None = None,
) -> dict[str, np.ndarray] | None:
    eff_tokens = effective_lexical_tokens(raw_tokens, ingest_data=ingest_data)
    raw_29 = ingest_data.get("v4_raw_feature_vec")
    if not isinstance(raw_29, list) or len(raw_29) != len(EXPECTED_REGIME_B_NAMES_V4):
        if not raw_pdf_bytes:
            return None
        header_pos = max(raw_pdf_bytes.find(b"%PDF-"), 0)
        denom = max(float(eff_tokens.get("obj", 0)), 1.0)
        raw_29 = [
            float(eff_tokens.get(name.removeprefix("lexical_"), 0))
            for name in EXPECTED_REGIME_B_NAMES_V4
            if name.startswith("lexical_")
        ]
        raw_29.extend(
            (
                float(len(raw_pdf_bytes)),
                float(ingest_data.get("raw_entropy") or 0.0),
                float(header_pos),
                float(eff_tokens.get("JS", 0) + eff_tokens.get("JavaScript", 0)) / denom,
                float(eff_tokens.get("stream", 0)) / denom,
                float(eff_tokens.get("obj", 0) - eff_tokens.get("endobj", 0)),
                float(eff_tokens.get("stream", 0) - eff_tokens.get("endstream", 0)),
            )
        )
    arr_29 = np.asarray(raw_29, dtype=np.float64).reshape(1, -1)
    if not np.isfinite(arr_29).all():
        return None
    log_29 = np.sign(arr_29) * np.log1p(np.abs(arr_29))
    tab_29 = np.ascontiguousarray(((log_29 - tab29_center) / tab29_scale).astype(np.float32), dtype=np.float32)

    if (
        isinstance(v4_graph_feed, dict)
        and all(k in v4_graph_feed for k in EXPECTED_MULTILABEL_V4_ONNX_INPUTS[:-1])
        and np.asarray(v4_graph_feed["action_ir_features"]).shape == (1, ACTION_IR_DIM)
    ):
        base_feed = {
            k: np.ascontiguousarray(v4_graph_feed[k])
            for k in EXPECTED_MULTILABEL_V4_ONNX_INPUTS[:-1]
            if k != "tabular_features"
        }
        base_feed["tabular_features"] = tab_29
    else:
        nf_23 = _canonical_23d_node_features_np(ingest_data)
        g_tup = (
            single_graph_tuple(
                nf_23,
                ingest_data.get("node_types"),
                ingest_data.get("edge_index"),
                ingest_data.get("edge_rel"),
                bool(ingest_data.get("graph_present", True)),
            )
            if nf_23 is not None
            else None
        )
        base_feed = collate_v4_numpy_feed(tab_29, [g_tup])

    records = ingest_data.get("raw_records") or []
    encryption = ingest_data.get("encryption_analysis") or {}
    triggers = set(ingest_data.get("non_js_triggers") or ())
    ast_stats = ingest_data.get("ast_stats") or {}
    ast_counts = ingest_data.get("ast_node_counts") or {}

    ast_obs = (not encryption.get("password_locked", False)) and (
        not triggers.intersection(
            {"javascript_body_unavailable", "action_inspection_limit", "supplemental_inspection_incomplete"}
        )
    )
    loops_val = float(ast_stats.get("loops") or 0.0)
    has_loop = (
        loops_val > 0.0
        or int(ast_counts.get("ForStatement") or 0) > 0
        or int(ast_counts.get("WhileStatement") or 0) > 0
    )
    has_exploit_api = bool(matched_cves) or bool(
        all_indicators.intersection(
            {"util_printf_overflow", "collab_overflow", "get_icon_overflow", "media_newplayer_uaf"}
        )
    )
    has_launch_or_export = bool(has_export_dropper) or ("launch_url" in all_indicators)
    has_act_launch = bool(has_launch) or any(
        r.get("action_type") in {"/Launch", "/GoToR", "/GoToE", "/ImportData"} for r in records
    )
    phishing = ingest_data.get("phishing_analysis") or {}
    qr = ingest_data.get("qr_analysis") or {}
    has_act_uri = (
        bool(has_submit_form)
        or bool(phishing.get("suspicious_uris"))
        or bool(qr.get("suspicious_uris"))
        or any(
            r.get("action_type") == "/SubmitForm"
            or (r.get("action_type") == "/URI" and bool(r.get("is_threat_trigger")))
            for r in records
        )
    )
    diff = ingest_data.get("differential_analysis") or {}
    header_offset_pos = (raw_pdf_bytes[:1024].find(b"%PDF-") > 0) if raw_pdf_bytes else False
    has_struct_anom = (
        bool(has_stream_anomaly)
        or bool(diff.get("has_differential_evasion"))
        or abs(float(eff_tokens.get("obj", 0) - eff_tokens.get("endobj", 0))) > 0.0
        or abs(float(eff_tokens.get("stream", 0) - eff_tokens.get("endstream", 0))) > 0.0
        or header_offset_pos
    )
    ast_total_nodes = float(
        ast_stats.get("total_nodes")
        if ast_stats.get("total_nodes") is not None
        else (ast_stats.get("node_count") or 0.0)
    )
    ast_calls = float(
        ast_counts.get("CallExpression")
        if ast_counts.get("CallExpression") is not None
        else (ast_stats.get("call_count") or 0.0)
    )
    aux_16 = extract_runtime_aux_v4_np(
        lexical_acroform=float(eff_tokens.get("AcroForm", 0) + eff_tokens.get("Acroform", 0)),
        escaped_name_candidates=float(escaped_names),
        ast_observed=ast_obs,
        ast_node_count=ast_total_nodes,
        ast_max_depth=float(ast_stats.get("max_depth") or 0.0),
        ast_loops=loops_val,
        ast_computed_members=float(ast_stats.get("computed_members") or 0.0),
        ast_call_expressions=ast_calls,
        ast_has_loop=has_loop,
        js_has_deobf_call=bool(has_obfuscated_js),
        js_has_exploit_api=has_exploit_api,
        js_has_launch_or_export=has_launch_or_export,
        has_action_launch_or_gotor=has_act_launch,
        has_action_submit_or_uri=has_act_uri,
        has_embedded_payload=bool(has_embedded_file),
        has_parser_or_stream_anomaly=has_struct_anom,
    )
    return {**base_feed, "aux_telemetry_features": aux_16}


def _is_authoritative_institution_uri(raw_uri: str) -> bool:
    if not raw_uri or "@" in raw_uri or "\\" in raw_uri:
        return False
    try:
        parts = urlsplit(raw_uri.strip())
        if parts.scheme.lower() not in {"http", "https"}:
            return False
        host = unquote(parts.hostname or "").lower().rstrip(".")
    except ValueError:
        return False
    if not host:
        return False
    return host in _AUTH_INSTITUTION_EXACT_HOSTS or host.endswith(_AUTH_INSTITUTION_SUFFIXES)


def extract_semantic_evidence_v4_np(ingest_data: dict[str, Any]) -> tuple[np.ndarray, np.ndarray]:
    """Extract 28D bounded semantic evidence [1, 28] and activity mask [1, 1] for unified PDFTransGraphV4."""
    sem = np.zeros((1, SEMANTIC_EVIDENCE_V4_DIM), dtype=np.float32)
    encryption = ingest_data.get("encryption_analysis") or {}
    if encryption.get("password_locked", False):
        return sem, np.zeros((1, 1), dtype=np.float32)

    from malpdf.scanner.forensic import (
        _has_hex_escaped_triggers,
        invalidate_incomplete_javascript_verification,
    )
    from malpdf.scanner.static_evidence import compute_benign_structural_consistency

    invalidate_incomplete_javascript_verification(ingest_data)
    records = ingest_data.get("raw_records") or []
    raw_tokens = ingest_data.get("raw_tokens") or {}
    eff_tokens = effective_lexical_tokens(raw_tokens, ingest_data=ingest_data)
    non_js = set(ingest_data.get("non_js_triggers") or ())
    structural_audit = ingest_data.get("structural_audit") or {}
    js_sem = ingest_data.get("js_semantics") or {}
    ast_stats = ingest_data.get("ast_stats") or {}
    extracted_scripts = ingest_data.get("extracted_scripts") or []
    xfa = ingest_data.get("xfa_analysis") or {}
    phishing = ingest_data.get("phishing_analysis") or {}
    qr = ingest_data.get("qr_analysis") or {}
    uri_ml = ingest_data.get("uri_ml_analysis") or {}
    polyglot = ingest_data.get("polyglot_analysis") or {}
    diff = ingest_data.get("differential_analysis") or {}
    codec_anomalies = ingest_data.get("codec_anomalies") or []
    evasion_audit = ingest_data.get("evasion_unpack_audit") or {}
    sig_matches = ingest_data.get("signature_matches") or ()
    extracted_uris = ingest_data.get("extracted_uris") or ()
    pages_count = max(int(ingest_data.get("pages_count") or 1), 1)

    unver_js_reasons = set(js_sem.get("unverified_reasons") or ())
    js_has_scripts = (
        bool(js_sem.get("has_scripts"))
        or len(extracted_scripts) > 0
        or ("javascript_body_unavailable" in non_js)
        or ("javascript_body_unavailable" in unver_js_reasons)
        or any(r.get("kind") == "script" or r.get("action_type") == "/JavaScript" for r in records)
    )
    js_verified_benign = bool(js_sem.get("is_verified_benign_js")) and ("catalog_action_chain" not in non_js)
    ast_nodes = max(0.0, float(ast_stats.get("total_nodes") or ast_stats.get("node_count") or 0.0))
    ast_depth = max(0.0, float(ast_stats.get("max_depth") or 0.0))
    ast_loops = max(0.0, float(ast_stats.get("loops") or 0.0))
    ast_comp = max(0.0, float(ast_stats.get("computed_members") or 0.0))
    ast_calls = max(0.0, float(ast_stats.get("call_count") or 0.0))
    mal_ind_cnt = max(0.0, float(js_sem.get("malicious_indicator_count") or 0.0))
    indicators = {
        str(x).lower()
        for x in (
            *(js_sem.get("dangerous_indicators") or ()),
            *(js_sem.get("indicators") or ()),
            *(js_sem.get("resolved_calls") or ()),
        )
    }
    js_flow_url = bool(js_sem.get("flow_suspicious_urls")) or any(
        "launchurl" in item or "launch_url" in item for item in indicators
    )

    xfa_present = bool(xfa.get("present"))
    xfa_incomplete = "supplemental_inspection_incomplete" in non_js
    xfa_passive = (
        xfa_present
        and not xfa_incomplete
        and int(xfa.get("javascript_count") or 0) == 0
        and int(xfa.get("formcalc_count") or 0) == 0
        and not bool(xfa.get("anomalies"))
    )
    xfa_active = xfa_present and not xfa_passive

    uri_tier = str(uri_ml.get("tier") or "benign") if isinstance(uri_ml, dict) else "benign"
    uri_max_p = float(uri_ml.get("max_prob") or 0.0) if isinstance(uri_ml, dict) else 0.0
    t_high = float(uri_ml.get("t_high") or 0.991248) if isinstance(uri_ml, dict) else 0.991248
    if isinstance(uri_ml, dict) and "or_eligible_max_prob" in uri_ml:
        uri_or_elig_p = float(uri_ml.get("or_eligible_max_prob") or 0.0)
    else:
        uri_or_elig_p = uri_max_p if uri_tier == "or_gate" else 0.0
    uri_or_elig_active = uri_or_elig_p if uri_or_elig_p >= t_high else 0.0

    interactive_susp = False
    lure_list = phishing.get("lure_phrases") or ()
    has_lure_corroboration = len(lure_list) >= 2 and (
        bool(phishing.get("suspicious_uris")) or uri_or_elig_active > 0.0 or uri_max_p >= 0.65
    )
    severe_uri_corr = bool(qr.get("suspicious_uris")) or bool(phishing.get("image_only_lure")) or has_lure_corroboration
    if isinstance(uri_ml, dict) and uri_ml.get("top_url_vector") in {
        "javascript_url",
        "action_submitform",
        "submit_form",
    }:
        severe_uri_corr = True

    prose_cnt = 0
    auth_cnt = 0
    total_uris = len(extracted_uris)
    uri_complete = structural_audit.get("uri_extraction_complete", True) is not False
    uri_insp_incomplete = (
        bool(non_js.intersection({"action_inspection_limit", "supplemental_inspection_incomplete"}))
        or pages_count > 2048
    )
    top_url_vec = str(uri_ml.get("top_url_vector") or "") if isinstance(uri_ml, dict) else ""
    if (
        uri_or_elig_active > 0.0
        and top_url_vec != "flate_text_stream"
        and (pages_count <= 2 or (not uri_complete and pages_count <= 5) or uri_insp_incomplete)
    ):
        severe_uri_corr = True
    severe_reason_codes = {
        "credential_at_spoofing",
        "backslash_authority_spoofing",
        "executable_payload_link",
        "phishing_lure_context",
        "large_overlay_visual_lure",
        "image_only_visual_lure",
        "gotor_remote_unc_target",
    }
    interactive_severe_reason_codes = {
        "credential_phishing_endpoint",
        "punycode_homograph",
    }
    interactive_reason_codes = {
        *interactive_severe_reason_codes,
        "brand_impersonation_host",
        "lexical_phishing_host",
    }
    has_non_prose_brand_impersonation = False
    for u_item in extracted_uris:
        if not isinstance(u_item, dict):
            continue
        raw_u = str(u_item.get("uri") or u_item.get("raw_uri") or "")
        src_u = str(u_item.get("source") or "")
        if src_u == "flate_text_stream":
            prose_cnt += 1
        if _is_authoritative_institution_uri(raw_u):
            auth_cnt += 1
        if not bool(u_item.get("is_suspicious")):
            continue
        u_reasons = set(u_item.get("reasons") or ())
        non_prose_severe = set(severe_reason_codes)
        if src_u == "flate_text_stream":
            non_prose_severe.discard("executable_payload_link")
        else:
            non_prose_severe.update(interactive_severe_reason_codes)
            if "brand_impersonation_host" in u_reasons:
                has_non_prose_brand_impersonation = True
        if u_reasons & non_prose_severe:
            severe_uri_corr = True
        if "dangerous_scheme" in u_reasons and not raw_u.lower().startswith("file:"):
            severe_uri_corr = True
        if src_u != "flate_text_stream":
            if (u_reasons & interactive_reason_codes) or (u_reasons & severe_reason_codes):
                interactive_susp = True
            elif "dangerous_scheme" in u_reasons and pages_count <= 5:
                interactive_susp = True
            elif "raw_ip_host" in u_reasons and pages_count <= 5:
                interactive_susp = True

    if has_non_prose_brand_impersonation and (
        pages_count <= 1
        or (pages_count == 2 and (total_uris < 5 or auth_cnt * 5 < total_uris))
        or (not uri_complete and pages_count <= 5)
        or uri_insp_incomplete
    ):
        severe_uri_corr = True

    has_launch_tok = ("/Launch" in non_js) or any(r.get("action_type") == "/Launch" for r in records)
    passive_launch = bool(structural_audit.get("verified_passive_companion_launch"))
    active_launch = has_launch_tok and not passive_launch

    passive_gotor = (
        structural_audit.get("verified_passive_rel_pdf_gotor") is True and "gotor_unc_ntlm_risk" not in non_js
    )
    active_gotor = ("gotor_unc_ntlm_risk" in non_js) or (("/GoToR" in non_js) and not passive_gotor)

    has_ef_tok = (
        ("/FileAttachment" in non_js)
        or ("/EmbeddedFiles" in non_js)
        or any(r.get("kind") == "filespec" for r in records)
    )
    passive_ef = structural_audit.get("verified_passive_embedded_files") is True and "/FileAttachment" not in non_js
    active_attach_or_3d = bool(
        (has_ef_tok and not passive_ef)
        or non_js.intersection({"/3D", "/U3D", "/PRC", "/ImportData", "/GoToE", "/SubmitForm"})
    )

    poly_or_diff = bool(polyglot.get("has_polyglot_payload")) or bool(diff.get("has_differential_evasion"))
    hex_or_codec = _has_hex_escaped_triggers(evasion_audit, password_locked=False, ingest_data=ingest_data) or bool(
        codec_anomalies
    )
    crit_sig = any(isinstance(m, dict) and m.get("severity") == "critical" for m in sig_matches)

    if (
        crit_sig
        or poly_or_diff
        or hex_or_codec
        or active_launch
        or active_gotor
        or active_attach_or_3d
        or xfa_active
        or interactive_susp
        or severe_uri_corr
        or bool(qr.get("suspicious_uris"))
        or uri_or_elig_active > 0.0
        or uri_insp_incomplete
        or ((js_has_scripts or xfa_present) and not uri_complete)
    ):
        js_verified_benign = False
        xfa_passive = False
    elif js_has_scripts and not js_verified_benign:
        xfa_passive = False

    uri_corroborated = bool(
        interactive_susp
        or severe_uri_corr
        or active_launch
        or active_gotor
        or active_attach_or_3d
        or poly_or_diff
        or hex_or_codec
        or crit_sig
        or xfa_active
        or (js_has_scripts and not js_verified_benign)
    )
    if isinstance(uri_ml, dict) and uri_ml.get("model_loaded"):
        uri_ml["gated_fusion_triggered"] = bool(uri_tier == "gated_fusion" and uri_corroborated)
    uri_gated_p = uri_max_p if (uri_tier == "or_gate" or (uri_tier == "gated_fusion" and uri_corroborated)) else 0.0

    cat_records = [r for r in records if r.get("evidence_id") in {"action:open_action", "action:aa"}]
    benign_cat_roles = {"destination", "benign_navigation", "empty_aa"}
    has_cat_tok = int(eff_tokens.get("OpenAction", 0)) + int(eff_tokens.get("AA", 0)) > 0
    zero_other_threats = (
        not js_has_scripts
        and not xfa_active
        and not active_launch
        and not active_gotor
        and not active_attach_or_3d
        and not poly_or_diff
        and not hex_or_codec
        and not interactive_susp
        and not severe_uri_corr
        and not bool(qr.get("suspicious_uris"))
        and uri_or_elig_active == 0.0
        and not uri_insp_incomplete
    )
    benign_nav_verified = (
        has_cat_tok
        and len(cat_records) > 0
        and all((not r.get("is_threat_trigger")) and (r.get("action_role") in benign_cat_roles) for r in cat_records)
        and zero_other_threats
    )
    passive_container_verified = (passive_ef or passive_gotor or passive_launch) and zero_other_threats
    sig_or_nav = 1.0 if crit_sig else (-1.0 if (benign_nav_verified or passive_container_verified) else 0.0)

    sem[0, 0] = 1.0 if js_has_scripts else 0.0
    sem[0, 1] = 1.0 if js_verified_benign else 0.0
    sem[0, 2] = float(min(np.log1p(ast_nodes), 10.0)) if js_has_scripts else 0.0
    sem[0, 3] = float(min(np.log1p(ast_depth), 6.0)) if js_has_scripts else 0.0
    sem[0, 4] = float(min(np.log1p(ast_loops), 6.0)) if js_has_scripts else 0.0
    sem[0, 5] = float(min(np.log1p(ast_comp), 6.0)) if js_has_scripts else 0.0
    sem[0, 6] = float(np.clip(ast_calls / max(ast_nodes, 1.0), 0.0, 1.0)) if js_has_scripts else 0.0
    sem[0, 7] = float(min(np.log1p(mal_ind_cnt), 5.0))
    sem[0, 8] = 1.0 if js_flow_url else 0.0
    sem[0, 9] = 1.0 if xfa_passive else 0.0
    sem[0, 10] = 1.0 if xfa_active else 0.0
    sem[0, 11] = float(np.clip(uri_gated_p, 0.0, 1.0))
    sem[0, 12] = float(np.clip(uri_or_elig_active, 0.0, 1.0))
    sem[0, 13] = 1.0 if interactive_susp else 0.0
    sem[0, 14] = 1.0 if severe_uri_corr else 0.0
    sem[0, 15] = 1.0 if bool(qr.get("suspicious_uris")) else 0.0
    sem[0, 16] = 1.0 if active_launch else 0.0
    sem[0, 17] = 1.0 if active_gotor else 0.0
    sem[0, 18] = 1.0 if active_attach_or_3d else 0.0
    sem[0, 19] = 1.0 if poly_or_diff else 0.0
    sem[0, 20] = 1.0 if hex_or_codec else 0.0
    sem[0, 21] = sig_or_nav

    consistency = float(compute_benign_structural_consistency(ingest_data).get("consistency_score") or 0.0)
    js_obs = not uri_insp_incomplete and not bool(
        (non_js | unver_js_reasons).intersection(
            {"javascript_body_unavailable", "action_inspection_limit", "supplemental_inspection_incomplete"}
        )
    )
    sem[0, 22] = float(min(np.log1p(float(pages_count)), 6.0))
    sem[0, 23] = float(min(np.log1p(float(total_uris)), 6.0))
    sem[0, 24] = float(auth_cnt / total_uris) if total_uris > 0 else 0.0
    sem[0, 25] = float(prose_cnt / total_uris) if total_uris > 0 else 0.0
    sem[0, 26] = float(np.clip(consistency, 0.0, 1.0))
    sem[0, 27] = 1.0 if js_obs else 0.0
    return np.ascontiguousarray(sem, dtype=np.float32), np.ones((1, 1), dtype=np.float32)
