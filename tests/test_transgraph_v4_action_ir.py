from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import torch

from malpdf.cdr.fixtures import load_real_benign_bytes
from malpdf.extraction.numeric_export import EDGE_TYPES as OFFLINE_EDGE_TYPES
from malpdf.extraction.numeric_export import NODE_TYPES as OFFLINE_NODE_TYPES
from malpdf.models.pdf_transgraph_v4 import (
    ACTION_IR_DIM,
    CANONICAL_NODE_TYPES,
    SINK_NODE_TYPES,
    SPD_UNREACHABLE,
    PDFTransGraphV4,
    TransGraphV4Config,
    benign_graft_stability_loss,
    build_padded_graph_tensors,
    compute_dag_structural_encodings,
    extract_observable_action_ir_np,
    extract_single_graph_action_ir_np,
    subtree_monotonic_loss,
)
from malpdf.scanner.ingestion import EDGE_TYPES as LIVE_EDGE_TYPES
from malpdf.scanner.ingestion import NODE_TYPES as LIVE_NODE_TYPES
from malpdf.scanner.ingestion import InstantPDFIngestion

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_canonical_node_and_edge_schema_alignment() -> None:
    assert CANONICAL_NODE_TYPES == OFFLINE_NODE_TYPES == LIVE_NODE_TYPES
    assert SINK_NODE_TYPES == (
        CANONICAL_NODE_TYPES["action"],
        CANONICAL_NODE_TYPES["script"],
        CANONICAL_NODE_TYPES["filespec"],
    )
    inv = {v: k for k, v in CANONICAL_NODE_TYPES.items()}
    for (src_id, dst_id), rel_id in OFFLINE_EDGE_TYPES.items():
        assert LIVE_EDGE_TYPES[(inv[src_id], inv[dst_id])] == rel_id


def test_action_ir_distinguishes_catalog_autoopen_from_widget_form_and_ignores_tabular() -> None:
    nx_auto = np.zeros((4, 23), dtype=np.float32)
    nx_auto[2, 0] = 4.2
    nx_auto[2, 1] = 1.0
    nx_auto[3, 0] = 5.5
    nx_auto[3, 1] = 1.0
    nx_auto[3, 2] = 5.1
    nx_auto[3, 3] = 1.0
    nt_auto = np.array([0, 1, 3, 5], dtype=np.int64)
    es_auto = np.array([0, 0, 2], dtype=np.int64)
    ed_auto = np.array([1, 2, 3], dtype=np.int64)
    er_auto = np.array([0, 2, 4], dtype=np.int64)
    ir_auto, act_auto = extract_single_graph_action_ir_np(nx_auto, nt_auto, es_auto, ed_auto, er_auto)
    assert act_auto is True
    assert ir_auto.shape == (ACTION_IR_DIM,)
    assert ir_auto[8] > 0.0
    assert ir_auto[11] == 0.0
    assert ir_auto[12] == 1.0 / SPD_UNREACHABLE
    assert ir_auto[13] == 1.0
    assert ir_auto[14] == 1.0
    assert ir_auto[15] == 0.0
    assert np.isclose(ir_auto[16], 5.5)
    assert np.isclose(ir_auto[18], 5.1)

    nx_form = np.zeros((6, 23), dtype=np.float32)
    nx_form[4, 0] = 4.0
    nx_form[4, 1] = 0.0
    nx_form[5, 2] = 9.9
    nx_form[5, 3] = 0.0
    nt_form = np.array([0, 1, 2, 4, 3, 5], dtype=np.int64)
    es_form = np.array([0, 1, 2, 3, 4], dtype=np.int64)
    ed_form = np.array([1, 2, 3, 4, 5], dtype=np.int64)
    er_form = np.array([0, 1, 7, 7, 4], dtype=np.int64)
    ir_form, act_form = extract_single_graph_action_ir_np(nx_form, nt_form, es_form, ed_form, er_form)
    assert act_form is True
    assert ir_form[8] == 0.0
    assert ir_form[11] > 0.0
    assert ir_form[12] == 4.0 / SPD_UNREACHABLE
    assert ir_form[13] == 1.0 / SPD_UNREACHABLE
    assert ir_form[14] == 0.0
    assert ir_auto[15] < ir_form[15] == 1.0
    assert ir_form[16] == 0.0
    assert ir_form[18] == 0.0

    raw_a = np.zeros((1, 73), dtype=np.float32)
    raw_b = np.full((1, 73), 999.0, dtype=np.float32)
    node_ptr = np.array([0, 4], dtype=np.int64)
    edge_ptr = np.array([0, 3], dtype=np.int64)
    edge_idx = np.vstack([es_auto, ed_auto])
    ir_batch_a, _ = extract_observable_action_ir_np(
        raw_a,
        node_x=nx_auto,
        node_type=nt_auto,
        node_ptr=node_ptr,
        edge_index=edge_idx,
        edge_rel=er_auto,
        edge_ptr=edge_ptr,
        row_indices=np.array([0], dtype=np.int64),
    )
    ir_batch_b, _ = extract_observable_action_ir_np(
        raw_b,
        node_x=nx_auto,
        node_type=nt_auto,
        node_ptr=node_ptr,
        edge_index=edge_idx,
        edge_rel=er_auto,
        edge_ptr=edge_ptr,
        row_indices=np.array([0], dtype=np.int64),
    )
    np.testing.assert_array_equal(ir_batch_a, ir_batch_b)
    np.testing.assert_allclose(ir_batch_a[0], ir_auto, atol=1e-6)


def test_live_benign_fixture_and_offline_reviewed_controls_ir_determinism() -> None:
    ing = InstantPDFIngestion(as_numpy=True)
    d = ing.ingest(load_real_benign_bytes())
    assert d["graph_present"] is True
    nx = d["node_features"]
    nt = d["node_types"]
    ei = d["edge_index"]
    er = d["edge_rel"]
    spd, direct_rel, rd, sd = compute_dag_structural_encodings(len(nt), nt, ei[0], ei[1], er)
    ir_live, active_live = extract_single_graph_action_ir_np(nx, nt, ei[0], ei[1], er, spd, rd, sd)
    assert active_live is True
    assert np.isfinite(ir_live).all()

    ctrl_path = REPO_ROOT / "data/processed/pooled_bulk/offline_provenance/reviewed_controls_v3.json"
    if ctrl_path.is_file():
        controls = json.loads(ctrl_path.read_text(encoding="utf-8"))["controls"]
        rows = controls.values() if isinstance(controls, dict) else controls
        for row in rows:
            nf_c, nt_c, es_c, ed_c, er_c = row["graph"]
            nx_c = np.asarray(nf_c, dtype=np.float32)
            nt_arr = np.asarray(nt_c, dtype=np.int64)
            es_arr = np.asarray(es_c, dtype=np.int64)
            ed_arr = np.asarray(ed_c, dtype=np.int64)
            er_arr = np.asarray(er_c, dtype=np.int64)
            ir_1, act_1 = extract_single_graph_action_ir_np(nx_c, nt_arr, es_arr, ed_arr, er_arr)
            spd_c, drel_c, rd_c, sd_c = compute_dag_structural_encodings(len(nt_arr), nt_arr, es_arr, ed_arr, er_arr)
            ir_2, act_2 = extract_observable_action_ir_np(
                node_x=nx_c,
                node_type=nt_arr,
                node_ptr=np.array([0, len(nt_arr)], dtype=np.int64),
                row_indices=np.array([0], dtype=np.int64),
                precomputed_graphs=[(nx_c, nt_arr, es_arr, ed_arr, er_arr, spd_c, drel_c, rd_c, sd_c)],
            )
            assert act_1 == bool(act_2[0])
            np.testing.assert_allclose(ir_1, ir_2[0], atol=1e-7)


def test_v4_and_gin_forward_ssl_and_symmetric_graft_losses() -> None:
    nx = np.random.default_rng(7).normal(size=(5, 23)).astype(np.float32)
    nt = np.array([0, 1, 2, 3, 5], dtype=np.int64)
    es = np.array([0, 1, 0, 3], dtype=np.int64)
    ed = np.array([1, 2, 3, 4], dtype=np.int64)
    er = np.array([0, 1, 2, 4], dtype=np.int64)
    spd, drel, rd, sd = compute_dag_structural_encodings(5, nt, es, ed, er)
    ir, act = extract_single_graph_action_ir_np(nx, nt, es, ed, er, spd, rd, sd)
    g_tensors = build_padded_graph_tensors([(nx, nt, es, ed, er, spd, drel, rd, sd), None], torch.device("cpu"))
    tab_x = torch.randn(2, 29)
    ir_x = torch.stack([torch.from_numpy(ir), torch.zeros(ACTION_IR_DIM)])
    ir_act = torch.tensor([act, False])

    for enc_type, spd_flag, ir_flag in (
        ("graphormer_dag", True, True),
        ("graphormer_dag", False, True),
        ("graphormer_dag", True, False),
        ("gin", False, False),
    ):
        cfg = TransGraphV4Config(
            tab_dim=29,
            encoder_type=enc_type,
            enable_spd_bias=spd_flag,
            enable_action_ir=ir_flag,
        )
        model = PDFTransGraphV4(cfg)
        out = model(tab_x, ir_x, ir_act, *g_tensors, return_graph_details=True)
        ssl = model.ssl_loss(
            tab_x,
            torch.ones_like(tab_x, dtype=torch.bool),
            *g_tensors,
            torch.ones((2, 5), dtype=torch.bool),
        )
        mono = subtree_monotonic_loss(out["logits"][:1], out["logits"][:1] - 0.5)
        stab = benign_graft_stability_loss(out["logits"][1:], out["logits"][1:] + 0.5)
        total = out["logits"].sum() + ssl + mono + stab
        total.backward()
        assert torch.isfinite(total)


def test_passive_filespec_without_action_or_script_is_not_execution_sink() -> None:
    nt_passive = np.array([0, 1, 2, 6, 7, 7, 8], dtype=np.int64)
    nx_passive = np.zeros((7, 23), dtype=np.float32)
    es_passive = np.array([0, 1, 0, 0], dtype=np.int64)
    ed_passive = np.array([1, 2, 4, 5], dtype=np.int64)
    er_passive = np.array([0, 1, 5, 5], dtype=np.int64)
    spd, _, rd, sd = compute_dag_structural_encodings(7, nt_passive, es_passive, ed_passive, er_passive)
    assert (sd == SPD_UNREACHABLE).all()
    ir_p, act_p = extract_single_graph_action_ir_np(
        nx_passive, nt_passive, es_passive, ed_passive, er_passive, spd, rd, sd
    )
    assert act_p is True
    assert ir_p[4] == 0.0
    assert ir_p[5] == 0.0
    assert ir_p[12] == 1.0
    assert ir_p[14] == 0.0
    assert ir_p[22] == 0.0


def test_bug035_failclosed_runtime_and_checkpoint_identity_invariants(tmp_path) -> None:
    from dataclasses import replace
    from email import message_from_bytes
    from email.mime.application import MIMEApplication
    from email.mime.multipart import MIMEMultipart
    from pathlib import Path
    import shutil
    from unittest.mock import MagicMock

    from production.onnx_engine import ONNXMalPDFScannerEngine
    import pytest

    from malpdf.cdr.engine import PDFDisarmer
    from malpdf.cdr.fixtures import load_real_benign_bytes, load_real_threat_bytes
    from malpdf.gateway.mail_filter import MailGatewayFilter
    from malpdf.scanner.engine import MalPDFScannerEngine
    from malpdf.web.store import ScanJobStore

    repo_root = Path(__file__).resolve().parents[1]

    store = ScanJobStore(quarantine_dir=tmp_path / "quarantine")
    benign = load_real_benign_bytes()
    cleaned_benign, audit_ok = PDFDisarmer().sanitize_bytes(benign)
    job = store.create_job(benign, "sample.pdf")
    attempt_1 = store.begin_disarm(job.scan_id)
    attempt_2 = store.begin_disarm(job.scan_id)
    assert attempt_2 == attempt_1 + 1
    store.set_status(job.scan_id, "FAILED", error="second_attempt_failed", attempt_id=attempt_2)
    stale_attached = store.attach_sanitized(
        job.scan_id,
        cleaned_benign,
        audit_ok,
        {"prediction_available": True, "verdict_after": "BENIGN"},
        attempt_id=attempt_1,
    )
    assert stale_attached is False
    assert store.get_job(job.scan_id).status == "FAILED"
    assert store.get_job(job.scan_id).sanitized_bytes is None

    mock_disarmer = MagicMock()
    zero_page_audit = replace(audit_ok, original_pages=0, sanitized_pages=0, is_sanitized=True)
    mock_disarmer.sanitize_bytes.return_value = (b"", zero_page_audit)
    scanner = MalPDFScannerEngine(device="cpu")
    gw = MailGatewayFilter(scanner_engine=scanner, disarmer=mock_disarmer, quarantine_dir=tmp_path / "mail_q")
    msg = MIMEMultipart()
    msg["Subject"] = "Test"
    part = MIMEApplication(load_real_threat_bytes(), _subtype="pdf")
    part.add_header("Content-Disposition", "attachment", filename="threat.pdf")
    msg.attach(part)
    out_bytes, report = gw.inspect_eml_bytes(msg.as_bytes())
    parsed = message_from_bytes(out_bytes)
    assert "X-MalPDF-Sanitized" not in out_bytes.decode("latin1")
    assert report.action_taken == "QUARANTINED_ATTACHMENT"

    v3_src = repo_root / "artifacts" / "models" / "pdf_transgraph_v3" / "pdf_transgraph_v3_regime_b_seed42.npz"
    if v3_src.is_file():
        tricky_v3 = tmp_path / "legacy_v3_for_v4_comparison.npz"
        shutil.copy2(v3_src, tricky_v3)
        eng_v3 = MalPDFScannerEngine(model_path=tricky_v3, device="cpu")
        assert eng_v3.is_v3 is True and eng_v3.is_v4 is False

    v4_onnx = repo_root / "production" / "models" / "pdf_transgraph_v4.onnx"
    with pytest.raises((FileNotFoundError, ValueError), match="conformal_calibration"):
        ONNXMalPDFScannerEngine(model_path=v4_onnx, temperature=1.0)
    with pytest.raises((FileNotFoundError, ValueError), match="conformal_calibration"):
        MalPDFScannerEngine(device="cpu", temperature=1.0)
    assert parsed is not None


def test_v4_1_consensus_gate_invariants_and_candidate_onnx_parity(tmp_path) -> None:
    import pytest
    from scripts.deploy.export_onnx_models import export_candidate_v4_onnx

    from malpdf.models.v4_graph_numpy import collate_v4_numpy_feed

    legacy_cfg = TransGraphV4Config(tab_dim=29)
    assert legacy_cfg.enable_consensus_gate is False
    legacy_model = PDFTransGraphV4(legacy_cfg).eval()
    assert not hasattr(legacy_model, "consensus_log_scale")

    cfg = TransGraphV4Config(tab_dim=29, enable_consensus_gate=True)
    model = PDFTransGraphV4(cfg).eval()
    assert hasattr(model, "consensus_log_scale")
    scale = float(torch.nn.functional.softplus(model.consensus_log_scale.detach()).item())

    def _logit(p: float) -> float:
        return float(np.log(p / (1.0 - p)))

    base = torch.tensor([1.2, 1.2, 1.2, 1.2], dtype=torch.float32)
    l_t = torch.tensor([_logit(0.002), _logit(0.95), _logit(0.95), _logit(0.002)], dtype=torch.float32)
    l_g = torch.tensor([_logit(0.98), _logit(0.80), _logit(0.95), _logit(0.98)], dtype=torch.float32)
    l_i = torch.tensor([_logit(0.04), _logit(0.05), _logit(0.05), _logit(0.04)], dtype=torch.float32)
    all_three = torch.tensor([True, True, True, False], dtype=torch.bool)
    cal, damp = model.apply_consensus_gate(base, l_t, l_g, l_i, all_three)

    expected_d0 = scale * (0.98 - 0.04) * (1.0 - 0.04)
    expected_d1 = scale * (0.95 - 0.80) * (1.0 - 0.80)
    np.testing.assert_allclose(damp.detach().numpy(), [expected_d0, expected_d1, 0.0, 0.0], atol=1e-5)
    np.testing.assert_allclose(cal.detach().numpy(), (base - damp).detach().numpy(), atol=1e-6)

    rng = np.random.default_rng(19)
    nx = rng.normal(size=(5, 23)).astype(np.float32)
    nt = np.array([0, 1, 2, 3, 5], dtype=np.int64)
    es = np.array([0, 1, 0, 3], dtype=np.int64)
    ed = np.array([1, 2, 3, 4], dtype=np.int64)
    er = np.array([0, 1, 2, 4], dtype=np.int64)
    g_tuple = (nx, nt, es, ed, er)
    feed_graph = collate_v4_numpy_feed(rng.normal(size=(1, 29)).astype(np.float32), [g_tuple])
    feed_empty = collate_v4_numpy_feed(rng.normal(size=(1, 29)).astype(np.float32), [None])
    mixed_feed = collate_v4_numpy_feed(rng.normal(size=(2, 29)).astype(np.float32), [g_tuple, None])
    with pytest.raises(ValueError, match="candidate_export_must_not_write_under_production"):
        export_candidate_v4_onnx(model, REPO_ROOT / "production" / "models" / "should_fail.onnx", [feed_graph])
    with pytest.raises(ValueError, match="candidate_export_outside_allowed_root"):
        export_candidate_v4_onnx(model, tmp_path / "outside.onnx", [feed_graph], allowed_root=tmp_path / "allowed_only")

    report = export_candidate_v4_onnx(
        model, tmp_path / "candidate_v4_1.onnx", [feed_graph, feed_empty, mixed_feed], allowed_root=tmp_path
    )
    assert report["opset"] == 17
    assert report["control_flow_ops"] == []
    assert report["max_logit_diff"] < 1e-5

    # Weighted p_base variant: clamp <= 3.8, low-p_base preservation, strict monotonicity, detached aux grads, ORT parity
    w_cfg = TransGraphV4Config(tab_dim=29, enable_consensus_gate=True, consensus_gate_variant="pbase_weighted")
    w_model = PDFTransGraphV4(w_cfg).eval()
    assert w_cfg.consensus_gate_variant == "pbase_weighted"
    w_scale = float(torch.clamp(torch.nn.functional.softplus(w_model.consensus_log_scale.detach()), max=3.8).item())
    assert 2.8 < w_scale < 3.0

    # Test low-p_base tail preservation vs high-p_base alarm damping
    z_low_high = torch.tensor([-3.89, 2.20], dtype=torch.float32, requires_grad=True)
    lt_2 = torch.tensor([_logit(0.001), _logit(0.001)], dtype=torch.float32, requires_grad=True)
    lg_2 = torch.tensor([_logit(0.95), _logit(0.95)], dtype=torch.float32, requires_grad=True)
    li_2 = torch.tensor([_logit(0.04), _logit(0.04)], dtype=torch.float32, requires_grad=True)
    m_2 = torch.tensor([True, True], dtype=torch.bool)
    cal_w, damp_w = w_model.apply_consensus_gate(z_low_high, lt_2, lg_2, li_2, m_2)
    assert float(damp_w[0].item()) < 0.08
    assert float(damp_w[1].item()) > 2.0
    cal_w.sum().backward()
    assert lt_2.grad is None or float(lt_2.grad.abs().max().item()) == 0.0
    assert lg_2.grad is None or float(lg_2.grad.abs().max().item()) == 0.0
    assert li_2.grad is None or float(li_2.grad.abs().max().item()) == 0.0
    np.testing.assert_allclose(z_low_high.grad.detach().numpy(), [1.0, 1.0], atol=1e-6)
    assert w_model.consensus_log_scale.grad is not None and float(w_model.consensus_log_scale.grad.abs().item()) > 0.0

    # Clamp saturation at 3.8 + strict monotonicity across representable grid
    with torch.no_grad():
        w_model.consensus_log_scale.fill_(20.0)
    z_grid = torch.linspace(-10.0, 10.0, 201, dtype=torch.float32)
    lt_g = torch.full_like(z_grid, _logit(0.0001))
    lg_g = torch.full_like(z_grid, _logit(0.9999))
    li_g = torch.full_like(z_grid, _logit(0.0001))
    cal_grid, damp_grid = w_model.apply_consensus_gate(
        z_grid, lt_g, lg_g, li_g, torch.ones_like(z_grid, dtype=torch.bool)
    )
    assert float(damp_grid.max().item()) <= 3.8 + 1e-5
    assert bool((torch.diff(cal_grid) > 0.0).all().item())

    # Restore scale to realistic 2.8 and check candidate ONNX opset-17 ORT parity
    with torch.no_grad():
        w_model.consensus_log_scale.fill_(2.8)
    w_report = export_candidate_v4_onnx(
        w_model, tmp_path / "candidate_v4_1_weighted.onnx", [feed_graph, feed_empty, mixed_feed], allowed_root=tmp_path
    )
    assert w_report["opset"] == 17
    assert w_report["control_flow_ops"] == []
    assert w_report["max_logit_diff"] < 1e-5


def test_v4_1_benign_augmentations_contracts() -> None:
    from scripts.lab.qualify_v4_1_candidate import evaluate_subset_b_hard_floor
    from scripts.lab.train_eval_transgraph_v4 import (
        ARM_SPECS,
        IDX,
        MAX_NODES,
        V4_1_MODEL,
        format_view,
        pack_graph,
        packed_action_ir,
        rechunk_post_aug_indices,
    )

    # Refined v4.1 arm uses the clean gate-disabled v4 parameter schema
    v4_1_opts, v4_1_mono = ARM_SPECS[V4_1_MODEL]
    assert v4_1_opts == {} and v4_1_mono is True
    assert not hasattr(PDFTransGraphV4(TransGraphV4Config(tab_dim=29, **v4_1_opts)), "consensus_log_scale")

    rng = np.random.default_rng(123)
    raw = np.zeros((7, 73), dtype=np.float32)
    raw[:, IDX["lexical_obj"]] = 20.0
    raw[:, IDX["lexical_endobj"]] = 20.0
    raw[:, IDX["lexical_stream"]] = 4.0
    raw[:, IDX["lexical_endstream"]] = 4.0
    raw[:, IDX["raw_size_bytes"]] = 50000.0
    raw_orig = raw.copy()

    g_ben = pack_graph(
        (
            rng.normal(size=(6, 23)).astype(np.float32),
            np.array([0, 1, 2, 6, 8, 8], dtype=np.int64),
            np.array([0, 1, 2, 0], dtype=np.int64),
            np.array([1, 2, 3, 4], dtype=np.int64),
            np.array([0, 1, 6, 7], dtype=np.int64),
        )
    )
    g_ben_no_obj = pack_graph(
        (
            rng.normal(size=(4, 23)).astype(np.float32),
            np.array([0, 1, 2, 6], dtype=np.int64),
            np.array([0, 1, 2], dtype=np.int64),
            np.array([1, 2, 3], dtype=np.int64),
            np.array([0, 1, 6], dtype=np.int64),
        )
    )
    g_action_script = pack_graph(
        (
            rng.normal(size=(5, 23)).astype(np.float32),
            np.array([0, 1, 3, 5, 8], dtype=np.int64),
            np.array([0, 0, 2, 0], dtype=np.int64),
            np.array([1, 2, 3, 4], dtype=np.int64),
            np.array([0, 2, 4, 7], dtype=np.int64),
        )
    )
    g_no_catalog = pack_graph(
        (
            rng.normal(size=(4, 23)).astype(np.float32),
            np.array([1, 2, 6, 8], dtype=np.int64),
            np.array([0, 1], dtype=np.int64),
            np.array([1, 2], dtype=np.int64),
            np.array([1, 6], dtype=np.int64),
        )
    )
    g_full = pack_graph(
        (
            rng.normal(size=(MAX_NODES, 23)).astype(np.float32),
            np.array([0, *([8] * (MAX_NODES - 1))], dtype=np.int64),
            np.array([0], dtype=np.int64),
            np.array([1], dtype=np.int64),
            np.array([7], dtype=np.int64),
        )
    )
    g_one_slot = pack_graph(
        (
            rng.normal(size=(MAX_NODES - 1, 23)).astype(np.float32),
            np.array([0, *([8] * (MAX_NODES - 2))], dtype=np.int64),
            np.array([0], dtype=np.int64),
            np.array([1], dtype=np.int64),
            np.array([7], dtype=np.int64),
        )
    )
    graphs = [g_ben, g_action_script, None, g_no_catalog, g_full, g_one_slot, g_ben_no_obj]
    ir, act = packed_action_ir(graphs)
    can_lin = np.ones((7,), dtype=bool)
    fs_row_a = np.array([0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, *([1.0] * 16)], dtype=np.float32)
    fs_row_b = np.array([4.36, 1.0, 0.0, 0.0, 1.0, 0.0, 0.0, *([0.0] * 16)], dtype=np.float32)
    pool = np.stack([fs_row_a, fs_row_b], axis=0)

    # Symmetric filespec augmentation applies to both benign and action/script rows, skipping None/no-cat/full
    p1, ir1, act1, g1, att1 = format_view(
        raw,
        can_lin,
        ir,
        act,
        graphs,
        np.random.default_rng(7),
        drop_prob=0.0,
        attach_aug_prob=1.0,
        filespec_pool=pool,
        return_att_mask=True,
    )
    np.testing.assert_array_equal(raw, raw_orig)
    assert att1.tolist() == [True, True, False, False, False, True, True]
    assert g1[2] is None and g1[3] is g_no_catalog and g1[4] is g_full
    # Full graph must not get attachment counters
    assert float(p1[4, IDX["lexical_EmbeddedFile"]]) == 0.0
    # One-slot graph adds exactly 1 filespec node and increments EmbeddedFile by 1
    assert len(g1[5][0]) == MAX_NODES and int((g1[5][1] == 7).sum()) == 1
    assert int(p1[5, IDX["lexical_EmbeddedFile"]]) == 1
    # Row 1 (action+script with nt=8): preserves original nodes, exact pool bootstrap, rel=7 from nt=8, canonical IR match
    nx_1, nt_1, es_1, ed_1, er_1 = g1[1][:5]
    assert int((nt_1 == 3).sum()) == 1 and int((nt_1 == 5).sum()) == 1 and int((nt_1 == 7).sum()) >= 8
    assert int(p1[1, IDX["lexical_EmbeddedFile"]]) == int((nt_1 == 7).sum())
    for row in nx_1[nt_1 == 7]:
        assert np.array_equal(row, fs_row_a) or np.array_equal(row, fs_row_b)
    new_e1 = nt_1[ed_1] == 7
    assert bool((er_1[new_e1] == 7).all()) and bool((nt_1[es_1[new_e1]] == 8).all())
    canon_ir_1, canon_act_1 = packed_action_ir([g1[1]])
    np.testing.assert_allclose(ir1[1], canon_ir_1[0], atol=1e-6)
    assert bool(act1[1]) is bool(canon_act_1[0])
    # Row 6 (no nt=8): rel=7 falls back to catalog (nt=0)
    _, nt_6, es_6, ed_6, er_6 = g1[6][:5]
    new_e6 = nt_6[ed_6] == 7
    assert new_e6.any() and bool((er_6[new_e6] == 7).all()) and bool((nt_6[es_6[new_e6]] == 0).all())
    assert np.isfinite(p1).all()

    # Legacy 4-tuple path (filespec_pool=None) remains intact and deterministic
    leg_a = format_view(raw, can_lin, ir, act, graphs, np.random.default_rng(11), drop_prob=0.0, attach_aug_prob=0.5)
    leg_b = format_view(raw, can_lin, ir, act, graphs, np.random.default_rng(11), drop_prob=0.0, attach_aug_prob=0.5)
    assert len(leg_a) == 4
    np.testing.assert_array_equal(leg_a[0], leg_b[0])

    # Post-augmentation rechunking & logical-batch chunk-loss equivalence across unequal chunks
    clean_mix = [g_ben] * 40
    aug_mix = [g_ben] * 20 + [g_full] * 20
    chunks = rechunk_post_aug_indices(clean_mix, aug_mix)
    np.testing.assert_array_equal(np.sort(np.concatenate(chunks)), np.arange(40))
    for ch in chunks:
        mx = max(len(aug_mix[int(i)][0]) for i in ch)
        assert len(ch) <= (32 if mx <= 160 else 16)
    s_logits = torch.linspace(-2.0, 2.0, 40)
    t_logits = torch.linspace(1.5, -1.5, 40)
    mask_uneven = np.zeros(40, dtype=bool)
    mask_uneven[[0, 1, 2, 25]] = True
    full_loss = 0.25 * ((s_logits[mask_uneven].sigmoid() - t_logits[mask_uneven].sigmoid()) ** 2).mean()
    chunked_loss = sum(
        (0.25 / float(mask_uneven.sum()))
        * ((s_logits[ch][mask_uneven[ch]].sigmoid() - t_logits[ch][mask_uneven[ch]].sigmoid()) ** 2).sum()
        for ch in chunks
        if mask_uneven[ch].any()
    )
    assert abs(float(full_loss) - float(chunked_loss)) < 1e-6

    # Legacy TransGraphV4Config.to_dict() omits gate keys when disabled to preserve byte-identical v4 configs
    leg_dict = TransGraphV4Config(tab_dim=29).to_dict()
    assert "enable_consensus_gate" not in leg_dict and "consensus_gate_variant" not in leg_dict
    gated_dict = TransGraphV4Config(
        tab_dim=29, enable_consensus_gate=True, consensus_gate_variant="pbase_weighted"
    ).to_dict()
    assert gated_dict["enable_consensus_gate"] is True and gated_dict["consensus_gate_variant"] == "pbase_weighted"

    # Qualifier destination validation rejects aliasing standalone hard floors or escaping run dir
    import pytest
    from scripts.lab.qualify_v4_1_candidate import (
        STANDALONE_FLOOR_FILENAME,
        V4_SEED42_C1_V2_MAX_PROB,
        resolve_qualification_paths,
    )
    from scripts.lab.train_eval_transgraph_v4 import compute_val_select_score

    fake_run = REPO_ROOT / "reports" / "experiments" / "transgraph_v4_1" / "dummy_run"
    with pytest.raises(ValueError, match="combined_output_aliases_standalone_hard_floors"):
        resolve_qualification_paths(fake_run, STANDALONE_FLOOR_FILENAME)
    with pytest.raises(ValueError, match="qualification_output_collides_with_reserved_artifact"):
        resolve_qualification_paths(fake_run, "metrics.json")
    with pytest.raises(ValueError, match="qualification_output_collides_with_reserved_artifact"):
        resolve_qualification_paths(fake_run, "locked_methodology.json")
    with pytest.raises(ValueError, match="qualification_outputs_alias_each_other"):
        resolve_qualification_paths(fake_run, "candidate_pdf_transgraph_v4_1_seed42.onnx")
    with pytest.raises(ValueError, match="qualification_output_outside_run"):
        resolve_qualification_paths(fake_run, "../escape.json")
    s_p, c_p, o_p = resolve_qualification_paths(fake_run, "qualification_and_external_6model.json")
    assert s_p.name == STANDALONE_FLOOR_FILENAME and c_p.parent == fake_run.resolve() and o_p.suffix == ".onnx"

    # Qualifier hard floor must fail if a non-representative FP, missing, nonfinite, or duplicate identity occurs

    ok_clean, v_clean = evaluate_subset_b_hard_floor(["a", "b"], {"a": 0.01, "b": 0.02}, 0.05, expected_count=2)
    assert (
        ok_clean is True
        and v_clean["max_probability"] == 0.02
        and v_clean["max_probability"] < V4_SEED42_C1_V2_MAX_PROB
    )
    ok_nonrep_fp, v_fp = evaluate_subset_b_hard_floor(["a", "b"], {"a": 0.01, "b": 0.06}, 0.05, expected_count=2)
    assert ok_nonrep_fp is False and v_fp["observed_events"] == 1
    ok_missing, v_miss = evaluate_subset_b_hard_floor(["a", "b"], {"a": 0.01}, 0.05, expected_count=2)
    assert ok_missing is False and v_miss["missing_count"] == 1 and v_miss["max_probability"] is None
    ok_dup, v_dup = evaluate_subset_b_hard_floor(["a", "a"], {"a": 0.01}, 0.05, expected_count=2)
    assert ok_dup is False and v_dup["distinct_required"] == 1 and v_dup["max_probability"] is None
    ok_nan, v_nan = evaluate_subset_b_hard_floor(["a", "b"], {"a": 0.01, "b": float("nan")}, 0.05, expected_count=2)
    assert ok_nan is False and v_nan["nonfinite_count"] == 1 and v_nan["max_probability"] is None

    # Val_Select BCE tie-breaker prefers sharper calibrated epoch when rank-only AP ties at 1.0
    sel_y = np.array([0, 0, 1, 1], dtype=np.int64)
    sel_bc = np.array([True, True, True, True], dtype=bool)
    sel_supp = np.array([True, False, False, False], dtype=bool)
    early_logits = np.array([-0.4, -0.4, 0.4, 0.4], dtype=np.float32)
    conv_logits = np.array([-4.0, -4.0, 4.0, 4.0], dtype=np.float32)
    s_early_leg, _ = compute_val_select_score(early_logits, sel_y, sel_bc, sel_supp, bce_weight=0.0)
    s_conv_leg, _ = compute_val_select_score(conv_logits, sel_y, sel_bc, sel_supp, bce_weight=0.0)
    s_early_bce, bce_e = compute_val_select_score(early_logits, sel_y, sel_bc, sel_supp, bce_weight=0.05)
    s_conv_bce, bce_c = compute_val_select_score(conv_logits, sel_y, sel_bc, sel_supp, bce_weight=0.05)
    assert abs(s_early_leg - s_conv_leg) < 1e-12
    assert bce_c < bce_e and s_conv_bce > s_early_bce


def test_candidate_v4_1_scanner_constructors_and_fail_closed_guards(tmp_path, monkeypatch) -> None:
    import hashlib
    import json
    import shutil
    import sys

    import pytest

    if str(REPO_ROOT / "production") not in sys.path:
        sys.path.insert(0, str(REPO_ROOT / "production"))
    from scripts.lab.verify_v4_1_real_pdfs import _validate_non_production_output_path

    from malpdf.scanner.conformal import MondrianConformalEvaluator, scaler_arrays_digest
    from malpdf.scanner.engine import CANONICAL_V4_MODEL_PATH, MalPDFScannerEngine
    from onnx_engine import ONNXMalPDFScannerEngine

    distinct_v4_copy = tmp_path / "distinct_override_v4.onnx"
    shutil.copyfile(REPO_ROOT / "production/models/pdf_transgraph_v4.onnx", distinct_v4_copy)
    default_ort = ONNXMalPDFScannerEngine()
    assert default_ort.is_v4 and default_ort.conformal is not None
    explicit_ort = ONNXMalPDFScannerEngine(model_path=distinct_v4_copy)
    assert explicit_ort.is_v4 and explicit_ort.conformal is not None and explicit_ort.model_path == distinct_v4_copy
    monkeypatch.setenv("MALPDF_ONNX_MODEL_PATH", str(distinct_v4_copy))
    env_ort = ONNXMalPDFScannerEngine()
    assert env_ort.is_v4 and env_ort.conformal is not None and env_ort.model_path == distinct_v4_copy
    monkeypatch.delenv("MALPDF_ONNX_MODEL_PATH", raising=False)

    with pytest.raises(ValueError, match="output_path_inside_production"):
        _validate_non_production_output_path(REPO_ROOT / "production/models/pdf_transgraph_v4.onnx")

    # Partial argument combinations must fail closed
    with pytest.raises(ValueError, match="candidate_conformal_requires_v4_contract"):
        ONNXMalPDFScannerEngine(conformal_dir=tmp_path)
    with pytest.raises(ValueError, match="candidate_conformal_requires_v4_contract"):
        MalPDFScannerEngine(device="cpu", conformal_dir=tmp_path)
    with pytest.raises(ValueError, match="candidate_v4_contract_requires_explicit_model_path"):
        ONNXMalPDFScannerEngine(v4_contract_path=tmp_path / "missing.json")
    with pytest.raises(ValueError, match="candidate_v4_contract_requires_explicit_model_path"):
        MalPDFScannerEngine(device="cpu", v4_contract_path=tmp_path / "missing.json")

    # Build a synthetic candidate bundle in tmp_path from real v4 contract/weights to test strict checks
    base_contract = json.loads((REPO_ROOT / "configs/transgraph_v4_contract.json").read_text(encoding="utf-8"))
    npz_path = CANONICAL_V4_MODEL_PATH
    onnx_src = REPO_ROOT / "production/models/pdf_transgraph_v4.onnx"
    cand_onnx = tmp_path / "cand_v4_1.onnx"
    shutil.copyfile(onnx_src, cand_onnx)
    onnx_sha = hashlib.sha256(cand_onnx.read_bytes()).hexdigest()
    npz_sha = hashlib.sha256(npz_path.read_bytes()).hexdigest()
    arr_sha = scaler_arrays_digest(np.asarray(base_contract["center"]), np.asarray(base_contract["scale"]))

    ev = MondrianConformalEvaluator(
        ncm_benign=(0.001, 0.01, 0.05),
        ncm_malicious=(0.001, 0.02, 0.08),
        alpha_benign=0.01,
        alpha_malicious=0.01,
        metadata={
            "weights_npz_sha256": npz_sha,
            "onnx_sha256": onnx_sha,
            "scaler_arrays_sha256": arr_sha,
            "temperature": 1.125,
        },
    )
    conf_file = tmp_path / "conformal_calibration_v4_1.json"
    conf_raw = (
        json.dumps(
            {
                "ncm_benign": list(ev.ncm_benign),
                "ncm_malicious": list(ev.ncm_malicious),
                "alpha_benign": ev.alpha_benign,
                "alpha_malicious": ev.alpha_malicious,
                "metadata": ev.metadata,
            },
            indent=2,
        )
        + "\n"
    ).encode("utf-8")
    conf_file.write_bytes(conf_raw)
    conf_sha = hashlib.sha256(conf_raw).hexdigest()

    cand_contract = {
        **base_contract,
        "model_name": "pdf_transgraph_v4_1",
        "model_display_name": "PDF-TransGraph v4.1",
        "temperature": 1.125,
        "decision_threshold": 0.146,
        "weights_npz_sha256": npz_sha,
        "onnx_sha256": onnx_sha,
        "scaler_arrays_sha256": arr_sha,
        "conformal_calibration_filename": "conformal_calibration_v4_1.json",
        "conformal_calibration_sha256": conf_sha,
    }
    cand_contract_path = tmp_path / "transgraph_v4_1_contract.json"
    cand_contract_path.write_bytes((json.dumps(cand_contract, indent=2) + "\n").encode("utf-8"))

    cand_pt = MalPDFScannerEngine(
        model_path=npz_path, device="cpu", v4_contract_path=cand_contract_path, conformal_dir=tmp_path
    )
    cand_ort = ONNXMalPDFScannerEngine(
        model_path=cand_onnx, v4_contract_path=cand_contract_path, conformal_dir=tmp_path
    )
    assert cand_pt.model_version == "PDF-TransGraph v4.1" and cand_ort.model_version == "PDF-TransGraph v4.1"
    ben_bytes = (REPO_ROOT / "tests/fixtures/real_benign_document.pdf").read_bytes()
    r_pt = cand_pt.scan_bytes(ben_bytes, explain=False)
    r_ort = cand_ort.scan_bytes(ben_bytes, explain=False)
    assert abs(float(r_pt.raw_model_probability) - float(r_ort.raw_model_probability)) < 1e-5

    # Tampered scaler center must fail closed even when file digests look intact
    bad_scaler = {**cand_contract, "center": [float(cand_contract["center"][0]) + 1.0, *cand_contract["center"][1:]]}
    bad_scaler_p = tmp_path / "bad_scaler_contract.json"
    bad_scaler_p.write_bytes((json.dumps(bad_scaler) + "\n").encode("utf-8"))
    with pytest.raises(ValueError, match="candidate_scaler_arrays_mismatch"):
        ONNXMalPDFScannerEngine(model_path=cand_onnx, v4_contract_path=bad_scaler_p, conformal_dir=tmp_path)

    # Path-escape conformal filename must fail closed without touching parent dirs
    bad_escape = {**cand_contract, "conformal_calibration_filename": "../escape.json"}
    bad_escape_p = tmp_path / "bad_escape_contract.json"
    bad_escape_p.write_bytes((json.dumps(bad_escape) + "\n").encode("utf-8"))
    with pytest.raises(ValueError, match="invalid_candidate_conformal_filename"):
        ONNXMalPDFScannerEngine(model_path=cand_onnx, v4_contract_path=bad_escape_p, conformal_dir=tmp_path)

    # Wrong ONNX SHA must fail closed
    bad_onnx = {**cand_contract, "onnx_sha256": "0" * 64}
    bad_onnx_p = tmp_path / "bad_onnx_contract.json"
    bad_onnx_p.write_bytes((json.dumps(bad_onnx) + "\n").encode("utf-8"))
    with pytest.raises(ValueError, match="candidate_binary_onnx_sha256_mismatch"):
        ONNXMalPDFScannerEngine(model_path=cand_onnx, v4_contract_path=bad_onnx_p, conformal_dir=tmp_path)

    # CRLF raw-byte mutation on candidate conformal file must fail exact-byte SHA check (zero fallback to production/)
    crlf_dir = tmp_path / "crlf_conf"
    crlf_dir.mkdir()
    (crlf_dir / "conformal_calibration_v4_1.json").write_bytes(conf_raw.replace(b"\n", b"\r\n"))
    with pytest.raises(ValueError, match="conformal_calibration_sha256_mismatch"):
        ONNXMalPDFScannerEngine(model_path=cand_onnx, v4_contract_path=cand_contract_path, conformal_dir=crlf_dir)

    # Passing legacy scaler_path in candidate v4 mode must fail closed instead of falling back
    with pytest.raises(ValueError, match="candidate_v4_rejects_legacy_scaler_path"):
        ONNXMalPDFScannerEngine(
            model_path=cand_onnx,
            scaler_path=tmp_path / "nonexistent_scaler.json",
            v4_contract_path=cand_contract_path,
            conformal_dir=tmp_path,
        )

    # Reusing calibration fitted on different scaler arrays must fail closed even when contract arrays & SHA match each other
    re_center = [float(cand_contract["center"][0]) + 2.0, *cand_contract["center"][1:]]
    re_arr_sha = scaler_arrays_digest(np.asarray(re_center), np.asarray(cand_contract["scale"]))
    re_contract = {**cand_contract, "center": re_center, "scaler_arrays_sha256": re_arr_sha}
    re_contract_p = tmp_path / "re_scaler_contract.json"
    re_contract_p.write_bytes((json.dumps(re_contract) + "\n").encode("utf-8"))
    with pytest.raises(ValueError, match="candidate_conformal_scaler_arrays_mismatch"):
        ONNXMalPDFScannerEngine(model_path=cand_onnx, v4_contract_path=re_contract_p, conformal_dir=tmp_path)

    # Candidate ONNX referencing external tensor data must be rejected before InferenceSession construction
    import onnx
    from onnx.external_data_helper import convert_model_to_external_data

    ext_model = onnx.load(str(cand_onnx))
    convert_model_to_external_data(
        ext_model, all_tensors_to_one_file=True, location="ext_weights.bin", size_threshold=0
    )
    ext_onnx_p = tmp_path / "ext_cand.onnx"
    onnx.save_model(ext_model, str(ext_onnx_p))
    ext_sha = hashlib.sha256(ext_onnx_p.read_bytes()).hexdigest()
    ext_conf_raw = (
        json.dumps(
            {
                "ncm_benign": list(ev.ncm_benign),
                "ncm_malicious": list(ev.ncm_malicious),
                "alpha_benign": ev.alpha_benign,
                "alpha_malicious": ev.alpha_malicious,
                "metadata": {**ev.metadata, "onnx_sha256": ext_sha},
            }
        )
        + "\n"
    ).encode("utf-8")
    ext_conf_dir = tmp_path / "ext_conf"
    ext_conf_dir.mkdir()
    (ext_conf_dir / "conformal_calibration_v4_1.json").write_bytes(ext_conf_raw)
    ext_contract = {
        **cand_contract,
        "onnx_sha256": ext_sha,
        "conformal_calibration_sha256": hashlib.sha256(ext_conf_raw).hexdigest(),
    }
    ext_contract_p = tmp_path / "ext_contract.json"
    ext_contract_p.write_bytes((json.dumps(ext_contract) + "\n").encode("utf-8"))
    with pytest.raises(ValueError, match="candidate_onnx_external_data_rejected"):
        ONNXMalPDFScannerEngine(model_path=ext_onnx_p, v4_contract_path=ext_contract_p, conformal_dir=ext_conf_dir)

    from onnx import TensorProto, helper

    from malpdf.scanner.conformal import reject_onnx_external_data_bytes

    def _encode_varint(v: int) -> bytes:
        out = bytearray()
        while True:
            b = v & 0x7F
            v >>= 7
            if v:
                out.append(b | 0x80)
            else:
                out.append(b)
                return bytes(out)

    # 5-byte tag overflowing uint32 whose low 32 bits alias TensorProto.external_data (field 13, wire 2)
    overflow_tag = _encode_varint((1 << 32) | ((13 << 3) | 2))
    assert len(overflow_tag) == 5
    malformed_tensor = overflow_tag + b"\x00"
    malformed_graph = b"\x2a" + _encode_varint(len(malformed_tensor)) + malformed_tensor
    malformed_model_5b = b"\x3a" + _encode_varint(len(malformed_graph)) + malformed_graph
    with pytest.raises(ValueError, match="invalid_onnx_protobuf_field"):
        reject_onnx_external_data_bytes(malformed_model_5b)

    # >5-byte tag varint must fail closed at wire decode
    six_byte_tag = _encode_varint((1 << 36) | ((13 << 3) | 2))
    assert len(six_byte_tag) == 6
    malformed_graph_6b = b"\x2a" + _encode_varint(len(six_byte_tag) + 1) + six_byte_tag + b"\x00"
    malformed_model_6b = b"\x3a" + _encode_varint(len(malformed_graph_6b)) + malformed_graph_6b
    with pytest.raises(ValueError, match="invalid_onnx_protobuf_wire"):
        reject_onnx_external_data_bytes(malformed_model_6b)

    # External tensor nested inside a NodeProto subgraph attribute (If.then_branch) must fail closed
    ext_sub_tensor = TensorProto(
        name="sub_ext_w",
        data_type=TensorProto.FLOAT,
        dims=[1],
        data_location=TensorProto.EXTERNAL,
    )
    kv = ext_sub_tensor.external_data.add()
    kv.key = "location"
    kv.value = "nested_weights.bin"
    then_graph = helper.make_graph(
        [helper.make_node("Identity", ["sub_ext_w"], ["y_out"])],
        "then_sub",
        [],
        [helper.make_tensor_value_info("y_out", TensorProto.FLOAT, [1])],
        initializer=[ext_sub_tensor],
    )
    else_t = helper.make_tensor("sub_inline_w", TensorProto.FLOAT, [1], [1.0])
    else_graph = helper.make_graph(
        [helper.make_node("Identity", ["sub_inline_w"], ["y_out"])],
        "else_sub",
        [],
        [helper.make_tensor_value_info("y_out", TensorProto.FLOAT, [1])],
        initializer=[else_t],
    )
    nested_model = helper.make_model(
        helper.make_graph(
            [helper.make_node("If", ["cond_in"], ["y_out"], then_branch=then_graph, else_branch=else_graph)],
            "outer_graph",
            [helper.make_tensor_value_info("cond_in", TensorProto.BOOL, [])],
            [helper.make_tensor_value_info("y_out", TensorProto.FLOAT, [1])],
        )
    )
    nested_onnx_p = tmp_path / "nested_ext.onnx"
    nested_bytes = nested_model.SerializeToString()
    nested_onnx_p.write_bytes(nested_bytes)
    nested_sha = hashlib.sha256(nested_bytes).hexdigest()
    nested_conf_raw = (
        json.dumps(
            {
                "ncm_benign": list(ev.ncm_benign),
                "ncm_malicious": list(ev.ncm_malicious),
                "alpha_benign": ev.alpha_benign,
                "alpha_malicious": ev.alpha_malicious,
                "metadata": {**ev.metadata, "onnx_sha256": nested_sha},
            }
        )
        + "\n"
    ).encode("utf-8")
    nested_conf_dir = tmp_path / "nested_conf"
    nested_conf_dir.mkdir()
    (nested_conf_dir / "conformal_calibration_v4_1.json").write_bytes(nested_conf_raw)
    nested_contract_p = tmp_path / "nested_contract.json"
    nested_contract_p.write_bytes(
        (
            json.dumps(
                {
                    **cand_contract,
                    "onnx_sha256": nested_sha,
                    "conformal_calibration_sha256": hashlib.sha256(nested_conf_raw).hexdigest(),
                }
            )
            + "\n"
        ).encode("utf-8")
    )
    with pytest.raises(ValueError, match="candidate_onnx_external_data_rejected"):
        ONNXMalPDFScannerEngine(
            model_path=nested_onnx_p, v4_contract_path=nested_contract_p, conformal_dir=nested_conf_dir
        )


def test_live_3127_publisher_scanner_contracts() -> None:
    import pytest
    from scripts.lab.verify_v4_1_live_3127_publisher_pdfs import (
        PINNED_MODEL_ARTIFACTS,
        _fallback_row,
        validate_scan_row,
    )

    assert len(PINNED_MODEL_ARTIFACTS) == 8
    entry = {
        "id": "arxiv-001",
        "source": "arxiv",
        "sha256": "5bfff6956efedcb442cca0defe19052c83c53a35096312798c258a7e514fb08d",
        "bytes": 793417,
    }
    fb = _fallback_row(entry, "worker_timeout", bytes_verified=True, scan_invoked=True)
    validate_scan_row(fb, entry)

    valid_scored = {
        **fb,
        "scan_completed": True,
        "status": "scored",
        "prediction_available": True,
        "verdict": "BENIGN",
        "raw_model_probability": 0.00142,
        "malware_probability": 0.00142,
        "score_source": "neural_calibrated",
        "confidence": "HIGH",
        "is_ood": False,
        "pages_count": 12,
        "latency_ms": 84.5,
        "conformal_state": "CERTIFIED_BENIGN",
        "prediction_set": ["BENIGN"],
        "p_benign": 0.125,
        "p_malicious": 0.0008,
        "reject_for_cdr": False,
        "policy_reject_for_cdr": False,
        "taxonomy_detected_count": 0,
    }
    validate_scan_row(valid_scored, entry)

    with pytest.raises(ValueError, match="prediction_without_completed_scan"):
        validate_scan_row({**valid_scored, "scan_completed": False}, entry)
    with pytest.raises(ValueError, match="expected_null_prob_when_unavailable"):
        validate_scan_row({**fb, "raw_model_probability": 0.25}, entry)
