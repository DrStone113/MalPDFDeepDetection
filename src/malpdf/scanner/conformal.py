from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import logging
import os
from pathlib import Path
import stat
from typing import Any

import numpy as np


@dataclass(frozen=True)
class MondrianConformalEvaluator:
    ncm_benign: tuple[float, ...]
    ncm_malicious: tuple[float, ...]
    alpha_benign: float = 0.01
    alpha_malicious: float = 0.01
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for name, field_name, scores, alpha in (
            ("ben", "ncm_benign", self.ncm_benign, self.alpha_benign),
            ("mal", "ncm_malicious", self.ncm_malicious, self.alpha_malicious),
        ):
            values = np.asarray(scores, dtype=np.float64)
            if values.ndim != 1 or not np.all((0 <= values) & (values <= 1)):
                raise ValueError("invalid_conformal_calibration_scores")
            if not 0 < alpha < 1:
                raise ValueError("invalid_conformal_alpha")
            ordered = np.sort(values)
            ordered.setflags(write=False)
            object.__setattr__(self, f"_{name}_sorted", ordered)
            object.__setattr__(self, field_name, tuple(ordered.tolist()))

    @classmethod
    def fit_from_calibration(
        cls,
        probs: np.ndarray,
        labels: np.ndarray,
        *,
        alpha_benign: float = 0.01,
        alpha_malicious: float = 0.01,
        metadata: dict[str, Any] | None = None,
    ) -> MondrianConformalEvaluator:
        probs = np.asarray(probs, dtype=np.float64)
        labels = np.asarray(labels)
        if probs.ndim != 1 or probs.shape != labels.shape or not np.isin(labels, (0, 1)).all():
            raise ValueError("invalid_conformal_calibration_labels")
        benign, malicious = probs[labels == 0], probs[labels == 1]
        if not benign.size or not malicious.size:
            raise ValueError("conformal_calibration_requires_both_classes")
        return cls(tuple(benign), tuple(1.0 - malicious), alpha_benign, alpha_malicious, dict(metadata or {}))

    def p_values(self, prob_malicious: float) -> tuple[float, float]:
        p = float(np.clip(prob_malicious, 0.0, 1.0))
        if not np.isfinite(p):
            raise ValueError("invalid_conformal_probability")
        b, m = self._ben_sorted, self._mal_sorted
        c0 = len(b) - np.searchsorted(b, p, side="left")
        c1 = len(m) - np.searchsorted(m, 1.0 - p, side="left")
        return float((c0 + 1) / (len(b) + 1)), float((c1 + 1) / (len(m) + 1))

    def evaluate(
        self,
        prob_malicious: float,
        *,
        has_observed_threat: bool = False,
        graph_tab_disagreement: float | None = None,
    ) -> dict[str, Any]:
        p_benign, p_malicious = self.p_values(prob_malicious)
        prediction_set = []
        if p_benign > self.alpha_benign and not has_observed_threat:
            prediction_set.append("BENIGN")
        if p_malicious > self.alpha_malicious or has_observed_threat:
            prediction_set.append("MALICIOUS")
        state = {
            ("BENIGN",): "CERTIFIED_BENIGN",
            ("MALICIOUS",): "CERTIFIED_MALICIOUS",
            ("BENIGN", "MALICIOUS"): "AMBIGUOUS_BOTH",
            (): "DRIFT_OOD_EMPTY",
        }[tuple(prediction_set)]
        result = {
            "alpha_benign": round(float(self.alpha_benign), 6),
            "alpha_malicious": round(float(self.alpha_malicious), 6),
            "p_benign": round(p_benign, 6),
            "p_malicious": round(p_malicious, 6),
            "credibility": round(max(p_benign, p_malicious), 6),
            "confidence": round(1.0 - min(p_benign, p_malicious), 6),
            "prediction_set": prediction_set,
            "conformal_state": state,
            "reject_for_cdr": len(prediction_set) != 1,
            "calibration_n_benign": len(self._ben_sorted),
            "calibration_n_malicious": len(self._mal_sorted),
        }
        if graph_tab_disagreement is not None:
            result["graph_tab_disagreement"] = round(float(graph_tab_disagreement), 6)
        return result

    def to_json_file(self, path: Path | str) -> None:
        payload = {
            "ncm_benign": self._ben_sorted.tolist(),
            "ncm_malicious": self._mal_sorted.tolist(),
            "alpha_benign": self.alpha_benign,
            "alpha_malicious": self.alpha_malicious,
            "metadata": self.metadata,
        }
        Path(path).write_text(
            json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n", encoding="utf-8"
        )

    @classmethod
    def from_json_file(cls, path: Path | str) -> MondrianConformalEvaluator:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        payload["ncm_benign"] = tuple(payload["ncm_benign"])
        payload["ncm_malicious"] = tuple(payload["ncm_malicious"])
        evaluator = cls(**payload)
        if not evaluator.ncm_benign or not evaluator.ncm_malicious or not isinstance(evaluator.metadata, dict):
            raise ValueError("invalid_conformal_calibration_file")
        return evaluator


def load_conformal_calibration(
    *config_dirs: Path,
    weights_sha256: str | None,
    temperature: float,
    expected_sha256: str | None = None,
    filenames: tuple[str, ...] = ("conformal_calibration_v4.json", "conformal_calibration_v3.json"),
) -> MondrianConformalEvaluator | None:
    if not weights_sha256:
        return None
    saw_sha_mismatch = False
    for directory in config_dirs:
        for filename in filenames:
            path = directory / filename
            try:
                if not path.is_file():
                    continue
                raw_bytes = path.read_bytes()
                if expected_sha256 is not None:
                    digest = hashlib.sha256(raw_bytes).hexdigest()
                    lf_digest = hashlib.sha256(raw_bytes.replace(b"\r\n", b"\n")).hexdigest()
                    if digest != expected_sha256 and lf_digest != expected_sha256:
                        saw_sha_mismatch = True
                        continue
                evaluator = MondrianConformalEvaluator.from_json_file(path)
                if evaluator.metadata.get("weights_npz_sha256") == weights_sha256 and np.isclose(
                    float(evaluator.metadata["temperature"]), temperature, rtol=0, atol=1e-9
                ):
                    return evaluator
            except (AttributeError, KeyError, OSError, TypeError, ValueError) as exc:
                logging.getLogger(__name__).warning("Ignoring invalid conformal calibration %s: %s", path, exc)
    if expected_sha256 is not None and saw_sha_mismatch:
        raise ValueError("conformal_calibration_sha256_mismatch")
    return None


def _has_reparse_or_symlink(path: Path) -> bool:
    cur = Path(path).absolute()
    for part in (cur, *cur.parents):
        try:
            if part.is_symlink() or (hasattr(part, "is_junction") and part.is_junction()):
                return True
            st = os.lstat(part)
            if stat.S_ISLNK(st.st_mode) or getattr(st, "st_reparse_tag", 0) != 0:
                return True
        except OSError:
            continue
    return False


def validate_candidate_regular_file(path: Path | str, label: str = "candidate_artifact") -> Path:
    raw_p = Path(path)
    if _has_reparse_or_symlink(raw_p):
        raise ValueError(f"{label}_link_rejected")
    resolved = raw_p.resolve()
    try:
        st = os.lstat(resolved)
    except OSError as exc:
        raise FileNotFoundError(f"{label}_unavailable: {resolved}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise FileNotFoundError(f"{label}_not_regular_file: {resolved}")
    return resolved


def validate_candidate_dir(path: Path | str, label: str = "candidate_dir") -> Path:
    raw_p = Path(path)
    if _has_reparse_or_symlink(raw_p):
        raise ValueError(f"{label}_link_rejected")
    resolved = raw_p.resolve()
    try:
        st = os.lstat(resolved)
    except OSError as exc:
        raise FileNotFoundError(f"{label}_unavailable: {resolved}") from exc
    if not stat.S_ISDIR(st.st_mode):
        raise FileNotFoundError(f"{label}_not_directory: {resolved}")
    return resolved


def scaler_arrays_digest(center: np.ndarray, scale: np.ndarray) -> str:
    c_arr = np.ascontiguousarray(np.asarray(center, dtype="<f8"))
    s_arr = np.ascontiguousarray(np.asarray(scale, dtype="<f8"))
    hasher = hashlib.sha256()
    hasher.update(c_arr.tobytes())
    hasher.update(s_arr.tobytes())
    return hasher.hexdigest()


def _iter_protobuf_fields(buf: memoryview) -> list[tuple[int, int, int | memoryview]]:
    out: list[tuple[int, int, int | memoryview]] = []
    pos = 0
    n = len(buf)
    while pos < n:
        tag = 0
        shift = 0
        tag_bytes = 0
        while True:
            if pos >= n or tag_bytes >= 5:
                raise ValueError("invalid_onnx_protobuf_wire")
            b = buf[pos]
            pos += 1
            tag_bytes += 1
            tag |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        if tag > 0xFFFFFFFF:
            raise ValueError("invalid_onnx_protobuf_field")
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num <= 0 or field_num > 0x1FFFFFFF:
            raise ValueError("invalid_onnx_protobuf_field")
        if wire_type == 0:
            val = 0
            shift = 0
            while True:
                if pos >= n or shift > 63:
                    raise ValueError("invalid_onnx_protobuf_varint")
                b = buf[pos]
                pos += 1
                if shift == 63 and (b & 0xFE) != 0:
                    raise ValueError("invalid_onnx_protobuf_varint")
                val |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            out.append((field_num, wire_type, val))
        elif wire_type == 1:
            if pos + 8 > n:
                raise ValueError("invalid_onnx_protobuf_fixed64")
            out.append((field_num, wire_type, buf[pos : pos + 8]))
            pos += 8
        elif wire_type == 2:
            length = 0
            shift = 0
            while True:
                if pos >= n or shift > 63:
                    raise ValueError("invalid_onnx_protobuf_length")
                b = buf[pos]
                pos += 1
                if shift == 63 and (b & 0xFE) != 0:
                    raise ValueError("invalid_onnx_protobuf_length")
                length |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            if pos + length > n:
                raise ValueError("invalid_onnx_protobuf_bytes")
            out.append((field_num, wire_type, buf[pos : pos + length]))
            pos += length
        elif wire_type == 5:
            if pos + 4 > n:
                raise ValueError("invalid_onnx_protobuf_fixed32")
            out.append((field_num, wire_type, buf[pos : pos + 4]))
            pos += 4
        else:
            raise ValueError("unsupported_onnx_protobuf_wire_type")
    return out


def reject_onnx_external_data_bytes(model_bytes: bytes) -> None:
    def _check_tensor(t_buf: memoryview) -> None:
        for fnum, wtype, val in _iter_protobuf_fields(t_buf):
            if fnum == 13 and wtype == 2:
                raise ValueError("candidate_onnx_external_data_rejected")
            if fnum == 14 and wtype == 0 and int(val) != 0:  # type: ignore[arg-type]
                raise ValueError("candidate_onnx_external_data_rejected")

    def _check_sparse(s_buf: memoryview) -> None:
        for fnum, wtype, val in _iter_protobuf_fields(s_buf):
            if fnum in (1, 2) and wtype == 2:
                _check_tensor(val)  # type: ignore[arg-type]

    def _check_attr(a_buf: memoryview) -> None:
        for fnum, wtype, val in _iter_protobuf_fields(a_buf):
            if wtype != 2:
                continue
            mv = val  # type: ignore[assignment]
            if fnum in (5, 10):
                _check_tensor(mv)  # type: ignore[arg-type]
            elif fnum in (6, 11):
                _check_graph(mv)  # type: ignore[arg-type]
            elif fnum in (22, 23):
                _check_sparse(mv)  # type: ignore[arg-type]

    def _check_node(n_buf: memoryview) -> None:
        for fnum, wtype, val in _iter_protobuf_fields(n_buf):
            if fnum == 5 and wtype == 2:
                _check_attr(val)  # type: ignore[arg-type]

    def _check_graph(g_buf: memoryview) -> None:
        for fnum, wtype, val in _iter_protobuf_fields(g_buf):
            if wtype != 2:
                continue
            if fnum == 1:
                _check_node(val)  # type: ignore[arg-type]
            elif fnum == 5:
                _check_tensor(val)  # type: ignore[arg-type]
            elif fnum == 15:
                _check_sparse(val)  # type: ignore[arg-type]

    saw_graph = False
    for fnum, wtype, val in _iter_protobuf_fields(memoryview(model_bytes)):
        if wtype != 2:
            continue
        if fnum == 7:
            saw_graph = True
            _check_graph(val)  # type: ignore[arg-type]
        elif fnum == 20:
            for tf_num, tf_w, tf_val in _iter_protobuf_fields(val):  # type: ignore[arg-type]
                if tf_num in (1, 2) and tf_w == 2:
                    _check_graph(tf_val)  # type: ignore[arg-type]
        elif fnum == 25:
            for fn_num, fn_w, fn_val in _iter_protobuf_fields(val):  # type: ignore[arg-type]
                if fn_num == 7 and fn_w == 2:
                    _check_node(fn_val)  # type: ignore[arg-type]
                elif fn_num == 11 and fn_w == 2:
                    _check_attr(fn_val)  # type: ignore[arg-type]
    if not saw_graph:
        raise ValueError("invalid_onnx_missing_graph")


def load_strict_candidate_conformal(
    conformal_dir: Path,
    *,
    contract: dict[str, Any],
    center: np.ndarray,
    scale: np.ndarray,
    temperature: float,
    onnx_sha256: str | None = None,
) -> tuple[MondrianConformalEvaluator, str]:
    resolved_dir = validate_candidate_dir(conformal_dir, "candidate_conformal_dir")
    expected_arrays_sha = contract.get("scaler_arrays_sha256")
    if not isinstance(expected_arrays_sha, str) or len(expected_arrays_sha) != 64:
        raise ValueError("missing_candidate_scaler_arrays_sha256")
    live_arrays_sha = scaler_arrays_digest(center, scale)
    if live_arrays_sha != expected_arrays_sha:
        raise ValueError("candidate_scaler_arrays_mismatch")
    conf_name = contract.get("conformal_calibration_filename")
    if (
        not isinstance(conf_name, str)
        or not conf_name
        or Path(conf_name).name != conf_name
        or conf_name in {".", ".."}
        or "/" in conf_name
        or "\\" in conf_name
    ):
        raise ValueError("invalid_candidate_conformal_filename")
    expected_conf_sha = contract.get("conformal_calibration_sha256")
    if not isinstance(expected_conf_sha, str) or len(expected_conf_sha) != 64:
        raise ValueError("missing_candidate_conformal_sha256")
    conf_path = validate_candidate_regular_file(resolved_dir / conf_name, "candidate_conformal_file")
    raw_bytes = conf_path.read_bytes()
    actual_conf_sha = hashlib.sha256(raw_bytes).hexdigest()
    if actual_conf_sha != expected_conf_sha:
        raise ValueError("conformal_calibration_sha256_mismatch")
    payload = json.loads(raw_bytes.decode("utf-8", errors="strict"))
    payload["ncm_benign"] = tuple(payload["ncm_benign"])
    payload["ncm_malicious"] = tuple(payload["ncm_malicious"])
    evaluator = MondrianConformalEvaluator(**payload)
    if not evaluator.ncm_benign or not evaluator.ncm_malicious or not isinstance(evaluator.metadata, dict):
        raise ValueError("invalid_conformal_calibration_file")
    weights_sha = contract.get("weights_npz_sha256")
    if not isinstance(weights_sha, str) or evaluator.metadata.get("weights_npz_sha256") != weights_sha:
        raise ValueError("candidate_conformal_weights_mismatch")
    if evaluator.metadata.get("scaler_arrays_sha256") != live_arrays_sha:
        raise ValueError("candidate_conformal_scaler_arrays_mismatch")
    if onnx_sha256 is not None and evaluator.metadata.get("onnx_sha256") != onnx_sha256:
        raise ValueError("candidate_conformal_onnx_sha256_mismatch")
    if not np.isclose(float(evaluator.metadata["temperature"]), float(temperature), rtol=0, atol=1e-9):
        raise ValueError("candidate_conformal_temperature_mismatch")
    return evaluator, actual_conf_sha
