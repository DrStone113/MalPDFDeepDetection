from __future__ import annotations

import io
from pathlib import Path

import pikepdf
import pymupdf as fitz
import pytest

import malpdf.cdr.engine as cdr_engine
from malpdf.cdr.engine import PDFDisarmer, _active_keys, _walk_indirect_ids
from malpdf.cdr.fixtures import ensure_real_fixtures, load_real_benign_bytes, load_real_threat_bytes
from malpdf.scanner.engine import MalPDFScannerEngine


def _extract_all_text(pdf_bytes: bytes) -> str:
    with fitz.open(stream=pdf_bytes, filetype="pdf") as doc:
        return "\n".join(page.get_text() for page in doc).strip()


def test_cdr_handles_indirect_scalars_in_object_table() -> None:
    with pikepdf.open(io.BytesIO(load_real_benign_bytes())) as pdf:
        pdf.Root.TestScalars = pikepdf.Array(
            [
                pdf.make_indirect(pikepdf.String("scalar-int-marker")),
                pdf.make_indirect(pikepdf.String("scalar-bool-marker")),
                pdf.make_indirect(pikepdf.String("reviewed fixture")),
            ]
        )
        pdf.Root.TestNested = pikepdf.Dictionary(
            Next=pikepdf.Dictionary(JS=pikepdf.String("app.alert('controlled-test');")),
        )
        buffer = io.BytesIO()
        pdf.save(buffer)
        raw = buffer.getvalue()
        for marker, scalar in ((b"(scalar-int-marker)", b"42"), (b"(scalar-bool-marker)", b"true")):
            assert raw.count(marker) == 1
            raw = raw.replace(marker, scalar.ljust(len(marker)))
    with pikepdf.open(io.BytesIO(raw)) as pdf:
        assert any(isinstance(obj, int) for obj in pdf.objects)

    cleaned, audit = PDFDisarmer().sanitize_bytes(raw)
    assert len(cleaned) > 0.8 * len(raw)
    assert audit.sanitized_pages == audit.original_pages
    assert len(_extract_all_text(cleaned)) > 0
    assert _extract_all_text(cleaned) == _extract_all_text(raw)
    assert audit.content_streams_preserved and audit.resources_preserved
    with pikepdf.open(io.BytesIO(cleaned)) as pdf:
        assert list(pdf.Root.TestScalars) == [42, True, "reviewed fixture"]
        assert "/JS" not in pdf.Root.TestNested.Next


def test_cdr_removes_direct_nested_action_without_changing_page_content() -> None:
    original = load_real_benign_bytes()
    with pikepdf.open(io.BytesIO(original)) as pdf:
        nested_action = pikepdf.Dictionary(
            S=pikepdf.Name("/URI"),
            URI=pikepdf.String("https://example.invalid"),
            Next=pikepdf.Dictionary(S=pikepdf.Name("/JavaScript"), JS=pikepdf.String("app.alert('controlled-test');")),
        )
        annotation = pikepdf.Dictionary(
            Type=pikepdf.Name("/Annot"),
            Subtype=pikepdf.Name("/Link"),
            Rect=pikepdf.Array([0, 0, 10, 10]),
            A=nested_action,
        )
        pdf.pages[0].obj.Annots = pikepdf.Array([annotation])
        buffer = io.BytesIO()
        pdf.save(buffer)
        raw = buffer.getvalue()
    cleaned, audit = PDFDisarmer().sanitize_bytes(raw)
    assert len(cleaned) > 0.8 * len(raw)
    assert audit.sanitized_pages == audit.original_pages
    assert len(_extract_all_text(cleaned)) > 0
    assert _extract_all_text(cleaned) == _extract_all_text(raw)
    with pikepdf.open(io.BytesIO(cleaned)) as pdf:
        action = pdf.pages[0].obj.Annots[0].A.Next
        assert "/JS" not in action
        assert action.get("/S") != pikepdf.Name("/JavaScript")


def test_cdr_disarmer_in_place_mutation_and_integrity() -> None:
    raw_bytes = load_real_threat_bytes()
    orig_text = _extract_all_text(raw_bytes)
    assert len(orig_text) > 100

    disarmer = PDFDisarmer()
    cleaned_bytes, audit = disarmer.sanitize_bytes(raw_bytes, file_name="real_threat_document.pdf")

    assert len(cleaned_bytes) > 0.8 * len(raw_bytes)
    assert audit.sanitized_pages == audit.original_pages
    assert audit.original_pages >= 2
    assert len(audit.removed_triggers) >= 1

    cleaned_text = _extract_all_text(cleaned_bytes)
    assert len(cleaned_text) > 100
    assert cleaned_text == orig_text

    with pikepdf.open(io.BytesIO(cleaned_bytes)) as pdf:
        assert len(pdf.pages) == audit.original_pages
        assert "/OpenAction" not in pdf.Root
        assert "/AA" not in pdf.Root
        if "/Names" in pdf.Root:
            assert "/JavaScript" not in pdf.Root["/Names"]


def test_cdr_disarm_benign_file_preserves_100_percent_content() -> None:
    raw_bytes = load_real_benign_bytes()
    orig_text = _extract_all_text(raw_bytes)
    assert len(orig_text) > 100

    disarmer = PDFDisarmer()
    cleaned_bytes, audit = disarmer.sanitize_bytes(raw_bytes, file_name="real_benign_document.pdf")

    assert len(cleaned_bytes) > 0.8 * len(raw_bytes)
    assert audit.sanitized_pages == audit.original_pages
    cleaned_text = _extract_all_text(cleaned_bytes)
    assert cleaned_text == orig_text


def test_cdr_disarm_file_workflow(tmp_path: Path) -> None:
    _, threat_fixture_path = ensure_real_fixtures()
    raw_bytes = threat_fixture_path.read_bytes()
    orig_text = _extract_all_text(raw_bytes)

    input_file = tmp_path / "threat_sample.pdf"
    input_file.write_bytes(raw_bytes)
    output_file = tmp_path / "threat_sample_sanitized.pdf"

    disarmer = PDFDisarmer()
    out_path, audit = disarmer.sanitize_file(input_file, output_path=output_file)

    assert out_path.exists()
    cleaned_bytes = out_path.read_bytes()
    assert len(cleaned_bytes) > 0.8 * len(raw_bytes)
    assert audit.file_name == "threat_sample.pdf"
    assert audit.sanitized_pages == audit.original_pages
    assert audit.disarm_latency_ms > 0.0
    assert _extract_all_text(cleaned_bytes) == orig_text


def test_cdr_disarmed_pdf_removes_scripts_without_inventing_a_verdict(tmp_path: Path) -> None:
    raw_pdf = load_real_threat_bytes()
    input_file = tmp_path / "raw_active.pdf"
    input_file.write_bytes(raw_pdf)

    disarmer = PDFDisarmer()
    sanitized_file = tmp_path / "disarmed.pdf"
    _, audit = disarmer.sanitize_file(input_file, output_path=sanitized_file)
    cleaned_bytes = sanitized_file.read_bytes()
    assert len(cleaned_bytes) > 0.8 * len(raw_pdf)
    assert audit.sanitized_pages == audit.original_pages
    assert len(_extract_all_text(cleaned_bytes)) > 0
    assert _extract_all_text(cleaned_bytes) == _extract_all_text(raw_pdf)

    scanner = MalPDFScannerEngine(device="cpu")
    raw_result = scanner.scan_file(input_file, explain=True)
    disarmed_result = scanner.scan_file(sanitized_file, explain=True)

    assert raw_result.verdict == "MALICIOUS"
    assert disarmed_result.verdict == "BENIGN"
    assert raw_result.malware_probability is not None
    assert disarmed_result.malware_probability is not None
    assert raw_result.malware_probability > disarmed_result.malware_probability
    assert len(raw_result.forensic_dossier["threat_scripts"]) > 0
    assert len(disarmed_result.forensic_dossier.get("threat_scripts", [])) == 0


def test_cdr_handles_unfilterable_dctdecode_image_streams_in_resources() -> None:
    raw_pdf = load_real_benign_bytes()
    orig_text = _extract_all_text(raw_pdf)
    with pikepdf.open(io.BytesIO(raw_pdf)) as pdf:
        jpeg_stream = pdf.make_stream(b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9")
        jpeg_stream["/Type"] = pikepdf.Name("/XObject")
        jpeg_stream["/Subtype"] = pikepdf.Name("/Image")
        jpeg_stream["/Width"] = 1
        jpeg_stream["/Height"] = 1
        jpeg_stream["/ColorSpace"] = pikepdf.Name("/DeviceRGB")
        jpeg_stream["/BitsPerComponent"] = 8
        jpeg_stream["/Filter"] = pikepdf.Name("/DCTDecode")
        for page in pdf.pages:
            if "/Resources" not in page.obj:
                page.obj["/Resources"] = pikepdf.Dictionary()
            if "/XObject" not in page.obj["/Resources"]:
                page.obj["/Resources"]["/XObject"] = pikepdf.Dictionary()
            page.obj["/Resources"]["/XObject"]["/ImLogo"] = jpeg_stream
        out = io.BytesIO()
        pdf.save(out)
        pdf_with_dct = out.getvalue()

    cleaned_bytes, audit = PDFDisarmer().sanitize_bytes(pdf_with_dct, file_name="report_with_logo.pdf")
    assert len(cleaned_bytes) > 0.8 * len(pdf_with_dct)
    assert audit.sanitized_pages == audit.original_pages
    cleaned_text = _extract_all_text(cleaned_bytes)
    assert len(cleaned_text) > 0
    assert cleaned_text == orig_text
    assert audit.content_streams_preserved is True
    assert audit.resources_preserved is True


def test_cdr_handles_large_scalar_arrays_and_shared_indirect_resources() -> None:
    expected_src = (Path(__file__).resolve().parents[1] / "src").resolve()
    assert Path(cdr_engine.__file__).resolve().is_relative_to(expected_src)

    raw_pdf = load_real_benign_bytes()
    orig_text = _extract_all_text(raw_pdf)
    with pikepdf.open(io.BytesIO(raw_pdf)) as pdf:
        shared_leaf = pdf.make_indirect(pikepdf.Dictionary(Type=pikepdf.Name("/MetadataNote"), Count=7))
        width_tables = pikepdf.Array([pdf.make_indirect(pikepdf.Array(list(range(5100)))) for _ in range(24)])
        pdf.Root["/TestScalarTables"] = width_tables
        pdf.Root["/TestSharedRefs"] = pikepdf.Array([shared_leaf] * 2000)
        pdf.Root["/OpenAction"] = pikepdf.Dictionary(
            S=pikepdf.Name("/JavaScript"),
            JS=pikepdf.String("app.alert('controlled-test');"),
        )
        out = io.BytesIO()
        pdf.save(out)
        augmented = out.getvalue()

    cleaned, audit = PDFDisarmer().sanitize_bytes(augmented, file_name="large_scalar_fixture.pdf")
    assert len(cleaned) > 0.8 * len(augmented)
    assert audit.sanitized_pages == audit.original_pages
    cleaned_text = _extract_all_text(cleaned)
    assert len(cleaned_text) > 0
    assert cleaned_text == orig_text
    assert audit.content_streams_preserved is True
    assert audit.resources_preserved is True
    with pikepdf.open(io.BytesIO(cleaned)) as pdf:
        assert "/OpenAction" not in pdf.Root


def test_cdr_traversal_bounds_and_exact_diagnostic_order(monkeypatch: pytest.MonkeyPatch) -> None:
    raw_pdf = load_real_benign_bytes()
    with pikepdf.open(io.BytesIO(raw_pdf)) as pdf:
        parent_target = pdf.make_indirect(pikepdf.Dictionary(Marker=pikepdf.Name("/ParentOnly")))
        p_target = pdf.make_indirect(pikepdf.Dictionary(Marker=pikepdf.Name("/POnly")))
        walk_root = pdf.make_indirect(pikepdf.Dictionary(Parent=parent_target, P=p_target))
        seen = _walk_indirect_ids([walk_root])
        assert walk_root.objgen in seen
        assert parent_target.objgen not in seen
        assert p_target.objgen not in seen

        root_a = pdf.make_indirect(pikepdf.Dictionary(S=pikepdf.Name("/Launch"), F=pikepdf.String("a.exe")))
        root_b = pdf.make_indirect(pikepdf.Dictionary(S=pikepdf.Name("/Launch"), F=pikepdf.String("b.exe")))
        shared_js = pdf.make_indirect(pikepdf.Dictionary(JS=pikepdf.String("app.alert('x');")))
        shared_arr = pdf.make_indirect(pikepdf.Array([shared_js, shared_js]))
        pdf.Root["/TestOrderArr"] = shared_arr
        pdf.Root["/TestFileUri"] = pikepdf.Dictionary(
            S=pikepdf.Name("/URI"),
            URI=pikepdf.String("file:///etc/passwd"),
        )
        res_media = pdf.make_indirect(pikepdf.Dictionary({"/3D": pikepdf.Name("/PreservedInResources")}))
        if "/Resources" not in pdf.pages[0].obj:
            pdf.pages[0].obj["/Resources"] = pikepdf.Dictionary()
        pdf.pages[0].obj["/Resources"]["/TestMediaRes"] = res_media
        outside_media = pdf.make_indirect(pikepdf.Dictionary({"/3D": pikepdf.Name("/OutsideResources")}))
        pdf.Root["/TestOutsideMedia"] = outside_media

        paths_ro = _active_keys(pdf, remove=False)
        ref_a = f"{root_a.objgen[0]} {root_a.objgen[1]} R/S"
        ref_b = f"{root_b.objgen[0]} {root_b.objgen[1]} R/S"
        assert paths_ro.index(ref_b) < paths_ro.index(ref_a)
        arr_ref = f"{shared_arr.objgen[0]} {shared_arr.objgen[1]} R"
        assert f"{arr_ref}[1]/JS" in paths_ro
        assert f"{arr_ref}[0]/JS" not in paths_ro
        assert any(p.endswith("/3D") and str(outside_media.objgen[0]) in p for p in paths_ro)
        assert not any(p.startswith(f"{res_media.objgen[0]} {res_media.objgen[1]} R/3D") for p in paths_ro)

        paths_rm = _active_keys(pdf, remove=True)
        assert paths_rm == paths_ro
        assert "/URI" not in pdf.Root["/TestFileUri"]
        assert "/S" not in pdf.Root["/TestFileUri"]
        assert "/3D" in res_media
        assert "/3D" not in outside_media

        roots_20 = [pdf.make_indirect(pikepdf.Dictionary(Idx=i)) for i in range(20)]
        monkeypatch.setattr(cdr_engine, "_CDR_MAX_CONTAINER_VISITS", 3)
        consumed = 0

        def _lazy_roots():
            nonlocal consumed
            for item in roots_20:
                consumed += 1
                yield item

        assert len(_walk_indirect_ids(roots_20[:3])) == 3
        with pytest.raises(ValueError, match="cdr_resource_traversal_limit"):
            _walk_indirect_ids(_lazy_roots())
        assert consumed == 4

        monkeypatch.setattr(cdr_engine, "_CDR_MAX_CONTAINER_VISITS", 500_000)
        monkeypatch.setattr(cdr_engine, "_CDR_MAX_ELEMENT_SCANS", 5)
        arr_pass = pikepdf.Array([1, 2, 3, 4])
        arr_fail = pikepdf.Array([1, 2, 3, 4, 5])
        wide_dict_fail = pikepdf.Dictionary({f"/K{i}": i for i in range(5)})
        assert _walk_indirect_ids([arr_pass]) == set()
        with pytest.raises(ValueError, match="cdr_resource_traversal_limit"):
            _walk_indirect_ids([arr_fail])
        with pytest.raises(ValueError, match="cdr_resource_traversal_limit"):
            _walk_indirect_ids([wide_dict_fail])

        monkeypatch.setattr(cdr_engine, "_CDR_MAX_ELEMENT_SCANS", 2_500_000)
        monkeypatch.setattr(cdr_engine, "_CDR_MAX_INLINE_DEPTH", 2)
        inline_ok = pikepdf.Dictionary(A=pikepdf.Dictionary(B=pikepdf.Dictionary()))
        inline_deep = pikepdf.Dictionary(A=pikepdf.Dictionary(B=pikepdf.Dictionary(C=pikepdf.Dictionary())))
        indirect_reset = pikepdf.Dictionary(
            A=pikepdf.Dictionary(B=pdf.make_indirect(pikepdf.Dictionary(C=pikepdf.Dictionary(D=pikepdf.Dictionary()))))
        )
        assert _walk_indirect_ids([inline_ok]) == set()
        with pytest.raises(ValueError, match="cdr_resource_traversal_limit"):
            _walk_indirect_ids([inline_deep])
        assert len(_walk_indirect_ids([indirect_reset])) == 1

    with pikepdf.open(io.BytesIO(raw_pdf)) as pdf:
        monkeypatch.setattr(cdr_engine, "_CDR_MAX_CONTAINER_VISITS", 500_000)
        monkeypatch.setattr(cdr_engine, "_CDR_MAX_ELEMENT_SCANS", 2_500_000)
        monkeypatch.setattr(cdr_engine, "_CDR_MAX_INLINE_DEPTH", 128)
        assert _active_keys(pdf, remove=False) == []

        monkeypatch.setattr(cdr_engine, "_page_resource_ids", lambda _p: set())
        monkeypatch.setattr(cdr_engine, "_CDR_MAX_CONTAINER_VISITS", 5)
        with pytest.raises(ValueError, match="cdr_action_traversal_limit"):
            _active_keys(pdf, remove=False)

        monkeypatch.setattr(cdr_engine, "_CDR_MAX_CONTAINER_VISITS", 500_000)
        monkeypatch.setattr(cdr_engine, "_CDR_MAX_ELEMENT_SCANS", 10)
        with pytest.raises(ValueError, match="cdr_action_traversal_limit"):
            _active_keys(pdf, remove=False)

        monkeypatch.setattr(cdr_engine, "_CDR_MAX_ELEMENT_SCANS", 2_500_000)
        monkeypatch.setattr(cdr_engine, "_CDR_MAX_INLINE_DEPTH", 2)
        pdf.Root["/InlineChain"] = pikepdf.Dictionary(
            L1=pikepdf.Dictionary(L2=pikepdf.Dictionary(L3=pikepdf.Dictionary()))
        )
        with pytest.raises(ValueError, match="cdr_action_traversal_limit"):
            _active_keys(pdf, remove=False)
        pdf.Root["/InlineChain"] = pikepdf.Dictionary(
            L1=pikepdf.Dictionary(
                L2=pdf.make_indirect(pikepdf.Dictionary(L3=pikepdf.Dictionary(L4=pikepdf.Dictionary())))
            )
        )
        assert _active_keys(pdf, remove=False) == []
