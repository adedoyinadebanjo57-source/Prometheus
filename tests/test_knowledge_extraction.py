# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

from prometheus.knowledge_base.extraction import KnowledgeExtractionError, extract_document


def test_markdown_extraction_keeps_heading_and_source_offsets(tmp_path) -> None:
    source = tmp_path / "security.md"
    source.write_text("# Access control\n\nCheck object ownership before returning a record.\n", encoding="utf-8")

    segments = extract_document(source)

    assert len(segments) == 1
    assert segments[0].heading == "Access control"
    assert "object ownership" in segments[0].text
    assert segments[0].start_offset < segments[0].end_offset
    assert segments[0].offset_basis == "source_text_characters"


def test_html_extraction_keeps_source_url_and_headings(tmp_path) -> None:
    source = tmp_path / "guide.html"
    source.write_text(
        "<html><script>ignore this</script><h1>SSRF</h1><p>Validate every redirect.</p></html>",
        encoding="utf-8",
    )

    segments = extract_document(source, source_url="https://docs.example.test/ssrf")

    assert len(segments) == 1
    assert segments[0].heading == "SSRF"
    assert "Validate every redirect." in segments[0].text
    assert "ignore this" not in segments[0].text
    assert segments[0].source_url == "https://docs.example.test/ssrf"
    assert segments[0].offset_basis == "extracted_text_characters"


def test_subtitle_files_keep_each_cue_timestamp(tmp_path) -> None:
    source = tmp_path / "lesson.vtt"
    source.write_text(
        "WEBVTT\n\n00:00:01.200 --> 00:00:03.500\nMap the source to the sink.\n\n"
        "00:00:04.000 --> 00:00:05.250\nKeep the citation.\n",
        encoding="utf-8",
    )

    segments = extract_document(source)

    assert len(segments) == 2
    assert (segments[0].time_start_ms, segments[0].time_end_ms) == (1200, 3500)
    assert (segments[1].time_start_ms, segments[1].time_end_ms) == (4000, 5250)
    original = source.read_bytes().decode("utf-8")
    assert "Map the source to the sink" in original[segments[0].start_offset : segments[0].end_offset]


def test_subtitle_parser_accepts_srt_and_rejects_invalid_timestamps(tmp_path) -> None:
    source = tmp_path / "lesson.srt"
    source.write_text("1\n00:00:02,000 --> 00:00:04,000\nAuthorization is per object.\n", encoding="utf-8")
    segments = extract_document(source)
    assert segments[0].time_start_ms == 2000

    source.write_text("1\nnot-a-time --> 00:00:04,000\nInvalid cue.\n", encoding="utf-8")
    try:
        extract_document(source)
    except KnowledgeExtractionError as exc:
        assert "timestamp" in str(exc).lower()
    else:
        raise AssertionError("malformed subtitle timestamps must fail closed")


def test_pdf_extraction_is_page_scoped(tmp_path) -> None:
    import fitz

    source = tmp_path / "guide.pdf"
    document = fitz.open()
    first = document.new_page()
    first.insert_text((72, 72), "Page one explains authorization checks.")
    second = document.new_page()
    second.insert_text((72, 72), "Page two explains evidence recording.")
    document.save(source)
    document.close()

    segments = extract_document(source)

    assert [segment.page_number for segment in segments] == [1, 2]
    assert "authorization checks" in segments[0].text
    assert segments[0].offset_basis == "page_text_characters"


def test_pdf_extraction_splits_large_headings_on_one_page(tmp_path) -> None:
    import fitz

    source = tmp_path / "mixed.pdf"
    document = fitz.open()
    page = document.new_page()
    for y, title, body in (
        (72, "Nmap", "Run a bounded service inventory."),
        (165, "Netcraft", "Review the web portal's public host data."),
        (258, "DNS Zones", "A DNS zone groups authoritative records."),
    ):
        page.insert_text((72, y), title, fontsize=18)
        page.insert_text((72, y + 22), body, fontsize=10)
    document.save(source)
    document.close()

    sections = extract_document(source)
    assert [section.heading for section in sections] == ["Nmap", "Netcraft", "DNS Zones"]
    assert all(section.page_number == 1 for section in sections)
    original = fitz.open(source)
    try:
        text = original[0].get_text("text")
    finally:
        original.close()
    assert all(text[item.start_offset : item.end_offset] == item.text for item in sections)


def test_pdf_ocr_includes_images_on_a_page_with_selectable_text(tmp_path, monkeypatch) -> None:
    import sys
    from types import SimpleNamespace

    source = tmp_path / "mixed-image.pdf"
    source.write_bytes(b"fixture")
    calls = []

    class Page:
        def get_text(self, kind, *, textpage=None):
            if kind == "dict":
                return {}
            return (
                "Nmap\nIntroductory selectable text on this page.\n$ nmap -sV localhost\n"
                if textpage
                else "Nmap\nIntroductory selectable text on this page.\n"
            )

        def get_images(self, *, full):
            return [object()]

        def get_textpage_ocr(self, *, language, dpi, full):
            calls.append((language, dpi, full))
            return object()

    class Document:
        def __iter__(self):
            return iter([Page()])

        def close(self):
            pass

    monkeypatch.setitem(sys.modules, "fitz", SimpleNamespace(open=lambda _: Document()))
    sections = extract_document(source, ocr=True)
    assert calls == [("eng", 300, False)]
    assert "nmap -sV" in sections[0].text


def test_pdf_ocr_is_opt_in_and_only_runs_for_text_thin_pages(tmp_path, monkeypatch) -> None:
    import sys
    from types import SimpleNamespace

    source = tmp_path / "scanned.pdf"
    source.write_bytes(b"synthetic PDF bytes")

    class Page:
        def __init__(self, text):
            self.text = text
            self.ocr_calls = 0

        def get_text(self, _kind, *, textpage=None):
            return "Recognized text from scanned page." if textpage is not None else self.text

        def get_textpage_ocr(self, *, language, dpi, full):
            self.ocr_calls += 1
            assert (language, dpi, full) == ("spa", 300, True)
            return object()

    pages = [Page("Embedded selectable text on page one."), Page("")]

    class Document:
        def __iter__(self):
            return iter(pages)

        def close(self):
            pass

    monkeypatch.setitem(sys.modules, "fitz", SimpleNamespace(open=lambda _path: Document()))
    without_ocr = extract_document(source)
    assert len(without_ocr) == 1
    assert [page.ocr_calls for page in pages] == [0, 0]

    with_ocr = extract_document(source, ocr=True, ocr_language="spa")
    assert [page.ocr_calls for page in pages] == [0, 1]
    assert [segment.page_number for segment in with_ocr] == [1, 2]
    assert with_ocr[1].text == "Recognized text from scanned page."
