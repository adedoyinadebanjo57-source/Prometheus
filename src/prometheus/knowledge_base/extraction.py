# SPDX-License-Identifier: AGPL-3.0-only
"""Offline extraction of permitted knowledge documents and timestamped transcripts."""

from __future__ import annotations

import html
import re
from dataclasses import dataclass
from pathlib import Path
from statistics import median

from prometheus.knowledge_base.models import SUPPORTED_EXTENSIONS

_MARKDOWN_HEADING = re.compile(r"(?m)^#{1,6}[ \t]+.+?(?:[ \t]+#+)?[ \t]*$")
_TIMESTAMP = re.compile(r"^(?:(\d{2,}):)?(\d{2}):(\d{2})[,.](\d{3})$")
_HTML_TAG = re.compile(r"<[^>]*>")
_PDF_NUMBERED_HEADING = re.compile(r"^\s*\d+(?:\.\d+)*\.?\s+[A-Z][^.!?]{2,90}$")


class KnowledgeExtractionError(ValueError):
    """Raised when a source cannot be safely or faithfully extracted."""


@dataclass(frozen=True, slots=True)
class KnowledgeSegment:
    text: str
    start_offset: int
    end_offset: int
    offset_basis: str
    heading: str | None = None
    page_number: int | None = None
    time_start_ms: int | None = None
    time_end_ms: int | None = None
    source_url: str | None = None


def extract_document(
    path: str | Path,
    *,
    source_url: str | None = None,
    ocr: bool = False,
    ocr_language: str = "eng",
) -> tuple[KnowledgeSegment, ...]:
    source = Path(path)
    extension = source.suffix.lower()
    if extension not in SUPPORTED_EXTENSIONS:
        raise KnowledgeExtractionError(f"unsupported knowledge file type: {extension or 'no extension'}")
    if extension == ".pdf":
        return _extract_pdf(source, ocr=ocr, ocr_language=ocr_language)
    if ocr:
        raise KnowledgeExtractionError("OCR can be requested only for PDF sources")
    try:
        text = source.read_bytes().decode("utf-8", errors="strict")
    except (OSError, UnicodeDecodeError) as exc:
        raise KnowledgeExtractionError("source must be a readable UTF-8 document") from exc
    if extension in {".html", ".htm"}:
        if not source_url:
            raise KnowledgeExtractionError(
                "Saved HTML needs the original page URL. Add --source-url "
                "https://original.example.test/page to knowledge ingest; "
                "the URL is stored as a citation and is never fetched."
            )
        return _extract_html(text, source_url)
    if extension in {".srt", ".vtt"}:
        return _extract_subtitles(text)
    if extension in {".md", ".markdown"}:
        return _extract_markdown(text)
    segment = _plain_segment(text)
    return (segment,) if segment else ()


def _plain_segment(text: str) -> KnowledgeSegment | None:
    start = len(text) - len(text.lstrip())
    end = len(text.rstrip())
    if end <= start:
        return None
    return KnowledgeSegment(text[start:end], start, end, "source_text_characters")


def _extract_markdown(text: str) -> tuple[KnowledgeSegment, ...]:
    headings = list(_MARKDOWN_HEADING.finditer(text))
    if not headings:
        segment = _plain_segment(text)
        return (segment,) if segment else ()
    segments: list[KnowledgeSegment] = []
    if text[: headings[0].start()].strip():
        preamble = _plain_segment(text[: headings[0].start()])
        if preamble:
            segments.append(preamble)
    for index, match in enumerate(headings):
        heading_text = match.group(0).lstrip("#").strip().rstrip("# ").strip()
        start = match.end()
        end = headings[index + 1].start() if index + 1 < len(headings) else len(text)
        while start < end and text[start].isspace():
            start += 1
        while end > start and text[end - 1].isspace():
            end -= 1
        if end > start:
            segments.append(
                KnowledgeSegment(text[start:end], start, end, "source_text_characters", heading=heading_text)
            )
    return tuple(segments)


def _extract_html(text: str, source_url: str) -> tuple[KnowledgeSegment, ...]:
    try:
        from bs4 import BeautifulSoup
    except ImportError as exc:
        raise KnowledgeExtractionError("HTML extraction requires BeautifulSoup4; install project dependencies") from exc
    soup = BeautifulSoup(text, "html.parser")
    for element in soup(["script", "style", "noscript", "svg", "template"]):
        element.decompose()
    blocks = soup.find_all(["h1", "h2", "h3", "h4", "h5", "h6", "p", "pre", "li", "td", "th"])
    if not blocks:
        visible = soup.get_text("\n", strip=True)
        if not visible:
            return ()
        return (KnowledgeSegment(visible, 0, len(visible), "extracted_text_characters", source_url=source_url),)
    heading_stack: list[tuple[int, str]] = []
    segments: list[KnowledgeSegment] = []
    offset = 0
    for block in blocks:
        value = " ".join(block.get_text(" ", strip=True).split())
        if not value:
            continue
        if re.fullmatch(r"h[1-6]", block.name or ""):
            level = int(block.name[1])
            heading_stack = [item for item in heading_stack if item[0] < level]
            heading_stack.append((level, value))
            continue
        start = offset
        end = start + len(value)
        segments.append(
            KnowledgeSegment(
                value,
                start,
                end,
                "extracted_text_characters",
                heading=" / ".join(item[1] for item in heading_stack) or None,
                source_url=source_url,
            )
        )
        offset = end + 1
    if segments:
        return tuple(segments)
    visible = soup.get_text("\n", strip=True)
    if not visible:
        return ()
    return (KnowledgeSegment(visible, 0, len(visible), "extracted_text_characters", source_url=source_url),)


def _extract_pdf(source: Path, *, ocr: bool, ocr_language: str) -> tuple[KnowledgeSegment, ...]:
    try:
        import fitz
    except ImportError as exc:
        raise KnowledgeExtractionError("PDF extraction requires PyMuPDF; install project dependencies") from exc
    try:
        document = fitz.open(source)
        try:
            segments = []
            current_heading: str | None = None
            for page_number, page in enumerate(document, start=1):
                page_text = page.get_text("text")
                get_images = getattr(page, "get_images", None)
                has_images = bool(get_images(full=False)) if ocr and callable(get_images) else False
                if ocr and (len(page_text.strip()) < 20 or has_images):
                    try:
                        ocr_page = page.get_textpage_ocr(
                            language=ocr_language,
                            dpi=300,
                            full=len(page_text.strip()) < 20,
                        )
                        page_text = page.get_text("text", textpage=ocr_page)
                    except Exception as exc:
                        raise KnowledgeExtractionError(
                            "PDF OCR failed; verify local Tesseract and its language data"
                        ) from exc
                positions = _pdf_heading_positions(page, page_text)
                start = 0
                for offset, heading in positions:
                    if offset > start:
                        item = _pdf_segment(page_text, start, offset, current_heading, page_number)
                        if item:
                            segments.append(item)
                    current_heading = heading
                    start = offset
                item = _pdf_segment(page_text, start, len(page_text), current_heading, page_number)
                if item:
                    segments.append(item)
            return tuple(segments)
        except KnowledgeExtractionError:
            raise
        finally:
            document.close()
    except Exception as exc:
        raise KnowledgeExtractionError("PDF could not be opened or text could not be extracted") from exc


def _pdf_segment(
    page_text: str, start: int, end: int, heading: str | None, page_number: int
) -> KnowledgeSegment | None:
    while start < end and page_text[start].isspace():
        start += 1
    while end > start and page_text[end - 1].isspace():
        end -= 1
    if end <= start:
        return None
    return KnowledgeSegment(
        page_text[start:end],
        start,
        end,
        "page_text_characters",
        heading=heading,
        page_number=page_number,
    )


def _pdf_heading_positions(page: object, page_text: str) -> list[tuple[int, str]]:
    """Map likely printed headings back into the extracted page text."""
    try:
        layout = page.get_text("dict")  # type: ignore[attr-defined]
    except (AttributeError, TypeError, ValueError):
        layout = None
    candidates: list[str] = []
    if isinstance(layout, dict):
        lines = []
        for block in layout.get("blocks", []):
            for line in block.get("lines", []):
                spans = line.get("spans", [])
                label = "".join(str(span.get("text", "")) for span in spans).strip()
                if label:
                    lines.append((label, spans))
        sizes = [float(span.get("size", 0)) for _, spans in lines for span in spans if span.get("text", "").strip()]
        base_size = median(sizes) if sizes else 0.0
        for label, spans in lines:
            large = any(float(span.get("size", 0)) >= base_size + 1.5 for span in spans)
            bold = any(int(span.get("flags", 0)) & 16 for span in spans)
            if len(label) <= 100 and (large or (bold and len(label.split()) <= 12)):
                candidates.append(label)
    previous_blank = True
    for line in page_text.splitlines(keepends=True):
        label = line.strip()
        if label and (
            _PDF_NUMBERED_HEADING.fullmatch(label)
            or (previous_blank and len(label) <= 80 and len(label.split()) <= 8 and not label.endswith((".", ":", ";")))
        ):
            candidates.append(label)
        previous_blank = not bool(label)
    positions: list[tuple[int, str]] = []
    search_from = 0
    for label in dict.fromkeys(candidates):
        location = page_text.find(label, search_from)
        if location < 0:
            location = page_text.find(label)
        if location >= 0:
            positions.append((location, label[:100]))
            search_from = location + len(label)
    return sorted(set(positions))


def _extract_subtitles(text: str) -> tuple[KnowledgeSegment, ...]:
    normalized = text.lstrip("\ufeff")
    prefix_offset = len(text) - len(normalized)
    segments: list[KnowledgeSegment] = []
    for block in re.finditer(r"[^\r\n]+(?:\r?\n(?!\s*\r?$)[^\r\n]+)*", normalized):
        raw_block = block.group(0)
        value = raw_block.strip()
        block_start = prefix_offset + block.start() + (len(raw_block) - len(raw_block.lstrip()))
        lines = value.splitlines()
        if not lines or lines[0].startswith(("WEBVTT", "NOTE", "STYLE", "REGION")):
            continue
        time_index = next((i for i, line in enumerate(lines) if "-->" in line), None)
        if time_index is None:
            continue
        time_parts = lines[time_index].split("-->", 1)
        if len(time_parts) != 2:
            raise KnowledgeExtractionError("subtitle cue has malformed timestamps")
        start_ms = _parse_timestamp(time_parts[0].strip())
        end_token = time_parts[1].strip().split()[0]
        end_ms = _parse_timestamp(end_token)
        if end_ms < start_ms:
            raise KnowledgeExtractionError("subtitle cue end timestamp precedes its start")
        cue_text = " ".join(lines[time_index + 1 :]).strip()
        cue_text = html.unescape(_HTML_TAG.sub("", cue_text)).strip()
        if not cue_text:
            continue
        cue_lines = lines[time_index + 1 :]
        if not cue_lines:
            continue
        relative_text_start = value.find(cue_lines[0])
        last_line = next((line for line in reversed(cue_lines) if line.strip()), "")
        relative_text_end = value.rfind(last_line.rstrip()) + len(last_line.rstrip())
        if relative_text_start < 0 or relative_text_end <= relative_text_start:
            raise KnowledgeExtractionError("subtitle cue text offsets could not be retained")
        source_start = block_start + max(relative_text_start, 0)
        segments.append(
            KnowledgeSegment(
                cue_text,
                source_start,
                block_start + relative_text_end,
                "subtitle_file_characters",
                time_start_ms=start_ms,
                time_end_ms=end_ms,
            )
        )
    if not segments:
        raise KnowledgeExtractionError("subtitle file contains no valid timestamped cues")
    return tuple(segments)


def _parse_timestamp(value: str) -> int:
    match = _TIMESTAMP.match(value)
    if not match:
        raise KnowledgeExtractionError("subtitle cue has an invalid timestamp")
    hours = int(match.group(1) or 0)
    minutes = int(match.group(2))
    seconds = int(match.group(3))
    milliseconds = int(match.group(4))
    if minutes > 59 or seconds > 59:
        raise KnowledgeExtractionError("subtitle cue timestamp is outside the valid range")
    return (((hours * 60 + minutes) * 60) + seconds) * 1000 + milliseconds
