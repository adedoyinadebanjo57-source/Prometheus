# SPDX-License-Identifier: AGPL-3.0-only
"""Optional offline Whisper transcription using only a local checkpoint file."""

from __future__ import annotations

import importlib
import math
import re
import shutil
from dataclasses import dataclass
from pathlib import Path

from prometheus.redaction import redact_sensitive_text

VIDEO_EXTENSIONS = frozenset({".avi", ".m4v", ".mkv", ".mov", ".mp4", ".mpeg", ".mpg", ".webm"})
MAX_VIDEO_BYTES = 500_000_000
_EMAIL = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)


class TranscriptionError(RuntimeError):
    """Raised when local subtitle-less video cannot be transcribed safely."""


@dataclass(frozen=True, slots=True)
class TranscriptCue:
    start_ms: int
    end_ms: int
    text: str


def transcribe_video_to_srt(
    video_path: str | Path,
    model_file: str | Path,
    output_path: str | Path,
    *,
    device: str = "cpu",
    pii_patterns: tuple[str, ...] = (),
    whisper_module=None,
) -> Path:
    """Transcribe one local video without allowing Whisper to resolve/download a model alias."""
    video = _existing_file(video_path, "video")
    checkpoint = _existing_file(model_file, "Whisper model checkpoint")
    if video.suffix.lower() not in VIDEO_EXTENSIONS:
        raise TranscriptionError("video file extension is not supported")
    if video.stat().st_size > MAX_VIDEO_BYTES:
        raise TranscriptionError(f"video exceeds the {MAX_VIDEO_BYTES}-byte local processing limit")
    if checkpoint.suffix.lower() != ".pt":
        raise TranscriptionError("Whisper model must be an existing local .pt checkpoint file")
    if device not in {"cpu", "cuda"}:
        raise TranscriptionError("device must be cpu or cuda")
    if shutil.which("ffmpeg") is None:
        raise TranscriptionError("FFmpeg is required for video decoding and is not available on PATH")

    target = Path(output_path).resolve()
    if target.suffix.lower() != ".srt" or target.exists():
        raise TranscriptionError("output must be a new .srt file; existing files are never overwritten")
    target.parent.mkdir(parents=True, exist_ok=True)

    if whisper_module is None:
        try:
            whisper_module = importlib.import_module("whisper")
        except ImportError as exc:
            raise TranscriptionError("video transcription requires the optional openai-whisper package") from exc
    try:
        # Passing an existing checkpoint path is intentional; model aliases can trigger downloads.
        model = whisper_module.load_model(str(checkpoint), device=device)
        result = model.transcribe(str(video), task="transcribe", verbose=False, fp16=(device == "cuda"))
    except Exception as exc:
        raise TranscriptionError(f"local Whisper transcription failed: {type(exc).__name__}") from exc
    segments = result.get("segments") if isinstance(result, dict) else None
    if not isinstance(segments, list) or not segments:
        raise TranscriptionError("Whisper returned no transcript segments")
    cues = tuple(_cue(item, pii_patterns) for item in segments)
    text = (
        "\n\n".join(
            f"{index}\n{_timestamp(cue.start_ms)} --> {_timestamp(cue.end_ms)}\n{cue.text}"
            for index, cue in enumerate(cues, start=1)
        )
        + "\n"
    )
    try:
        with target.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    except FileExistsError as exc:
        raise TranscriptionError("output path already exists; refusing to overwrite it") from exc
    return target


def _existing_file(value: str | Path, label: str) -> Path:
    try:
        resolved = Path(value).resolve(strict=True)
    except OSError as exc:
        raise TranscriptionError(f"{label} is not an available local file") from exc
    if not resolved.is_file():
        raise TranscriptionError(f"{label} must be a local file")
    return resolved


def _cue(value: object, pii_patterns: tuple[str, ...]) -> TranscriptCue:
    if not isinstance(value, dict):
        raise TranscriptionError("Whisper returned a malformed transcript segment")
    try:
        start = float(value["start"])
        end = float(value["end"])
        text = value["text"]
    except (KeyError, TypeError, ValueError) as exc:
        raise TranscriptionError("Whisper returned a malformed transcript segment") from exc
    if not math.isfinite(start) or not math.isfinite(end) or start < 0 or end <= start:
        raise TranscriptionError("Whisper returned invalid segment timestamps")
    if not isinstance(text, str):
        raise TranscriptionError("Whisper returned a malformed transcript segment")
    safe_text = redact_sensitive_text(text, pii_patterns=pii_patterns)
    safe_text = _EMAIL.sub("[REDACTED_PII]", safe_text)
    safe_text = " ".join(safe_text.split())
    if not safe_text:
        raise TranscriptionError("Whisper returned an empty transcript segment")
    return TranscriptCue(round(start * 1000), round(end * 1000), safe_text)


def _timestamp(milliseconds: int) -> str:
    hours, remainder = divmod(milliseconds, 3_600_000)
    minutes, remainder = divmod(remainder, 60_000)
    seconds, millis = divmod(remainder, 1000)
    return f"{hours:02}:{minutes:02}:{seconds:02},{millis:03}"
