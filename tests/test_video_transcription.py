# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import pytest

from prometheus.video_transcription import TranscriptionError, transcribe_video_to_srt


class _FakeWhisperModel:
    def transcribe(self, path, **kwargs):
        assert kwargs["task"] == "transcribe"
        assert kwargs["verbose"] is False
        return {
            "segments": [
                {"start": 1.25, "end": 2.5, "text": "A safe caption for owner@example.test."},
                {"start": 2.5, "end": 3.0, "text": "Second cue."},
            ]
        }


class _FakeWhisper:
    def __init__(self):
        self.loaded_path = None

    def load_model(self, model_path, *, device):
        self.loaded_path = model_path
        assert device == "cpu"
        return _FakeWhisperModel()


def test_transcription_uses_existing_checkpoint_writes_redacted_timestamped_srt(tmp_path, monkeypatch) -> None:
    video = tmp_path / "training.mp4"
    video.write_bytes(b"synthetic video bytes")
    checkpoint = tmp_path / "whisper.pt"
    checkpoint.write_bytes(b"synthetic checkpoint marker")
    output = tmp_path / "transcript.srt"
    whisper = _FakeWhisper()
    monkeypatch.setattr("prometheus.video_transcription.shutil.which", lambda _name: "ffmpeg.exe")

    saved = transcribe_video_to_srt(video, checkpoint, output, whisper_module=whisper)

    assert saved == output.resolve()
    assert whisper.loaded_path == str(checkpoint.resolve())
    text = saved.read_text(encoding="utf-8")
    assert "00:00:01,250 --> 00:00:02,500" in text
    assert "owner@example.test" not in text
    assert "[REDACTED_PII]" in text
    with pytest.raises(TranscriptionError, match="never overwritten"):
        transcribe_video_to_srt(video, checkpoint, output, whisper_module=whisper)


def test_transcription_rejects_model_alias_and_missing_ffmpeg_before_loading(tmp_path, monkeypatch) -> None:
    video = tmp_path / "training.mp4"
    video.write_bytes(b"synthetic video bytes")
    alias = tmp_path / "base.pt"
    alias.write_text("not a checkpoint", encoding="utf-8")
    monkeypatch.setattr("prometheus.video_transcription.shutil.which", lambda _name: None)
    whisper = _FakeWhisper()

    with pytest.raises(TranscriptionError, match="FFmpeg"):
        transcribe_video_to_srt(video, alias, tmp_path / "out.srt", whisper_module=whisper)
    assert whisper.loaded_path is None

    monkeypatch.setattr("prometheus.video_transcription.shutil.which", lambda _name: "ffmpeg.exe")
    with pytest.raises(TranscriptionError, match="available local file"):
        transcribe_video_to_srt(video, tmp_path / "missing", tmp_path / "out.srt", whisper_module=whisper)
