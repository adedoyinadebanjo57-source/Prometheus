"""Historical byte-derived hashes stay authoritative; formats never guess."""

import hashlib
import json
from pathlib import Path

import pytest

from prometheus.workflow_models import ActionPreview

GOLDEN = json.loads(Path("tests/fixtures/action_preview_golden.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("name,version", [("legacy", 1), ("pre19", 2)])
def test_golden_original_hash_and_roundtrip(name, version):
    row = GOLDEN[name]
    raw = json.loads(row["preview_json"])
    encoded = json.dumps(
        {k: v for k, v in raw.items() if k not in {"action_id", "created_at"}}, sort_keys=True, separators=(",", ":")
    ).encode()
    assert hashlib.sha256(encoded).hexdigest() == row["action_hash"]
    preview = ActionPreview.from_record_json(row["preview_json"])
    assert preview.canonicalization_version == version
    assert preview.action_hash == row["action_hash"]
    assert ActionPreview.from_record_json(preview.model_dump_json()).action_hash == row["action_hash"]


@pytest.mark.parametrize(
    "field,value",
    [
        ("normalized_url", "https://app.example.test/changed"),
        ("method", "HEAD"),
        ("scope_hash", "b" * 64),
        ("headers", [["accept", "text/plain"]]),
        ("purpose", "Changed intent."),
    ],
)
def test_legacy_mutations_cannot_match_recorded_hash(field, value):
    row = GOLDEN["legacy"]
    raw = json.loads(row["preview_json"])
    raw[field] = value
    try:
        preview = ActionPreview.from_record_json(json.dumps(raw))
    except ValueError:
        return
    assert preview.action_hash != row["action_hash"]


@pytest.mark.parametrize(
    "change",
    [
        {"canonicalization_version": 99},
        {"canonicalization_version": True},
        {"body_text": None},
        {"body_text": "changed", "body_content_type": "text/plain"},
        {"tool_schema_hash": "f" * 64},
        {"unsupported": "value"},
    ],
)
def test_legacy_ambiguous_unknown_or_expanded_formats_rejected(change):
    raw = json.loads(GOLDEN["legacy"]["preview_json"])
    raw.update(change)
    with pytest.raises(ValueError):
        ActionPreview.from_record_json(json.dumps(raw))


def test_duplicate_json_keys_and_incomplete_persisted_records_rejected():
    raw = GOLDEN["legacy"]["preview_json"]
    with pytest.raises(ValueError):
        ActionPreview.from_record_json(raw[:-1] + ',"method":"GET"}')
    data = json.loads(raw)
    data.pop("tool_schema_hash")
    with pytest.raises(ValueError):
        ActionPreview.from_record_json(json.dumps(data))


def test_current_version_is_explicit_and_new_fields_are_hash_bound():
    raw = json.loads(GOLDEN["pre19"]["preview_json"])
    for key in ("action_id", "created_at", "tool_schema_hash"):
        raw.pop(key)
    preview = ActionPreview(**raw)
    assert preview.canonicalization_version == 3
    assert json.loads(preview.model_dump_json())["canonicalization_version"] == 3
    assert ActionPreview.from_record_json(preview.model_dump_json()).action_hash == preview.action_hash
    assert preview.model_copy(update={"body_text": "different"}).action_hash != preview.action_hash


def test_in_memory_legacy_copy_cannot_hide_material_new_fields():
    preview = ActionPreview.from_record_json(GOLDEN["legacy"]["preview_json"])
    with pytest.raises(ValueError):
        _ = preview.model_copy(update={"body_text": "different", "body_content_type": "text/plain"}).action_hash


@pytest.mark.parametrize("version", [1, 2])
def test_current_record_cannot_downgrade_to_historical_format(version):
    old = json.loads(GOLDEN["pre19"]["preview_json"])
    for key in ("action_id", "created_at", "tool_schema_hash"):
        old.pop(key)
    raw = json.loads(ActionPreview(**old).model_dump_json())
    raw["canonicalization_version"] = version
    if version == 1:
        raw.pop("body_text")
        raw.pop("body_content_type")
    with pytest.raises(ValueError):
        ActionPreview.from_record_json(json.dumps(raw))


def test_current_body_content_type_and_headers_are_all_bound_without_execution():
    raw = json.loads(GOLDEN["pre19"]["preview_json"])
    for key in ("action_id", "created_at", "tool_schema_hash"):
        raw.pop(key)
    raw.update(
        validator_id="custom_operator_probe_v1",
        method="POST",
        body_text='{"note":"fixture"}',
        body_content_type="application/json",
        headers=[["accept", "application/json"]],
    )
    preview = ActionPreview(**raw)
    assert ActionPreview.from_record_json(preview.model_dump_json()).action_hash == preview.action_hash
    for change in (
        {"body_text": '{"note":"changed"}'},
        {"body_content_type": "text/plain"},
        {"headers": (("accept", "text/plain"),)},
    ):
        assert preview.model_copy(update=change).action_hash != preview.action_hash


def test_legacy_existing_form_and_optional_metadata_use_original_encoding():
    raw = json.loads(GOLDEN["legacy"]["preview_json"])
    raw.update(
        validator_id="sql_syntax_probe_v1",
        method="POST",
        body_template=[["q", "SAFE_SQLI_A"]],
        headers=[["accept", "text/plain"]],
        tool_version="prometheus-builtin/fixture",
    )
    expected = hashlib.sha256(
        json.dumps(
            {k: v for k, v in raw.items() if k not in {"action_id", "created_at"}},
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    ).hexdigest()
    assert ActionPreview.from_record_json(json.dumps(raw)).action_hash == expected
