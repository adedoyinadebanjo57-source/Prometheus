# SPDX-License-Identifier: AGPL-3.0-only
import pytest

from prometheus.caido import _safe_metadata, _safe_url
from prometheus.redaction import contains_phone_number, redact_phone_numbers
from prometheus.reports import ReportService
from prometheus.workflow import ApprovalWorkflow


@pytest.mark.parametrize(
    "value",
    [
        "2026-11-13",
        "2024-02-29",
        "2026-11-13T12:34:56Z",
        "2026-11-13 12:34:56+05:30",
        "2026-11-13T12:34:56.123456789-04:00",
        "created=2026-11-13; updated=2026-11-14",
        "record_id=12345",
        "invoice 1234567",
    ],
)
def test_valid_dates_timestamps_and_short_identifiers_are_not_phones(value):
    assert not contains_phone_number(value)
    assert redact_phone_numbers(value) == value


@pytest.mark.parametrize(
    "value",
    [
        "+1 (202) 555-0147",
        "+91 98765 43210",
        "202-555-0147",
        "9876543210",
        "order_id=1234567890",
        "2026-02-30",
        "2026-13-13",
        "phone=2026-11-13",
        '"phone_number": "2026-11-13"',
        "mobile: '2026-11-13'",
    ],
)
def test_phone_numbers_and_ambiguous_long_identifiers_stay_private(value):
    assert contains_phone_number(value)
    assert "[REDACTED_PII]" in redact_phone_numbers(value)


def test_date_exemption_cannot_hide_adjacent_phone_or_cross_line_numbers():
    text = "2026-11-13 +91 98765 43210\n2026-11-14\n+1 (202) 555-0147"
    assert redact_phone_numbers(text) == "2026-11-13 [REDACTED_PII]\n2026-11-14\n[REDACTED_PII]"
    assert redact_phone_numbers("12345\n67890") == "12345\n67890"


def test_all_report_and_preview_sanitizers_use_same_classification():
    report = ReportService.__new__(ReportService)
    report.pii_patterns = ()
    workflow = ApprovalWorkflow.__new__(ApprovalWorkflow)
    workflow.pii_patterns = ()
    for sanitize in (
        lambda value: report._sanitize(value, maximum=1000),
        lambda value: workflow._safe_text(value, 1000),
        lambda value: _safe_metadata(value, 1000),
    ):
        assert sanitize("Recorded 2026-11-13 12:34:56+05:30") == "Recorded 2026-11-13 12:34:56+05:30"
        assert "+91 98765 43210" not in sanitize("2026-11-13 +91 98765 43210")
    assert "2026-11-13" in _safe_url("https://example.test/history/2026-11-13", ())
    assert not workflow._contains_obvious_pii("https://example.test/history/2026-11-13")
    assert workflow._contains_obvious_pii("phone=2025550147")
    assert not workflow._response_is_sensitive(b"Updated 2026-11-13 12:34:56+05:30")
    assert workflow._response_is_sensitive(b"Updated 2026-11-13; phone=2025550147")


def test_engagement_specific_pii_patterns_override_calendar_exception():
    report = ReportService.__new__(ReportService)
    report.pii_patterns = (r"2026-11-13",)
    assert report._sanitize("2026-11-13", 100) == "[REDACTED_PII]"
