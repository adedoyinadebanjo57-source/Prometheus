# SPDX-License-Identifier: AGPL-3.0-only
from prometheus.redaction import redact_sensitive_text


def test_redacts_bearer_credentials_headers_assignments_and_personal_patterns() -> None:
    raw = (
        "Authorization: Bearer synthetic-header-token\n"
        "body=Bearer synthetic-body-token "
        "access_token=synthetic-assignment-token "
        "https://example.test/path?api_key=synthetic-query-token "
        "email=researcher@example.test"
    )
    safe = redact_sensitive_text(raw, pii_patterns=(r"[A-Za-z0-9._%+-]+@example\.test",))
    for secret in (
        "synthetic-header-token",
        "synthetic-body-token",
        "synthetic-assignment-token",
        "synthetic-query-token",
        "researcher@example.test",
    ):
        assert secret not in safe
    assert "Bearer [REDACTED]" in safe
    assert "[REDACTED_PII]" in safe
