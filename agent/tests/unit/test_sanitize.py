"""Tests for report sanitization: paths and credential fragments in free text."""
import pytest

from audit_agent.report.builder import build_report
from audit_agent.report.sanitize import redact_secrets, sanitize_paths
from audit_agent.schemas.report import DegradationRecord, DegradationType


@pytest.mark.parametrize(
    ("raw", "must_not_contain"),
    [
        (
            "Authentication Fails, Your api key: ****0c17 is invalid",
            "0c17",
        ),
        ("api_key=sk-live-abcdef123456", "abcdef"),
        ("Authorization: Bearer abcdef123456789", "abcdef123456789"),
        ("failed with token sk-proj-ABCDEFGH12345", "ABCDEFGH"),
    ],
)
def test_credentials_are_redacted(raw, must_not_contain):
    out = redact_secrets(raw)
    assert must_not_contain not in out
    assert "<redacted" in out


def test_plain_text_is_left_alone():
    """Ordinary messages must survive: redaction must not eat code identifiers."""
    for text in (
        "no AUDIT_LLM_API_KEY configured",
        "model 'deepseek-flash' is not in the verified list",
        "connect to https://api.deepseek.com failed",
    ):
        assert redact_secrets(text) == text


def test_redact_handles_none_and_paths_still_scrubbed():
    assert redact_secrets(None) == ""
    assert sanitize_paths("cannot read /home/alice/secret/Bank.sol") == "cannot read <abs-path>"


def test_report_never_contains_credentials_from_provider_errors():
    """End-to-end at the report boundary: the builder scrubs reason and degradations."""
    deg = DegradationRecord(
        stage="discoverer",
        type=DegradationType.EXECUTION_TERMINATED,
        description="Stage 'discoverer' terminated: 401 Your api key: ****0c17 is invalid",
        impact="Pipeline terminated during stage 'discoverer'.",
    )
    report = build_report(
        target_path="Bank.sol",
        source_code="contract Bank {}\n",
        degradations=[deg],
        terminated=True,
        termination_reason="Error in discoverer: 401 Your api key: ****0c17 is invalid",
    )
    assert "0c17" not in (report.run_status.termination_reason or "")
    assert "0c17" not in report.degradations[0].description
    assert "<redacted>" in (report.run_status.termination_reason or "")
    # the failing stage is the termination point, so no step is reported as "not run" after it
    assert report.run_status.terminated_at == "discoverer"
    assert report.run_status.not_run_steps == []
