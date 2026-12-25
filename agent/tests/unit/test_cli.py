"""CLI tests: presentation, exit-code contract, option plumbing.

`run_audit` is replaced by a stub here on purpose: wiring Slither/LLM into the graph is
covered by test_pipeline.py. What this file guards is the contract the CLI exposes to
scripts and evaluation runners: exit codes and stdout/stderr shape.
"""
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from audit_agent import cli
from audit_agent.cli import app
from audit_agent.config import Settings
from audit_agent.llm.types import CacheMode
from audit_agent.pipeline.run import AuditRunResult
from audit_agent.schemas.finding import (
    CodeLocation,
    Finding,
    FindingDraft,
    FindingSource,
    Severity,
)
from audit_agent.schemas.report import (
    AuditReport,
    DegradationRecord,
    DegradationType,
    ExecutionStatus,
    ReportStats,
    RunMeta,
    RunStatus,
)

runner = CliRunner()


def make_finding() -> Finding:
    draft = FindingDraft(
        category="reentrancy",
        title="Reentrancy in withdraw",
        description="state updated after external call",
        location=CodeLocation(file="Bank.sol", line_start=14, line_end=16, function="withdraw"),
        severity=Severity.HIGH,
        confidence=0.8,
    )
    return Finding.from_draft(draft, FindingSource.DISCOVERER)


def make_report(
    *,
    terminated: bool = False,
    degradations: list[DegradationRecord] | None = None,
    findings: list[Finding] | None = None,
) -> AuditReport:
    steps = ["static_analysis", "context_construction", "discoverer"]
    return AuditReport(
        meta=RunMeta(model="deepseek-flash", prompt_version="reentrancy.v1"),
        target="samples/vulnerable/Bank.sol",
        findings=findings or [],
        stats=ReportStats(llm_calls=1, total_tokens=150, prompt_tokens=100, completion_tokens=50),
        degradations=degradations or [],
        run_status=RunStatus(
            status=ExecutionStatus.TERMINATED if terminated else ExecutionStatus.COMPLETED,
            completed_steps=steps[:1] if terminated else steps,
            not_run_steps=steps[1:] if terminated else [],
            terminated_at="static_analysis" if terminated else None,
            termination_reason="LLM unavailable" if terminated else None,
        ),
    )


def patch_run_audit(monkeypatch: pytest.MonkeyPatch, report: AuditReport, paths=None):
    """Replace run_audit with a stub that records the call and returns `report`."""
    calls: list[dict] = []

    def fake_run_audit(path, **kwargs):
        calls.append({"path": path, **kwargs})
        return AuditRunResult(report=report, written_paths=paths)

    monkeypatch.setattr(cli, "run_audit", fake_run_audit)
    return calls


@pytest.fixture
def target(tmp_path):
    path = tmp_path / "Bank.sol"
    path.write_text("contract Bank {}\n", encoding="utf-8")
    return path


def test_help_lists_commands():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for cmd in ("audit", "eval", "index-kb"):
        assert cmd in result.output


def test_missing_target_is_a_usage_error(monkeypatch, tmp_path):
    def boom(*args, **kwargs):  # run_audit must not be reached
        raise AssertionError("run_audit should not be called for a missing file")

    monkeypatch.setattr(cli, "run_audit", boom)
    result = runner.invoke(app, ["audit", str(tmp_path / "nope.sol")])
    assert result.exit_code == cli.EXIT_USAGE
    assert "target file not found" in result.output



def test_clean_run_exits_zero_and_prints_summary(monkeypatch, target):
    report = make_report(findings=[make_finding()])
    # Short relative paths: the summary wraps long absolute ones, and the test must not
    # depend on the terminal width used by the runner.
    paths = (Path("reports/r.json"), Path("reports/r.md"))
    calls = patch_run_audit(monkeypatch, report, paths=paths)
    result = runner.invoke(app, ["audit", str(target)])
    assert result.exit_code == cli.EXIT_OK, result.output
    assert "discoverer=1" in result.output  # counts per source, not finding titles
    assert "r.json" in result.output
    assert len(calls) == 1
    assert calls[0]["write_disk"] is True


def test_terminated_run_exits_one_and_shows_reason(monkeypatch, target):
    patch_run_audit(monkeypatch, make_report(terminated=True))
    result = runner.invoke(app, ["audit", str(target)])
    assert result.exit_code == cli.EXIT_TERMINATED
    assert "terminated" in result.output
    assert "LLM unavailable" in result.output
    assert "context_construction" in result.output  # steps not run are printed


def test_degraded_run_exits_three(monkeypatch, target):
    deg = DegradationRecord(
        stage="discovery",
        type=DegradationType.LLM_VALIDATION_RETRY,
        description="one validation retry",
    )
    patch_run_audit(monkeypatch, make_report(degradations=[deg]))
    result = runner.invoke(app, ["audit", str(target)])
    assert result.exit_code == cli.EXIT_DEGRADED
    assert "degradations" in result.output.lower()


def test_no_write_skips_files_and_says_so(monkeypatch, target):
    calls = patch_run_audit(monkeypatch, make_report())
    result = runner.invoke(app, ["audit", str(target), "--no-write"])
    assert result.exit_code == cli.EXIT_OK
    assert calls[0]["write_disk"] is False
    assert "not written" in result.output


def test_json_output_is_pure_json(monkeypatch, target):
    patch_run_audit(monkeypatch, make_report(findings=[make_finding()]))
    result = runner.invoke(app, ["audit", str(target), "--json", "--no-write"])
    assert result.exit_code == cli.EXIT_OK
    payload = json.loads(result.stdout)  # must parse: no rich table, no ANSI codes
    assert payload["target"] == "samples/vulnerable/Bank.sol"
    assert len(payload["findings"]) == 1
    assert payload["run_status"]["status"] == "completed"


def test_options_are_forwarded(monkeypatch, target, tmp_path):
    calls = patch_run_audit(monkeypatch, make_report())
    result = runner.invoke(
        app,
        [
            "audit",
            str(target),
            "--model",
            "deepseek-flash",
            "--prompt-version",
            "reentrancy.v1",
            "--out-dir",
            str(tmp_path / "out"),
            "--cache-mode",
            "replay",
            "--max-cost-usd",
            "0.25",
            "--max-total-tokens",
            "1234",
        ],
    )
    assert result.exit_code == cli.EXIT_OK, result.output
    kw = calls[0]
    assert kw["model"] == "deepseek-flash"
    assert kw["prompt_version"] == "reentrancy.v1"
    assert kw["output_dir"] == tmp_path / "out"
    assert kw["settings"].cache_mode == CacheMode.REPLAY
    assert kw["settings"].max_cost_usd == 0.25
    assert kw["settings"].max_total_tokens == 1234


def test_unknown_cache_mode_is_rejected_by_the_parser(target):
    result = runner.invoke(app, ["audit", str(target), "--cache-mode", "sometimes"])
    assert result.exit_code == cli.EXIT_USAGE


def test_unverified_model_is_a_usage_error_not_a_traceback(monkeypatch, target):
    """A model missing from llm/models.py raises ValueError inside run_audit."""

    def fake_run_audit(path, **kwargs):
        raise ValueError("model 'gpt-x' is not in the verified list")

    monkeypatch.setattr(cli, "run_audit", fake_run_audit)
    result = runner.invoke(app, ["audit", str(target), "--model", "gpt-x"])
    assert result.exit_code == cli.EXIT_USAGE
    assert "not in the verified list" in result.output


def test_placeholder_commands_fail_loudly():
    for args in (["eval"], ["index-kb"]):
        result = runner.invoke(app, args)
        assert result.exit_code == cli.EXIT_USAGE
        assert "not implemented" in result.output


def test_settings_used_when_no_overrides(monkeypatch, target):
    """Without flags the CLI passes the resolved Settings through untouched."""
    calls = patch_run_audit(monkeypatch, make_report())
    monkeypatch.setattr(cli, "get_settings", lambda: Settings(_env_file=None))
    result = runner.invoke(app, ["audit", str(target)])
    assert result.exit_code == cli.EXIT_OK
    assert calls[0]["settings"].cache_mode == CacheMode.OFF
