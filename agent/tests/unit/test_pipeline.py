"""Unit tests for LangGraph pipeline and run_audit assembly."""
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from audit_agent.config import Settings
from audit_agent.llm.client import LLMError
from audit_agent.llm.cost import BudgetExceeded, CostTracker
from audit_agent.llm.types import ChatResult, Usage
from audit_agent.observability.tracer import Tracer
from audit_agent.pipeline import (
    AuditRunResult,
    PipelineDependencies,
    build_audit_graph,
    run_audit,
)
from audit_agent.schemas.finding import (
    CodeLocation,
    Finding,
    FindingDraft,
    FindingSource,
    Severity,
)
from audit_agent.schemas.report import (
    DegradationType,
    StaticAnalysisInfo,
    StaticAnalysisStatus,
)
from audit_agent.static_analysis.slither_runner import StaticAnalysisResult

REPO_ROOT = Path(__file__).resolve().parents[3]
SAMPLE_BANK = REPO_ROOT / "samples" / "vulnerable" / "Bank.sol"


class FakeClient:
    """Mock LLM client returning scripted responses or raising errors."""

    def __init__(self, *replies: Any, budget: CostTracker | None = None) -> None:
        self._replies = list(replies)
        self.calls: list[dict[str, Any]] = []
        self.budget = budget

    def chat(self, messages: list[dict[str, Any]], **kwargs: Any) -> ChatResult:
        self.calls.append({"messages": messages, "kwargs": kwargs})
        if self.budget is not None:
            self.budget.check()
        if not self._replies:
            raise RuntimeError("FakeClient ran out of scripted replies")
        item = self._replies.pop(0)
        if isinstance(item, Exception):
            raise item
        if self.budget is not None and hasattr(item, "usage"):
            self.budget.record(item.usage)
        return item


def make_chat_result(
    findings_list: list[dict[str, Any]],
    prompt_tokens: int = 100,
    completion_tokens: int = 50,
) -> ChatResult:
    content = json.dumps({"findings": findings_list})
    return ChatResult(
        content=content,
        finish_reason="stop",
        usage=Usage(prompt_tokens=prompt_tokens, completion_tokens=completion_tokens),
    )


def make_slither_finding() -> Finding:
    draft = FindingDraft(
        category="reentrancy",
        title="Reentrancy in Bank.withdraw",
        description="External call before balance update in withdraw()",
        location=CodeLocation(
            file="Bank.sol",
            line_start=14,
            line_end=16,
            contract="Bank",
            function="withdraw",
        ),
        severity=Severity.HIGH,
        confidence=0.8,
        evidence=["Bank.sol:14"],
    )
    return Finding.from_draft(draft, FindingSource.SLITHER)


DISCOVERER_PAYLOAD = [
    {
        "title": "Reentrancy vulnerability in withdraw",
        "description": "State variable updated after external call",
        "line_start": 11,
        "line_end": 17,
        "function": "withdraw",
        "contract": "Bank",
        "quotes": [
            '(bool ok, ) = msg.sender.call{value: amount}("");',
            "balances[msg.sender] = 0;",
        ],
        "severity": "critical",
        "confidence": 0.9,
    }
]


@pytest.fixture
def mock_slither_ok(monkeypatch):
    """Mock run_slither returning 1 valid finding."""
    def _fake_run(*args, **kwargs):
        f = make_slither_finding()
        return StaticAnalysisResult(
            info=StaticAnalysisInfo(
                status=StaticAnalysisStatus.OK,
                n_results=1,
                n_kept=1,
                duration_s=0.25,
            ),
            findings=[f],
            tool_versions={"slither": "0.11.6", "solc": "0.8.34"},
        )

    monkeypatch.setattr("audit_agent.pipeline.nodes.run_slither", _fake_run)
    return _fake_run

def test_normal_path_three_nodes(mock_slither_ok, tmp_path):
    """Normal path: 3 nodes execute, state & report correct, funnel/tokens reconciled."""
    client = FakeClient(
        make_chat_result(DISCOVERER_PAYLOAD, prompt_tokens=150, completion_tokens=80)
    )
    settings = Settings(
        _env_file=None,
        report_dir=tmp_path / "reports",
        trace_dir=tmp_path / "traces",
    )
    fixed_ts = datetime(2026, 11, 11, 12, 0, 0, tzinfo=UTC)

    result = run_audit(
        SAMPLE_BANK,
        settings=settings,
        client=client,
        generated_at=fixed_ts,
    )

    assert isinstance(result, AuditRunResult)
    report = result.report

    # Check findings: MVP only includes Discoverer findings in final report
    assert len(report.findings) == 1
    disc_f = report.findings[0]
    assert disc_f.source == FindingSource.DISCOVERER
    assert disc_f.severity_source == "discoverer"
    assert disc_f.severity == Severity.CRITICAL

    # Funnel stats
    assert report.stats.slither_findings == 1
    assert report.stats.slither_status == "ok"
    assert report.stats.discoverer_candidates == 1
    assert report.stats.discoverer_status == "ok"
    assert report.stats.final_findings == 1
    assert report.stats.final_status == "ok"

    # Token and LLM accounting
    assert report.cost.llm_calls == 1
    assert report.stats.prompt_tokens == 150
    assert report.stats.completion_tokens == 80
    assert report.stats.total_tokens == 230

    # Durations recorded
    assert report.stats.duration_s >= 0.0

    # No unhandled degradations
    assert len(report.degradations) == 0


def test_slither_failed_continues(monkeypatch, tmp_path):
    """Slither compile failure: records degradation, continues, discoverer runs."""
    def _fake_slither_fail(*args, **kwargs):
        return StaticAnalysisResult(
            info=StaticAnalysisInfo(
                status=StaticAnalysisStatus.COMPILE_FAILED,
                error="Solidity compiler failed to compile Bank.sol",
                duration_s=0.1,
            ),
            findings=[],
            tool_versions={"slither": "0.11.6"},
        )

    monkeypatch.setattr("audit_agent.pipeline.nodes.run_slither", _fake_slither_fail)

    client = FakeClient(make_chat_result(DISCOVERER_PAYLOAD))
    settings = Settings(
        _env_file=None,
        report_dir=tmp_path / "reports",
        trace_dir=tmp_path / "traces",
    )

    result = run_audit(SAMPLE_BANK, settings=settings, client=client)
    report = result.report

    # Degradation logged
    assert len(report.degradations) == 1
    assert report.degradations[0].type == DegradationType.STATIC_ANALYSIS_FAILED
    assert "compile_failed" in report.degradations[0].description

    # Discoverer still produced finding
    assert len(report.findings) == 1
    assert report.stats.slither_findings is None
    assert report.stats.discoverer_candidates == 1
    assert report.stats.final_findings == 1


def test_context_truncated_degradation(mock_slither_ok, tmp_path):
    """Context budget small: marks context_truncated degradation and keeps going."""
    client = FakeClient(make_chat_result(DISCOVERER_PAYLOAD))
    settings = Settings(
        _env_file=None,
        report_dir=tmp_path / "reports",
        trace_dir=tmp_path / "traces",
        context_max_tokens=8_000,
    )

    # Large contract forces truncation
    large_contract = tmp_path / "LargeBank.sol"
    lines = ["// SPDX-License-Identifier: MIT\npragma solidity 0.8.34;\ncontract LargeBank {\n"]
    for i in range(2000):
        lines.append(f"    uint256 public var_{i} = {i};\n")
    lines.append("}\n")
    large_contract.write_text("".join(lines), encoding="utf-8")

    result = run_audit(large_contract, settings=settings, client=client)
    report = result.report

    truncated_degs = [d for d in report.degradations if d.type == DegradationType.CONTEXT_TRUNCATED]
    assert len(truncated_degs) >= 1
    assert report.context is not None
    assert report.context.truncated is True


def test_target_file_not_found_terminates(tmp_path):
    """Target file does not exist: terminates early, produces report explaining reason."""
    settings = Settings(
        _env_file=None,
        report_dir=tmp_path / "reports",
        trace_dir=tmp_path / "traces",
    )
    non_existent = tmp_path / "does_not_exist.sol"

    client = FakeClient()
    result = run_audit(non_existent, settings=settings, client=client)
    report = result.report

    assert report is not None
    assert len(report.findings) == 0

    term_degs = [d for d in report.degradations if d.type == DegradationType.EXECUTION_TERMINATED]
    assert len(term_degs) == 1
    assert "not found" in term_degs[0].description.lower()
    assert len(client.calls) == 0



def test_llm_unavailable_terminates(mock_slither_ok, tmp_path):
    """LLM completely unavailable: terminates, report shows static analysis completed."""
    client = FakeClient(LLMError("Authentication failed / connection refused"))
    settings = Settings(
        _env_file=None,
        report_dir=tmp_path / "reports",
        trace_dir=tmp_path / "traces",
    )

    result = run_audit(SAMPLE_BANK, settings=settings, client=client)
    report = result.report

    assert report is not None
    # Discoverer failed, so final findings is 0, but Slither findings preserved in funnel
    assert len(report.findings) == 0
    assert report.stats.slither_findings == 1
    assert report.run_status.status == "terminated"
    assert report.run_status.completed_steps == ["static_analysis", "context_construction"]
    # discoverer RAN and failed: it is the termination stage, not a skipped step.
    assert report.run_status.terminated_at == "discoverer"
    assert report.run_status.not_run_steps == []

    term_degs = [d for d in report.degradations if d.type == DegradationType.EXECUTION_TERMINATED]
    assert len(term_degs) == 1
    assert "discoverer" in term_degs[0].stage
    assert "Authentication failed" in term_degs[0].description


def test_budget_exceeded_terminates(mock_slither_ok, tmp_path):
    """Budget exhausted in discoverer: terminates, preserves prior stage findings."""
    settings = Settings(
        _env_file=None,
        report_dir=tmp_path / "reports",
        trace_dir=tmp_path / "traces",
    )
    tracker = CostTracker(max_total_tokens=50, max_cost_usd=0.1)
    # LLM call raises BudgetExceeded
    client = FakeClient(BudgetExceeded("token", 150.0, 50.0), budget=tracker)

    result = run_audit(
        SAMPLE_BANK,
        settings=settings,
        client=client,
        cost_tracker=tracker,
    )
    report = result.report

    assert report is not None
    assert len(report.findings) == 0
    assert report.stats.slither_findings == 1
    assert report.run_status.status == "terminated"
    assert report.run_status.completed_steps == ["static_analysis", "context_construction"]

    # Termination due to budget
    term_degs = [d for d in report.degradations if d.type == DegradationType.EXECUTION_TERMINATED]
    assert len(term_degs) == 1
    assert "budget" in term_degs[0].description.lower()
    assert len(client.calls) == 1


def test_subsequent_nodes_skipped_after_termination(tmp_path):
    """When static analysis terminates due to missing target, context and discoverer are skipped."""
    settings = Settings(
        _env_file=None,
        report_dir=tmp_path / "reports",
        trace_dir=tmp_path / "traces",
    )
    client = FakeClient()
    tracer = Tracer(run_id="test_skip", base_dir=tmp_path / "traces")

    deps = PipelineDependencies(settings=settings, llm_client=client, tracer=tracer)
    graph = build_audit_graph(deps)

    initial_state = {
        "target_path": str(tmp_path / "missing.sol"),
        "model": "deepseek-flash",
        "prompt_version": "reentrancy.v1",
        "covered_categories": ["reentrancy"],
        "max_total_tokens": 1000,
        "max_cost_usd": 1.0,
        "context_max_tokens": 8000,
        "slither_min_impact": "low",
        "solc_version": None,
        "static_analysis": None,
        "static_findings": [],
        "discovery_findings": [],
        "discovery_info": None,
        "context": None,
        "context_info": None,
        "source_code": None,
        "findings": [],
        "degradations": [],
        "node_durations": {},
        "tool_versions": {},
        "terminated": False,
        "termination_reason": None,
        "completed_steps": [],
    }

    final_state = graph.invoke(initial_state)

    assert final_state["terminated"] is True
    assert final_state["completed_steps"] == []
    assert final_state.get("context") is None
    assert final_state.get("discovery_findings") == []
    assert len(client.calls) == 0



def test_degradation_reducer_appends(monkeypatch, tmp_path):
    """Multiple nodes generating degradations accumulate via append reducer without overwriting."""
    def _fake_slither_fail(*args, **kwargs):
        return StaticAnalysisResult(
            info=StaticAnalysisInfo(
                status=StaticAnalysisStatus.TOOL_MISSING,
                error="Slither executable not found",
            ),
            findings=[],
        )

    monkeypatch.setattr("audit_agent.pipeline.nodes.run_slither", _fake_slither_fail)

    # First discoverer reply is invalid JSON, second is valid -> triggers 1 validation retry
    invalid_json_reply = ChatResult(
        content="I am not JSON",
        finish_reason="stop",
        usage=Usage(prompt_tokens=50, completion_tokens=20),
    )
    valid_reply = make_chat_result(DISCOVERER_PAYLOAD)
    client = FakeClient(invalid_json_reply, valid_reply)

    settings = Settings(
        _env_file=None,
        report_dir=tmp_path / "reports",
        trace_dir=tmp_path / "traces",
    )

    result = run_audit(SAMPLE_BANK, settings=settings, client=client)
    report = result.report

    # Should contain both STATIC_ANALYSIS_FAILED and LLM_VALIDATION_RETRY
    deg_types = {d.type for d in report.degradations}
    assert DegradationType.STATIC_ANALYSIS_FAILED in deg_types
    assert DegradationType.LLM_VALIDATION_RETRY in deg_types
    assert len(report.degradations) >= 2


def test_run_audit_write_disk_and_reproducibility(mock_slither_ok, tmp_path):
    """Test write_disk vs no write_disk and repeatability with fixed timestamp."""
    client1 = FakeClient(make_chat_result(DISCOVERER_PAYLOAD))
    client2 = FakeClient(make_chat_result(DISCOVERER_PAYLOAD))

    settings = Settings(
        _env_file=None,
        report_dir=tmp_path / "reports",
        trace_dir=tmp_path / "traces",
    )
    fixed_ts = datetime(2026, 11, 11, 12, 0, 0, tzinfo=UTC)

    # 1) No write disk
    res_no_write = run_audit(
        SAMPLE_BANK,
        write_disk=False,
        settings=settings,
        client=client1,
        run_id="run_fixed",
        generated_at=fixed_ts,
    )
    assert res_no_write.written_paths is None

    # 2) Write disk
    res_write = run_audit(
        SAMPLE_BANK,
        write_disk=True,
        output_dir=tmp_path / "custom_out",
        filename_prefix="test_audit",
        settings=settings,
        client=client2,
        run_id="run_fixed",
        generated_at=fixed_ts,
    )
    assert res_write.written_paths is not None
    json_path, md_path = res_write.written_paths
    assert json_path.is_file()
    assert md_path.is_file()
    assert json_path.stat().st_size > 0
    assert md_path.stat().st_size > 0

    # 3) Report equality (both runs produce identical report content)
    assert res_no_write.report.meta.run_id == res_write.report.meta.run_id
    assert len(res_no_write.report.findings) == len(res_write.report.findings)


def test_severity_source_override(tmp_path):
    """Verify Finding severity_source default derivation and explicit judge override."""
    # Default derivation
    slither_f = make_slither_finding()
    assert slither_f.severity_source == "slither"
    assert slither_f.confidence_source == "slither"

    draft = FindingDraft(
        category="reentrancy",
        title="Candidate",
        description="Candidate desc",
        location=CodeLocation(file="Bank.sol", line_start=1, line_end=2),
        severity=Severity.LOW,
        confidence=0.5,
    )
    disc_f = Finding.from_draft(draft, FindingSource.DISCOVERER)
    assert disc_f.severity_source == "discoverer"

    # Explicit override (e.g. future Judge)
    judge_f = Finding(
        category="reentrancy",
        title="Judged Finding",
        description="Verified and confirmed by Judge",
        location=CodeLocation(file="Bank.sol", line_start=11, line_end=15),
        severity=Severity.CRITICAL,
        confidence=0.99,
        severity_source="judge",
        confidence_source="judge",
    )
    assert judge_f.severity_source == "judge"
    assert judge_f.confidence_source == "judge"

    # Report builder preserves it
    from audit_agent.report.builder import build_report

    rep = build_report(SAMPLE_BANK, findings=[judge_f])
    assert rep.findings[0].severity_source == "judge"
    assert rep.findings[0].confidence_source == "judge"


def test_termination_funnel_and_summary_details(tmp_path):
    """P1 & P2: When terminated early, funnel shows '未执行（因前序终止）', summary shows run status."""
    from audit_agent.report.markdown import render_markdown

    settings = Settings(_env_file=None, report_dir=tmp_path / "reports", trace_dir=tmp_path / "traces")
    non_existent = tmp_path / "does_not_exist.sol"
    client = FakeClient()

    result = run_audit(non_existent, settings=settings, client=client)
    report = result.report

    # JSON assertions
    assert report.run_status.status == "terminated"
    assert report.run_status.terminated_at == "static_analysis"
    assert "not found" in (report.run_status.termination_reason or "").lower()
    assert report.run_status.completed_steps == []
    # The failing stage is reported by terminated_at; only the later stages are "not run".
    assert report.run_status.not_run_steps == ["context_construction", "discoverer"]

    assert report.stats.slither_status == "skipped"
    assert report.stats.slither_findings is None
    assert report.stats.discoverer_status == "skipped"
    assert report.stats.discoverer_candidates is None
    assert report.stats.final_status == "skipped"
    assert report.stats.final_findings is None

    # Markdown assertions
    md = render_markdown(report)
    assert "**Run Status**: `terminated`" in md
    assert "**Terminated At**: `static_analysis`" in md
    assert "- **Not Run Steps**: context_construction, discoverer" in md
    assert "- **Completed Steps**: none" in md
    assert "**Slither Findings**: 未执行（因前序终止）" in md
    assert "tool_missing" not in md
    assert "Execution Terminated: Zero Findings (Incomplete Run)" in md
    assert "本次运行未完成，零发现无意义" in md


def test_slither_real_failure_continues_funnel_display(monkeypatch, tmp_path):
    """P1: Slither failure with tool_missing displays real failure, distinct from not-run."""
    from audit_agent.report.markdown import render_markdown

    def _fake_tool_missing(*args, **kwargs):
        return StaticAnalysisResult(
            info=StaticAnalysisInfo(
                status=StaticAnalysisStatus.TOOL_MISSING,
                error="solc is not usable in environment",
            ),
            findings=[],
        )

    monkeypatch.setattr("audit_agent.pipeline.nodes.run_slither", _fake_tool_missing)

    client = FakeClient(make_chat_result(DISCOVERER_PAYLOAD))
    settings = Settings(_env_file=None, report_dir=tmp_path / "reports", trace_dir=tmp_path / "traces")

    result = run_audit(SAMPLE_BANK, settings=settings, client=client)
    report = result.report

    assert report.run_status.status == "completed"
    assert report.stats.slither_status == "failed"
    assert report.stats.discoverer_status == "ok"
    assert report.stats.discoverer_candidates == 1

    md = render_markdown(report)
    assert "**Run Status**: `completed`" in md
    assert "Failed (tool_missing: solc is not usable in environment)" in md
    assert "**Discoverer Candidates**: 1" in md

def test_three_zero_findings_snapshots(mock_slither_ok, tmp_path):
    """P2: Three zero-findings notices are distinct and mutually exclusive."""
    from audit_agent.report.builder import build_report
    from audit_agent.report.markdown import render_markdown
    from audit_agent.schemas.report import DegradationRecord, RunStatus

    # Snapshot A: Clean (completed, 0 degradations, 0 findings)
    rep_a = build_report(
        SAMPLE_BANK,
        findings=[],
        degradations=[],
        run_status=RunStatus(status="completed", completed_steps=["static_analysis", "context_construction", "discoverer"]),
    )
    md_a = render_markdown(rep_a)
    assert "Clean Result: Zero Findings" in md_a
    assert "Warning: Zero Findings with Degradations" not in md_a
    assert "Execution Terminated" not in md_a

    # Snapshot B: Degraded (completed, with degradations, 0 findings)
    rep_b = build_report(
        SAMPLE_BANK,
        findings=[],
        degradations=[
            DegradationRecord(
                stage="static_analysis",
                type=DegradationType.STATIC_ANALYSIS_FAILED,
                description="analysis timed out",
            )
        ],
        run_status=RunStatus(status="completed", completed_steps=["static_analysis", "context_construction", "discoverer"]),
    )
    md_b = render_markdown(rep_b)
    assert "Warning: Zero Findings with Degradations" in md_b
    assert "Clean Result" not in md_b
    assert "Execution Terminated" not in md_b

    # Snapshot C: Terminated (0 findings, terminated early)
    rep_c = build_report(
        SAMPLE_BANK,
        findings=[],
        degradations=[
            DegradationRecord(
                stage="static_analysis",
                type=DegradationType.EXECUTION_TERMINATED,
                description="target missing",
            )
        ],
        run_status=RunStatus(
            status="terminated",
            terminated_at="static_analysis",
            termination_reason="target missing",
            completed_steps=[],
            not_run_steps=["static_analysis", "context_construction", "discoverer"],
        ),
    )
    md_c = render_markdown(rep_c)
    assert "Execution Terminated: Zero Findings (Incomplete Run)" in md_c
    assert "本次运行未完成，零发现无意义" in md_c
    assert "Warning: Zero Findings with Degradations" not in md_c


def test_no_absolute_paths_in_json_and_markdown(mock_slither_ok, tmp_path):
    """P3: Absolute paths (Linux & Windows styles) in exception messages are sanitized."""
    from audit_agent.report.json_export import export_report_to_json
    from audit_agent.report.markdown import render_markdown

    err_msg = (
        "Crash reading /home/secret_user/repo/Bank.sol and "
        "Windows path C:\\Users\\SecretAdmin\\Documents\\Bank.sol failed"
    )
    client = FakeClient(LLMError(err_msg))
    settings = Settings(_env_file=None, report_dir=tmp_path / "reports", trace_dir=tmp_path / "traces")

    result = run_audit(SAMPLE_BANK, settings=settings, client=client)
    report = result.report

    json_str = export_report_to_json(report)
    md_str = render_markdown(report)

    # Linux absolute path leaked?
    assert "/home/secret_user" not in json_str
    assert "/home/secret_user" not in md_str

    # Windows absolute path leaked?
    assert "C:\\Users\\SecretAdmin" not in json_str
    assert "C:\\Users\\SecretAdmin" not in md_str
    assert "SecretAdmin" not in json_str
    assert "SecretAdmin" not in md_str

    # Placeholder present
    assert "<abs-path>" in json_str
    assert "<abs-path>" in md_str


def test_no_literal_backslash_n_in_markdown(mock_slither_ok, tmp_path):
    """P3b: Markdown rendering does not output literal '\\n' sequences."""
    from audit_agent.report.markdown import render_markdown

    settings = Settings(_env_file=None, report_dir=tmp_path / "reports", trace_dir=tmp_path / "traces")

    # 1. Normal run
    client = FakeClient(make_chat_result(DISCOVERER_PAYLOAD))
    res_normal = run_audit(SAMPLE_BANK, settings=settings, client=client)
    md_normal = render_markdown(res_normal.report)
    assert "\\n" not in md_normal

    # 2. Terminated run
    res_term = run_audit(tmp_path / "no_file.sol", settings=settings, client=FakeClient())
    md_term = render_markdown(res_term.report)
    assert "\\n" not in md_term


def test_llm_output_truncated_mapping_and_backward_compatibility():
    """P4: Discovery truncations map to LLM_OUTPUT_TRUNCATED, old JSON loads cleanly."""
    from audit_agent.report.builder import degradations_from_discovery
    from audit_agent.schemas.report import AuditReport, DiscoveryInfo

    # 1. Mapping
    info = DiscoveryInfo(truncations=2, retries=1)
    degs = degradations_from_discovery(info)
    assert len(degs) == 2
    trunc_deg = next(d for d in degs if d.type == DegradationType.LLM_OUTPUT_TRUNCATED)
    assert "模型输出长度触顶，已扩大上限重试" in trunc_deg.description

    # 2. Backward compatibility: load legacy JSON without run_status and with CONTEXT_TRUNCATED
    legacy_json = json.dumps({
        "meta": {
            "schema_version": "0.1.0",
            "run_id": "legacy_run",
            "model": "deepseek-flash",
            "prompt_version": "reentrancy.v1",
            "started_at": "2026-11-11T10:00:00Z",
            "generated_at": "2026-11-11T10:01:00Z",
            "target_path": "Bank.sol",
        },
        "target": "Bank.sol",
        "degradations": [
            {
                "stage": "discovery",
                "type": "context_truncated",
                "description": "old truncation message",
            }
        ],
    })

    restored = AuditReport.model_validate_json(legacy_json)
    assert restored.run_status.status == "completed"
    assert restored.degradations[0].type == DegradationType.CONTEXT_TRUNCATED

    # 3. Roundtrip preserves LLM_OUTPUT_TRUNCATED
    restored.degradations.append(trunc_deg)
    dumped = restored.model_dump_json()
    reloaded = AuditReport.model_validate_json(dumped)
    assert reloaded.degradations[-1].type == DegradationType.LLM_OUTPUT_TRUNCATED


