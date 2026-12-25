"""Audit execution entrypoint: run_audit assembly."""
from datetime import UTC, datetime
from pathlib import Path
from typing import NamedTuple
from uuid import uuid4

from audit_agent.agents.base import AgentClient
from audit_agent.config import Settings, get_settings
from audit_agent.llm.client import LLMClient
from audit_agent.llm.cost import CostTracker
from audit_agent.observability.tracer import Tracer
from audit_agent.pipeline.graph import build_audit_graph
from audit_agent.pipeline.nodes import PIPELINE_NODES, PipelineDependencies
from audit_agent.pipeline.state import AuditState
from audit_agent.report.builder import build_report, sanitize_url
from audit_agent.report.writer import write_report
from audit_agent.schemas.report import AuditReport, RunConfig


class AuditRunResult(NamedTuple):
    """Result returned by run_audit, including the report and optional written file paths."""

    report: AuditReport
    written_paths: tuple[Path, Path] | None = None


def run_audit(
    target_path: str | Path,
    *,
    write_disk: bool = False,
    output_dir: str | Path | None = None,
    filename_prefix: str | None = None,
    root: str | Path | None = None,
    run_id: str | None = None,
    model: str | None = None,
    prompt_version: str | None = None,
    categories: list[str] | None = None,
    settings: Settings | None = None,
    client: AgentClient | None = None,
    tracer: Tracer | None = None,
    cost_tracker: CostTracker | None = None,
    generated_at: datetime | None = None,
) -> AuditRunResult:
    """Execute end-to-end security audit on target_path using LangGraph minimal graph.

    Args:
        target_path: Path to the Solidity contract file.
        write_disk: If True, writes JSON and Markdown report files to disk.
        output_dir: Directory where reports will be written (defaults to settings.report_dir).
        filename_prefix: Optional prefix for the generated report files.
        root: Audit root directory for relative paths.
        run_id: Run identifier (auto-generated if omitted).
        model: LLM model name (defaults to settings.llm_model). Must be on the verified
            whitelist; the name is applied to the LLM client, not only to the report.
        prompt_version: Prompt id (defaults to 'reentrancy.v1').
        categories: Vulnerability categories to run discoverers for (default: reentrancy).
        settings: Application settings instance.
        client: Optional AgentClient (injectable for testing).
        tracer: Optional Tracer (injectable for testing).
        cost_tracker: Optional CostTracker (injectable for testing).
        generated_at: Optional fixed timestamp for reproducible testing.

    Returns:
        AuditRunResult with the AuditReport and optional written paths.
    """
    cfg = settings or get_settings()
    effective_run_id = run_id or uuid4().hex[:12]
    effective_model = model or cfg.llm_model
    effective_prompt = prompt_version or "reentrancy.v1"
    covered = list(categories) if categories else ["reentrancy"]
    started_at = datetime.now(UTC)

    # An explicit model must actually be called, not only written into the report: a report
    # claiming a model that did not produce the findings poisons the model-swap experiments.
    # LLMClient rejects names that are not on the verified whitelist (llm/models.py).
    if effective_model != cfg.llm_model:
        cfg = cfg.model_copy(update={"llm_model": effective_model})

    tracker = cost_tracker or CostTracker.from_settings(cfg)
    if client is not None and hasattr(client, "budget") and client.budget is None:
        try:
            client.budget = tracker
        except AttributeError:
            pass

    trc = tracer or Tracer(run_id=effective_run_id, base_dir=cfg.trace_dir)
    llm = client or LLMClient(cfg, tracer=trc, budget=tracker)

    initial_state: AuditState = {
        "target_path": str(target_path),
        "root": str(root) if root else None,
        "model": effective_model,
        "prompt_version": effective_prompt,
        "covered_categories": covered,
        "max_total_tokens": cfg.max_total_tokens,
        "max_cost_usd": cfg.max_cost_usd,
        "context_max_tokens": cfg.context_max_tokens,
        "slither_min_impact": cfg.slither_min_impact,
        "solc_version": cfg.solc_version,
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

    deps = PipelineDependencies(
        settings=cfg,
        llm_client=llm,
        tracer=trc,
        cost_tracker=tracker,
    )
    graph = build_audit_graph(deps)
    final_state = graph.invoke(initial_state)

    total_duration = sum(final_state.get("node_durations", {}).values())

    report = build_report(
        target_path=target_path,
        source_code=final_state.get("source_code"),
        root=root,
        findings=final_state.get("findings", []),
        static_analysis=final_state.get("static_analysis"),
        discovery=final_state.get("discovery_info"),
        context=final_state.get("context_info"),
        cost=tracker.snapshot(),
        degradations=final_state.get("degradations", []),
        run_config=RunConfig(
            model=effective_model,
            provider=sanitize_url(cfg.llm_base_url),
            prompt_version=effective_prompt,
            max_total_tokens=cfg.max_total_tokens,
            max_cost_usd=cfg.max_cost_usd,
            covered_categories=covered,
        ),
        tool_versions=final_state.get("tool_versions", {}),
        model=effective_model,
        prompt_version=effective_prompt,
        started_at=started_at,
        generated_at=generated_at,
        run_id=effective_run_id,
        duration_s=total_duration,
        terminated=final_state.get("terminated", False),
        termination_reason=final_state.get("termination_reason"),
        completed_steps=final_state.get("completed_steps", []),
        pipeline_steps=PIPELINE_NODES,
        settings=cfg,
    )

    written_paths = None
    if write_disk:
        written_paths = write_report(
            report,
            output_dir=output_dir,
            filename_prefix=filename_prefix,
            settings=cfg,
        )

    return AuditRunResult(report=report, written_paths=written_paths)
