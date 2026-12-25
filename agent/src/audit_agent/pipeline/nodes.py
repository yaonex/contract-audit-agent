"""Node functions and adapter layer for LangGraph pipeline."""
import time
from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from audit_agent.agents.base import AgentClient
from audit_agent.agents.discoverer import Discoverer
from audit_agent.config import Settings
from audit_agent.context.source import build_context, read_source_text
from audit_agent.llm.cost import BudgetExceeded, CostTracker
from audit_agent.observability.tracer import SpanHandle, Tracer
from audit_agent.pipeline.state import AuditState
from audit_agent.report.builder import (
    degradations_from_context,
    degradations_from_discovery,
    degradations_from_static_analysis,
)
from audit_agent.report.sanitize import sanitize_paths
from audit_agent.schemas.report import DegradationRecord, DegradationType
from audit_agent.static_analysis.slither_runner import run_slither

PIPELINE_NODES: tuple[str, ...] = (
    "static_analysis",
    "context_construction",
    "discoverer",
)


@dataclass
class PipelineDependencies:
    """Explicitly injected dependencies for pipeline nodes."""

    settings: Settings
    llm_client: AgentClient | None = None
    tracer: Tracer | None = None
    cost_tracker: CostTracker | None = None


def execute_node_with_wrapper(
    node_name: str,
    fn: Callable[[AuditState], dict[str, Any]],
    state: AuditState,
    *,
    cost_tracker: CostTracker | None,
    tracer: Tracer | None,
) -> dict[str, Any]:
    """Execute a node function with unified budget checks, tracing, timing, and error trapping."""
    # 1) Entry check: skip execution if pipeline already terminated
    if state.get("terminated", False):
        return {}

    target = state.get("target_path", "")
    root = state.get("root")
    safe_target = sanitize_paths(target, root)

    # 2) Pre-execution budget check
    if cost_tracker is not None:
        try:
            cost_tracker.check()
        except BudgetExceeded as exc:
            reason = sanitize_paths(f"Budget exceeded before {node_name}: {exc}", root)
            return {
                "terminated": True,
                "termination_reason": reason,
                "degradations": [
                    DegradationRecord(
                        stage=node_name,
                        type=DegradationType.EXECUTION_TERMINATED,
                        description=reason,
                        impact=f"Stage '{node_name}' skipped due to budget exhaustion.",
                        location=safe_target,
                    )
                ],
            }

    # 3) Tracer span & wall-clock timing
    span = (
        tracer.span("pipeline_node", node_name, target=safe_target)
        if tracer is not None
        else nullcontext(SpanHandle())
    )
    start_time = time.perf_counter()

    with span as sp:
        try:
            result = fn(state)
        except Exception as exc:  # noqa: BLE001
            sp.fail(str(exc))
            duration = round(time.perf_counter() - start_time, 4)
            reason = sanitize_paths(f"Error in {node_name}: {exc}", root)
            desc = sanitize_paths(f"Stage '{node_name}' terminated: {exc}", root)
            return {
                "terminated": True,
                "termination_reason": reason,
                "degradations": [
                    DegradationRecord(
                        stage=node_name,
                        type=DegradationType.EXECUTION_TERMINATED,
                        description=desc,
                        impact=f"Pipeline terminated during stage '{node_name}'.",
                        location=safe_target,
                    )
                ],
                "node_durations": {node_name: duration},
            }

        duration = round(time.perf_counter() - start_time, 4)
        if "node_durations" not in result:
            result["node_durations"] = {node_name: duration}

        # 4) Post-execution budget check
        if not result.get("terminated") and cost_tracker is not None:
            try:
                cost_tracker.check()
            except BudgetExceeded as exc:
                reason = sanitize_paths(f"Budget exceeded after {node_name}: {exc}", root)
                result["terminated"] = True
                result["termination_reason"] = reason
                deg = DegradationRecord(
                    stage=node_name,
                    type=DegradationType.EXECUTION_TERMINATED,
                    description=reason,
                    impact="Subsequent stages skipped due to budget exhaustion.",
                    location=safe_target,
                )
                result.setdefault("degradations", []).append(deg)

        return result

def make_static_analysis_node(
    deps: PipelineDependencies,
) -> Callable[[AuditState], dict[str, Any]]:
    """Create the static analysis node function."""

    def _static_analysis_impl(state: AuditState) -> dict[str, Any]:
        target = Path(state["target_path"])
        root = Path(state["root"]) if state.get("root") else None
        solc_version = state.get("solc_version")

        res = run_slither(
            target,
            settings=deps.settings,
            tracer=deps.tracer,
            solc_version=solc_version,
            root=root,
        )

        degradations = degradations_from_static_analysis(res.info)
        return {
            "static_analysis": res.info,
            "static_findings": res.findings,
            "tool_versions": res.tool_versions,
            "degradations": degradations,
            "completed_steps": ["static_analysis"],
        }

    def static_analysis_node(state: AuditState) -> dict[str, Any]:
        return execute_node_with_wrapper(
            "static_analysis",
            _static_analysis_impl,
            state,
            cost_tracker=deps.cost_tracker,
            tracer=deps.tracer,
        )

    return static_analysis_node


def make_context_construction_node(
    deps: PipelineDependencies,
) -> Callable[[AuditState], dict[str, Any]]:
    """Create the context construction node function."""

    def _context_construction_impl(state: AuditState) -> dict[str, Any]:
        target = Path(state["target_path"])
        root = Path(state["root"]) if state.get("root") else None
        max_tokens = state.get("context_max_tokens", deps.settings.context_max_tokens)

        ctx = build_context(
            target,
            root=root,
            max_tokens=max_tokens,
        )
        ctx_info = ctx.to_info()

        # Read source code text for snippet extraction / report
        source_code, _ = read_source_text(target)

        degradations = degradations_from_context(ctx_info)
        return {
            "context": ctx,
            "context_info": ctx_info,
            "source_code": source_code,
            "degradations": degradations,
            "completed_steps": ["context_construction"],
        }

    def context_construction_node(state: AuditState) -> dict[str, Any]:
        return execute_node_with_wrapper(
            "context_construction",
            _context_construction_impl,
            state,
            cost_tracker=deps.cost_tracker,
            tracer=deps.tracer,
        )

    return context_construction_node


def make_discoverer_node(
    deps: PipelineDependencies,
) -> Callable[[AuditState], dict[str, Any]]:
    """Create the discoverer LLM node function."""

    def _discoverer_impl(state: AuditState) -> dict[str, Any]:
        ctx = state.get("context")
        if ctx is None:
            raise ValueError("No source context available for discovery")

        if deps.llm_client is None:
            raise RuntimeError("No LLM client configured for Discoverer")

        prompt_version = state.get("prompt_version", "reentrancy.v1")
        categories = state.get("covered_categories", ["reentrancy"])
        category = categories[0] if categories else "reentrancy"

        discoverer = Discoverer(
            category=category,
            prompt_version=prompt_version,
            client=deps.llm_client,
            tracer=deps.tracer,
            timeout_s=deps.settings.agent_timeout_s,
        )

        findings, discovery_info = discoverer.run(ctx)
        degradations = degradations_from_discovery(discovery_info)

        return {
            "discovery_findings": findings,
            "discovery_info": discovery_info,
            "findings": findings,
            "degradations": degradations,
            "completed_steps": ["discoverer"],
        }

    def discoverer_node(state: AuditState) -> dict[str, Any]:
        return execute_node_with_wrapper(
            "discoverer",
            _discoverer_impl,
            state,
            cost_tracker=deps.cost_tracker,
            tracer=deps.tracer,
        )

    return discoverer_node

