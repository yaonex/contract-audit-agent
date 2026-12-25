"""AuditState schema and reducers."""
import operator
from typing import Annotated

from typing_extensions import TypedDict

from audit_agent.context.source import SourceContext
from audit_agent.schemas.finding import Finding
from audit_agent.schemas.report import (
    ContextInfo,
    DegradationRecord,
    DiscoveryInfo,
    StaticAnalysisInfo,
)


def merge_durations(a: dict[str, float], b: dict[str, float]) -> dict[str, float]:
    """Merge node duration dictionaries without losing prior recordings."""
    res = dict(a)
    res.update(b)
    return res


class AuditState(TypedDict, total=False):
    """LangGraph state representation for the contract audit pipeline.

    Follows strictly defined pipeline inputs, intermediate representations,
    append-only degradation and findings accumulation, and termination state.
    """

    # --- Inputs & Config ---
    target_path: str
    root: str | None
    model: str
    prompt_version: str
    covered_categories: list[str]
    max_total_tokens: int
    max_cost_usd: float
    context_max_tokens: int
    slither_min_impact: str
    solc_version: str | None

    # --- Intermediate Products ---
    static_analysis: StaticAnalysisInfo | None
    static_findings: list[Finding]
    tool_versions: dict[str, str]

    context: SourceContext | None
    context_info: ContextInfo | None
    source_code: str | None

    discovery_findings: list[Finding]
    discovery_info: DiscoveryInfo | None

    # Combined findings accumulated across analysis nodes
    findings: Annotated[list[Finding], operator.add]

    # Degradation records accumulated across all stages
    degradations: Annotated[list[DegradationRecord], operator.add]

    # Node execution wall-clock durations (in seconds)
    node_durations: Annotated[dict[str, float], merge_durations]

    # Execution tracking & termination
    completed_steps: Annotated[list[str], operator.add]
    terminated: bool
    termination_reason: str | None

