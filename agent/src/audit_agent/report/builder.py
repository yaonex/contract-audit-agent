"""Report builder: transforms upstream findings, metrics, and context into an AuditReport."""
import hashlib
import ipaddress
import logging
import re
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

from audit_agent.config import Settings, get_settings
from audit_agent.report.sanitize import redact_secrets, sanitize_paths
from audit_agent.schemas.finding import Finding, FindingStatus, Severity
from audit_agent.schemas.report import (
    AuditReport,
    CodeSnippet,
    ContextInfo,
    CostSummary,
    DegradationRecord,
    DegradationType,
    DiscoveryInfo,
    ExecutionStatus,
    ReportFinding,
    ReportStats,
    RunConfig,
    RunMeta,
    RunStatus,
    SnippetLine,
    StaticAnalysisInfo,
    StaticAnalysisStatus,
)

logger = logging.getLogger(__name__)

_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

_CORE_LINE_RE = re.compile(r"\bL(\d+)\b")


def sanitize_url(url: str | None) -> str:
    """Sanitize URL by stripping credentials, path, port, query, and redacting private hosts."""
    if not url:
        return ""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        if not host:
            return "redacted"
        # Check for localhost / loopback / private IP / internal domain suffixes
        if host in ("localhost", "127.0.0.1", "::1") or host.endswith(
            (".local", ".internal", ".lan", ".corp", ".home", ".test")
        ):
            return "<private-network>"
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_link_local:
                return "<private-network>"
        except ValueError:
            pass  # Not an IP address, regular domain name
        scheme = parts.scheme or "https"
        return f"{scheme}://{host}"
    except (ValueError, AttributeError):
        return "redacted"


def relative_display_path(path: Path | str, root: Path | str | None = None) -> str:
    """Format path as relative to root or cwd, never leaking absolute machine paths."""
    p = Path(path)
    base = Path(root).resolve() if root else Path.cwd().resolve()
    try:
        return p.resolve().relative_to(base).as_posix()
    except ValueError:
        return p.name


def extract_snippets(
    finding: Finding,
    source_lines: list[str],
    *,
    max_snippet_lines: int = 12,
    max_snippets: int = 3,
) -> tuple[list[CodeSnippet], list[DegradationRecord]]:
    """Extract code snippets from source_lines for a finding.

    - Centered on core lines identified from finding.evidence (or range midpoint).
    - Uses omission markers for lines outside the centered window.
    - If line range is invalid or out of bounds, returns empty snippets and a degradation record.
    """
    total_lines = len(source_lines)
    start = finding.location.line_start
    end = finding.location.line_end
    rel_file = finding.location.file

    degradations: list[DegradationRecord] = []

    # Validate line numbers
    if total_lines == 0 or start < 1 or end > total_lines or start > end:
        degradations.append(
            DegradationRecord(
                stage="snippet_extraction",
                type=DegradationType.LINE_NUMBER_INVALID,
                description=(
                    f"Line range {start}-{end} is invalid or outside source file {rel_file} "
                    f"(file has {total_lines} lines)"
                ),
                impact="Code snippet could not be extracted for this finding.",
                location=f"{finding.id} ({rel_file}:{start}-{end})",
            )
        )
        return [], degradations

    # Find core line numbers from evidence
    core_lines: list[int] = []
    for ev in finding.evidence:
        for match in _CORE_LINE_RE.finditer(ev):
            line_no = int(match.group(1))
            if start <= line_no <= end and line_no not in core_lines:
                core_lines.append(line_no)

    if not core_lines:
        core_lines = [(start + end) // 2]

    # Limit core lines to max_snippets
    core_lines = core_lines[:max_snippets]

    # If the whole range fits in max_snippet_lines, extract full range as one snippet
    span_len = end - start + 1
    if span_len <= max_snippet_lines:
        lines = [
            SnippetLine(line_number=i, content=source_lines[i - 1], is_omitted=False)
            for i in range(start, end + 1)
        ]
        return [CodeSnippet(file=rel_file, start_line=start, end_line=end, lines=lines)], []

    # Multi-line snippet: center around each core line
    snippets: list[CodeSnippet] = []
    seen_windows: list[tuple[int, int]] = []

    for core in core_lines:
        radius = (max_snippet_lines - 1) // 2
        w_start = max(start, core - radius)
        w_end = min(end, w_start + max_snippet_lines - 1)
        if w_end == end:
            w_start = max(start, w_end - max_snippet_lines + 1)

        # Avoid redundant snippets with exact same window
        if any(abs(w_start - s) < 2 and abs(w_end - e) < 2 for s, e in seen_windows):
            continue
        seen_windows.append((w_start, w_end))

        snippet_lines: list[SnippetLine] = []
        if w_start > start:
            omitted = w_start - start
            snippet_lines.append(
                SnippetLine(
                    line_number=None,
                    content=f"... [{omitted} lines omitted] ...",
                    is_omitted=True,
                )
            )

        for i in range(w_start, w_end + 1):
            snippet_lines.append(
                SnippetLine(line_number=i, content=source_lines[i - 1], is_omitted=False)
            )

        if w_end < end:
            omitted = end - w_end
            snippet_lines.append(
                SnippetLine(
                    line_number=None,
                    content=f"... [{omitted} lines omitted] ...",
                    is_omitted=True,
                )
            )

        snippets.append(
            CodeSnippet(file=rel_file, start_line=start, end_line=end, lines=snippet_lines)
        )

    return snippets[:max_snippets], []
def degradations_from_static_analysis(
    static_analysis: StaticAnalysisInfo | None,
) -> list[DegradationRecord]:
    """Map static analysis failure status to a degradation record."""
    if not static_analysis or static_analysis.status in (
        StaticAnalysisStatus.OK,
        StaticAnalysisStatus.NOT_RUN,
    ):
        return []
    return [
        DegradationRecord(
            stage="static_analysis",
            type=DegradationType.STATIC_ANALYSIS_FAILED,
            description=(
                f"Static analysis failed with status '{static_analysis.status.value}': "
                f"{static_analysis.error or 'unknown error'}"
            ),
            impact="Static analysis findings may be missing.",
        )
    ]


def degradations_from_context(
    context: ContextInfo | None,
) -> list[DegradationRecord]:
    """Map context truncation or decoding issues to degradation records."""
    if not context:
        return []
    records: list[DegradationRecord] = []
    if context.truncated:
        records.append(
            DegradationRecord(
                stage="context_building",
                type=DegradationType.CONTEXT_TRUNCATED,
                description=(
                    f"Source context was truncated to {context.max_tokens} tokens "
                    f"({len(context.included_ranges)} ranges included)."
                ),
                impact="Portions of the contract source were omitted from the audit context.",
                location=context.file,
            )
        )
    if context.had_decode_errors:
        records.append(
            DegradationRecord(
                stage="context_building",
                type=DegradationType.OTHER,
                description="Source file contained invalid UTF-8 bytes that were replaced.",
                impact="Some characters in the contract text may be distorted.",
                location=context.file,
            )
        )
    return records


def degradations_from_discovery(
    discovery: DiscoveryInfo | None,
) -> list[DegradationRecord]:
    """Map discovery validation retries or output truncations to degradation records."""
    if not discovery:
        return []
    records: list[DegradationRecord] = []
    if discovery.retries > 0:
        records.append(
            DegradationRecord(
                stage="discovery",
                type=DegradationType.LLM_VALIDATION_RETRY,
                description=(
                    f"Discoverer encountered {discovery.retries} structured output "
                    "validation retry attempts."
                ),
                impact="Potential model response formatting instability.",
            )
        )
    if discovery.truncations > 0:
        records.append(
            DegradationRecord(
                stage="discovery",
                type=DegradationType.LLM_OUTPUT_TRUNCATED,
                description=(
                    f"Discoverer output was truncated {discovery.truncations} times "
                    "due to token budget limit; 模型输出长度触顶，已扩大上限重试。"
                ),
                impact="Model output length limit reached; max_tokens was expanded and call retried.",
            )
        )
    return records



def build_report(
    target_path: str | Path,
    *,
    source_code: str | None = None,
    root: str | Path | None = None,
    findings: list[Finding] | None = None,
    static_analysis: StaticAnalysisInfo | None = None,
    discovery: DiscoveryInfo | None = None,
    context: ContextInfo | None = None,
    cost: CostSummary | None = None,
    degradations: list[DegradationRecord] | None = None,
    run_config: RunConfig | None = None,
    tool_versions: dict[str, str] | None = None,
    model: str | None = None,
    prompt_version: str | None = None,
    generated_at: datetime | None = None,
    started_at: datetime | None = None,
    run_id: str | None = None,
    duration_s: float | None = None,
    run_status: RunStatus | None = None,
    terminated: bool = False,
    termination_reason: str | None = None,
    completed_steps: list[str] | None = None,
    pipeline_steps: list[str] | tuple[str, ...] | None = None,
    settings: Settings | None = None,
) -> AuditReport:
    """Build a complete AuditReport object.

    Handles snippet extraction, degradation mapping from upstream signals,
    deterministic finding ordering, and funnel stats computation.
    """
    cfg = settings or get_settings()
    rel_target = relative_display_path(target_path, root)

    target_file = Path(target_path)
    if source_code is None and target_file.is_file():
        try:
            source_code = target_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            logger.warning("Could not read target source file: %s", target_path)
            source_code = ""

    source_lines = (
        source_code.replace("\r\n", "\n").split("\n") if source_code is not None else []
    )
    target_hash = (
        hashlib.sha256(source_code.encode("utf-8")).hexdigest() if source_code else None
    )

    all_degradations: list[DegradationRecord] = []
    seen_degs: set[tuple[str, str, str]] = set()

    def _add_deg(rec: DegradationRecord) -> None:
        clean_rec = DegradationRecord(
            stage=rec.stage,
            type=rec.type,
            description=sanitize_paths(redact_secrets(rec.description), root),
            impact=sanitize_paths(redact_secrets(rec.impact), root),
            location=sanitize_paths(rec.location, root) if rec.location else None,
        )
        key = (clean_rec.stage, clean_rec.type.value, clean_rec.description)
        if key not in seen_degs:
            seen_degs.add(key)
            all_degradations.append(clean_rec)

    if degradations:
        for d in degradations:
            _add_deg(d)

    # Map upstream degradation signals (if not already recorded)
    for d in degradations_from_static_analysis(static_analysis):
        _add_deg(d)
    for d in degradations_from_context(context):
        _add_deg(d)
    for d in degradations_from_discovery(discovery):
        _add_deg(d)

    # Process findings: snippet extraction and MVP status assignment
    input_findings = findings or []
    report_findings: list[ReportFinding] = []

    for f in input_findings:
        snippets, snippet_degs = extract_snippets(
            f,
            source_lines,
            max_snippet_lines=cfg.report_max_snippet_lines,
            max_snippets=cfg.report_max_snippets_per_finding,
        )
        for sd in snippet_degs:
            _add_deg(sd)

        status = (
            FindingStatus.UNVERIFIED
            if f.status == FindingStatus.CANDIDATE
            else f.status
        )

        rf = ReportFinding.from_finding(
            f,
            status=status,
            snippets=snippets,
            severity_source=f.severity_source,
            confidence_source=f.confidence_source,
            exploit_path=getattr(f, "exploit_path", None),
            recommendation=getattr(f, "recommendation", None),
        )
        report_findings.append(rf)

    # Sort findings deterministically (Decision 10)
    report_findings.sort(
        key=lambda f: (
            _SEVERITY_ORDER.get(f.severity, 99),
            -round(float(f.confidence), 4),
            f.location.file,
            f.location.line_start,
            f.location.line_end,
            f.id,
        )
    )

    # Assemble RunStatus
    all_steps = list(pipeline_steps or ["static_analysis", "context_construction", "discoverer"])
    completed = list(completed_steps or [])
    not_run = [s for s in all_steps if s not in completed]
    is_terminated = terminated or any(d.type == DegradationType.EXECUTION_TERMINATED for d in all_degradations)

    if run_status is not None:
        run_status_obj = run_status
    elif is_terminated:
        term_deg = next((d for d in all_degradations if d.type == DegradationType.EXECUTION_TERMINATED), None)
        raw_reason = termination_reason or (term_deg.description if term_deg else "Execution terminated early")
        clean_reason = sanitize_paths(redact_secrets(raw_reason), root)
        term_stage = term_deg.stage if (term_deg and term_deg.stage) else (not_run[0] if not_run else "unknown")
        # "Not run" means SKIPPED. The stage that ran and failed is reported by terminated_at;
        # listing it in both places reads like a contradiction ("terminated at discoverer,
        # steps not run: discoverer").
        skipped = (
            all_steps[all_steps.index(term_stage) + 1 :]
            if term_stage in all_steps
            else [s for s in not_run if s != term_stage]
        )
        run_status_obj = RunStatus(
            status=ExecutionStatus.TERMINATED,
            terminated_at=term_stage,
            termination_reason=clean_reason,
            completed_steps=completed,
            not_run_steps=skipped,
        )
    else:
        run_status_obj = RunStatus(
            status=ExecutionStatus.COMPLETED,
            completed_steps=completed or all_steps,
            not_run_steps=[],
        )

    # Assemble Stats
    if run_status_obj.status == ExecutionStatus.TERMINATED:
        if "static_analysis" in run_status_obj.completed_steps and static_analysis:
            if static_analysis.status == StaticAnalysisStatus.OK:
                slither_cnt = static_analysis.n_kept
                slither_st = "ok"
            elif static_analysis.status == StaticAnalysisStatus.NOT_RUN:
                slither_cnt = None
                slither_st = "disabled"
            else:
                slither_cnt = None
                slither_st = "failed"
        else:
            slither_cnt = None
            slither_st = "skipped"

        if "discoverer" in run_status_obj.completed_steps and discovery:
            candidate_cnt = discovery.model_returned
            disc_st = "ok"
        else:
            candidate_cnt = None
            disc_st = "skipped"

        final_cnt = None
        fin_st = "skipped"
    else:
        if static_analysis is None or static_analysis.status == StaticAnalysisStatus.NOT_RUN:
            slither_cnt = None
            slither_st = "disabled"
        elif static_analysis.status == StaticAnalysisStatus.OK:
            slither_cnt = static_analysis.n_kept
            slither_st = "ok"
        else:
            slither_cnt = None
            slither_st = "failed"

        candidate_cnt = (
            discovery.model_returned
            if discovery and discovery.model_returned > 0
            else len(input_findings)
        )
        disc_st = "ok"
        final_cnt = len(report_findings)
        fin_st = "ok"

    p_tok = cost.prompt_tokens if cost else 0
    c_tok = cost.completion_tokens if cost else 0
    calculated_duration = (
        (static_analysis.duration_s if static_analysis else 0.0)
        + (discovery.duration_s if discovery else 0.0)
    )
    effective_duration = duration_s if duration_s is not None else calculated_duration

    stats = ReportStats(
        slither_findings=slither_cnt,
        slither_status=slither_st,
        discoverer_candidates=candidate_cnt,
        discoverer_status=disc_st,
        final_findings=final_cnt,
        final_status=fin_st,
        prompt_tokens=p_tok,
        completion_tokens=c_tok,
        total_tokens=p_tok + c_tok,
        cost_usd=round(cost.cost_usd, 6) if cost else 0.0,
        duration_s=round(effective_duration, 3),
        llm_calls=cost.llm_calls if cost else 0,
        validation_retries=discovery.retries if discovery else 0,
    )

    effective_model = model or (run_config.model if run_config else cfg.llm_model)
    effective_prompt = (
        prompt_version
        or (run_config.prompt_version if run_config else "reentrancy.v1")
    )
    meta = RunMeta(
        schema_version="0.1.0",
        run_id=run_id or uuid4().hex[:12],
        model=effective_model,
        prompt_version=effective_prompt,
        tool_versions=tool_versions or {},
        started_at=started_at or generated_at or datetime.now(UTC),
        generated_at=generated_at or datetime.now(UTC),
        target_path=rel_target,
        target_hash=target_hash,
    )

    config_obj = run_config or RunConfig(
        model=effective_model,
        provider=sanitize_url(cfg.llm_base_url),
        prompt_version=effective_prompt,
        max_total_tokens=cfg.max_total_tokens,
        max_cost_usd=cfg.max_cost_usd,
        rag_enabled=False,
        verifier_enabled=False,
        judge_enabled=False,
        covered_categories=["reentrancy"],
    )

    return AuditReport(
        meta=meta,
        run_config=config_obj,
        run_status=run_status_obj,
        target=rel_target,
        findings=report_findings,
        stats=stats,
        degradations=all_degradations,
        cost=cost or CostSummary(),
        static_analysis=static_analysis or StaticAnalysisInfo(),
        discovery=discovery or DiscoveryInfo(),
        context=context,
    )

