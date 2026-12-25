"""CLI entrypoint: audit / eval / index-kb.

Exit codes of `audit` are a contract (eval runners and CI read them), not a hint:
    0  completed, no degradations
    1  terminated early (fatal error or budget exhausted); a report is still produced
    2  usage error (missing file, bad option, model not on the verified whitelist)
    3  completed, but at least one degradation was recorded (results may be partial)
"""
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from audit_agent.config import get_settings
from audit_agent.llm.types import CacheMode
from audit_agent.pipeline.run import run_audit
from audit_agent.schemas.report import AuditReport, ExecutionStatus

app = typer.Typer(help="Smart contract security audit agent.", no_args_is_help=True)
console = Console()
err_console = Console(stderr=True)

EXIT_OK = 0
EXIT_TERMINATED = 1
EXIT_USAGE = 2
EXIT_DEGRADED = 3


def exit_code_for(report: AuditReport) -> int:
    """Map a finished report to the CLI exit code (see the module docstring)."""
    if report.run_status.status == ExecutionStatus.TERMINATED:
        return EXIT_TERMINATED
    if report.degradations:
        return EXIT_DEGRADED
    return EXIT_OK


def _summary_table(report: AuditReport) -> Table:
    """Build the human-readable run summary. Pure formatting: no I/O, no LLM."""
    status = report.run_status
    terminated = status.status == ExecutionStatus.TERMINATED
    by_severity = report.counts_by_severity()
    by_source: dict[str, int] = {}
    for f in report.findings:
        by_source[f.source.value] = by_source.get(f.source.value, 0) + 1
    sources = ", ".join(f"{k}={v}" for k, v in sorted(by_source.items())) or "none"

    table = Table(show_header=False, box=None, pad_edge=False)
    table.add_column("field", style="bold")
    # fold, not the rich default: a truncated path or termination reason is worse than a
    # wrapped one, and the summary is also read from piped output with a narrow width.
    table.add_column("value", overflow="fold")

    table.add_row("Target", report.target or report.meta.target_path)
    table.add_row("Run ID", report.meta.run_id)
    table.add_row("Status", "[red]terminated[/red]" if terminated else status.status.value)
    if status.terminated_at:
        table.add_row("Terminated at", status.terminated_at)
    if status.termination_reason:
        table.add_row("Reason", status.termination_reason)
    table.add_row("Steps completed", ", ".join(status.completed_steps) or "none")
    if status.not_run_steps:
        table.add_row("Steps not run", ", ".join(status.not_run_steps))
    table.add_row(
        "Findings",
        f"{len(report.findings)} (critical={by_severity.get('critical', 0)}, "
        f"high={by_severity.get('high', 0)}, medium={by_severity.get('medium', 0)}, "
        f"low={by_severity.get('low', 0)})",
    )
    table.add_row("By source", sources)
    deg_style = "yellow" if report.degradations else "green"
    table.add_row("Degradations", f"[{deg_style}]{len(report.degradations)}[/{deg_style}]")
    table.add_row(
        "LLM usage",
        f"{report.stats.llm_calls} calls, {report.stats.total_tokens} tokens "
        f"(prompt={report.stats.prompt_tokens}, completion={report.stats.completion_tokens}), "
        f"${report.stats.cost_usd:.4f}",
    )
    table.add_row("Duration", f"{report.stats.duration_s:.2f}s")
    return table


@app.command()
def audit(
    path: Path = typer.Argument(..., help="Solidity source file to audit"),
    model: str | None = typer.Option(
        None, "--model", help="Override AUDIT_LLM_MODEL; must be a verified model"
    ),
    prompt_version: str | None = typer.Option(
        None, "--prompt-version", help="Prompt id, e.g. reentrancy.v1"
    ),
    out_dir: Path | None = typer.Option(
        None, "--out-dir", help="Directory for the JSON/Markdown report (default: AUDIT_REPORT_DIR)"
    ),
    no_write: bool = typer.Option(False, "--no-write", help="Do not write report files to disk"),
    cache_mode: CacheMode | None = typer.Option(
        None, "--cache-mode", help="Response cache mode: off | readwrite | replay"
    ),
    max_cost_usd: float | None = typer.Option(None, "--max-cost-usd", help="USD budget for this run"),
    max_total_tokens: int | None = typer.Option(
        None, "--max-total-tokens", help="Token budget for this run"
    ),
    json_output: bool = typer.Option(
        False, "--json", help="Print the report JSON to stdout instead of the summary table"
    ),
) -> None:
    """Audit one Solidity file: Slither -> context -> Discoverer -> report."""
    if not path.is_file():
        err_console.print(f"[red]error[/red]: target file not found: {path}")
        raise typer.Exit(EXIT_USAGE)

    updates: dict[str, object] = {}
    if cache_mode is not None:
        updates["cache_mode"] = cache_mode
    if max_cost_usd is not None:
        updates["max_cost_usd"] = max_cost_usd
    if max_total_tokens is not None:
        updates["max_total_tokens"] = max_total_tokens
    cfg = get_settings()
    if updates:
        cfg = cfg.model_copy(update=updates)

    try:
        result = run_audit(
            path,
            write_disk=not no_write,
            output_dir=out_dir,
            model=model,
            prompt_version=prompt_version,
            settings=cfg,
        )
    except ValueError as exc:
        # e.g. a model that is not on the verified whitelist: fail as a usage error.
        err_console.print(f"[red]error[/red]: {exc}")
        raise typer.Exit(EXIT_USAGE) from None

    report = result.report
    if json_output:
        # Plain echo on purpose: rich would wrap the JSON and break every downstream parser.
        typer.echo(report.model_dump_json(indent=2))
    else:
        console.print(_summary_table(report))
        if result.written_paths:
            json_path, md_path = result.written_paths
            console.print(
                f"[green]Report written[/green]: {json_path} (json), {md_path} (markdown)"
            )
        else:
            console.print("[dim]Report files not written (--no-write)[/dim]")

    raise typer.Exit(exit_code_for(report))


@app.command(name="eval")
def evaluate(dataset: str = typer.Option("smartbugs", help="Dataset name")) -> None:
    """Run evaluation on a dataset (Phase 1.3; not implemented yet)."""
    err_console.print(
        "[yellow]not implemented[/yellow]: the evaluation harness lands in Phase 1.3 "
        f"(requested dataset: {dataset}). See eval/README.md."
    )
    raise typer.Exit(EXIT_USAGE)


@app.command(name="index-kb")
def index_kb() -> None:
    """Build the RAG knowledge base (Phase 1.4; not implemented yet)."""
    err_console.print(
        "[yellow]not implemented[/yellow]: knowledge-base indexing lands in Phase 1.4."
    )
    raise typer.Exit(EXIT_USAGE)


if __name__ == "__main__":
    app()

