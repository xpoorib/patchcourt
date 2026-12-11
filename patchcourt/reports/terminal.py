"""Rich terminal rendering for the CLI."""

from __future__ import annotations

from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

from patchcourt.models.finding import Finding, Severity
from patchcourt.models.report import ReviewReport, Verdict

_SEV_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "bold cyan",
    Severity.INFO: "dim",
}
_VERDICT_STYLE = {
    Verdict.APPROVED: "bold green",
    Verdict.APPROVED_WITH_WARNINGS: "bold yellow",
    Verdict.CHANGES_REQUESTED: "bold dark_orange",
    Verdict.REJECTED: "bold red",
    Verdict.INCONCLUSIVE: "bold magenta",
}


def _console(console: Console | None) -> Console:
    return console or Console()


def severity_text(severity: Severity) -> Text:
    return Text(severity.value, style=_SEV_STYLE[severity])


def render_verdict_panel(report: ReviewReport, console: Console | None = None) -> Panel:
    decision = report.verdict
    style = _VERDICT_STYLE[decision.verdict]
    header = Text.assemble(
        (decision.verdict.emoji + " ", ""),
        (decision.verdict.value, style),
        ("   confidence ", "dim"),
        (f"{decision.confidence:.0%}", "bold"),
    )
    body = Text(decision.rationale, style="italic")
    stats = Text()
    stats.append(f"{report.stats.findings_total} findings · ", style="bold")
    stats.append(f"{report.stats.findings_verified} confirmed · ", style="green")
    stats.append(f"{report.stats.findings_unverified} unverified · ", style="yellow")
    stats.append(f"{report.stats.findings_refuted} refuted\n", style="red")
    stats.append(
        f"{report.stats.diffs.files_changed} files · +{report.stats.diffs.added}/-{report.stats.diffs.removed} · "
        f"{report.stats.duration_ms} ms · AI {'on' if report.ai_enabled else 'off'}",
        style="dim",
    )
    return Panel(
        Group(header, Text(""), body, Text(""), stats),
        title=f"[bold]🏛️  PatchCourt — review {report.id}[/bold]",
        subtitle=report.target_description[:80],
        border_style=style,
    )


def findings_table(findings: list[Finding], *, max_rows: int = 40) -> Table:
    table = Table(show_header=True, header_style="bold", expand=True, box=None)
    table.add_column("ID", style="dim", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Title", ratio=3)
    table.add_column("Location", ratio=2, style="cyan", no_wrap=False)
    table.add_column("Status", no_wrap=True)
    table.add_column("Conf.", justify="right", no_wrap=True)
    for finding in findings[:max_rows]:
        table.add_row(
            finding.id,
            severity_text(finding.severity),
            Text(finding.title, style="bold" if finding.is_confirmed else ""),
            finding.location,
            finding.verification_status.value,
            f"{finding.effective_confidence:.0%}",
        )
    if len(findings) > max_rows:
        table.add_row("…", "", f"{len(findings) - max_rows} more (use --output to see all)", "", "", "")
    return table


def agents_tree(report: ReviewReport) -> Tree:
    tree = Tree("🕵️  Reviewers")
    for agent in report.agents:
        node = tree.add(
            f"[bold]{agent.role}[/bold] [dim]({agent.mode})[/dim] — "
            f"{agent.findings_filed} filed, {agent.findings_refuted} refuted"
        )
        if agent.statement:
            node.add(Text(agent.statement, style="dim"))
        for concern in agent.concerns[:3]:
            node.add(Text(f"⚠ {concern}", style="yellow"))
    return tree


def render_terminal(
    report: ReviewReport,
    *,
    console: Console | None = None,
    show_agents: bool = True,
    show_trace: bool = False,
    show_refuted: bool = False,
    verbose: bool = False,
) -> None:
    con = _console(console)
    con.print(render_verdict_panel(report, con))

    active = report.sorted_findings()
    if active:
        con.print(findings_table(active))
    else:
        con.print("[green]No findings survived validation.[/green]")

    if report.verdict.recommended_actions:
        con.print()
        con.print("[bold]Next steps[/bold]")
        for action in report.verdict.recommended_actions:
            con.print(f"  • {action}")

    if show_trace:
        con.print()
        con.print("[bold]Judge rule trace[/bold]")
        for item in report.verdict.rule_trace:
            con.print(f"  [dim]·[/dim] {item}")

    if show_agents and report.agents:
        con.print()
        con.print(agents_tree(report))

    if show_refuted and report.refuted_findings:
        con.print()
        con.print(f"[bold]Withdrawn allegations ({len(report.refuted_findings)})[/bold]")
        for finding in report.refuted_findings[:20]:
            con.print(f"  [red]✗[/red] [dim]{finding.id}[/dim] {finding.title} — {finding.location}")

    if verbose and report.warnings:
        con.print()
        con.print("[bold]Warnings[/bold]")
        for warning in report.warnings:
            con.print(f"  [yellow]![/yellow] {warning}")

    if report.ai_enabled:
        con.print(
            f"[dim]AI reviewers: {report.ai_provider}/{report.ai_model} · "
            "AI claims are advisory and validated like any other evidence[/dim]"
        )
