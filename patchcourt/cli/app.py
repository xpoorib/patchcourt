"""PatchCourt CLI.

Commands
--------
``patchcourt review``           review a commit, range, diff or the working tree
``patchcourt github review``    review a GitHub pull request
``patchcourt report``           render a stored review
``patchcourt history``          list recent reviews
``patchcourt config``           show or initialise configuration
``patchcourt agents``           describe the five reviewers
``patchcourt analyzers``        list deterministic analyzers
``patchcourt dashboard``        run the optional web dashboard
``patchcourt version``          print the version

Global flags: ``--no-ai``, ``--provider``, ``--model``, ``--output``,
``--format``, ``--verbose``, ``--quiet``, ``--fail-on``.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from patchcourt import __version__
from patchcourt.cli.exit_codes import ExitCode, exit_code_for
from patchcourt.models.config import (
    ConfigError,
    ConfigFile,
    RepositoryConfig,
    load_config,
)
from patchcourt.utils.logging import configure_logging

app = typer.Typer(
    name="patchcourt",
    help="Adversarial multi-agent code review. Every change is challenged, defended and judged.",
    no_args_is_help=True,
    add_completion=False,
    rich_markup_mode="rich",
)
github_app = typer.Typer(help="GitHub pull-request integration.", no_args_is_help=True)
app.add_typer(github_app, name="github")

state: dict[str, object] = {}


def _console() -> Console:
    return state.get("console") or Console()  # type: ignore[return-value]


class CLIContext:
    verbose: bool = False
    quiet: bool = False


@app.callback()
def _root(
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Verbose diagnostics on stderr.")] = False,
    quiet: Annotated[bool, typer.Option("--quiet", "-q", help="Suppress non-essential output.")] = False,
    json_logs: Annotated[bool, typer.Option("--json-logs", help="Emit structured JSON logs.")] = False,
) -> None:
    """PatchCourt — adversarial code review with a deterministic core."""
    conn = Console(quiet=quiet, highlight=False)
    state["console"] = conn
    state["verbose"] = verbose
    state["quiet"] = quiet
    configure_logging(verbose=verbose, quiet=quiet, json_logs=json_logs)


# ---------------------------------------------------------------------------
# review
# ---------------------------------------------------------------------------
@app.command()
def review(
    path: Annotated[str, typer.Argument(help="Repository path (or file for --diff).")] = ".",
    commit: Annotated[str | None, typer.Option("--commit", "-c", help="Review a single commit.")] = None,
    base: Annotated[str | None, typer.Option("--base", "-b", help="Base revision (e.g. main).")] = None,
    head: Annotated[str | None, typer.Option("--head", "-H", help="Head revision (default HEAD).")] = None,
    diff: Annotated[str | None, typer.Option("--diff", "-d", help="Review a unified diff file.")] = None,
    staged: Annotated[bool, typer.Option("--staged", help="Review staged changes only.")] = False,
    no_ai: Annotated[bool, typer.Option("--no-ai", help="Force deterministic mode.")] = False,
    provider: Annotated[
        str | None, typer.Option("--provider", help="AI provider: ollama|openai|custom|disabled.")
    ] = None,
    model: Annotated[str | None, typer.Option("--model", help="Model name for the AI provider.")] = None,
    output: Annotated[
        str | None, typer.Option("--output", "-o", help="Write the report to this file or directory.")
    ] = None,
    fmt: Annotated[str, typer.Option("--format", "-f", help="Output format: terminal|markdown|json.")] = "terminal",
    fail_on: Annotated[
        str | None, typer.Option("--fail-on", help="Exit non-zero if a confirmed finding reaches this severity.")
    ] = None,
    ignore_path: Annotated[
        list[str] | None,
        typer.Option(
            "--ignore-path",
            help="Skip paths matching this glob (repeatable). Overrides config ignore_paths.",
        ),
    ] = None,
    config_file: Annotated[str | None, typer.Option("--config", help="Explicit config file.")] = None,
    no_history: Annotated[bool, typer.Option("--no-history", help="Do not persist this review.")] = False,
) -> None:
    """Review a patch: commit, revision range, diff file or working tree."""
    console = _console()
    fmt = fmt.lower()
    if fmt not in {"terminal", "markdown", "json"}:
        console.print(f"[red]Unknown format: {fmt}[/red] (choose terminal, markdown or json)")
        raise typer.Exit(ExitCode.USAGE)

    from patchcourt.core.pipeline import ReviewPipeline

    try:
        config = _load_config(Path(path), config_file)
    except ConfigError as exc:
        console.print(f"[red]Configuration error:[/red] {exc}")
        raise typer.Exit(ExitCode.USAGE) from exc

    if ignore_path:
        # CLI flags win over the config file, matching documented precedence.
        config = config.model_copy(update={"ignore_paths": [*config.ignore_paths, *ignore_path]})

    review_config = _review_config(config, no_ai=no_ai, provider=provider, model=model)
    ai_client = None
    if review_config.use_ai:
        from patchcourt.ai.factory import build_client

        try:
            ai_client = build_client(config.ai)
        except Exception as exc:
            console.print(f"[yellow]AI provider unavailable ({exc}); continuing in deterministic mode.[/yellow]")
            review_config = review_config.model_copy(update={"use_ai": False})

    pipeline = ReviewPipeline(config=config, review_config=review_config, ai_client=ai_client)

    try:
        with console.status("[bold]Convening the court…[/bold]") if not state.get("quiet") else _nullctx():
            target, changeset, repo_root = pipeline.resolve_target(
                path=path, commit=commit, base=base, head=head, diff_file=diff, staged=staged
            )
            run = pipeline.run(target, changeset, repository=repo_root)
    except Exception as exc:
        from patchcourt.git.errors import GitError

        if isinstance(exc, GitError):
            console.print(f"[red]Git error:[/red] {exc}")
        else:
            console.print(f"[red]Review failed:[/red] {type(exc).__name__}: {exc}")
            if state.get("verbose"):
                console.print_exception()
        raise typer.Exit(ExitCode.USAGE) from exc

    report = run.report
    _emit(report, console, fmt=fmt, output=output, verbose=bool(state.get("verbose")))

    if not no_history:
        _save_history(report, console)

    code = exit_code_for(report, fail_on=fail_on or config.fail_on_severity.value)
    raise typer.Exit(code)


class _nullctx:
    def __enter__(self):
        return self

    def __exit__(self, *exc: object) -> None:
        return None


# ---------------------------------------------------------------------------
# github
# ---------------------------------------------------------------------------
@github_app.command("review")
def github_review(
    pr: Annotated[int, typer.Option("--pr", "-p", help="Pull request number.", min=1)],
    repo: Annotated[
        str | None, typer.Option("--repo", "-r", help="owner/name (defaults to the current repository).")
    ] = None,
    publish: Annotated[bool, typer.Option("--publish", help="Publish the review comment to the PR.")] = False,
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Skip the interactive publish confirmation.")] = False,
    inline: Annotated[
        bool, typer.Option("--inline", help="Also post inline comments where locations are exact.")
    ] = False,
    no_ai: Annotated[bool, typer.Option("--no-ai", help="Force deterministic mode.")] = False,
    provider: Annotated[str | None, typer.Option("--provider")] = None,
    model: Annotated[str | None, typer.Option("--model")] = None,
    output: Annotated[str | None, typer.Option("--output", "-o")] = None,
    fmt: Annotated[str, typer.Option("--format", "-f", help="terminal|markdown|json.")] = "terminal",
    fail_on: Annotated[str | None, typer.Option("--fail-on")] = None,
    ignore_path: Annotated[
        list[str] | None,
        typer.Option("--ignore-path", help="Skip paths matching this glob (repeatable)."),
    ] = None,
) -> None:
    """Fetch a GitHub pull request, review it, optionally publish the result."""
    console = _console()
    from patchcourt.github.client import GitHubClient, GitHubError
    from patchcourt.github.pr import PullRequestReviewer

    try:
        client = GitHubClient.from_env()
    except GitHubError as exc:
        console.print(f"[red]GitHub:[/red] {exc}")
        raise typer.Exit(ExitCode.USAGE) from exc

    try:
        config = _load_config(Path("."), None)
    except ConfigError as exc:
        console.print(f"[red]Configuration error:[/red] {exc}")
        raise typer.Exit(ExitCode.USAGE) from exc
    if ignore_path:
        # CLI flags win over the config file, matching documented precedence.
        config = config.model_copy(update={"ignore_paths": [*config.ignore_paths, *ignore_path]})

    review_config = _review_config(config, no_ai=no_ai, provider=provider, model=model)
    ai_client = None
    if review_config.use_ai:
        from patchcourt.ai.factory import build_client

        try:
            ai_client = build_client(config.ai)
        except Exception as exc:
            console.print(f"[yellow]AI provider unavailable ({exc}); deterministic mode.[/yellow]")
            review_config = review_config.model_copy(update={"use_ai": False})

    reviewer = PullRequestReviewer(client, config=config, review_config=review_config, ai_client=ai_client)
    try:
        report, pr_meta = reviewer.review(repo=repo, number=pr)
    except GitHubError as exc:
        console.print(f"[red]GitHub error:[/red] {exc}")
        raise typer.Exit(ExitCode.USAGE) from exc

    _emit(report, console, fmt=fmt, output=output, verbose=bool(state.get("verbose")))
    _save_history(report, console)

    if publish:
        if config.github.require_confirmation and not yes:
            confirmed = typer.confirm(f"Publish this review to {pr_meta['repo']}#{pr} as a comment?", default=False)
            if not confirmed:
                console.print("[yellow]Publish cancelled — nothing was sent to GitHub.[/yellow]")
                raise typer.Exit(exit_code_for(report, fail_on=fail_on))
        try:
            url = reviewer.publish(report, pr_meta, inline=inline)
        except GitHubError as exc:
            console.print(f"[red]Publishing failed:[/red] {exc}")
            raise typer.Exit(ExitCode.USAGE) from exc
        console.print(f"[green]Review published:[/green] {url}")

    raise typer.Exit(exit_code_for(report, fail_on=fail_on))


# ---------------------------------------------------------------------------
# report / history
# ---------------------------------------------------------------------------
@app.command()
def report(
    review_id: Annotated[str | None, typer.Argument(help="Review id (defaults to the latest).")] = None,
    fmt: Annotated[str, typer.Option("--format", "-f", help="markdown|json|terminal.")] = "markdown",
    output: Annotated[str | None, typer.Option("--output", "-o", help="Write to file instead of stdout.")] = None,
) -> None:
    """Render a stored review report."""
    console = _console()
    from patchcourt.storage.history import HistoryStore

    try:
        store = HistoryStore()
    except Exception as exc:
        console.print(f"[red]History unavailable:[/red] {exc}")
        raise typer.Exit(ExitCode.USAGE) from exc

    with store:
        if review_id:
            payload = store.get(review_id)
            if payload is None:
                console.print(f"[red]No review with id {review_id}[/red]")
                raise typer.Exit(ExitCode.USAGE)
        else:
            recent = store.list_reviews(limit=1)
            if not recent:
                console.print("[yellow]No reviews stored yet. Run `patchcourt review .` first.[/yellow]")
                raise typer.Exit(ExitCode.USAGE)
            payload = store.get(recent[0].id)
            if payload is None:
                console.print("[red]Stored review could not be read.[/red]")
                raise typer.Exit(ExitCode.INTERNAL)

    fmt = fmt.lower()
    if fmt == "json":
        text = json.dumps(payload, indent=2, ensure_ascii=False)
    elif fmt == "markdown":
        from patchcourt.models.report import ReviewReport
        from patchcourt.reports.markdown import render_markdown

        text = render_markdown(ReviewReport.model_validate(_remap_payload(payload)))
    elif fmt == "terminal":
        from patchcourt.models.report import ReviewReport
        from patchcourt.reports.terminal import render_terminal

        render_terminal(ReviewReport.model_validate(_remap_payload(payload)), console=console, show_trace=True)
        return
    else:
        console.print(f"[red]Unknown format: {fmt}[/red]")
        raise typer.Exit(ExitCode.USAGE)

    if output:
        Path(output).expanduser().write_text(text, encoding="utf-8")
        console.print(f"[green]Written to {output}[/green]")
    else:
        console.print(text, markup=False, highlight=False)


@app.command()
def history(
    limit: Annotated[int, typer.Option("--limit", "-n", help="Number of reviews to show.", min=1, max=200)] = 15,
    repository: Annotated[str | None, typer.Option("--repository", help="Filter by repository name.")] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Output JSON.")] = False,
) -> None:
    """List recent reviews."""
    console = _console()
    from patchcourt.storage.history import HistoryStore

    with HistoryStore() as store:
        records = store.list_reviews(limit=limit, repository=repository)
        stats = store.stats(repository=repository)

    if as_json:
        console.print_json(
            json.dumps(
                [
                    {
                        "id": r.id,
                        "created_at": r.created_at,
                        "repository": r.repository,
                        "target": r.target,
                        "verdict": r.verdict,
                        "findings": r.findings_total,
                        "confirmed": r.findings_confirmed,
                    }
                    for r in records
                ]
            )
        )
        return

    if not records:
        console.print("[yellow]No reviews recorded yet.[/yellow]")
        return
    table = Table(title=f"Review history ({stats['reviews']} total)", header_style="bold")
    table.add_column("ID", style="dim")
    table.add_column("When")
    table.add_column("Repository")
    table.add_column("Target", overflow="fold")
    table.add_column("Verdict")
    table.add_column("Findings", justify="right")
    for record in records:
        table.add_row(
            record.id,
            record.created_at[:19].replace("T", " "),
            record.repository,
            record.target[:50],
            _verdict_markup(record.verdict),
            f"{record.findings_confirmed}/{record.findings_total}",
        )
    console.print(table)
    by_verdict = ", ".join(f"{k}: {v}" for k, v in sorted(stats["by_verdict"].items()))  # type: ignore[union-attr]
    console.print(f"[dim]Verdicts: {by_verdict or 'n/a'} · avg duration {stats['avg_duration_ms']} ms[/dim]")


# ---------------------------------------------------------------------------
# config / agents / analyzers / version / dashboard
# ---------------------------------------------------------------------------
@app.command()
def config(
    init: Annotated[bool, typer.Option("--init", help="Write a starter .patchcourt.toml here.")] = False,
    path: Annotated[str, typer.Option("--path", help="Repository path.")] = ".",
    as_json: Annotated[bool, typer.Option("--json", help="Print effective config as JSON.")] = False,
) -> None:
    """Show the effective configuration, or create a starter file."""
    console = _console()
    target = Path(path) / ".patchcourt.toml"
    if init:
        if target.exists():
            console.print(f"[yellow]{target} already exists — not overwriting.[/yellow]")
            raise typer.Exit(ExitCode.USAGE)
        target.write_text(ConfigFile().to_toml(), encoding="utf-8")
        console.print(f"[green]Wrote {target}[/green] — secrets belong in environment variables, not here.")
        return

    try:
        repo_config = load_config(Path(path))
    except ConfigError as exc:
        console.print(f"[red]Configuration error:[/red] {exc}")
        raise typer.Exit(ExitCode.USAGE) from exc

    if as_json:
        console.print_json(repo_config.model_dump_json())
        return

    table = Table(title="Effective configuration", header_style="bold")
    table.add_column("Setting")
    table.add_column("Value")
    for section_name, section in (
        ("verdict", repo_config.verdict),
        ("ai", repo_config.ai),
        ("limits", repo_config.limits),
        ("github", repo_config.github),
    ):
        for key, value in section.model_dump().items():
            rendered = json.dumps(str(value)) if isinstance(value, (list, dict)) else str(value)
            table.add_row(f"{section_name}.{key}", rendered[:90])
    for key in ("min_confidence", "fail_on_severity", "ignore_paths"):
        table.add_row(key, str(getattr(repo_config, key))[:90])
    console.print(table)
    console.print(
        "[dim]Precedence: CLI flags → PATCHCOURT_* env → .patchcourt.toml → defaults. "
        "API keys are read only from the environment.[/dim]"
    )


@app.command()
def agents() -> None:
    """Describe the five adversarial reviewers."""
    console = _console()
    from patchcourt.agents.registry import build_agents

    table = Table(title="PatchCourt reviewers", header_style="bold")
    table.add_column("Role", style="bold cyan")
    table.add_column("Purpose", ratio=1)
    table.add_column("Files findings", justify="center")
    for role, agent in build_agents().items():
        table.add_row(role.display, role.purpose, "yes" if agent.files_findings else "no")
    console.print(table)
    console.print(
        "[dim]Reviewers investigate independently; the Defender challenges their findings, "
        "every claim is validated against the diff, and the Judge applies the verdict policy.[/dim]"
    )


@app.command()
def analyzers() -> None:
    """List the deterministic analyzers (no AI required)."""
    console = _console()
    from patchcourt.analyzers.registry import DEFAULT_ANALYZERS

    table = Table(title="Deterministic analyzers", header_style="bold")
    table.add_column("Name", style="bold cyan")
    table.add_column("Description", ratio=1)
    for cls in DEFAULT_ANALYZERS:
        table.add_row(cls.name, cls.description)
    console.print(table)
    from patchcourt.utils.subproc import tool_available

    externals = [tool for tool in ("ruff", "bandit", "semgrep") if tool_available(tool)]
    console.print(
        f"[dim]External scanners detected: {', '.join(externals) or 'none'} "
        "(enable with enable_external_scanners = true)[/dim]"
    )


@app.command()
def version() -> None:
    """Print the PatchCourt version and environment."""
    console = _console()
    import platform

    console.print(
        Panel(
            f"[bold]PatchCourt[/bold] v{__version__}\n"
            f"Python {platform.python_version()} · {platform.system()} {platform.machine()}\n"
            "Deterministic core: no AI provider required.",
            border_style="cyan",
        )
    )


@app.command()
def dashboard(
    host: Annotated[str, typer.Option("--host", help="Bind address.")] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port", help="Port.", min=1, max=65535)] = 8000,
    reload: Annotated[bool, typer.Option("--reload", help="Auto-reload (development).")] = False,
) -> None:
    """Run the optional web dashboard (requires the `api` extra)."""
    console = _console()
    try:
        import uvicorn
    except ImportError as exc:  # pragma: no cover - optional dependency
        console.print("[red]The dashboard requires the api extra:[/red] pip install 'patchcourt[api]'")
        raise typer.Exit(ExitCode.USAGE) from exc
    console.print(f"[bold]PatchCourt dashboard[/bold] → http://{host}:{port}")
    if reload:
        uvicorn.run("patchcourt.api.app:create_app", factory=True, host=host, port=port, reload=True)
    else:
        from patchcourt.api.app import create_app

        uvicorn.run(create_app(), host=host, port=port)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _load_config(path: Path, config_file: str | None) -> RepositoryConfig:
    if config_file:
        return ConfigFile.load(Path(config_file)).patchcourt
    return load_config(path)


def _review_config(config: RepositoryConfig, *, no_ai: bool, provider: str | None, model: str | None):
    from patchcourt.models.agents import ReviewConfig

    ai_config = config.ai
    selected_provider = provider or ai_config.provider
    enabled = ai_config.enabled and selected_provider not in ("disabled", "none", "off")
    if no_ai:
        enabled = False
    return ReviewConfig(
        use_ai=enabled,
        ai_provider=selected_provider if enabled else None,
        ai_model=model or ai_config.model,
        min_confidence=config.min_confidence,
        enable_secret_scan=config.enable_secret_scan,
        enable_dependency_scan=config.enable_dependency_scan,
        enable_static_checks=config.enable_static_checks,
        enable_external_scanners=config.enable_external_scanners,
    )


def _emit(report, console: Console, *, fmt: str, output: str | None, verbose: bool) -> None:
    from patchcourt.reports.json_report import render_json
    from patchcourt.reports.markdown import render_markdown
    from patchcourt.reports.terminal import render_terminal

    if fmt == "terminal":
        render_terminal(
            report,
            console=console,
            show_trace=verbose,
            show_agents=True,
            show_refuted=verbose,
            verbose=verbose,
        )
        if output:
            _write_artifacts(report, Path(output), console)
        return

    text = render_json(report) if fmt == "json" else render_markdown(report)

    if output:
        target = Path(output).expanduser()
        if target.is_dir() or output.endswith(("/", "\\")) or target.suffix == "":
            target.mkdir(parents=True, exist_ok=True)
            extension = "json" if fmt == "json" else "md"
            target = target / f"patchcourt-{report.id}.{extension}"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        console.print(f"[green]Report written to {target}[/green]")
    else:
        console.print(text, markup=False, highlight=False)


def _write_artifacts(report, directory: Path, console: Console) -> None:
    from patchcourt.reports.json_report import render_json
    from patchcourt.reports.markdown import render_markdown

    directory.mkdir(parents=True, exist_ok=True)
    json_path = directory / f"patchcourt-{report.id}.json"
    md_path = directory / f"patchcourt-{report.id}.md"
    json_path.write_text(render_json(report), encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    console.print(f"[green]Reports written to {json_path} and {md_path}[/green]")


def _save_history(report, console: Console) -> None:
    try:
        from patchcourt.storage.history import HistoryStore

        with HistoryStore() as store:
            store.save(report)
    except Exception as exc:
        console.print(f"[yellow]Could not save review history: {exc}[/yellow]")


def _verdict_markup(verdict: str) -> str:
    return {
        "APPROVED": "[green]APPROVED[/green]",
        "APPROVED_WITH_WARNINGS": "[yellow]APPROVED_WITH_WARNINGS[/yellow]",
        "CHANGES_REQUESTED": "[dark_orange]CHANGES_REQUESTED[/dark_orange]",
        "REJECTED": "[red]REJECTED[/red]",
        "INCONCLUSIVE": "[magenta]INCONCLUSIVE[/magenta]",
    }.get(verdict, verdict)


def _remap_payload(payload: dict) -> dict:
    """Convert stored JSON back into a ReviewReport model payload."""
    decision = payload.get("verdict", {})
    return {
        "id": payload.get("id", "unknown"),
        "created_at": payload.get("created_at"),
        "schema_version": payload.get("schema_version", "1.0"),
        "tool_version": (payload.get("tool") or {}).get("version", __version__),
        "repository": payload.get("repository", ""),
        "target_description": payload.get("target", ""),
        "base_ref": payload.get("base_ref"),
        "head_ref": payload.get("head_ref"),
        "head_sha": payload.get("head_sha"),
        "commits": payload.get("commits", []),
        "files": payload.get("files", []),
        "languages": payload.get("languages", {}),
        "verdict": {
            "verdict": decision.get("value", "INCONCLUSIVE"),
            "rationale": decision.get("rationale", ""),
            "rule_trace": decision.get("rule_trace", []),
            "blocking_findings": decision.get("blocking_findings", []),
            "unresolved": decision.get("unresolved", []),
            "recommended_actions": decision.get("recommended_actions", []),
            "confidence": decision.get("confidence", 0.0),
        },
        "status": payload.get("status", "completed"),
        "summary": payload.get("summary", ""),
        "findings": [_remap_finding(f) for f in payload.get("findings", [])],
        "refuted_findings": [_remap_finding(f) for f in payload.get("refuted_findings", [])],
        "duplicates_merged": payload.get("duplicates_merged", 0),
        "cross_examination": payload.get("cross_examination", []),
        "agents": payload.get("agents", []),
        "stats": payload.get("stats", {}),
        "ai_enabled": (payload.get("ai") or {}).get("enabled", False),
        "ai_provider": (payload.get("ai") or {}).get("provider"),
        "ai_model": (payload.get("ai") or {}).get("model"),
        "warnings": payload.get("warnings", []),
        "metadata": payload.get("metadata", {}),
    }


def _remap_finding(finding: dict) -> dict:
    return {
        "id": finding["id"],
        "title": finding["title"],
        "category": finding["category"],
        "severity": finding["severity"],
        "confidence": finding["confidence"],
        "description": finding["description"],
        "file_path": finding.get("file_path"),
        "line_start": finding.get("line_start"),
        "line_end": finding.get("line_end"),
        "evidence": finding.get("evidence", []),
        "reviewer": finding["reviewer"],
        "counterarguments": finding.get("counterarguments", []),
        "recommendation": finding["recommendation"],
        "verification_status": finding.get("verification_status", "unverified"),
        "source": finding.get("source", "deterministic"),
        "rule_id": finding.get("rule_id"),
        "tags": finding.get("tags", []),
    }


def main() -> None:
    """Console entry point."""
    try:
        app()
    except BrokenPipeError:  # pragma: no cover - piping into head
        sys.exit(0)


if __name__ == "__main__":  # pragma: no cover
    main()
