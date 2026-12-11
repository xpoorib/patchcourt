"""Markdown report — used by the CLI, the API and GitHub PR comments.

A GitHub variant is produced by :func:`render_github_comment`, which is
deliberately shorter and uses collapsible sections so it does not drown the
PR timeline.
"""

from __future__ import annotations

from patchcourt.models.finding import Finding, FindingStatus, Severity
from patchcourt.models.report import ReviewReport
from patchcourt.utils.redaction import redact

_SEV_BADGE = {
    Severity.CRITICAL: "🟥 CRITICAL",
    Severity.HIGH: "🟧 HIGH",
    Severity.MEDIUM: "🟨 MEDIUM",
    Severity.LOW: "🟦 LOW",
    Severity.INFO: "⬜ INFO",
}

_STATUS_LABEL = {
    FindingStatus.VERIFIED: "✅ verified",
    FindingStatus.DISPUTED: "⚠️ disputed",
    FindingStatus.UNVERIFIED: "❔ unverified",
    FindingStatus.REFUTED: "❌ refuted",
    FindingStatus.DUPLICATE: "🔁 duplicate",
}


def _section(title: str, body: str) -> list[str]:
    return [f"## {title}", "", body, ""]


def _ai_label(report) -> str:
    if not report.ai_enabled:
        return "disabled (deterministic mode)"
    return f"enabled · {report.ai_provider} / {report.ai_model}"


def render_markdown(report: ReviewReport, *, include_refuted: bool = True) -> str:
    decision = report.verdict
    lines: list[str] = [
        "# 🏛️ PatchCourt Review",
        "",
        f"> **Verdict: {decision.verdict.emoji} `{decision.verdict.value}`** — {decision.rationale}",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Review ID | `{report.id}` |",
        f"| Target | {redact(report.target_description)} |",
        f"| Repository | `{report.repository}` |",
        f"| Files changed | {report.stats.diffs.files_changed} "
        f"(+{report.stats.diffs.added}/−{report.stats.diffs.removed}) |",
        f"| Findings | {report.stats.findings_total} ({report.stats.findings_verified} confirmed, "
        f"{report.stats.findings_unverified} unverified, {report.stats.findings_refuted} refuted) |",
        f"| AI reviewers | {_ai_label(report)} |",
        f"| Duration | {report.stats.duration_ms} ms |",
        f"| Created | {report.created_at.strftime('%Y-%m-%d %H:%M:%SZ')} |",
        "",
    ]

    # ---- verdict trace ------------------------------------------------
    lines += _section(
        "Judge's rule trace",
        "\n".join(f"- {redact(item)}" for item in decision.rule_trace) or "- (no rules applied)",
    )
    if decision.recommended_actions:
        lines += _section(
            "Recommended actions",
            "\n".join(f"1. {redact(a)}" for a in decision.recommended_actions),
        )

    # ---- findings ------------------------------------------------------
    active = report.sorted_findings()
    if active:
        by_sev: dict[Severity, list[Finding]] = {}
        for finding in active:
            by_sev.setdefault(finding.severity, []).append(finding)
        overview = " · ".join(f"{_SEV_BADGE[s]}: {len(by_sev[s])}" for s in _SEV_BADGE if s in by_sev)
        lines += _section("Findings", overview)
        for severity in _SEV_BADGE:
            for finding in by_sev.get(severity, []):
                lines += [_finding_block(finding), ""]
    else:
        lines += _section("Findings", "No findings survived validation — clean patch under the current policy.")

    # ---- reviewers -----------------------------------------------------
    if report.agents:
        rows = [
            "| Reviewer | Mode | Findings | Statement |",
            "| --- | --- | --- | --- |",
        ]
        for agent in report.agents:
            statement = redact(agent.statement).replace("|", "\\|")[:240]
            rows.append(f"| {agent.role} | {agent.mode} | {agent.findings_filed} | {statement} |")
        lines += _section("Reviewer statements", "\n".join(rows))

    # ---- cross examination ---------------------------------------------
    if report.cross_examination:
        rows = ["| Finding | Challenger | Outcome | Response |", "| --- | --- | --- | --- |"]
        for item in report.cross_examination[:40]:
            rows.append(
                f"| `{item.finding_id}` | {item.challenger} | {item.outcome} | {redact(item.defender_response)[:120]} |"
            )
        lines += _section("Cross-examination", "\n".join(rows))

    # ---- refuted -------------------------------------------------------
    if include_refuted and report.refuted_findings:
        lines += _section(
            f"Withdrawn findings ({len(report.refuted_findings)})",
            "_Allegations that failed evidence validation are kept for transparency._\n\n"
            + "\n".join(
                f"- `{f.id}` {redact(f.title)} — {f.location}"
                + (f" — {redact(f.counterarguments[-1])}" if f.counterarguments else "")
                for f in report.refuted_findings[:25]
            ),
        )

    # ---- warnings ------------------------------------------------------
    if report.warnings:
        lines += _section("Warnings", "\n".join(f"- {redact(w)}" for w in report.warnings))

    # ---- footer --------------------------------------------------------
    lines += [
        "---",
        "",
        f"<sub>PatchCourt v{report.tool_version} · deterministic engine"
        f"{' + AI reviewers' if report.ai_enabled else ''} · "
        "read-only analysis, no code executed · secrets redacted</sub>",
        "",
    ]
    return "\n".join(lines)


def _finding_block(finding: Finding) -> str:
    badge = _SEV_BADGE[finding.severity]
    status = _STATUS_LABEL[finding.verification_status]
    lines = [
        f"### {finding.id} — {redact(finding.title)}",
        "",
        f"`{badge}` · {status} · confidence **{finding.effective_confidence:.0%}** · "
        f"filed by **{finding.reviewer.display}** · `{finding.location}`",
        "",
        redact(finding.description),
        "",
    ]
    if finding.evidence:
        lines.append("**Evidence**")
        for ev in finding.evidence[:6]:
            lines.append(f"- `{ev.kind.value}` — {redact(ev.summary)}")
            if ev.detail:
                quote = "\n".join(redact(ev.detail).splitlines()[:8])
                lines += ["", "  ```text", "\n".join("  " + q for q in quote.splitlines()), "  ```"]
        lines.append("")
    if finding.counterarguments:
        lines.append("**Counterarguments considered**")
        lines += [f"- {redact(c)}" for c in finding.counterarguments[:8]]
        lines.append("")
    lines += [f"**Recommendation:** {redact(finding.recommendation)}", ""]
    return "\n".join(lines)


def render_github_comment(report: ReviewReport, *, max_findings: int = 15) -> str:
    """Compact PR comment with collapsible detail and a hidden marker."""
    decision = report.verdict
    active = report.sorted_findings()
    lines = [
        "<!-- patchcourt:review -->",
        f"## {decision.verdict.emoji} PatchCourt: `{decision.verdict.value}`",
        "",
        redact(report.summary),
        "",
        f"_{redact(decision.rationale)}_",
        "",
    ]
    if active:
        lines += ["| Severity | Finding | Location | Status |", "| --- | --- | --- | --- |"]
        for finding in active[:max_findings]:
            lines.append(
                f"| {_SEV_BADGE[finding.severity]} | {redact(finding.title).replace('|', '/')} "
                f"| `{finding.location}` | {finding.verification_status.value} |"
            )
        if len(active) > max_findings:
            lines.append(f"| … | _{len(active) - max_findings} more in the full report_ | | |")
        lines.append("")
        lines += ["<details>", f"<summary>Details for {min(len(active), max_findings)} findings</summary>", ""]
        for finding in active[:max_findings]:
            lines += [
                f"**`{finding.id}` {redact(finding.title)}** — {_SEV_BADGE[finding.severity]}, "
                f"confidence {finding.effective_confidence:.0%}, `{finding.location}`",
                "",
                redact(finding.description)[:1200],
                "",
                f"> **Recommendation:** {redact(finding.recommendation)[:600]}",
                "",
            ]
        lines += ["</details>", ""]
    if decision.recommended_actions:
        lines.append("**Next steps**")
        lines += [f"- {redact(a)}" for a in decision.recommended_actions]
        lines.append("")
    if report.refuted_findings:
        lines += [
            "<details>",
            f"<summary>{len(report.refuted_findings)} allegation(s) withdrawn after evidence validation</summary>",
            "",
        ]
        lines += [f"- `{f.id}` {redact(f.title)} — not reproducible in the diff" for f in report.refuted_findings[:10]]
        lines += ["</details>", ""]
    lines += [
        "---",
        f"<sub>PatchCourt v{report.tool_version} · review `{report.id}` · "
        f"AI: {'on' if report.ai_enabled else 'off'} · this comment does not approve or merge the PR</sub>",
    ]
    return "\n".join(lines)
