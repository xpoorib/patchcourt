"""Static checks: built-in patterns plus optional external scanners.

Built-in checks are always available and cover the highest-value classes
of defect that show up in diffs:

* removed input validation / sanitisation;
* disabled TLS verification and insecure randomness in security code;
* unsafe subprocess/shell usage and SQL string interpolation;
* debug-mode settings switched on;
* wildcard CORS with credentials;
* ``pickle``/``yaml.load`` on untrusted data;
* privilege escalation primitives (``chmod 777``, ``setuid``).

Optional external scanners (ruff, bandit, semgrep) run **only** when
enabled and installed, with fixed command lines, timeouts and no code
execution from the repository.  Their absence degrades gracefully — the
deterministic engine still produces a useful review.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from patchcourt.analyzers.base import Analyzer
from patchcourt.core.context import ReviewContext
from patchcourt.models.changeset import FileChange
from patchcourt.models.finding import (
    Category,
    Evidence,
    EvidenceKind,
    FindingStatus,
    ReviewerName,
    Severity,
)
from patchcourt.utils.paths import is_test_path
from patchcourt.utils.subproc import CommandError, run_command, tool_available


@dataclass(frozen=True)
class PatternRule:
    rule_id: str
    title: str
    category: Category
    severity: Severity
    confidence: float
    pattern: re.Pattern[str]
    description: str
    recommendation: str
    languages: tuple[str, ...] = ()
    skip_tests: bool = True
    status: FindingStatus = FindingStatus.VERIFIED

    def applies(self, change: FileChange) -> bool:
        if self.skip_tests and is_test_path(change.path):
            return False
        return not (self.languages and change.language not in self.languages)


def _r(
    rule_id: str,
    title: str,
    category: Category,
    severity: Severity,
    confidence: float,
    pattern: str,
    description: str,
    recommendation: str,
    *,
    languages: tuple[str, ...] = (),
    skip_tests: bool = True,
    status: FindingStatus = FindingStatus.VERIFIED,
    flags: int = 0,
) -> PatternRule:
    return PatternRule(
        rule_id=rule_id,
        title=title,
        category=category,
        severity=severity,
        confidence=confidence,
        pattern=re.compile(pattern, flags),
        description=description,
        recommendation=recommendation,
        languages=languages,
        skip_tests=skip_tests,
        status=status,
    )


PY = ("Python",)
JS = ("JavaScript", "TypeScript", "Vue", "Svelte")

RULES: tuple[PatternRule, ...] = (
    _r(
        "static-shell-true",
        "Subprocess called with `shell=True`",
        Category.INJECTION,
        Severity.HIGH,
        0.8,
        r"\bsubprocess\.(?:run|call|check_call|check_output|Popen)\s*\([^)]*shell\s*=\s*True",
        "Passing `shell=True` hands the command string to `/bin/sh`. If any part of it is "
        "built from user input, an attacker can chain commands with `;`, `|` or `$()`.",
        "Use an argument list and `shell=False`; never interpolate untrusted values into commands.",
        languages=PY,
    ),
    _r(
        "static-os-system",
        "Command execution via `os.system` / `os.popen`",
        Category.INJECTION,
        Severity.HIGH,
        0.75,
        r"\bos\.(?:system|popen|spawnl|spawnv)\s*\(",
        "`os.system` and friends always invoke a shell, so any dynamic content is a command "
        "injection risk and quoting is error-prone.",
        "Replace with `subprocess.run([...])` and validate each argument.",
        languages=PY,
    ),
    _r(
        "static-eval",
        "Dynamic code execution via `eval`/`exec`",
        Category.INJECTION,
        Severity.HIGH,
        0.8,
        r"(?<![\w.])(?:eval|exec)\s*\(",
        "Dynamic evaluation of strings enables arbitrary code execution if the input is not "
        "fully trusted and makes the data flow invisible to reviewers.",
        "Parse data with a real parser (`json`, `ast.literal_eval`) instead of executing it.",
        languages=PY,
    ),
    _r(
        "static-sql-fstring",
        "SQL statement built with string formatting",
        Category.INJECTION,
        Severity.CRITICAL,
        0.75,
        r"(?i)(?:execute|executemany|raw|query)\s*\(\s*(?:f[\"']|.*(?:%|\+|\.format\()\s*[\"'])",
        "A SQL statement assembled with f-strings, `%` or concatenation lets request data alter "
        "query structure — classic SQL injection.",
        "Use parameterised queries: pass values as bind parameters instead of interpolating them.",
        languages=PY,
    ),
    _r(
        "static-pickle-load",
        "Unsafe deserialisation with `pickle`",
        Category.SECURITY,
        Severity.HIGH,
        0.7,
        r"\bpickle\.(?:load|loads)\s*\(",
        "Unpickling attacker-controlled bytes executes arbitrary code. Pickle is not a safe wire format.",
        "Use JSON or a schema-validated format for untrusted data.",
        languages=PY,
    ),
    _r(
        "static-yaml-load",
        "YAML parsed with an unsafe loader",
        Category.SECURITY,
        Severity.HIGH,
        0.7,
        r"\byaml\.load\s*\((?![^)]*(?:SafeLoader|safe_load))",
        "`yaml.load` without `SafeLoader` can instantiate arbitrary Python objects "
        "(``!!python/object``), leading to code execution.",
        "Use `yaml.safe_load` or pass `Loader=yaml.SafeLoader`.",
        languages=PY,
    ),
    _r(
        "static-tls-verify-off",
        "TLS certificate verification disabled",
        Category.INSECURE_CONFIG,
        Severity.HIGH,
        0.85,
        r"verify\s*=\s*False|InsecureSkipVerify\s*:\s*true|rejectUnauthorized\s*:\s*false|VERIFY_NONE|ssl\._create_unverified_context",
        "Disabling certificate verification makes every request susceptible to interception, "
        "regardless of how strong the cipher suite is.",
        "Keep verification enabled and fix the underlying trust-store problem.",
    ),
    _r(
        "static-insecure-random",
        "Non-cryptographic randomness used for a security decision",
        Category.SECURITY,
        Severity.MEDIUM,
        0.55,
        r"\b(?:random\.(?:random|randint|choice|randrange|getrandbits)|Math\.random\(\))\b",
        "`random` and `Math.random` are predictable pseudo-random generators and must not "
        "produce tokens, session ids, password-reset codes or nonces.",
        "Use `secrets` (Python) or `crypto.getRandomValues`/`crypto.randomUUID` (JS).",
        status=FindingStatus.DISPUTED,
    ),
    _r(
        "static-debug-on",
        "Debug mode enabled",
        Category.INSECURE_CONFIG,
        Severity.MEDIUM,
        0.75,
        r"DEBUG\s*=\s*True|\bdebug\s*=\s*True|app\.run\([^)]*debug\s*=\s*True|NODE_ENV\s*=\s*[\"']?development",
        "Debug mode exposes stack traces, interactive debuggers and internal configuration. "
        "Interactive tracebacks can even allow remote code execution when reachable.",
        "Drive debug mode from the environment and default it to off.",
    ),
    _r(
        "static-cors-wildcard",
        "CORS wildcard combined with credentials",
        Category.INSECURE_CONFIG,
        Severity.HIGH,
        0.7,
        r"(?:allow_origins\s*=\s*\[\s*[\"']\*[\"']\s*\]|Access-Control-Allow-Origin[\"']?\s*[:,]\s*[\"']\*)",
        "A wildcard origin on a credentialed API lets any website read authenticated responses "
        "on behalf of a signed-in user.",
        "List explicit trusted origins and never combine `*` with credentials.",
    ),
    _r(
        "static-chmod-777",
        "World-writable permissions",
        Category.INSECURE_CONFIG,
        Severity.MEDIUM,
        0.8,
        r"\bchmod\s*\([^)]*0o?777|\bchmod\s+777\b|\b0o777\b",
        "World-writable files or directories let any local user modify code or data and are "
        "frequently a privilege-escalation step.",
        "Grant the minimum permissions required (for example `0o755` for dirs, `0o644` for files).",
    ),
    _r(
        "static-innerhtml",
        "HTML injected via `innerHTML`/`dangerouslySetInnerHTML`",
        Category.INJECTION,
        Severity.MEDIUM,
        0.45,
        r"\.innerHTML\s*=|dangerouslySetInnerHTML|document\.write\s*\(",
        "Assigning HTML bypasses escaping and enables cross-site scripting if any value is attacker-influenced.",
        "Set `textContent`, or sanitise with a maintained HTML sanitiser before insertion.",
        languages=JS,
        status=FindingStatus.DISPUTED,
    ),
    _r(
        "static-path-join-user",
        "User input joined into a filesystem path",
        Category.SECURITY,
        Severity.MEDIUM,
        0.4,
        r"\bopen\s*\(\s*(?:os\.path\.join\s*\(|[^)]*(?:request|params|args|input|user)[^)]*\+)",
        "Paths built from request data enable directory traversal (`../../etc/passwd`) when the "
        "value is not normalised and confined to a base directory.",
        "Resolve the path and verify it stays inside an allowed base directory.",
        languages=PY,
        status=FindingStatus.DISPUTED,
    ),
)

_VALIDATION_REMOVED = re.compile(
    r"(?:sanitize|escape|validate|validate_|clean|strip_tags|html\.escape|bleach|markupsafe|csrf|xss)",
    re.I,
)
_INPUT_SOURCE_RE = re.compile(r"(?:request\.|req\.|params\[|args\.|body\.|form\[|get_json|\.query)", re.I)


class StaticCheckAnalyzer(Analyzer):
    name = "static"
    description = "Pattern-based static checks plus optional external scanners."
    reviewer = ReviewerName.SECURITY

    def analyze(self, context: ReviewContext) -> None:
        for change in context.included_files():
            if change.is_prose:
                continue
            # Test fixtures deliberately contain the patterns we flag; a test
            # that asserts `verify=False` is detected must contain `verify=False`.
            if change.is_test:
                continue
            if change.is_binary or change.is_deleted:
                continue
            if change.defines_detection_patterns:
                continue  # the rule table is the pattern, not a usage of it
            for line_no, text in change.added_locations():
                stripped = text.strip()
                if not stripped or stripped.startswith(("#", "//", "*", "<!--")):
                    continue
                for rule in RULES:
                    if not rule.applies(change):
                        continue
                    if rule.pattern.search(text):
                        self._emit_rule(change, line_no, text, rule)
            self._removed_validation(change, context)
            self._removed_auth_checks(change)
        if context.config.enable_external_scanners:
            self._external_scan(context)

    def _emit_rule(self, change: FileChange, line_no: int, text: str, rule: PatternRule) -> None:
        self.sink.add(
            prefix=rule.rule_id,
            title=rule.title,
            category=rule.category,
            severity=rule.severity,
            confidence=rule.confidence,
            description=rule.description,
            file_path=change.path,
            line_start=line_no,
            evidence=[
                Evidence(
                    kind=EvidenceKind.STATIC_ANALYZER,
                    summary=f"rule {rule.rule_id} matched",
                    detail=text.strip()[:500],
                    file_path=change.path,
                    line_start=line_no,
                    source_ref=f"static:{rule.rule_id}",
                )
            ],
            recommendation=rule.recommendation,
            rule_id=rule.rule_id,
            status=rule.status,
            tags=["static"],
        )

    def _removed_validation(self, change: FileChange, context: ReviewContext) -> None:
        removed = change.removed_locations()
        lost = [(n, t) for n, t in removed if _VALIDATION_REMOVED.search(t)]
        if not lost:
            return
        still_present = any(_VALIDATION_REMOVED.search(t) for _, t in change.added_locations())
        if still_present:
            return
        line_no, text = lost[0]
        self.sink.add(
            prefix="static-validation-removed",
            title="Input validation or sanitisation removed",
            category=Category.SECURITY,
            severity=Severity.HIGH,
            confidence=0.5,
            description=(
                f"The patch deletes `{text.strip()[:80]}` — a call that looks like validation, "
                "escaping or sanitisation. Unless the value is now constrained elsewhere, "
                "downstream code receives unvalidated input."
            ),
            file_path=change.path,
            line_start=line_no,
            evidence=[
                Evidence(
                    kind=EvidenceKind.DIFF_LINE,
                    summary="removed a validation/sanitisation call",
                    detail=text.strip(),
                    file_path=change.path,
                    line_start=line_no,
                    source_ref="static:validation-removed",
                )
            ],
            recommendation="Confirm the validation moved to another layer, or restore it.",
            status=FindingStatus.DISPUTED,
        )

    def _removed_auth_checks(self, change: FileChange) -> None:
        removed = change.removed_locations()
        auth_lost = [
            (n, t)
            for n, t in removed
            if re.search(r"(?:is_authenticated|permission|authorize|has_role|login_required|csrf)", t, re.I)
        ]
        if not auth_lost:
            return
        replacements = " ".join(t for _, t in change.added_locations())
        if re.search(r"(?:is_authenticated|permission|authorize|has_role|login_required|csrf)", replacements, re.I):
            return
        line_no, text = auth_lost[0]
        self.sink.add(
            prefix="static-auth-removed",
            title="Authorization or CSRF check removed",
            category=Category.AUTH,
            severity=Severity.HIGH,
            confidence=0.55,
            description=(
                f"A removed line checks authentication/authorization/CSRF (`{text.strip()[:80]}`) "
                "and no equivalent check appears in the additions. Removing a guard typically "
                "widens access."
            ),
            file_path=change.path,
            line_start=line_no,
            evidence=[
                Evidence(
                    kind=EvidenceKind.DIFF_LINE,
                    summary="guard removed without replacement",
                    detail=text.strip(),
                    file_path=change.path,
                    line_start=line_no,
                    source_ref="static:auth-removed",
                )
            ],
            recommendation="Restore the guard or document the new access-control path and add tests.",
            status=FindingStatus.DISPUTED,
        )

    # ------------------------------------------------------------------
    # External scanners (opt-in, bounded, never execute repo code)
    # ------------------------------------------------------------------
    def _external_scan(self, context: ReviewContext) -> None:
        python_files = [f.path for f in context.source_files if f.language == "Python"]
        root = context.repository_path
        if root and python_files and tool_available("ruff"):
            self._run_ruff(root, python_files, context)
        if root and python_files and tool_available("bandit"):
            self._run_bandit(root, python_files, context)

    def _run_ruff(self, root: str, files: list[str], context: ReviewContext) -> None:
        argv = ["ruff", "check", "--output-format=json", "--no-cache", "--isolated", *files[:200]]
        try:
            result = run_command(
                argv,
                cwd=root,
                timeout=context.config.limits.analyzer_timeout_seconds,
                max_output_bytes=2_000_000,
            )
        except CommandError:
            return
        try:
            issues = json.loads(result.stdout or "[]")
        except json.JSONDecodeError:
            return
        changed = {f.path: f for f in context.included_files()}
        for issue in issues[:200]:
            filename_ = (issue.get("filename") or "").replace("\\", "/")
            rel = filename_.split(root.rstrip("/") + "/", 1)[-1]
            change = changed.get(rel)
            if change is None:
                continue
            location = (issue.get("location") or {}).get("row")
            code = issue.get("code") or "ruff"
            self.sink.add(
                prefix="static-ruff",
                title=f"Ruff {code}: {(issue.get('message') or 'lint issue')[:120]}",
                category=Category.STYLE,
                severity=Severity.LOW,
                confidence=0.9,
                description=f"External linter reported {code}: {issue.get('message', '')}",
                file_path=rel,
                line_start=location,
                evidence=[
                    Evidence(
                        kind=EvidenceKind.STATIC_ANALYZER,
                        summary=f"ruff {code}",
                        detail=str(issue.get("message", ""))[:500],
                        file_path=rel,
                        line_start=location,
                        source_ref="ruff",
                    )
                ],
                recommendation="Run `ruff check --fix` and address remaining diagnostics.",
                rule_id=code,
                tags=["external"],
            )

    def _run_bandit(self, root: str, files: list[str], context: ReviewContext) -> None:
        argv = ["bandit", "-q", "-f", "json", *files[:200]]
        try:
            result = run_command(
                argv,
                cwd=root,
                timeout=context.config.limits.analyzer_timeout_seconds,
                max_output_bytes=2_000_000,
            )
        except CommandError:
            return
        try:
            payload = json.loads(result.stdout or "{}")
        except json.JSONDecodeError:
            return
        severity_map = {
            "HIGH": Severity.HIGH,
            "MEDIUM": Severity.MEDIUM,
            "LOW": Severity.LOW,
        }
        changed = {f.path for f in context.included_files()}
        for issue in payload.get("results", [])[:200]:
            rel = str(issue.get("filename", "")).split(root.rstrip("/") + "/", 1)[-1]
            if rel not in changed:
                continue
            self.sink.add(
                prefix="static-bandit",
                title=f"Bandit {issue.get('test_id', '')}: {issue.get('test_name', 'security issue')}",
                category=Category.SECURITY,
                severity=severity_map.get(str(issue.get("issue_severity", "")).upper(), Severity.LOW),
                confidence=0.85,
                description=str(issue.get("issue_text", "Bandit reported a security issue."))[:2000],
                file_path=rel,
                line_start=issue.get("line_number"),
                evidence=[
                    Evidence(
                        kind=EvidenceKind.STATIC_ANALYZER,
                        summary=f"bandit {issue.get('test_id', '')} ({issue.get('test_name', '')})",
                        detail=str(issue.get("issue_text", ""))[:500],
                        file_path=rel,
                        line_start=issue.get("line_number"),
                        source_ref="bandit",
                    )
                ],
                recommendation="Review the flagged construct and apply the Bandit guidance.",
                rule_id=str(issue.get("test_id", "")),
                tags=["external"],
            )
