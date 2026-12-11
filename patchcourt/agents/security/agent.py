"""The Security Reviewer — focused exclusively on security impact.

It combines the deterministic secret scanner (`analyzers/secrets.py`) and
the static security rules (`analyzers/static.py`) with its own analysis of
authentication/authorisation flow:

* a route that previously required a session but no longer does;
* permission checks removed or moved below the object lookup (IDOR);
* new admin-only functionality without a role check;
* trust-boundary crossings: request data reaching sinks;
* fail-open logic in security decisions.

Secrets are reported by kind and line only; the value never appears.
"""

from __future__ import annotations

import re

from patchcourt.agents.base import Agent, AgentContext
from patchcourt.agents.findings_factory import FindingFactory
from patchcourt.models.agents import AgentOpinion, AgentRole
from patchcourt.models.finding import (
    Category,
    Evidence,
    EvidenceKind,
    Finding,
    FindingStatus,
    Severity,
)

_AUTH_DECORATORS = re.compile(
    r"@(?:login_required|requires_auth|authenticated|jwt_required|permission_required|requires_permission|"
    r"roles_required|requires_roles|auth_required|authorize|pre_authorize|Secured|RolesAllowed)\b"
)
_AUTH_CALLS = re.compile(
    r"\b(?:check_permission|require_permission|has_permission|authorize|is_authenticated|current_user\.is_|"
    r"require_role|assert_role|verify_token|check_csrf)\s*\("
)
_ROUTE = re.compile(
    r"(?:@(?:app|router|bp|blueprint)\.(?:route|get|post|put|patch|delete|api_route)"
    r"|\b(?:def|function)\s+(?:view|endpoint|handler|handle|index|login|logout|signup|register)\b"
    r"|\bdef\s+\w+_endpoint\b)",
    re.I,
)
_REQUEST_DATA = re.compile(
    r"\b(?:request\.(?:args|form|json|data|values|files|cookies|headers)|req\.(?:body|query|params)|params\[)"
)
_SINK = re.compile(
    r"\b(?:execute|executemany|raw|query)\s*\(|subprocess|os\.system|os\.popen|eval\(|exec\(|"
    r"open\s*\(|send_file|render_template|redirect\s*\(|loads?\s*\(|pickle|yaml\.load|innerHTML"
)
_ADMIN_HINT = re.compile(r"(?:admin|superuser|staff|root)_?\w*", re.I)
#: A security-relevant handler that *succeeds* when it should fail.
#: An exception handler plus the first lines of its body. Anchoring on the
#: body stops the match wandering into later code.
_FAIL_OPEN = re.compile(
    r"(?:except|catch)[^{]*[:{][ \t]*\n?"
    r"(?P<body>(?:[ \t]+[^\n]*\n?){0,2})"
)

#: A handler body that is genuinely permissive (grants access or does nothing).
_PERMISSIVE_BODY = re.compile(
    r"^[ \t]*(?:return\s+(?:True|None)\b|(?<![\w.])pass\b)\s*$",
    re.M,
)
#: A broad handler whose entire body is a bare `pass`.
_BARE_SWALLOW = re.compile(
    r"(?:except\s*(?:Exception|BaseException)?\s*(?:as\s+\w+)?\s*:|catch\s*\([^)]*\)\s*\{|catch\s*\w*\s*\{)"
    r"[ \t]*(?:\n[ \t]*)?(?P<body>pass\b|[ \t]*\{\s*\}\s*)",
)

_AUTH_GUARD = re.compile(
    r"(?:auth|token|session|login|permission|credential|jwt|oauth|verify|role)",
    re.I,
)

_AUTH_CONTEXT = re.compile(
    r"(?:auth|token|permission|role|session|login|credential|jwt|oauth|api_key|admin|verify)",
    re.I,
)
#: Lines that are comments in any of the supported languages.
_COMMENT_LINE = re.compile(r"^\s*(?:#|//|/\*|\*|<!--|--\s)")

_PERMISSIVE = re.compile(
    r"(?:\b(?:allow_all|permit_all|disable_auth|skip_auth|trust_all)\s*=\s*(?:True|true|\"true\")\b"
    r"|\bverify\s*=\s*False\b)"
)
_OPEN_REDIRECT = re.compile(r"redirect\s*\(\s*(?:request|req)\.", re.I)
_SSRF = re.compile(
    r"\b(?:requests|httpx|fetch|axios)\.(?:get|post|request|put|delete)\s*\(\s*(?:request|req|params|url)", re.I
)


class SecurityReviewerAgent(Agent):
    role = AgentRole.SECURITY
    mandate = (
        "Examines security implications: insecure input handling, authentication and "
        "authorization weaknesses, unsafe data handling, insecure configuration, injection "
        "vulnerabilities and exposed credentials (never revealing their values)."
    )
    files_findings = True

    def investigate(self, context: AgentContext) -> AgentOpinion:
        review = context.review
        factory = FindingFactory(self.role, mode="deterministic")
        findings: list[Finding] = []
        findings += self._from_engine(context)
        findings += self._auth_flow(review, factory)
        findings += self._taint_flow(review, factory)
        findings += self._config_risk(review, factory)
        findings += self._fail_open(review, factory)
        findings += self._silent_swallow(review, factory)

        concerns: list[str] = []
        if review.security_sensitive_files and not findings:
            concerns.append(
                "Security-sensitive files changed but no concrete weakness was found; manual "
                "review of the threat model is still advisable."
            )
        if not review.security_sensitive_files:
            concerns.append("Change does not touch security-sensitive paths; review depth was limited accordingly.")

        statement = self._statement(
            [
                f"Reviewed {len(review.included_files())} files for injection, auth, "
                "data-handling and configuration risk.",
                f"Confirmed {sum(1 for f in findings if f.severity.rank >= 4)} high-severity issue(s);",
                f"{len(findings)} security finding(s) total.",
                "Secrets are referenced by kind and location only — values are never reproduced.",
            ]
        )
        return AgentOpinion(
            agent=self.role,
            statement=statement,
            findings=findings,
            concerns=concerns,
            focus_areas=["injection", "authn/authz", "secrets", "insecure config"],
            mode="deterministic",
        )

    # ------------------------------------------------------------------
    def _from_engine(self, context: AgentContext) -> list[Finding]:
        """Adopt security-category findings already produced by analyzers."""
        security_categories = {
            Category.SECURITY.value,
            Category.INJECTION.value,
            Category.AUTH.value,
            Category.SECRET_EXPOSURE.value,
            Category.INSECURE_CONFIG.value,
        }
        adopted = []
        for finding in context.deterministic_findings:
            if finding.category.value in security_categories:
                adopted.append(finding.model_copy(update={"reviewer": self.reviewer_name}))
        return adopted

    def _auth_flow(self, review, factory: FindingFactory) -> list[Finding]:
        """Detect routes that lost their authorization decorators/checks."""
        findings: list[Finding] = []
        for change in review.source_files:
            old_text = "\n".join(t for _, t in change.removed_locations())
            new_text = "\n".join(t for _, t in change.added_locations())
            if not old_text or not new_text:
                continue
            old_guards = set(_AUTH_DECORATORS.findall(old_text)) | set(_AUTH_CALLS.findall(old_text))
            new_guards = set(_AUTH_DECORATORS.findall(new_text)) | set(_AUTH_CALLS.findall(new_text))
            lost_guards = old_guards - new_guards
            if lost_guards and (_ROUTE.search(new_text) or _ROUTE.search(old_text)):
                line_no, text = next(
                    ((n, t) for n, t in change.added_locations() if _ROUTE.search(t) or "def " in t),
                    change.added_locations()[0],
                )
                findings.append(
                    factory.make(
                        title="Endpoint lost an authorization guard",
                        category=Category.AUTH,
                        severity=Severity.HIGH,
                        confidence=0.55,
                        description=(
                            f"`{change.path}` removed the guard(s) {', '.join(sorted(lost_guards))} "
                            "while modifying a route. Removing a guard typically widens access to "
                            "anonymous or lower-privileged callers."
                        ),
                        recommendation="Restore the guard, or document the new access-control model and add tests.",
                        evidence=[
                            factory.line_evidence(
                                change.path, line_no, text, "route modified without its previous guard"
                            ),
                            Evidence(
                                kind=EvidenceKind.PATTERN_MATCH,
                                summary="guard count decreased",
                                detail=f"lost guards: {', '.join(sorted(lost_guards))}",
                                file_path=change.path,
                                source_ref="security:auth-flow",
                            ),
                        ],
                        file_path=change.path,
                        line_start=line_no,
                        status=FindingStatus.DISPUTED,
                        rule_id="sec-auth-removed",
                    )
                )
        return findings[:8]

    def _taint_flow(self, review, factory: FindingFactory) -> list[Finding]:
        """Request data reaching a dangerous sink without an obvious sanitiser."""
        findings: list[Finding] = []
        for change in review.source_files:
            added = change.added_locations()
            for idx, (line_no, text) in enumerate(added):
                if not _REQUEST_DATA.search(text):
                    continue
                window = "\n".join(t for _, t in added[max(0, idx - 8) : idx + 8])
                if not _SINK.search(window):
                    continue
                if re.search(r"(?:sanitize|escape|validate|param|bind|\?)", window):
                    continue
                findings.append(
                    factory.make(
                        title="Request data flows into a sensitive operation",
                        category=Category.INJECTION,
                        severity=Severity.MEDIUM,
                        confidence=0.45,
                        description=(
                            f"At `{change.path}:{line_no}`, request-controlled data enters the same "
                            "code path as a dangerous sink (query/exec/file/template/redirect) with no "
                            "visible validation or parameterisation in between."
                        ),
                        recommendation="Bind parameters, validate against an allow-list, or escape at the sink.",
                        evidence=[
                            factory.line_evidence(change.path, line_no, text, "request data read"),
                            Evidence(
                                kind=EvidenceKind.PATTERN_MATCH,
                                summary="sink appears within the surrounding window",
                                detail=window[:800],
                                file_path=change.path,
                                line_start=line_no,
                                source_ref="security:taint",
                            ),
                        ],
                        file_path=change.path,
                        line_start=line_no,
                        status=FindingStatus.DISPUTED,
                        rule_id="sec-taint",
                    )
                )
            if _OPEN_REDIRECT.search(change.added_text()):
                for line_no, text in added:
                    if _OPEN_REDIRECT.search(text):
                        findings.append(
                            factory.make(
                                title="Open redirect from request data",
                                category=Category.SECURITY,
                                severity=Severity.MEDIUM,
                                confidence=0.6,
                                description=(
                                    "Redirecting to a URL taken from the request enables phishing "
                                    "and token leakage via attacker-controlled destinations."
                                ),
                                recommendation="Accept only relative paths or validate against an allow-list of hosts.",
                                evidence=[
                                    factory.line_evidence(change.path, line_no, text, "redirect to request value")
                                ],
                                file_path=change.path,
                                line_start=line_no,
                                rule_id="sec-open-redirect",
                            )
                        )
                        break
            if _SSRF.search(change.added_text()):
                for line_no, text in added:
                    if _SSRF.search(text) and _REQUEST_DATA.search("\n".join(t for _, t in added[: idx + 1])):
                        findings.append(
                            factory.make(
                                title="Server-side request to request-controlled URL (SSRF)",
                                category=Category.SECURITY,
                                severity=Severity.HIGH,
                                confidence=0.45,
                                description=(
                                    "An outbound HTTP request is made to a URL influenced by the "
                                    "request. This can reach internal services and cloud metadata "
                                    "endpoints (169.254.169.254)."
                                ),
                                recommendation="Allow-list destination hosts and block private address ranges.",
                                evidence=[
                                    factory.line_evidence(
                                        change.path, line_no, text, "outbound request to request value"
                                    )
                                ],
                                file_path=change.path,
                                line_start=line_no,
                                status=FindingStatus.DISPUTED,
                                rule_id="sec-ssrf",
                            )
                        )
                        break
        return findings[:10]

    def _config_risk(self, review, factory: FindingFactory) -> list[Finding]:
        findings: list[Finding] = []
        for change, line_no, text in review.iter_added():
            if change.is_prose or change.is_test:
                continue
            # A comment can mention `verify=False` while the code is safe; only
            # executable lines can disable a control.
            if _COMMENT_LINE.match(text):
                continue
            if _PERMISSIVE.search(text):
                findings.append(
                    factory.make(
                        title="Authentication checks explicitly disabled",
                        category=Category.INSECURE_CONFIG,
                        severity=Severity.HIGH,
                        confidence=0.55,
                        description=(
                            f"`{text.strip()[:100]}` disables or bypasses an authentication/verification "
                            "control. In a production path this makes every protected operation public."
                        ),
                        recommendation="Gate the bypass behind a test-only flag, never in shipped configuration.",
                        evidence=[factory.line_evidence(change.path, line_no, text, "permissive security flag")],
                        file_path=change.path,
                        line_start=line_no,
                        status=FindingStatus.DISPUTED,
                        rule_id="sec-permissive",
                    )
                )
            if _ADMIN_HINT.search(text) and _REQUEST_DATA.search(text):
                findings.append(
                    factory.make(
                        title="Admin indicator read from request data",
                        category=Category.AUTH,
                        severity=Severity.HIGH,
                        confidence=0.5,
                        description=(
                            "An admin/role-like value is taken from request input. Clients must not "
                            "be able to assert their own privilege level."
                        ),
                        recommendation="Derive roles from the authenticated principal, never from the payload.",
                        evidence=[factory.line_evidence(change.path, line_no, text, "role supplied by request")],
                        file_path=change.path,
                        line_start=line_no,
                        status=FindingStatus.DISPUTED,
                        rule_id="sec-role-from-request",
                    )
                )
        return findings[:8]

    def _silent_swallow(self, review, factory: FindingFactory) -> list[Finding]:
        """A handler that swallows every exception with no trace at all.

        Distinct from fail-open: nothing is *granted* here, but the failure
        becomes invisible. That is a HIGH-severity observability and
        correctness problem on any path, not only a security one.
        """
        findings: list[Finding] = []
        for change in review.source_files:
            if change.is_prose or change.is_test:
                continue
            text = change.added_text()
            for match in _BARE_SWALLOW.finditer(text):
                handler_line = text[: match.start()].count("\n") + 1
                line_no = change.added_locations()[0][0] + handler_line - 1
                findings.append(
                    factory.make(
                        title="Exception handler discards the error silently",
                        category=Category.BUG,
                        severity=Severity.HIGH,
                        confidence=0.75,
                        description=(
                            "A broad handler swallows the exception without logging, re-raising "
                            "or returning a failure value. When this path breaks in production "
                            "there is no signal: no log line, no metric, no exception."
                        ),
                        recommendation=(
                            "Log at minimum, re-raise, or narrow the handler to the exception "
                            "you can actually recover from."
                        ),
                        evidence=[
                            Evidence(
                                kind=EvidenceKind.PATTERN_MATCH,
                                summary="broad handler with a silent body",
                                detail=match.group(0).strip()[:300],
                                file_path=change.path,
                                line_start=line_no,
                                source_ref="security:silent-swallow",
                            )
                        ],
                        file_path=change.path,
                        line_start=line_no,
                        status=FindingStatus.DISPUTED,
                        rule_id="sec-silent-swallow",
                    )
                )
        return findings[:8]

    def _fail_open(self, review, factory: FindingFactory) -> list[Finding]:
        findings: list[Finding] = []
        for change in review.source_files:
            if change.is_prose or change.is_test:
                continue
            text = change.added_text()
            match = _FAIL_OPEN.search(text)
            if not match:
                continue
            body = match.group("body") or ""
            if not _PERMISSIVE_BODY.search(body):
                continue  # logs, re-raises or returns a real value: not fail-open
            # The handler must belong to a security decision, not to a parser
            # or a reachability probe that happens to mention a token.
            start = max(0, match.start() - 400)
            if not _AUTH_GUARD.search(text[start : match.end()]):
                continue
            offset = text[: match.start()].count("\n") + 1
            line_no = change.added_locations()[0][0] + offset - 1
            findings.append(
                factory.make(
                    title="Fail-open error handling in a guarded code path",
                    category=Category.AUTH,
                    severity=Severity.HIGH,
                    confidence=0.35,
                    description=(
                        "An exception handler returns success or `None` instead of failing closed. "
                        "When the guard raises (token service down, malformed claim), access is "
                        "granted instead of denied."
                    ),
                    recommendation="Fail closed: deny access and log the failure.",
                    evidence=[
                        Evidence(
                            kind=EvidenceKind.PATTERN_MATCH,
                            summary="exception handler is permissive",
                            detail=match.group(0).strip()[:400],
                            file_path=change.path,
                            line_start=line_no,
                            source_ref="security:fail-open",
                        )
                    ],
                    file_path=change.path,
                    line_start=line_no,
                    status=FindingStatus.DISPUTED,
                    rule_id="sec-fail-open",
                )
            )
        return findings[:8]
