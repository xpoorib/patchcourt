"""Language and change-composition detection.

Not a vulnerability scanner: it establishes *what kind of change* this is
(docs-only, tests-only, config, dependency, security-sensitive) and emits
informational findings when the shape of the change deserves attention.
"""

from __future__ import annotations

from patchcourt.analyzers.base import Analyzer
from patchcourt.core.context import ReviewContext
from patchcourt.models.changeset import ChangeKind, FileChange
from patchcourt.models.finding import Category, Evidence, EvidenceKind, ReviewerName, Severity
from patchcourt.utils.paths import (
    is_ci_path,
    is_dependency_file,
    is_security_sensitive_path,
)


class LanguageDetector(Analyzer):
    name = "languages"
    description = "Detect languages, classify files and flag change-shape risks."
    reviewer = ReviewerName.DETERMINISTIC

    def analyze(self, context: ReviewContext) -> None:
        files = context.included_files()
        languages = context.languages

        if context.docs_only:
            self.sink.add(
                prefix="lang-docs",
                title="Documentation-only change",
                category=Category.DOCUMENTATION,
                severity=Severity.INFO,
                confidence=0.95,
                description=(
                    "Every changed file is documentation. No executable behaviour changes, "
                    "so the review focuses on accuracy and consistency rather than defects."
                ),
                evidence=[
                    Evidence(
                        kind=EvidenceKind.REPOSITORY_FACT,
                        summary="All changed paths classified as documentation",
                        detail=", ".join(f.path for f in files[:30]),
                        source_ref="languages",
                    )
                ],
                recommendation="Review for factual accuracy and broken links; merge risk is low.",
                tags=["docs"],
            )
            return

        unknown = [f.path for f in files if not f.language and not f.is_binary]
        if unknown and len(unknown) == len(files):
            self.sink.add(
                prefix="lang-unknown",
                title="No recognised source language in change",
                category=Category.OTHER,
                severity=Severity.LOW,
                confidence=0.7,
                description=(
                    "PatchCourt could not map any changed file to a known language, so "
                    "language-specific checks were skipped. Generic checks still ran."
                ),
                evidence=[
                    Evidence(
                        kind=EvidenceKind.REPOSITORY_FACT,
                        summary=f"{len(unknown)} changed files with unknown language",
                        detail="\n".join(unknown[:30]),
                        source_ref="languages",
                    )
                ],
                recommendation="Confirm the change is intentional and add a language-aware analyzer if needed.",
            )

        security_paths = [f for f in files if is_security_sensitive_path(f.path)]
        if security_paths:
            self._security_area_finding(security_paths)

        added_config = [f for f in files if is_ci_path(f.path) and f.kind is not ChangeKind.DELETED]
        if added_config and languages:
            self.sink.add(
                prefix="lang-ci",
                title="CI/CD configuration modified",
                category=Category.INSECURE_CONFIG,
                severity=Severity.INFO,
                confidence=0.75,
                description=(
                    "Continuous integration definitions changed. CI files execute with elevated "
                    "privileges and often hold secrets, so changes deserve review even when small."
                ),
                evidence=[
                    Evidence(
                        kind=EvidenceKind.REPOSITORY_FACT,
                        summary="CI configuration files changed",
                        detail="\n".join(f.path for f in added_config),
                        source_ref="languages",
                    )
                ],
                recommendation="Verify secrets handling and permissions of the modified workflow.",
                tags=["ci"],
            )

        deps = [f for f in files if is_dependency_file(f.path)]
        if deps:
            self.sink.add(
                prefix="lang-deps",
                title="Dependency manifest changed",
                category=Category.DEPENDENCY,
                severity=Severity.INFO,
                confidence=0.9,
                description=(
                    f"{len(deps)} dependency manifest(s) changed. This alters the supply chain "
                    "and is checked separately by the dependency analyzer."
                ),
                evidence=[
                    Evidence(
                        kind=EvidenceKind.REPOSITORY_FACT,
                        summary="Dependency files in changeset",
                        detail="\n".join(f.path for f in deps),
                        source_ref="languages",
                    )
                ],
                recommendation="Ensure lockfiles are updated together with manifests.",
                tags=["dependencies"],
            )

    def _security_area_finding(self, files: list[FileChange]) -> None:
        self.sink.add(
            prefix="lang-security-area",
            title="Change touches security-sensitive code",
            category=Category.SECURITY,
            severity=Severity.INFO,
            confidence=0.8,
            description=(
                "Paths associated with authentication, authorization, input handling or "
                "cryptography were modified. These areas justify a slower, adversarial review "
                "even when the diff looks small."
            ),
            evidence=[
                Evidence(
                    kind=EvidenceKind.REPOSITORY_FACT,
                    summary="Security-sensitive files in the changeset",
                    detail="\n".join(f.path for f in files[:30]),
                    source_ref="languages",
                )
            ],
            recommendation="Request a reviewer with security context and check tests for abuse cases.",
            tags=["security"],
            file_path=files[0].path if files else None,
        )
