"""Dependency change detection and supply-chain signals.

Parses the classic manifests (pip ``requirements``, ``pyproject``,
``package.json``, ``Cargo.toml``, ``go.mod``) from the *diff* and reports:

* newly introduced dependencies (every new package is new trust);
* unpinned or range-pinned requirements (non-reproducible builds);
* version **downgrades** (often accidental, occasionally malicious);
* direct URL / VCS / local-path installs (arbitrary code at install time);
* suspiciously typosquatted names close to popular packages.
"""

from __future__ import annotations

import difflib
import json
import re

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
from patchcourt.utils.paths import filename

_REQ_RE = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?P<spec>[<>=!~^]=?[^;#]*)?\s*(?:;.*)?$"
)
_PIN_RE = re.compile(r"==\s*([0-9][0-9A-Za-z.\-+]*)")
_VERSION_RE = re.compile(r"([0-9]+)(?:\.([0-9]+))?(?:\.([0-9]+))?")
_URL_INSTALL = re.compile(r"(?:^|[\s@])(?:git\+|https?://|file:)|\.whl\b|\.tar\.gz\b", re.I)
_VCS_INSTALL = re.compile(r"(?:git\+|hg\+|svn\+|bzr\+)")

_POPULAR = (
    "requests",
    "numpy",
    "pandas",
    "flask",
    "django",
    "fastapi",
    "pydantic",
    "httpx",
    "urllib3",
    "cryptography",
    "pyyaml",
    "jinja2",
    "sqlalchemy",
    "boto3",
    "click",
    "rich",
    "typer",
    "pytest",
    "setuptools",
    "wheel",
    "pip",
    "aiohttp",
    "celery",
    "redis",
    "psycopg2",
    "pymongo",
    "pillow",
    "lxml",
    "beautifulsoup4",
    "scipy",
    "scikit-learn",
    "torch",
    "tensorflow",
    "matplotlib",
    "lodash",
    "express",
    "react",
    "axios",
    "moment",
    "chalk",
    "commander",
    "mongoose",
    "next",
    "typescript",
    "webpack",
    "eslint",
    "dotenv",
    "jsonwebtoken",
    "bcrypt",
)


class DependencyChangeAnalyzer(Analyzer):
    name = "dependencies"
    description = "Detect added, removed, downgraded or unpinned dependencies."
    reviewer = ReviewerName.SECURITY

    def supports(self, context: ReviewContext) -> bool:
        # Dependency manifests are not "source languages", so this analyzer runs
        # whenever any relevant manifest changed.
        return bool(context.dependency_changes) or bool(context.config_changes)

    def analyze(self, context: ReviewContext) -> None:
        for change in context.included_files():
            if change.is_binary:
                continue
            name = filename(change.path)
            if name.startswith("requirements") and name.endswith((".txt", ".in")):
                self._requirements(change)
            elif name == "pyproject.toml":
                self._pyproject(change)
            elif name == "package.json":
                self._package_json(change)
            elif name == "Cargo.toml":
                self._cargo(change)
            elif name == "go.mod":
                self._go_mod(change)

    # ------------------------------------------------------------------
    def _requirements(self, change: FileChange) -> None:
        added = self._parse_requirements([text for _, text in change.added_locations()])
        removed = self._parse_requirements([text for _, text in change.removed_locations()])
        added_at: dict[str, tuple[int, str]] = {}
        for line_no, text in change.added_locations():
            for name in self._parse_requirements([text]):
                added_at[name] = (line_no, text)
        self._compare(change, added, removed, added_at, manifest="requirements")

    @staticmethod
    def _parse_requirements(lines: list[str]) -> dict[str, str | None]:
        out: dict[str, str | None] = {}
        for line in lines:
            line = line.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            if " @ " in line:
                # PEP 508 direct reference: keep the URL so the URL/VCS checks
                # can judge it, instead of a lossy sentinel.
                name, _, target = line.partition(" @ ")
                out[name.strip().lower().replace("_", "-")] = f"@ {target.strip()}"
                continue
            match = _REQ_RE.match(line)
            if match:
                out[match.group("name").lower().replace("_", "-")] = (match.group("spec") or "").strip() or None
        return out

    # ------------------------------------------------------------------
    def _pyproject(self, change: FileChange) -> None:
        self._toml_dependency_lines(change, sections=("dependencies", "optional-dependencies", "dev"))

    def _cargo(self, change: FileChange) -> None:
        self._toml_dependency_lines(change, sections=("dependencies", "dev-dependencies", "build-dependencies"))

    def _toml_dependency_lines(self, change: FileChange, *, sections: tuple[str, ...]) -> None:
        """Line-oriented scan of TOML dependency tables (no tomllib on partial diffs)."""
        current_section = ""
        section_re = re.compile(r"^\s*\[([^\]]+)\]")
        kv_re = re.compile(r"^\s*\"?([A-Za-z0-9._-]+)\"?\s*=\s*(.+)$")
        added_at: dict[str, tuple[int, str]] = {}
        added: dict[str, str | None] = {}
        for line_no, text in change.added_locations():
            sec = section_re.match(text)
            if sec:
                current_section = sec.group(1)
                continue
            if not any(s in current_section for s in sections):
                continue
            match = kv_re.match(text)
            if not match:
                continue
            name = match.group(1).lower()
            value = match.group(2).strip()
            spec_match = re.search(r"version\s*=\s*\"([^\"]+)\"", value) or re.match(r"\"([^\"]+)\"", value)
            spec = spec_match.group(1) if spec_match else value
            added[name] = spec
            added_at[name] = (line_no, text)
        removed = self._removed_toml_names(change, sections)
        self._compare(change, added, removed, added_at, manifest="toml")

    def _removed_toml_names(self, change: FileChange, sections: tuple[str, ...]) -> dict[str, str | None]:
        current_section = ""
        removed: dict[str, str | None] = {}
        section_re = re.compile(r"^\s*\[([^\]]+)\]")
        kv_re = re.compile(r"^\s*\"?([A-Za-z0-9._-]+)\"?\s*=\s*(.+)$")
        for _, text in change.removed_locations():
            sec = section_re.match(text)
            if sec:
                current_section = sec.group(1)
                continue
            if not any(s in current_section for s in sections):
                continue
            match = kv_re.match(text)
            if match:
                removed[match.group(1).lower()] = None
        return removed

    # ------------------------------------------------------------------
    def _package_json(self, change: FileChange) -> None:
        added_text = change.added_text()
        removed_text = "\n".join(t for _, t in change.removed_locations())
        added_deps = self._npm_deps(self._json(added_text))
        removed_deps = self._npm_deps(self._json(removed_text))
        added_at: dict[str, tuple[int, str]] = {}
        if not added_deps:
            # Partial fragments (a diff hunk, a PR patch) are not valid JSON.
            # Fall back to a line scan restricted to dependency blocks.
            added_deps, added_at = self._scan_npm_lines(change.added_locations())
        else:
            for name in added_deps:
                for line_no, text in change.added_locations():
                    if f'"{name}"' in text.lower():
                        added_at[name] = (line_no, text)
                        break
        if not removed_deps:
            removed_deps, _ = self._scan_npm_lines(change.removed_locations())
        # The scanner reads whole dependency blocks; entries present in both
        # sides are version bumps, not new packages.
        bumped = {k: v for k, v in added_deps.items() if k in removed_deps}
        for name in bumped:
            if removed_deps[name] != added_deps[name]:
                pass
        added_deps = {k: v for k, v in added_deps.items() if k not in removed_deps}
        self._compare(change, added_deps, removed_deps, added_at, manifest="npm")

    @staticmethod
    def _scan_npm_lines(lines: list[tuple[int, str]]) -> tuple[dict[str, str | None], dict[str, tuple[int, str]]]:
        """Extract ``"name": "spec"`` pairs inside known dependency sections."""
        section_re = re.compile(r'"(dependencies|devDependencies|peerDependencies|optionalDependencies)"\s*:')
        entry_re = re.compile(r'"([@A-Za-z0-9._\-/]+)"\s*:\s*"([^"]*)"\s*,?')
        deps: dict[str, str | None] = {}
        at: dict[str, tuple[int, str]] = {}
        in_section = 0
        for line_no, text in lines:
            if section_re.search(text):
                in_section = 1
                continue
            if in_section:
                if "}" in text:
                    in_section = 0
                    continue
                match = entry_re.search(text)
                if match:
                    name = match.group(1).lower()
                    deps[name] = match.group(2)
                    at[name] = (line_no, text)
        return deps, at

    @staticmethod
    def _json(text: str) -> dict | None:
        try:
            return json.loads(text)
        except (json.JSONDecodeError, TypeError):
            return None

    def _npm_deps(self, obj: dict | None) -> dict[str, str | None]:
        if not obj:
            return {}
        out: dict[str, str | None] = {}
        for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            section = obj.get(key)
            if isinstance(section, dict):
                for name, spec in section.items():
                    out[str(name).lower()] = str(spec)
        return out

    def _go_mod(self, change: FileChange) -> None:
        added: dict[str, str | None] = {}
        added_at: dict[str, tuple[int, str]] = {}
        removed: dict[str, str | None] = {}
        req_re = re.compile(r"^\s*(?:require\s+)?([a-z0-9.]+\.[a-z]{2,}/[^\s]+)\s+(v[^\s]+)")
        for line_no, text in change.added_locations():
            m = req_re.match(text)
            if m:
                added[m.group(1)] = m.group(2)
                added_at[m.group(1)] = (line_no, text)
        for _, text in change.removed_locations():
            m = req_re.match(text)
            if m:
                removed[m.group(1)] = m.group(2)
        self._compare(change, added, removed, added_at, manifest="go")

    # ------------------------------------------------------------------
    def _compare(
        self,
        change: FileChange,
        added: dict[str, str | None],
        removed: dict[str, str | None],
        added_at: dict[str, tuple[int, str]],
        *,
        manifest: str,
    ) -> None:
        new_names = [n for n in added if n not in removed]
        bumped = {n: (removed[n], added[n]) for n in added if n in removed and removed[n] != added[n]}
        line_for = lambda n: added_at.get(n, (None, ""))[0]  # noqa: E731
        raw_for = lambda n: added_at.get(n, (None, ""))[1]  # noqa: E731

        for name in new_names[:20]:
            spec = added[name] or ""
            line_no = line_for(name)
            evidence = [
                Evidence(
                    kind=EvidenceKind.DIFF_LINE,
                    summary=f"new dependency `{name}`",
                    detail=raw_for(name).strip() or f"{name} {spec}".strip(),
                    file_path=change.path,
                    line_start=line_no,
                    source_ref=f"deps:{manifest}",
                )
            ]
            severity = Severity.INFO
            status = FindingStatus.VERIFIED
            notes: list[str] = []
            if _VCS_INSTALL.search(spec):
                severity = Severity.CRITICAL
                notes.append(
                    "installed directly from a VCS URL, so arbitrary code is fetched at install "
                    "time from a mutable source with no registry integrity check"
                )
            elif _URL_INSTALL.search(spec):
                severity = Severity.HIGH
                notes.append(
                    "installed directly from a URL/VCS/archive, so the code is fetched at install "
                    "time from a mutable source without registry integrity checks"
                )
            elif _near_typosquat(name):
                severity = Severity.HIGH
                notes.append(
                    f"name is suspiciously close to the popular package `{_near_typosquat(name)}` — "
                    "verify this is not a typosquat"
                )
            elif not _is_pinned(spec):
                severity = Severity.LOW
                notes.append("no exact pin, so builds are not reproducible and upgrades arrive unreviewed")
            self.sink.add(
                prefix="dep-new",
                title=f"New dependency added: `{name}`",
                category=Category.DEPENDENCY,
                severity=severity,
                confidence=0.75 if notes else 0.6,
                description=(
                    f"`{change.path}` adds the dependency `{name}` ({spec or 'no version spec'})."
                    + (" Concerns: " + "; ".join(notes) + "." if notes else "")
                ),
                file_path=change.path,
                line_start=line_no,
                evidence=evidence,
                recommendation=(
                    "Confirm the package is maintained and expected; pin the version and let the "
                    "lockfile record the integrity hash."
                    if notes
                    else "Confirm the addition is intentional."
                ),
                tags=["dependency", manifest],
                status=status,
            )

        for name, versions in bumped.items():
            old, new = versions
            direction = _version_direction(old, new)
            if direction == "downgrade":
                line_no = line_for(name)
                self.sink.add(
                    prefix="dep-downgrade",
                    title=f"Dependency downgraded: `{name}`",
                    category=Category.DEPENDENCY,
                    severity=Severity.MEDIUM,
                    confidence=0.7,
                    description=(
                        f"`{name}` moves from `{old}` to `{new}`. Downgrades silently reintroduce "
                        "known vulnerabilities fixed in later versions and are often accidental "
                        "merge artefacts."
                    ),
                    file_path=change.path,
                    line_start=line_no,
                    evidence=[
                        Evidence(
                            kind=EvidenceKind.DIFF_LINE,
                            summary=f"{name}: {old} → {new}",
                            detail=raw_for(name).strip(),
                            file_path=change.path,
                            line_start=line_no,
                            source_ref=f"deps:{manifest}",
                        )
                    ],
                    recommendation="Justify the downgrade or restore the newer version.",
                    tags=["dependency"],
                )
            elif direction == "upgrade" and not _is_pinned(new or ""):
                pass  # unpinned upgrades are normal; not worth a finding


def _is_pinned(spec: str) -> bool:
    if not spec:
        return False
    return bool(_PIN_RE.search(spec)) or bool(re.fullmatch(r"\d+\.\d+\.\d+[\w.+-]*", spec.strip()))


def _version_tuple(text: str | None) -> tuple[int, ...]:
    if not text:
        return ()
    match = _VERSION_RE.search(text)
    if not match:
        return ()
    return tuple(int(g) for g in match.groups() if g is not None)


def _version_direction(old: str | None, new: str | None) -> str:
    old_t, new_t = _version_tuple(old), _version_tuple(new)
    if not old_t or not new_t:
        return "unknown"
    width = max(len(old_t), len(new_t))
    old_p = old_t + (0,) * (width - len(old_t))
    new_p = new_t + (0,) * (width - len(new_t))
    if new_p < old_p:
        return "downgrade"
    if new_p > old_p:
        return "upgrade"
    return "same"


def _near_typosquat(name: str) -> str | None:
    base = name.split("/")[-1].split(".")[0]
    for popular in _POPULAR:
        if base == popular:
            return None
        ratio = difflib.SequenceMatcher(None, base, popular).ratio()
        if ratio >= 0.80 and len(base) >= 4:
            return popular
    return None
