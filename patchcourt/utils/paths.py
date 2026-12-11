"""Path classification helpers.

Everything here treats repository content as *data*.  Paths are normalised,
checked for traversal and classified so agents can reason about them
without touching the filesystem.
"""

from __future__ import annotations

import fnmatch
import posixpath
import re

_TEST_DIRS = {"tests", "test", "testing", "__tests__", "spec", "specs", "e2e", "integration_tests"}
_TEST_PATTERNS = (
    "test_*.py",
    "*_test.py",
    "conftest.py",
    "*.test.js",
    "*.test.ts",
    "*.test.tsx",
    "*.spec.js",
    "*.spec.ts",
    "*.spec.tsx",
    "*_spec.rb",
    "*_test.go",
    "*Test.java",
    "*Tests.cs",
)

_DOC_PATTERNS = ("*.md", "*.rst", "*.txt", "*.adoc", "docs/*", "doc/*", "LICENSE*", "CHANGELOG*", "*.mdx")

_SECURITY_PATH_HINTS = (
    "auth",
    "login",
    "session",
    "password",
    "crypto",
    "security",
    "permission",
    "acl",
    "token",
    "jwt",
    "oauth",
    "secret",
    "credential",
    "sanitize",
    "validate",
    "middleware",
    "csrf",
    "cors",
    "sql",
    "query",
    "upload",
    "exec",
    "shell",
    "cmd",
)

_CONFIG_PATTERNS = (
    "*.yml",
    "*.yaml",
    "*.toml",
    "*.ini",
    "*.cfg",
    "*.conf",
    "Dockerfile*",
    "docker-compose*",
    "*.env*",
    "Makefile",
    "*.json",
)

_DATA_PATTERNS = (
    "*.csv",
    "*.tsv",
    "*.lock",
    "*.snap",
    "*.map",
    "*.svg",
    "*.txt",
    "*.log",
    "*.sql",
    "*.proto",
    "*.graphql",
    "*.po",
    "*.pot",
    "fixtures/*",
    "*.fixture",
    "*.golden",
)

_LANGUAGE_BY_EXT: dict[str, str] = {
    ".py": "Python",
    ".pyi": "Python",
    ".js": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".jsx": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".go": "Go",
    ".rs": "Rust",
    ".java": "Java",
    ".kt": "Kotlin",
    ".rb": "Ruby",
    ".php": "PHP",
    ".cs": "C#",
    ".c": "C",
    ".h": "C",
    ".cc": "C++",
    ".cpp": "C++",
    ".hpp": "C++",
    ".swift": "Swift",
    ".scala": "Scala",
    ".sh": "Shell",
    ".bash": "Shell",
    ".zsh": "Shell",
    ".ps1": "PowerShell",
    ".sql": "SQL",
    ".html": "HTML",
    ".htm": "HTML",
    ".css": "CSS",
    ".scss": "CSS",
    ".vue": "Vue",
    ".svelte": "Svelte",
    ".md": "Markdown",
    ".rst": "reStructuredText",
    ".yml": "YAML",
    ".yaml": "YAML",
    ".toml": "TOML",
    ".json": "JSON",
    ".tf": "Terraform",
    ".proto": "Protocol Buffers",
    ".lua": "Lua",
    ".r": "R",
    ".dart": "Dart",
    ".ex": "Elixir",
    ".exs": "Elixir",
    ".erl": "Erlang",
    ".clj": "Clojure",
    ".hs": "Haskell",
    ".ml": "OCaml",
    ".zig": "Zig",
    ".nim": "Nim",
}

_FILE_NAMES_BY_LANGUAGE: dict[str, str] = {
    "Dockerfile": "Dockerfile",
    "Makefile": "Makefile",
    "Jenkinsfile": "Groovy",
    "Gemfile": "Ruby",
    "Rakefile": "Ruby",
    "go.mod": "Go",
    "go.sum": "Go",
    "Cargo.toml": "Rust",
    "Cargo.lock": "Rust",
    "package.json": "JSON",
    "tsconfig.json": "JSON",
    "pyproject.toml": "TOML",
    "setup.py": "Python",
    "setup.cfg": "INI",
    "requirements.txt": "Python",
    "Pipfile": "Python",
    "poetry.lock": "TOML",
}

#: Files whose changes can break a build/dependency graph.
DEPENDENCY_FILES = frozenset(
    {
        "requirements.txt",
        "requirements-dev.txt",
        "requirements-prod.txt",
        "constraints.txt",
        "Pipfile",
        "Pipfile.lock",
        "poetry.lock",
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "npm-shrinkwrap.json",
        "go.mod",
        "go.sum",
        "Cargo.toml",
        "Cargo.lock",
        "Gemfile",
        "Gemfile.lock",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "composer.json",
        "composer.lock",
        "mix.exs",
        "pubspec.yaml",
        "Package.swift",
        "vcpkg.json",
        "environment.yml",
        "Dockerfile",
    }
)

CI_PATTERNS = (
    ".github/workflows/*",
    ".gitlab-ci.yml",
    ".circleci/*",
    "Jenkinsfile",
    "azure-pipelines.yml",
    ".travis.yml",
)

_MAX_PATH_LEN = 4096
_NULL = re.compile(r"[\x00-\x1f\x7f]")


def normalize_path(path: str) -> str:
    """Normalise a path for comparison, rejecting traversal and control chars."""
    if not isinstance(path, str):
        raise TypeError("path must be a string")
    if len(path) > _MAX_PATH_LEN:
        raise ValueError("path too long")
    cleaned = path.strip().replace("\\", "/")
    if _NULL.search(cleaned):
        raise ValueError("path contains control characters")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    if cleaned.startswith("/") or re.match(r"^[A-Za-z]:", cleaned):
        raise ValueError("absolute paths are not accepted")
    normed = posixpath.normpath(cleaned)
    if normed.startswith(".."):
        raise ValueError("path escapes the repository root")
    return "" if normed == "." else normed


def filename(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def extension(path: str) -> str:
    name = filename(path)
    return f".{name.rsplit('.', 1)[-1].lower()}" if "." in name else ""


def parts(path: str) -> tuple[str, ...]:
    return tuple(p for p in path.replace("\\", "/").split("/") if p)


def is_test_path(path: str) -> bool:
    p = path.replace("\\", "/")
    name = p.rsplit("/", 1)[-1]
    dirs = {d.lower() for d in p.split("/")[:-1]}
    if dirs & _TEST_DIRS:
        return True
    return any(fnmatch.fnmatch(name, pat) for pat in _TEST_PATTERNS)


def is_docs_path(path: str) -> bool:
    p = path.replace("\\", "/").lower()
    if p.startswith(("docs/", "doc/")):
        return True
    return any(fnmatch.fnmatch(p, pat.lower()) for pat in _DOC_PATTERNS)


def is_data_path(path: str) -> bool:
    """True for content files that are neither code nor configuration."""
    p = path.replace("\\", "/").lower()
    return any(fnmatch.fnmatch(p, pat.lower()) for pat in _DATA_PATTERNS)


def is_source_path(path: str) -> bool:
    return not is_test_path(path) and not is_docs_path(path) and bool(detect_language(path))


def is_config_path(path: str) -> bool:
    p = path.lower()
    name = p.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatch(name, pat.lower()) for pat in _CONFIG_PATTERNS)


def is_ci_path(path: str) -> bool:
    return any(fnmatch.fnmatch(path, pat) for pat in CI_PATTERNS)


def is_dependency_file(path: str) -> bool:
    return filename(path) in DEPENDENCY_FILES


def is_security_sensitive_path(path: str) -> bool:
    p = path.lower()
    if is_dependency_file(path):
        return False
    tokens = set(re.split(r"[^a-z0-9]+", p))
    if tokens & set(_SECURITY_PATH_HINTS):
        return True
    return any(hint in p for hint in ("auth_", "security_", "crypto"))


def detect_language(path: str) -> str | None:
    name = filename(path)
    if name in _FILE_NAMES_BY_LANGUAGE:
        return _FILE_NAMES_BY_LANGUAGE[name]
    return _LANGUAGE_BY_EXT.get(extension(path))


def language_family(language: str | None) -> str:
    """Coarse family used to pick analyzers."""
    if language in ("Python",):
        return "python"
    if language in ("JavaScript", "TypeScript", "Vue", "Svelte"):
        return "js"
    if language in ("Go",):
        return "go"
    if language in ("Rust",):
        return "rust"
    if language in ("Java", "Kotlin", "Scala", "Groovy"):
        return "jvm"
    if language in ("C", "C++", "C#"):
        return "c"
    return "generic"


def is_ignored(path: str, patterns: list[str] | tuple[str, ...]) -> bool:
    """Match repo-relative paths against ignore globs (``**`` supported)."""
    p = path.replace("\\", "/")
    for pattern in patterns:
        pat = pattern.strip()
        if not pat or pat.startswith("#"):
            continue
        # `dir/`, `dir/**` and `dir` are the same intent: everything under dir.
        if pat.endswith("/"):
            pat = pat + "**"
        if pat.endswith("/**"):
            prefix = pat[:-3]
            if p == prefix or p.startswith(prefix + "/"):
                return True
            continue
        if fnmatch.fnmatch(p, pat) or fnmatch.fnmatch(filename(p), pat):
            return True
        if "/" not in pat:
            if fnmatch.fnmatch(p, "*/" + pat):
                return True
            # A bare name that matches a path segment is a directory or file
            # reference: `examples` covers `examples/x.py`.
            if pat in p.split("/"):
                return True
    return False


def safe_join(root: str, relative: str) -> str:
    """Join and verify the result stays within ``root`` (defence-in-depth)."""
    import os

    normed = normalize_path(relative)
    root_abs = os.path.abspath(root)
    target = os.path.abspath(os.path.join(root_abs, normed))
    if target != root_abs and not target.startswith(root_abs + os.sep):
        raise ValueError(f"path escapes repository root: {relative}")
    return target
