"""Safe, bounded subprocess execution.

PatchCourt never runs repository code.  This module is used only for
trusted, fixed command lines (``git`` plumbing, optional scanners such as
ruff/bandit/semgrep).  It enforces:

* argument lists only (no shell interpretation);
* hard timeouts with process-group kill;
* output caps;
* a scrubbed environment (no inherited secrets);
* an allow-list of executable names.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass

#: Executables PatchCourt is willing to launch.  Anything else is refused.
ALLOWED_EXECUTABLES: frozenset[str] = frozenset(
    {"git", "ruff", "bandit", "semgrep", "python", "python3", "trivy", "gitleaks", "osv-scanner"}
)

_ENV_DROP_PREFIXES = ("PATCHCOURT_AI_API_KEY", "GITHUB_TOKEN", "GH_TOKEN", "OPENAI_API_KEY", "ANTHROPIC_API_KEY")


@dataclass(frozen=True)
class CommandResult:
    argv: list[str]
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    truncated: bool = False

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out

    def first_line(self) -> str:
        for stream in (self.stderr, self.stdout):
            line = stream.strip().splitlines()
            if line:
                return line[0][:300]
        return f"exit {self.returncode}"


class CommandError(RuntimeError):
    """Raised when a permitted command could not be executed at all."""


def _executable_name(path: str) -> str:
    """Bare executable name, case- and platform-suffix-insensitive.

    Windows resolves ``git`` to ``git.exe``; the allowlist names the
    executable, not the platform's file suffix.
    """
    # Windows paths can appear on any platform (e.g. a config written on a
    # developer's machine), so split on both separators.
    base = re.split(r"[\\/]", path)[-1]
    if base.lower().endswith(".exe"):
        base = base[:-4]
    return base.lower()


def _scrubbed_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not any(k.startswith(p) for p in _ENV_DROP_PREFIXES)}
    env.update(
        {
            "GIT_TERMINAL_PROMPT": "0",  # never prompt for credentials
            "GIT_OPTIONAL_LOCKS": "0",  # read-only, do not take index locks
            "GIT_PAGER": "cat",
            "LC_ALL": "C.UTF-8",
            "LANG": "C.UTF-8",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
    )
    return env


def run_command(
    argv: list[str],
    *,
    cwd: str | None = None,
    timeout: float = 30.0,
    max_output_bytes: int = 4_000_000,
    check_allowed: bool = True,
    env_extra: dict[str, str] | None = None,
) -> CommandResult:
    """Run a fixed command and capture output, never raising on non-zero exit."""
    if not argv:
        raise CommandError("empty command")
    exe = argv[0]
    base = _executable_name(exe)
    if check_allowed and base not in ALLOWED_EXECUTABLES:
        raise CommandError(f"executable not permitted: {base}")
    resolved = shutil.which(os.path.basename(exe))
    if resolved is None:
        raise CommandError(f"executable not found on PATH: {base}")

    env = _scrubbed_env()
    if env_extra:
        env.update(env_extra)

    # start_new_session detaches the child into its own process group so a
    # timeout can kill its descendants too. It is POSIX-only; Windows has no
    # equivalent through Popen, where proc.kill() is the fallback.
    extra: dict[str, object] = {} if os.name == "nt" else {"start_new_session": True}
    proc = subprocess.Popen(
        [resolved, *argv[1:]],
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        **extra,  # type: ignore[arg-type]
    )
    timed_out = False
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            # killpg reaps the whole process group, but it is POSIX-only and
            # start_new_session does not create a group on Windows.
            os.killpg(proc.pid, 9)
        except (ProcessLookupError, PermissionError, AttributeError, OSError):
            proc.kill()
        out, err = proc.communicate()

    stdout = out.decode("utf-8", errors="replace")
    stderr = err.decode("utf-8", errors="replace")
    truncated = False
    if len(stdout) > max_output_bytes:
        stdout = stdout[:max_output_bytes]
        truncated = True
    if len(stderr) > max_output_bytes:
        stderr = stderr[:max_output_bytes]
        truncated = True
    return CommandResult(
        argv=argv,
        returncode=proc.returncode if proc.returncode is not None else -1,
        stdout=stdout,
        stderr=stderr,
        timed_out=timed_out,
        truncated=truncated,
    )


def tool_available(name: str) -> bool:
    """Whether an optional external analyzer is installed."""
    return shutil.which(name) is not None
