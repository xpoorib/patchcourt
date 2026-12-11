# Contributing to PatchCourt

Thanks for helping. PatchCourt is an adversarial review tool, so it holds itself
to the standard it enforces: claims need evidence.

## Development setup

```bash
git clone https://github.com/xpoorib/patchcourt.git
cd patchcourt
python3.11 -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
pytest -q
```

Requires Python 3.11+ and git. No API keys, no network access is needed to run
the test suite.

## The quality gate

Every pull request must pass:

```bash
pytest -q                    # full suite
ruff check .                 # lint
ruff format --check .        # formatting
bandit -q -r patchcourt       # security scan of the tool itself
```

CI runs the suite on Linux (3.11/3.12/3.13), macOS and Windows, then runs
PatchCourt on its own diff.

## What makes a good change here

**Do:**
- Add the "does not fire" test before the "does fire" test. False positives cost
  more than misses in a review tool.
- Anchor findings to real diff locations from `context.iter_added()` /
  `iter_removed()`.
- Keep analyzers pure: read through the context, never open arbitrary paths.
- Preserve the read-only guarantee. Nothing in PatchCourt edits source code,
  runs repository scripts or merges pull requests.

**Don't:**
- Add a provider SDK as a hard dependency. Use `httpx` through the existing
  client layer.
- Let a model's output reach a verdict without evidence validation.
- Put a secret value into a finding, a log line, or an error message.
- Weaken a limit or a timeout without explaining the resource impact.

## Adding an analyzer

See [`docs/writing-an-analyzer.md`](docs/writing-an-analyzer.md). In short:
subclass `Analyzer`, implement `analyze(context)`, register it, and add both a
positive and a negative test.

## Adding a provider

See [`patchcourt/ai/providers/`](patchcourt/ai/providers/). A provider implements
the adapter interface (a single `complete()` call returning text), and the
retry/timeout/JSON-repair behaviour is inherited from `AIClient`. Add a test
using `httpx.MockTransport` — never a live endpoint.

## Commit messages

Use conventional commits (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`,
`chore:`). The message body should say *why*. PatchCourt reads commit messages
when it checks for intent mismatch, so vague messages make reviews worse.

## Reporting bugs

Include:
- the PatchCourt version (`patchcourt version`)
- the exact command
- a minimal diff that reproduces it (redact anything sensitive)
- what you expected and what happened

For security issues, use a private security advisory instead of a public issue —
see [`docs/security-model.md`](docs/security-model.md).

## Code of conduct

Be direct about code, generous about people. Refutations are welcome; they are
the whole point of the project.
