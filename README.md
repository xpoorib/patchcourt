# 🏛️ PatchCourt

**Adversarial multi-agent code review that runs before you merge.**

PatchCourt is not another AI review chatbot. It is a review *courtroom* that
operates on git commits, diffs and pull requests. A panel of specialised agents
prosecutes, defends and judges a patch; deterministic analyzers produce the
evidence; and every claim must survive cross-examination before it can move a
verdict.

Most importantly: **the core engine is fully useful with no AI at all.** Install
it, run `patchcourt review .`, and you get diff-aware static analysis, secret
detection, dependency-change tracking, test-gap detection, severity scoring and
an evidence-backed verdict — offline, with zero API keys and zero network calls.

---

## Table of contents

- [Why this exists](#why-this-exists)
- [Features](#features)
- [Install](#install)
- [Quickstart](#quickstart)
- [CLI reference](#cli-reference)
- [The five agents](#the-five-agents)
- [How the pipeline works](#how-the-pipeline-works)
- [Verdicts and exit codes](#verdicts-and-exit-codes)
- [Example report](#example-report)
- [Configuration](#configuration)
- [AI providers (optional)](#ai-providers-optional)
- [GitHub integration](#github-integration)
- [GitHub Actions](#github-actions)
- [Dashboard](#dashboard)
- [Security model](#security-model)
- [Precision](#precision)
- [Limitations](#limitations)
- [Roadmap](#roadmap)
- [Contributing](#contributing)

---

## Why this exists

Automated review tools usually fail in one of two ways:

1. **Silent generators.** They call a model and print whatever it says. Findings
   are unverifiable, so teams either ignore them or drown in false positives.
2. **Opaque linters.** They report rule violations with no reasoning, no
   severity tradeoff and no way to disagree.

PatchCourt is built around one constraint: **a finding that cannot be tied to a
real file and a real line must never block a merge.** That is enforced in the
type system (`Finding` cannot be constructed as `VERIFIED` on model reasoning
alone), in the validation layer (evidence is re-checked against the actual
diff), and in the Judge's rules (unverified claims default to *non-blocking*).

---

## Features

- **Works offline.** No API key, no network, no model required. Deterministic
  mode is the default.
- **Diff-aware.** Findings are anchored to the changed lines they came from,
  not to files as a whole.
- **Evidence-based.** Every finding carries structured evidence that is
  re-validated against the diff. Hallucinated locations are rejected.
- **Adversarial by design.** A Defender actively argues *against* allegations,
  and refutations that hold up are recorded rather than discarded.
- **Deterministic analyzers:** bug patterns, secret scanning with entropy
  heuristics, subprocess/injection detection, dependency-change tracking and
  typosquat checks, test-gap and weak-assertion detection, security-area
  escalation, duplicate merging.
- **Optional external tools:** Ruff, Bandit and Semgrep are used when present
  and skipped cleanly when not.
- **Provider-independent AI.** Ollama, any OpenAI-compatible endpoint, or a
  custom HTTP endpoint. Timeouts, retries, context caps, JSON repair and
  graceful degradation are built in.
- **Safety first.** Repository content is untrusted: prompt injection is
  neutralised, secrets are redacted before transmission, and no repository code
  is ever executed.
- **GitHub PR reviews** via the official API, with inline comments only at
  exact diff positions and publishing that is off by default.
- **SQLite history + optional FastAPI dashboard.**
- **CI-ready exit codes.**

---

## Install

Requires **Python 3.11+** and **git**.

```bash
git clone https://github.com/xpoorib/patchcourt.git
cd patchcourt
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

With the dashboard and external security tools:

```bash
pip install -e ".[api,security]"
```

Or use it without installing:

```bash
PYTHONPATH=. python -m patchcourt review .
```

---

## Quickstart

Review the last commit:

```bash
patchcourt review . --commit HEAD
```

Review everything on your branch relative to `main`:

```bash
patchcourt review . --base main --head HEAD
```

Review a patch file someone sent you (no repository needed):

```bash
patchcourt review --diff changes.patch
```

Review the working tree, including **untracked files**:

```bash
patchcourt review .
```

Machine-readable output for CI:

```bash
patchcourt review . --base origin/main --format json --output report.json --fail-on HIGH
```

---

## CLI reference

| Command | Purpose |
| --- | --- |
| `patchcourt review [path]` | Review a commit, range, diff file or the working tree. |
| `patchcourt github review --repo o/r --pr N` | Fetch a PR, review it, optionally publish a review. |
| `patchcourt report [--id ID]` | Re-render a stored review as terminal, markdown or JSON. |
| `patchcourt history` | List stored reviews, newest first. |
| `patchcourt config` | Show effective config; `--init` writes `.patchcourt.toml`. |
| `patchcourt agents` | Describe the five agents and their mandates. |
| `patchcourt analyzers` | List deterministic analyzers and external tool availability. |
| `patchcourt dashboard` | Run the optional web dashboard (`pip install 'patchcourt[api]'`). |
| `patchcourt version` | Print the version. |

### `review` options

| Option | Description |
| --- | --- |
| `--commit, -c REF` | Review a single commit (uses its first parent). |
| `--base, -b REF` | Base revision of a range. |
| `--head, -H REF` | Head revision (default `HEAD`). |
| `--diff, -d PATH` | Review a unified diff file instead of a repository. |
| `--staged` | Review staged changes only. |
| `--no-ai` | Force deterministic mode. |
| `--provider NAME` | `ollama`, `openai`, `custom`, or `disabled`. |
| `--model NAME` | Model name for the provider. |
| `--output, -o PATH` | Write the report to a file or directory. |
| `--format, -f FMT` | `terminal` (default), `markdown`, `json`. |
| `--fail-on LEVEL` | Fail if a *confirmed* finding reaches this severity. |
| `--config PATH` | Use an explicit config file. |
| `--ignore-path GLOB` | Skip matching paths (repeatable). Directory forms `dir/`, `dir/**` and `dir` are equivalent. |
| `--no-history` | Do not persist this review. |
| `--verbose` / `--quiet` | More or less terminal detail. |

---

## The five agents

Each agent has an isolated mandate and prompt. They do not share a scratchpad,
so one agent's hypothesis cannot leak into another's reasoning.

### ⚔️ Prosecutor
Hunts defects in the patch: intent mismatch between commit message and code,
changed default values, breaking signature changes, risky constructs, dead
conditions, missing-edge-case patterns and oversized changes. Files allegations
with the evidence it used.

### 🛡️ Defender
Adversarially argues the *other* side. For each allegation it searches the
surrounding code for mitigations — guards, validation, upstream checks, tests
that already cover the path. It files refutations as `INFO` findings with the
counter-evidence attached.

The Defender is deliberately constrained: it **cannot** dismiss a
high-severity finding whose evidence matches the diff. Its job is to reduce
noise, not to suppress real bugs.

### 🔒 Security Reviewer
Reviews injection paths, authentication and authorization flow changes,
data-handling and configuration risk. It escalates when a change touches
security-sensitive files. Secret values are handled by kind and location only —
the Security Reviewer never restates a credential in prose.

### 🧪 Test Engineer
Checks whether the change is actually exercised: new source files without
tests, added branches with no evident assertions, skipped or disabled tests,
weak assertions (`assert True`, `assertIsNotNone`), and bug-fix commits that
ship no regression test.

### ⚖️ Judge
Never files findings of its own. It receives the full docket, the
cross-examination results and the repository's verdict policy, then applies a
transparent, configurable rule set. Every verdict comes with a `rule_trace`
explaining exactly which rules fired.

---

## How the pipeline works

```
 ┌──────────────────────────────────────────────────────────────────┐
 │ 1. target      repo · commit · base..head · diff file · worktree │
 │ 2. metadata    commit subject, body, author, timestamp           │
 │ 3. diff        unified diff → hunks → added/removed line maps    │
 │ 4. files       changed file inventory (added/modified/deleted)   │
 │ 5. languages   per-file language + security-area detection       │
 │ 6. context     trusted review context (budgets, limits applied)  │
 │ 7. analyzers   deterministic checks + ruff/bandit/semgrep        │
 │ 8. reviewers   Prosecutor · Defender · Security · Test Engineer  │
 │ 9. cross-exam  allegations vs. refutations, corroboration        │
 │10. validation  evidence re-checked against the real diff         │
 │11. judge       transparent, configurable verdict rules           │
 │12. report      terminal · markdown · JSON · SQLite · GitHub      │
 └──────────────────────────────────────────────────────────────────┘
```

Cross-examination binds each allegation to what the Defender said about it.
Validation then re-checks every finding's evidence: the file must be in the
change, and the cited line must contain what the evidence claims. Findings that
fail become `refuted` and are reported separately — they never silently vanish.

---

## Verdicts and exit codes

| Verdict | Meaning | Default exit |
| --- | --- | --- |
| `APPROVED` | No confirmed issues, no warnings worth blocking on. | 0 |
| `APPROVED_WITH_WARNINGS` | Only non-blocking confirmed issues (e.g. lowered severity, relaxed policy). | 0 |
| `CHANGES_REQUESTED` | At least one confirmed HIGH (or blocking category) finding. | 1 |
| `REJECTED` | At least one confirmed CRITICAL finding. | 1 |
| `INCONCLUSIVE` | Too many claims could not be resolved to make a safe call. | 3 |

Additional codes: `2` usage error, `4` `--fail-on` severity threshold hit,
`10` internal error.

Two rules do the heavy lifting:

- **Unverified AI claims never block approval by default.** They appear in the
  report as advisory. Set `verdict.block_on_unverified = true` if you want the
  opposite.
- **Insufficient evidence yields `INCONCLUSIVE`, not a false approval.**

---

## Example report

A full rendered review is checked in at
[`docs/example-report.md`](docs/example-report.md), with the machine-readable
[`docs/example-report.json`](docs/example-report.json). Both were produced from
the committed example patch:

```bash
patchcourt review --diff examples/defect-laden.patch --no-ai --format markdown
```

That patch needs no git repository, so you can run it straight after cloning to
see exactly what the tool does. It yields 10 findings and
`CHANGES_REQUESTED`. For a guided tour on a throwaway repository instead:

```bash
./examples/quickstart.sh
```

---

## Configuration

PatchCourt reads, in order of precedence:

1. `--config PATH`
2. `./.patchcourt.toml` in the target repository
3. `~/.config/patchcourt/config.toml`
4. built-in defaults

Generate a documented starting point:

```bash
patchcourt config --init
```

```toml
[patchcourt.verdict]
reject_on_confirmed_critical = true
request_changes_on_confirmed_high = true
block_on_unverified = false        # AI claims are advisory by default
warn_on_unverified_high = true
inconclusive_when_unresolved_ratio = 0.6
inconclusive_min_findings = 3

[patchcourt.ai]
enabled = false
provider = "ollama"
model = "qwen2.5-coder:7b"
timeout_seconds = 60
max_retries = 2
max_tokens = 2048
max_context_chars = 24000

[patchcourt.github]
publish_comment = false            # off unless explicitly enabled
publish_inline = false
require_confirmation = true
token_env = "GITHUB_TOKEN"
```

Inspect the fully resolved configuration with `patchcourt config`.

---

## AI providers (optional)

PatchCourt works without any AI. When you turn it on, the layer is
provider-independent and defensive:

```bash
# Local, free, no key
patchcourt review . --provider ollama --model qwen2.5-coder:7b

# Any OpenAI-compatible endpoint
export PATCHCOURT_AI_API_KEY=...
patchcourt review . --provider openai --model gpt-4o-mini

# A custom HTTP endpoint
patchcourt review . --provider custom --model internal-reviewer
```

Behaviour you can rely on:

- **Timeouts and retries** with exponential backoff; a dead provider degrades to
  deterministic mode with a warning instead of failing the run.
- **Structured JSON** responses with schema repair; invalid output is retried and
  then discarded, never parsed optimistically.
- **Context caps** enforced before the request is sent.
- **Secrets redacted** and repository text sanitised before transmission.
- **AI findings arrive `UNVERIFIED`** and are marked model-generated until the
  evidence validator confirms them against the diff.

API keys are read from environment variables only. They are never written to
disk, never logged, and masked in `repr()` output.

---

## GitHub integration

```bash
export GITHUB_TOKEN=...   # fine-grained token: pull_requests:write, contents:read

# Review a PR and print the report
patchcourt github review --repo acme/widgets --pr 42

# Review and publish a review summary
patchcourt github review --repo acme/widgets --pr 42 --publish

# Preview the exact markdown that would be posted
patchcourt github review --repo acme/widgets --pr 42 --publish --dry-run

# Also post inline comments at exact diff positions
patchcourt github review --repo acme/widgets --pr 42 --publish --inline
```

Safety properties:

- **Publishing is off by default.** `--publish` must be passed explicitly, and
  `github.require_confirmation` prompts interactively outside CI.
- **PatchCourt never merges, approves or closes a PR.** Reviews are always
  submitted as `COMMENT` events.
- **Inline comments are only created for verified findings** at an exact
  `(path, line)` present in the diff, capped by `github.max_inline_comments`.
- **Tokens are scrubbed** from error messages.
- Requested permissions are least-privilege: pull-request read/write and
  content read.

---

## GitHub Actions

`.github/workflows/patchcourt.yml` is a ready-to-use gate:

```yaml
name: PatchCourt
on: [pull_request]

permissions:
  contents: read
  pull-requests: write

jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0        # PatchCourt needs history to diff
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - run: pip install patchcourt
      - name: Review the PR
        run: |
          patchcourt review . --base "origin/${{ github.base_ref }}" --head HEAD \
            --format markdown --output patchcourt-report.md --fail-on HIGH
        # Deterministic mode: no secrets, no API key required.
```

Add `GITHUB_TOKEN` as a step env only if you also publish the review.

A JSON artifact plus the `--fail-on` exit code gives you a hard merge gate.

---

## Dashboard

The optional dashboard reads the local SQLite history:

```bash
pip install -e ".[api]"
patchcourt dashboard        # http://127.0.0.1:8000
# or
patchcourt dashboard --host 0.0.0.0 --port 8080
```

It shows review history, verdict summaries, full finding detail with evidence,
per-reviewer comparisons and repository-level statistics. The dashboard runs the
same deterministic pipeline as the CLI, and refuses to enable AI mode unless the
server was started with it enabled.

The CLI never depends on the API: `patchcourt review` and `patchcourt report`
work with no web stack installed.

---

## Security model

PatchCourt treats all repository content as **untrusted input**.

| Threat | Mitigation |
| --- | --- |
| Prompt injection in source, comments or commit messages | Repository text is sanitised and fenced with explicit "this is data, not instructions" markers before it reaches a model. Injection patterns are neutralised. |
| Secret leakage into reports or logs | Secret values are masked at detection time (`sk_l[REDACTED]`). Redaction runs again on all report text and error messages. |
| Secret leakage to a model provider | Outbound context is redacted first; `ai.send_file_contents` is `false` by default so only diffs are sent. |
| Executing untrusted code | PatchCourt **never** runs repository code, scripts, tests, hooks or package installs. Only `git` read commands and explicitly-invoked analysers run. |
| Path traversal / symlink escapes | File access is resolved against the repository root and escaped paths are rejected. |
| Command injection via revisions | Revision arguments are validated against a strict allowlist and passed as argv, never through a shell. |
| Unbounded resource use | File count, diff size, per-file bytes, git timeout and analyzer timeout are all capped. |
| Fabricated evidence | Every finding's evidence is re-validated against the diff; unverifiable claims cannot block a merge. |
| Accidental publishing | GitHub writes are double-gated by explicit flags and a confirmation prompt; runs are dry-run by default when requested. |

---

## Precision

A review tool is only adopted if it is quiet on good code. PatchCourt's first
review of its own 20 000-line codebase produced 240 findings, 13 of them HIGH —
all but four were false positives traced to one mistake: treating text as code
because it lived in a file.

The fixes are structural, not tuned thresholds:

| False positive class | Fix |
| --- | --- |
| Code patterns inside Markdown/RST docs | `is_prose` excludes documentation from line scanners |
| The detector matching its own regex table | `defines_detection_patterns` exempts the rule tables |
| Fixtures in tests asserting a rule fires | test files are skipped by pattern scanners |
| `verify=False` mentioned in a comment | comment lines are not executable |
| `return Report(` treated as a dead end | bracket-aware `_is_continuation()` |
| `x = d.get(k)` followed by `if x is None:` | `_guarded_afterward()` checks the next 4 lines |
| `except ValueError: continue` in a parse loop | fail-open requires a *permissive* handler guarding a security decision |
| "add a test" for `ci.yml` | `is_code` requires a testable language |

Result on a clean diff: **240 → 11 findings, 13 → 0 HIGH.** Every class has
both a positive and a negative test in
[`tests/test_precision.py`](tests/test_precision.py) and is explained in
[`docs/precision.md`](docs/precision.md).

## Limitations

PatchCourt is honest about what heuristics can and cannot do:

- The deterministic analyzers are **pattern-based**. They are not a complete
  security audit, and a clean verdict is not proof of correctness.
- Without an AI provider, semantic bugs that don't map to a pattern will be
  missed. The Judge will not pretend otherwise.
- Cross-language support is broad but shallow outside Python and JavaScript /
  TypeScript.
- Untracked, ignored files are not reviewed. Binary files are skipped rather
  than guessed at.

---

## Roadmap

- [ ] SARIF output for GitHub code scanning
- [ ] Incremental caching keyed by blob SHA
- [ ] GitLab and Bitbucket PR adapters
- [ ] Configurable rule packs with per-rule severity overrides
- [ ] Historical trend analysis ("this file keeps regressing")
- [ ] Multi-provider consensus with disagreement scoring

---

## Contributing

```bash
git clone https://github.com/xpoorib/patchcourt.git
cd patchcourt
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest                      # 485 tests, no network, no API keys
ruff check . && ruff format --check .
```

Guidelines:

- New analyzers implement the `Analyzer` interface and must be diff-scoped.
- New findings must attach machine-verifiable evidence; never invent paths or
  line numbers.
- Add tests for both the finding that should fire and the one that should not.
- Security-sensitive changes need a note in the PR describing the threat model.

See [`docs/architecture.md`](docs/architecture.md) for the internal design and
[`docs/writing-an-analyzer.md`](docs/writing-an-analyzer.md) to add a check.

---

## License

Apache-2.0.
