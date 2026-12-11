# Architecture

This document describes how PatchCourt is put together and why the pieces are
shaped the way they are. It is written for people who intend to change the code.

## Guiding constraints

1. **Deterministic-first.** Every capability that can be implemented without a
   model is implemented without a model. AI is an *optional enrichment layer*
   bolted onto an engine that already works.
2. **Evidence or it doesn't count.** A finding is only `VERIFIED` when its
   evidence can be re-checked against the diff. This is enforced structurally,
   not by convention.
3. **Untrusted repository content.** Anything read from the repository is data.
   It is never executed, never interpolated into a shell, and never passed to a
   model without sanitisation.
4. **Read-only.** PatchCourt reads git objects and files. It writes reports,
   history and — with explicit permission — GitHub review comments. It never
   modifies source code and never merges.

## Package layout

```
patchcourt/
├── cli/            Typer application, exit codes, terminal rendering glue
├── core/           pipeline, review context, validation, review config
├── git/            safe git CLI wrapper, repository introspection, targets
├── diff/           unified-diff parser, hunk walking, line mapping
├── models/         Pydantic domain models (finding, changeset, report, …)
├── analyzers/      deterministic checks (diff-scoped)
├── agents/         the five reviewers + isolated prompts
├── ai/             provider-independent client layer and adapters
├── github/         REST client, PR adapter, review publishing
├── reports/        renderers: terminal, markdown, JSON
├── storage/        SQLite review history
├── api/            optional FastAPI dashboard
└── utils/          redaction, injection defence, paths, subprocess, text
```

Dependencies point *inward*: `models` and `utils` depend on nothing in the
project; `core` orchestrates; `cli`, `api`, `github` and `reports` are edges.

## The pipeline

`patchcourt/core/pipeline.py::ReviewPipeline.run()` drives twelve steps. The
important structural detail is that each step has a typed input and output, so
the pipeline reads like the table in the README rather than a nest of
callbacks.

### 1–2. Target resolution and commit metadata

`git/targets.py` turns CLI flags into a `ReviewTarget`:

| Source | Target kind |
| --- | --- |
| `--commit REF` | `COMMIT` (diffed against its first parent) |
| `--base/--head` | `RANGE` |
| `--diff FILE` | `DIFF_FILE` |
| `--staged` | `STAGED` |
| default | `WORKTREE` |

Revisions are validated before use: they must match an allowlisted ref pattern,
which closes the `--upload-pack=…` style injection hole. All git calls go
through `utils/subproc.py`, which uses argv arrays, a scrubbed environment, a
timeout and a size cap.

`WORKTREE` deliberately includes **untracked files** (`git ls-files --others`)
as synthetic additions. A brand-new module is exactly what a reviewer must see,
and `git diff` alone would hide it.

### 3–4. Diff parsing

`diff/parser.py` parses unified diffs into `Hunk` objects and walks them with an
explicit state machine (`Hunk._walk()`), producing the exact `(new_line)` of every
added line and `(old_line)` of every removed line. Getting this right matters:
everything downstream anchors findings to these numbers, and an off-by-one here
would make evidence validation lie.

The parser handles `--- a/path` / `+++ b/path`, renames, `new file mode`,
deletions, `\ No newline at end of file`, and both `git diff` and plain
`diff -u` output.

### 5–6. Languages and review context

`analyzers/languages.py` assigns a language per file and detects security-
sensitive areas (auth, crypto, payments, credential handling, deserialisation).
The context (`core/context.py`) applies the configured budgets — max files, max
diff lines, max file bytes — and exposes helper queries used by every analyzer:
`iter_added()`, `iter_removed()`, `source_files`, `test_files`,
`definitions_removed()`.

Crucially, the context exposes the diff plus *file contents evaluated at the
working tree or commit*. Analyzers never read arbitrary paths themselves, which
keeps the sandbox boundary in one place.

### 7. Deterministic analyzers

Each analyzer subclasses `Analyzer` and implements `analyze(context)`. They are
registered in `analyzers/registry.py` and run in a fixed order:

| Analyzer | Responsibility |
| --- | --- |
| `languages` | language detection, security-area escalation |
| `static` | risky constructs: `eval`, `pickle`, `shell=True`, `os.system`, TLS off, `verify=False` |
| `secrets` | credential patterns + entropy heuristics, placeholder suppression |
| `bugs` | logic patterns: self-comparison, mutable defaults, bare `except`, `==` with `None`, error-handling removal, syntax errors |
| `dependencies` | new/changed deps, VCS installs, typosquats, manifest drift |
| `tests_analyzer` | coverage assessment, missing tests, weak/skipped assertions |
| `duplicates` | merges overlapping findings from multiple reviewers |

External tools (Ruff, Bandit, Semgrep) are probed once at startup via
`shutil.which` and skipped cleanly when absent. Their output is normalised into
`Finding` objects with `EvidenceKind.TOOL_OUTPUT` evidence pointing at real
locations.

### 8. Reviewers

`agents/base.py` defines the contract:

```python
class Agent(ABC):
    role: AgentRole
    files_findings: bool = True

    def review(self, context: AgentContext) -> AgentOpinion: ...
    def investigate(self, context: AgentContext) -> AgentOpinion: ...
```

`review()` is a template method: it times `investigate()`, converts any
exception into an opinion with `errors` populated, and stamps every produced
finding with the agent's own reviewer identity. **An agent crash degrades that
agent, not the run.**

Each agent gets an isolated prompt (`agents/prompts.py`). There is no shared
conversation state, by design: a Prosecutor's hypothesis must not seed the
Defender's reasoning.

### 9. Cross-examination

`core/cross_examination.py` pairs each allegation with the Defender's verdict on
it (`upheld` / `refuted` / `disputed`). Refutations that cite concrete evidence
in the surrounding code convert the finding to `REFUTED` with a
`"Validation: …"` counterargument — the finding is kept and reported, never
silently dropped, so reviewers can audit the Defender's reasoning.

### 10. Evidence validation

`core/validation.py::validate_findings()` is the integrity gate. For each
finding it checks:

- the file is actually in the changeset;
- the cited line range exists in the changed file;
- the evidence detail matches what is at that location (for
  `DIFF_LINE` / `PATTERN_MATCH` evidence);
- the evidence kind is strong enough for the claimed status.

`Finding` enforces the strongest rule at the model level: constructing a finding
with `verification_status=VERIFIED` whose only evidence is `MODEL_REASONING`
raises a Pydantic `ValidationError`. That is not a lint rule — it is impossible
to express the bad state.

### 11. Judge

`agents/judge/agent.py` never files findings. It applies the verdict policy in a
fixed order:

1. confirmed `CRITICAL` → `REJECTED`
2. confirmed `HIGH` (unless relaxed) → `CHANGES_REQUESTED`
3. too many unresolved claims → `INCONCLUSIVE`
4. confirmed non-blocking findings → `APPROVED_WITH_WARNINGS`
5. otherwise `APPROVED`

Every decision records a `rule_trace` list of human-readable strings naming the
rules that fired and the findings that triggered them.

### 12. Reporting

`reports/` renders the same `ReviewReport` model three ways. Redaction runs on
every text field on the way out, so a secret that slipped past detection still
cannot appear in a report. Reports are persisted to SQLite with restrictive file
permissions.

## The AI layer

`ai/` is deliberately isolated: nothing in `core` imports a provider directly.

```
AIRequest  →  provider adapter  →  AIClient (retries, caps, JSON repair)
                                        ↓
                                  AiReviewer (per role)  →  UNVERIFIED findings
                                        ↓
                                  evidence validation (as any other finding)
```

Design decisions worth knowing:

- **Fail open to deterministic.** Provider failure produces a warning and
  `ai_notes`, never a failed review.
- **Retries are bounded** and jittered; only retryable statuses (429/5xx/timeouts)
  are retried.
- **Malformed JSON** is retried, then discarded. The client never attempts a
  best-effort regex extraction of a finding from prose.
- **`AISettings.__repr__` hides the API key**; the key is read from an env var at
  call time, never stored on the settings object in cleartext logs.
- **Context is sanitised** by `utils/injection.py` before it leaves the process:
  instruction-like patterns are removed and the payload is fenced with explicit
  data-boundary markers.

## Security boundaries

| Boundary | Enforcement |
| --- | --- |
| git invocation | `utils/subproc.py`: argv only, `shell=False`, env scrub, timeout, output cap |
| revision strings | allowlist regex before any git call |
| filesystem | `utils/paths.py`: resolve against repo root, reject escapes and symlink tricks |
| repository content → model | `utils/injection.py` sanitiser + fencing |
| secrets → anywhere | `utils/redaction.py` masks at detection and again at render |
| GitHub writes | explicit flags + confirmation + `COMMENT`-only reviews |
| resource use | config limits applied in `core/context.py` |

## Testing strategy

Tests are organised by layer and run without network or API keys:

| File | Focus |
| --- | --- |
| `test_diff_parser.py` | hunk maths, renames, no-newline, plain `diff -u` |
| `test_models.py` | invariants: evidence strength, truncation, serialisation |
| `test_git.py` | repository introspection, unsafe revision rejection |
| `test_analyzers.py` | each detector fires *and* stays quiet on clean code |
| `test_validation.py` | the evidence gate, hallucination rejection |
| `test_duplicates.py` | merge semantics, distant findings never merge |
| `test_verdict.py` | verdict policy matrix, rule traces |
| `test_ai_providers.py` | retries, malformed JSON, redaction, timeouts (mocked transport) |
| `test_github.py` | publish safety, inline positioning, token scrubbing |
| `test_pipeline.py` | end-to-end on synthetic repositories |
| `test_agents.py` | mandates, isolation, Defender constraints |
| `test_cli.py` | exit codes, formats, history, config safety |
| `test_api.py` | dashboard endpoints, history aggregation |
| `test_security_boundaries.py` | injection, redaction, path escape, subprocess |

The pipeline tests build real git repositories in `tmp_path`, so diff parsing is
exercised against genuine `git diff` output rather than hand-written fixtures.
