# Examples

Runnable material that demonstrates PatchCourt's behaviour. Everything here
works offline in deterministic mode — no API key, no network.

## `defect-laden.patch`

A single-file patch that adds a deliberately vulnerable module with eight real
defects (hardcoded credential, shell injection, SQL injection, swallowed
exception, fail-open error handling, self-comparison, `== None`, unvalidated
path). It is a **patch file**, so it works without a git repository:

```bash
patchcourt review --diff examples/defect-laden.patch --no-ai
```

Expected result: `CHANGES_REQUESTED`, 10 findings, exit code 4 under the default
`--fail-on HIGH`. The rendered output is committed at
[`../docs/example-report.md`](../docs/example-report.md).

## `quickstart.sh`

A guided end-to-end tour. It creates a throwaway repository in a temp directory,
commits a clean file and then a defective one, reviews both, prints the JSON
report and finishes by reviewing a bare patch file:

```bash
./examples/quickstart.sh
```

The script prefers an installed `patchcourt`; on a fresh checkout it falls back
to the project virtualenv or `python -m patchcourt` with `PYTHONPATH` set.

## `config/.patchcourt.toml`

A fully commented configuration file produced by:

```bash
patchcourt config --init --path examples/config
```

Copy it to the root of your repository and edit. It contains **no secrets** —
only the *names* of environment variables that may hold them.

## Configuration patterns

### Strict gate for a security-sensitive service

```toml
[patchcourt.verdict]
reject_on_confirmed_critical      = true
request_changes_on_confirmed_high = true
request_changes_on_confirmed_medium = true
block_on_unverified               = false
warn_on_unverified_high           = true
```

### Relaxed gate for documentation or tooling repos

```toml
[patchcourt.verdict]
reject_on_confirmed_critical      = true
request_changes_on_confirmed_high = true
warn_on_confirmed_low             = false

[patchcourt]
ignore_categories = ["test_gap"]
```

### Local model, no cloud dependency

```toml
[patchcourt.ai]
enabled          = true
provider         = "ollama"
model            = "qwen2.5-coder:7b"
timeout_seconds  = 90
max_retries      = 1
```

> AI findings arrive as `UNVERIFIED` and cannot block a merge unless
> `block_on_unverified` is enabled. See
> [`../docs/verdicts.md`](../docs/verdicts.md).
