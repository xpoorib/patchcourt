# Precision: why the tool stays quiet on good code

PatchCourt is measured on two numbers, and the second one matters more:

1. **Recall** — does it find the defect?
2. **Precision** — does it stay silent when there is no defect?

A review tool that reports forty findings on every patch gets muted within a
week. This page records the precision rules the analyzers follow, and the
regressions that are locked down in [`tests/test_precision.py`](../tests/test_precision.py).

## The self-review test

The most useful precision test is running PatchCourt on PatchCourt. The first
dogfood run over 20 000 added lines produced **240 findings**, 13 of them HIGH.
All but four were false positives, and every class traced back to a single
mistake: **treating text as code because it lived in a file**.

The run is now reproducible:

```bash
patchcourt review . --staged --no-ai
```

## The rules that came out of it

### 1. Prose is not code

`FileChange.is_prose` covers Markdown, reStructuredText, AsciiDoc and plain text.
Documentation *quotes* dangerous code — `eval(user_input)`, `verify=False`, bare
`except: pass` — to warn about it. Line-oriented rules skip these files entirely.

```
docs/security-model.md:104  TLS certificate verification disabled   ✗  before
docs/security-model.md:104  (nothing)                                ✓  after
```

### 2. A pattern definition is not a usage of the pattern

The detector tables contain the exact strings they hunt for. `static.py` defines
`r"verify\s*=\s*False"`; that is a *rule*, not a call site. Files implementing
detection (`patchcourt/analyzers/*`, `utils/redaction`) are exempt from the
line scanners via `FileChange.defines_detection_patterns`.

### 3. Test fixtures are supposed to contain the bad pattern

A test asserting "`verify=False` is detected" must contain `verify=False`.
Static and configuration-risk rules skip test files.

### 4. Comments cannot execute

`# that asserts \`verify=False\` is detected` matched the authentication-bypass
rule because the regex fired mid-comment. Rules that detect *assignments* now
skip comment lines.

### 5. A multi-line expression is a complete statement

```python
return ReviewReport(  # ← "return" plus an open paren
    id=report_id,
    findings=findings,
)
```

The unreachable-code check used to read the line after `return` and report the
next argument as dead code. `_is_continuation()` tracks brackets, string state
and line continuations, so only a *complete* statement terminates a block. This
one rule accounted for 84 of the 240 findings.

### 6. A guard applied immediately is not a missing guard

```python
existing = unique.get(key)
if existing is None:  # ← the guard is right here
    unique[key] = finding
```

`_guarded_afterward()` inspects the next four lines for `is None`, `not x`,
truthiness or `== null` before flagging an unguarded lookup. 59 findings → 27,
and the remainder are genuinely unguarded call sites.

### 7. Fail-open means *granting access*, not *skipping an item*

The fail-open rule originally matched any `except` handler that returned `True`
or `pass` — including:

- `except ValueError: continue` in a JSON parsing loop,
- `except Exception: dropped += 1` when rejecting an invalid model finding,
- `except GitError: return str(self.root)` when git cannot report a toplevel,
- `except httpx.HTTPError: return False, "unreachable"` in a health probe.

The rule now anchors on the **first statement of the handler** (`_PERMISSIVE_BODY`),
requires the handler to guard a security decision (`_AUTH_GUARD`), and excludes
`continue` entirely. Positive and negative cases are pinned in
`TestFailOpenPrecision`.

### 8. "Add a test" only applies to testable code

`test-missing` fired on `.github/workflows/ci.yml`, `pyproject.toml` and
`examples/config/.patchcourt.toml`. `FileChange.is_code` now requires a language
with testable units, so CI definitions, manifests and data files never demand a
unit test.

## Measuring it

Both directions are asserted, for every rule that had a precision bug:

```bash
pytest tests/test_precision.py -q     # 31 cases
pytest tests/test_analyzers.py -q     # positive detections
```

The precision suite is deliberately written from real false positives found in
dogfooding, not invented examples. When you add a rule, add its near-miss cases
next to it.
