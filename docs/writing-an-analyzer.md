# Writing an analyzer

Analyzers are the deterministic heart of PatchCourt. If you can express a check
as a rule over the diff, it belongs here — not in a prompt.

## The contract

```python
# patchcourt/analyzers/base.py
class Analyzer(ABC):
    name: str
    description: str

    @abstractmethod
    def analyze(self, context: ReviewContext) -> AnalyzerResult: ...
```

`AnalyzerResult` carries `findings` and optional `notes`. Analyzers must be:

- **pure with respect to the repository** — read through `context`, never by
  opening arbitrary paths;
- **diff-scoped** — report only issues on changed lines, or explain in the
  description why an unchanged line is implicated;
- **fast** — the whole suite runs on every commit, in CI;
- **deterministic** — same input, same output, no clock or network.

## A minimal analyzer

```python
from patchcourt.analyzers.base import Analyzer, AnalyzerResult
from patchcourt.analyzers.findings_factory import make_finding
from patchcourt.models.finding import Category, EvidenceKind, FindingStatus, Severity


class DebugPrinterAnalyzer(Analyzer):
    name = "debug-prints"
    description = "Detects leftover debugging output committed to source files."

    def analyze(self, context):
        findings = []
        for change, line_no, text in context.iter_added(source_only=True):
            if "print(" not in text or change.path.endswith("_test.py"):
                continue
            findings.append(
                make_finding(
                    rule_id="dbg-print",
                    title="Debug print statement left in source",
                    category=Category.OTHER,
                    severity=Severity.LOW,
                    confidence=0.7,
                    description="A print statement was added to non-test source.",
                    recommendation="Use the project logger, or remove the statement.",
                    file_path=change.path,
                    line_start=line_no,
                    evidence=[EvidenceKind.DIFF_LINE.evidence(change.path, line_no, text, "added print call")],
                    status=FindingStatus.DISPUTED,  # becomes VERIFIED after validation
                )
            )
        return AnalyzerResult(findings=findings)
```

Register it:

```python
# patchcourt/analyzers/registry.py
ANALYZER_CLASSES = [
    ...,
    DebugPrinterAnalyzer,
]
```

## Rules that will get a PR rejected

1. **Never invent a location.** `file_path` and `line_start` must come from
   `iter_added()` / `iter_removed()`. A finding pointing at a line that isn't in
   the diff will be refuted by validation and will not block — and you have made
   the tool noisier for nothing.
2. **Never include a secret value.** Reference secrets by kind and location.
   `utils/redaction.py` is a second line of defence, not your first.
3. **Don't duplicate an existing rule.** Run `patchcourt analyzers` and check.
4. **Don't flag unchanged code** without saying so explicitly in the
   description.
5. **Don't crash on weird input.** Guard parsing; the pipeline isolates
   exceptions per analyzer, but a silently skipped analyzer is a blind spot.

## Choosing severity and confidence

| Severity | Use when |
| --- | --- |
| `CRITICAL` | Exploitable now: live credential in the diff, remote code execution, auth bypass. |
| `HIGH` | Exploitable with realistic preconditions, or certain data loss. |
| `MEDIUM` | Conditional correctness bug; strong smell needing investigation. |
| `LOW` | Style-adjacent, dead code, minor risk. |
| `INFO` | Observation with no action implied. |

Confidence is a separate axis: how sure you are that *this specific location*
has the problem. A pattern that usually means a bug but might be a legitimate
use is `confidence≈0.5`, not `severity=LOW`. The Judge uses confidence when
deciding whether a claim is strong enough to warn about.

## Evidence kinds

| Kind | Meaning | Can reach `VERIFIED`? |
| --- | --- | --- |
| `DIFF_LINE` | Exact line from the diff | yes |
| `PATTERN_MATCH` | Regex/tool match at a location | yes |
| `TOOL_OUTPUT` | Ruff/Bandit/Semgrep message | yes |
| `FILE_CONTENT` | Line read from the file itself | yes |
| `STRUCTURAL` | Derived from the change shape (e.g. "no test file") | yes |
| `MODEL_REASONING` | A model's claim | **no** — always `UNVERIFIED` |

The last row is enforced by a Pydantic validator: constructing a `VERIFIED`
finding backed only by `MODEL_REASONING` raises. Do not try to work around it.

## Tests to write

For every analyzer add both directions:

```python
def test_debug_print_is_flagged(changeset_from):
    context = build_context(changeset_from({...}), ...)
    result = DebugPrinterAnalyzer().analyze(context)
    assert any(f.rule_id == "dbg-print" for f in result.findings)


def test_logger_call_is_not_flagged(changeset_from):
    context = build_context(changeset_from({...}), ...)
    result = DebugPrinterAnalyzer().analyze(context)
    assert not result.findings
```

The second test matters more than the first. False positives destroy trust in a
review tool faster than missed bugs do.

Run just your analyzer's tests:

```bash
pytest tests/test_analyzers.py -q
```
