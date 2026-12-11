# Verdicts, severities and confidence

This page explains the judgement layer — how a pile of findings becomes one
verdict, and how to tune it.

## The five verdicts

| Verdict | Emitted when | Exit |
| --- | --- | --- |
| `APPROVED` | Nothing blocking, nothing warning-worthy survived. | 0 |
| `APPROVED_WITH_WARNINGS` | Confirmed findings exist but none meet the blocking bar under current policy. | 0 |
| `CHANGES_REQUESTED` | At least one confirmed `HIGH` (or a category configured as blocking). | 1 |
| `REJECTED` | At least one confirmed `CRITICAL`. | 1 |
| `INCONCLUSIVE` | Too many findings remain unresolved to make a safe call. | 3 |

The Judge evaluates these in order and stops at the first match. Every decision
carries a `rule_trace` naming the rules that fired and the finding ids that
triggered them, so a verdict is always auditable after the fact.

Example trace:

```
docket: 10 active finding(s) — CRITICAL=0, HIGH=4, MEDIUM=3, LOW=2, INFO=1
CHANGES rule: confirmed HIGH findings shell-true-001, os-system-001, sec-secret-001, sec-001
```

## Severity is not confidence

These are independent axes and conflating them is the most common source of bad
review tooling.

- **Severity** answers *"how bad is it if this is real?"*
- **Confidence** answers *"how sure am I that it is real?"*

A regex that usually indicates SQL injection but sometimes matches a safe query
is `severity=HIGH, confidence=0.5`. Marking it `LOW` loses the real risk;
marking it 0.95 floods the user with false positives.

Findings at low confidence do not silently disappear — they appear in the report
and, if unverified, are governed by the unverified rules below.

## The unverified rule

By default:

- **Unverified claims never block approval.** A model that *asserts* a bug
  without evidence that survives validation is advisory only.
- `warn_on_unverified_high = true` means an unverified `HIGH` claim downgrades a
  clean `APPROVED` to `APPROVED_WITH_WARNINGS`, so a human sees it.
- Setting `block_on_unverified = true` makes unverified claims blocking. Only do
  this with a provider you trust and an evidence gate you have tuned.

This asymmetry is deliberate: a review tool that can block a merge on an
unverified model claim is worse than no tool, because teams route around it.

## The inconclusive rule

`INCONCLUSIVE` exists so the Judge never has to choose between lying and
crashing. It fires when the ratio of unresolved findings is high enough that an
approval would be a guess:

```toml
inconclusive_when_unresolved_ratio = 0.6   # 60%+ of the docket unresolved
inconclusive_min_findings = 3              # ...and at least this many findings
inconclusive_unverified_severity = "HIGH"  # only claims this severe count
```

An `INCONCLUSIVE` decision caps reported confidence at 0.4, because the tool is
explicitly saying it does not know.

## Tuning policy per repository

A payments service and a docs site should not share a threshold. Start strict
and relax deliberately:

```toml
# .patchcourt.toml
[patchcourt.verdict]
reject_on_confirmed_critical      = true
request_changes_on_confirmed_high = true
request_changes_on_confirmed_medium = false
warn_on_confirmed_low             = true
block_on_unverified               = false
```

```bash
# One-off override at the command line
patchcourt review . --fail-on CRITICAL
```

`--fail-on` is a *CI* threshold, distinct from the verdict. A run can be
`APPROVED_WITH_WARNINGS` (exit 0 by verdict) while `--fail-on MEDIUM` still
fails the job, because a confirmed `MEDIUM` met your bar. That separation is
intentional: the verdict describes the change, the exit code describes your
policy.

## Refuted findings

When the Defender or the evidence validator refutes a finding, it is not
deleted. It moves to `refuted_findings` with the counter-evidence attached and
its status set to `REFUTED`. This matters for two reasons:

1. You can audit the Defender. If it is dismissing real bugs, you will see it.
2. Metrics stay honest — "we suppressed 40 findings" is different from "there
   were 40 findings and 0 were refuted".

## Choosing categories to ignore

```toml
[patchcourt]
ignore_categories = ["test_gap"]
```

Use this sparingly. Ignoring a category removes those findings from the docket
entirely, including the `rule_trace` explanation for why the verdict moved.
