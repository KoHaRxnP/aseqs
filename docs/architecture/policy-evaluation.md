# Deterministic Policy Evaluation

## 1. Purpose

The policy evaluator converts normalized project facts and validated evidence into reproducible gate decisions. It is a pure domain function. It does not execute tools, call external services, inspect the live workspace, or use model inference.

Conceptual signature:

```text
evaluate(policy, assessment_context, obligations, evidence, findings) -> assessment_decisions
```

All inputs are immutable values. The assessment timestamp is an explicit input so freshness rules do not read the system clock.

## 2. Evaluation stages

1. Validate policy schema and semantic invariants.
2. Validate that the policy applies to the project and selected gate set.
3. Resolve each gate's required obligation IDs.
4. Select evidence linked to each obligation.
5. Reject evidence with invalid schema, invalid provenance, or incompatible project/revision scope.
6. Apply freshness and independence constraints.
7. Classify each obligation as satisfied, failed, blocked, inconclusive, or explicitly exempted.
8. Aggregate obligation states into gate states using the fixed precedence below.
9. Emit stable reason codes and exact references to the inputs that determined the result.
10. Compute an input digest over the canonical normalized evaluation input.

## 3. Evidence eligibility

Evidence is eligible for a gate only when all of the following hold:

- The record passed schema and domain validation.
- Its project ID matches the assessment project.
- Its revision matches the assessment revision, unless policy explicitly allows an unknown revision for that obligation.
- It is linked to the obligation being evaluated.
- Its activity type is permitted by the policy.
- It meets the configured freshness rule.
- Its independence profile satisfies the configured minimum, if any.
- Its artifact references and provenance are internally consistent.

Evidence that fails eligibility is not silently discarded. The assessment records a finding or reason code explaining why it did not count.

## 4. Obligation classification

For each required obligation:

- **failed:** at least one eligible evidence record reports `fail`.
- **satisfied:** at least one eligible evidence record reports `pass`, and no eligible evidence record reports `fail`.
- **inconclusive:** eligible evidence exists, but all usable outcomes are inconclusive.
- **blocked:** no eligible evidence exists, or the only evidence is not-run, error, stale, invalid, or revision-mismatched.
- **exempted:** policy explicitly permits not-applicable and a documented rationale is present.

A fail is not canceled by a later pass automatically. A newer run may supersede an earlier record only through an explicit supersession relationship and policy rule. The evaluator must never infer supersession from timestamps alone.

## 5. Gate aggregation precedence

When a gate has multiple required obligations, the summary state uses this conservative precedence:

1. `fail` — at least one required obligation is failed.
2. `blocked` — no obligation failed, but at least one is blocked.
3. `inconclusive` — no obligation failed or blocked, but at least one is inconclusive.
4. `pass` — every required obligation is satisfied or validly exempted.

The gate result retains the complete per-obligation classification. The summary state must not hide simultaneous blockers or uncertainty.

## 6. Stable reason codes

Initial reason-code families:

- `POLICY_INVALID`
- `OBLIGATION_UNKNOWN`
- `EVIDENCE_MISSING`
- `EVIDENCE_SCHEMA_INVALID`
- `EVIDENCE_PROJECT_MISMATCH`
- `EVIDENCE_REVISION_MISMATCH`
- `EVIDENCE_REVISION_UNKNOWN`
- `EVIDENCE_STALE`
- `EVIDENCE_NOT_RUN`
- `EVIDENCE_EXECUTION_ERROR`
- `EVIDENCE_INCONCLUSIVE`
- `EVIDENCE_FAILED`
- `EVIDENCE_INDEPENDENCE_INSUFFICIENT`
- `EVIDENCE_SCOPE_INSUFFICIENT`
- `EVIDENCE_SUPERSESSION_INVALID`
- `OBLIGATION_SATISFIED`
- `OBLIGATION_EXEMPTED`

Reason codes are API surface. Their meanings must not be silently repurposed. Additive codes are compatible; semantic changes require a documented compatibility decision.

## 7. Determinism contract

For identical canonical policy, assessment context, obligations, evidence, findings, and evaluator version:
- gate states are identical;
- reason codes are identical and emitted in a documented stable order;
- referenced IDs are identical and sorted deterministically;
- the input digest is identical.

The evaluator must not include volatile display text, current wall-clock time, random IDs, or unordered iteration artifacts in the digest.

## 8. Important limitations

A deterministic evaluator can consistently apply a flawed policy. Determinism is not policy correctness. Policy review, adversarial test cases, mutation testing, and explicit policy ownership remain necessary.
