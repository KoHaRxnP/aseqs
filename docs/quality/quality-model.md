# Quality Model and Gate Semantics

## 1. Quality is a set of claims with evidence

ASEQS evaluates explicit obligations. It does not infer that a project is high quality from a single aggregate score, a successful build, or the absence of reported failures.

Quality dimensions may include:
- functional correctness;
- specification completeness and consistency;
- architecture conformance;
- reliability and resilience;
- security and privacy;
- compatibility;
- performance;
- maintainability;
- operational readiness;
- provenance and supply-chain integrity.

Projects select applicable dimensions and define policies appropriate to their risk.

## 2. Evidence outcome semantics

| Outcome | Meaning | Default gate interpretation |
| --- | --- | --- |
| pass | The declared check completed and its acceptance condition held within stated scope. | Satisfies only the obligation and scope it covers. |
| fail | The declared check completed and its acceptance condition did not hold. | Blocking when the obligation is required. |
| inconclusive | The check ran but could not establish pass or fail. | Does not satisfy a required obligation. |
| not_run | The check was not executed. | Does not satisfy a required obligation. |
| not_applicable | The check is explicitly irrelevant under a documented rationale. | Accepted only if policy permits and rationale is valid. |
| error | The check could not complete due to an execution or adapter error. | Does not satisfy a required obligation. |

A pass is scoped. For example, a unit test pass does not establish security, integration correctness, or the absence of defects outside the tested cases.

## 3. Gate outcomes

- **pass:** all required conditions are satisfied by valid, sufficiently fresh evidence.
- **fail:** evidence demonstrates a policy violation or required check failure.
- **blocked:** evaluation cannot proceed because required inputs, evidence, or approvals are missing or invalid.
- **inconclusive:** available evidence is insufficient or contradictory without a decisive policy outcome.

Policies must define precedence when multiple conditions coexist. The evaluator must preserve all relevant findings even when one outcome determines the summary state.

## 4. Initial gate catalogue

The catalogue is extensible. Not every project must enable every gate.

1. **Specification Gate** — requirement quality, conflicts, traceability, and acceptance criteria.
2. **Design Gate** — solution fitness, key alternatives, risks, and requirement alignment.
3. **Architecture Gate** — boundary rules, dependency direction, and architectural constraints.
4. **Implementation Gate** — implementation obligations and change traceability.
5. **Testing Gate** — required test classes, coverage obligations, and test adequacy evidence.
6. **Security Gate** — security analysis, dependency/supply-chain checks, and threat-specific obligations.
7. **Review Gate** — independent review requirements and unresolved findings.
8. **Integration Gate** — cross-component and external contract behavior.
9. **Release Gate** — release metadata, compatibility, provenance, and required approvals.

## 5. Anti-gaming requirements

- A check cannot satisfy an obligation merely because its name resembles the obligation.
- Evidence must identify its target revision and scope.
- Policy evaluation is deterministic and isolated from model inference.
- Test count and line coverage are not treated as correctness proof.
- Self-review is labeled as such and cannot satisfy an independence requirement unless policy explicitly allows it.
- Suppressed findings retain provenance and rationale.
- Gate policy changes are versioned and auditable.
- Reports show missing evidence and limitations prominently.

## 6. Assurance language

Reports should use calibrated wording:
- "verified by check X within scope Y" rather than "correct";
- "no findings were reported by tool X" rather than "secure";
- "requirements have traceability links" rather than "requirements are complete";
- "tests passed" rather than "the implementation is bug-free".

ASEQS provides evidence-backed assurance, not absolute guarantees.
