# Core Domain Model

This document defines the conceptual model. It is a design contract for the first implementation, not a claim that runtime types already exist.

## 1. Identity

All persisted domain entities have stable identifiers independent of display names and storage locations. Identifiers are never reused after deletion or archival.

Core identities:
- `ProjectId`
- `RequirementId`
- `ConstraintId`
- `DecisionId`
- `VerificationActivityId`
- `EvidenceId`
- `FindingId`
- `AssessmentId`
- `GateId`
- `PolicyId`

## 2. Project and revision

A Project identifies a software system under assessment. A Revision identifies the exact subject being assessed.

A revision should capture:
- repository/workspace identity;
- immutable VCS commit when available;
- dirty/uncommitted state;
- optional content digest for a workspace snapshot;
- relevant submodule or dependency lock state.

A branch name alone is not an immutable revision identity.

## 3. Requirements, constraints, and assumptions

A Requirement describes a desired capability or observable behavior. A Constraint limits the acceptable solution space. An Assumption is a proposition temporarily treated as true but requiring validation or explicit acceptance.

These concepts must not be collapsed into a generic prose field because they have different verification and risk semantics.

A requirement includes:
- stable ID;
- concise title and statement;
- rationale and provenance;
- priority;
- lifecycle status;
- acceptance criteria;
- links to related requirements and constraints;
- verification strategy or explicit verification gap.

## 4. Verification activity

A VerificationActivity describes an intended check: its purpose, target, method, required inputs, expected evidence type, and execution configuration.

The activity is separate from Evidence because one activity may be executed repeatedly, may fail to start, or may produce multiple artifacts.

## 5. Evidence

Evidence is a record of an observation or externally checked result. Minimum conceptual fields:

- stable evidence ID;
- activity ID and activity version;
- subject project and revision;
- outcome;
- producer identity and producer version;
- execution timestamp and environment;
- provenance chain;
- scope and explicit limitations;
- artifact references and content digests;
- links to obligations and findings;
- schema version.

Evidence outcomes: `pass`, `fail`, `inconclusive`, `not_run`, `not_applicable`, `error`.

Evidence is append-only in the logical model. A correction creates a new record with `supersedes` and a non-empty `supersession_reason`; the prior record remains immutable. A superseding record must preserve project, revision, activity, and obligation scope. A predecessor may have at most one direct successor; supersession cycles and dangling predecessor references are invalid.

## 6. Independence characteristics

Independence is represented as a profile, not a boolean. Relevant dimensions include:
- who authored the check;
- who selected the test oracle;
- whether the check was derived from the implementation or from an external contract;
- whether execution used a separate toolchain or environment;
- whether the evaluator is mechanically checkable;
- whether the producer can modify the policy or evidence store.

A policy may define acceptable profiles for a particular gate. ASEQS must not label evidence "independent" solely because a different agent produced it.

## 7. Findings

A Finding is a specific unresolved issue, violation, risk, or verification gap. It includes severity, status, affected obligations, evidence references, rationale, and remediation guidance.

Findings are not interchangeable with raw tool diagnostics. An adapter may emit diagnostics; normalization and triage produce domain findings while retaining links to original output.

## 8. Assessment and gate decision

An Assessment binds:
- project and exact revision;
- policy and schema versions;
- applicable obligations;
- evidence set;
- findings;
- gate decisions;
- evaluator version;
- timestamp and reproducibility metadata.

A GateDecision includes:
- gate ID;
- state: `pass`, `fail`, `blocked`, or `inconclusive`;
- deterministic rationale codes and explanation data;
- evidence and finding references;
- policy version;
- evaluation input digest.

## 9. Authority decision

An AuthorityDecision answers whether a requested action is allowed. It references the relevant assessment and action, then evaluates actor identity, configured permissions, risk level, and approval requirements.

A quality gate passing is necessary for some actions but is not sufficient authorization by itself.

## 10. Invariants

1. Every evidence record identifies the revision it concerns, or explicitly declares revision scope unknown.
2. Evidence for a different immutable revision cannot silently satisfy a current-revision obligation.
3. Missing evidence is not passing evidence.
4. Every gate decision identifies the exact policy version and input digest.
5. Every assessment can explain its gate outcomes from persisted inputs.
6. Corrections preserve prior evidence and record supersession. Only a validated, scope-preserving superseding record is active for evaluation; the predecessor remains visible as superseded history and is not silently deleted.
7. A producer cannot gain authority merely by submitting evidence.
8. Unknown, inconclusive, and not-run remain distinct states.
9. A report cannot claim stronger assurance than its evidence supports.
