# ADR-0013: Source-Bound Assessments

- **Status:** Accepted
- **Date:** 2026-12-18

## Context

A revision identifier alone is not proof of the source that was assessed. Even after Git/worktree capture exists, an assessment could still reference an opaque logical revision, or its normalized-input digest could omit the source identity. That would allow a report to appear reproducible while leaving its source inputs ambiguous.

## Decision

The CLI assessment path requires an integrity-checked revision_sources record. It refuses to assess the initial opaque revision from aseqs init or a revision created by aseqs revision add.

For each source-bound assessment:

- use the aseqs-assessment-input/v2 digest contract;
- include the exact source payload digest alongside project, revision, policy, and normalized evidence;
- append an assessment_revision_sources row in the same SQLite transaction as the assessment and evidence links;
- enforce that the binding's project/revision match the assessment and that its digest matches the corresponding revision_sources row;
- revalidate the source payload digest and assessment-source association when loading a report.

Migration 7 introduces the append-only relation and insert-validation trigger. Migration 8 adds a required-binding marker to each assessment row, so a missing source-link record cannot be mistaken for a legacy unbound assessment during report loading.

The lower-level legacy assess_and_store API and previously persisted unbound assessments remain available for compatibility and are verified using the v1 input digest. New CLI assessments use assess_and_store_bound; no new unbound assessments are created through the CLI.

## Consequences

### Positive

- A CLI assessment is tied to an immutable source identity, not just an opaque revision label.
- Changing source content requires a new revision and produces a different v2 input digest.
- The report exposes source_digest, and report loading rechecks its binding.
- Source identity and assessment persistence are coordinated within SQLite transactions.

### Trade-offs

- Existing projects must run aseqs revision capture before CLI assessment.
- A source digest does not include toolchain, dependency resolution, runtime environment, or all ignored build inputs; those require separate provenance.
- Legacy library-level assessments can still be unbound. They remain distinguishable through a null source_digest and the v1 input digest contract.

## Rejected alternatives

### Silently accept opaque revisions

Rejected because an assessment with no verifiable source identity overstates what was assessed.

### Add source digest only to report JSON

Rejected because a serialized field without an append-only database relation and load-time verification is not a durable binding.

### Change the meaning of all legacy assessments

Rejected because old records cannot retroactively acquire a trustworthy source identity. They remain explicitly unbound under v1.
