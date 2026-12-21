# Architecture Overview

## 1. Architectural direction

ASEQS is organized as a local-first quality platform with a deterministic domain core and replaceable integration edges. The initial architecture is a modular monolith, not a distributed microservice system. This keeps the first implementation inspectable and easy to test while preserving boundaries that can later support separate processes.

The architecture separates **facts**, **evidence**, **policy**, and **authority**:

- Facts describe project state and declared obligations.
- Evidence records what verification activities observed.
- Policy interprets facts and evidence into gate decisions.
- Authority policy determines which actions may follow those decisions.

A gate decision is not itself permission to merge or deploy. Authorization is a separate decision.

## 2. Logical components

### Project Registry
Owns project identity, source revision identity, workspace metadata, and assessment lifecycle.

### Specification Registry
Owns requirements, constraints, assumptions, acceptance criteria, and traceability links. Semantic analysis is an optional advisory capability; normalized requirement records remain explicit and inspectable.

### Decision and Architecture Registry
Stores architecture decision records, component boundaries, dependency rules, and links between decisions and affected requirements.

### Verification Coordinator
Defines verification activities, invokes adapters, handles timeouts and failures, and normalizes outcomes. It does not reinterpret a tool's raw output beyond the adapter's declared contract.

### Evidence Store
Persists immutable or append-only evidence records, artifact references, digests, provenance, and scope limitations. Corrections should supersede records rather than erase history.

### Policy Evaluator
A deterministic component that evaluates normalized records against a versioned policy. It must not call an LLM or the network during evaluation.

### Quality Gate Engine
Coordinates gate evaluation, records the exact policy inputs, and produces an explainable decision.

### Reporting
Produces human-readable and machine-readable assessments from stored decisions and evidence. Reports must not invent claims absent from the underlying records.

### Adapter Runtime
Hosts integrations with test runners, static analyzers, build systems, security scanners, CI providers, and coding agents. Adapter execution is an explicit trust boundary.

### Authority Controller
Applies configured permissions to proposed actions such as file changes, dependency updates, merges, releases, and deployments. It is separate from quality scoring.

## 3. Dependency direction

The domain model and policy evaluator must not depend on:
- GitHub or another hosting provider;
- a specific coding agent or model;
- a particular test runner or build tool;
- network access;
- a user interface;
- a concrete persistence engine.

Adapters translate external systems into domain records. The application layer coordinates use cases. Infrastructure implements storage, process execution, and provider APIs.

## 4. Proposed module boundaries

The initial codebase should begin with cohesive modules, not premature package proliferation:

- `domain`: identifiers, entities, value objects, invariants, result types.
- `application`: use cases and ports.
- `policy`: pure policy evaluation and gate composition.
- `evidence`: provenance, evidence normalization, artifact references.
- `adapters`: external tool contracts and implementations.
- `storage`: persistence implementations and migrations.
- `reporting`: assessment serialization and presentation.
- `cli`: command-line interface.
- `tests`: unit, contract, integration, and end-to-end tests.

The exact package and language layout remains an explicit architecture decision to be made after a short technology evaluation.

Source revision capture and its inclusion/exclusion rules are defined in [Source Revision Identity](source-revision-identity.md). The first implementation binds a Git HEAD plus worktree digest to an immutable revision record; it does not claim an atomic filesystem snapshot or complete build-input provenance.\n\n## 5. Assessment lifecycle

1. Identify the project and source revision.
2. Load the applicable requirements, constraints, decisions, and policy version.
3. Determine required verification activities and identify missing coverage.
4. Execute or import verification results through adapters.
5. Validate provenance, scope, revision matching, and schema compatibility.
6. Persist evidence and findings.
7. Evaluate each gate deterministically.
8. Produce an assessment with decisions, evidence references, and unresolved uncertainty.
9. Ask the authority controller whether the requested next action is permitted.

Each stage records failures explicitly. A failed adapter must not cause the lifecycle to skip forward as if verification succeeded.

## 6. Trust boundaries

- **Agent boundary:** agents may propose changes and submit claims/evidence; they do not control trusted policy evaluation.
- **Adapter boundary:** adapter outputs are untrusted until schema, provenance, and scope validation completes.
- **Workspace boundary:** commands execute with explicitly configured filesystem and process permissions.
- **Network boundary:** network access is disabled by default for core evaluation and enabled only for adapters that require it.
- **Policy boundary:** policy changes are versioned and included in assessment provenance.
- **Authority boundary:** a passing quality gate does not grant an action unless the authority policy also permits it.

Verifier and notification-adapter subprocess cleanup is shared across the two
hosts. See [Process Tree Lifecycle](process-tree-lifecycle.md) for Unix process
groups, Windows Job Objects, cleanup guarantees, and the remaining pre-assignment
race limitation.

## 7. Architectural risks

- Over-modeling assurance concepts before validating a useful workflow.
- Treating evidence metadata as proof of evidence quality.
- Allowing a plugin to forge producer identity or alter prior evidence.
- Making the core too generic to be useful.
- Confusing traceability completeness with requirement correctness.
- Creating a gate system that rewards process compliance instead of defect detection.

The implementation must test these risks directly and keep the first vertical slice small.
