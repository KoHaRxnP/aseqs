# ASEQS Vision and Scope

## 1. Mission

ASEQS (Autonomous Software Engineering Quality System) aims to make software produced or changed by autonomous engineering agents more trustworthy, inspectable, and governable.

The system does not define success as the amount of code an agent can generate or the number of workflow steps it can automate. Success means that a project can explain what it intends to do, what changed, what was checked, what the checks establish, what remains unknown, and who or what authorized consequential actions.

## 2. Problem

Autonomous coding agents can perform many engineering activities, but several systemic weaknesses remain:

- Requirements can be incomplete, ambiguous, inconsistent, or mistaken.
- A design can be internally tidy while failing the actual problem.
- Tests can encode the implementation's assumptions instead of independently checking requirements.
- An implementation agent and its reviewer can share the same mistaken interpretation.
- A green test suite can coexist with missing scenarios, weak assertions, or untested integration boundaries.
- Decisions and constraints can be lost across long-running work.
- A report can overstate what its evidence demonstrates.
- Automation can exercise authority that was never explicitly granted.

ASEQS treats these as connected assurance problems rather than isolated prompt-engineering problems.

## 3. Product thesis

A dependable autonomous engineering system needs a quality plane alongside its execution plane.

- The **execution plane** performs work: agents edit files, run commands, create commits, and interact with services.
- The **quality plane** defines obligations, collects evidence, evaluates policy, records provenance, and controls permitted transitions.

ASEQS primarily provides the quality plane and the interfaces through which execution agents and tools participate.

## 4. Intended users

- Individual developers using one or more coding agents.
- Engineering teams coordinating agents and human contributors.
- Maintainers who need auditable changes and release decisions.
- Organizations that need policy-controlled automation and evidence retention.
- Developers of coding agents who want a reusable assurance integration.

## 5. Core outcomes

A project using ASEQS should be able to answer:

1. What user and system needs does this change satisfy?
2. Which requirements and constraints apply?
3. Which design decisions shape the implementation?
4. What changed, and why?
5. Which verification activities ran, against which inputs and environment?
6. What exactly does each result establish—and what does it not establish?
7. Which risks, unresolved findings, and assumptions remain?
8. Which policy authorized the next action?

## 6. Product principles

### 6.1 Evidence is first-class

Evidence is a durable domain object with provenance, scope, result, limitations, and references to the obligations it addresses. A textual statement such as "tests passed" without command, environment, target revision, and result details is insufficient for a strong gate.

### 6.2 Verification independence is explicit

Evidence must carry an independence classification. A test authored by the implementation agent may be useful, but it is not equivalent to an independently derived acceptance test, an external static analyzer, or a proof checked by a trusted kernel. Independence is multidimensional and must not be reduced to a simplistic trusted/untrusted boolean.

### 6.3 Unknown is not pass

The result vocabulary distinguishes at least: pass, fail, inconclusive, not-run, not-applicable, and error. Policies decide how each state affects a gate. Missing evidence never silently becomes success.

### 6.4 Quality is multidimensional

ASEQS will not collapse correctness, security, maintainability, compatibility, performance, and operational risk into one opaque score. It may provide summaries, but each dimension and its evidence remain visible.

### 6.5 The system must challenge its own assumptions

Requirement analysis, design review, and verification planning must actively seek counterexamples, omitted cases, conflicting constraints, and alternative interpretations. A polished specification is not proof that the specification is correct.

### 6.6 Autonomy is bounded by policy

The system can support unattended workflows, but permissions for editing, network access, dependency changes, merging, publishing, and deployment are separately configured. High-impact actions may require human approval.

## 7. Scope

### Initial scope

- Project and revision identity.
- Requirement and constraint records.
- Traceability links.
- Design decision records.
- Verification activity and evidence records.
- Deterministic policy and gate evaluation.
- Adapter contracts for external tools.
- Assessment reports and machine-readable output.
- Local-first execution and storage.

### Later scope

- Semantic requirement analysis and contradiction discovery.
- Architecture conformance and dependency-boundary analysis.
- Test adequacy analysis, mutation testing, and property-based testing integrations.
- Security and supply-chain evidence aggregation.
- Independent review workflows and adversarial verification.
- Agent orchestration integrations.
- Multi-project governance, remote evidence stores, and team workflows.

### Explicit non-goals

- Building a general-purpose coding agent.
- Guaranteeing the absence of defects.
- Treating AI-generated reasoning as formal proof.
- Forcing DDD, hexagonal architecture, TDD, or any other single methodology on every project.
- Making every gate mandatory for every repository.
- Replacing CI systems, test runners, compilers, or security scanners.

## 8. Success criteria

The first useful release must demonstrate a complete path from declared obligations to a reproducible assessment:

- A project can be initialized without a hosted service.
- Requirements and constraints can be represented with stable identifiers.
- Verification results can be imported or produced with provenance.
- A policy can evaluate evidence deterministically.
- Missing, stale, or mismatched evidence cannot produce an accidental pass.
- A report explains each gate decision and links it to evidence.
- The same inputs and policy version produce the same decision.
- The system can be exercised against its own repository in CI.

These are acceptance criteria, not claims of completion.
