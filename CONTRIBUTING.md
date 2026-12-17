# Contributing to ASEQS

ASEQS is intended to become a dependable engineering system. Contributions should improve real system behavior, verifiability, usability, or the clarity of a decision.

## Working agreements

- Read the project [vision](docs/vision.md), [requirements](docs/requirements.md), and [architecture overview](docs/architecture/overview.md) before proposing foundational changes.
- Prefer a small, complete, testable vertical slice over broad scaffolding.
- Every externally observable behavior needs a test or a documented reason why it cannot be tested automatically.
- Do not turn an unverified condition into a passing result.
- Keep provider-specific behavior behind adapters.
- Record material architectural decisions as ADRs in `docs/decisions/`.
- Update traceability and documentation when behavior or contracts change.
- Do not add dependencies without explaining the capability they provide and the maintenance/security cost.

## Change quality

A change is ready when:
1. Its intended behavior and constraints are explicit.
2. Relevant tests and deterministic checks pass.
3. Failure modes are represented and tested.
4. Evidence and provenance are retained where relevant.
5. Documentation describes the actual implementation, not an intended future state.

## Security

Do not commit credentials, tokens, private keys, personal data, or real project secrets. Report security vulnerabilities privately to the repository owner rather than opening a public issue with exploit details.
