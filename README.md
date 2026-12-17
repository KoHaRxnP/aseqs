# ASEQS

**Autonomous Software Engineering Quality System**

ASEQS is a quality and governance foundation for autonomous software engineering. It is designed to work alongside coding agents rather than replace them. Its purpose is to make engineering outcomes independently assessable through explicit requirements, traceable decisions, reproducible verification, and evidence-backed quality gates.

> An agent's claim that work is correct is not evidence that the work is correct.

## Project status

ASEQS is in its foundational design and implementation phase. This repository currently establishes the project contract, architecture boundaries, requirements, decision records, and delivery roadmap. The first executable vertical slice will follow: a deterministic project model, evidence store, and quality-gate runner.

Nothing in this repository should be interpreted as a claim that autonomous software quality has been solved. Quality assessments must expose their scope, evidence, limitations, and uncertainty.

## Design principles

1. **Evidence over assertion** — gate outcomes must cite inspectable evidence.
2. **Independent verification** — verification should not merely repeat the implementation agent's reasoning.
3. **Explicit uncertainty** — unknown, unverified, and not-applicable are distinct from pass.
4. **Traceability** — requirements, decisions, changes, tests, findings, and releases are linked.
5. **Deterministic core** — policy evaluation and evidence handling should be reproducible.
6. **Agent and tool neutrality** — integrate with multiple agents, languages, build systems, and providers.
7. **Human-governable autonomy** — authority, approval, and risk limits are explicit policy.
8. **Incremental adoption** — useful verification must be possible without adopting every methodology or subsystem.
9. **No ceremonial engineering** — architecture and process exist to improve outcomes, not to generate documents for their own sake.

## Documentation

- [Vision and scope](docs/vision.md)
- [Requirements](docs/requirements.md)
- [Architecture](docs/architecture/overview.md)
- [Core domain model](docs/architecture/domain-model.md)
- [Quality model and gates](docs/quality/quality-model.md)
- [Roadmap](docs/roadmap.md)
- [Architecture decision records](docs/decisions/)

## Intended initial capabilities

- Import and normalize project requirements and constraints.
- Maintain traceability from requirements to design decisions, changes, and verification evidence.
- Execute deterministic checks through adapters.
- Evaluate quality policies without allowing missing evidence to silently pass.
- Produce machine-readable and human-readable assessment reports.
- Record provenance, tool versions, inputs, outputs, and limitations.

## Non-goals

- Replacing coding agents or IDEs.
- Claiming that a single score can represent software quality.
- Treating generated tests, self-reviews, or model confidence as independent proof.
- Requiring one development methodology, programming language, or architecture style.
- Automatically merging or releasing changes without an explicitly configured authority policy.

## Development

The repository is being bootstrapped. Contribution and local development instructions will become executable as the first runtime is introduced. See [CONTRIBUTING.md](CONTRIBUTING.md) for current engineering expectations.

## License

No license has been selected yet. Until a license is added, all rights are reserved by default; do not assume the code is available for reuse or redistribution.
