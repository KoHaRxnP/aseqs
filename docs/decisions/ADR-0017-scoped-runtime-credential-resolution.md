# ADR-0017: Scoped Runtime Credential Resolution

- Status: Accepted
- Date: 2026-12-21

## Context

Notification delivery requires provider credentials, but durable notification
records and adapter configuration must remain free of credential material.
The notification adapter host already accepts an injected
`NotificationCredentialResolver`; a resolver that receives only an opaque
`endpoint_ref`, however, cannot independently verify which channel,
destination, or configured adapter is requesting the secret.

A credential reference is a lookup key, not an authorization decision. Reusing
one reference across destinations or adapters must not silently grant those
consumers access to the same secret.

## Decision

Credential resolution remains an explicit infrastructure dependency. ASEQS
does not provide an implicit environment-variable, plaintext-file, or
fallback resolver.

The resolver receives a `NotificationCredentialRequest` containing:

- `endpoint_ref`: opaque reference from the notification intent;
- `channel`: channel selected by the durable intent;
- `destination_id`: destination selected by the durable intent;
- `adapter_id`: adapter identity selected by trusted runtime configuration.

A resolver implementation must authorize the complete tuple and return only
the credential fields required by that destination and adapter. A missing,
ambiguous, or unauthorized reference fails closed. The host bounds the number
and size of returned credential fields before constructing the adapter
request.

Resolved credentials are passed only in the adapter's private stdin JSONL
request. They must not be copied into command-line arguments, environment
variables, outbox records, SQLite, CAS, logs, traces, diagnostics, or durable
delivery history. Adapter stderr is discarded after bounded draining.

No built-in credential-store backend is selected by this ADR. Deployments may
supply an implementation backed by an operating-system credential store or an
explicitly authorized external secret manager. Each backend must document its
own access-control model, availability behavior, secret rotation behavior, and
supported operating systems before being treated as production-ready.

## Consequences

- The host can pass enough non-secret context for a backend to enforce
  destination and adapter scoping.
- Credential storage and authorization remain outside the deterministic
  assessment and policy-evaluation core.
- Deployments without an explicitly configured resolver cannot dispatch
  notifications.
- A resolver is trusted infrastructure. Adapter subprocess isolation remains a
  separate concern; stdin delivery does not prevent a malicious adapter from
  reading or exfiltrating credentials it is authorized to receive.
- The current implementation bounds credential payload size but does not claim
  guaranteed memory zeroization. A future secret-container implementation
  must account for copies created during JSON serialization as well as the
  resolver's returned values.

## Rejected alternatives

### Environment-variable resolver

Rejected as a default because process environments are inherited by child
processes and can be exposed through diagnostics, process inspection, crash
reports, or service-manager configuration. Environment variables remain
available for non-secret adapter settings only.

### Plaintext configuration file

Rejected as a default because it creates a second secret lifecycle involving
file permissions, backups, copies, rotation, and accidental repository
inclusion. A deployment may integrate a separately secured secret manager, but
ASEQS will not define plaintext config as its credential store.

### Resolve by endpoint reference alone

Rejected because the resolver would not receive the destination and adapter
context needed to enforce least-privilege lookup and prevent accidental
cross-destination reuse.

### Select one cross-platform keyring backend immediately

Deferred. Backend behavior and availability differ across headless Linux
services, desktop sessions, Windows services, and macOS processes. A concrete
backend must be selected only with an explicit deployment support matrix and
integration tests; a nominally portable API is not sufficient evidence of
production suitability.

## Implementation

The host exposes `NotificationCredentialRequest` and passes it to
`NotificationCredentialResolver::resolve`. The protocol documentation
defines the secret-flow boundary. Production OS credential-store and external
secret-manager implementations remain unimplemented.
