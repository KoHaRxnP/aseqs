# Credential Backend Capability Model

**Status:** Subprocess host and backend interface implemented; concrete production providers are not implemented.

## 1. Purpose

ASEQS notification delivery needs short-lived access to provider credentials.
The credential resolver is an infrastructure boundary, not part of the
deterministic assessment or policy-evaluation core.

A backend is suitable only when its identity model, runtime availability,
authorization boundary, and failure behavior match the deployment. A common
Rust trait does not make different operating-system stores operationally
equivalent.

## 2. Backend classes

ASEQS distinguishes two deployment classes.

### Interactive per-user environments

An operating-system credential store may be appropriate when ASEQS runs as a
normal process in a logged-in user's security context.

- Windows Credential Manager: credentials are associated with the current
  token's logon session. A service running under another identity or logon
  session must not assume it can read credentials saved by an interactive
  desktop user. Network logon sessions may not have an associated credential
  set.
- macOS Keychain: access depends on the selected keychain implementation and
  execution context. The modern data-protection keychain is intended for
  user-context processes; launchd daemons outside a user context have different
  constraints and may need the file-based keychain. Access-control prompts and
  code-signing identity also affect unattended use.
- Linux Secret Service: the API is normally reached through the user's D-Bus
  session bus. A provider must be running or startable, and the target
  collection must be available and unlocked. A headless process cannot assume
  a desktop session, bus, provider, or unlocked collection exists.

These stores are useful optional integrations, not universal service
credential backends. They must fail closed when the expected user/session
context is unavailable. They must not silently fall back to plaintext files,
environment variables, or another user's store.

### Unattended service environments

For servers, containers, CI workers, and long-running background services,
prefer workload identity or an explicitly managed external secret service.

The preferred authentication order is:

1. Native workload identity supplied by the hosting platform, when available.
2. A trusted local broker/agent that authenticates the workload and exposes a
   narrowly scoped secret lookup interface.
3. An explicitly configured machine-authentication method when neither of the
   above is available.

A long-lived static bootstrap secret is not a default. If a deployment must
use one, its provisioning, storage, rotation, revocation, and audit procedures
must be documented outside ASEQS.

## 3. Resolver contract

Every resolver implementation receives
`NotificationCredentialRequest` and must authorize the complete tuple:

- opaque endpoint reference;
- notification channel;
- destination ID;
- configured adapter ID.

The endpoint reference is a lookup identifier, not proof of authority.
Implementations must not interpret it as a filesystem path, executable name,
URL to fetch without policy, or arbitrary secret-manager path.

The resolver must:

- resolve only configured references;
- enforce destination and adapter allowlists;
- return only fields required by that adapter;
- reject missing, ambiguous, disabled, or unauthorized references;
- bound lookup duration and response size;
- avoid logging reference values if they may disclose internal topology;
- never return credentials in error text;
- define cache lifetime and invalidation explicitly;
- fail closed when the backend is unavailable or the identity cannot be
  established.

No resolver may widen permissions because two destinations happen to share an
endpoint reference.

The runtime configuration now has a `credential_backends` map from opaque
backend references to trusted `CredentialBackendProcessSpec` definitions
(executable, arguments, explicitly configured environment, working directory,
and timeout). A reference is never interpreted as a command or path. Each
credential binding must point to a key in this map, and validation rejects
unreferenced process definitions only if their own specification is invalid.
The `process_credential_backend()` factory validates the runtime configuration
and constructs the process-isolated backend registry. Older runtime JSON files
without `credential_backends` remain readable as an empty registry; they can
continue to run when no credential bindings are configured.

The runtime configuration supports explicit
`NotificationCredentialBinding` entries. Each entry binds the complete tuple
(`endpoint_ref`, `channel`, `destination_id`, `adapter_id`) to an opaque
`backend_ref`. Lookup is exact-match only: there are no wildcards, endpoint-only
fallbacks, or implicit backend selections. Duplicate tuple bindings and
bindings to an adapter that is not configured for the channel are rejected.
The backend reference is an opaque identifier for a backend implementation;
ASEQS does not interpret it as a URL, path, or provider-specific secret path.
The runtime summary deliberately omits both endpoint and backend references.

The library provides a synchronous `NotificationCredentialBackend`
trait and a `ConfiguredNotificationCredentialResolver` for deterministic
unit tests and controlled embedding. It also provides the owned
`ProcessConfiguredNotificationCredentialResolver`, assembled by
`NotificationRuntimeConfig::process_credential_resolver()`. This factory
validates the complete runtime configuration, owns a copy of the exact-scope
bindings and the process-backend registry, and performs the four-part scope
lookup before starting the selected backend process. The in-process trait
cannot forcibly interrupt a blocked implementation or bound its allocations
before it returns; it is therefore not an acceptable production worker
execution boundary.

ADR-0019 records the decision for a supervised subprocess backend protocol.
The host implementation is in `src/credential_backend.rs` and the protocol is
specified in `credential-backend-protocol-v1.md`. `ProcessNotificationCredentialBackend`
selects only preconfigured process specifications by opaque `backend_ref`; it
never treats a reference as an executable path. The host enforces a 30-second
maximum timeout, a 128 KiB stdout bound before parsing, concurrent stream
draining, strict response framing/fields, credential field limits, and
process-tree cleanup. The backend still must authenticate the ASEQS workload
and independently authorize the full request.

## 4. Secret lifetime and delivery

Resolved values are passed to one adapter process through its private stdin
request. They must not be written to SQLite, CAS, command-line arguments,
environment variables, diagnostics, traces, or durable delivery history.

The in-process test/embedding interface validates credential field count and
byte size only after the backend has returned and allocated its map. The
production subprocess host enforces the response byte limit while draining
stdout, before JSON parsing, then validates field count and aggregate sizes.
Neither approach guarantees memory zeroization: strings, pipe buffers, and
serialized JSON may be copied by the allocator and serializer. ASEQS does not
claim that secrets are absent from process memory.

Adapter processes are trusted code within the configured host boundary.
Stdin transport is not a sandbox. A malicious adapter can read and exfiltrate
credentials it is authorized to receive. Do not execute untrusted adapters
without separate OS-level isolation and egress controls.

## 5. Error classification

Credential lookup failures are fail-closed and must not invoke the adapter.
Durable error records contain only fixed machine-readable codes.

- Missing reference / denied access / invalid mapping: permanent configuration
  failure until an operator changes configuration.
- Backend temporarily unavailable / timeout: may be retryable only when the
  backend can distinguish a transient failure from denial or absence.
- Expired or revoked identity: fail closed; retry behavior depends on the
  authentication mechanism and must not turn authorization failures into
  unbounded retries.
- Locked or unavailable interactive keychain: do not prompt from a headless
  worker; report a safe configuration/runtime error.

The resolver contract now uses a typed, message-safe error classification:
missing configuration, access denied, invalid backend response, temporary
backend unavailability, and backend timeout. The first three are permanent
configuration/authorization failures; only explicit temporary unavailability
and timeout are mapped to retryable delivery outcomes. Durable records contain
fixed codes only, never backend-provided messages.

## 6. Backend acceptance checklist

A production backend is not accepted until it has:

1. A documented OS, service-account, and headless support matrix.
2. A clear workload identity and authorization model.
3. Explicit mapping from ASEQS destination/adapter context to secret identity.
4. Bounded lookup timeout and response size.
5. Rotation and revocation behavior.
6. A fail-closed unavailable/locked/denied behavior.
7. No-secret logging and error tests.
8. Integration tests against the actual provider/runtime, not only mocks.
9. Tests proving one destination cannot resolve another destination's secret.
10. A documented threat model covering the resolver process and adapter process.

## 7. Current implementation status

Implemented: scoped resolver request, injected synchronous resolver/backend
traits, exact-scope runtime credential bindings, duplicate/adapter-mismatch
rejection, runtime-configured process backend registry, backward-compatible
empty registry defaults, process-backend factory, tests proving unauthorized
scopes never reach the backend, typed safe credential error classification,
credential field validation after in-process resolution, private-stdin adapter
delivery, and safe generic error mapping.

Implemented: supervised credential backend subprocess, strict JSONL
request/response protocol, streaming response-size enforcement, host-enforced
backend timeout, Unix process-group / Windows Job Object cleanup, and typed
mapping for denied, missing, temporary, and timeout outcomes. The host is not
a sandbox, Windows Job Object assignment retains the documented post-spawn
race, and deployment-level OS isolation is still required.

Not implemented: Windows Credential Manager backend, macOS Keychain backend,
Linux Secret Service backend, cloud workload identity, external secret-manager
client, secret-memory zeroization, or production integration tests.
