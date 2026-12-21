# ADR-0018: Credential Backend Classes and Runtime Support

- Status: Accepted
- Date: 2026-12-21

## Context

ASEQS must support both interactive developer machines and unattended service
deployments. Windows Credential Manager, macOS Keychain, and Linux Secret
Service expose different identity and session models. Treating them as one
universally available "OS keyring" would create false portability guarantees.

Windows Credential Manager reads from the credential set associated with the
current token's logon session. macOS keychain behavior differs between
user-context processes and daemons outside a user context. Linux Secret
Service is normally reached over a user D-Bus session and depends on a running
provider and an unlocked collection.

Unattended services need a different trust model: workload identity or an
explicitly configured secret-management service. A static bootstrap secret
must not become an implicit default.

## Decision

ASEQS defines two credential backend classes:

1. Interactive per-user OS credential stores.
2. Unattended service backends based on workload identity, a trusted broker,
   or an explicitly configured external secret manager.

The OS stores are optional integrations and must not be advertised as
headless-service compatible without provider-specific evidence. Each backend
must declare supported execution contexts and fail closed outside them.

For unattended deployments, prefer native workload identity. Use a trusted
broker or external secret manager when the hosting platform does not provide a
suitable identity. Machine-authentication methods requiring static bootstrap
credentials are a documented fallback, not the default.

All resolver implementations must authorize the full
`NotificationCredentialRequest` tuple. An opaque endpoint reference is only a
lookup key. The resolver must enforce destination and adapter scoping, bound
lookups, return only required fields, and avoid exposing provider diagnostics
or credentials in errors.

No particular OS keyring crate or external secret manager is selected in this
ADR. Backend selection requires a real support matrix and integration tests
for the intended runtime.

## Consequences

- ASEQS does not claim that a desktop keyring is available to a system service.
- Interactive and unattended deployments can choose different resolver
  implementations without changing the deterministic core.
- Production credential backends remain optional infrastructure components.
- The adapter host's stdin boundary limits credential transport but does not
  sandbox adapter code or prevent authorized adapters from exfiltrating secrets.
- The current implementation does not guarantee memory zeroization.

## Rejected alternatives

### One cross-platform OS keyring backend as the universal default

Rejected because session, unlock, service identity, and daemon behavior differ
across operating systems. A common API would hide rather than solve those
operational constraints.

### Environment variables or plaintext files as a fallback

Rejected because silent fallback weakens the security boundary and creates
untracked secret-copy, backup, and rotation paths.

### Static bootstrap credentials as the default for services

Rejected because workload identity and trusted platform authentication can
avoid distributing a long-lived shared secret. Static bootstrap credentials
remain a deployment-specific fallback with explicit lifecycle requirements.

## Implementation

The architecture capability model is documented in
`docs/architecture/credential-backend-capabilities.md`. No production
backend is implemented by this ADR.
