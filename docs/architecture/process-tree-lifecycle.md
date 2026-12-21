# Process Tree Lifecycle

**Status:** Shared process-tree cleanup guard implemented for Windows; platform CI is the validation authority.

## Purpose

ASEQS runs explicitly configured verifier and notification-adapter subprocesses.
Terminating only the direct child is insufficient when descendants survive,
inherit stdout/stderr handles, or continue work after the parent exits. Both
hosts therefore use a shared process-tree lifetime guard.

## Platform behavior

- **Unix:** verifier and notification-adapter hosts create a dedicated process
  group and signal that group during timeout and after direct-child exit.
- **Windows:** the shared `ProcessTreeGuard` creates a private Job Object,
  enables `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, and assigns the child process.
  On timeout the host explicitly terminates the job. On normal completion or
  early return, dropping the guard explicitly terminates the job and closes its
  handle; `KILL_ON_JOB_CLOSE` remains enabled as an additional safeguard.

The Job Object setup uses the Windows kernel API directly and adds no external
crate dependency. The Windows-only tests verify explicit job termination and
kill-on-close behavior for an assigned child.

## Important limitation

The standard library's `std::process::Command` does not expose the primary
thread handle needed to create a process suspended and assign it to a Job
Object before it begins executing. ASEQS assigns the child immediately after
spawn. A child could theoretically create a descendant during that brief
interval, before assignment; such a descendant may not be covered by the job.

This mechanism improves process-tree cleanup. It is not a sandbox and does not
restrict filesystem access, network access, credentials, or other OS
capabilities. Untrusted verifiers and adapters still require a separate OS
isolation boundary.

## Failure handling

- Failure to create the Job Object prevents process startup.
- Failure to assign the child causes the host to terminate the direct child and
  return an execution error.
- Timeout explicitly terminates the job before waiting for the direct child.
- Normal direct-child exit closes the job before output-reader threads are
  joined, preventing surviving assigned descendants from holding output pipes
  open indefinitely.
- Closing the guard is the final cleanup fallback on all early-return paths.

The guard does not change verifier outcomes, notification delivery semantics,
or quality policy. A process cleanup failure is not evidence of verification
success or notification delivery.
