# Security and isolation

## Security and isolation

Treat JavaScript code as potentially untrusted.

- Keep native capabilities under runtime control.
- Do not expose private modules through public re-exports.
- Do not expose unrestricted native pointers or memory.
- Validate inputs before performing native operations.
- Avoid unsafe Rust unless necessary for engine integration.
- Document safety invariants for every unsafe implementation.
- Do not treat LibJS alone as a hardened security boundary.
- Design new APIs so permissions, execution limits, and resource limits can be introduced without major architectural changes.

Node-API support, unrestricted native extensions, and other privileged functionality must remain explicit opt-in features if implemented.

## Permission checks and housekeeping

Trusted configuration reads use the private `internalEnvironment()` view from
`tuki:node/environment`, which loads the same accessor in `tuki:node/process-core`.
It reads the same storage as public `process.env`, including permitted mutations and
Windows name matching. Never re-export the accessor, pass its result to application
callbacks, or call mutable public methods with it. Bootstrap may consume IPC and
cluster handshake entries through `consumeInternalEnvironment()`.

Console colors, warning switches, pending deprecations, debug logging and cluster
scheduling are runtime configuration. Public environment APIs, `os.homedir()`,
`os.tmpdir()`, Windows drive resolution, child environment export and exposed module
search paths must keep their permission checks or filtered environment views.

Module resolution reads the authorized module graph through the loader, independently
of ordinary file read grants. Filesystem APIs still check their own access. External
source maps need an existing read grant even when read during error formatting. Check
the live policy before returning cached protected information, including OS queries
and source map payloads. Host-configured trust roots remain host configuration.

## Prompt ownership and lock ordering

The policy enters its thread-local recursion guard before collecting origin metadata
or waiting for prompt serialization. Existing grants remain usable from host code;
recursive decisions fail closed across all policies on that thread. Host code never
runs under the policy lock. A separate prompt gate serializes decisions and rechecks
the live policy before committing approval. Cancellation wakes gate waiters and
discards late decisions; RAII releases both guards after a panic.

The terminal input broker owns stdin across process streams, console dialogs,
synchronous descriptor reads and permission prompts. An outstanding read transfers
its result to the prompt and resumes after the prompt releases its lease. Callbacks
must perform one read and release stdio locks before returning to the broker. They
must not wait for a whole line while the terminal can switch to raw input.

CLI prompts acquire the input lease before changing terminal modes or locking output.
They restore modes before releasing the lease. Native interruption wakes terminal
waits through a Unix socket or Windows event, without polling delays. Cancellation
callbacks run outside their own state lock and the VM interrupt lifetime lock.
