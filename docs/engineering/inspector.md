# Inspector

The inspector belongs to core and is available without the Node extension. Start it
with `Tuki::start_inspector` after bootstrap and before user execution. Stop it with
`Tuki::stop_inspector`. Each runtime owns its listener, source cache, debugger
configuration, and sessions.

## Engine and protocol audit

The implementation started from Tuki `a6262f2f` and the `libjs-sys` pin `ce4ea1b2`.
That inspector consisted of the unavailable CDP API in
`extensions/node/js/inspector/mod.ts`. There were no CLI inspector flags or listener.
The separate `inspect` extension formats values and is not a debugger.

LibJS at `6a723286c2e4fe07ae6b2029812530e47e8799e7` already provides a Rust `Debugger`,
GC-safe paused stack access, source position enumeration, filename and source
breakpoints, conditional expression evaluation through direct frame evaluation,
stepping, debugger statements, and exception pauses. Enabling debugging selects
existing interpreter dispatch tables and excludes JIT entry. The pause callback
runs synchronously and must continue execution before returning.

Ladybird's RDP actors were audited in the local Ladybird checkout at
`b68110292164a1094b324ea1b201d3b4aebef138`, including `RootActor`, `TabActor`,
`WatcherActor`, `ThreadActor`, `SourceActor`, `DebuggerFrameActor`,
`EnvironmentActor`, `ObjectActor`, `PropertyIteratorActor`, `ConsoleActor`, and
`DevToolsDebugger`. Their forms and resource notifications provide the RDP reference.
`DevToolsDebugger` suspends execution while servicing browser IPC through a nested
LibCore loop. LibDevTools also links browser descriptions and LibWebCommon through
its delegate. Tuki adapts the actor behavior without linking those browser layers
or running a nested host scheduler.

Mozilla's protocol, actor specifications, source actor, and remote runtime client
were checked against the upstream Firefox sources. Protocol tests cover discovery,
watchers, source and thread resources, and legacy thread attachment. They do not
establish manual Firefox frontend verification.

Firefox sends target and thread preference batches during toolbox startup, including
options for browser-only features. Configuration actors filter unavailable keys as
Mozilla's actors do. Thread configuration applies exception, debugger-statement and
breakpoint controls. It does not enable saved async stacks or browser overlays.
An existing pause is retained until event subscriptions can deliver it, including
when configuration establishes the controller before the watcher subscribes.

The engine overlay adds host polling at existing debugger dispatch boundaries and
source registration callbacks carrying the owning VM. A standalone VM is not
necessarily LibJS's thread-default VM. Neither hook runs without debugging enabled.
Exact source positions avoid temporary breakpoint relocation into an outer script
while an inner function is compiled lazily. Line entry positions stop before an
initializer's calls rather than at a later variable store. Await stepping retains
its existing frame identity while the engine copies that frame into a continuation.

## Thread and lifetime rules

The socket thread owns only framed JSON, connection IDs, bounded channels, and
notification objects. It never receives a VM pointer, execution context, or JS value.
VM commands run on the VM thread at debugger dispatch boundaries, during a pause,
or between event-loop turns. A pause services inspector commands without delivering
application timers, promise jobs, or Tokio callbacks. A host interrupt is checked
while waiting. Disconnect removes the controlling session and resumes execution.

The backend owns breakpoint registrations, rooted object handles, property and
scope inspection, frame evaluation, source positions, source-map lookup, and memory
capture. RDP actor state and value encoding belong in `rdp` and `rdp_values`.
Future protocols should consume the same backend data and engine execution controls.

Pause-scoped handles and frame actors expire on resume. Console handles require
explicit release or disconnection. Handle IDs are not reused within a connection.
Property inspection reads descriptors without calling getters and rejects proxies.
The source cache, console cache, object handles, iterators, connections, and message
queues have explicit limits. Shutdown drains final replies briefly, cancels socket
tasks, joins their thread, and releases roots before the VM is destroyed.

Inspector permission is checked before binding and before every command. Expression
evaluation runs under the existing runtime policy. Source map payloads recheck the
existing read policy. Runtime implementation sources are excluded, including their
paused frames and private lexical bindings.

## Memory capabilities

LibGC's `Heap::census` supplies real allocator counts, cell bytes, external storage,
and reserved block bytes. `Heap::dump_graph` walks real reachable edges and records
root descriptions. Native bindings copy their diagnostic JSON synchronously on the
heap's owner thread. The backend replaces graph addresses with capture-local IDs
before returning them to a client and computes retaining paths over those edges.
Graph IDs never become live VM handles.

Firefox's Memory panel requires the `memory.saveHeapSnapshot` actor method, an
associated snapshot ID, `heapSnapshotFile.transferHeapSnapshot` bulk transfer, and
a file its SpiderMonkey CoreDump reader accepts. LibGC's graph does not contain
per-node sizes or allocation stacks. It has no compatible serializer or allocation
recording hooks. The RDP actor rejects these requests explicitly. Supporting them
requires native per-cell size and allocation metadata, allocation-stack recording,
and a verified CoreDump serializer. Do not synthesize missing sizes or snapshots.

## Validation

`cargo test -p tuki-cli --release --test inspector` runs a framed RDP client against
real child processes. Core embedding tests check separate runtimes and shutdown
without Node. The libjs-sys smoke consumer tests the native host hooks and resolved
breakpoints. Run the regular Rust, conformance, type, formatting, and feature checks
as described in the testing guide. Use the manual connection procedure in the public
debugging page when verifying Firefox itself.
