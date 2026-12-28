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
a file its CoreDump reader accepts. The native adapter enriches LibGC's graph with
actual allocation sizes from block descriptors and external sizes from cell type
callbacks on the owning thread, immediately after the stabilized graph walk. It
does not allocate VM cells between that walk and those reads.

Allocation recording requires native allocation hooks with sizes, timestamps and
captured LibJS stacks, backed by bounded buffers for each heap. Named retaining
edges require a LibGC visitor API that supplies field or slot labels. The current
visitor reports referenced cells without those labels.

The snapshot writer emits gzip-compressed, length-prefixed CoreDump protobufs.
Allocation stacks and edge property names are absent because LibGC does not expose
them. A zero-sized logical root joins actual root cells. Capture-local IDs replace
addresses. Each session owns one bounded compressed capture, and the transport
permits one pending bulk transfer per connection. No snapshot file is written by
Tuki. Firefox creates its own local copy through the standard bulk transfer front.

Console resources carry message fields directly, as Firefox's resource transformer
expects. Mapped console await expressions retain native promises until settlement.
Native promise reactions mark results ready, and the normal host poll sends them.
They do not run a nested event loop or deliver application jobs while paused.

Storage is optional. A trusted native initializer registers the private provider
module with core. It loads only when requested and uses native database handles,
captured primordials, and existing SQLite permission checks. Storage configuration
loads lazily from the host-owned process configuration, so public `process.execArgv`
mutations cannot change the configured path. Session state retains
bounded snapshots of entries to compute Firefox storage update events. Native
database writes mark these snapshots dirty without calling the VM from another
thread. Core has no dependency on Node or SQLite.

## Validation

`cargo test -p tuki-cli --release --test inspector` runs a framed RDP client against
real child processes. Core embedding tests check separate runtimes and shutdown
without Node. The libjs-sys smoke consumer tests the native host hooks and resolved
breakpoints, plus per-cell graph metadata. Run the regular Rust, conformance, type,
formatting, and feature checks as described in the testing guide. Use the manual
connection procedure in the public debugging page when verifying Firefox itself.

The optional Firefox check uses a separate headless profile and the installed
Firefox's stock DevTools fronts, resource transformers, bulk download front, and
native heap reader. On macOS:

```sh
python3 crates/tuki-cli/tests/support/firefox_inspector.py \
  --firefox /Applications/Firefox.app/Contents/MacOS/firefox
```

It verifies console delivery, timer-backed await evaluation, Storage fronts,
CoreDump parsing, census, and dominator-tree construction. This is an automated
protocol and reader check, not manual verification of the toolbox UI.
