# Inspector validation

Local validation ran on macOS ARM64 on December 28, 2026. Protocol tests exercise
actual spawned Tuki processes. Firefox's toolbox UI has not been tested manually.
The optional automated Firefox check uses the installed browser's stock DevTools
fronts and native heap snapshot reader in an isolated headless profile.

- `cargo test --workspace --release --locked`: 600 passing cases, including 33 RDP sessions.
- `cargo clippy --workspace --all-targets --release --locked -- -D warnings`: passed.
- Minimal core inspector test without default features: passed.
- JavaScript-only CLI: all 31 applicable RDP sessions passed.
- Formatting for changed files, TypeScript checking and harness self-tests: passed.
  The whole-tree formatting check flags a pre-existing user edit in
  `examples/http/client.mts`, which is excluded from this change.
- Runtime conformance: 1,105 passes, 6 skips and 5 expected failures.
- WPT subset: 10,949 passes and 12 expected failures.
- Node 24.22.1 differential tests: 86 passes and 1 expected failure.
- npm smoke tests, including Next.js: 69 passes.
- Website type checking, static build and export validation: passed.
- `examples/debugging/main.ts`: executed successfully without an inspector.

The native smoke consumer and all 29 Python build-tool tests pass locally. The
native dependency PR passed all five source-build checks on Linux x64/ARM64,
macOS Intel/ARM64 and Windows x64 at `bb02841`. Tuki's platform checks must also
pass on the new revision before marking its PR ready.

Firefox 162.0.2 passed the automated integration check for console resource delivery,
timer-backed awaited evaluation, session and local Storage fronts, live update
events, heap snapshot bulk download, CoreDump parsing, census, and dominator-tree
construction. The test uses Firefox's actual client modules. It does not establish
manual verification of the toolbox UI.

## Inspector-disabled performance

The baseline is a release binary built from Tuki `a6262f2fffd4` before these changes.
Both binaries use the default release configuration with the inspector disabled.
`examples/bench/inspector_disabled.py` performs five warmups and randomizes binary
order within each pair. Output is discarded equally for both binaries. The raw
timings, binary hashes and host description are in `inspector-performance.json`.

| Workload                  | First run, 51 pairs | Repeat, 101 pairs | Repeat 95% bootstrap interval |
| ------------------------- | ------------------: | ----------------: | ----------------------------: |
| Empty module startup      |              +0.42% |            +0.30% |              -0.57% to +0.88% |
| 10,000 promise awaits     |              -0.12% |            +0.09% |              -0.49% to +1.17% |
| 1,000 stdout writes       |              +0.55% |            +0.29% |              -0.11% to +0.60% |
| 1,000,000 loop iterations |              +0.98% |            +0.62% |              -0.10% to +1.40% |

Positive numbers mean slower execution. These are medians of paired elapsed-time
ratios, including process launch and shutdown. The first computation interval
excluded zero (+0.13% to +1.75%). The repeat included zero for every workload.
A small slowdown remains possible; these measurements do not prove zero overhead
or establish application throughput. No compilation or test workload ran during
the measurements.

To reproduce with two separately built binaries:

```bash
python3 examples/bench/inspector_disabled.py /path/to/baseline /path/to/candidate \
    --samples 101 --output comparison.json
```

## Console, storage and snapshot follow-up

The follow-up comparison uses `8e0cab9` as its baseline, with native dependency
`528652f`. The final candidate includes console, storage, snapshot and idle-interrupt
changes and native dependency `bb02841`. Both binaries are standalone default release
builds with debugging disabled. No build or test ran during the 301 randomized pairs.

| Workload                  | Paired median change | 95% bootstrap interval |
| ------------------------- | -------------------: | ---------------------: |
| Empty module startup      |               -0.24% |       -0.61% to +0.16% |
| 10,000 promise awaits     |               -0.04% |       -0.59% to +0.19% |
| 1,000 stdout writes       |               -0.15% |       -0.39% to +0.24% |
| 1,000,000 loop iterations |               -0.42% |       -0.65% to -0.02% |

Earlier runs varied. The first standalone candidate showed a +5.33% startup change.
Storage inspection and process configuration were then moved out of eager bootstrap
code. The first 101-pair comparison of the final binaries still showed +3.56%
(+2.66% to +4.19%). The 301-pair repeat above used those exact same final binaries.
A separate diagnostic also found launch-time variation in `--version`, which does
not initialize the VM, alongside variation in empty-module execution.

The final repeat found no slowdown, but the run-to-run variation prevents a claim
of zero overhead or a precise small performance improvement. These startup-heavy
microbenchmarks do not establish application throughput. All earlier runs, the
launch diagnostic, raw timings and binary hashes are retained in
`inspector-followup-performance.json`.
