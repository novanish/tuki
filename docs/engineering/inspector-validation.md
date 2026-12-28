# Inspector validation

Local validation ran on macOS ARM64 on December 28, 2026. Firefox DevTools has
not been tested manually. Protocol tests exercise actual spawned Tuki processes.

- `cargo test --workspace --release --locked`: 589 passing cases, including 22 RDP sessions.
- `cargo clippy --workspace --all-targets -- -D warnings`: passed.
- Minimal core tests without default features: passed, including inspector embedding.
- JavaScript-only CLI compilation: passed.
- Formatting, TypeScript checking and harness self-tests: passed.
- Runtime conformance: 1,105 passes, 6 skips and 5 expected failures.
- WPT subset: 10,949 passes and 12 expected failures.
- Node 24.22.1 differential tests: 86 passes and 1 expected failure.
- npm smoke tests, including Next.js: 69 passes.
- Website type checking, static build and export validation: passed.
- `examples/debugging/main.ts`: executed successfully without an inspector.

The native dependency PR validates its source build and smoke consumer on Linux
x64/ARM64, macOS Intel/ARM64 and Windows x64. Those checks do not replace Tuki's
own platform CI or manual Firefox frontend validation.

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
