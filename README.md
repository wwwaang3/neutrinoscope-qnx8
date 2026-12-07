# NeutrinoScope

**Zero-dependency Go host-based diagnostics CLI, SARIF 2.1.0 CI gate, and client-side binary `.kev` / `mkifs` `.build` workbench + hands-on Codelab for QNX Neutrino 8.0 (SDP 8.0).**

- **Live Interactive Workbench & Codelab:** [https://wwwaang3.github.io/neutrinoscope-qnx8/](https://wwwaang3.github.io/neutrinoscope-qnx8/)
- **Hands-On Tutorial:** [CODELAB.md](CODELAB.md)
- **Devpost Submission Pack:** [SUBMISSION_PACK.md](SUBMISSION_PACK.md)
- **License:** [MIT License](LICENSE)

---

## Screenshots

| Desktop Workbench (`1440x900`) | Mobile (`390x844`) |
| --- | --- |
| ![NeutrinoScope Desktop](assets/desktop.png) | ![NeutrinoScope Mobile](assets/mobile.png) |

---

## Why NeutrinoScope?

QNX Neutrino 8.0 (SDP 8.0) introduces major architectural improvements—including the modular `io-sock` networking stack (replacing legacy `io-pkt`), stricter mandatory access control via `secpol`, `q++` compiler transitions, and 64-bit targets (`aarch64le`, `x86_64`). Yet teams still frequently discover broken `.build` files, missing `procnto-smp-instr` trace instrumentation, L/M/H mutex priority inversions, or synchronous `MsgSend` deadlocks only after flashing target hardware.

**NeutrinoScope** brings fast, deterministic, **zero-dependency host verification** (macOS, Linux, and Windows) to every developer laptop and GitHub Actions pipeline—plus a zero-backend browser workbench that parses real binary `.kev` traces locally.

---

## Architecture & Capabilities

### 1. `ifs-lint` — QNX 8.0 `mkifs` `.build` Analyzer & SARIF 2.1.0 Generator
Implemented in `internal/ifslint/` with a full line/column-aware lexer and AST/section parser (`.bootstrap`, `[+script]`, inline files `{...}`, `[perms=...]`, `[uid=...]`, `[type=link]`, `[autoso]`):

| Rule ID | Severity | What It Detects |
| --- | --- | --- |
| `QNX8-NET-001` | `error` | Removed QNX 7.x networking (`io-pkt`, `io-pkt-v6-hc`, `npm-*.so`) instead of `io-sock` / `devs-*` |
| `QNX8-SEC-001` | `error` | Permissive `0777` modes, `chmod 0777`, or unexpected setuid/setgid (`4xxx`/`2xxx`) entries |
| `QNX8-SEC-002` | `warning` | Missing QNX 8.0 `secpol` (`secpolpush`, `-P`) or root services without `uid`/`gid` drop |
| `QNX8-TRACE-001` | `error` | `tracelogger` configured without instrumented kernel (`procnto-smp-instr` / `procnto-instr`) |
| `QNX8-IFS-001` | `error` | Duplicate destination paths inside the boot image |
| `QNX8-IFS-002` | `error` | Dangling `[type=link]` symlink targets absent from staged image paths |
| `QNX8-IFS-003` | `warning` | Missing `libc.so` / `libm.so` (when `[autoso]` is off) or commands run before `PATH=/proc/boot` |

Supports `--format table`, `--format json`, and OASIS **SARIF 2.1.0** (`--format sarif`) for GitHub Code Scanning.

### 2. `kev-analyze` — Binary `.kev` Trace Parser & RTOS Verifier
Implemented in `internal/kev/` supporting the QNX `tracelogger` `.kev` container (`TRACE_HEADER_BEGIN` ... `TRACE_HEADER_END`, `TRACE_SYSPAGE_LEN`, and little-endian 16-byte `traceevent_t` simple and combine packets across `_NTO_TRACE_CONTROL`, `_NTO_TRACE_INTENTER`, `_NTO_TRACE_INTEXIT`, `_NTO_TRACE_THREAD`, `_NTO_TRACE_COMM`, and `_NTO_TRACE_SYSTEM` with 32-bit `ClockCycles()` wraparound reconstruction):

- **Priority Inversion Detector:** Correlates mutex ownership/blocking with scheduler preemptions to catch `High` blocked on `Low` while `Medium` runs, reporting exact thread names, priorities, mutex name, and microsecond window (`310..2150 us` -> `1840.0 us` on `testdata/priority_inversion.kev`).
- **IPC Latency & Deadlock Cycle Detector:** Computes `MsgSend -> MsgReply` round-trip percentiles (`min`, `p50`, `p95`, `p99`, `max`) and performs cycle detection on active synchronous IPC/mutex wait-for edges (`nav_planner -> sensor_hub -> actuator_srv -> nav_planner` on `testdata/ipc_deadlock.kev`).
- **ISR Latency Analyzer:** Tracks `INTENTER`/`INTEXIT` durations per IRQ and flags spikes above `--isr-threshold-us` (default `50.0 us`).

### 3. `cmake-check` — QNX SDP 8.0 Toolchain & Preset Verifier
Implemented in `internal/cmakecheck/` to verify `.cmake` toolchain files and `CMakePresets.json`:
- Requires `CMAKE_SYSTEM_NAME QNX`, `qcc`, `q++` (rejecting deprecated `-lang-c++`), `gcc_ntoaarch64le` or `gcc_ntox86_64`, `QNX_TARGET` sysroot configuration, and clean `io-sock` targets.
- Ships ready-to-use templates in `templates/` (`qnx8-aarch64le.toolchain.cmake`, `qnx8-x86_64.toolchain.cmake`, `CMakePresets.json`) and a QNX 8.0 C demo (`examples/qnx8-rt-demo/`).

---

## Quick Start (Host CLI)

Requires **Go 1.24+** (verified with Go 1.27.4, zero third-party Go dependencies):

```bash
# Build CLI binary
go build -o neutrinoscope ./cmd/neutrinoscope

# 1. Lint QNX 8.0 mkifs .build files (human table, JSON, or SARIF 2.1.0)
./neutrinoscope ifs-lint testdata/qnx8_healthy.build
./neutrinoscope ifs-lint testdata/qnx7_legacy_broken.build
./neutrinoscope ifs-lint --format sarif testdata/qnx7_legacy_broken.build > ifs-results.sarif

# 2. Analyze binary QNX .kev trace fixtures
./neutrinoscope kev-analyze testdata/healthy_robotics.kev
./neutrinoscope kev-analyze testdata/priority_inversion.kev
./neutrinoscope kev-analyze --format json testdata/ipc_deadlock.kev

# 3. Validate QNX SDP 8.0 CMake toolchain & presets
./neutrinoscope cmake-check templates/qnx8-aarch64le.toolchain.cmake
./neutrinoscope cmake-check templates/CMakePresets.json
./neutrinoscope cmake-check testdata/legacy_qnx7.toolchain.cmake

# 4. Generate deterministic binary .kev fixtures
./neutrinoscope kev-gen --scenario priority_inversion --out /tmp/pi.kev
```

Add `--strict` on `ifs-lint`, `kev-analyze`, or `cmake-check` to exit with code `2` whenever errors/anomalies are found in CI.

---

## Verification & Honesty Scope

All host CLI binaries, Go unit/integration tests, race checks, static checks, cross-platform builds, and browser verification were executed and verified directly on **macOS arm64** (`go1.27.4`, `node v24.18.0`, headless Chrome):

- **Unit & Integration Tests:** `go test -v -race ./...` — **30 top-level tests (plus 9 subtests) passing** across `cmd/neutrinoscope`, `internal/ifslint`, `internal/kev`, and `internal/cmakecheck`.
- **Static Analysis:** `go vet ./...` — **0 issues**.
- **Cross-Platform Compilation:** `GOOS=linux GOARCH=amd64 go build ./cmd/neutrinoscope` and `GOOS=windows GOARCH=amd64 go build ./cmd/neutrinoscope` succeeded cleanly.
- **Target QNX Sample Code (`examples/qnx8-rt-demo/`):** Authored against QNX SDP 8.0 headers (`<sys/neutrino.h>`, `<sys/trace.h>`, `ChannelCreate_r`, `MsgSend`/`MsgReply`, `SCHED_SPORADIC`, `PTHREAD_PRIO_INHERIT`, `TraceEvent`) with documented `qcc`/`cmake`/`mkifs` commands in `CODELAB.md`. **No QNX target hardware or QNX SDP binary execution was mocked or fabricated on this macOS host.**

---

## Project Layout

```text
├── cmd/neutrinoscope/          # Go CLI entrypoint & CLI integration tests
├── internal/
│   ├── ifslint/                # mkifs .build lexer, AST parser, QNX 8.0 rules, SARIF 2.1.0
│   ├── kev/                    # Binary .kev parser, traceevent_t decoder, RTOS analyzer & fixture generator
│   └── cmakecheck/             # QNX SDP 8.0 CMake toolchain & preset validator
├── testdata/                   # Checked-in .build, .cmake, and binary .kev trace fixtures
├── templates/                  # QNX SDP 8.0 CMake toolchains & CMakePresets.json
├── examples/qnx8-rt-demo/      # Genuine QNX 8.0 C IPC + SCHED_SPORADIC + TraceEvent demo & .build file
├── docs/                       # GitHub Pages interactive .kev/.build workbench & Codelab
├── CODELAB.md                  # Reproducible hands-on QNX 8.0 diagnostics tutorial
└── SUBMISSION_PACK.md          # Devpost submission copy, URLs, and 2.5-min demo script
```
