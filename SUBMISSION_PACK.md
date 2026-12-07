# Devpost Submission Pack — QNX Global Hackathon (`qnx.devpost.com`)

## Target Tracks
- **Best of Developer Tooling & Host Tools ($4,000 / $2,000 Runner-Up)** — Host-based Go CLI + web workbench supporting QNX Neutrino 8.0 (`mkifs`, `tracelogger`, `cmake`/`qcc`/`q++`) across macOS, Linux, and Windows.
- **Best Codelab / Tutorial ($3,500)** — Complete reproducible hands-on diagnostics tutorial (`CODELAB.md`) + synchronized interactive web Codelab tab.
- **Grand Prize ($10,000)** eligibility.

---

## Copy-Paste Devpost Form Fields

### Project Name
`NeutrinoScope: QNX 8.0 Host Diagnostics CLI, Binary .kev Analyzer & Codelab`

### Elevator Pitch / Tagline (<= 200 chars)
`Zero-dependency Go host CLI & client-side binary .kev / mkifs .build workbench + Codelab that catches QNX 8.0 io-sock, secpol, priority inversion, and IPC deadlock bugs before target deploy.`

### Public Links
- **GitHub Repository:** `https://github.com/wwwaang3/neutrinoscope-qnx8`
- **Live Demo / Interactive Workbench & Codelab:** `https://wwwaang3.github.io/neutrinoscope-qnx8/`
- **Hands-On Codelab (`CODELAB.md`):** `https://github.com/wwwaang3/neutrinoscope-qnx8/blob/main/CODELAB.md`

### Built With (Tags)
`go`, `qnx`, `qnx-neutrino-8`, `rtos`, `cmake`, `sarif`, `javascript`, `svg`, `static-analysis`, `systems-programming`

### Project Description (About the Project)

#### Inspiration
Upgrading embedded robotics and automotive stacks to **QNX Neutrino 8.0 (SDP 8.0)** brings huge wins—modular `io-sock` networking, mandatory access control via `secpol`, and 64-bit `aarch64le`/`x86_64` execution—but buildfile regressions and RTOS timing bugs often slip past code review until engineers waste hours flashing target boards or debugging hung QEMU instances. We wanted a **zero-dependency, cross-platform host tool** that runs natively on macOS, Linux, and Windows CI runners *and* lets engineers inspect binary `.kev` traces directly in the browser.

#### What It Does
**NeutrinoScope** combines three host diagnostics engines in a pure Go stdlib CLI (`cmd/neutrinoscope`) with a matching client-side browser workbench (`docs/`):

1. **`ifs-lint` (QNX 8.0 `mkifs` `.build` Analyzer + SARIF 2.1.0):**
   - Full lexer and AST/section parser for `.bootstrap`, `[+script]`, attributes (`[perms=...]`, `[uid=...]`, `[type=link]`, `[autoso]`), and inline files `{...}`.
   - Detects QNX 7.x -> 8.0 breakages (`io-pkt`/`npm-*` -> `io-sock`), missing `secpol` or root services lacking privilege drops, `0777`/setuid modes, `tracelogger` without `procnto-smp-instr`, duplicate image paths, dangling symlinks, and missing `libc.so`/`libm.so`/`PATH=/proc/boot`.
   - Emits human tables, JSON, and **OASIS SARIF 2.1.0** for GitHub Code Scanning CI.
2. **`kev-analyze` (Binary QNX `.kev` Trace Parser & RTOS Verifier):**
   - Parses `TRACE_HEADER_BEGIN ... TRACE_HEADER_END`, `TRACE_SYSPAGE_LEN`, and 16-byte little-endian `traceevent_t` simple/combine packets (`_NTO_TRACE_THREAD`, `_NTO_TRACE_COMM`, `_NTO_TRACE_INTENTER`/`INTEXIT`, `_NTO_TRACE_SYSTEM`, `CONTROL:TIME` wraparound).
   - Pinpoints **L/M/H priority inversions** (exact thread priorities, mutex ID, and microsecond preemption window), **`MsgSend -> MsgReply` latency percentiles** (p50/p95/p99), **synchronous IPC wait-for deadlock cycles**, and **ISR latency spikes**.
3. **`cmake-check` (QNX SDP 8.0 Toolchain & Preset Verifier):**
   - Audits `.cmake` toolchain files and `CMakePresets.json` for `CMAKE_SYSTEM_NAME QNX`, `qcc`/`q++` (catching deprecated `-lang-c++`), `gcc_ntoaarch64le`/`gcc_ntox86_64`, and `QNX_TARGET` sysroot setup, alongside ready-to-use templates (`templates/`) and an RT QNX 8.0 C demo (`examples/qnx8-rt-demo/`).
4. **Interactive Web Workbench & Codelab (`docs/`):**
   - Parses the exact binary `.kev` fixtures (`healthy_robotics.kev`, `priority_inversion.kev`, `ipc_deadlock.kev`) or user-dropped `.kev` files client-side, rendering multi-core SVG Gantt timelines, IPC deadlock cycle graphs, and an interactive 4-step QNX 8.0 Codelab synchronized with `CODELAB.md`.

#### How We Built It & What We Verified
- **Go 1.27 (zero external dependencies)** for fast, deterministic cross-platform builds (`darwin/arm64`, `linux/amd64`, `windows/amd64`).
- **30 top-level Go tests (+9 subtests)** passing under `-race` (`go test -v -race ./...`) and **0 issues** from `go vet ./...`.
- **Headless Chrome verification** on both `1440x900` desktop and `390x844` mobile viewports with `0` console/runtime errors and `0` horizontal overflow.
- **Transparency note:** All CLI runs, binary `.kev`/`.build` fixture validation, and Go `-race` tests were verified on macOS arm64; `examples/qnx8-rt-demo/` ships real QNX 8.0 C IPC/`SCHED_SPORADIC`/`TraceEvent` source and build commands for target QNX SDP 8.0 execution without claiming unexecuted target runs.

---

## 2.5-Minute Demo Video Walkthrough Script

- **0:00 – 0:25 | Problem & Hook:**  
  Show terminal + browser workbench side by side. Explain why QNX 7 -> 8 migrations (`io-pkt` removal, `secpol`, `procnto-smp-instr`) and real-time priority inversions cost hours on target hardware—and introduce **NeutrinoScope**, a zero-dependency Go host CLI + browser workbench + Codelab.
- **0:25 – 0:55 | `ifs-lint` & SARIF 2.1.0 CI Gate:**  
  Run `neutrinoscope ifs-lint testdata/qnx7_legacy_broken.build` showing exact line/col errors (`QNX8-NET-001` `io-pkt-v6-hc`, `QNX8-TRACE-001` missing `procnto-smp-instr`, `QNX8-SEC-001` `0777`, `QNX8-IFS-002` dangling link). Then run `ifs-lint --strict testdata/qnx8_healthy.build` (`PASS`) and generate SARIF 2.1.0 (`--format sarif`).
- **0:55 – 1:35 | Binary `.kev` Trace Analysis (CLI + Web Gantt):**  
  Run `neutrinoscope kev-analyze testdata/priority_inversion.kev` showing `motor_ctrl (p58)` blocked `1840.0 us` on `sensor_bus_mtx` held by `can_logger (p12)` while `diag_compress (p25)` preempts. Switch to the live GitHub Pages workbench (`https://wwwaang3.github.io/neutrinoscope-qnx8/`), highlight the red `1840 us` inversion band in the multi-core SVG Gantt chart, then switch to `ipc_deadlock.kev` to show the `nav_planner -> sensor_hub -> actuator_srv` wait-for cycle graph and `142 us` IRQ 33 spike.
- **1:35 – 2:05 | `cmake-check` & QNX 8.0 C Demo:**  
  Run `neutrinoscope cmake-check testdata/legacy_qnx7.toolchain.cmake` vs `templates/qnx8-aarch64le.toolchain.cmake`, and highlight `examples/qnx8-rt-demo/src/main.c` showing `PTHREAD_PRIO_INHERIT`, `ChannelCreate_r`/`MsgSend`/`MsgReply`, `SCHED_SPORADIC`, and `TraceEvent`.
- **2:05 – 2:30 | Interactive Codelab & Wrap-Up:**  
  Walk through the 4-module **QNX 8.0 Diagnostics Codelab** tab (`CODELAB.md`), show `go test -v -race ./...` passing cleanly, and share the public GitHub repo & live Pages URL.
