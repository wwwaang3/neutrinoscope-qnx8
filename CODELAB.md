# QNX Neutrino 8.0 Host Diagnostics & Trace Codelab

**Duration:** ~25 minutes | **Target:** QNX Neutrino 8.0 (SDP 8.0) on `aarch64le` / `x86_64` | **Host OS:** macOS, Linux, or Windows  
**Interactive Companion:** [https://wwwaang3.github.io/neutrinoscope-qnx8/](https://wwwaang3.github.io/neutrinoscope-qnx8/) (Tab 3)

---

## What You Will Learn

By the end of this codelab, you will be able to:

1. Audit legacy QNX 7.x `mkifs` `.build` manifests for QNX 8.0 breaking changes (`io-sock` migration, `secpol` enforcement, least-privilege file modes, `procnto-smp-instr`, and symlink resolution).
2. Export **OASIS SARIF 2.1.0** findings from `ifs-lint` to gate pull requests in GitHub Code Scanning.
3. Verify QNX SDP 8.0 CMake cross-compilation toolchains (`qcc` / `q++`, `gcc_ntoaarch64le`, `CMakePresets.json`) before running builds.
4. Decode binary QNX `tracelogger` `.kev` files on your host (CLI or browser) to pinpoint **priority inversions**, **synchronous `MsgSend -> MsgReply` deadlock cycles**, and **ISR latency spikes**.
5. Remediate priority inversion in real QNX C code using `PTHREAD_PRIO_INHERIT`.

---

## Prerequisites

- **Go 1.24+** (verified on Go 1.27.4) — no third-party Go modules required.
- Optional for on-target compilation/execution: **QNX Software Development Platform (SDP) 8.0** (`qnxsdp-env.sh`) and a QNX 8.0 QEMU VM or ARM64 target board.

Clone and verify NeutrinoScope on your host:

```bash
git clone https://github.com/wwwaang3/neutrinoscope-qnx8.git
cd neutrinoscope-qnx8
go test -v -race ./...
go build -o neutrinoscope ./cmd/neutrinoscope
```

---

## Lab 1: Catching QNX 7.x -> 8.0 Breakages in `mkifs` `.build` Files

### Step 1.1: Inspect a broken migration buildfile
Open `testdata/qnx7_legacy_broken.build`. It contains several common mistakes teams hit when upgrading to QNX 8.0:
- Uses removed QNX 7.x `io-pkt-v6-hc` and `npm-tcpip.so` instead of modular `io-sock`.
- Uses `[perms=0777]` and `chmod 0777 /tmp` inside `[+script]`.
- Launches `tracelogger` while `.bootstrap` boots non-instrumented `procnto-smp` instead of `procnto-smp-instr`.
- Drops QNX 8.0 `secpol` (`secpolpush`) and invokes commands before `PATH=/proc/boot`.
- Stages duplicate `/proc/boot/lidar_fusion` destinations, a dangling `[type=link] /bin/sh=/proc/boot/missing_shell`, and omits `libc.so` / `libm.so`.

Run `ifs-lint`:

```bash
./neutrinoscope ifs-lint testdata/qnx7_legacy_broken.build
```

You should see `8 error(s), 7 warning(s)` pinpointing exact `line:col` locations and remediation steps.

### Step 1.2: Verify the repaired QNX 8.0 buildfile & emit SARIF 2.1.0
Compare against `testdata/qnx8_healthy.build` and `examples/qnx8-rt-demo/qnx8-app.build`:

```bash
./neutrinoscope ifs-lint --strict testdata/qnx8_healthy.build
./neutrinoscope ifs-lint --strict examples/qnx8-rt-demo/qnx8-app.build
```

Both exit `0` with `PASS: No QNX 8.0 image or security issues detected.`

To integrate into GitHub Code Scanning CI, generate SARIF 2.1.0:

```bash
./neutrinoscope ifs-lint --format sarif testdata/qnx7_legacy_broken.build > ifs-findings.sarif
```

> **Try it in the browser:** Open the **mkifs .build & SARIF Linter** tab on the [Live Workbench](https://wwwaang3.github.io/neutrinoscope-qnx8/), load *Broken QNX 7 -> 8 Migration*, fix one issue at a time, and download the updated `.sarif` file.

---

## Lab 2: Validating QNX SDP 8.0 CMake Toolchains

In QNX SDP 8.0, `qcc -lang-c++` is deprecated in favor of invoking `q++` directly, and 32-bit `armv7le` toolchains must migrate to 64-bit `gcc_ntoaarch64le` or `gcc_ntox86_64`.

Run `cmake-check` on the legacy fixture vs. the shipped QNX 8.0 templates:

```bash
./neutrinoscope cmake-check testdata/legacy_qnx7.toolchain.cmake
./neutrinoscope cmake-check --strict templates/qnx8-aarch64le.toolchain.cmake
./neutrinoscope cmake-check --strict templates/CMakePresets.json
```

If you have QNX SDP 8.0 installed locally, cross-compile `examples/qnx8-rt-demo` directly with our validated templates:

```bash
source $QNX_SDP_ROOT/qnxsdp-env.sh
cmake -B examples/qnx8-rt-demo/build/qnx8-aarch64le \
  -S examples/qnx8-rt-demo \
  -DCMAKE_TOOLCHAIN_FILE=templates/qnx8-aarch64le.toolchain.cmake \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build examples/qnx8-rt-demo/build/qnx8-aarch64le
```

Then assemble your QNX 8.0 boot image with `mkifs` (after generating your `secpol.bin`):

```bash
mkifs -v examples/qnx8-rt-demo/qnx8-app.build qnx8-rt-demo.ifs
```

---

## Lab 3: Detecting & Fixing L/M/H Priority Inversion in Binary `.kev` Traces

### Step 3.1: Understanding the binary `.kev` layout
A QNX `tracelogger` `.kev` capture contains three sections:
1. ASCII header (`TRACE_HEADER_BEGIN` ... `TRACE_HEADER_END`) declaring `TRACE_CYCLES_PER_SEC`, `TRACE_CPU_NUM`, `TRACE_ENCODING:: 16 byte events`, and `TRACE_SYSPAGE_LEN`.
2. Binary `syspage` dump (`TRACE_SYSPAGE_LEN` bytes).
3. Continuous stream of 16-byte little-endian `traceevent_t` structures (`header` + `data[3]`), spanning simple (`_TRACE_STRUCT_S`) and multi-packet combine (`_TRACE_STRUCT_CB` / `CC` / `CE`) events across `_NTO_TRACE_THREAD`, `_NTO_TRACE_COMM`, `_NTO_TRACE_INTENTER`, `_NTO_TRACE_INTEXIT`, and `_NTO_TRACE_SYSTEM`.

### Step 3.2: Diagnose `testdata/priority_inversion.kev`
Run `kev-analyze`:

```bash
./neutrinoscope kev-analyze testdata/priority_inversion.kev
```

Observed diagnostic:
- `can_logger` (priority `12`, `SCHED_RR`) acquires `sensor_bus_mtx`.
- `motor_ctrl` (priority `58`, `SCHED_FIFO`) blocks on `sensor_bus_mtx` at `310.00 us`.
- Medium-priority `diag_compress` (priority `25`, `SCHED_RR`) preempts `can_logger` until `2150.00 us`.
- **Result:** High-priority `motor_ctrl` suffers a **`1840.00 us` unbounded priority inversion**!

### Step 3.3: Fix in QNX 8.0 C Code (`examples/qnx8-rt-demo/src/main.c`)
Always initialize shared QNX mutexes with priority inheritance enabled:

```c
pthread_mutexattr_t attr;
pthread_mutexattr_init(&attr);
pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_INHERIT);
pthread_mutex_init(&ctx.shared_bus_lock, &attr);
pthread_mutexattr_destroy(&attr);
```

With `PTHREAD_PRIO_INHERIT`, the kernel transiently boosts `can_logger` to priority `58` while `motor_ctrl` waits, preventing `diag_compress` (`p25`) from preempting the mutex holder.

Compare against the healthy 4-core trace:

```bash
./neutrinoscope kev-analyze --strict testdata/healthy_robotics.kev
```

`healthy_robotics.kev` confirms `0` priority inversions, `20` completed RPCs (`p50=18.50 us`, `p99=22.40 us`), and `IRQ 27` max latency `9.50 us`.

---

## Lab 4: Catching Synchronous `MsgSend` Deadlocks & ISR Spikes

In QNX Neutrino, synchronous `MsgSend() -> MsgReceive() -> MsgReply()` IPC gives natural flow control—unless services call each other in a cycle.

Inspect `testdata/ipc_deadlock.kev` with a `50 us` ISR ceiling:

```bash
./neutrinoscope kev-analyze --isr-threshold-us 50 testdata/ipc_deadlock.kev
```

NeutrinoScope detects:
1. **Wait-for Deadlock Cycle:** `nav_planner -> sensor_hub -> actuator_srv -> nav_planner`.
2. **ISR Latency Outlier:** `IRQ 33` took `142.00 us` (`> 50.0 us` threshold).

**Remediation Checklist:**
- Break synchronous `MsgSend` cycles by converting status notifications to non-blocking **QNX pulses** (`MsgSendPulse`) or ordering service hierarchies strictly DAG-wise.
- Keep `InterruptAttach` / `InterruptAttachEvent` ISR handlers minimal and defer heavy work to a high-priority Interrupt Service Thread (IST).

---

## Appendix: Capturing `.kev` Traces on QNX 8.0 Hardware / QEMU

1. Ensure your `.bootstrap` in `mkifs` boots **`procnto-smp-instr`** (verified by `neutrinoscope ifs-lint`).
2. Start `tracelogger` in daemon or bounded capture mode on target:
   ```sh
   tracelogger -n 1 -s 5 -d /tmp/capture.kev
   ```
3. Transfer `/tmp/capture.kev` to your macOS/Linux/Windows host and analyze immediately with either:
   - `./neutrinoscope kev-analyze /path/to/capture.kev`
   - Drag-and-drop into the [NeutrinoScope Web Analyzer](https://wwwaang3.github.io/neutrinoscope-qnx8/) (100% client-side; trace files never leave your browser).
