package kev

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHeaderPackingRoundTrip(t *testing.T) {
	hdr := PackHeader(StructCombineBegin, 3, ClassSystem, EvSysThreadName)
	st, cpu, class, ev := UnpackHeader(hdr)
	if st != StructCombineBegin || cpu != 3 || class != ClassSystem || ev != EvSysThreadName {
		t.Fatalf("unexpected unpacked header: st=%v cpu=%d class=%v ev=%d", st, cpu, class, ev)
	}

	tidWord := PackThreadID(42, 7)
	pid, tid := UnpackThreadID(tidWord)
	if pid != 42 || tid != 7 {
		t.Fatalf("unexpected pid/tid: %d:%d", pid, tid)
	}

	meta := PackThreadMeta(SchedSporadic, 55, 0x1234)
	pol, prio, tgt := UnpackThreadMeta(meta)
	if pol != SchedSporadic || prio != 55 || tgt != 0x1234 {
		t.Fatalf("unexpected meta: %v %d 0x%x", pol, prio, tgt)
	}
}

func TestEncodeDecodeRoundTripAndCombineEvents(t *testing.T) {
	tb := newTraceBuilder(100_000_000)
	tb.addThreadName(1, 0, 77, 2, SchedFIFO, 49, "perception_node")
	tb.threadEv(1, 100, EvThreadRunning, 77, 2, SchedFIFO, 49, 0)
	tb.threadEv(1, 250, EvThreadReady, 77, 2, SchedFIFO, 49, 0)

	rawBytes := EncodeKEV(TraceHeader{
		FileName:     "roundtrip.kev",
		CyclesPerSec: 100_000_000,
		CPUNum:       2,
		SysName:      "QNX",
		SysRelease:   "8.0.0",
		Machine:      "aarch64le",
	}, nil, tb.events)

	tl, err := ParseBytes(rawBytes)
	if err != nil {
		t.Fatalf("ParseBytes failed: %v", err)
	}
	if tl.Header.FileName != "roundtrip.kev" || tl.Header.CPUNum != 2 {
		t.Fatalf("unexpected header: %+v", tl.Header)
	}
	if len(tl.Events) != 3 {
		t.Fatalf("expected 3 decoded events (1 combined + 2 simple), got %d", len(tl.Events))
	}
	rep := Analyze(tl, AnalysisOptions{})
	if len(rep.Threads) != 1 || rep.Threads[0].Name != "perception_node" || rep.Threads[0].RunningUs != 150.0 {
		t.Fatalf("unexpected thread metrics: %+v", rep.Threads)
	}
}

func TestTimestampWraparoundAndControlTime(t *testing.T) {
	events := []RawTraceEvent{
		{
			Header: PackHeader(StructSimple, 0, ClassControl, EvControlTime),
			Data:   [3]uint32{0xfffffff0, 0, 0}, // near 32-bit wrap at epoch 0
		},
		{
			Header: PackHeader(StructSimple, 0, ClassThread, EvThreadRunning),
			Data:   [3]uint32{0xfffffff0, PackThreadID(10, 1), PackThreadMeta(SchedFIFO, 50, 0)},
		},
		{
			Header: PackHeader(StructSimple, 0, ClassThread, EvThreadReady),
			Data:   [3]uint32{0x000003d8, PackThreadID(10, 1), PackThreadMeta(SchedFIFO, 50, 0)}, // wrapped +1000 cycles = +10 us at 100 MHz
		},
	}

	raw := EncodeKEV(TraceHeader{
		FileName:     "wrap.kev",
		CyclesPerSec: 100_000_000,
		CPUNum:       1,
	}, nil, events)

	tl, err := ParseBytes(raw)
	if err != nil {
		t.Fatalf("ParseBytes wraparound failed: %v", err)
	}
	if tl.DurationUs != 10.0 {
		t.Fatalf("expected wraparound duration 10.0 us, got %.2f", tl.DurationUs)
	}
}

func TestCorruptHeaderAndTruncatedStreamRejections(t *testing.T) {
	valid := buildHealthyRoboticsFixture()

	cases := []struct {
		name    string
		payload []byte
		wantErr string
	}{
		{
			name:    "empty",
			payload: nil,
			wantErr: "empty .kev",
		},
		{
			name:    "missing_header_begin",
			payload: []byte("NOT_A_KEV_FILE"),
			wantErr: "missing TRACE_HEADER_BEGIN",
		},
		{
			name:    "missing_header_end",
			payload: []byte("TRACE_HEADER_BEGIN\nTRACE_CYCLES_PER_SEC:: 1000\n"),
			wantErr: "missing TRACE_HEADER_END",
		},
		{
			name:    "missing_cycles_per_sec",
			payload: []byte("TRACE_HEADER_BEGIN\nTRACE_CPU_NUM:: 2\nTRACE_LITTLE_ENDIAN:: TRUE\nTRACE_HEADER_END\n"),
			wantErr: "TRACE_CYCLES_PER_SEC",
		},
		{
			name:    "big_endian_unsupported",
			payload: []byte("TRACE_HEADER_BEGIN\nTRACE_CYCLES_PER_SEC:: 1000\nTRACE_CPU_NUM:: 2\nTRACE_LITTLE_ENDIAN:: FALSE\nTRACE_HEADER_END\n"),
			wantErr: "endianness",
		},
		{
			name:    "truncated_event_stream",
			payload: valid[:len(valid)-5],
			wantErr: "multiple of 16-byte",
		},
		{
			name:    "truncated_syspage",
			payload: []byte("TRACE_HEADER_BEGIN\nTRACE_CYCLES_PER_SEC:: 1000\nTRACE_CPU_NUM:: 1\nTRACE_LITTLE_ENDIAN:: TRUE\nTRACE_SYSPAGE_LEN:: 512\nTRACE_HEADER_END\nshort"),
			wantErr: "truncated .kev syspage",
		},
		{
			name: "orphan_combine_continue",
			payload: EncodeKEV(TraceHeader{CyclesPerSec: 100_000_000, CPUNum: 1}, nil, []RawTraceEvent{
				{Header: PackHeader(StructCombineContinue, 0, ClassSystem, EvSysThreadName)},
			}),
			wantErr: "without combine begin",
		},
		{
			name: "unterminated_combine",
			payload: EncodeKEV(TraceHeader{CyclesPerSec: 100_000_000, CPUNum: 1}, nil, []RawTraceEvent{
				{Header: PackHeader(StructCombineBegin, 0, ClassSystem, EvSysThreadName)},
			}),
			wantErr: "unterminated combine",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseBytes(tc.payload)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestHealthyRoboticsFixture(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "healthy_robotics.kev"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	tl, err := ParseBytes(data)
	if err != nil {
		t.Fatalf("ParseBytes: %v", err)
	}
	rep := Analyze(tl, AnalysisOptions{ISRThresholdUs: 50})
	if !rep.Healthy {
		t.Fatalf("expected healthy_robotics.kev to be healthy; inversions=%d deadlocks=%d",
			len(rep.PriorityInversions), len(rep.DeadlockCycles))
	}
	if rep.IPCLatency.CompletedRPCs != 20 || rep.IPCLatency.PendingRPCs != 0 {
		t.Fatalf("expected 20 completed RPCs, got %+v", rep.IPCLatency)
	}
	if len(rep.ISRStats) != 1 || rep.ISRStats[0].IRQ != 27 || rep.ISRStats[0].Spikes != 0 {
		t.Fatalf("unexpected ISR stats: %+v", rep.ISRStats)
	}
}

func TestPriorityInversionDetector(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "priority_inversion.kev"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	tl, err := ParseBytes(data)
	if err != nil {
		t.Fatalf("ParseBytes: %v", err)
	}
	rep := Analyze(tl, AnalysisOptions{})
	if rep.Healthy {
		t.Fatalf("expected priority_inversion.kev to flag Healthy=false")
	}
	if len(rep.PriorityInversions) != 1 {
		t.Fatalf("expected 1 priority inversion, got %d", len(rep.PriorityInversions))
	}
	pi := rep.PriorityInversions[0]
	if pi.HighThread != "motor_ctrl" || pi.MediumThread != "diag_compress" || pi.LowThread != "can_logger" {
		t.Fatalf("unexpected inversion participants: %+v", pi)
	}
	if pi.MutexName != "sensor_bus_mtx" || pi.DurationUs != 1840.0 {
		t.Fatalf("unexpected inversion details: mutex=%s dur=%.2f", pi.MutexName, pi.DurationUs)
	}
}

func TestNoFalsePositiveInversionWithoutMediumPreemption(t *testing.T) {
	tb := newTraceBuilder(100_000_000)
	tb.addThreadName(0, 0, 10, 1, SchedFIFO, 50, "high_task")
	tb.addThreadName(0, 0, 11, 1, SchedRR, 10, "low_task")
	tb.addMutexName(0, 0, 0x301, "clean_mtx")

	tb.threadEv(0, 10, EvThreadRunning, 11, 1, SchedRR, 10, 0)
	tb.threadEv(0, 20, EvThreadMutexAcquire, 11, 1, SchedRR, 10, 0x301)
	tb.threadEv(0, 30, EvThreadRunning, 10, 1, SchedFIFO, 50, 0)
	tb.threadEv(0, 40, EvThreadBlockedMutex, 10, 1, SchedFIFO, 50, 0x301)
	// Low finishes immediately without medium preemption
	tb.threadEv(0, 50, EvThreadRunning, 11, 1, SchedRR, 10, 0)
	tb.threadEv(0, 60, EvThreadMutexRelease, 11, 1, SchedRR, 10, 0x301)

	tl, err := ParseBytes(EncodeKEV(TraceHeader{CyclesPerSec: 100_000_000, CPUNum: 1}, nil, tb.events))
	if err != nil {
		t.Fatalf("ParseBytes: %v", err)
	}
	rep := Analyze(tl, AnalysisOptions{})
	if len(rep.PriorityInversions) != 0 {
		t.Fatalf("expected 0 inversions without medium preemption, got %+v", rep.PriorityInversions)
	}
}

func TestIPCDeadlockCycleDetector(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "ipc_deadlock.kev"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	tl, err := ParseBytes(data)
	if err != nil {
		t.Fatalf("ParseBytes: %v", err)
	}
	rep := Analyze(tl, AnalysisOptions{ISRThresholdUs: 50})
	if rep.Healthy {
		t.Fatalf("expected ipc_deadlock.kev Healthy=false")
	}
	if len(rep.DeadlockCycles) != 1 {
		t.Fatalf("expected 1 deadlock cycle, got %d", len(rep.DeadlockCycles))
	}
	if len(rep.DeadlockCycles[0].Nodes) != 4 {
		t.Fatalf("expected 3-node closed cycle (4 entries start..start), got %+v", rep.DeadlockCycles[0].Nodes)
	}
	if rep.MaxISRLatencyUs != 142.0 || len(rep.ISRStats) != 1 || rep.ISRStats[0].Spikes != 1 {
		t.Fatalf("expected ISR spike 142.0 us on IRQ 33, got %+v", rep.ISRStats)
	}
}

func TestIPCLatencyPercentilesAccuracy(t *testing.T) {
	stats := computeIPCPercentiles([]float64{10, 20, 30, 40, 100}, 1)
	if stats.CompletedRPCs != 5 || stats.PendingRPCs != 1 || stats.MinUs != 10 || stats.P50Us != 30 || stats.MaxUs != 100 {
		t.Fatalf("unexpected percentile summary: %+v", stats)
	}
	if stats.P99Us <= stats.P95Us || stats.P99Us > 100 {
		t.Fatalf("expected monotonic p95/p99 percentiles, got p95=%.2f p99=%.2f", stats.P95Us, stats.P99Us)
	}
}

func TestThreadCPUShareAndDispatchCounts(t *testing.T) {
	tb := newTraceBuilder(100_000_000)
	tb.addThreadName(0, 0, 1, 1, SchedFIFO, 40, "worker_a")
	tb.addThreadName(0, 0, 2, 1, SchedRR, 20, "worker_b")

	tb.threadEv(0, 0, EvThreadRunning, 1, 1, SchedFIFO, 40, 0)
	tb.threadEv(0, 600, EvThreadRunning, 2, 1, SchedRR, 20, 0)
	tb.threadEv(0, 1000, EvThreadReady, 2, 1, SchedRR, 20, 0)

	tl, err := ParseBytes(EncodeKEV(TraceHeader{CyclesPerSec: 100_000_000, CPUNum: 1}, nil, tb.events))
	if err != nil {
		t.Fatalf("ParseBytes: %v", err)
	}
	rep := Analyze(tl, AnalysisOptions{})
	if len(rep.Threads) != 2 {
		t.Fatalf("expected 2 threads, got %d", len(rep.Threads))
	}
	if rep.Threads[0].Name != "worker_a" || rep.Threads[0].CPUSharePct != 60.0 || rep.Threads[0].Dispatches != 1 {
		t.Fatalf("unexpected worker_a stats: %+v", rep.Threads[0])
	}
	if rep.Threads[1].Name != "worker_b" || rep.Threads[1].CPUSharePct != 40.0 {
		t.Fatalf("unexpected worker_b stats: %+v", rep.Threads[1])
	}
}

func TestDeterministicFixtureBytes(t *testing.T) {
	a, err := GenerateScenario(ScenarioPriorityInversion)
	if err != nil {
		t.Fatalf("GenerateScenario 1: %v", err)
	}
	b, err := GenerateScenario(ScenarioPriorityInversion)
	if err != nil {
		t.Fatalf("GenerateScenario 2: %v", err)
	}
	if !bytes.Equal(a, b) {
		t.Fatalf("fixture generation is non-deterministic")
	}
	if _, err := GenerateScenario("nonexistent"); err == nil {
		t.Fatalf("expected error on unknown scenario")
	}
}
