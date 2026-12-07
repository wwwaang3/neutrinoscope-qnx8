package kev

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
)

// FixtureScenario names built-in deterministic QNX 8.0 .kev scenarios.
type FixtureScenario string

const (
	ScenarioHealthyRobotics   FixtureScenario = "healthy_robotics"
	ScenarioPriorityInversion FixtureScenario = "priority_inversion"
	ScenarioIPCDeadlock       FixtureScenario = "ipc_deadlock"
)

// EncodeKEV builds a valid binary .kev file buffer matching QNX tracelogger structure.
func EncodeKEV(hdr TraceHeader, syspage []byte, events []RawTraceEvent) []byte {
	if hdr.CyclesPerSec == 0 {
		hdr.CyclesPerSec = 100_000_000 // 100 MHz ARM generic timer
	}
	if hdr.CPUNum <= 0 {
		hdr.CPUNum = 4
	}
	if hdr.SyspageLen == 0 {
		if len(syspage) > 0 {
			hdr.SyspageLen = len(syspage)
		} else {
			syspage = buildSyntheticSyspage(hdr.CPUNum)
			hdr.SyspageLen = len(syspage)
		}
	}

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "%s\n", headerBeginMarker)
	fmt.Fprintf(&buf, "TRACE_FILE_NAME:: %s\n", defaultStr(hdr.FileName, "trace.kev"))
	fmt.Fprintf(&buf, "TRACE_DATE:: %s\n", defaultStr(hdr.Date, "Mon Dec 07 12:00:00 2026"))
	fmt.Fprintf(&buf, "TRACE_VER_MAJOR:: %d\n", maxInt(hdr.VerMajor, 1))
	fmt.Fprintf(&buf, "TRACE_VER_MINOR:: %02d\n", maxInt(hdr.VerMinor, 1))
	fmt.Fprintf(&buf, "TRACE_LITTLE_ENDIAN:: TRUE\n")
	fmt.Fprintf(&buf, "TRACE_ENCODING:: 16 byte events\n")
	fmt.Fprintf(&buf, "TRACE_BOOT_DATE:: %s\n", defaultStr(hdr.BootDate, "Mon Dec 07 11:58:10 2026"))
	fmt.Fprintf(&buf, "TRACE_CYCLES_PER_SEC:: %d\n", hdr.CyclesPerSec)
	fmt.Fprintf(&buf, "TRACE_CPU_NUM:: %d\n", hdr.CPUNum)
	fmt.Fprintf(&buf, "TRACE_SYSNAME:: %s\n", defaultStr(hdr.SysName, "QNX"))
	fmt.Fprintf(&buf, "TRACE_NODENAME:: %s\n", defaultStr(hdr.NodeName, "qnx8-aarch64-target"))
	fmt.Fprintf(&buf, "TRACE_SYS_RELEASE:: %s\n", defaultStr(hdr.SysRelease, "8.0.0"))
	fmt.Fprintf(&buf, "TRACE_MACHINE:: %s\n", defaultStr(hdr.Machine, "aarch64le"))
	fmt.Fprintf(&buf, "TRACE_SYSPAGE_LEN:: %d\n", hdr.SyspageLen)
	if hdr.TraceloggerArgs != "" {
		fmt.Fprintf(&buf, "TRACE_TRACELOGGER_ARGS:: %s\n", hdr.TraceloggerArgs)
	}
	fmt.Fprintf(&buf, "%s\n", headerEndMarker)

	if len(syspage) < hdr.SyspageLen {
		padded := make([]byte, hdr.SyspageLen)
		copy(padded, syspage)
		syspage = padded
	}
	buf.Write(syspage[:hdr.SyspageLen])

	var rec [16]byte
	for _, ev := range events {
		binary.LittleEndian.PutUint32(rec[0:4], ev.Header)
		binary.LittleEndian.PutUint32(rec[4:8], ev.Data[0])
		binary.LittleEndian.PutUint32(rec[8:12], ev.Data[1])
		binary.LittleEndian.PutUint32(rec[12:16], ev.Data[2])
		buf.Write(rec[:])
	}
	return buf.Bytes()
}

// GenerateScenario produces deterministic binary .kev bytes for any built-in scenario.
func GenerateScenario(s FixtureScenario) ([]byte, error) {
	switch s {
	case ScenarioHealthyRobotics:
		return buildHealthyRoboticsFixture(), nil
	case ScenarioPriorityInversion:
		return buildPriorityInversionFixture(), nil
	case ScenarioIPCDeadlock:
		return buildIPCDeadlockFixture(), nil
	default:
		return nil, fmt.Errorf("unknown fixture scenario %q", s)
	}
}

func buildSyntheticSyspage(cpus int) []byte {
	b := make([]byte, 128)
	copy(b[0:16], []byte("QNX8SYSPAGE\x00"))
	binary.LittleEndian.PutUint32(b[16:20], 128)
	binary.LittleEndian.PutUint32(b[20:24], uint32(cpus))
	binary.LittleEndian.PutUint32(b[24:28], 0x00080000) // QNX 8.0 marker
	return b
}

type traceBuilder struct {
	cyclesPerUs uint64
	events      []RawTraceEvent
}

func newTraceBuilder(cyclesPerSec uint64) *traceBuilder {
	return &traceBuilder{
		cyclesPerUs: cyclesPerSec / 1_000_000,
	}
}

func (b *traceBuilder) cyc(us float64) uint32 {
	return uint32(uint64(us * float64(b.cyclesPerUs)))
}

func (b *traceBuilder) addSimple(cpu uint8, us float64, class EventClass, ev uint16, d1, d2 uint32) {
	b.events = append(b.events, RawTraceEvent{
		Header: PackHeader(StructSimple, cpu, class, ev),
		Data:   [3]uint32{b.cyc(us), d1, d2},
	})
}

func (b *traceBuilder) addThreadName(cpu uint8, us float64, pid, tid uint16, policy SchedPolicy, prio uint8, name string) {
	words := encodeASCIIWords(name, 4) // 16 chars
	b.events = append(b.events,
		RawTraceEvent{
			Header: PackHeader(StructCombineBegin, cpu, ClassSystem, EvSysThreadName),
			Data:   [3]uint32{b.cyc(us), PackThreadID(pid, tid), PackThreadMeta(policy, prio, 0)},
		},
		RawTraceEvent{
			Header: PackHeader(StructCombineContinue, cpu, ClassSystem, EvSysThreadName),
			Data:   [3]uint32{words[0], words[1], words[2]},
		},
		RawTraceEvent{
			Header: PackHeader(StructCombineEnd, cpu, ClassSystem, EvSysThreadName),
			Data:   [3]uint32{words[3], 0, 0},
		},
	)
}

func (b *traceBuilder) addMutexName(cpu uint8, us float64, mutexID uint16, name string) {
	words := encodeASCIIWords(name, 4)
	b.events = append(b.events,
		RawTraceEvent{
			Header: PackHeader(StructCombineBegin, cpu, ClassSystem, EvSysMutexName),
			Data:   [3]uint32{b.cyc(us), uint32(mutexID), words[0]},
		},
		RawTraceEvent{
			Header: PackHeader(StructCombineEnd, cpu, ClassSystem, EvSysMutexName),
			Data:   [3]uint32{words[1], words[2], words[3]},
		},
	)
}

func (b *traceBuilder) threadEv(cpu uint8, us float64, ev uint16, pid, tid uint16, policy SchedPolicy, prio uint8, target uint16) {
	b.addSimple(cpu, us, ClassThread, ev, PackThreadID(pid, tid), PackThreadMeta(policy, prio, target))
}

func (b *traceBuilder) commEv(cpu uint8, us float64, ev uint16, srcPid, srcTid, dstPid, dstMeta uint16) {
	b.addSimple(cpu, us, ClassComm, ev, PackThreadID(srcPid, srcTid), PackThreadID(dstPid, dstMeta))
}

func buildHealthyRoboticsFixture() []byte {
	const cps = 100_000_000
	tb := newTraceBuilder(cps)

	// Register thread & mutex metadata via combine events
	tb.addThreadName(0, 0, 1, 1, SchedFIFO, 0, "idle_c0")
	tb.addThreadName(0, 1, 10, 1, SchedSporadic, 55, "motor_ctrl")
	tb.addThreadName(1, 1, 12, 1, SchedFIFO, 42, "lidar_fusion")
	tb.addThreadName(2, 1, 14, 1, SchedRR, 30, "io-sock")
	tb.addThreadName(3, 1, 16, 1, SchedRR, 22, "telemetry_tx")
	tb.addMutexName(0, 2, 0x101, "pose_ring_mtx")

	// Start initial execution
	tb.threadEv(0, 10, EvThreadRunning, 10, 1, SchedSporadic, 55, 0)
	tb.threadEv(1, 12, EvThreadRunning, 12, 1, SchedFIFO, 42, 0)
	tb.threadEv(2, 15, EvThreadRunning, 14, 1, SchedRR, 30, 0)
	tb.threadEv(3, 20, EvThreadRunning, 16, 1, SchedRR, 22, 0)

	// Multiple deterministic IPC RPC loops (lidar_fusion -> motor_ctrl, motor_ctrl -> io-sock)
	for cycle := 0; cycle < 10; cycle++ {
		base := float64(100 + cycle*400)
		// Fast hardware timer IRQ 27 on CPU 0 (< 12 us)
		tb.addSimple(0, base, ClassIntEnter, EvIntEnter, 27, 0x80100)
		tb.addSimple(0, base+9.5, ClassIntExit, EvIntExit, 27, 0)

		// lidar_fusion acquires mutex briefly, releases cleanly
		tb.threadEv(1, base+15, EvThreadMutexAcquire, 12, 1, SchedFIFO, 42, 0x101)
		tb.threadEv(1, base+27, EvThreadMutexRelease, 12, 1, SchedFIFO, 42, 0x101)

		// lidar_fusion -> motor_ctrl MsgSend/Receive/Reply (14 us - 22 us latency)
		tb.commEv(1, base+40, EvCommMsgSend, 12, 1, 10, 1)
		tb.threadEv(1, base+41, EvThreadBlockedSend, 12, 1, SchedFIFO, 42, 1)
		tb.commEv(0, base+44, EvCommMsgReceive, 10, 1, 12, 1)
		rpcLat := 14.0 + float64(cycle%5)*2.1
		tb.commEv(0, base+40+rpcLat, EvCommMsgReply, 10, 1, 12, 1)
		tb.threadEv(1, base+41+rpcLat, EvThreadRunning, 12, 1, SchedFIFO, 42, 0)

		// telemetry_tx -> io-sock MsgSend/Reply (~18 us)
		tb.commEv(3, base+120, EvCommMsgSend, 16, 1, 14, 1)
		tb.threadEv(3, base+121, EvThreadBlockedSend, 16, 1, SchedRR, 22, 1)
		tb.commEv(2, base+125, EvCommMsgReceive, 14, 1, 16, 1)
		tb.commEv(2, base+138.5, EvCommMsgReply, 14, 1, 16, 1)
		tb.threadEv(3, base+140, EvThreadRunning, 16, 1, SchedRR, 22, 0)
	}

	// Graceful trace end at 4500 us
	tb.threadEv(0, 4500, EvThreadReady, 10, 1, SchedSporadic, 55, 0)
	tb.threadEv(1, 4500, EvThreadReady, 12, 1, SchedFIFO, 42, 0)
	tb.threadEv(2, 4500, EvThreadReady, 14, 1, SchedRR, 30, 0)
	tb.threadEv(3, 4500, EvThreadReady, 16, 1, SchedRR, 22, 0)

	hdr := TraceHeader{
		FileName:        "healthy_robotics.kev",
		CyclesPerSec:    cps,
		CPUNum:          4,
		SysName:         "QNX",
		NodeName:        "amr-ctrl-qnx8",
		SysRelease:      "8.0.0",
		Machine:         "aarch64le",
		TraceloggerArgs: "tracelogger -n 1 -s 5 -d /tmp/healthy_robotics.kev",
	}
	return EncodeKEV(hdr, nil, tb.events)
}

func buildPriorityInversionFixture() []byte {
	const cps = 100_000_000
	tb := newTraceBuilder(cps)

	tb.addThreadName(0, 0, 20, 1, SchedFIFO, 58, "motor_ctrl")
	tb.addThreadName(0, 1, 21, 1, SchedRR, 25, "diag_compress")
	tb.addThreadName(0, 2, 22, 1, SchedRR, 12, "can_logger")
	tb.addThreadName(1, 2, 23, 1, SchedRR, 30, "io-sock")
	tb.addMutexName(0, 3, 0x204, "sensor_bus_mtx")

	// Normal baseline RPC on CPU 1
	tb.threadEv(1, 20, EvThreadRunning, 23, 1, SchedRR, 30, 0)
	tb.addSimple(1, 50, ClassIntEnter, EvIntEnter, 27, 0x90000)
	tb.addSimple(1, 61.5, ClassIntExit, EvIntExit, 27, 0)

	// Classic L/M/H Priority Inversion on CPU 0:
	// 1. Low-priority can_logger (p12) runs and acquires sensor_bus_mtx at 200 us
	tb.threadEv(0, 100, EvThreadRunning, 22, 1, SchedRR, 12, 0)
	tb.threadEv(0, 200, EvThreadMutexAcquire, 22, 1, SchedRR, 12, 0x204)

	// 2. High-priority motor_ctrl (p58) preempts at 280 us, tries mutex at 310 us -> BLOCKS on sensor_bus_mtx!
	tb.threadEv(0, 280, EvThreadRunning, 20, 1, SchedFIFO, 58, 0)
	tb.threadEv(0, 310, EvThreadBlockedMutex, 20, 1, SchedFIFO, 58, 0x204)

	// 3. Scheduler resumes can_logger briefly, then Medium-priority diag_compress (p25) wakes and preempts can_logger at 340 us!
	tb.threadEv(0, 315, EvThreadRunning, 22, 1, SchedRR, 12, 0)
	tb.threadEv(0, 340, EvThreadRunning, 21, 1, SchedRR, 25, 0)

	// 4. diag_compress hogs CPU 0 until 2120 us while motor_ctrl starves!
	tb.threadEv(0, 2120, EvThreadReady, 21, 1, SchedRR, 25, 0)
	tb.threadEv(0, 2125, EvThreadRunning, 22, 1, SchedRR, 12, 0)
	tb.threadEv(0, 2150, EvThreadMutexRelease, 22, 1, SchedRR, 12, 0x204)

	// 5. motor_ctrl finally unblocks and acquires mutex at 2155 us (1840 us inversion window!)
	tb.threadEv(0, 2155, EvThreadRunning, 20, 1, SchedFIFO, 58, 0)
	tb.threadEv(0, 2156, EvThreadMutexAcquire, 20, 1, SchedFIFO, 58, 0x204)
	tb.threadEv(0, 2320, EvThreadMutexRelease, 20, 1, SchedFIFO, 58, 0x204)

	// Healthy MsgSend/Reply after recovery
	tb.commEv(0, 2400, EvCommMsgSend, 20, 1, 23, 1)
	tb.commEv(1, 2422, EvCommMsgReply, 23, 1, 20, 1)
	tb.threadEv(0, 2600, EvThreadReady, 20, 1, SchedFIFO, 58, 0)
	tb.threadEv(1, 2600, EvThreadReady, 23, 1, SchedRR, 30, 0)

	hdr := TraceHeader{
		FileName:        "priority_inversion.kev",
		CyclesPerSec:    cps,
		CPUNum:          4,
		SysName:         "QNX",
		NodeName:        "amr-ctrl-qnx8",
		SysRelease:      "8.0.0",
		Machine:         "aarch64le",
		TraceloggerArgs: "tracelogger -n 1 -s 3 -d /tmp/priority_inversion.kev",
	}
	return EncodeKEV(hdr, nil, tb.events)
}

func buildIPCDeadlockFixture() []byte {
	const cps = 100_000_000
	tb := newTraceBuilder(cps)

	tb.addThreadName(0, 0, 30, 1, SchedFIFO, 45, "nav_planner")
	tb.addThreadName(1, 0, 31, 1, SchedFIFO, 44, "sensor_hub")
	tb.addThreadName(2, 0, 32, 1, SchedFIFO, 43, "actuator_srv")

	// Start threads
	tb.threadEv(0, 20, EvThreadRunning, 30, 1, SchedFIFO, 45, 0)
	tb.threadEv(1, 25, EvThreadRunning, 31, 1, SchedFIFO, 44, 0)
	tb.threadEv(2, 30, EvThreadRunning, 32, 1, SchedFIFO, 43, 0)

	// Two clean RPCs first so percentiles are populated
	tb.commEv(0, 100, EvCommMsgSend, 30, 1, 31, 1)
	tb.commEv(1, 118, EvCommMsgReply, 31, 1, 30, 1)
	tb.commEv(1, 160, EvCommMsgSend, 31, 1, 32, 1)
	tb.commEv(2, 189, EvCommMsgReply, 32, 1, 31, 1)

	// ISR latency spike on IRQ 33 (142 us > 50 us threshold)
	tb.addSimple(0, 250, ClassIntEnter, EvIntEnter, 33, 0xa0040)
	tb.addSimple(0, 392, ClassIntExit, EvIntExit, 33, 0)

	// Circular MsgSend deadlock: nav_planner -> sensor_hub -> actuator_srv -> nav_planner
	tb.commEv(0, 500, EvCommMsgSend, 30, 1, 31, 1)
	tb.threadEv(0, 502, EvThreadBlockedSend, 30, 1, SchedFIFO, 45, 1)

	tb.commEv(1, 520, EvCommMsgSend, 31, 1, 32, 1)
	tb.threadEv(1, 522, EvThreadBlockedSend, 31, 1, SchedFIFO, 44, 1)

	tb.commEv(2, 540, EvCommMsgSend, 32, 1, 30, 1)
	tb.threadEv(2, 542, EvThreadBlockedSend, 32, 1, SchedFIFO, 43, 1)

	// Trace continues to 700 us showing all three threads remain stalled in deadlock
	tb.addSimple(0, 700, ClassSystem, EvSysTimerTick, 0, 0)

	hdr := TraceHeader{
		FileName:        "ipc_deadlock.kev",
		CyclesPerSec:    cps,
		CPUNum:          4,
		SysName:         "QNX",
		NodeName:        "amr-ctrl-qnx8",
		SysRelease:      "8.0.0",
		Machine:         "aarch64le",
		TraceloggerArgs: "tracelogger -n 1 -s 2 -d /tmp/ipc_deadlock.kev",
	}
	return EncodeKEV(hdr, nil, tb.events)
}

func defaultStr(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}
