package kev

import (
	"fmt"
	"math"
	"sort"
)

// AnalysisOptions configures thresholds for RTOS anomaly verification.
type AnalysisOptions struct {
	ISRThresholdUs float64
}

// ThreadStats summarizes scheduling and CPU metrics for a single QNX thread.
type ThreadStats struct {
	Key           string  `json:"key"`
	PID           uint16  `json:"pid"`
	TID           uint16  `json:"tid"`
	Name          string  `json:"name"`
	Priority      uint8   `json:"priority"`
	Policy        string  `json:"policy"`
	Dispatches    int     `json:"dispatches"`
	RunningUs     float64 `json:"running_us"`
	CPUSharePct   float64 `json:"cpu_share_pct"`
	BlockedUs     float64 `json:"blocked_us"`
	FinalState    string  `json:"final_state"`
	LastCPU       uint8   `json:"last_cpu"`
	PreemptedByLo int     `json:"-"`
}

// TimelineSpan records an execution, block, or ISR interval for visualization.
type TimelineSpan struct {
	CPU      uint8   `json:"cpu"`
	Kind     string  `json:"kind"` // "RUNNING", "ISR", "INVERSION_WINDOW"
	Thread   string  `json:"thread"`
	Priority uint8   `json:"priority,omitempty"`
	StartUs  float64 `json:"start_us"`
	EndUs    float64 `json:"end_us"`
	Label    string  `json:"label"`
}

// PriorityInversion describes a detected L/M/H priority inversion episode.
type PriorityInversion struct {
	MutexID        uint16  `json:"mutex_id"`
	MutexName      string  `json:"mutex_name"`
	HighThread     string  `json:"high_thread"`
	HighPriority   uint8   `json:"high_priority"`
	MediumThread   string  `json:"medium_thread"`
	MediumPriority uint8   `json:"medium_priority"`
	LowThread      string  `json:"low_thread"`
	LowPriority    uint8   `json:"low_priority"`
	StartUs        float64 `json:"start_us"`
	EndUs          float64 `json:"end_us"`
	DurationUs     float64 `json:"duration_us"`
	Detail         string  `json:"detail"`
}

// IPCLatencyStats reports MsgSend -> MsgReply roundtrip percentiles.
type IPCLatencyStats struct {
	CompletedRPCs int     `json:"completed_rpcs"`
	PendingRPCs   int     `json:"pending_rpcs"`
	MinUs         float64 `json:"min_us"`
	P50Us         float64 `json:"p50_us"`
	P95Us         float64 `json:"p95_us"`
	P99Us         float64 `json:"p99_us"`
	MaxUs         float64 `json:"max_us"`
}

// DeadlockCycle captures a synchronous IPC / mutex wait-for cycle.
type DeadlockCycle struct {
	Nodes  []string `json:"nodes"`
	Edges  []string `json:"edges"`
	Detail string   `json:"detail"`
}

// ISRStat captures interrupt latency and duration statistics per IRQ.
type ISRStat struct {
	IRQ           uint32  `json:"irq"`
	Count         int     `json:"count"`
	MinDurationUs float64 `json:"min_duration_us"`
	AvgDurationUs float64 `json:"avg_duration_us"`
	MaxDurationUs float64 `json:"max_duration_us"`
	Spikes        int     `json:"spikes"`
}

// AnalysisReport aggregates full QNX 8.0 trace diagnostics.
type AnalysisReport struct {
	FileName           string              `json:"file_name"`
	SysName            string              `json:"sysname"`
	SysRelease         string              `json:"sys_release"`
	Machine            string              `json:"machine"`
	CPUs               int                 `json:"cpus"`
	CyclesPerSec       uint64              `json:"cycles_per_sec"`
	RawRecords         int                 `json:"raw_records"`
	DecodedEvents      int                 `json:"decoded_events"`
	DurationUs         float64             `json:"duration_us"`
	ISRThresholdUs     float64             `json:"isr_threshold_us"`
	Healthy            bool                `json:"healthy"`
	Threads            []ThreadStats       `json:"threads"`
	PriorityInversions []PriorityInversion `json:"priority_inversions"`
	IPCLatency         IPCLatencyStats     `json:"ipc_latency"`
	DeadlockCycles     []DeadlockCycle     `json:"deadlock_cycles"`
	ISRStats           []ISRStat           `json:"isr_stats"`
	MaxISRLatencyUs    float64             `json:"max_isr_latency_us"`
	Timeline           []TimelineSpan      `json:"timeline"`
}

type threadRuntime struct {
	stats      ThreadStats
	state      string
	stateStart float64
	runStart   float64
	isRunning  bool
}

type mutexHold struct {
	ownerKey  string
	acquireUs float64
}

type pendingMutexWait struct {
	highKey   string
	lowKey    string
	mutexID   uint16
	blockUs   float64
	medKey    string
	medPrio   uint8
	medStart  float64
	inPreempt bool
}

type pendingISR struct {
	irq     uint32
	enterUs float64
}

type pendingMsgSend struct {
	senderKey string
	targetKey string
	chid      uint16
	sendUs    float64
}

// Analyze inspects a parsed TraceLog and computes scheduling, priority inversion, IPC latency, deadlock, and ISR diagnostics.
func Analyze(trace *TraceLog, opts AnalysisOptions) *AnalysisReport {
	if opts.ISRThresholdUs <= 0 {
		opts.ISRThresholdUs = 50.0
	}

	report := &AnalysisReport{
		FileName:       trace.Header.FileName,
		SysName:        trace.Header.SysName,
		SysRelease:     trace.Header.SysRelease,
		Machine:        trace.Header.Machine,
		CPUs:           trace.Header.CPUNum,
		CyclesPerSec:   trace.Header.CyclesPerSec,
		RawRecords:     trace.RawCount,
		DecodedEvents:  len(trace.Events),
		DurationUs:     round2(trace.DurationUs),
		ISRThresholdUs: opts.ISRThresholdUs,
	}

	threads := make(map[string]*threadRuntime)
	mutexNames := make(map[uint16]string)
	mutexOwners := make(map[uint16]*mutexHold)
	activeMutexWaits := make(map[string]*pendingMutexWait) // key: highThreadKey
	waitForEdges := make(map[string]string)              // waiterKey -> targetKey
	waitEdgeKind := make(map[string]string)              // waiterKey -> edge description

	cpuRunning := make(map[uint8]string)
	isrStacks := make(map[uint8][]pendingISR)
	isrDurs := make(map[uint32][]float64)

	pendingRPC := make(map[string]pendingMsgSend) // key: senderKey
	var rpcDurs []float64

	ensureThread := func(pid, tid uint16) *threadRuntime {
		key := threadKey(pid, tid)
		if tr, ok := threads[key]; ok {
			return tr
		}
		tr := &threadRuntime{
			stats: ThreadStats{
				Key:        key,
				PID:        pid,
				TID:        tid,
				Name:       key,
				Policy:     "SCHED_OTHER",
				FinalState: "INIT",
			},
			state: "INIT",
		}
		threads[key] = tr
		return tr
	}

	updateThreadMeta := func(tr *threadRuntime, policy SchedPolicy, prio uint8) {
		if prio > 0 {
			tr.stats.Priority = prio
		}
		tr.stats.Policy = policy.String()
	}

	stopRunningOnCPU := func(cpu uint8, nowUs float64) {
		prevKey, ok := cpuRunning[cpu]
		if !ok || prevKey == "" {
			return
		}
		if prev, exists := threads[prevKey]; exists && prev.isRunning {
			if nowUs >= prev.runStart {
				prev.stats.RunningUs += nowUs - prev.runStart
				report.Timeline = append(report.Timeline, TimelineSpan{
					CPU:      cpu,
					Kind:     "RUNNING",
					Thread:   prev.stats.Name,
					Priority: prev.stats.Priority,
					StartUs:  round2(prev.runStart),
					EndUs:    round2(nowUs),
					Label:    fmt.Sprintf("%s (p%d)", prev.stats.Name, prev.stats.Priority),
				})
			}
			prev.isRunning = false
		}
		cpuRunning[cpu] = ""
	}

	setBlocked := func(tr *threadRuntime, newState string, nowUs float64) {
		if isBlockedState(tr.state) && nowUs >= tr.stateStart {
			tr.stats.BlockedUs += nowUs - tr.stateStart
		}
		tr.state = newState
		tr.stateStart = nowUs
		tr.stats.FinalState = newState
	}

	for _, ev := range trace.Events {
		switch ev.Class {
		case ClassSystem:
			switch ev.Event {
			case EvSysThreadName:
				if len(ev.Words) >= 2 {
					pid, tid := UnpackThreadID(ev.Words[0])
					policy, prio, _ := UnpackThreadMeta(ev.Words[1])
					tr := ensureThread(pid, tid)
					updateThreadMeta(tr, policy, prio)
					if name := decodeNullTermASCII(ev.Words[2:]); name != "" {
						tr.stats.Name = name
					}
				}
			case EvSysMutexName:
				if len(ev.Words) >= 2 {
					mid := uint16(ev.Words[0] & 0xffff)
					if name := decodeNullTermASCII(ev.Words[1:]); name != "" {
						mutexNames[mid] = name
					}
				}
			}

		case ClassIntEnter:
			irq := ev.Words[0]
			isrStacks[ev.CPU] = append(isrStacks[ev.CPU], pendingISR{
				irq:     irq,
				enterUs: ev.TimestampUs,
			})

		case ClassIntExit:
			stack := isrStacks[ev.CPU]
			if len(stack) > 0 {
				top := stack[len(stack)-1]
				isrStacks[ev.CPU] = stack[:len(stack)-1]
				dur := ev.TimestampUs - top.enterUs
				if dur < 0 {
					dur = 0
				}
				isrDurs[top.irq] = append(isrDurs[top.irq], dur)
				report.Timeline = append(report.Timeline, TimelineSpan{
					CPU:     ev.CPU,
					Kind:    "ISR",
					Thread:  fmt.Sprintf("IRQ %d", top.irq),
					StartUs: round2(top.enterUs),
					EndUs:   round2(ev.TimestampUs),
					Label:   fmt.Sprintf("ISR IRQ %d (%.1fus)", top.irq, dur),
				})
			}

		case ClassThread:
			if len(ev.Words) < 2 {
				continue
			}
			pid, tid := UnpackThreadID(ev.Words[0])
			policy, prio, target := UnpackThreadMeta(ev.Words[1])
			tr := ensureThread(pid, tid)
			updateThreadMeta(tr, policy, prio)
			tr.stats.LastCPU = ev.CPU

			switch ev.Event {
			case EvThreadCreate, EvThreadReady:
				if isBlockedState(tr.state) && ev.TimestampUs >= tr.stateStart {
					tr.stats.BlockedUs += ev.TimestampUs - tr.stateStart
				}
				tr.state = "READY"
				tr.stateStart = ev.TimestampUs
				tr.stats.FinalState = "READY"

			case EvThreadRunning:
				if isBlockedState(tr.state) && ev.TimestampUs >= tr.stateStart {
					tr.stats.BlockedUs += ev.TimestampUs - tr.stateStart
				}
				stopRunningOnCPU(ev.CPU, ev.TimestampUs)
				tr.state = "RUNNING"
				tr.stateStart = ev.TimestampUs
				tr.runStart = ev.TimestampUs
				tr.isRunning = true
				tr.stats.Dispatches++
				tr.stats.FinalState = "RUNNING"
				cpuRunning[ev.CPU] = tr.stats.Key

				// Check if this medium-priority thread is preempting a low-priority mutex holder while high-priority is blocked!
				for _, wait := range activeMutexWaits {
					highTr := threads[wait.highKey]
					lowTr := threads[wait.lowKey]
					if highTr == nil || lowTr == nil {
						continue
					}
					if tr.stats.Key != wait.lowKey && tr.stats.Key != wait.highKey &&
						tr.stats.Priority > lowTr.stats.Priority && tr.stats.Priority < highTr.stats.Priority {
						if !wait.inPreempt {
							wait.inPreempt = true
							wait.medKey = tr.stats.Key
							wait.medPrio = tr.stats.Priority
							wait.medStart = ev.TimestampUs
						}
					}
				}

			case EvThreadDead, EvThreadDestroy:
				if cpuRunning[ev.CPU] == tr.stats.Key {
					stopRunningOnCPU(ev.CPU, ev.TimestampUs)
				}
				setBlocked(tr, "DEAD", ev.TimestampUs)

			case EvThreadMutexAcquire:
				mutexOwners[target] = &mutexHold{
					ownerKey:  tr.stats.Key,
					acquireUs: ev.TimestampUs,
				}
				delete(waitForEdges, tr.stats.Key)
				delete(waitEdgeKind, tr.stats.Key)

			case EvThreadBlockedMutex:
				if cpuRunning[ev.CPU] == tr.stats.Key {
					stopRunningOnCPU(ev.CPU, ev.TimestampUs)
				}
				setBlocked(tr, "BLOCKED_MUTEX", ev.TimestampUs)
				if hold, owned := mutexOwners[target]; owned && hold.ownerKey != tr.stats.Key {
					ownerTr := threads[hold.ownerKey]
					waitForEdges[tr.stats.Key] = hold.ownerKey
					mName := mutexLabel(mutexNames, target)
					waitEdgeKind[tr.stats.Key] = fmt.Sprintf("mutex %s", mName)
					if ownerTr != nil && tr.stats.Priority > ownerTr.stats.Priority {
						activeMutexWaits[tr.stats.Key] = &pendingMutexWait{
							highKey: tr.stats.Key,
							lowKey:  hold.ownerKey,
							mutexID: target,
							blockUs: ev.TimestampUs,
						}
					}
				}

			case EvThreadMutexRelease:
				if wait, waiting := activeMutexWaits[tr.stats.Key]; waiting {
					// Not expected normally, ignore
					_ = wait
				}
				// Close any pending inversion waiting on this mutex owned by tr
				for hKey, wait := range activeMutexWaits {
					if wait.mutexID == target && wait.lowKey == tr.stats.Key {
						if wait.inPreempt {
							highTr := threads[wait.highKey]
							lowTr := threads[wait.lowKey]
							medTr := threads[wait.medKey]
							startUs := wait.blockUs
							endUs := ev.TimestampUs
							dur := endUs - startUs
							mName := mutexLabel(mutexNames, wait.mutexID)
							report.PriorityInversions = append(report.PriorityInversions, PriorityInversion{
								MutexID:        wait.mutexID,
								MutexName:      mName,
								HighThread:     threadDisplay(highTr),
								HighPriority:   highTr.stats.Priority,
								MediumThread:   threadDisplay(medTr),
								MediumPriority: wait.medPrio,
								LowThread:      threadDisplay(lowTr),
								LowPriority:    lowTr.stats.Priority,
								StartUs:        round2(startUs),
								EndUs:          round2(endUs),
								DurationUs:     round2(dur),
								Detail: fmt.Sprintf("%s (p%d) blocked on %s held by %s (p%d) while %s (p%d) preempted for %.1f us",
									threadDisplay(highTr), highTr.stats.Priority, mName,
									threadDisplay(lowTr), lowTr.stats.Priority,
									threadDisplay(medTr), wait.medPrio, dur),
							})
							report.Timeline = append(report.Timeline, TimelineSpan{
								CPU:     lowTr.stats.LastCPU,
								Kind:    "INVERSION_WINDOW",
								Thread:  threadDisplay(highTr),
								StartUs: round2(startUs),
								EndUs:   round2(endUs),
								Label:   fmt.Sprintf("PRIORITY INVERSION (%s, %.1fus)", mName, dur),
							})
						}
						delete(activeMutexWaits, hKey)
					}
				}
				if hold, owned := mutexOwners[target]; owned && hold.ownerKey == tr.stats.Key {
					delete(mutexOwners, target)
				}

			case EvThreadBlockedSend:
				if cpuRunning[ev.CPU] == tr.stats.Key {
					stopRunningOnCPU(ev.CPU, ev.TimestampUs)
				}
				setBlocked(tr, "SEND", ev.TimestampUs)

			case EvThreadBlockedReceive:
				if cpuRunning[ev.CPU] == tr.stats.Key {
					stopRunningOnCPU(ev.CPU, ev.TimestampUs)
				}
				setBlocked(tr, "RECEIVE", ev.TimestampUs)

			case EvThreadBlockedReply:
				if cpuRunning[ev.CPU] == tr.stats.Key {
					stopRunningOnCPU(ev.CPU, ev.TimestampUs)
				}
				setBlocked(tr, "REPLY", ev.TimestampUs)
			}

		case ClassComm:
			if len(ev.Words) < 2 {
				continue
			}
			srcPid, srcTid := UnpackThreadID(ev.Words[0])
			dstPid, dstMeta := UnpackThreadID(ev.Words[1])
			srcKey := threadKey(srcPid, srcTid)
			srcTr := ensureThread(srcPid, srcTid)

			switch ev.Event {
			case EvCommMsgSend:
				// Target thread or server TID encoded in dstMeta when < 1000 or channel id
				dstKey := threadKey(dstPid, dstMeta)
				if dstMeta > 0 {
					ensureThread(dstPid, dstMeta)
					waitForEdges[srcKey] = dstKey
					waitEdgeKind[srcKey] = fmt.Sprintf("MsgSend(%s -> %s)", threadDisplay(srcTr), threadDisplay(threads[dstKey]))
				}
				pendingRPC[srcKey] = pendingMsgSend{
					senderKey: srcKey,
					targetKey: dstKey,
					chid:      dstMeta,
					sendUs:    ev.TimestampUs,
				}

			case EvCommMsgReceive:
				// Server received message; wait remains until MsgReply completes
				_ = srcKey

			case EvCommMsgReply:
				// Words[0] = replier (server), Words[1] = client (pid, tid)
				clientKey := threadKey(dstPid, dstMeta)
				if req, ok := pendingRPC[clientKey]; ok {
					dur := ev.TimestampUs - req.sendUs
					if dur >= 0 {
						rpcDurs = append(rpcDurs, dur)
					}
					delete(pendingRPC, clientKey)
				}
				delete(waitForEdges, clientKey)
				delete(waitEdgeKind, clientKey)
			}
		}
	}

	// Flush active CPU spans & blocked windows at trace end.
	endUs := trace.DurationUs
	for cpu := range cpuRunning {
		stopRunningOnCPU(cpu, endUs)
	}
	for _, tr := range threads {
		if isBlockedState(tr.state) && endUs >= tr.stateStart {
			tr.stats.BlockedUs += endUs - tr.stateStart
		}
	}

	// Close any unclosed priority inversion if trace ended mid-inversion
	for _, wait := range activeMutexWaits {
		if wait.inPreempt {
			highTr := threads[wait.highKey]
			lowTr := threads[wait.lowKey]
			medTr := threads[wait.medKey]
			dur := endUs - wait.blockUs
			mName := mutexLabel(mutexNames, wait.mutexID)
			report.PriorityInversions = append(report.PriorityInversions, PriorityInversion{
				MutexID:        wait.mutexID,
				MutexName:      mName,
				HighThread:     threadDisplay(highTr),
				HighPriority:   highTr.stats.Priority,
				MediumThread:   threadDisplay(medTr),
				MediumPriority: wait.medPrio,
				LowThread:      threadDisplay(lowTr),
				LowPriority:    lowTr.stats.Priority,
				StartUs:        round2(wait.blockUs),
				EndUs:          round2(endUs),
				DurationUs:     round2(dur),
				Detail: fmt.Sprintf("%s (p%d) blocked on %s held by %s (p%d) while %s (p%d) preempted (open at trace end: %.1f us)",
					threadDisplay(highTr), highTr.stats.Priority, mName,
					threadDisplay(lowTr), lowTr.stats.Priority,
					threadDisplay(medTr), wait.medPrio, dur),
			})
		}
	}

	// Detect wait-for dependency cycles (deadlocks).
	report.DeadlockCycles = detectDeadlockCycles(waitForEdges, waitEdgeKind, threads)

	// Finalize thread metrics.
	totalCPUUs := trace.DurationUs * float64(maxInt(trace.Header.CPUNum, 1))
	for _, tr := range threads {
		tr.stats.RunningUs = round2(tr.stats.RunningUs)
		tr.stats.BlockedUs = round2(tr.stats.BlockedUs)
		if totalCPUUs > 0 {
			tr.stats.CPUSharePct = round2((tr.stats.RunningUs / totalCPUUs) * 100.0)
		}
		report.Threads = append(report.Threads, tr.stats)
	}
	sort.Slice(report.Threads, func(i, j int) bool {
		if report.Threads[i].RunningUs != report.Threads[j].RunningUs {
			return report.Threads[i].RunningUs > report.Threads[j].RunningUs
		}
		return report.Threads[i].Key < report.Threads[j].Key
	})

	// Finalize IPC latency percentiles.
	report.IPCLatency = computeIPCPercentiles(rpcDurs, len(pendingRPC))

	// Finalize ISR stats.
	var irqs []uint32
	for irq := range isrDurs {
		irqs = append(irqs, irq)
	}
	sort.Slice(irqs, func(i, j int) bool { return irqs[i] < irqs[j] })
	for _, irq := range irqs {
		durs := isrDurs[irq]
		minD, maxD, sumD := durs[0], durs[0], 0.0
		spikes := 0
		for _, d := range durs {
			if d < minD {
				minD = d
			}
			if d > maxD {
				maxD = d
			}
			if d > opts.ISRThresholdUs {
				spikes++
			}
			sumD += d
		}
		if maxD > report.MaxISRLatencyUs {
			report.MaxISRLatencyUs = round2(maxD)
		}
		report.ISRStats = append(report.ISRStats, ISRStat{
			IRQ:           irq,
			Count:         len(durs),
			MinDurationUs: round2(minD),
			AvgDurationUs: round2(sumD / float64(len(durs))),
			MaxDurationUs: round2(maxD),
			Spikes:        spikes,
		})
	}

	// Sort timeline deterministically
	sort.Slice(report.Timeline, func(i, j int) bool {
		if report.Timeline[i].StartUs != report.Timeline[j].StartUs {
			return report.Timeline[i].StartUs < report.Timeline[j].StartUs
		}
		return report.Timeline[i].CPU < report.Timeline[j].CPU
	})

	isrViolation := false
	for _, is := range report.ISRStats {
		if is.Spikes > 0 {
			isrViolation = true
			break
		}
	}
	report.Healthy = len(report.PriorityInversions) == 0 && len(report.DeadlockCycles) == 0 && !isrViolation

	return report
}

func detectDeadlockCycles(edges map[string]string, edgeKind map[string]string, threads map[string]*threadRuntime) []DeadlockCycle {
	if len(edges) == 0 {
		return nil
	}
	var keys []string
	for k := range edges {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	visited := make(map[string]int) // 0=unvisited, 1=visiting, 2=done
	seenCycles := make(map[string]bool)
	var cycles []DeadlockCycle

	for _, start := range keys {
		if visited[start] != 0 {
			continue
		}
		var path []string
		pos := make(map[string]int)
		cur := start
		for cur != "" {
			if visited[cur] == 2 {
				break
			}
			if idx, inStack := pos[cur]; inStack {
				rawCycle := append([]string(nil), path[idx:]...)
				rawCycle = append(rawCycle, cur)
				// Canonicalize rotation so each cycle is emitted once
				canon := canonicalCycleKey(rawCycle[:len(rawCycle)-1])
				if !seenCycles[canon] {
					seenCycles[canon] = true
					names := make([]string, len(rawCycle))
					for i, k := range rawCycle {
						names[i] = threadDisplay(threads[k])
					}
					var edgeDesc []string
					for i := 0; i < len(rawCycle)-1; i++ {
						if d, ok := edgeKind[rawCycle[i]]; ok {
							edgeDesc = append(edgeDesc, d)
						} else {
							edgeDesc = append(edgeDesc, fmt.Sprintf("%s -> %s", names[i], names[i+1]))
						}
					}
					cycles = append(cycles, DeadlockCycle{
						Nodes:  names,
						Edges:  edgeDesc,
						Detail: fmt.Sprintf("wait-for cycle detected: %s", joinCycle(names)),
					})
				}
				break
			}
			visited[cur] = 1
			pos[cur] = len(path)
			path = append(path, cur)
			cur = edges[cur]
		}
		for _, node := range path {
			visited[node] = 2
		}
	}
	return cycles
}

func canonicalCycleKey(nodes []string) string {
	if len(nodes) == 0 {
		return ""
	}
	best := 0
	for i := 1; i < len(nodes); i++ {
		if nodes[i] < nodes[best] {
			best = i
		}
	}
	rotated := append([]string(nil), nodes[best:]...)
	rotated = append(rotated, nodes[:best]...)
	return fmt.Sprintf("%v", rotated)
}

func joinCycle(names []string) string {
	out := ""
	for i, n := range names {
		if i > 0 {
			out += " -> "
		}
		out += n
	}
	return out
}

func computeIPCPercentiles(durs []float64, pendingCount int) IPCLatencyStats {
	stats := IPCLatencyStats{
		CompletedRPCs: len(durs),
		PendingRPCs:   pendingCount,
	}
	if len(durs) == 0 {
		return stats
	}
	sorted := append([]float64(nil), durs...)
	sort.Float64s(sorted)
	stats.MinUs = round2(sorted[0])
	stats.P50Us = round2(percentile(sorted, 50))
	stats.P95Us = round2(percentile(sorted, 95))
	stats.P99Us = round2(percentile(sorted, 99))
	stats.MaxUs = round2(sorted[len(sorted)-1])
	return stats
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if len(sorted) == 1 {
		return sorted[0]
	}
	rank := (p / 100.0) * float64(len(sorted)-1)
	lo := int(math.Floor(rank))
	hi := int(math.Ceil(rank))
	if lo == hi {
		return sorted[lo]
	}
	frac := rank - float64(lo)
	return sorted[lo] + frac*(sorted[hi]-sorted[lo])
}

func threadKey(pid, tid uint16) string {
	return fmt.Sprintf("p%d:t%d", pid, tid)
}

func threadDisplay(tr *threadRuntime) string {
	if tr == nil {
		return "unknown"
	}
	return tr.stats.Name
}

func mutexLabel(names map[uint16]string, id uint16) string {
	if n, ok := names[id]; ok {
		return n
	}
	return fmt.Sprintf("mtx#0x%x", id)
}

func isBlockedState(s string) bool {
	return s == "BLOCKED_MUTEX" || s == "SEND" || s == "RECEIVE" || s == "REPLY"
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
