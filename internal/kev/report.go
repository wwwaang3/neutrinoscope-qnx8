package kev

import (
	"encoding/json"
	"fmt"
	"strings"
)

// FormatTable renders a readable RTOS diagnostics summary for a .kev trace.
func FormatTable(r *AnalysisReport) string {
	var sb strings.Builder
	status := "HEALTHY"
	if !r.Healthy {
		status = "ANOMALIES DETECTED"
	}
	fmt.Fprintf(&sb, "NeutrinoScope kev-analyze | file=%s | os=%s %s (%s) | cpus=%d | duration=%.2f us | status=%s\n",
		r.FileName, r.SysName, r.SysRelease, r.Machine, r.CPUs, r.DurationUs, status)
	fmt.Fprintf(&sb, "Events: %d raw traceevent_t -> %d decoded | clock=%d Hz | ISR threshold=%.1f us\n\n",
		r.RawRecords, r.DecodedEvents, r.CyclesPerSec, r.ISRThresholdUs)

	sb.WriteString("Threads (by CPU time):\n")
	fmt.Fprintf(&sb, "  %-18s %-7s %-14s %-6s %-10s %-8s %-10s %s\n",
		"THREAD", "PID:TID", "POLICY", "PRIO", "DISPATCH", "CPU%", "RUN(us)", "BLOCKED(us)")
	sb.WriteString("  " + strings.Repeat("-", 86) + "\n")
	for _, t := range r.Threads {
		fmt.Fprintf(&sb, "  %-18s %d:%-5d %-14s %-6d %-10d %-8.2f %-10.2f %.2f\n",
			t.Name, t.PID, t.TID, t.Policy, t.Priority, t.Dispatches, t.CPUSharePct, t.RunningUs, t.BlockedUs)
	}

	fmt.Fprintf(&sb, "\nIPC MsgSend->MsgReply Latency: completed=%d pending=%d | min=%.2f us | p50=%.2f us | p95=%.2f us | p99=%.2f us | max=%.2f us\n",
		r.IPCLatency.CompletedRPCs, r.IPCLatency.PendingRPCs,
		r.IPCLatency.MinUs, r.IPCLatency.P50Us, r.IPCLatency.P95Us, r.IPCLatency.P99Us, r.IPCLatency.MaxUs)

	if len(r.ISRStats) > 0 {
		sb.WriteString("\nInterrupt Service Routines (ISR):\n")
		for _, isr := range r.ISRStats {
			fmt.Fprintf(&sb, "  IRQ %-4d count=%d | min=%.2f us | avg=%.2f us | max=%.2f us | spikes(>%.1fus)=%d\n",
				isr.IRQ, isr.Count, isr.MinDurationUs, isr.AvgDurationUs, isr.MaxDurationUs, r.ISRThresholdUs, isr.Spikes)
		}
	}

	if len(r.PriorityInversions) > 0 {
		sb.WriteString("\nPriority Inversions Detected:\n")
		for _, pi := range r.PriorityInversions {
			fmt.Fprintf(&sb, "  [HIGH=%s(p%d) < MED=%s(p%d) < LOW=%s(p%d)] mutex=%s window=%.2f..%.2f us (%.2f us)\n",
				pi.HighThread, pi.HighPriority,
				pi.MediumThread, pi.MediumPriority,
				pi.LowThread, pi.LowPriority,
				pi.MutexName, pi.StartUs, pi.EndUs, pi.DurationUs)
		}
	} else {
		sb.WriteString("\nPriority Inversions: none\n")
	}

	if len(r.DeadlockCycles) > 0 {
		sb.WriteString("\nDeadlock Wait-For Cycles Detected:\n")
		for _, dc := range r.DeadlockCycles {
			fmt.Fprintf(&sb, "  %s\n", dc.Detail)
		}
	} else {
		sb.WriteString("Deadlock Wait-For Cycles: none\n")
	}

	return sb.String()
}

// FormatJSON renders AnalysisReport as formatted JSON.
func FormatJSON(r *AnalysisReport) ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}
