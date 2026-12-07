package kev

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strconv"
	"strings"
)

const headerBeginMarker = "TRACE_HEADER_BEGIN"
const headerEndMarker = "TRACE_HEADER_END"

// ParseBytes parses a complete QNX .kev binary trace payload from memory.
func ParseBytes(data []byte) (*TraceLog, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("empty .kev file")
	}

	beginIdx := bytes.Index(data, []byte(headerBeginMarker))
	if beginIdx != 0 {
		// Allow optional leading whitespace/newline only if TRACE_HEADER_BEGIN starts cleanly.
		trimmed := bytes.TrimLeft(data, " \t\r\n")
		if !bytes.HasPrefix(trimmed, []byte(headerBeginMarker)) {
			return nil, fmt.Errorf("invalid .kev header: missing %s at start of file", headerBeginMarker)
		}
		beginIdx = len(data) - len(trimmed)
	}

	endRel := bytes.Index(data[beginIdx:], []byte(headerEndMarker))
	if endRel < 0 {
		return nil, fmt.Errorf("corrupt .kev header: missing %s", headerEndMarker)
	}
	endMarkerEnd := beginIdx + endRel + len(headerEndMarker)
	// Skip the trailing newline right after TRACE_HEADER_END
	if endMarkerEnd < len(data) && data[endMarkerEnd] == '\r' {
		endMarkerEnd++
	}
	if endMarkerEnd < len(data) && data[endMarkerEnd] == '\n' {
		endMarkerEnd++
	} else if endMarkerEnd < len(data) {
		return nil, fmt.Errorf("corrupt .kev header: %s must end with newline", headerEndMarker)
	}

	headerText := string(data[beginIdx : beginIdx+endRel+len(headerEndMarker)])
	hdr, err := parseHeaderBlock(headerText)
	if err != nil {
		return nil, err
	}

	if !hdr.LittleEndian {
		return nil, fmt.Errorf("unsupported .kev endianness: big-endian traces are not supported")
	}

	payloadStart := endMarkerEnd
	if payloadStart+hdr.SyspageLen > len(data) {
		return nil, fmt.Errorf("truncated .kev syspage: expected %d bytes at offset %d, have %d bytes",
			hdr.SyspageLen, payloadStart, len(data)-payloadStart)
	}
	syspage := make([]byte, hdr.SyspageLen)
	copy(syspage, data[payloadStart:payloadStart+hdr.SyspageLen])

	stream := data[payloadStart+hdr.SyspageLen:]
	if len(stream) == 0 {
		return nil, fmt.Errorf("corrupt .kev trace: zero event records after syspage")
	}
	if len(stream)%16 != 0 {
		return nil, fmt.Errorf("truncated .kev event stream: %d bytes is not a multiple of 16-byte traceevent_t", len(stream))
	}

	rawCount := len(stream) / 16
	rawEvents := make([]RawTraceEvent, rawCount)
	for i := 0; i < rawCount; i++ {
		off := i * 16
		rawEvents[i] = RawTraceEvent{
			Header: binary.LittleEndian.Uint32(stream[off : off+4]),
			Data: [3]uint32{
				binary.LittleEndian.Uint32(stream[off+4 : off+8]),
				binary.LittleEndian.Uint32(stream[off+8 : off+12]),
				binary.LittleEndian.Uint32(stream[off+12 : off+16]),
			},
		}
	}

	decoded, durationUs, err := assembleEvents(rawEvents, hdr.CyclesPerSec, hdr.CPUNum)
	if err != nil {
		return nil, err
	}

	return &TraceLog{
		Header:     hdr,
		Syspage:    syspage,
		RawCount:   rawCount,
		Events:     decoded,
		DurationUs: durationUs,
	}, nil
}

// ParseReader reads and parses a .kev stream from r.
func ParseReader(r io.Reader) (*TraceLog, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read .kev stream: %w", err)
	}
	return ParseBytes(data)
}

func parseHeaderBlock(text string) (TraceHeader, error) {
	hdr := TraceHeader{
		RawFields: make(map[string]string),
	}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || line == headerBeginMarker || line == headerEndMarker {
			continue
		}
		idx := strings.Index(line, "::")
		if idx < 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+2:])
		hdr.RawFields[key] = val

		switch key {
		case "TRACE_FILE_NAME":
			hdr.FileName = val
		case "TRACE_DATE":
			hdr.Date = val
		case "TRACE_VER_MAJOR":
			n, err := strconv.Atoi(val)
			if err != nil {
				return hdr, fmt.Errorf("invalid TRACE_VER_MAJOR %q: %w", val, err)
			}
			hdr.VerMajor = n
		case "TRACE_VER_MINOR":
			n, err := strconv.Atoi(val)
			if err != nil {
				return hdr, fmt.Errorf("invalid TRACE_VER_MINOR %q: %w", val, err)
			}
			hdr.VerMinor = n
		case "TRACE_LITTLE_ENDIAN":
			hdr.LittleEndian = strings.EqualFold(val, "TRUE")
		case "TRACE_ENCODING":
			hdr.Encoding = val
		case "TRACE_BOOT_DATE":
			hdr.BootDate = val
		case "TRACE_CYCLES_PER_SEC":
			n, err := strconv.ParseUint(val, 10, 64)
			if err != nil || n == 0 {
				return hdr, fmt.Errorf("invalid TRACE_CYCLES_PER_SEC %q", val)
			}
			hdr.CyclesPerSec = n
		case "TRACE_CPU_NUM":
			n, err := strconv.Atoi(val)
			if err != nil || n <= 0 {
				return hdr, fmt.Errorf("invalid TRACE_CPU_NUM %q", val)
			}
			hdr.CPUNum = n
		case "TRACE_SYSNAME":
			hdr.SysName = val
		case "TRACE_NODENAME":
			hdr.NodeName = val
		case "TRACE_SYS_RELEASE":
			hdr.SysRelease = val
		case "TRACE_MACHINE":
			hdr.Machine = val
		case "TRACE_SYSPAGE_LEN":
			n, err := strconv.Atoi(val)
			if err != nil || n < 0 {
				return hdr, fmt.Errorf("invalid TRACE_SYSPAGE_LEN %q", val)
			}
			hdr.SyspageLen = n
		case "TRACE_TRACELOGGER_ARGS":
			hdr.TraceloggerArgs = val
		}
	}

	if hdr.CyclesPerSec == 0 {
		return hdr, fmt.Errorf("missing required header field TRACE_CYCLES_PER_SEC")
	}
	if hdr.CPUNum <= 0 {
		return hdr, fmt.Errorf("missing required header field TRACE_CPU_NUM")
	}
	if hdr.Encoding != "" && !strings.Contains(strings.ToLower(hdr.Encoding), "16") {
		return hdr, fmt.Errorf("unsupported TRACE_ENCODING %q (expected 16 byte events)", hdr.Encoding)
	}
	return hdr, nil
}

type pendingCombine struct {
	active bool
	cpu    uint8
	class  EventClass
	event  uint16
	cycles uint64
	words  []uint32
}

func assembleEvents(raw []RawTraceEvent, cyclesPerSec uint64, cpuNum int) ([]DecodedEvent, float64, error) {
	epochs := make(map[uint8]uint32)
	lastLow := make(map[uint8]uint32)
	combines := make(map[uint8]*pendingCombine)

	out := make([]DecodedEvent, 0, len(raw))
	var firstCycles uint64
	hasFirst := false
	var maxCycles uint64

	resolveCycles := func(cpu uint8, low uint32) uint64 {
		prev, seen := lastLow[cpu]
		if seen && low < prev {
			epochs[cpu]++
		}
		lastLow[cpu] = low
		return (uint64(epochs[cpu]) << 32) | uint64(low)
	}

	cyclesToNs := func(deltaCycles uint64) uint64 {
		// Avoid uint64 overflow using float/split arithmetic
		sec := deltaCycles / cyclesPerSec
		rem := deltaCycles % cyclesPerSec
		return sec*1_000_000_000 + (rem*1_000_000_000)/cyclesPerSec
	}

	for idx, rec := range raw {
		st, cpu, class, event := UnpackHeader(rec.Header)
		if int(cpu) >= cpuNum && cpuNum > 0 {
			return nil, 0, fmt.Errorf("record %d references CPU %d outside TRACE_CPU_NUM=%d", idx, cpu, cpuNum)
		}

		// Handle explicit upper-32-bit epoch update event
		if st == StructSimple && class == ClassControl && event == EvControlTime {
			epochs[cpu] = rec.Data[1]
			lastLow[cpu] = rec.Data[0]
			c := (uint64(epochs[cpu]) << 32) | uint64(rec.Data[0])
			if !hasFirst {
				firstCycles = c
				hasFirst = true
			}
			if c > maxCycles {
				maxCycles = c
			}
			continue
		}

		switch st {
		case StructSimple:
			if cPending, ok := combines[cpu]; ok && cPending.active {
				return nil, 0, fmt.Errorf("record %d: simple event encountered on CPU %d before combine event closed", idx, cpu)
			}
			cycles := resolveCycles(cpu, rec.Data[0])
			if !hasFirst {
				firstCycles = cycles
				hasFirst = true
			}
			if cycles > maxCycles {
				maxCycles = cycles
			}
			delta := cycles - firstCycles
			ns := cyclesToNs(delta)
			out = append(out, DecodedEvent{
				Index:       len(out),
				TimestampNs: ns,
				TimestampUs: float64(ns) / 1000.0,
				Cycles:      cycles,
				CPU:         cpu,
				Class:       class,
				Event:       event,
				Words:       []uint32{rec.Data[1], rec.Data[2]},
			})

		case StructCombineBegin:
			if cPending, ok := combines[cpu]; ok && cPending.active {
				return nil, 0, fmt.Errorf("record %d: nested combine begin on CPU %d", idx, cpu)
			}
			cycles := resolveCycles(cpu, rec.Data[0])
			if !hasFirst {
				firstCycles = cycles
				hasFirst = true
			}
			if cycles > maxCycles {
				maxCycles = cycles
			}
			combines[cpu] = &pendingCombine{
				active: true,
				cpu:    cpu,
				class:  class,
				event:  event,
				cycles: cycles,
				words:  []uint32{rec.Data[1], rec.Data[2]},
			}

		case StructCombineContinue:
			cPending, ok := combines[cpu]
			if !ok || !cPending.active {
				return nil, 0, fmt.Errorf("record %d: combine continuation on CPU %d without combine begin", idx, cpu)
			}
			cPending.words = append(cPending.words, rec.Data[0], rec.Data[1], rec.Data[2])

		case StructCombineEnd:
			cPending, ok := combines[cpu]
			if !ok || !cPending.active {
				return nil, 0, fmt.Errorf("record %d: combine end on CPU %d without combine begin", idx, cpu)
			}
			cPending.words = append(cPending.words, rec.Data[0], rec.Data[1], rec.Data[2])
			delta := cPending.cycles - firstCycles
			ns := cyclesToNs(delta)
			out = append(out, DecodedEvent{
				Index:       len(out),
				TimestampNs: ns,
				TimestampUs: float64(ns) / 1000.0,
				Cycles:      cPending.cycles,
				CPU:         cpu,
				Class:       cPending.class,
				Event:       cPending.event,
				Words:       cPending.words,
			})
			cPending.active = false
		}
	}

	for cpu, cPending := range combines {
		if cPending.active {
			return nil, 0, fmt.Errorf("unterminated combine event on CPU %d at end of trace", cpu)
		}
	}

	var durationUs float64
	if hasFirst && maxCycles >= firstCycles {
		durationUs = float64(cyclesToNs(maxCycles-firstCycles)) / 1000.0
	}
	return out, durationUs, nil
}
