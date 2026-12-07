package kev

import (
	"fmt"
	"strings"
)

// StructType corresponds to QNX <sys/trace.h> _TRACE_STRUCT_* flags in bits 31..30 of traceevent_t.header.
type StructType uint8

const (
	StructSimple          StructType = 0 // _TRACE_STRUCT_S
	StructCombineBegin    StructType = 1 // _TRACE_STRUCT_CB
	StructCombineContinue StructType = 2 // _TRACE_STRUCT_CC
	StructCombineEnd      StructType = 3 // _TRACE_STRUCT_CE
)

// EventClass maps to QNX _NTO_TRACE_* event classes in bits 15..10 of traceevent_t.header.
type EventClass uint8

const (
	ClassControl  EventClass = 0 // _NTO_TRACE_CONTROL
	ClassKercall  EventClass = 1 // _NTO_TRACE_KERCALL
	ClassIntEnter EventClass = 2 // _NTO_TRACE_INTENTER
	ClassIntExit  EventClass = 3 // _NTO_TRACE_INTEXIT
	ClassProcess  EventClass = 4 // _NTO_TRACE_PROCESS
	ClassThread   EventClass = 5 // _NTO_TRACE_THREAD
	ClassComm     EventClass = 6 // _NTO_TRACE_COMM
	ClassSystem   EventClass = 7 // _NTO_TRACE_SYSTEM
	ClassUser     EventClass = 8 // _NTO_TRACE_USER
)

// Event codes inside each EventClass.
const (
	// ClassControl
	EvControlTime   uint16 = 1
	EvControlBuffer uint16 = 2

	// ClassIntEnter / ClassIntExit
	EvIntEnter uint16 = 1
	EvIntExit  uint16 = 1

	// ClassThread
	EvThreadCreate         uint16 = 1
	EvThreadDestroy        uint16 = 2
	EvThreadReady          uint16 = 3
	EvThreadRunning        uint16 = 4
	EvThreadDead           uint16 = 5
	EvThreadBlockedMutex   uint16 = 6
	EvThreadBlockedSend    uint16 = 7
	EvThreadBlockedReceive uint16 = 8
	EvThreadBlockedReply   uint16 = 9
	EvThreadMutexAcquire   uint16 = 10
	EvThreadMutexRelease   uint16 = 11

	// ClassComm
	EvCommMsgSend    uint16 = 1
	EvCommMsgReceive uint16 = 2
	EvCommMsgReply   uint16 = 3
	EvCommPulseSend  uint16 = 4

	// ClassSystem
	EvSysThreadName uint16 = 1
	EvSysMutexName  uint16 = 2
	EvSysTimerTick  uint16 = 3

	// ClassUser
	EvUserMarker uint16 = 1
)

// Scheduling policy codes matching QNX <sched.h>.
type SchedPolicy uint8

const (
	SchedOther    SchedPolicy = 0
	SchedFIFO     SchedPolicy = 1
	SchedRR       SchedPolicy = 2
	SchedSporadic SchedPolicy = 3
)

func (p SchedPolicy) String() string {
	switch p {
	case SchedFIFO:
		return "SCHED_FIFO"
	case SchedRR:
		return "SCHED_RR"
	case SchedSporadic:
		return "SCHED_SPORADIC"
	default:
		return "SCHED_OTHER"
	}
}

func (c EventClass) String() string {
	switch c {
	case ClassControl:
		return "CONTROL"
	case ClassKercall:
		return "KERCALL"
	case ClassIntEnter:
		return "INTENTER"
	case ClassIntExit:
		return "INTEXIT"
	case ClassProcess:
		return "PROCESS"
	case ClassThread:
		return "THREAD"
	case ClassComm:
		return "COMM"
	case ClassSystem:
		return "SYSTEM"
	case ClassUser:
		return "USER"
	default:
		return fmt.Sprintf("CLASS(%d)", uint8(c))
	}
}

// RawTraceEvent is the 16-byte binary QNX traceevent_t record.
type RawTraceEvent struct {
	Header uint32
	Data   [3]uint32
}

// PackHeader encodes structType, cpu, class, and event into a 32-bit traceevent_t header.
func PackHeader(st StructType, cpu uint8, class EventClass, event uint16) uint32 {
	return (uint32(st&0x3) << 30) |
		(uint32(cpu&0x3f) << 24) |
		(uint32(class&0x3f) << 10) |
		uint32(event&0x3ff)
}

// UnpackHeader extracts structType, cpu, class, and event from a 32-bit traceevent_t header.
func UnpackHeader(header uint32) (StructType, uint8, EventClass, uint16) {
	st := StructType((header >> 30) & 0x3)
	cpu := uint8((header >> 24) & 0x3f)
	class := EventClass((header >> 10) & 0x3f)
	event := uint16(header & 0x3ff)
	return st, cpu, class, event
}

// PackThreadID packs (pid, tid) into a 32-bit trace payload word.
func PackThreadID(pid, tid uint16) uint32 {
	return (uint32(pid) << 16) | uint32(tid)
}

// UnpackThreadID extracts (pid, tid) from a 32-bit trace payload word.
func UnpackThreadID(v uint32) (uint16, uint16) {
	return uint16(v >> 16), uint16(v & 0xffff)
}

// PackThreadMeta packs policy, priority, and a 16-bit target/resource id into Data[2].
func PackThreadMeta(policy SchedPolicy, priority uint8, target uint16) uint32 {
	return (uint32(policy) << 24) | (uint32(priority) << 16) | uint32(target)
}

// UnpackThreadMeta extracts policy, priority, and 16-bit target/resource id from Data[2].
func UnpackThreadMeta(v uint32) (SchedPolicy, uint8, uint16) {
	return SchedPolicy((v >> 24) & 0xff), uint8((v >> 16) & 0xff), uint16(v & 0xffff)
}

// DecodedEvent represents a logical event after combining multi-slot records and resolving 64-bit timestamps.
type DecodedEvent struct {
	Index       int        `json:"index"`
	TimestampNs uint64     `json:"timestamp_ns"`
	TimestampUs float64    `json:"timestamp_us"`
	Cycles      uint64     `json:"cycles"`
	CPU         uint8      `json:"cpu"`
	Class       EventClass `json:"class"`
	Event       uint16     `json:"event"`
	Words       []uint32   `json:"words"`
}

// TraceHeader captures metadata from TRACE_HEADER_BEGIN .. TRACE_HEADER_END.
type TraceHeader struct {
	FileName        string            `json:"file_name"`
	Date            string            `json:"date"`
	VerMajor        int               `json:"ver_major"`
	VerMinor        int               `json:"ver_minor"`
	LittleEndian    bool              `json:"little_endian"`
	Encoding        string            `json:"encoding"`
	BootDate        string            `json:"boot_date,omitempty"`
	CyclesPerSec    uint64            `json:"cycles_per_sec"`
	CPUNum          int               `json:"cpu_num"`
	SysName         string            `json:"sysname"`
	NodeName        string            `json:"nodename"`
	SysRelease      string            `json:"sys_release"`
	Machine         string            `json:"machine"`
	SyspageLen      int               `json:"syspage_len"`
	TraceloggerArgs string            `json:"tracelogger_args,omitempty"`
	RawFields       map[string]string `json:"raw_fields"`
}

// TraceLog represents a parsed binary .kev capture.
type TraceLog struct {
	Header     TraceHeader    `json:"header"`
	Syspage    []byte         `json:"-"`
	RawCount   int            `json:"raw_record_count"`
	Events     []DecodedEvent `json:"events"`
	DurationUs float64        `json:"duration_us"`
}

func decodeNullTermASCII(words []uint32) string {
	buf := make([]byte, 0, len(words)*4)
	for _, w := range words {
		buf = append(buf, byte(w), byte(w>>8), byte(w>>16), byte(w>>24))
	}
	return strings.TrimRight(string(buf), "\x00")
}

func encodeASCIIWords(s string, wordCount int) []uint32 {
	raw := make([]byte, wordCount*4)
	copy(raw, []byte(s))
	out := make([]uint32, wordCount)
	for i := 0; i < wordCount; i++ {
		off := i * 4
		out[i] = uint32(raw[off]) | (uint32(raw[off+1]) << 8) | (uint32(raw[off+2]) << 16) | (uint32(raw[off+3]) << 24)
	}
	return out
}
