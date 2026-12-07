package cmakecheck

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
)

// Severity matches SARIF / ifs-lint levels.
type Severity string

const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"
	SeverityNote    Severity = "note"
)

// Finding describes one QNX SDP 8.0 CMake toolchain or preset verification issue.
type Finding struct {
	RuleID      string   `json:"rule_id"`
	Severity    Severity `json:"severity"`
	Message     string   `json:"message"`
	Remediation string   `json:"remediation"`
	File        string   `json:"file"`
	Line        int      `json:"line"`
}

// Report aggregates CMake toolchain verification results.
type Report struct {
	File     string    `json:"file"`
	Kind     string    `json:"kind"` // "toolchain_cmake" or "cmake_presets"
	Passed   bool      `json:"passed"`
	Errors   int       `json:"errors"`
	Warnings int       `json:"warnings"`
	Findings []Finding `json:"findings"`
}

var validTargets = []string{
	"gcc_ntoaarch64le",
	"gcc_ntox86_64",
}

// CheckFile inspects a CMake toolchain (.cmake) or CMakePresets.json file for QNX SDP 8.0 readiness.
func CheckFile(filePath, content string) *Report {
	base := strings.ToLower(filepath.Base(filePath))
	if strings.HasSuffix(base, ".json") {
		return checkPresets(filePath, content)
	}
	return checkToolchainCMake(filePath, content)
}

func checkToolchainCMake(filePath, content string) *Report {
	rep := &Report{
		File: filePath,
		Kind: "toolchain_cmake",
	}
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")

	var (
		hasSystemQNX     bool
		hasQCC           bool
		hasQXX           bool
		hasValidTarget   bool
		hasSysrootCheck  bool
		hasDeprecatedCXX bool
		deprecatedLine   int
	)

	add := func(ruleID string, sev Severity, msg, rem string, line int) {
		if line <= 0 {
			line = 1
		}
		rep.Findings = append(rep.Findings, Finding{
			RuleID:      ruleID,
			Severity:    sev,
			Message:     msg,
			Remediation: rem,
			File:        filePath,
			Line:        line,
		})
	}

	for idx, raw := range lines {
		lineNo := idx + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		lower := strings.ToLower(trimmed)

		if strings.Contains(trimmed, "CMAKE_SYSTEM_NAME") && strings.Contains(trimmed, "QNX") {
			hasSystemQNX = true
		}
		if strings.Contains(lower, "cmake_c_compiler") && strings.Contains(lower, "qcc") {
			hasQCC = true
		}
		if strings.Contains(lower, "cmake_cxx_compiler") && strings.Contains(lower, "q++") {
			hasQXX = true
		}
		if strings.Contains(lower, "-lang-c++") || (strings.Contains(lower, "cmake_cxx_compiler") && strings.Contains(lower, "qcc")) {
			hasDeprecatedCXX = true
			deprecatedLine = lineNo
		}
		for _, vt := range validTargets {
			if strings.Contains(trimmed, vt) {
				hasValidTarget = true
			}
		}
		if strings.Contains(trimmed, "QNX_TARGET") || strings.Contains(trimmed, "CMAKE_SYSROOT") {
			hasSysrootCheck = true
		}

		// Legacy QNX 7.x architecture / networking / C++ checks
		if strings.Contains(lower, "gcc_ntoarmv7le") || strings.Contains(lower, "gcc_ntox86 ") || strings.Contains(lower, "gcc_ntox86)") {
			add("QNX8-CMAKE-001", SeverityError,
				"32-bit QNX target tuple detected; QNX SDP 8.0 targets 64-bit architectures (gcc_ntoaarch64le / gcc_ntox86_64)",
				"Switch target tuple to gcc_ntoaarch64le or gcc_ntox86_64.",
				lineNo)
		}
		if strings.Contains(lower, "io-pkt") || strings.Contains(lower, "use_io_pkt") || strings.Contains(lower, "npm-") {
			add("QNX8-CMAKE-002", SeverityError,
				"legacy QNX 7.x io-pkt / npm-* reference in CMake configuration",
				"Migrate networking targets and headers to QNX 8.0 io-sock.",
				lineNo)
		}
		if strings.Contains(lower, "libsocket") || strings.Contains(lower, "-lsocket") || strings.Contains(lower, "link_libraries(socket)") {
			add("QNX8-CMAKE-003", SeverityWarning,
				"explicit -lsocket / libsocket flag detected; verify linkage against QNX 8.0 io-sock target sysroot",
				"Use QNX SDP 8.0 target sysroot socket libraries (socket / io-sock compatible headers) and avoid hardcoded QNX 7 paths.",
				lineNo)
		}
	}

	if !hasSystemQNX {
		add("QNX8-CMAKE-004", SeverityError,
			"missing `set(CMAKE_SYSTEM_NAME QNX)` in toolchain file",
			"Declare `set(CMAKE_SYSTEM_NAME QNX)` so CMake applies QNX cross-compilation rules.",
			1)
	}
	if !hasQCC {
		add("QNX8-CMAKE-005", SeverityError,
			"missing `qcc` as CMAKE_C_COMPILER",
			"Set `set(CMAKE_C_COMPILER qcc)` after sourcing qnxsdp-env.sh.",
			1)
	}
	if hasDeprecatedCXX {
		add("QNX8-CMAKE-006", SeverityError,
			"deprecated C++ configuration (`-lang-c++` or `qcc` for CMAKE_CXX_COMPILER) rejected/deprecated in QNX SDP 8.0",
			"Set `set(CMAKE_CXX_COMPILER q++)` and remove `-lang-c++`.",
			deprecatedLine)
	} else if !hasQXX {
		add("QNX8-CMAKE-006", SeverityWarning,
			"CMAKE_CXX_COMPILER is not explicitly set to `q++`",
			"Set `set(CMAKE_CXX_COMPILER q++)` alongside `CMAKE_CXX_COMPILER_TARGET`.",
			1)
	}
	if !hasValidTarget {
		add("QNX8-CMAKE-007", SeverityError,
			"missing QNX SDP 8.0 target tuple (`gcc_ntoaarch64le` or `gcc_ntox86_64`)",
			"Specify `CMAKE_C_COMPILER_TARGET` / `CMAKE_CXX_COMPILER_TARGET` (or `-Vgcc_ntoaarch64le` / `-Vgcc_ntox86_64`).",
			1)
	}
	if !hasSysrootCheck {
		add("QNX8-CMAKE-008", SeverityWarning,
			"toolchain does not configure CMAKE_SYSROOT from `$ENV{QNX_TARGET}`",
			"Add `if(DEFINED ENV{QNX_TARGET})` sysroot setup pointing to `$ENV{QNX_TARGET}/aarch64le` or `x86_64`.",
			1)
	}

	finalizeCounts(rep)
	return rep
}

type cmakePresetsDoc struct {
	Version           int `json:"version"`
	ConfigurePresets  []struct {
		Name          string            `json:"name"`
		ToolchainFile string            `json:"toolchainFile"`
		CacheVars     map[string]any    `json:"cacheVariables"`
	} `json:"configurePresets"`
}

func checkPresets(filePath, content string) *Report {
	rep := &Report{
		File: filePath,
		Kind: "cmake_presets",
	}
	var doc cmakePresetsDoc
	if err := json.Unmarshal([]byte(content), &doc); err != nil {
		rep.Findings = append(rep.Findings, Finding{
			RuleID:      "QNX8-PRESET-001",
			Severity:    SeverityError,
			Message:     fmt.Sprintf("invalid CMakePresets.json syntax: %v", err),
			Remediation: "Fix JSON syntax errors in CMakePresets.json.",
			File:        filePath,
			Line:        1,
		})
		finalizeCounts(rep)
		return rep
	}

	if doc.Version < 3 {
		rep.Findings = append(rep.Findings, Finding{
			RuleID:      "QNX8-PRESET-002",
			Severity:    SeverityWarning,
			Message:     fmt.Sprintf("CMakePresets version %d lacks modern toolchainFile support (recommend >= 3)", doc.Version),
			Remediation: "Upgrade `version` to 3 or higher.",
			File:        filePath,
			Line:        1,
		})
	}
	if len(doc.ConfigurePresets) == 0 {
		rep.Findings = append(rep.Findings, Finding{
			RuleID:      "QNX8-PRESET-003",
			Severity:    SeverityError,
			Message:     "no configurePresets found in CMakePresets.json",
			Remediation: "Define QNX 8.0 configurePresets referencing `qnx8-aarch64le.toolchain.cmake` or `qnx8-x86_64.toolchain.cmake`.",
			File:        filePath,
			Line:        1,
		})
	}
	for _, p := range doc.ConfigurePresets {
		if p.ToolchainFile == "" {
			rep.Findings = append(rep.Findings, Finding{
				RuleID:      "QNX8-PRESET-004",
				Severity:    SeverityError,
				Message:     fmt.Sprintf("preset %q does not specify a toolchainFile", p.Name),
				Remediation: "Set `toolchainFile` to a valid QNX SDP 8.0 CMake toolchain file.",
				File:        filePath,
				Line:        1,
			})
		}
	}

	finalizeCounts(rep)
	return rep
}

func finalizeCounts(rep *Report) {
	for _, f := range rep.Findings {
		if f.Severity == SeverityError {
			rep.Errors++
		} else if f.Severity == SeverityWarning {
			rep.Warnings++
		}
	}
	rep.Passed = rep.Errors == 0
}

// FormatTable renders a human-readable CMake validation report.
func FormatTable(r *Report) string {
	var sb strings.Builder
	status := "PASS"
	if !r.Passed {
		status = "FAIL"
	}
	fmt.Fprintf(&sb, "NeutrinoScope cmake-check | file=%s | kind=%s | status=%s (%d error(s), %d warning(s))\n",
		r.File, r.Kind, status, r.Errors, r.Warnings)
	if len(r.Findings) == 0 {
		sb.WriteString("PASS: QNX SDP 8.0 CMake configuration conforms to qcc/q++ and 64-bit target rules.\n")
		return sb.String()
	}
	sb.WriteString(strings.Repeat("-", 92) + "\n")
	for _, f := range r.Findings {
		fmt.Fprintf(&sb, "%-8s %-15s line %-4d %s\n", strings.ToUpper(string(f.Severity)), f.RuleID, f.Line, f.Message)
		fmt.Fprintf(&sb, "         fix: %s\n", f.Remediation)
	}
	return sb.String()
}

// FormatJSON renders Report as formatted JSON.
func FormatJSON(r *Report) ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}
