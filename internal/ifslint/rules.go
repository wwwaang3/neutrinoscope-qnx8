package ifslint

import (
	"fmt"
	"path"
	"strconv"
	"strings"
)

// Severity expresses diagnostic severity compatible with SARIF 2.1.0 levels.
type Severity string

const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"
	SeverityNote    Severity = "note"
)

// RuleDescriptor describes an individual QNX 8.0 buildfile rule.
type RuleDescriptor struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Severity    Severity `json:"severity"`
	Description string   `json:"description"`
	HelpURI     string   `json:"help_uri"`
}

// Diagnostic represents a single actionable QNX 8.0 finding.
type Diagnostic struct {
	RuleID      string   `json:"rule_id"`
	Severity    Severity `json:"severity"`
	Message     string   `json:"message"`
	Remediation string   `json:"remediation"`
	File        string   `json:"file"`
	Line        int      `json:"line"`
	Column      int      `json:"column"`
}

// LintSummary aggregates finding counts and metadata.
type LintSummary struct {
	File         string       `json:"file"`
	Errors       int          `json:"errors"`
	Warnings     int          `json:"warnings"`
	Notes        int          `json:"notes"`
	Total        int          `json:"total"`
	Sections     int          `json:"sections"`
	Entries      int          `json:"entries"`
	Diagnostics  []Diagnostic `json:"diagnostics"`
	Architecture string       `json:"architecture,omitempty"`
}

// Catalog defines all built-in QNX 8.0 mkifs .build lint rules.
var Catalog = []RuleDescriptor{
	{
		ID:          "QNX8-NET-001",
		Name:        "LegacyQNX7Networking",
		Severity:    SeverityError,
		Description: "Legacy QNX 7.x io-pkt / npm-* networking components are removed in QNX 8.0; migrate to io-sock and devs-* drivers.",
		HelpURI:     "https://www.qnx.com/developers/docs/8.0/",
	},
	{
		ID:          "QNX8-SEC-001",
		Name:        "UnsafePermissionsOrSetuid",
		Severity:    SeverityError,
		Description: "World-writable permissions (0777 / o+w) or unexpected setuid/setgid bits detected in boot image.",
		HelpURI:     "https://www.qnx.com/developers/docs/8.0/",
	},
	{
		ID:          "QNX8-SEC-002",
		Name:        "MissingSecpolOrRootDrop",
		Severity:    SeverityWarning,
		Description: "System services running without QNX 8.0 secpol policy or explicit uid/gid privilege drop.",
		HelpURI:     "https://www.qnx.com/developers/docs/8.0/",
	},
	{
		ID:          "QNX8-TRACE-001",
		Name:        "TraceloggerWithoutInstrumentedKernel",
		Severity:    SeverityError,
		Description: "tracelogger or kernel trace instrumentation invoked without procnto-smp-instr / procnto-instr.",
		HelpURI:     "https://www.qnx.com/developers/docs/8.0/",
	},
	{
		ID:          "QNX8-IFS-001",
		Name:        "DuplicateImageDestination",
		Severity:    SeverityError,
		Description: "Duplicate destination path defined multiple times inside mkifs image.",
		HelpURI:     "https://www.qnx.com/developers/docs/8.0/",
	},
	{
		ID:          "QNX8-IFS-002",
		Name:        "DanglingSymlinkTarget",
		Severity:    SeverityError,
		Description: "Symlink defined with [type=link] points to a target not staged in the boot image.",
		HelpURI:     "https://www.qnx.com/developers/docs/8.0/",
	},
	{
		ID:          "QNX8-IFS-003",
		Name:        "MissingSharedLibOrBootPath",
		Severity:    SeverityWarning,
		Description: "Required C/math shared libraries (libc.so / libm.so) or PATH=/proc/boot missing for staged binaries.",
		HelpURI:     "https://www.qnx.com/developers/docs/8.0/",
	},
}

// Lint parses and validates a QNX 8.0 mkifs .build file and returns diagnostics.
func Lint(filePath, content string) (*LintSummary, error) {
	bf, err := Parse(filePath, content)
	if err != nil {
		return nil, err
	}
	return Evaluate(bf), nil
}

// Evaluate runs all QNX 8.0 diagnostic rules against a parsed BuildFile AST.
func Evaluate(bf *BuildFile) *LintSummary {
	summary := &LintSummary{
		File:     bf.Path,
		Sections: len(bf.Sections),
	}

	for _, ga := range bf.GlobalAttr {
		if ga.Key == "virtual" {
			summary.Architecture = ga.Value
			break
		}
	}

	var diags []Diagnostic
	addDiag := func(ruleID string, sev Severity, msg, rem string, line, col int) {
		if col <= 0 {
			col = 1
		}
		if line <= 0 {
			line = 1
		}
		diags = append(diags, Diagnostic{
			RuleID:      ruleID,
			Severity:    sev,
			Message:     msg,
			Remediation: rem,
			File:        bf.Path,
			Line:        line,
			Column:      col,
		})
	}

	// Track image-wide state across sections.
	hasInstrumentedKernel := false
	hasTracelogger := false
	traceloggerLine, traceloggerCol := 0, 0
	hasSecpol := false
	hasPathProcBoot := false
	hasLibc := false
	hasLibm := false
	hasAutoso := false
	hasUserBinaries := false
	hasMathConsumer := false
	firstUserBinaryLine, firstUserBinaryCol := 0, 0

	// Destination map for duplicate detection and symlink target resolution.
	stagedDests := make(map[string]Entry)
	stagedBase := make(map[string]bool)

	var activePerms string
	var activeUID string
	var servicesWithoutDrop []Entry

	for _, ga := range bf.GlobalAttr {
		if ga.Key == "autoso" || ga.Key == "+autoso" {
			hasAutoso = true
		}
	}

	for _, sec := range bf.Sections {
		summary.Entries += len(sec.Entries)
		for _, entry := range sec.Entries {
			// Track persistent attributes (`[perms=...]`, `[uid=...]`)
			if entry.Kind == EntryAttributesOnly {
				for _, a := range entry.Attributes {
					switch a.Key {
					case "perms":
						activePerms = a.Value
						if isUnsafePerms(a.Value) {
							addDiag("QNX8-SEC-001", SeverityError,
								fmt.Sprintf("unsafe persistent file permissions [perms=%s] applied to subsequent image entries", a.Value),
								"Restrict persistent permissions to 0755 for executables or 0644/0440 for configs; avoid 0777 or setuid bits.",
								a.Line, a.Column)
						}
					case "uid":
						activeUID = a.Value
					case "autoso", "+autoso":
						hasAutoso = true
					}
				}
				continue
			}

			// Inspect inline attributes on this specific entry.
			entryUID := activeUID
			for _, a := range entry.Attributes {
				if a.Key == "perms" && isUnsafePerms(a.Value) {
					addDiag("QNX8-SEC-001", SeverityError,
						fmt.Sprintf("unsafe file permissions [perms=%s] on %q", a.Value, displayTarget(entry)),
						"Use least-privilege octal modes (e.g. [perms=0755] or [perms=0640]) and avoid world-writable or unexpected setuid modes.",
						a.Line, a.Column)
				}
				if a.Key == "uid" {
					entryUID = a.Value
				}
				if a.Key == "autoso" || a.Key == "+autoso" {
					hasAutoso = true
				}
			}

			// Track environment assignments inside [+script]
			if entry.Kind == EntryEnvVar {
				if entry.Dest == "PATH" && strings.Contains(entry.Source, "/proc/boot") {
					hasPathProcBoot = true
				}
				if strings.Contains(strings.ToLower(entry.Source), "io-pkt") || strings.Contains(strings.ToLower(entry.Source), "npm-") {
					addDiag("QNX8-NET-001", SeverityError,
						fmt.Sprintf("legacy QNX 7.x networking reference in %s=%s", entry.Dest, entry.Source),
						"Remove io-pkt/npm-* environment settings and configure QNX 8.0 io-sock.",
						entry.Line, entry.Column)
				}
				continue
			}

			// Check QNX 7 -> 8 networking migration issues in both file paths and script commands.
			combinedText := strings.ToLower(strings.Join([]string{entry.Dest, entry.Source, entry.Command, strings.Join(entry.Args, " ")}, " "))
			if legacyToken := detectLegacyNetwork(combinedText); legacyToken != "" {
				addDiag("QNX8-NET-001", SeverityError,
					fmt.Sprintf("legacy QNX 7.x networking component %q is unsupported on QNX 8.0", legacyToken),
					"Replace io-pkt* and npm-*.so with QNX 8.0 modular io-sock and devs-*.so drivers.",
					entry.Line, entry.Column)
			}

			// Detect secpol usage (`secpol`, `secpolcompile`, `secpolpush`, `/etc/secpol`, `-P`).
			if strings.Contains(combinedText, "secpol") {
				hasSecpol = true
			}
			for _, arg := range entry.Args {
				if arg == "-P" || strings.HasPrefix(arg, "-P") {
					hasSecpol = true
				}
			}

			// Detect instrumented kernel & tracelogger.
			if strings.Contains(combinedText, "procnto-smp-instr") || strings.Contains(combinedText, "procnto-instr") {
				hasInstrumentedKernel = true
			}
			if entry.Command == "tracelogger" || strings.HasSuffix(entry.Command, "/tracelogger") ||
				strings.Contains(entry.Dest, "tracelogger") ||
				(strings.Contains(entry.Command, "procnto") && hasTraceFlag(entry.Args)) {
				if !hasTracelogger {
					hasTracelogger = true
					traceloggerLine = entry.Line
					traceloggerCol = entry.Column
				}
			}

			// Track script commands (boot sequence)
			if entry.Kind == EntryScriptCommand {
				cmdBase := path.Base(entry.Command)
				if !hasPathProcBoot && !strings.HasPrefix(entry.Command, "/") && !isBuiltInScriptKeyword(cmdBase) {
					addDiag("QNX8-IFS-003", SeverityWarning,
						fmt.Sprintf("command %q invoked before PATH=/proc/boot is configured in [+script]", entry.Command),
						"Set PATH=/proc/boot (or invoke /proc/boot/"+cmdBase+") near the top of [+script].",
						entry.Line, entry.Column)
				}

				if isPrivilegedService(cmdBase) && !hasPrivilegeDropArgs(entry.Args) && (entryUID == "" || entryUID == "0") {
					servicesWithoutDrop = append(servicesWithoutDrop, entry)
				}
				if hasChmod777(cmdBase, entry.Args) {
					addDiag("QNX8-SEC-001", SeverityError,
						fmt.Sprintf("bootstrap script invokes %q with permissive mode 0777", entry.Command),
						"Avoid world-writable permissions in [+script]; use strict modes (0755/0644) and secpol rules.",
						entry.Line, entry.Column)
				}
				continue
			}

			// File / InlineFile / Link entries in image payload
			if entry.Kind == EntryFile || entry.Kind == EntryInlineFile || entry.Kind == EntryLink {
				normDest := normalizeDest(entry.Dest)
				base := path.Base(normDest)

				// Track shared libs and user executables
				if strings.HasPrefix(base, "libc.so") {
					hasLibc = true
				}
				if strings.HasPrefix(base, "libm.so") {
					hasLibm = true
				}
				if entry.Kind == EntryFile && !isSharedLib(base) && !strings.HasPrefix(base, "startup-") && !strings.HasPrefix(base, "procnto") {
					if !hasUserBinaries {
						hasUserBinaries = true
						firstUserBinaryLine = entry.Line
						firstUserBinaryCol = entry.Column
					}
					if needsMathHint(base) {
						hasMathConsumer = true
					}
				}

				// Duplicate destination check (QNX8-IFS-001)
				if prev, exists := stagedDests[normDest]; exists {
					addDiag("QNX8-IFS-001", SeverityError,
						fmt.Sprintf("duplicate boot image destination %q (first defined at line %d)", normDest, prev.Line),
						"Remove or rename the duplicate destination path so mkifs image layout remains deterministic.",
						entry.Line, entry.Column)
				} else {
					stagedDests[normDest] = entry
					stagedBase[base] = true
				}

				// Check root service entries lacking privilege drop attributes when staged directly
				if entry.Kind == EntryFile && isPrivilegedService(base) && (entryUID == "" || entryUID == "0") {
					if activePerms == "" || entryUID == "0" {
						// Recorded only if secpol is missing globally (checked after loop)
						servicesWithoutDrop = append(servicesWithoutDrop, entry)
					}
				}
			}
		}
	}

	// Post-pass cross-section checks:
	// 1) QNX8-TRACE-001: tracelogger / trace configuration without procnto-smp-instr
	if hasTracelogger && !hasInstrumentedKernel {
		addDiag("QNX8-TRACE-001", SeverityError,
			"tracelogger or kernel tracing configured without an instrumented kernel (procnto-smp-instr / procnto-instr)",
			"Switch the microkernel binary in [+script] to procnto-smp-instr so .kev trace events can be captured.",
			traceloggerLine, traceloggerCol)
	}

	// 2) QNX8-SEC-002: missing secpol policy or root services lacking uid/gid drop
	if !hasSecpol {
		if len(servicesWithoutDrop) > 0 {
			for _, svc := range servicesWithoutDrop {
				addDiag("QNX8-SEC-002", SeverityWarning,
					fmt.Sprintf("service %q runs without QNX 8.0 secpol enforcement or non-root uid/gid drop", displayTarget(svc)),
					"Bundle compiled security policy via secpol (e.g. secpolpush / -P) and drop privileges with [uid=... gid=...] or on -u.",
					svc.Line, svc.Column)
			}
		} else {
			addDiag("QNX8-SEC-002", SeverityWarning,
				"no QNX 8.0 security policy (secpol / secpolpush) detected in boot image",
				"Add compiled secpol rules (/etc/system/config/secpol.bin) and enable secpol enforcement in [+script].",
				1, 1)
		}
	}

	// 3) QNX8-IFS-002: dangling [type=link] symlink targets
	for _, sec := range bf.Sections {
		for _, entry := range sec.Entries {
			if entry.Kind != EntryLink {
				continue
			}
			target := strings.TrimSpace(entry.Source)
			if target == "" {
				addDiag("QNX8-IFS-002", SeverityError,
					fmt.Sprintf("symlink %q declared with [type=link] has an empty target", entry.Dest),
					"Provide a valid target path (e.g. [type=link] /bin/sh=/proc/boot/ksh).",
					entry.Line, entry.Column)
				continue
			}
			normTarget := normalizeDest(target)
			baseTarget := path.Base(normTarget)
			_, exactFound := stagedDests[normTarget]
			if !exactFound && !stagedBase[baseTarget] && !isBuiltinKernelTarget(normTarget) {
				addDiag("QNX8-IFS-002", SeverityError,
					fmt.Sprintf("dangling [type=link] %q -> %q: target is not staged in the boot image", entry.Dest, target),
					"Stage the target binary/library in the buildfile or update the link target path.",
					entry.Line, entry.Column)
			}
		}
	}

	// 4) QNX8-IFS-003: missing libc.so / libm.so when user binaries are staged without [autoso]
	if hasUserBinaries && !hasAutoso {
		if !hasLibc {
			addDiag("QNX8-IFS-003", SeverityWarning,
				"user binaries staged in boot image without explicit libc.so or [autoso]",
				"Add libc.so (and libc.so.6/libc.so.5 target link if required) or enable [autoso] for automatic shared object resolution.",
				firstUserBinaryLine, firstUserBinaryCol)
		}
		if hasMathConsumer && !hasLibm {
			addDiag("QNX8-IFS-003", SeverityWarning,
				"control/telemetry/sensor binaries staged without libm.so or [autoso]",
				"Stage libm.so alongside libc.so so floating-point math dependencies resolve at boot.",
				firstUserBinaryLine, firstUserBinaryCol)
		}
	}

	summary.Diagnostics = diags
	for _, d := range diags {
		switch d.Severity {
		case SeverityError:
			summary.Errors++
		case SeverityWarning:
			summary.Warnings++
		case SeverityNote:
			summary.Notes++
		}
	}
	summary.Total = len(diags)
	return summary
}

func displayTarget(e Entry) string {
	if e.Dest != "" {
		return e.Dest
	}
	if e.Command != "" {
		return e.Command
	}
	return e.Source
}

func isUnsafePerms(val string) bool {
	cleaned := strings.TrimSpace(val)
	if cleaned == "*" || cleaned == "" {
		return false
	}
	mode, err := strconv.ParseInt(cleaned, 8, 32)
	if err != nil {
		return strings.Contains(cleaned, "777")
	}
	// World-writable (o+w = 0002) or setuid/setgid (04000 / 02000)
	if mode&0o002 != 0 {
		return true
	}
	if mode&0o6000 != 0 {
		return true
	}
	return false
}

func detectLegacyNetwork(text string) string {
	legacyTokens := []string{
		"io-pkt-v6-hc",
		"io-pkt-v4-hc",
		"io-pkt-v4",
		"io-pkt",
		"npm-tcpip",
		"npm-qnet",
		"npm-",
		"devnp-shim",
	}
	for _, tok := range legacyTokens {
		if strings.Contains(text, tok) {
			return tok
		}
	}
	return ""
}

func hasTraceFlag(args []string) bool {
	for _, a := range args {
		if a == "-k" || strings.HasPrefix(a, "-f") {
			return true
		}
	}
	return false
}

func isBuiltInScriptKeyword(cmd string) bool {
	switch cmd {
	case "display_msg", "waitfor", "reopen", "seedres", "umask", "echo", "startup-":
		return true
	}
	return strings.HasPrefix(cmd, "startup-") || strings.HasPrefix(cmd, "procnto")
}

func isPrivilegedService(base string) bool {
	if strings.HasPrefix(base, "io-sock") || strings.HasPrefix(base, "devc-") ||
		strings.HasPrefix(base, "devb-") || strings.HasPrefix(base, "devs-") ||
		base == "random" || base == "sshd" || base == "dumper" || base == "pipe" {
		return true
	}
	return false
}

func hasPrivilegeDropArgs(args []string) bool {
	for _, a := range args {
		if a == "-u" || a == "-U" || strings.HasPrefix(a, "-U") || strings.HasPrefix(a, "uid=") {
			return true
		}
	}
	return false
}

func hasChmod777(cmd string, args []string) bool {
	if cmd != "chmod" {
		return false
	}
	for _, a := range args {
		if a == "0777" || a == "777" || a == "a+rwx" {
			return true
		}
	}
	return false
}

func normalizeDest(dest string) string {
	d := strings.TrimSpace(dest)
	if d == "" {
		return ""
	}
	if !strings.HasPrefix(d, "/") {
		return "/proc/boot/" + d
	}
	return path.Clean(d)
}

func isSharedLib(base string) bool {
	return strings.Contains(base, ".so")
}

func needsMathHint(base string) bool {
	lower := strings.ToLower(base)
	return strings.Contains(lower, "lidar") || strings.Contains(lower, "motor") ||
		strings.Contains(lower, "fusion") || strings.Contains(lower, "nav") ||
		strings.Contains(lower, "telemetry") || strings.Contains(lower, "sensor") ||
		strings.Contains(lower, "rt_demo")
}

func isBuiltinKernelTarget(normTarget string) bool {
	return strings.HasPrefix(normTarget, "/proc/boot/procnto") ||
		strings.HasPrefix(normTarget, "/dev/")
}
