package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/wwwaang3/neutrinoscope-qnx8/internal/cmakecheck"
	"github.com/wwwaang3/neutrinoscope-qnx8/internal/ifslint"
	"github.com/wwwaang3/neutrinoscope-qnx8/internal/kev"
)

const Version = "1.0.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 1
	}

	switch args[0] {
	case "ifs-lint":
		return runIFSLint(args[1:], stdout, stderr)
	case "kev-analyze":
		return runKEVAnalyze(args[1:], stdout, stderr)
	case "cmake-check":
		return runCMakeCheck(args[1:], stdout, stderr)
	case "kev-gen":
		return runKEVGen(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "neutrinoscope v%s (QNX Neutrino 8.0 / SDP 8.0 host diagnostics)\n", Version)
		return 0
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 1
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `NeutrinoScope - Host-Based QNX Neutrino 8.0 (SDP 8.0) Diagnostics CLI

Usage:
  neutrinoscope <command> [flags] [path]

Commands:
  ifs-lint     Analyze QNX 8.0 mkifs .build files (io-sock, secpol, perms, procnto-smp-instr, symlinks, SARIF)
  kev-analyze  Parse binary QNX tracelogger .kev files & detect priority inversions, IPC deadlocks, ISR spikes
  cmake-check  Verify QNX SDP 8.0 CMake toolchain & CMakePresets.json files (qcc/q++, target tuples, io-sock)
  kev-gen      Generate deterministic binary .kev fixtures for testing and Codelab walkthroughs
  version      Print NeutrinoScope version

Run 'neutrinoscope <command> --help' for subcommand flags.`)
}

func runIFSLint(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ifs-lint", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "table", "output format: table | json | sarif")
	strict := fs.Bool("strict", false, "exit with code 2 when any error or warning is detected")
	failOnError := fs.Bool("fail-on-error", false, "exit with code 2 when any error-severity issue is detected")
	fileFlag := fs.String("file", "", "path to mkifs .build file")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	target := *fileFlag
	if target == "" && fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	if target == "" {
		fmt.Fprintln(stderr, "ifs-lint: missing .build file path")
		return 1
	}

	raw, err := os.ReadFile(target)
	if err != nil {
		fmt.Fprintf(stderr, "ifs-lint: read %s: %v\n", target, err)
		return 1
	}

	summary, err := ifslint.Lint(target, string(raw))
	if err != nil {
		fmt.Fprintf(stderr, "ifs-lint: parse error in %s: %v\n", target, err)
		return 1
	}

	switch strings.ToLower(*format) {
	case "table":
		fmt.Fprint(stdout, ifslint.FormatTable(summary))
	case "json":
		b, err := ifslint.FormatJSON(summary)
		if err != nil {
			fmt.Fprintf(stderr, "ifs-lint: json marshal: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, string(b))
	case "sarif":
		b, err := ifslint.FormatSARIF(summary, Version)
		if err != nil {
			fmt.Fprintf(stderr, "ifs-lint: sarif marshal: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, string(b))
	default:
		fmt.Fprintf(stderr, "ifs-lint: unsupported format %q (expected table|json|sarif)\n", *format)
		return 1
	}

	if *strict && summary.Total > 0 {
		return 2
	}
	if *failOnError && summary.Errors > 0 {
		return 2
	}
	return 0
}

func runKEVAnalyze(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("kev-analyze", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "table", "output format: table | json")
	strict := fs.Bool("strict", false, "exit with code 2 when RTOS anomalies (inversions/deadlocks/ISR spikes) exist")
	isrThresh := fs.Float64("isr-threshold-us", 50.0, "ISR duration spike threshold in microseconds")
	fileFlag := fs.String("file", "", "path to binary .kev file")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	target := *fileFlag
	if target == "" && fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	if target == "" {
		fmt.Fprintln(stderr, "kev-analyze: missing .kev file path")
		return 1
	}

	raw, err := os.ReadFile(target)
	if err != nil {
		fmt.Fprintf(stderr, "kev-analyze: read %s: %v\n", target, err)
		return 1
	}

	trace, err := kev.ParseBytes(raw)
	if err != nil {
		fmt.Fprintf(stderr, "kev-analyze: parse %s: %v\n", target, err)
		return 1
	}

	report := kev.Analyze(trace, kev.AnalysisOptions{ISRThresholdUs: *isrThresh})

	switch strings.ToLower(*format) {
	case "table":
		fmt.Fprint(stdout, kev.FormatTable(report))
	case "json":
		b, err := kev.FormatJSON(report)
		if err != nil {
			fmt.Fprintf(stderr, "kev-analyze: json marshal: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, string(b))
	default:
		fmt.Fprintf(stderr, "kev-analyze: unsupported format %q (expected table|json)\n", *format)
		return 1
	}

	if *strict && !report.Healthy {
		return 2
	}
	return 0
}

func runCMakeCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cmake-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "table", "output format: table | json")
	strict := fs.Bool("strict", false, "exit with code 2 when errors or warnings are found")
	fileFlag := fs.String("file", "", "path to CMake toolchain or CMakePresets.json")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	target := *fileFlag
	if target == "" && fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	if target == "" {
		fmt.Fprintln(stderr, "cmake-check: missing toolchain or preset file path")
		return 1
	}

	raw, err := os.ReadFile(target)
	if err != nil {
		fmt.Fprintf(stderr, "cmake-check: read %s: %v\n", target, err)
		return 1
	}

	report := cmakecheck.CheckFile(target, string(raw))
	switch strings.ToLower(*format) {
	case "table":
		fmt.Fprint(stdout, cmakecheck.FormatTable(report))
	case "json":
		b, err := cmakecheck.FormatJSON(report)
		if err != nil {
			fmt.Fprintf(stderr, "cmake-check: json marshal: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, string(b))
	default:
		fmt.Fprintf(stderr, "cmake-check: unsupported format %q (expected table|json)\n", *format)
		return 1
	}

	if *strict && (!report.Passed || report.Warnings > 0) {
		return 2
	}
	return 0
}

func runKEVGen(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("kev-gen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	scenario := fs.String("scenario", "healthy_robotics", "scenario: healthy_robotics | priority_inversion | ipc_deadlock")
	outPath := fs.String("out", "", "output .kev file path")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	if *outPath == "" {
		fmt.Fprintln(stderr, "kev-gen: missing --out path")
		return 1
	}

	data, err := kev.GenerateScenario(kev.FixtureScenario(*scenario))
	if err != nil {
		fmt.Fprintf(stderr, "kev-gen: %v\n", err)
		return 1
	}

	if err := os.WriteFile(*outPath, data, 0o644); err != nil {
		fmt.Fprintf(stderr, "kev-gen: write %s: %v\n", *outPath, err)
		return 1
	}
	fmt.Fprintf(stdout, "Generated %s (%d bytes, scenario=%s)\n", *outPath, len(data), *scenario)
	return 0
}
