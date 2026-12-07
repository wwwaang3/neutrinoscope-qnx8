package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIIFSLintTableJSONSARIFAndStrict(t *testing.T) {
	healthy := filepath.Join("..", "..", "testdata", "qnx8_healthy.build")
	broken := filepath.Join("..", "..", "testdata", "qnx7_legacy_broken.build")

	var out, errBuf bytes.Buffer
	code := run([]string{"ifs-lint", "--strict", healthy}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0 on healthy build, got %d (stderr=%s)", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"ifs-lint", "--format", "sarif", "--strict", broken}, &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected exit 2 with --strict on broken build, got %d", code)
	}
	var sarif map[string]any
	if err := json.Unmarshal(out.Bytes(), &sarif); err != nil {
		t.Fatalf("expected valid SARIF JSON output: %v", err)
	}
	if sarif["version"] != "2.1.0" {
		t.Fatalf("expected SARIF 2.1.0, got %v", sarif["version"])
	}
}

func TestCLIKEVAnalyzeAndThreshold(t *testing.T) {
	healthyKEV := filepath.Join("..", "..", "testdata", "healthy_robotics.kev")
	invKEV := filepath.Join("..", "..", "testdata", "priority_inversion.kev")

	var out, errBuf bytes.Buffer
	code := run([]string{"kev-analyze", "--strict", healthyKEV}, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "HEALTHY") {
		t.Fatalf("expected healthy kev exit 0, got %d: %s", code, out.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"kev-analyze", "--format", "json", "--strict", invKEV}, &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected exit 2 with --strict on inversion trace, got %d", code)
	}
	if !strings.Contains(out.String(), "sensor_bus_mtx") {
		t.Fatalf("expected sensor_bus_mtx in JSON report: %s", out.String())
	}
}

func TestCLICMakeCheck(t *testing.T) {
	valid := filepath.Join("..", "..", "testdata", "valid_qnx8.toolchain.cmake")
	legacy := filepath.Join("..", "..", "testdata", "legacy_qnx7.toolchain.cmake")

	var out, errBuf bytes.Buffer
	if code := run([]string{"cmake-check", "--strict", valid}, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 on valid toolchain, got %d", code)
	}
	out.Reset()
	if code := run([]string{"cmake-check", "--strict", legacy}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on legacy toolchain, got %d", code)
	}
}

func TestCLIKEVGenAndRoundTrip(t *testing.T) {
	tmpOut := filepath.Join(t.TempDir(), "gen.kev")
	var out, errBuf bytes.Buffer
	if code := run([]string{"kev-gen", "--scenario", "ipc_deadlock", "--out", tmpOut}, &out, &errBuf); code != 0 {
		t.Fatalf("kev-gen failed (%d): %s", code, errBuf.String())
	}
	out.Reset()
	if code := run([]string{"kev-analyze", "--strict", tmpOut}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on generated deadlock trace, got %d", code)
	}
	if !strings.Contains(out.String(), "nav_planner -> sensor_hub -> actuator_srv") {
		t.Fatalf("expected deadlock cycle in output: %s", out.String())
	}
}

func TestCLIErrorsAndHelp(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"version"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "neutrinoscope v") {
		t.Fatalf("unexpected version result: %d %s", code, out.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"unknown-cmd"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on unknown subcommand, got %d", code)
	}
}
