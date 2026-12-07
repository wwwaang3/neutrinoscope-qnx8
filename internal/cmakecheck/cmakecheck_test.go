package cmakecheck

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidQNX8ToolchainsAndTemplates(t *testing.T) {
	paths := []string{
		filepath.Join("..", "..", "testdata", "valid_qnx8.toolchain.cmake"),
		filepath.Join("..", "..", "templates", "qnx8-aarch64le.toolchain.cmake"),
		filepath.Join("..", "..", "templates", "qnx8-x86_64.toolchain.cmake"),
	}
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		rep := CheckFile(p, string(raw))
		if !rep.Passed || rep.Errors != 0 || rep.Warnings != 0 {
			t.Fatalf("expected %s to pass cleanly, got %+v", p, rep.Findings)
		}
	}
}

func TestLegacyQNX7ToolchainDetection(t *testing.T) {
	p := filepath.Join("..", "..", "testdata", "legacy_qnx7.toolchain.cmake")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	rep := CheckFile(p, string(raw))
	if rep.Passed || rep.Errors < 4 {
		t.Fatalf("expected legacy_qnx7.toolchain.cmake to fail with >= 4 errors, got %+v", rep)
	}
}

func TestMissingRequiredFieldsToolchain(t *testing.T) {
	raw := `# empty toolchain`
	rep := CheckFile("empty.toolchain.cmake", raw)
	if rep.Passed || rep.Errors < 3 {
		t.Fatalf("expected errors for missing QNX system/compiler/target, got %+v", rep.Findings)
	}
}

func TestCMakePresetsValidation(t *testing.T) {
	validPath := filepath.Join("..", "..", "templates", "CMakePresets.json")
	raw, err := os.ReadFile(validPath)
	if err != nil {
		t.Fatalf("read presets: %v", err)
	}
	rep := CheckFile(validPath, string(raw))
	if !rep.Passed || rep.Warnings != 0 {
		t.Fatalf("expected valid CMakePresets.json, got %+v", rep.Findings)
	}

	bad := CheckFile("bad.json", `{"version": 1, "configurePresets": [{"name": "missing_tc"}]}`)
	if bad.Passed || bad.Errors == 0 || bad.Warnings == 0 {
		t.Fatalf("expected errors & warnings on broken CMakePresets.json, got %+v", bad)
	}
}
