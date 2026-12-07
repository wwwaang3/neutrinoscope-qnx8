package ifslint

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func hasRule(s *LintSummary, ruleID string) bool {
	for _, d := range s.Diagnostics {
		if d.RuleID == ruleID {
			return true
		}
	}
	return false
}

func TestLexTokensAndLineColumns(t *testing.T) {
	input := "# comment\n[perms=0755] /proc/boot/app = \\\n  \"/tmp/app\"\n"
	toks, err := Lex(input)
	if err != nil {
		t.Fatalf("Lex failed: %v", err)
	}
	if len(toks) < 6 {
		t.Fatalf("expected >= 6 tokens, got %d", len(toks))
	}
	if toks[0].Kind != TokComment || toks[0].Line != 1 {
		t.Fatalf("unexpected first token: %+v", toks[0])
	}
	if toks[2].Kind != TokAttrBlock || toks[2].Value != "perms=0755" || toks[2].Line != 2 || toks[2].Column != 1 {
		t.Fatalf("unexpected attr token: %+v", toks[2])
	}
	foundString := false
	for _, tok := range toks {
		if tok.Kind == TokString && tok.Value == "/tmp/app" {
			foundString = true
		}
	}
	if !foundString {
		t.Fatalf("expected string token across line continuation")
	}
}

func TestLexUnterminatedErrors(t *testing.T) {
	if _, err := Lex("[perms=0755\n"); err == nil {
		t.Fatalf("expected error for unterminated attribute block")
	}
	if _, err := Lex("display_msg \"unterminated\n"); err == nil {
		t.Fatalf("expected error for unterminated string literal")
	}
}

func TestParseSectionsAndAST(t *testing.T) {
	src := `
[virtual=aarch64le,raw] .bootstrap = {
    startup-qemu-virt -v
    PATH=/proc/boot
    procnto-smp-instr -v
}
[+script] .script = {
    PATH=/proc/boot
    secpolpush /etc/system/config/secpol.bin
}
[type=link] /bin/sh=/proc/boot/ksh
/etc/conf = {
    key=1
}
ksh
`
	bf, err := Parse("test.build", src)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(bf.Sections) != 3 {
		t.Fatalf("expected 3 sections (image, .bootstrap, +script), got %d", len(bf.Sections))
	}
	if bf.Sections[1].Name != ".bootstrap" || bf.Sections[2].Name != "+script" {
		t.Fatalf("unexpected section names: %s, %s", bf.Sections[1].Name, bf.Sections[2].Name)
	}
}

func TestRuleQNX8Net001LegacyIOPkt(t *testing.T) {
	src := `
[virtual=aarch64le,raw] .bootstrap = {
    procnto-smp-instr -v
}
[+script] .script = {
    PATH=/proc/boot
    secpolpush /etc/secpol.bin
    io-pkt-v6-hc -d virtio
}
libc.so
npm-tcpip.so
`
	s, err := Lint("legacy.build", src)
	if err != nil {
		t.Fatalf("Lint failed: %v", err)
	}
	if !hasRule(s, "QNX8-NET-001") {
		t.Fatalf("expected QNX8-NET-001 for io-pkt/npm-tcpip, got %+v", s.Diagnostics)
	}
}

func TestRuleQNX8Sec001PermsAndSetuid(t *testing.T) {
	src := `
[virtual=aarch64le,raw] .bootstrap = {
    procnto-smp-instr -v
}
[+script] .script = {
    PATH=/proc/boot
    secpolpush /etc/secpol.bin
    chmod 0777 /tmp
}
[perms=4755] /proc/boot/helper=helper
libc.so
`
	s, err := Lint("perms.build", src)
	if err != nil {
		t.Fatalf("Lint failed: %v", err)
	}
	count := 0
	for _, d := range s.Diagnostics {
		if d.RuleID == "QNX8-SEC-001" {
			count++
		}
	}
	if count < 2 {
		t.Fatalf("expected >= 2 QNX8-SEC-001 diagnostics (chmod 0777 + setuid 4755), got %d", count)
	}
}

func TestRuleQNX8Sec002MissingSecpol(t *testing.T) {
	src := `
[virtual=aarch64le,raw] .bootstrap = {
    procnto-smp-instr -v
}
[+script] .script = {
    PATH=/proc/boot
    io-sock -m pci
}
libc.so
io-sock
`
	s, err := Lint("nosecpol.build", src)
	if err != nil {
		t.Fatalf("Lint failed: %v", err)
	}
	if !hasRule(s, "QNX8-SEC-002") {
		t.Fatalf("expected QNX8-SEC-002 when secpol missing, got %+v", s.Diagnostics)
	}
}

func TestRuleQNX8Trace001WithoutInstrKernel(t *testing.T) {
	src := `
[virtual=aarch64le,raw] .bootstrap = {
    procnto-smp -v
}
[+script] .script = {
    PATH=/proc/boot
    secpolpush /etc/secpol.bin
    tracelogger -n 1 -d /tmp/t.kev
}
libc.so
tracelogger
`
	s, err := Lint("noinstr.build", src)
	if err != nil {
		t.Fatalf("Lint failed: %v", err)
	}
	if !hasRule(s, "QNX8-TRACE-001") {
		t.Fatalf("expected QNX8-TRACE-001 when tracelogger used without procnto-smp-instr")
	}
}

func TestRuleQNX8IFS001DuplicateAnd002DanglingSymlink(t *testing.T) {
	src := `
[virtual=aarch64le,raw] .bootstrap = {
    procnto-smp-instr -v
}
[+script] .script = {
    PATH=/proc/boot
    secpolpush /etc/secpol.bin
}
[type=link] /bin/sh=/proc/boot/nonexistent_ksh
libc.so
/proc/boot/sensor_node=bin/sensor_v1
/proc/boot/sensor_node=bin/sensor_v2
`
	s, err := Lint("dup_link.build", src)
	if err != nil {
		t.Fatalf("Lint failed: %v", err)
	}
	if !hasRule(s, "QNX8-IFS-001") {
		t.Fatalf("expected QNX8-IFS-001 for duplicate destination")
	}
	if !hasRule(s, "QNX8-IFS-002") {
		t.Fatalf("expected QNX8-IFS-002 for dangling symlink")
	}
}

func TestRuleQNX8IFS003AutosoBypass(t *testing.T) {
	src := `
[virtual=aarch64le,raw,autoso] .bootstrap = {
    procnto-smp-instr -v
}
[+script] .script = {
    PATH=/proc/boot
    secpolpush /etc/secpol.bin
}
/proc/boot/lidar_fusion=bin/lidar_fusion
`
	s, err := Lint("autoso.build", src)
	if err != nil {
		t.Fatalf("Lint failed: %v", err)
	}
	if hasRule(s, "QNX8-IFS-003") {
		t.Fatalf("did not expect QNX8-IFS-003 when autoso and PATH=/proc/boot are present: %+v", s.Diagnostics)
	}
}

func TestSARIF210SchemaAndFixtures(t *testing.T) {
	healthyBytes, err := os.ReadFile(filepath.Join("..", "..", "testdata", "qnx8_healthy.build"))
	if err != nil {
		t.Fatalf("read healthy fixture: %v", err)
	}
	healthySummary, err := Lint("testdata/qnx8_healthy.build", string(healthyBytes))
	if err != nil {
		t.Fatalf("lint healthy fixture: %v", err)
	}
	if healthySummary.Errors != 0 || healthySummary.Warnings != 0 {
		t.Fatalf("expected healthy fixture to pass cleanly, got %+v", healthySummary.Diagnostics)
	}

	brokenBytes, err := os.ReadFile(filepath.Join("..", "..", "testdata", "qnx7_legacy_broken.build"))
	if err != nil {
		t.Fatalf("read broken fixture: %v", err)
	}
	brokenSummary, err := Lint("testdata/qnx7_legacy_broken.build", string(brokenBytes))
	if err != nil {
		t.Fatalf("lint broken fixture: %v", err)
	}
	if brokenSummary.Errors < 5 {
		t.Fatalf("expected >= 5 errors on broken fixture, got %d", brokenSummary.Errors)
	}

	sarifBytes, err := FormatSARIF(brokenSummary, "1.0.0")
	if err != nil {
		t.Fatalf("FormatSARIF: %v", err)
	}
	var parsed SARIFReport
	if err := json.Unmarshal(sarifBytes, &parsed); err != nil {
		t.Fatalf("unmarshal SARIF: %v", err)
	}
	if parsed.Version != "2.1.0" || !strings.Contains(parsed.Schema, "sarif-schema-2.1.0.json") {
		t.Fatalf("invalid SARIF header: version=%s schema=%s", parsed.Version, parsed.Schema)
	}
	if len(parsed.Runs) != 1 || len(parsed.Runs[0].Tool.Driver.Rules) != len(Catalog) {
		t.Fatalf("unexpected SARIF runs/rules count")
	}
	if len(parsed.Runs[0].Results) != brokenSummary.Total {
		t.Fatalf("SARIF results (%d) != diagnostic total (%d)", len(parsed.Runs[0].Results), brokenSummary.Total)
	}
}
