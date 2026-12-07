package ifslint

import (
	"encoding/json"
	"fmt"
	"strings"
)

const sarifSchemaURL = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"

// SARIFReport implements a valid OASIS SARIF 2.1.0 document for GitHub Code Scanning.
type SARIFReport struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []SARIFRun `json:"runs"`
}

// SARIFRun represents a single tool execution run inside SARIF 2.1.0.
type SARIFRun struct {
	Tool    SARIFTool     `json:"tool"`
	Results []SARIFResult `json:"results"`
}

// SARIFTool describes the static analysis driver.
type SARIFTool struct {
	Driver SARIFDriver `json:"driver"`
}

// SARIFDriver describes NeutrinoScope metadata and rule catalog.
type SARIFDriver struct {
	Name           string          `json:"name"`
	InformationURI string          `json:"informationUri"`
	Version        string          `json:"version"`
	Rules          []SARIFRuleMeta `json:"rules"`
}

// SARIFRuleMeta holds rule documentation for GitHub Code Scanning.
type SARIFRuleMeta struct {
	ID                   string            `json:"id"`
	Name                 string            `json:"name"`
	ShortDescription     SARIFText         `json:"shortDescription"`
	FullDescription      SARIFText         `json:"fullDescription"`
	HelpURI              string            `json:"helpUri,omitempty"`
	DefaultConfiguration SARIFRuleDefaults `json:"defaultConfiguration"`
}

// SARIFRuleDefaults holds rule default severity.
type SARIFRuleDefaults struct {
	Level string `json:"level"`
}

// SARIFText wraps text fields in SARIF.
type SARIFText struct {
	Text string `json:"text"`
}

// SARIFResult represents one diagnostic finding mapped to a source location.
type SARIFResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   SARIFText       `json:"message"`
	Locations []SARIFLocation `json:"locations"`
}

// SARIFLocation locates a finding in a repository artifact.
type SARIFLocation struct {
	PhysicalLocation SARIFPhysicalLocation `json:"physicalLocation"`
}

// SARIFPhysicalLocation specifies file URI and 1-based line/column region.
type SARIFPhysicalLocation struct {
	ArtifactLocation SARIFArtifactLocation `json:"artifactLocation"`
	Region           SARIFRegion           `json:"region"`
}

// SARIFArtifactLocation identifies the analyzed file URI.
type SARIFArtifactLocation struct {
	URI string `json:"uri"`
}

// SARIFRegion holds 1-based start line and column.
type SARIFRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn"`
}

// ToSARIF converts lint findings into a compliant SARIF 2.1.0 report.
func ToSARIF(summary *LintSummary, version string) SARIFReport {
	var rules []SARIFRuleMeta
	for _, r := range Catalog {
		rules = append(rules, SARIFRuleMeta{
			ID:               r.ID,
			Name:             r.Name,
			ShortDescription: SARIFText{Text: r.Name},
			FullDescription:  SARIFText{Text: r.Description},
			HelpURI:          r.HelpURI,
			DefaultConfiguration: SARIFRuleDefaults{
				Level: string(r.Severity),
			},
		})
	}

	results := make([]SARIFResult, 0, len(summary.Diagnostics))
	for _, d := range summary.Diagnostics {
		uri := d.File
		if uri == "" {
			uri = "qnx8.build"
		}
		results = append(results, SARIFResult{
			RuleID:  d.RuleID,
			Level:   string(d.Severity),
			Message: SARIFText{Text: fmt.Sprintf("%s Remediation: %s", d.Message, d.Remediation)},
			Locations: []SARIFLocation{
				{
					PhysicalLocation: SARIFPhysicalLocation{
						ArtifactLocation: SARIFArtifactLocation{URI: uri},
						Region: SARIFRegion{
							StartLine:   maxInt(d.Line, 1),
							StartColumn: maxInt(d.Column, 1),
						},
					},
				},
			},
		})
	}

	return SARIFReport{
		Schema:  sarifSchemaURL,
		Version: "2.1.0",
		Runs: []SARIFRun{
			{
				Tool: SARIFTool{
					Driver: SARIFDriver{
						Name:           "NeutrinoScope ifs-lint",
						InformationURI: "https://github.com/wwwaang3/neutrinoscope-qnx8",
						Version:        version,
						Rules:          rules,
					},
				},
				Results: results,
			},
		},
	}
}

// FormatTable renders a crisp human-readable summary and diagnostics table.
func FormatTable(summary *LintSummary) string {
	var sb strings.Builder
	arch := summary.Architecture
	if arch == "" {
		arch = "unspecified"
	}
	fmt.Fprintf(&sb, "NeutrinoScope ifs-lint | file=%s | arch=%s | sections=%d | entries=%d\n",
		summary.File, arch, summary.Sections, summary.Entries)
	fmt.Fprintf(&sb, "Summary: %d error(s), %d warning(s), %d note(s)\n",
		summary.Errors, summary.Warnings, summary.Notes)

	if len(summary.Diagnostics) == 0 {
		sb.WriteString("PASS: No QNX 8.0 image or security issues detected.\n")
		return sb.String()
	}

	sb.WriteString(strings.Repeat("-", 96) + "\n")
	fmt.Fprintf(&sb, "%-8s %-15s %-9s %s\n", "SEV", "RULE", "LOC", "MESSAGE")
	sb.WriteString(strings.Repeat("-", 96) + "\n")
	for _, d := range summary.Diagnostics {
		loc := fmt.Sprintf("%d:%d", d.Line, d.Column)
		fmt.Fprintf(&sb, "%-8s %-15s %-9s %s\n", strings.ToUpper(string(d.Severity)), d.RuleID, loc, d.Message)
		fmt.Fprintf(&sb, "         fix: %s\n", d.Remediation)
	}
	return sb.String()
}

// FormatJSON serializes LintSummary with indentation.
func FormatJSON(summary *LintSummary) ([]byte, error) {
	return json.MarshalIndent(summary, "", "  ")
}

// FormatSARIF serializes SARIF 2.1.0 with indentation.
func FormatSARIF(summary *LintSummary, version string) ([]byte, error) {
	return json.MarshalIndent(ToSARIF(summary, version), "", "  ")
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
