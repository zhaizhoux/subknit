package sub

import (
	"encoding/json"
	"fmt"
	"strings"
)

// FormatTable renders a crisp terminal subagent & slash-command audit summary.
func FormatTable(r *AuditReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "subknit — Zero-Dep Custom Subagent & Slash-Command Security Auditor\n")
	fmt.Fprintf(&b, "====================================================================\n")
	fmt.Fprintf(&b, "Target       : %s (%d definition file(s) audited)\n", r.Target, r.FilesCount)
	fmt.Fprintf(&b, "Health Score : %d/100 (Grade %s) | HIGH=%d MEDIUM=%d LOW=%d\n",
		r.HealthScore, r.Grade, r.HighCount, r.MediumCount, r.LowCount)

	if len(r.Findings) == 0 {
		b.WriteString("\nPASS — subagent frontmatter, least-privilege tools, turn limits, and routing triggers are clean.\n")
		return b.String()
	}

	b.WriteString("\nFindings\n--------------------------------------------------------------------\n")
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "  [%-6s] %-5s %-30s %s:%d\n", f.Severity, f.RuleID, f.Kind, f.File, f.Line)
		fmt.Fprintf(&b, "          %s\n", f.Detail)
		fmt.Fprintf(&b, "          Fix: %s\n", f.Suggestion)
	}
	return b.String()
}

// FormatMarkdown renders a GitHub PR Markdown audit report.
func FormatMarkdown(r *AuditReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## subknit Subagent Audit Report — `%s`\n\n", r.Target)
	fmt.Fprintf(&b, "**Health Score:** `%d/100 (Grade %s)` | **Files:** `%d`\n\n", r.HealthScore, r.Grade, r.FilesCount)
	if len(r.Findings) == 0 {
		b.WriteString("> **PASS** — Subagent and command definitions satisfy least-privilege checks.\n")
		return b.String()
	}
	b.WriteString("| Rule | Severity | File | Detail |\n|---|---|---|---|\n")
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "| `%s` | **%s** | `%s` | %s |\n", f.RuleID, f.Severity, f.File, f.Detail)
	}
	return b.String()
}

// FormatSARIF emits SARIF 2.1.0 JSON for GitHub Code Scanning.
func FormatSARIF(r *AuditReport) ([]byte, error) {
	results := make([]map[string]any, 0, len(r.Findings))
	for _, f := range r.Findings {
		level := "note"
		switch f.Severity {
		case "HIGH":
			level = "error"
		case "MEDIUM":
			level = "warning"
		}
		line := f.Line
		if line <= 0 {
			line = 1
		}
		results = append(results, map[string]any{
			"ruleId":  f.RuleID,
			"level":   level,
			"message": map[string]any{"text": fmt.Sprintf("[%s] %s Fix: %s", f.Kind, f.Detail, f.Suggestion)},
			"locations": []map[string]any{{
				"physicalLocation": map[string]any{
					"artifactLocation": map[string]any{"uri": f.File},
					"region":           map[string]any{"startLine": line},
				},
			}},
		})
	}
	sarif := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{{
			"tool": map[string]any{
				"driver": map[string]any{
					"name":    "subknit",
					"version": "0.1.0",
				},
			},
			"results": results,
		}},
	}
	return json.MarshalIndent(sarif, "", "  ")
}

// FormatJSON marshals any struct to indented JSON.
func FormatJSON(v any) ([]byte, error) {
	return json.MarshalIndent(v, "", "  ")
}
