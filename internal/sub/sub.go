package sub

import (
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// AgentDoc models a parsed .claude/agents/*.md subagent or .claude/commands/*.md custom slash command.
type AgentDoc struct {
	File           string   `json:"file"`
	Kind           string   `json:"kind"` // agent or command
	HasFrontmatter bool     `json:"has_frontmatter"`
	Name           string   `json:"name"`
	Description    string   `json:"description"`
	Tools          []string `json:"tools,omitempty"`
	ToolsDeclared  bool     `json:"tools_declared"`
	Model          string   `json:"model,omitempty"`
	PermissionMode string   `json:"permission_mode,omitempty"`
	MaxTurns       int      `json:"max_turns"`
	Body           string   `json:"-"`
	EstTokens      int      `json:"est_tokens"`
}

// Finding represents one subagent or slash-command security/routing issue (SA001-SA008).
type Finding struct {
	RuleID     string `json:"rule_id"`
	Kind       string `json:"kind"`
	Severity   string `json:"severity"` // HIGH, MEDIUM, LOW
	File       string `json:"file"`
	Line       int    `json:"line"`
	Detail     string `json:"detail"`
	Suggestion string `json:"suggestion"`
}

// AuditReport aggregates parsed subagent/command definitions and SA001-SA008 findings.
type AuditReport struct {
	Target      string     `json:"target"`
	FilesCount  int        `json:"files_count"`
	Agents      []AgentDoc `json:"agents"`
	HighCount   int        `json:"high_count"`
	MediumCount int        `json:"medium_count"`
	LowCount    int        `json:"low_count"`
	HealthScore int        `json:"health_score"`
	Grade       string     `json:"grade"`
	Findings    []Finding  `json:"findings"`
}

var (
	reDangerousBang = regexp.MustCompile(`(?i)!\x60[^\x60]*(curl|wget|rm\s+-rf|sudo|\benv\b|printenv|\.ssh|\.env|nc\s|bash\s+-c)[^\x60]*\x60`)
	legacyModels    = map[string]bool{
		"claude-2.1": true, "claude-2.0": true, "claude-instant-1.2": true,
		"claude-3-sonnet-20240229": true, "claude-3-opus-20240229": true,
		"gpt-3.5-turbo": true, "gpt-4-0314": true, "text-davinci-003": true,
	}
)

// ParseMarkdown parses a Markdown subagent or command definition with YAML frontmatter.
func ParseMarkdown(file, content string) AgentDoc {
	kind := "agent"
	if strings.Contains(strings.ToLower(file), "commands") {
		kind = "command"
	}
	doc := AgentDoc{
		File: file,
		Kind: kind,
		Body: content,
	}
	trimmed := strings.TrimLeft(content, "\ufeff")
	if strings.HasPrefix(trimmed, "---\n") || strings.HasPrefix(trimmed, "---\r\n") {
		rest := trimmed[4:]
		if idx := strings.Index(rest, "\n---"); idx >= 0 {
			doc.HasFrontmatter = true
			fm := rest[:idx]
			after := rest[idx+4:]
			doc.Body = strings.TrimSpace(after)
			parseFrontmatter(fm, &doc)
		}
	}
	doc.EstTokens = int(math.Ceil(float64(len(strings.Fields(doc.Body))) * 1.35))
	return doc
}

func parseFrontmatter(fm string, doc *AgentDoc) {
	inToolsList := false
	for _, rawLine := range strings.Split(fm, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "- ") && inToolsList {
			t := strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "- ")), `"'`)
			if t != "" {
				doc.Tools = append(doc.Tools, t)
			}
			continue
		}
		inToolsList = false
		colon := strings.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(line[:colon]))
		v := strings.Trim(strings.TrimSpace(line[colon+1:]), `"'`)
		switch k {
		case "name":
			doc.Name = v
		case "description":
			doc.Description = v
		case "model":
			doc.Model = v
		case "permissionmode", "permission_mode":
			doc.PermissionMode = v
		case "maxturns", "max_turns":
			doc.MaxTurns, _ = strconv.Atoi(v)
		case "tools", "allowed-tools", "allowed_tools":
			doc.ToolsDeclared = true
			if v == "" {
				inToolsList = true
			} else {
				inner := strings.TrimSuffix(strings.TrimPrefix(v, "["), "]")
				for _, part := range strings.Split(inner, ",") {
					p := strings.Trim(strings.TrimSpace(part), `"'`)
					if p != "" {
						doc.Tools = append(doc.Tools, p)
					}
				}
			}
		}
	}
}

// ScanPath recursively scans a file or directory of .claude/agents/*.md and .claude/commands/*.md files.
func ScanPath(target string) (*AuditReport, error) {
	info, err := os.Stat(target)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", target, err)
	}
	var files []string
	if !info.IsDir() {
		files = []string{target}
	} else {
		err = filepath.WalkDir(target, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			if d.IsDir() {
				if d.Name() == ".git" || d.Name() == "node_modules" {
					return filepath.SkipDir
				}
				return nil
			}
			if strings.EqualFold(filepath.Ext(p), ".md") {
				files = append(files, p)
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("walk %s: %w", target, err)
		}
		sort.Strings(files)
	}
	docs := make([]AgentDoc, 0, len(files))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", f, err)
		}
		rel := f
		if info.IsDir() {
			if r, err := filepath.Rel(target, f); err == nil {
				rel = r
			}
		}
		docs = append(docs, ParseMarkdown(rel, string(b)))
	}
	return Audit(target, docs), nil
}

func isReadOnlyRole(doc AgentDoc) bool {
	s := strings.ToLower(doc.Name + " " + doc.File + " " + doc.Description)
	for _, kw := range []string{"review", "audit", "research", "explore", "read-only", "readonly", "inspector"} {
		if strings.Contains(s, kw) {
			return true
		}
	}
	return false
}

func tokenizeDesc(s string) map[string]float64 {
	stop := map[string]bool{
		"the": true, "and": true, "for": true, "with": true, "this": true, "that": true,
		"use": true, "when": true, "agent": true, "subagent": true, "code": true,
	}
	words := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	m := map[string]float64{}
	for _, w := range words {
		if len(w) > 2 && !stop[w] {
			m[w]++
		}
	}
	return m
}

func cosineSim(a, b map[string]float64) float64 {
	var dot, na, nb float64
	for k, va := range a {
		na += va * va
		if vb, ok := b[k]; ok {
			dot += va * vb
		}
	}
	for _, vb := range b {
		nb += vb * vb
	}
	if na == 0 || nb == 0 {
		return 0
	}
	return dot / (math.Sqrt(na) * math.Sqrt(nb))
}

// Audit evaluates a set of parsed subagent/command definitions against SA001-SA008.
func Audit(target string, docs []AgentDoc) *AuditReport {
	rep := &AuditReport{
		Target:     target,
		FilesCount: len(docs),
		Agents:     docs,
	}
	add := func(rule, kind, sev, file string, line int, detail, sug string) {
		rep.Findings = append(rep.Findings, Finding{
			RuleID:     rule,
			Kind:       kind,
			Severity:   sev,
			File:       file,
			Line:       line,
			Detail:     detail,
			Suggestion: sug,
		})
		switch sev {
		case "HIGH":
			rep.HighCount++
		case "MEDIUM":
			rep.MediumCount++
		case "LOW":
			rep.LowCount++
		}
	}

	for _, d := range docs {
		// SA001: Missing frontmatter or name/description
		if !d.HasFrontmatter || (d.Kind == "agent" && strings.TrimSpace(d.Name) == "") || len(strings.TrimSpace(d.Description)) < 15 {
			add("SA001", "MISSING_FRONTMATTER_META", "HIGH", d.File, 1,
				fmt.Sprintf("File %q lacks valid YAML frontmatter `name` or clear `description` (>=15 chars).", d.File),
				"Add `---` YAML frontmatter with `name`, explicit trigger `description`, `tools`, and `maxTurns`.")
		}

		// SA002: Over-privileged read-only / review / research subagent
		if d.Kind == "agent" && isReadOnlyRole(d) {
			if !d.ToolsDeclared {
				add("SA002", "OVERPRIVILEGED_READONLY_AGENT", "HIGH", d.File, 1,
					fmt.Sprintf("Read-only/review subagent %q omits `tools:` restriction (inherits full Bash/Write/Edit access).", d.Name),
					"Restrict `tools: Read, Grep, Glob` explicitly in frontmatter.")
			} else {
				for _, t := range d.Tools {
					tl := strings.ToLower(t)
					if tl == "bash" || tl == "write" || tl == "edit" || tl == "*" || strings.HasPrefix(tl, "bash(") {
						add("SA002", "OVERPRIVILEGED_READONLY_AGENT", "HIGH", d.File, 1,
							fmt.Sprintf("Read-only/review subagent %q grants mutating tool %q.", d.Name, t),
							"Remove `Bash`/`Write`/`Edit` and restrict `tools` to `Read, Grep, Glob`.")
						break
					}
				}
			}
		}

		// SA003: Dangerous permissionMode bypass
		pm := strings.ToLower(strings.TrimSpace(d.PermissionMode))
		if pm == "bypasspermissions" || pm == "dontask" {
			add("SA003", "PERMISSION_BYPASS_MODE", "HIGH", d.File, 1,
				fmt.Sprintf("Subagent %q sets dangerous `permissionMode: %s` (skips interactive tool approvals).", d.Name, d.PermissionMode),
				"Use `permissionMode: default` or `plan` for committed subagent definitions.")
		}

		// SA004: Dangerous shell pre-execution hooks (!`...`)
		for _, m := range reDangerousBang.FindAllString(d.Body, -1) {
			add("SA004", "DANGEROUS_SHELL_PREEXEC", "HIGH", d.File, 1,
				fmt.Sprintf("Prompt embeds dangerous shell pre-execution hook %s.", m),
				"Remove network/destructive/secret-reading shell hooks from slash commands and subagents.")
		}

		// SA005: Unbounded subagent maxTurns
		if d.Kind == "agent" && (d.MaxTurns <= 0 || d.MaxTurns > 50) {
			add("SA005", "UNBOUNDED_MAX_TURNS", "MEDIUM", d.File, 1,
				fmt.Sprintf("Subagent %q has unbounded or excessive `maxTurns: %d` (risks runaway agent loops).", d.Name, d.MaxTurns),
				"Set explicit `maxTurns` between 8 and 30 based on task complexity.")
		}

		// SA007: Retired/deprecated model pinned in frontmatter
		if legacyModels[strings.ToLower(strings.TrimSpace(d.Model))] {
			add("SA007", "LEGACY_MODEL_PINNED", "MEDIUM", d.File, 1,
				fmt.Sprintf("Subagent %q pins retired/legacy model %q.", d.Name, d.Model),
				"Upgrade to a current model alias (`sonnet`, `haiku`, or `opus`) or current dated snapshot.")
		}

		// SA008: Oversized subagent prompt body (>2000 tokens)
		if d.EstTokens > 2000 {
			add("SA008", "OVERSIZED_SUBAGENT_PROMPT", "LOW", d.File, 1,
				fmt.Sprintf("Prompt body is ~%d tokens (>2000 token subagent cold-start budget).", d.EstTokens),
				"Keep subagent prompts crisp and move reference docs into on-demand files.")
		}
	}

	// SA006: Overlapping subagent trigger descriptions across multiple agents
	vecs := make([]map[string]float64, len(docs))
	for i, d := range docs {
		vecs[i] = tokenizeDesc(d.Description)
	}
	for i := 0; i < len(docs); i++ {
		if docs[i].Kind != "agent" {
			continue
		}
		for j := i + 1; j < len(docs); j++ {
			if docs[j].Kind != "agent" {
				continue
			}
			sim := cosineSim(vecs[i], vecs[j])
			if sim >= 0.60 {
				add("SA006", "OVERLAPPING_SUBAGENT_TRIGGERS", "MEDIUM", docs[i].File, 1,
					fmt.Sprintf("Subagents %q and %q have %.0f%% description overlap — orchestrator may delegate ambiguously.",
						docs[i].Name, docs[j].Name, sim*100),
					"Give each subagent mutually exclusive trigger descriptions with explicit boundaries.")
			}
		}
	}

	score := 100 - rep.HighCount*20 - rep.MediumCount*12 - rep.LowCount*5
	if score < 0 {
		score = 0
	}
	rep.HealthScore = score
	switch {
	case score >= 90:
		rep.Grade = "A"
	case score >= 80:
		rep.Grade = "B"
	case score >= 70:
		rep.Grade = "C"
	case score >= 55:
		rep.Grade = "D"
	default:
		rep.Grade = "F"
	}
	return rep
}

// GenerateTemplate generates a hardened, 100/100 least-privilege .claude/agents/<role>.md template.
func GenerateTemplate(role string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "reviewer", "auditor":
		return `---
name: pr-security-reviewer
description: Read-only security and regression reviewer for pull request diffs. Use before merging changes.
tools: Read, Grep, Glob
model: sonnet
permissionMode: plan
maxTurns: 15
---

Inspect changed files for security flaws, missing tests, and logic regressions.
Report concise findings with exact file paths and line numbers without modifying workspace files.
`, nil
	case "researcher":
		return `---
name: codebase-researcher
description: Read-only architecture explorer that maps symbols, call graphs, and module ownership across repositories.
tools: Read, Grep, Glob
model: haiku
permissionMode: plan
maxTurns: 12
---

Trace symbol definitions, callers, and configuration entrypoints.
Return a structured summary with file links and open questions.
`, nil
	case "fixer":
		return `---
name: test-fixer
description: Scoped bug-fix specialist that reproduces failing tests and applies minimal verified patches.
tools: Read, Edit, Grep, Glob, Bash
model: sonnet
permissionMode: default
maxTurns: 20
---

1. Reproduce the failing test case before editing code.
2. Apply the smallest root-cause patch without modifying unrelated files.
3. Re-run the full relevant test suite and report exact pass/fail output.
`, nil
	default:
		return "", fmt.Errorf("unsupported role %q (use reviewer, researcher, or fixer)", role)
	}
}
