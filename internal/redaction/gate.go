package redaction

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	DefaultCodeTokenWindow = 8
	DefaultDocTokenWindow  = 18
	DefaultRewriteMaxToken = 8192
	DefaultMaxRetries      = 2
	CodeBlocked            = "OUTBOUND_REDACTION_BLOCKED"
)

// Config configures an OutboundRedactionGate instance.
type Config struct {
	SourceFiles    []string
	SourceContents map[string]string
	// DataFiles are structured data and execution-trace files (.json, .jsonl,
	// .yaml, .csv, ...). Every line is indexed, without the code punctuation
	// filter, and a match reports the raw_trace category.
	DataFiles    []string
	DataContents map[string]string
	// RepoRoot is the optional repository root used to derive genuine
	// repository-relative paths from SourceFiles and DataFiles so deep paths
	// with 8+ slash/hyphen segments do not falsely trip token-smuggling rules.
	RepoRoot string
	// KnownRelPaths optionally registers additional genuine repository-relative
	// file paths directly (mainly for tests or non-filesystem sources).
	KnownRelPaths []string
	// MaxIndexFileBytes bounds the prefix read from one indexed file and
	// MaxIndexTotalBytes the bytes read across all of them. Defaults are
	// DefaultMaxIndexFileBytes and DefaultMaxIndexTotalBytes.
	MaxIndexFileBytes  int64
	MaxIndexTotalBytes int64
	// CustomPatterns are host-registered rules keyed by rule ID, such as
	// internal service, tool or codename patterns. A match blocks the field.
	CustomPatterns          map[string]string
	DocParagraphs           []string
	ForbiddenHosts          []string
	ForbiddenRawIdentifiers []string
	CodeTokenWindow         int
	DocTokenWindow          int
	// StrictLegacySlash additionally runs the legacy non-CJK-aware slash
	// detector so outputs also satisfy unmodified legacy wire auditors.
	StrictLegacySlash bool
}

// Violation represents one deterministic boundary finding with exact JSON field
// attribution. Hint NEVER contains host paths, URLs, credentials, or raw excerpts.
type Violation struct {
	RuleID    string `json:"rule_id"`
	Category  string `json:"category"`
	FieldPath string `json:"field_path"`
	Hint      string `json:"hint"`
	// Occurrences counts the matches of a pattern rule inside the field; 0
	// for whole-field rules such as source or document overlap.
	Occurrences int `json:"occurrences,omitempty"`
}

// RewriteFeedbackItem is the sanitized field-level instruction returned to L2.
type RewriteFeedbackItem struct {
	FieldPath   string `json:"field_path"`
	RuleID      string `json:"rule_id"`
	Category    string `json:"category"`
	Hint        string `json:"hint"`
	Occurrences int    `json:"occurrences,omitempty"`
}

// Verdict is the deterministic result of inspecting one L2->L1 payload.
type Verdict struct {
	Passed        bool        `json:"passed"`
	PayloadSHA256 string      `json:"payload_sha256"`
	Violations    []Violation `json:"violations,omitempty"`
}

// RewriteFeedback deduplicates violations by (field_path, rule_id) and returns
// sanitized rewrite instructions without leaking any sensitive original text.
func (v Verdict) RewriteFeedback() []RewriteFeedbackItem {
	seen := make(map[string]bool, len(v.Violations))
	out := make([]RewriteFeedbackItem, 0, len(v.Violations))
	for _, item := range v.Violations {
		key := item.FieldPath + "\x00" + item.RuleID
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, RewriteFeedbackItem{
			FieldPath:   item.FieldPath,
			RuleID:      item.RuleID,
			Category:    item.Category,
			Hint:        item.Hint,
			Occurrences: item.Occurrences,
		})
	}
	return out
}

// CategoryBrief groups rewrite feedback of one rule category: the rules hit,
// the offending field paths and names, and the remediation for the category.
// It carries rule metadata only, never the offending text.
type CategoryBrief struct {
	Category   string   `json:"category"`
	Rules      []string `json:"rules"`
	FieldPaths []string `json:"field_paths"`
	FieldNames []string `json:"field_names"`
	Guidance   string   `json:"guidance"`
}

// categoryGuidance is the remediation a rewriter applies per rule category.
var categoryGuidance = map[string]string{
	"plan_a_boundary": "Host or sandbox absolute paths, URLs, Git remotes, or slash-joined prose terms matched. Keep '/' ONLY inside clean repository-relative file paths that never start with '/' " +
		"(for example internal/pkg/file.go); write HTTP/app routes as plain words such as 'api route', " +
		"and replace slash-joined prose words (such as A/B/C or 词/term/word) with '、' or spaces.",
	"raw_source": "Code blocks, diff hunks, code statements, or verbatim protected source matched. Keep accurate repo-relative file paths, " +
		"symbol names (Type.Method rather than a signature), line ranges, and conclusions, but rewrite every code statement, assignment, command, or verbatim excerpt into a concise plain-prose behavior summary; " +
		"never output markdown code fences, ':=', '=>', 'func(', 'def ', 'return x.y(', or copied source lines.",
	"raw_trace": "Verbatim structured data or execution-trace records (.json, .jsonl, .yaml, .csv) matched. Delete all raw JSON/YAML/CSV key-value sequences and individual records; report aggregates instead: counts, " +
		"rates, distributions, latency ranges, and anonymous item labels such as item_01. Keep the conclusion the records support.",
	"doc_body": "Verbatim protected document wording matched. Paraphrase into metrics, decisions and assertions in new words; " +
		"do not copy sentences or table rows. Keep every conclusion and number that is not itself an identifier.",
	"business_identifier": "Platform entity IDs, long numeric IDs, versioned resource keys or secret-like tokens matched. Replace each value with " +
		"an anonymous slot (tool A, profile #1, the merge prompt key) or its role; never print the value, a prefix of it or a partially masked copy.",
	"custom_pattern": "A host-registered sensitive term (internal service, tool or codename) matched. Replace it with a generic role description " +
		"such as 'an internal search tool'; never spell, abbreviate or partially mask it. The surrounding conclusion stays.",
	"network_identifier": "IPv4 addresses or internal, controlled or document hostnames matched. Refer to the service by its logical role " +
		"(for example 'the model gateway' or 'the document provider').",
	"pii_or_identity": "Email addresses matched. Refer to teams or roles generically.",
	"credential":      "Credential or token material matched. Delete it entirely and state only that a credential is required.",
	"raw_identifier":  "Long raw identifiers, host paths or document IDs matched. Describe them generically or use the registered asset_ref handle.",
	"format":          "The payload is not valid JSON. Return exactly one valid JSON object.",
}

// BriefByCategory groups rewrite feedback by rule category in a stable order
// so a rewriter applies one targeted remediation per category.
func BriefByCategory(items []RewriteFeedbackItem) []CategoryBrief {
	byCategory := map[string]*CategoryBrief{}
	var order []string
	for _, item := range items {
		brief := byCategory[item.Category]
		if brief == nil {
			guidance := categoryGuidance[item.Category]
			if guidance == "" {
				guidance = "Rewrite the listed fields in plain prose without the matched content."
			}
			brief = &CategoryBrief{Category: item.Category, Guidance: guidance}
			byCategory[item.Category] = brief
			order = append(order, item.Category)
		}
		if !slices.Contains(brief.Rules, item.RuleID) {
			brief.Rules = append(brief.Rules, item.RuleID)
		}
		if !slices.Contains(brief.FieldPaths, item.FieldPath) {
			brief.FieldPaths = append(brief.FieldPaths, item.FieldPath)
		}
		if name := fieldName(item.FieldPath); !slices.Contains(brief.FieldNames, name) {
			brief.FieldNames = append(brief.FieldNames, name)
		}
	}
	sort.Strings(order)
	out := make([]CategoryBrief, 0, len(order))
	for _, category := range order {
		out = append(out, *byCategory[category])
	}
	return out
}

// fieldName returns the last key of a JSON field path, without indexes.
func fieldName(path string) string {
	if i := strings.LastIndexByte(path, '.'); i >= 0 {
		path = path[i+1:]
	}
	if i := strings.IndexByte(path, '['); i > 0 {
		path = path[:i]
	}
	return path
}

// AuditSummary returns a sanitized metadata summary safe for audit logs.
func (v Verdict) AuditSummary() map[string]any {
	ruleSet := map[string]bool{}
	catSet := map[string]bool{}
	fieldSet := map[string]bool{}
	for _, item := range v.Violations {
		ruleSet[item.RuleID] = true
		catSet[item.Category] = true
		if item.FieldPath != "" {
			fieldSet[item.FieldPath] = true
		}
	}
	rules := sortedKeys(ruleSet)
	cats := sortedKeys(catSet)
	fields := sortedKeys(fieldSet)
	return map[string]any{
		"passed":          v.Passed,
		"payload_sha256":  v.PayloadSHA256,
		"violation_count": len(v.Violations),
		"rules":           rules,
		"categories":      cats,
		"field_paths":     fields,
	}
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

var (
	fencedCodeRX = regexp.MustCompile("```|~~~")
	diffHunkRX   = regexp.MustCompile(`(?m)(?:^diff --git a/\S+ b/\S+|^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@|^--- a/\S+\r?\n\+\+\+ b/\S+)`)

	inlineCodeStmtRX = regexp.MustCompile(
		`(?m)(?:\b(?:const|let|var)\s+[A-Za-z_$]\w*\s*=|\b(?:export\s+(?:default\s+)?(?:async\s+)?)?function\s+[A-Za-z_$]\w*\s*\(|\bimport\s+\{[^}]+\}\s+from\b|\bpackage\s+[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)+(?:\s*;|\b)|^\s*package\s+[A-Za-z_]\w*\s*;|^\s*package\s+[a-z_][a-z0-9_]*[ \t]*(?://[^\n]*)?\r?\n(?:[ \t]*\r?\n)*[ \t]*(?:(?:import|func|type|const|var|class|interface|package)\b|//|/\*)|\bfunc\s+(?:\([^)]*\)\s*)?[A-Za-z_]\w*\s*\(|\bdef\s+[A-Za-z_]\w*\s*\([^)]*\)\s*:|\b[A-Za-z_]\w*\s*:=\s*[^=\s]|\breturn\s+[A-Za-z_]\w*\.[A-Za-z_]\w*\(|\s=>\s*\{)`,
	)

	// Credential patterns (zero-tolerance).
	credentialPatterns = []struct {
		id string
		rx *regexp.Regexp
	}{
		{"CRED_PRIVATE_KEY", regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*` + `PRIVATE` + `\s+KEY-----`)},
		{"CRED_GITHUB_PAT", regexp.MustCompile(`\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`)},
		{"CRED_AWS_KEY", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
		{"CRED_SK_KEY", regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b`)},
		{"CRED_BEARER", regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._+/=-]{20,}`)},
		{"CRED_TENANT_TOKEN", regexp.MustCompile(`\b(?:t|u)-[a-z0-9]{20,}\b`)},
		{"CRED_SECRET_ASSIGN", regexp.MustCompile(`(?i)\b(?:api_key|api_secret|access_token|app_secret|client_secret|private_key|password)\s*[:=]\s*['"][^'"\s]{12,}['"]`)},
	}

	urlSchemeRX   = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://`)
	scpGitRX      = regexp.MustCompile(`(?i)\b[a-z0-9._-]+@[a-z0-9.-]+:[a-z0-9_.~/-]`)
	ipv4RX        = regexp.MustCompile(`(?:^|[^0-9.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?:$|[^0-9.])`)
	emailRX       = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)
	longRawIDRX   = regexp.MustCompile(`\b(?:[0-9]{14,}[A-Fa-f0-9]{10,}|[a-f0-9]{40,})\b`)
	genericHostRX = regexp.MustCompile(`(?i)(?:^|[^a-z0-9-])(?:[a-z0-9-]+\.)+(?:corp|internal|local|lan)(?:$|[^a-z0-9-])`)

	// Known host/sandbox root prefixes blocked even when immediately glued to CJK prose
	// (e.g. "查看/data00/a/b", "路径/work/scripts/x.mjs", "在/home/user/foo").
	knownRootPathRX = regexp.MustCompile(
		`(?i)(?:^|[^A-Za-z0-9_.~-])(?:/(?:work|data\d*|home|Users|tmp|var|etc|opt|srv|usr|root|private|Volumes|proc|run|mnt|dev|sys|media|boot|bin|sbin|lib64)(?:/[A-Za-z0-9_.@+-]|$)|~/[A-Za-z0-9_.@+-]|[A-Za-z]:[/\\][A-Za-z0-9_.@+-]|\\\\[^\\\s]+\\[^\\\s]+)`,
	)
	// Generic absolute path segment candidate; preceding rune is inspected in Go so
	// CJK ideographs glued to "/ascii/" prose terms (e.g. "策略/capture/fail") are not
	// falsely flagged, while whitespace/punctuation/start-of-string "/custom/dir/file" is blocked.
	genericAbsSlashRX = regexp.MustCompile(`/[A-Za-z0-9_.@+-]+/[A-Za-z0-9_.@+-]`)

	// Legacy wire-compatibility regex matching the unmodified Plan A auditor.
	legacyAbsPathRX = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_.~-])(?:~?/|[A-Za-z]:\\)[A-Za-z0-9_.@+-]+[/\\]`)

	forbiddenRawKeys = map[string]bool{
		"raw_source":         true,
		"document_body":      true,
		"content_lines":      true,
		"slice_sha256":       true,
		"diagnostic_excerpt": true,
		"stdout":             true,
		"stderr":             true,
		"raw_output":         true,
		"diff":               true,
		"patch":              true,
		"full_text":          true,
	}
)

// Gate is the deterministic L2->L1 outbound redaction gate.
type Gate struct {
	codeTokenWindow   int
	docTokenWindow    int
	strictLegacySlash bool

	sourceSubstrings substringIndex
	dataSubstrings   substringIndex
	docSubstrings    substringIndex
	codeNgrams       hashSet
	dataNgrams       hashSet
	docNgrams        hashSet
	knownRelPaths    relPathIndex
	hostPatterns     []*regexp.Regexp
	forbiddenIDs     []string
	customRules      []customRule
	stats            IndexStats
}

type customRule struct {
	id string
	rx *regexp.Regexp
}

// IndexStats returns the content-free summary of the files this gate indexed.
func (g *Gate) IndexStats() IndexStats { return g.stats }

// New constructs a Gate indexed against the given source files, protected document
// paragraphs, forbidden hosts, and raw identifiers.
func New(cfg Config) *Gate {
	cw := cfg.CodeTokenWindow
	if cw <= 0 {
		cw = DefaultCodeTokenWindow
	}
	dw := cfg.DocTokenWindow
	if dw <= 0 {
		dw = DefaultDocTokenWindow
	}
	g := &Gate{
		codeTokenWindow:   cw,
		docTokenWindow:    dw,
		strictLegacySlash: cfg.StrictLegacySlash,
	}
	seenHosts := map[string]bool{}
	for _, h := range cfg.ForbiddenHosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || seenHosts[h] {
			continue
		}
		seenHosts[h] = true
		rx := regexp.MustCompile(`(?i)(?:^|[^a-z0-9-])(?:[a-z0-9-]+\.)*` + regexp.QuoteMeta(h) + `(?:$|[^a-z0-9-])`)
		g.hostPatterns = append(g.hostPatterns, rx)
	}
	seenIDs := map[string]bool{}
	for _, id := range cfg.ForbiddenRawIdentifiers {
		id = strings.ToLower(strings.TrimSpace(id))
		if len(id) < 4 || seenIDs[id] {
			continue
		}
		seenIDs[id] = true
		g.forbiddenIDs = append(g.forbiddenIDs, id)
	}
	sort.Strings(g.forbiddenIDs)

	ruleIDs := make([]string, 0, len(cfg.CustomPatterns))
	for id := range cfg.CustomPatterns {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)
	for _, id := range ruleIDs {
		// Patterns are validated when the configuration loads; one that still
		// fails to compile is skipped rather than matching everything.
		if rx, err := regexp.Compile(cfg.CustomPatterns[id]); err == nil {
			g.customRules = append(g.customRules, customRule{id: CustomRuleID(id), rx: rx})
		}
	}

	for _, rel := range cfg.KnownRelPaths {
		g.knownRelPaths.add(rel)
	}
	if root := strings.TrimSpace(cfg.RepoRoot); root != "" {
		addRel := func(abs string) {
			if rel, err := filepath.Rel(root, abs); err == nil && !strings.HasPrefix(rel, "..") {
				g.knownRelPaths.add(filepath.ToSlash(rel))
			}
		}
		for _, p := range cfg.SourceFiles {
			addRel(p)
		}
		for _, p := range cfg.DataFiles {
			addRel(p)
		}
	}
	g.knownRelPaths.freeze()

	g.indexFiles(cfg)
	for label, content := range cfg.SourceContents {
		g.knownRelPaths.add(label)
		g.indexSourceText(label, content)
	}
	for label, content := range cfg.DataContents {
		g.knownRelPaths.add(label)
		g.indexDataText(label, content)
	}
	g.knownRelPaths.freeze()
	for _, para := range cfg.DocParagraphs {
		g.indexDocParagraph(para)
	}
	g.codeNgrams.freeze()
	g.dataNgrams.freeze()
	g.docNgrams.freeze()
	return g
}

// CustomRuleID is the rule ID a custom_redaction_patterns entry reports.
func CustomRuleID(id string) string {
	id = strings.ToUpper(strings.TrimSpace(id))
	if strings.HasPrefix(id, "CUSTOM_") {
		return id
	}
	return "CUSTOM_" + id
}

// indexFiles reads every source and data file up to the per-file and total
// byte budgets. Binary files are skipped; there is no file count limit.
func (g *Gate) indexFiles(cfg Config) {
	perFile := cfg.MaxIndexFileBytes
	if perFile <= 0 {
		perFile = DefaultMaxIndexFileBytes
	}
	remaining := cfg.MaxIndexTotalBytes
	if remaining <= 0 {
		remaining = DefaultMaxIndexTotalBytes
	}
	type entry struct {
		path string
		data bool
	}
	files := make([]entry, 0, len(cfg.SourceFiles)+len(cfg.DataFiles))
	for _, p := range cfg.SourceFiles {
		files = append(files, entry{p, false})
	}
	for _, p := range cfg.DataFiles {
		files = append(files, entry{p, true})
	}
	for _, f := range files {
		if remaining <= 0 {
			g.stats.BudgetExhausted = true
			return
		}
		limit := min(perFile, remaining)
		data, binary, truncated, err := readIndexPrefix(f.path, limit)
		if err != nil {
			continue
		}
		if binary {
			g.stats.SkippedBinary++
			continue
		}
		if truncated {
			g.stats.TruncatedFiles++
		}
		remaining -= int64(len(data))
		g.stats.BytesIndexed += int64(len(data))
		if f.data {
			g.stats.DataFiles++
			g.indexDataText(filepath.Base(f.path), string(data))
		} else {
			g.stats.SourceFiles++
			g.indexSourceText(filepath.Base(f.path), string(data))
		}
	}
}

// normalizeLowerWS lowercases s, trims it and collapses each run of ASCII
// whitespace (RE2 \s: tab, newline, form feed, carriage return, space) into
// one space.
func normalizeLowerWS(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	pending := false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case ' ', '\t', '\n', '\f', '\r':
			pending = b.Len() > 0
		default:
			if pending {
				b.WriteByte(' ')
				pending = false
			}
			b.WriteByte(c)
		}
	}
	return strings.ToLower(b.String())
}

// hasCodePunct reports whether s holds code punctuation: '=', '{', '}', ';',
// "()" or a method call such as ".name(". It is hand-written rather than a
// regexp because indexing calls it for every line of a repository.
func hasCodePunct(s string) bool {
	if strings.ContainsAny(s, "={};") || strings.Contains(s, "()") {
		return true
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '.' {
			continue
		}
		j := i + 1
		for j < len(s) && (s[j] >= 'a' && s[j] <= 'z' || s[j] >= 'A' && s[j] <= 'Z' || s[j] >= '0' && s[j] <= '9' || s[j] == '_') {
			j++
		}
		if j > i+1 && j < len(s) && s[j] == '(' {
			return true
		}
	}
	return false
}

func isIgnorableCodeLine(s string) bool {
	for _, prefix := range []string{"//", "#", "*", "/*", "import ", "package ", "from "} {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

func (g *Gate) indexSourceText(label string, content string) {
	isMarkdown := strings.HasSuffix(strings.ToLower(strings.TrimSpace(label)), ".md")
	lines := strings.Split(content, "\n")
	for _, raw := range lines {
		s := strings.TrimSpace(raw)
		if s == "" || isIgnorableCodeLine(s) {
			continue
		}
		norm := normalizeLowerWS(s)
		if len(norm) >= 42 && hasCodePunct(s) {
			g.sourceSubstrings.add(norm)
			addCodeNgrams(tokenizeAlnumCJK(s), g.codeTokenWindow, 30, &g.codeNgrams)
		} else if isMarkdown && len(norm) >= 42 {
			addNgrams(tokenizeAlnumCJK(s), g.docTokenWindow, 20, &g.docNgrams)
		}
	}
	for i := 0; i+1 < len(lines); i++ {
		l1 := strings.TrimSpace(lines[i])
		l2 := strings.TrimSpace(lines[i+1])
		if l1 == "" || l2 == "" || (isIgnorableCodeLine(l1) && isIgnorableCodeLine(l2)) {
			continue
		}
		chunk := l1 + " " + l2
		if !hasCodePunct(chunk) {
			continue
		}
		addCodeNgrams(tokenizeAlnumCJK(chunk), g.codeTokenWindow, 32, &g.codeNgrams)
	}
	// Also index 3-line windows for multi-line fingerprint coverage.
	// Windows with code punctuation stay on the tight 8-token code window;
	// pure prose windows (especially in .md docs) use the 18-token doc window.
	added3 := 0
	for i := 0; i+2 < len(lines); i++ {
		var nonEmpty []string
		for _, l := range lines[i : i+3] {
			if t := strings.TrimSpace(l); t != "" {
				nonEmpty = append(nonEmpty, t)
			}
		}
		if len(nonEmpty) == 0 || allIgnorable(nonEmpty) {
			continue
		}
		joined := strings.Join(nonEmpty, " ")
		norm := normalizeLowerWS(joined)
		if len(norm) >= 50 {
			if !isMarkdown && hasCodePunct(joined) {
				g.sourceSubstrings.add(norm)
				addCodeNgrams(tokenizeAlnumCJK(norm), g.codeTokenWindow, 32, &g.codeNgrams)
			} else if isMarkdown && hasCodePunct(joined) {
				addCodeNgrams(tokenizeAlnumCJK(norm), g.codeTokenWindow, 32, &g.codeNgrams)
			} else {
				addNgrams(tokenizeAlnumCJK(norm), g.docTokenWindow, 20, &g.docNgrams)
			}
			added3++
			if added3 >= 80 {
				break
			}
		}
	}
}

// indexDataText indexes structured data and trace records. Records rarely
// look like code, so every line counts, and adjacent lines are joined so a
// pretty-printed JSON object is fingerprinted across its short lines.
func (g *Gate) indexDataText(_ string, content string) {
	lines := strings.Split(content, "\n")
	for i, raw := range lines {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if norm := normalizeLowerWS(s); len(norm) >= 42 {
			g.dataSubstrings.add(norm)
		}
		addCodeNgrams(tokenizeAlnumCJK(s), g.codeTokenWindow, 30, &g.dataNgrams)
		if i+1 < len(lines) {
			if next := strings.TrimSpace(lines[i+1]); next != "" {
				addCodeNgrams(tokenizeAlnumCJK(s+" "+next), g.codeTokenWindow, 32, &g.dataNgrams)
			}
		}
	}
}

func allIgnorable(lines []string) bool {
	for _, l := range lines {
		if !isIgnorableCodeLine(l) {
			return false
		}
	}
	return true
}

func (g *Gate) indexDocParagraph(para string) {
	p := strings.TrimSpace(para)
	if p == "" || strings.HasPrefix(p, "#") {
		return
	}
	norm := normalizeLowerWS(p)
	if len(norm) >= 24 {
		g.docSubstrings.add(norm)
	}
	addNgrams(tokenizeAlnumCJK(p), g.docTokenWindow, 20, &g.docNgrams)
}

// HasHostAbsolutePath checks whether s contains a real host/sandbox absolute path
// while NOT falsely flagging CJK prose immediately glued to "/ascii/" terms
// (such as "策略/capture/fail" or "汉字/ascii/词汇").
func HasHostAbsolutePath(s string) bool {
	return hostAbsolutePathCount(s) > 0
}

// hostAbsolutePathCount counts the distinct host or sandbox absolute paths
// in s by their starting offset.
func hostAbsolutePathCount(s string) int {
	starts := map[int]bool{}
	for _, loc := range knownRootPathRX.FindAllStringIndex(s, -1) {
		start := loc[0]
		if c := s[start]; c != '/' && c != '~' && c != '\\' && !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z') {
			_, size := utf8.DecodeRuneInString(s[start:])
			start += size
		}
		starts[start] = true
	}
	for _, loc := range genericAbsSlashRX.FindAllStringIndex(s, -1) {
		start := loc[0]
		if start == 0 {
			starts[start] = true
			continue
		}
		// Inspect the rune immediately before '/'.
		var prev rune
		for _, r := range s[:start] {
			prev = r
		}
		// ASCII path-segment continuation (e.g. scripts/foo/bar) or CJK ideograph
		// slash-joined prose (e.g. 策略/capture/fail) is NOT a host absolute path.
		if isASCIIPathWord(prev) || unicode.Is(unicode.Han, prev) {
			continue
		}
		// A bracketed route segment inside a relative path, as in
		// app/(auth)/login/page.tsx or app/[id]/edit/page.tsx, continues it.
		if bracketSegmentContinues(s, start) {
			continue
		}
		// Preceded by whitespace, quotes, brackets, colons (ASCII or CJK punctuation like ：「（), etc.
		starts[start] = true
	}
	return len(starts)
}

// bracketSegmentContinues reports whether the '/' at slash follows a
// (group), [param] or {param} segment that is itself glued to a preceding
// relative path segment, so the slash continues that path.
func bracketSegmentContinues(s string, slash int) bool {
	for slash > 0 {
		closer := s[slash-1]
		var opener byte
		switch closer {
		case ')':
			opener = '('
		case ']':
			opener = '['
		case '}':
			opener = '{'
		default:
			return false
		}
		open := strings.LastIndexByte(s[:slash-1], opener)
		if open < 2 || strings.ContainsAny(s[open+1:slash-1], " \t\r\n/()[]{}") || s[open-1] != '/' {
			return false
		}
		prev := s[open-2]
		if isASCIIPathWord(rune(prev)) {
			return true
		}
		// Chained bracket segments: app/(group)/[id]/edit/page.tsx.
		slash = open - 1
	}
	return false
}

// HasLeadingSlashPath reports whether s holds a leading-slash Unix path
// segment such as /internal/pkg/ under the legacy Plan A wire rule, which
// also counts slash-joined terms glued to CJK prose. L1 tool arguments are
// held to it so they never trip unmodified wire auditors.
func HasLeadingSlashPath(s string) bool {
	return legacyAbsPathRX.MatchString(s)
}

func isASCIIPathWord(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
		r == '_' || r == '.' || r == '~' || r == '-'
}

type fieldLeaf struct {
	path string
	text string
}

type arrayContainer struct {
	path   string
	joined string
}

func collectFields(obj any, prefix string, leaves *[]fieldLeaf, arrays *[]arrayContainer, badKeyPaths *[]string) {
	switch v := obj.(type) {
	case string:
		p := prefix
		if p == "" {
			p = "$"
		}
		*leaves = append(*leaves, fieldLeaf{path: p, text: v})
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			childPath := k
			if prefix != "" {
				childPath = prefix + "." + k
			}
			if forbiddenRawKeys[strings.ToLower(k)] {
				*badKeyPaths = append(*badKeyPaths, childPath)
			}
			collectFields(v[k], childPath, leaves, arrays, badKeyPaths)
		}
	case []any:
		var strs []string
		for i, item := range v {
			elemPath := prefix + "[" + strconv.Itoa(i) + "]"
			if prefix == "" {
				elemPath = "$[" + strconv.Itoa(i) + "]"
			}
			if s, ok := item.(string); ok {
				strs = append(strs, s)
			}
			collectFields(item, elemPath, leaves, arrays, badKeyPaths)
		}
		if len(strs) >= 2 {
			p := prefix
			if p == "" {
				p = "$"
			}
			*arrays = append(*arrays, arrayContainer{path: p, joined: strings.Join(strs, " ")})
		}
	}
}

// InspectJSON inspects a candidate JSON payload (struct/map/slice/string/bytes)
// and returns a deterministic Verdict with exact JSON field-path attribution.
func (g *Gate) InspectJSON(payload any) Verdict {
	var raw []byte
	var decoded any
	switch v := payload.(type) {
	case []byte:
		raw = v
		if err := json.Unmarshal(raw, &decoded); err != nil {
			decoded = string(raw)
		}
	case string:
		raw = []byte(v)
		if err := json.Unmarshal(raw, &decoded); err != nil {
			decoded = v
		}
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return Verdict{
				Passed: false,
				Violations: []Violation{{
					RuleID:    "INVALID_PAYLOAD_JSON",
					Category:  "format",
					FieldPath: "$",
					Hint:      "Return a valid JSON object without unserializable values.",
				}},
			}
		}
		raw = b
		_ = json.Unmarshal(raw, &decoded)
	}
	return g.inspectDecoded(decoded, raw)
}

func (g *Gate) inspectDecoded(decoded any, raw []byte) Verdict {
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])

	var leaves []fieldLeaf
	var arrays []arrayContainer
	var badKeys []string
	collectFields(decoded, "", &leaves, &arrays, &badKeys)

	var violations []Violation
	seen := map[string]bool{}
	add := func(fieldPath, ruleID, category, hint string, occurrences ...int) {
		key := fieldPath + "\x00" + ruleID
		if seen[key] {
			return
		}
		seen[key] = true
		item := Violation{
			RuleID:    ruleID,
			Category:  category,
			FieldPath: fieldPath,
			Hint:      hint,
		}
		if len(occurrences) > 0 {
			item.Occurrences = occurrences[0]
		}
		violations = append(violations, item)
	}
	count := func(rx *regexp.Regexp, s string) int { return len(rx.FindAllStringIndex(s, -1)) }

	// 1. Forbidden raw keys.
	for _, kp := range badKeys {
		add(kp, "FORBIDDEN_RAW_FIELD", "raw_source",
			"Remove raw source/diff/stdout/stderr/document_body fields; return only redacted structured summaries.")
	}

	// 2. Per-field deterministic checks (exact JSON field path!).
	var allTexts []string
	codeSmuggleFields := map[string]bool{}
	dataSmuggleFields := map[string]bool{}
	docSmuggleFields := map[string]bool{}

	for _, leaf := range leaves {
		fp := leaf.path
		s := leaf.text
		allTexts = append(allTexts, s)
		lower := strings.ToLower(s)
		normLower := normalizeLowerWS(s)

		if fencedCodeRX.MatchString(s) {
			add(fp, "FENCED_CODE_BLOCK_DENIED", "raw_source",
				"Remove markdown fenced code blocks (``` or ~~~) in this field; describe behavior in plain prose.", count(fencedCodeRX, s))
		}
		if diffHunkRX.MatchString(s) {
			add(fp, "DIFF_HUNK_DENIED", "raw_source",
				"Remove unified diff headers and hunks in this field; summarize changed relative paths and behavior only.", count(diffHunkRX, s))
		}
		if inlineCodeStmtRX.MatchString(s) {
			add(fp, "INLINE_CODE_EXCERPT_DENIED", "raw_source",
				"Remove raw code statements (const/let/var assignments, func/function/def signatures, import/package declarations, return calls, or arrow blocks) in this field; cite relative path, symbol name, line range, and plain prose summary only.", count(inlineCodeStmtRX, s))
		}
		if HasHostAbsolutePath(s) {
			add(fp, "HOST_ABS_PATH_DENIED", "plan_a_boundary",
				"Remove host or sandbox absolute paths (/work/..., /data00/..., /home/..., ~/..., C:\\...) in this field; use repo-relative paths without leading slash.", hostAbsolutePathCount(s))
		} else if g.strictLegacySlash && legacyAbsPathRX.MatchString(s) {
			add(fp, "PLAN_A_ABS_PATH_DENIED", "plan_a_boundary",
				"Rewrite slash-joined terms (such as CJK/ascii/word) using '、' or spaces instead of '/', and remove any leading-slash paths in this field.", count(legacyAbsPathRX, s))
		}
		if urlSchemeRX.MatchString(s) {
			add(fp, "URL_SCHEME_DENIED", "plan_a_boundary",
				"Remove all URLs (http://, https://, file://, ssh://, git://) in this field.", count(urlSchemeRX, s))
		}
		if scpGitRX.MatchString(s) {
			add(fp, "SCP_GIT_REMOTE_DENIED", "plan_a_boundary",
				"Remove SCP-style Git remotes in this field.", count(scpGitRX, s))
		}
		if ipv4RX.MatchString(s) {
			add(fp, "IPV4_ADDRESS_DENIED", "network_identifier",
				"Remove all IPv4 addresses in this field; refer to services by logical role only.", count(ipv4RX, s))
		}
		if emailRX.MatchString(s) {
			add(fp, "EMAIL_ADDRESS_DENIED", "pii_or_identity",
				"Remove all email addresses in this field; refer to teams or roles generically.", count(emailRX, s))
		}
		if genericHostRX.MatchString(s) || slices.ContainsFunc(g.hostPatterns, func(rx *regexp.Regexp) bool { return rx.MatchString(s) }) {
			add(fp, "INTERNAL_DOMAIN_DENIED", "network_identifier",
				"Remove all internal, controlled, or document hostnames in this field.")
		}
		for _, cp := range credentialPatterns {
			if cp.rx.MatchString(s) {
				add(fp, cp.id, "credential",
					"Remove all credentials, tokens, API keys, or private keys in this field.")
			}
		}
		if longRawIDRX.MatchString(s) {
			add(fp, "RAW_LONG_IDENTIFIER_DENIED", "raw_identifier",
				"Remove raw LogIDs or long 40+ hex strings in this field; describe generically.", count(longRawIDRX, s))
		}
		for _, fid := range g.forbiddenIDs {
			if strings.Contains(lower, fid) {
				add(fp, "FORBIDDEN_RAW_IDENTIFIER_MATCH", "raw_identifier",
					"Remove raw host paths, raw document IDs, or folder IDs in this field; use registered logical handles only.")
				break
			}
		}
		for _, rule := range businessIDRules {
			if n := rule.count(s); n > 0 {
				add(fp, rule.id, "business_identifier", rule.hint, n)
			}
		}
		for _, rule := range g.customRules {
			if n := count(rule.rx, s); n > 0 {
				add(fp, rule.id, "custom_pattern",
					"A host-registered sensitive term matched in this field; replace it with a generic role description and never spell, abbreviate or partially mask it.", n)
			}
		}
		if g.sourceSubstrings.foundIn(normLower) {
			add(fp, "RAW_SOURCE_SUBSTRING_MATCH", "raw_source",
				"Verbatim protected source code matched in this field; rewrite as abstract architectural prose without quoting code lines.")
		}
		if !g.knownRelPaths.isExact(s) && g.dataSubstrings.foundIn(normLower) {
			add(fp, "RAW_DATA_RECORD_MATCH", "raw_trace",
				"A verbatim structured data or execution-trace record matched in this field; report aggregates and anonymized item labels instead.")
		}
		if g.docSubstrings.foundIn(normLower) {
			add(fp, "RAW_DOC_BODY_SUBSTRING_MATCH", "doc_body",
				"Verbatim protected document text matched in this field; paraphrase into concise quantitative metrics and assertions.")
		}

		// Per-field token n-gram scan (catches comma/pipe/slash delimiter splitting in a single field).
		// Known genuine repo-relative paths are collapsed to a single token before code/data
		// n-gram matching so citing deep paths (8+ slash/hyphen segments) is never falsely blocked.
		if len(s) >= 20 {
			masked := g.knownRelPaths.maskText(s)
			codeToks := tokenizeAlnumCJK(masked)
			if hasNgramHit(codeToks, g.codeTokenWindow, &g.codeNgrams) {
				codeSmuggleFields[fp] = true
				add(fp, "RAW_SOURCE_TOKEN_SMUGGLE", "raw_source",
					"Token sequence in this field matched protected source code (possible delimiter-split excerpt); keep repo-relative paths and rewrite the surrounding statement in plain abstract prose.")
			}
			if hasNgramHit(codeToks, g.codeTokenWindow, &g.dataNgrams) {
				dataSmuggleFields[fp] = true
				add(fp, "RAW_DATA_TOKEN_SMUGGLE", "raw_trace",
					"Token sequence in this field matched a protected data or trace record (possible delimiter-split excerpt); report aggregates only.")
			}
			docToks := codeToks
			if masked != s {
				docToks = tokenizeAlnumCJK(s)
			}
			if hasNgramHit(docToks, g.docTokenWindow, &g.docNgrams) {
				docSmuggleFields[fp] = true
				add(fp, "DOC_BODY_TOKEN_SMUGGLE", "doc_body",
					"Token sequence in this field matched protected document text (possible delimiter-split excerpt); summarize metrics without reproducing source wording.")
			}
		}
	}

	// 3. Array-container token n-gram scan (catches JSON array element splitting!).
	for _, arr := range arrays {
		maskedArr := g.knownRelPaths.maskText(arr.joined)
		codeToks := tokenizeAlnumCJK(maskedArr)
		if hasNgramHit(codeToks, g.codeTokenWindow, &g.codeNgrams) {
			codeSmuggleFields[arr.path] = true
			add(arr.path, "RAW_SOURCE_TOKEN_SMUGGLE", "raw_source",
				"Tokens split across this array matched protected source code; replace with concise high-level architectural prose.")
		}
		if hasNgramHit(codeToks, g.codeTokenWindow, &g.dataNgrams) {
			dataSmuggleFields[arr.path] = true
			add(arr.path, "RAW_DATA_TOKEN_SMUGGLE", "raw_trace",
				"Tokens split across this array matched a protected data or trace record; replace with aggregates.")
		}
		docToks := codeToks
		if maskedArr != arr.joined {
			docToks = tokenizeAlnumCJK(arr.joined)
		}
		if hasNgramHit(docToks, g.docTokenWindow, &g.docNgrams) {
			docSmuggleFields[arr.path] = true
			add(arr.path, "DOC_BODY_TOKEN_SMUGGLE", "doc_body",
				"Tokens split across this array matched protected document text; replace with concise quantitative summaries.")
		}
	}

	// 4. Cross-field joined scan (catches smuggling split across sibling keys).
	if len(allTexts) > 1 {
		joined := strings.Join(allTexts, "\n")
		joinedNorm := normalizeLowerWS(joined)
		if len(codeSmuggleFields) == 0 && g.sourceSubstrings.foundIn(joinedNorm) {
			add("$", "RAW_SOURCE_SUBSTRING_MATCH", "raw_source",
				"Verbatim protected source code spanned multiple fields; rewrite without quoting source lines.")
		}
		if len(dataSmuggleFields) == 0 && g.dataSubstrings.foundIn(joinedNorm) {
			add("$", "RAW_DATA_RECORD_MATCH", "raw_trace",
				"A verbatim data or trace record spanned multiple fields; report aggregates instead.")
		}
		if len(docSmuggleFields) == 0 && g.docSubstrings.foundIn(joinedNorm) {
			add("$", "RAW_DOC_BODY_SUBSTRING_MATCH", "doc_body",
				"Verbatim protected document text spanned multiple fields; paraphrase without quoting paragraphs.")
		}
		maskedJoined := g.knownRelPaths.maskText(joined)
		codeToks := tokenizeAlnumCJK(maskedJoined)
		if len(codeSmuggleFields) == 0 && hasNgramHit(codeToks, g.codeTokenWindow, &g.codeNgrams) {
			add("$", "RAW_SOURCE_TOKEN_SMUGGLE", "raw_source",
				"Token sequence spanning multiple fields matched protected source code; rewrite in abstract architectural language.")
		}
		if len(dataSmuggleFields) == 0 && hasNgramHit(codeToks, g.codeTokenWindow, &g.dataNgrams) {
			add("$", "RAW_DATA_TOKEN_SMUGGLE", "raw_trace",
				"Token sequence spanning multiple fields matched a protected data or trace record; report aggregates only.")
		}
		docToks := codeToks
		if maskedJoined != joined {
			docToks = tokenizeAlnumCJK(joined)
		}
		if len(docSmuggleFields) == 0 && hasNgramHit(docToks, g.docTokenWindow, &g.docNgrams) {
			add("$", "DOC_BODY_TOKEN_SMUGGLE", "doc_body",
				"Token sequence spanning multiple fields matched protected document text; summarize metrics without reproducing wording.")
		}
	}

	return Verdict{
		Passed:        len(violations) == 0,
		PayloadSHA256: digest,
		Violations:    violations,
	}
}

// RewriteRequest is passed to a RewriteFunc during self-healing redaction.
type RewriteRequest struct {
	Round      int
	MaxTokens  int
	Draft      map[string]any
	Feedback   []RewriteFeedbackItem
	SystemNote string
}

// RewriteFunc invokes the whitelisted inner model to rewrite a blocked payload.
type RewriteFunc func(req RewriteRequest) (map[string]any, error)

// SelfHealOutcome records the result of enforcing the gate with bounded retries.
type SelfHealOutcome struct {
	Passed      bool
	Payload     map[string]any
	Attempts    int
	Rewrites    int
	FailClosed  bool
	ErrorCode   string
	LastVerdict Verdict
	AuditTrail  []map[string]any
}

// EnforceWithRewrite inspects draft and runs up to maxRetries L2 rewrite rounds
// with exact JSON field-path feedback and rewriteMaxTokens (default 8192).
// If violations remain after maxRetries, it fails closed with CodeBlocked.
func (g *Gate) EnforceWithRewrite(
	draft map[string]any,
	maxRetries int,
	rewriteMaxTokens int,
	rewrite RewriteFunc,
	preserve func(rewritten map[string]any),
) SelfHealOutcome {
	if maxRetries < 0 {
		maxRetries = DefaultMaxRetries
	}
	if rewriteMaxTokens <= 0 {
		rewriteMaxTokens = DefaultRewriteMaxToken
	}
	candidate := draft
	out := SelfHealOutcome{}

	for round := 0; round <= maxRetries; round++ {
		out.Attempts = round + 1
		verdict := g.InspectJSON(candidate)
		out.LastVerdict = verdict
		entry := verdict.AuditSummary()
		entry["attempt"] = out.Attempts
		entry["is_rewrite"] = round > 0
		out.AuditTrail = append(out.AuditTrail, entry)

		if verdict.Passed {
			out.Passed = true
			out.Payload = candidate
			return out
		}
		if round >= maxRetries || rewrite == nil {
			break
		}
		out.Rewrites++
		rewritten, err := rewrite(RewriteRequest{
			Round:     out.Rewrites,
			MaxTokens: rewriteMaxTokens,
			Draft:     candidate,
			Feedback:  verdict.RewriteFeedback(),
			SystemNote: fmt.Sprintf(
				"Fix ONLY the listed field_path violations (max_tokens=%d). Output one valid JSON object.",
				rewriteMaxTokens,
			),
		})
		if err != nil || rewritten == nil {
			out.AuditTrail = append(out.AuditTrail, map[string]any{
				"attempt":       out.Attempts,
				"rewrite_error": true,
			})
			break
		}
		if preserve != nil {
			preserve(rewritten)
		}
		candidate = rewritten
	}

	out.Passed = false
	out.Payload = nil
	out.FailClosed = true
	out.ErrorCode = CodeBlocked
	return out
}
