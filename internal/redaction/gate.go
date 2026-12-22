package redaction

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	DefaultCodeTokenWindow = 8
	DefaultDocTokenWindow  = 18
	DefaultRewriteMaxToken = 8192
	DefaultMaxRetries      = 2
	CodeBlocked            = "OUTBOUND_REDACTION_BLOCKED"
	// CodeIndexCoverageIncomplete is returned in strict index-coverage mode
	// when truncation, budget exhaustion or read failures make the source
	// index incomplete.
	CodeIndexCoverageIncomplete = "INDEX_COVERAGE_INCOMPLETE"
)

// ErrRewriteFormat marks a rewrite response that failed schema/shell
// validation and was never fed to the gate.
var ErrRewriteFormat = errors.New("rewrite output failed schema or shell validation")

var ErrRewriteTruncated = errors.New("rewrite output truncated at token limit")

// RewriteFormatError is an ErrRewriteFormat carrying a closed-vocabulary
// reason (for example "shell_echo" or "patch_unapplied") for audit logs. It
// never carries model output.
type RewriteFormatError struct{ Reason string }

func (e *RewriteFormatError) Error() string { return ErrRewriteFormat.Error() + ": " + e.Reason }

func (e *RewriteFormatError) Is(target error) bool { return target == ErrRewriteFormat }

// RewriteFormatReason returns the audit reason of a RewriteFormatError, or "".
func RewriteFormatReason(err error) string {
	var fe *RewriteFormatError
	if errors.As(err, &fe) {
		return fe.Reason
	}
	return ""
}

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
	// Candidates optionally carries metadata-rich discovery results (size and
	// risk class) collected by the sidecar before reading. When set, it drives
	// the deterministic two-round allocation; SourceFiles/DataFiles are still
	// used for repository-relative path registration.
	Candidates []IndexCandidate
	// WalkFailures is the number of directory walk errors observed during
	// discovery. It tightens CoverageComplete (zero relaxation).
	WalkFailures int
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
	// StrictIndexCoverage makes an incomplete source index (a truncated file,
	// exhausted byte budget or unreadable file) a hard coverage failure via
	// IndexCoverageSatisfied. Defaults to false for backward-compatible
	// behavior where the gap is only reported in IndexStats/receipts.
	StrictIndexCoverage bool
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
	// Spans are sanitized rune ranges for n-gram hits. They contain offsets
	// only and never the matched text.
	Spans []FeedbackSpan `json:"spans,omitempty"`
	// R is the longest contiguous matched token run, C the union of covered
	// tokens and T the field's total token count. Density only drives rewrite
	// granularity; it never relaxes the decision.
	R int `json:"r,omitempty"`
	C int `json:"c,omitempty"`
	T int `json:"t,omitempty"`
	// BoundaryFields best-effort attributes a retained cross-scope hit to the
	// concrete leaf paths on the two sides of the recombination. Informational
	// only; a container path itself remains non-patchable.
	BoundaryFields []string `json:"boundary_fields,omitempty"`
}

// RewriteFeedbackItem is the sanitized field-level instruction returned to L2.
type RewriteFeedbackItem struct {
	FieldPath   string         `json:"field_path"`
	RuleID      string         `json:"rule_id"`
	Category    string         `json:"category"`
	Hint        string         `json:"hint"`
	Occurrences int            `json:"occurrences,omitempty"`
	Spans       []FeedbackSpan `json:"spans,omitempty"`
	R           int            `json:"r,omitempty"`
	C           int            `json:"c,omitempty"`
	T           int            `json:"t,omitempty"`
	// BoundaryFields is informational leaf attribution for a cross-scope hit.
	BoundaryFields []string `json:"boundary_fields,omitempty"`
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
			FieldPath:      item.FieldPath,
			RuleID:         item.RuleID,
			Category:       item.Category,
			Hint:           item.Hint,
			Occurrences:    item.Occurrences,
			Spans:          item.Spans,
			R:              item.R,
			C:              item.C,
			T:              item.T,
			BoundaryFields: item.BoundaryFields,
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
		"at most one anchor symbol (Type.Method rather than a signature) per conclusion, line ranges, and conclusions, but rewrite every code statement, assignment, command, or verbatim excerpt into concise plain prose; do not chain source identifiers or field names in their original order. " +
		"For a metric or formula conclusion, use abstract role names and a clearly labeled synthetic arithmetic example with invented small counts instead of copied identifiers, expressions, fixture values or record samples. " +
		"Never output markdown code fences, ':=', '=>', 'func(', 'def ', 'return x.y(', or copied source lines.",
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
	"pii_or_identity": "Personal data (email addresses, phone, identity card or bank card numbers) matched. Remove the value and refer to people, teams or roles generically.",
	"credential": "Credential or token material matched. Delete it entirely and state only that a credential is required. " +
		"For CREDENTIAL_KEY_CONTEXT_DENIED the field name marks the credential: set that value to exactly [redacted].",
	"raw_identifier": "Long raw identifiers, host paths or document IDs matched. Describe them generically or use the registered asset_ref handle.",
	"format":         "The payload is not valid JSON. Return exactly one valid JSON object.",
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

// auditFieldPaths is the closed schema-name allowlist for security logs.
// Unknown object keys (which are model-controlled and may themselves contain
// canaries) collapse to "*". RewriteFeedback keeps the exact path; only audit
// summaries pass through this sanitizer.
var auditFieldPaths = map[string]bool{
	"$": true,
	// Top-level worker receipt and routing.
	"status": true, "summary": true, "findings": true, "gaps": true,
	"changes": true, "verification": true, "mode": true, "asset_ref": true,
	"asset_type": true, "delivery": true, "worker_budget": true,
	"pool_routing": true, "uncovered_q": true, "question_coverage": true,
	"coverage": true, "redaction_gate": true, "recommendations": true,
	"decisions": true, "metrics": true, "keywords": true, "description": true,
	"executor": true, "read_only_sandbox": true, "synthesized": true,
	"timed_out": true, "stop_reason": true, "agent_turns": true,
	"model_requests": true, "worker_reported_status": true,
	"status_reconciled": true, "fallback": true, "fallback_from_pool": true,
	"fallback_reason": true, "pool": true, "from_pool": true, "to_pool": true,
	// Findings / coverage.
	"path": true, "lines": true, "symbol": true, "claim": true,
	"verified": true, "q": true, "answer": true, "finding": true,
	"source_index": true, "cache_status": true, "coverage_complete": true,
	"full_files": true, "sampled_files": true, "partial_files": true,
	"unindexed_files": true, "unindexed_categories": true,
	"truncated_files": true, "read_failures": true, "walk_failures": true,
	"budget_exhausted": true, "bytes_indexed": true, "skipped_binary": true,
	"strict_coverage": true, "timing": true, "telemetry": true,
	"walk_ms": true, "index_ms": true, "index_key_ms": true,
	"index_wait_ms": true, "index_build_ms": true, "tokenize_ms": true,
	"gate_build_ms": true, "gate_enforce_ms": true, "gate_ms": true,
	"agent_session_ms": true, "cache_hit": true, "index_applicable": true,
	// Asset listing.
	"dir": true, "sections": true, "section_id": true, "section_count": true,
	"sections_truncated": true, "top_level_dirs": true, "top_level_files": true,
	"top_level_dirs_truncated": true, "allowed_modes": true, "allowed_paths": true,
	"title": true, "revision": true, "read_only": true, "protected": true,
	// Doc gate and lifecycle.
	"doc_gate": true, "committed": true, "passed": true, "revision_refreshes": true,
	"protected_intact": true, "readback_ok": true, "craft_passed": true,
	"craft_enforced": true, "card_count": true, "lint_warnings": true,
	"warnings": true, "precheck_failures": true, "changed_sections": true,
	"conflict_sections": true, "operation_id": true, "current_revision": true,
	"partial": true, "uncertain": true, "write_started": true,
	"phase": true, "action": true, "reason": true, "provider_code": true,
	"exit_code": true, "stderr_sha256": true, "doc_updates": true,
	// Code delivery / tests.
	"closure_ready": true, "published": true, "modified_files": true,
	"reverted_count": true, "stripped_count": true, "harvest_applied": true,
	"isolated_copy": true, "test_run_summary": true, "test_runs_observed": true,
	"test_results": true, "tests": true, "command": true, "failed": true,
	"attempts": true, "rewrites": true, "attempt": true, "is_rewrite": true,
}

// SanitizeFieldPath keeps "$", numeric array indexes and closed-schema object
// keys. Every other key is replaced by "*", so malicious model-chosen keys
// cannot persist verbatim in security logs.
func SanitizeFieldPath(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "$"
	}
	var b strings.Builder
	i := 0
	dollar := raw[0] == '$'
	if dollar {
		b.WriteByte('$')
		i = 1
	}
	wroteToken := false
	segments := 0
	for i < len(raw) {
		switch raw[i] {
		case '.':
			i++
			continue
		case '[':
			end := strings.IndexByte(raw[i:], ']')
			if end < 0 {
				b.WriteString("[*]")
				return b.String()
			}
			inside := raw[i+1 : i+end]
			if inside != "" && allDigits(inside) {
				b.WriteByte('[')
				b.WriteString(inside)
				b.WriteByte(']')
			} else {
				b.WriteString("[*]")
			}
			i += end + 1
			wroteToken = true
			continue
		}
		start := i
		for i < len(raw) && raw[i] != '.' && raw[i] != '[' {
			i++
		}
		key := raw[start:i]
		if key == "" {
			continue
		}
		if segments >= 16 {
			if wroteToken || dollar {
				b.WriteByte('.')
			}
			b.WriteByte('*')
			return b.String()
		}
		if wroteToken || dollar {
			b.WriteByte('.')
		}
		if auditFieldPaths[key] {
			b.WriteString(key)
		} else {
			b.WriteByte('*')
		}
		wroteToken = true
		segments++
	}
	if b.Len() == 0 {
		return "$"
	}
	return b.String()
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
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
			fieldSet[SanitizeFieldPath(item.FieldPath)] = true
		}
	}
	rules := sortedKeys(ruleSet)
	cats := sortedKeys(catSet)
	fields := sortedKeys(fieldSet)
	truncated := false
	if len(fields) > 8 {
		fields = fields[:8]
		truncated = true
	}
	out := map[string]any{
		"passed":          v.Passed,
		"payload_sha256":  v.PayloadSHA256,
		"violation_count": len(v.Violations),
		"rules":           rules,
		"categories":      cats,
		"field_paths":     fields,
	}
	if truncated {
		out["field_paths_truncated"] = true
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func NormalizeLegacyProsePaths(s string) (string, bool) {
	locs := legacyAbsPathRX.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return s, false
	}
	var b strings.Builder
	last := 0
	changed := false
	for _, loc := range locs {
		start, end := loc[0], loc[1]
		rel := strings.IndexByte(s[start:end], '/')
		if rel < 0 || start < last {
			continue
		}
		first := start + rel
		segEnd := first + 1
		for segEnd < len(s) && s[segEnd] != '/' && isLegacyPathSegmentByte(s[segEnd]) {
			segEnd++
		}
		seg := strings.ToLower(s[first+1 : segEnd])
		before, _ := utf8.DecodeLastRuneInString(s[:first])
		route := seg == "api" || seg == "rest" || seg == "openapi" || seg == "open-apis" || (len(seg) >= 2 && seg[0] == 'v' && seg[1] >= '0' && seg[1] <= '9')
		if !unicodeIsHan(before) && !route {
			continue
		}
		// A host/sandbox root (/data00/..., /home/..., ~/...) is a real absolute
		// path, not slash-joined prose: joining it with '、' would only disguise
		// the host layout. Leave it for relativization or model repair.
		if isKnownPathRootSegment(seg) || (first > 0 && s[first-1] == '~') {
			continue
		}
		for end < len(s) && isLegacyPathSegmentByte(s[end]) {
			end++
		}
		b.WriteString(s[last:start])
		b.WriteString(strings.ReplaceAll(s[start:end], "/", "、"))
		last, changed = end, true
	}
	if !changed {
		return s, false
	}
	b.WriteString(s[last:])
	return b.String(), true
}
func isLegacyPathSegmentByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || strings.ContainsRune("/_-.@+{}:?&=", rune(b))
}

var (
	fencedCodeRX = regexp.MustCompile("```|~~~")
	diffHunkRX   = regexp.MustCompile(`(?m)(?:^diff --git a/\S+ b/\S+|^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@|^--- a/\S+\r?\n\+\+\+ b/\S+)`)

	inlineCodeStmtRX = regexp.MustCompile(
		`(?m)(?:\b(?:const|let|var)\s+[A-Za-z_$]\w*\s*=|\b(?:export\s+(?:default\s+)?(?:async\s+)?)?function\s+[A-Za-z_$]\w*\s*\(|\bimport\s+\{[^}]+\}\s+from\b|\bpackage\s+[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)+(?:\s*;|\b)|^\s*package\s+[A-Za-z_]\w*\s*;|^\s*package\s+[a-z_][a-z0-9_]*[ \t]*(?://[^\n]*)?\r?\n(?:[ \t]*\r?\n)*[ \t]*(?:(?:import|func|type|const|var|class|interface|package)\b|//|/\*)|\bfunc\s+(?:\([^)]*\)\s*)?[A-Za-z_]\w*\s*\(|\bdef\s+[A-Za-z_]\w*\s*\([^)]*\)\s*:|\b[A-Za-z_]\w*\s*:=\s*[^=\s]|\breturn\s+[A-Za-z_]\w*\.[A-Za-z_]\w*\(|\s=>\s*\{)`,
	)

	// Credential patterns (zero-tolerance). literals are lowercase substrings
	// of which at least one occurs in every match; they keep the expensive
	// expressions off text that cannot match. Families with a distinctive
	// prefix have no right word boundary: a character glued behind the token
	// must not hide it.
	credentialPatterns = []struct {
		id       string
		rx       *regexp.Regexp
		literals []string
	}{
		{"CRED_PRIVATE_KEY", regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*` + `PRIVATE` + `\s+KEY-----`), []string{"-----"}},
		{"CRED_GITHUB_PAT", regexp.MustCompile(`\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})`), []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"}},
		{"CRED_AWS_KEY", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}`), []string{"akia", "asia"}},
		{"CRED_SK_KEY", regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b`), []string{"sk-"}},
		{"CRED_BEARER", regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._+/=-]{20,}`), []string{"bearer"}},
		{"CRED_TENANT_TOKEN", regexp.MustCompile(`\b(?:t|u)-[a-z0-9]{20,}\b`), []string{"t-", "u-"}},
		{"CRED_SECRET_ASSIGN", regexp.MustCompile(`(?i)\b(?:api_key|api_secret|access_token|app_secret|client_secret|private_key|password)\s*[:=]\s*['"][^'"\s]{12,}['"]`), []string{"api_", "_token", "_secret", "_key", "password"}},
		{"CRED_SLACK_TOKEN", regexp.MustCompile(`\bxox[abeoprs]-[A-Za-z0-9-]{10,}|\bxapp-\d-[A-Za-z0-9-]{10,}`), []string{"xox", "xapp-"}},
		{"CRED_GOOGLE_API_KEY", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}|\bya29\.[0-9A-Za-z_-]{20,}|\bGOCSPX-[0-9A-Za-z_-]{20,}`), []string{"aiza", "ya29.", "gocspx-"}},
		{"CRED_JWT", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`), []string{"eyj"}},
		{"CRED_VENDOR_TOKEN", regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}|\b(?:sk|rk)_live_[A-Za-z0-9]{16,}|\b(?:sk|rk)_test_[A-Za-z0-9]{16,}|\bnpm_[A-Za-z0-9]{36}|\bhf_[A-Za-z0-9]{30,}|\bpypi-[A-Za-z0-9_-]{40,}|\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|\bLTAI[A-Za-z0-9]{16,}|\bAKLT[A-Za-z0-9_-]{16,}`),
			[]string{"glpat-", "_live_", "_test_", "npm_", "hf_", "pypi-", "sg.", "ltai", "aklt"}},
	}

	urlSchemeRX = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://`)
	scpGitRX    = regexp.MustCompile(`(?i)\b[a-z0-9._-]+@[a-z0-9.-]+:[a-z0-9_.~/-]`)
	ipv4RX      = regexp.MustCompile(`(?:^|[^0-9.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?:$|[^0-9.])`)
	emailRX     = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)
	longRawIDRX = regexp.MustCompile(`\b(?:[0-9]{14,}[A-Fa-f0-9]{10,}|[a-f0-9]{40,})\b`)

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
	strictCoverage    bool

	sourceSubstrings  substringIndex
	dataSubstrings    substringIndex
	docSubstrings     substringIndex
	codeNgrams        hashSet
	dataNgrams        hashSet
	docNgrams         hashSet
	sourceProseNgrams hashSet
	// codeAnchorNgrams is the independent anchored 6-token short-sequence
	// index. It is never merged into sourceProseNgrams and never exempted by
	// JSON field name (enum/required/field_names are model-controlled).
	codeAnchorNgrams hashSet
	knownRelPaths    relPathIndex
	hostPatterns     []*regexp.Regexp
	forbiddenIDs     []string
	customRules      []customRule
	stats            IndexStats
	// tokenizeNs accumulates build-phase streaming tokenize+window-hash time.
	// It is written only during New (single goroutine) and read once
	// afterwards.
	tokenizeNs int64
}

// streamText times the streaming tokenize+hash calls of index construction
// only (tokenize_ms, a subset of build_ms). Enforcement paths tokenize
// directly and are deliberately excluded.
func (g *Gate) streamText(s string, width, minJoined int, set *hashSet) {
	start := time.Now()
	addNgramsStreamText(s, width, minJoined, set)
	g.tokenizeNs += time.Since(start).Nanoseconds()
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
	g := newGateBase(cfg)
	g.registerKnownRelPaths(cfg)
	g.sourceSubstrings.beginBuild()
	g.dataSubstrings.beginBuild()
	g.docSubstrings.beginBuild()
	buildStart := time.Now()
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
	g.freezeIndexSets()
	g.stats.BuildMs = time.Since(buildStart).Milliseconds()
	g.stats.TokenizeMs = g.tokenizeNs / int64(time.Millisecond)
	g.finalizeCoverage(cfg.WalkFailures)
	return g
}

// newGateBase builds the request-private rule state (windows, hosts, IDs,
// custom patterns). It never touches repository file contents.
func newGateBase(cfg Config) *Gate {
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
		strictCoverage:    cfg.StrictIndexCoverage,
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
	return g
}

// registerKnownRelPaths registers explicit and repository-root-derived paths.
func (g *Gate) registerKnownRelPaths(cfg Config) {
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
		for _, c := range cfg.Candidates {
			if c.Rel != "" {
				g.knownRelPaths.add(c.Rel)
			} else {
				addRel(c.Path)
			}
		}
	}
}

const (
	indexSetCode = iota
	indexSetData
	indexSetDoc
	indexSetProse
	indexSetAnchor
	indexSetCount
)

func (g *Gate) hashSets() [indexSetCount]*hashSet {
	return [indexSetCount]*hashSet{
		&g.codeNgrams, &g.dataNgrams, &g.docNgrams,
		&g.sourceProseNgrams, &g.codeAnchorNgrams,
	}
}

// freezeIndexSets merges each set's ordered runs independently. The five
// k-way merges run concurrently; substring bucket generation overlaps them on
// the calling goroutine. Frozen snapshot sets are no-ops.
func (g *Gate) freezeIndexSets() {
	sets := g.hashSets()
	var wg sync.WaitGroup
	for _, set := range sets {
		if set.frozen {
			continue
		}
		wg.Add(1)
		go func(s *hashSet) {
			defer wg.Done()
			s.freeze()
		}(set)
	}
	g.sourceSubstrings.freeze()
	g.dataSubstrings.freeze()
	g.docSubstrings.freeze()
	wg.Wait()
}

// finalizeCoverage derives the strict coverage bit from actual accounting.
func (g *Gate) finalizeCoverage(walkFailures int) {
	g.stats.WalkFailures += walkFailures
	g.stats.CoverageComplete = !g.stats.BudgetExhausted &&
		g.stats.TruncatedFiles == 0 && g.stats.ReadFailures == 0 &&
		g.stats.WalkFailures == 0 && g.stats.PartialFiles == 0 &&
		g.stats.UnindexedFiles == 0
}

// RelPathSet is an immutable snapshot of genuine repository-relative paths
// and their directory prefixes. It is safe to share across concurrent request
// gates; construction/freezing happens before publication.
type RelPathSet struct {
	idx relPathIndex
}

// RelPathSet returns the gate's frozen known-path snapshot, or nil when the
// gate knows no repository-relative paths.
func (g *Gate) RelPathSet() *RelPathSet {
	if g == nil || len(g.knownRelPaths.exact) == 0 {
		return nil
	}
	return &RelPathSet{idx: g.knownRelPaths}
}

// WithRelPathSet returns a shallow copy of g with set layered onto its own
// known paths. The receiver and set are never mutated, so request-private
// state cannot leak into a shared Server gate.
func (g *Gate) WithRelPathSet(set *RelPathSet) *Gate {
	if g == nil || set == nil || len(set.idx.exact) == 0 {
		return g
	}
	clone := *g
	if len(g.knownRelPaths.exact) == 0 {
		clone.knownRelPaths = set.idx
		return &clone
	}
	merged := cloneRelPathIndex(g.knownRelPaths)
	for rel := range set.idx.exact {
		merged.add(rel)
	}
	merged.freeze()
	clone.knownRelPaths = merged
	return &clone
}

// BuildRepoIndex builds only the immutable repository-file corpus (no
// request rules, hosts, IDs, custom patterns, doc paragraphs or contents) and
// freezes it for concurrent read sharing.
func BuildRepoIndex(cfg Config) *RepoIndex {
	g := New(cfg)
	return &RepoIndex{
		codeNgrams:        g.codeNgrams,
		dataNgrams:        g.dataNgrams,
		docNgrams:         g.docNgrams,
		sourceProseNgrams: g.sourceProseNgrams,
		codeAnchorNgrams:  g.codeAnchorNgrams,
		sourceSubstrings:  g.sourceSubstrings,
		dataSubstrings:    g.dataSubstrings,
		knownRelPaths:     g.knownRelPaths,
		stats:             g.stats,
	}
}

// NewGateFromRepoIndex builds a request-private Gate that reads the shared
// immutable RepoIndex corpus. Frozen hash sets are shallow-copied by value
// (exact-cap backing arrays make later private appends allocate); the shared
// substring/rel-path maps are only mutated when the request carries private
// overlays, in which case the affected maps are cloned first. Production
// research/code requests carry no overlays and share everything read-only.
func NewGateFromRepoIndex(ri *RepoIndex, cfg Config) *Gate {
	g := newGateBase(cfg)
	g.codeTokenWindow = effectiveCodeWindow(cfg)
	g.docTokenWindow = effectiveDocWindow(cfg)
	if ri != nil {
		g.codeNgrams = ri.codeNgrams
		g.dataNgrams = ri.dataNgrams
		g.docNgrams = ri.docNgrams
		g.sourceProseNgrams = ri.sourceProseNgrams
		g.codeAnchorNgrams = ri.codeAnchorNgrams
		g.sourceSubstrings = ri.sourceSubstrings
		g.dataSubstrings = ri.dataSubstrings
		g.knownRelPaths = ri.knownRelPaths
		g.stats = ri.stats
		// The snapshot's build time belongs to the request that built it and
		// is reported through the worker timing ledger, never re-reported here.
		g.stats.BuildMs, g.stats.TokenizeMs = 0, 0
	}
	// Any request-private rel labels or extra contents mutate rel paths;
	// clone the shared maps first because map writes/sorts are not COW.
	hasRelOverlay := len(cfg.KnownRelPaths) > 0 || len(cfg.SourceContents) > 0 || len(cfg.DataContents) > 0
	if hasRelOverlay {
		g.knownRelPaths = cloneRelPathIndex(g.knownRelPaths)
		for _, rel := range cfg.KnownRelPaths {
			g.knownRelPaths.add(rel)
		}
	}
	// Extra contents are request-private overlays: clone the affected shared
	// substring maps so the immutable snapshot is never mutated.
	if len(cfg.SourceContents) > 0 {
		g.sourceSubstrings = cloneSubstringIndex(g.sourceSubstrings)
	}
	if len(cfg.DataContents) > 0 {
		g.dataSubstrings = cloneSubstringIndex(g.dataSubstrings)
	}
	for label, content := range cfg.SourceContents {
		g.knownRelPaths.add(label)
		g.indexSourceText(label, content)
	}
	for label, content := range cfg.DataContents {
		g.knownRelPaths.add(label)
		g.indexDataText(label, content)
	}
	if hasRelOverlay {
		g.knownRelPaths.freeze()
	}
	for _, para := range cfg.DocParagraphs {
		g.indexDocParagraph(para)
	}
	// Only private overlay sets can still be dirty. Shared sets are already
	// frozen and must not be touched.
	g.docNgrams.freeze()
	g.docSubstrings.freeze()
	if len(cfg.SourceContents) > 0 {
		g.codeNgrams.freeze()
		g.sourceProseNgrams.freeze()
		g.codeAnchorNgrams.freeze()
		g.sourceSubstrings.freeze()
	}
	if len(cfg.DataContents) > 0 {
		g.dataNgrams.freeze()
		g.dataSubstrings.freeze()
	}
	return g
}

func cloneSubstringIndex(x substringIndex) substringIndex {
	out := substringIndex{byAnchor: make(map[uint64][]string, len(x.byAnchor))}
	for k, v := range x.byAnchor {
		out.byAnchor[k] = slices.Clone(v)
	}
	// A cloned index is private to one request; new overlay strings get their
	// own sharded dedup table and are appended to the copied buckets at freeze.
	out.beginBuild()
	return out
}

func cloneRelPathIndex(x relPathIndex) relPathIndex {
	out := relPathIndex{
		byPrefix: make(map[string][]string, len(x.byPrefix)),
		exact:    make(map[string]bool, len(x.exact)),
		dirs:     make(map[string]bool, len(x.dirs)),
	}
	for k, v := range x.byPrefix {
		out.byPrefix[k] = slices.Clone(v)
	}
	for k, v := range x.exact {
		out.exact[k] = v
	}
	for k, v := range x.dirs {
		out.dirs[k] = v
	}
	return out
}

// IndexCoverageSatisfied reports whether the index covered every requested
// text file completely. Under Config.StrictIndexCoverage the worker must fail
// closed when this is false; in default mode the gap is only receipt metadata.
func (g *Gate) IndexCoverageSatisfied() bool {
	return g.stats.CoverageComplete
}

// CustomRuleID is the rule ID a custom_redaction_patterns entry reports.
func CustomRuleID(id string) string {
	id = strings.ToUpper(strings.TrimSpace(id))
	if strings.HasPrefix(id, "CUSTOM_") {
		return id
	}
	return "CUSTOM_" + id
}

const (
	maxIndexFileWorkers = 8
	// hashPendingRunEntries bounds one worker's unsorted hashes across all
	// five sets. Once exceeded after a file, pending slices become exact-cap
	// sorted runs, so growth capacity does not accumulate for the whole build.
	hashPendingRunEntries = 1 << 20
)

// globalIndexFileSlots is process-wide: concurrent builds for different repos
// share the same eight read/tokenize slots instead of each spawning P workers.
var globalIndexFileSlots = make(chan struct{}, maxIndexFileWorkers)

func indexFileWorkerCount() int {
	return min(maxIndexFileWorkers, runtime.GOMAXPROCS(0))
}

type indexFileWorker struct {
	sets  [indexSetCount]hashSet
	ix    textIndexer
	stats IndexStats
}

func newIndexFileWorker(g *Gate) *indexFileWorker {
	w := &indexFileWorker{}
	w.ix = textIndexer{
		codeWindow:       g.codeTokenWindow,
		docWindow:        g.docTokenWindow,
		codeNgrams:       &w.sets[indexSetCode],
		dataNgrams:       &w.sets[indexSetData],
		docNgrams:        &w.sets[indexSetDoc],
		proseNgrams:      &w.sets[indexSetProse],
		anchorNgrams:     &w.sets[indexSetAnchor],
		sourceSubstrings: &g.sourceSubstrings,
		dataSubstrings:   &g.dataSubstrings,
	}
	return w
}

func (w *indexFileWorker) pendingHashes() int {
	total := 0
	for i := range w.sets {
		total += len(w.sets[i].values)
	}
	return total
}

func (w *indexFileWorker) flushRuns() {
	for i := range w.sets {
		w.sets[i].flushPending()
	}
}

func (w *indexFileWorker) process(fp *FilePlan) {
	globalIndexFileSlots <- struct{}{}
	defer func() { <-globalIndexFileSlots }()

	alloc := fp.Alloc
	data, binary, truncated, err := readIndexPrefix(fp.Candidate.Path, alloc)
	if err != nil {
		// Audit the unreadable file as a coverage gap instead of silently
		// dropping it; strict mode turns this into a hard rejection.
		w.stats.ReadFailures++
		return
	}
	if binary {
		w.stats.SkippedBinary++
		return
	}
	if truncated {
		w.stats.TruncatedFiles++
	}
	switch {
	case fp.State == AllocSampled && truncated:
		w.stats.SampledFiles++
	case truncated:
		w.stats.PartialFiles++
		w.stats.BudgetExhausted = true
	default:
		w.stats.FullFiles++
	}
	// A plan allocation below the file cap is a budget shortfall even if
	// the reader did not flag truncation (e.g. size metadata mismatch).
	if fp.Alloc < fp.Cap {
		w.stats.BudgetExhausted = true
	}
	w.stats.BytesIndexed += int64(len(data))
	if fp.Candidate.Class == ClassSource {
		w.stats.SourceFiles++
		w.ix.indexSource(filepath.Base(fp.Candidate.Path), string(data))
	} else {
		w.stats.DataFiles++
		w.ix.indexData(string(data))
	}
	if w.pendingHashes() >= hashPendingRunEntries {
		w.flushRuns()
	}
}

// indexFiles discovers (or receives metadata-rich) candidates, runs the pure
// two-round allocation, then reads each file once up to its allocated bytes.
// Binary files are skipped after sniffing; there is no file count limit. The
// plan and all coverage decisions stay deterministic; only independent file
// processing order and temporary hash representations change.
func (g *Gate) indexFiles(cfg Config) {
	perFile, total := effectiveBudgets(cfg)
	cands := cfg.Candidates
	if len(cands) == 0 {
		cands = candidatesFromPaths(cfg.SourceFiles, cfg.DataFiles)
	}
	plan := PlanIndexAllocation(cands, total, perFile)
	g.sourceSubstrings.beginBuild()
	g.dataSubstrings.beginBuild()

	unindexedByCat := map[string]bool{}
	active := 0
	for i := range plan.Files {
		fp := &plan.Files[i]
		if fp.Alloc > 0 {
			active++
			continue
		}
		g.stats.UnindexedFiles++
		unindexedByCat[string(fp.Candidate.Class)] = true
		g.stats.BudgetExhausted = true
	}

	workerCount := min(indexFileWorkerCount(), active)
	workers := make([]*indexFileWorker, workerCount)
	var next atomic.Int64
	var wg sync.WaitGroup
	for wi := 0; wi < workerCount; wi++ {
		w := newIndexFileWorker(g)
		workers[wi] = w
		wg.Add(1)
		go func(w *indexFileWorker) {
			defer wg.Done()
			for {
				i := int(next.Add(1) - 1)
				if i >= len(plan.Files) {
					return
				}
				fp := &plan.Files[i]
				if fp.Alloc <= 0 {
					continue
				}
				w.process(fp)
			}
		}(w)
	}
	wg.Wait()

	dstSets := g.hashSets()
	var maxWorkerTokenizeNs int64
	for _, w := range workers {
		w.flushRuns()
		if w.ix.tokenizeNs > maxWorkerTokenizeNs {
			maxWorkerTokenizeNs = w.ix.tokenizeNs
		}
		g.stats.SourceFiles += w.stats.SourceFiles
		g.stats.DataFiles += w.stats.DataFiles
		g.stats.BytesIndexed += w.stats.BytesIndexed
		g.stats.SkippedBinary += w.stats.SkippedBinary
		g.stats.TruncatedFiles += w.stats.TruncatedFiles
		g.stats.ReadFailures += w.stats.ReadFailures
		g.stats.FullFiles += w.stats.FullFiles
		g.stats.SampledFiles += w.stats.SampledFiles
		g.stats.PartialFiles += w.stats.PartialFiles
		g.stats.BudgetExhausted = g.stats.BudgetExhausted || w.stats.BudgetExhausted
		for k := range w.sets {
			dst := dstSets[k]
			dst.runs = append(dst.runs, w.sets[k].runs...)
			w.sets[k].runs = nil
		}
	}
	// tokenize_ms is a wall-phase subset of build_ms, not CPU time summed
	// across workers (which can exceed wall time by P). Report the busiest
	// worker's tokenize/hash time; later request overlays run serially and are
	// added by their Gate wrappers.
	g.tokenizeNs += maxWorkerTokenizeNs
	// Stable category list for the receipt.
	cats := make([]string, 0, len(unindexedByCat))
	for c := range unindexedByCat {
		cats = append(cats, c)
	}
	sort.Strings(cats)
	g.stats.UnindexedCategories = cats
}

// candidatesFromPaths builds metadata candidates from the legacy path lists,
// stat-ing each file. Stat failures keep SizeKnown=false so the read is still
// attempted and counted as a read failure. Explicit SourceFiles stay source
// class for backward compatibility; DataFiles are refined into data subclasses
// for risk ordering.
func candidatesFromPaths(sourceFiles, dataFiles []string) []IndexCandidate {
	cands := make([]IndexCandidate, 0, len(sourceFiles)+len(dataFiles))
	add := func(path string, forced IndexClass) {
		c := IndexCandidate{Path: path, Class: forced}
		if fi, err := os.Stat(path); err == nil {
			c.Size = fi.Size()
			c.SizeKnown = true
		}
		if forced == ClassDataTrace {
			if cls, ok := ClassifyIndexFile(filepath.Base(path)); ok && cls != ClassSource {
				c.Class = cls
			}
		}
		cands = append(cands, c)
	}
	for _, p := range sourceFiles {
		add(p, ClassSource)
	}
	for _, p := range dataFiles {
		add(p, ClassDataTrace)
	}
	return cands
}

// normalizeLowerWS lowercases s, trims it and collapses each run of ASCII
// whitespace (RE2 \s: tab, newline, form feed, carriage return, space) into
// one space. This remains the enforcement-path implementation; repository
// indexing uses normalizeLowerWSAppend with reusable buffers.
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

// normalizeLowerWSAppend is the reusable-buffer equivalent of
// normalizeLowerWS for index construction. It folds ASCII whitespace while
// lowercasing runes in one pass. Invalid UTF-8 bytes become U+FFFD exactly
// like strings.ToLower/strings.Map.
func normalizeLowerWSAppend(dst []byte, s string) []byte {
	pendingSpace := false
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			switch c {
			case ' ', '\t', '\n', '\f', '\r':
				pendingSpace = len(dst) > 0
				i++
				continue
			default:
				if pendingSpace && len(dst) > 0 {
					dst = append(dst, ' ')
				}
				pendingSpace = false
				if c >= 'A' && c <= 'Z' {
					c += 'a' - 'A'
				}
				dst = append(dst, c)
				i++
				continue
			}
		}
		if pendingSpace && len(dst) > 0 {
			dst = append(dst, ' ')
		}
		pendingSpace = false
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			dst = utf8.AppendRune(dst, utf8.RuneError)
		} else if lower := unicode.ToLower(r); lower == r {
			dst = append(dst, s[i:i+size]...)
		} else {
			var encoded [utf8.UTFMax]byte
			n := utf8.EncodeRune(encoded[:], lower)
			dst = append(dst, encoded[:n]...)
		}
		i += size
	}
	return dst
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

// stripCommentMarker removes the leading comment punctuation of a comment
// line so prose fingerprints cover the words rather than the markers.
func stripCommentMarker(s string) string {
	s = strings.TrimSpace(s)
	for {
		switch {
		case strings.HasPrefix(s, "//"):
			s = strings.TrimSpace(s[2:])
		case strings.HasPrefix(s, "/*"):
			s = strings.TrimSpace(s[2:])
		case strings.HasPrefix(s, "*"):
			s = strings.TrimSpace(s[1:])
		case strings.HasPrefix(s, "#"):
			s = strings.TrimSpace(s[1:])
		default:
			return s
		}
	}
}

func isCommentLine(s string) bool {
	return strings.HasPrefix(s, "//") || strings.HasPrefix(s, "/*") ||
		strings.HasPrefix(s, "*") || strings.HasPrefix(s, "#")
}

// indexedLine is the per-file reusable metadata for one raw line. raw is the
// TrimSpace'd line; norm is its lowercased/whitespace-folded form and points
// into the file's norm arena. codePunct and ignorable are computed from raw
// exactly as before (not from norm, which could change method-call detection).
type indexedLine struct {
	raw       string
	norm      string
	codePunct bool
	ignorable bool
}

func buildIndexedLines(content string) []indexedLine {
	rawLines := strings.Split(content, "\n")
	lines := make([]indexedLine, len(rawLines))
	normBuf := make([]byte, 0, len(content))
	var scratch []byte
	for i, raw := range rawLines {
		s := strings.TrimSpace(raw)
		lines[i].raw = s
		lines[i].codePunct = hasCodePunct(s)
		lines[i].ignorable = isIgnorableCodeLine(s)
		scratch = normalizeLowerWSAppend(scratch[:0], s)
		start := len(normBuf)
		normBuf = append(normBuf, scratch...)
		lines[i].norm = bytesToString(normBuf[start:])
	}
	return lines
}

// textIndexer carries one worker's local hash targets and reusable buffers.
// Source/data substring indexes are shared and internally sharded; all hash
// sets and token timing are worker-local until the final run transfer.
type textIndexer struct {
	codeWindow   int
	docWindow    int
	codeNgrams   *hashSet
	dataNgrams   *hashSet
	docNgrams    *hashSet
	proseNgrams  *hashSet
	anchorNgrams *hashSet

	sourceSubstrings *substringIndex
	dataSubstrings   *substringIndex

	tokenizeNs int64
	arena      substringArena
	textHasher textChunkHasher
	plan       windowPlan
	joinBuf    []byte
	runLines   []runLine
}

func (x *textIndexer) hashText(chunks []string, width, minJoined int, set *hashSet, lower bool) {
	start := time.Now()
	x.textHasher.scan(chunks, width, minJoined, set, lower)
	x.tokenizeNs += time.Since(start).Nanoseconds()
}

func (x *textIndexer) joinNormalized(chunks []string) string {
	x.joinBuf = x.joinBuf[:0]
	for i, chunk := range chunks {
		if i > 0 {
			x.joinBuf = append(x.joinBuf, ' ')
		}
		x.joinBuf = append(x.joinBuf, chunk...)
	}
	return bytesToString(x.joinBuf)
}

// indexSourceProseFingerprints gives long comments and import/package lines
// an independent 18-token prose fingerprint. These lines were previously
// skipped wholesale by isIgnorableCodeLine, so a verbatim long comment or a
// long import declaration could cross unchanged.
func (x *textIndexer) indexSourceProseFingerprints(lines []indexedLine) {
	var commentBlock []string
	flushComments := func() {
		if len(commentBlock) == 0 {
			return
		}
		// Separate chunks behave like Join(commentBlock, " ") at token
		// boundaries and avoid allocating the joined string.
		x.hashText(commentBlock, SourceProseTokenWindow, 20, x.proseNgrams, false)
		commentBlock = nil
	}
	for i := range lines {
		s := lines[i].raw
		if s == "" {
			flushComments()
			continue
		}
		if isCommentLine(s) {
			commentBlock = append(commentBlock, stripCommentMarker(s))
			continue
		}
		flushComments()
		if strings.HasPrefix(s, "import ") || strings.HasPrefix(s, "package ") || strings.HasPrefix(s, "from ") {
			x.hashText([]string{lines[i].norm}, SourceProseTokenWindow, 20, x.proseNgrams, true)
		}
	}
	flushComments()
}

func (x *textIndexer) indexSource(label string, content string) {
	isMarkdown := strings.HasSuffix(strings.ToLower(strings.TrimSpace(label)), ".md")
	lines := buildIndexedLines(content)
	x.indexSourceProseFingerprints(lines)
	start := time.Now()
	defer x.timed(start)
	p := &x.plan
	p.begin(lines)
	// The passes below register stretches of non-blank lines; k is the ordinal
	// of the current line among those, and joining lines is the same as taking
	// consecutive ordinals.
	k, added3 := 0, 0
	for i := range lines {
		ln := &lines[i]
		blank := ln.raw == ""
		if !blank && !ln.ignorable && len(ln.norm) >= 42 {
			if ln.codePunct {
				x.sourceSubstrings.addWithArena(ln.norm, &x.arena)
				p.coverLines(p.line, k, k+1)
			} else if isMarkdown {
				p.coverLines(p.text, k, k+1)
			}
		}
		// A space-separated join cannot create punctuation across the two
		// lines, so the OR of raw line flags equals hasCodePunct(join).
		if i+1 < len(lines) && !blank && lines[i+1].raw != "" {
			if next := &lines[i+1]; (ln.codePunct || next.codePunct) && !(ln.ignorable && next.ignorable) {
				p.coverLines(p.code, k, k+2)
			}
		}
		// Also index 3-line windows for multi-line fingerprint coverage.
		// Windows with code punctuation stay on the tight 8-token code window;
		// pure prose windows (especially in .md docs) use the 18-token doc
		// window.
		if i+2 < len(lines) {
			var chunks [3]string
			n, normLen := 0, 0
			allIgnorable, hasPunct := true, false
			for j := i; j < i+3; j++ {
				l := &lines[j]
				if l.raw == "" {
					continue
				}
				chunks[n] = l.norm
				n++
				allIgnorable = allIgnorable && l.ignorable
				hasPunct = hasPunct || l.codePunct
				normLen += len(l.norm)
			}
			// Join inserts exactly one ASCII space between non-empty lines.
			if n > 0 && !allIgnorable && normLen+n-1 >= 50 {
				// The first maxVerbatimLineWindows windows of a file are also
				// kept verbatim. Later ones need no copy: the line and pair
				// passes and indexShortLineRuns cover every later code window,
				// so only prose windows still have to be registered here.
				added3++
				switch {
				case !hasPunct:
					p.coverLines(p.text, k, k+n)
				case added3 <= maxVerbatimLineWindows:
					if !isMarkdown {
						x.sourceSubstrings.addWithArena(x.joinNormalized(chunks[:n]), &x.arena)
					}
					p.coverLines(p.code, k, k+n)
				}
			}
		}
		if !blank {
			k++
		}
	}
	x.indexShortLineRuns(lines, x.sourceSubstrings, true)
	p.hash(x.codeWindow, x.docWindow, x.codeNgrams, x.anchorNgrams, x.docNgrams)
}

const (
	// maxVerbatimLineWindows bounds the verbatim copies of 3-line windows kept
	// per file; it limits memory, not coverage.
	maxVerbatimLineWindows = 80
	// shortRunMinVerbatim is the shortest joined text of three short lines
	// kept verbatim.
	shortRunMinVerbatim = 42
)

// indexShortLineRuns fingerprints blocks of short lines, such as thresholds in
// a config file or a const group. Two adjacent lines there hold fewer than one
// window of tokens, so each start line is extended over the following
// non-blank lines until every window beginning in it is complete. Three-line
// excerpts too short for any window are kept verbatim instead.
func (x *textIndexer) indexShortLineRuns(lines []indexedLine, substrings *substringIndex, codeOnly bool) {
	p := &x.plan
	width := x.codeWindow
	x.runLines = x.runLines[:0]
	for i := range lines {
		if ln := &lines[i]; ln.raw != "" {
			x.runLines = append(x.runLines, runLine{line: ln, index: i, tokens: p.tokens(len(x.runLines))})
		}
	}
	runs := x.runLines
	win := runWindow{runs: runs, need: width - 1}
	// Neighbouring start lines overlap almost entirely, so they are merged
	// into one region [first, last).
	first, last := -1, 0
	flush := func() {
		if first < 0 {
			return
		}
		// Code windows inside the first or last line belong to the line pass.
		from := max(p.lineTok[first], p.lineTok[first+1]-int32(width-1))
		to := min(p.lineTok[last], p.lineTok[last-1]+int32(width-1))
		p.code.cover(from, to)
		first = -1
	}
	for i := 0; i+1 < len(runs); i++ {
		end, punct, ignorable := win.at(i)
		if codeOnly && (!punct || ignorable) {
			flush()
			continue
		}
		if end == i+2 && runs[i+1].index == runs[i].index+1 {
			// One adjacent line completes the windows: the pair pass has
			// registered them already.
			flush()
		} else {
			if first < 0 {
				first = i
			}
			last = end
		}
		if i+2 < len(runs) && runs[i].tokens > 0 && runs[i].tokens+runs[i+1].tokens+runs[i+2].tokens < width {
			a, b, c := runs[i].line, runs[i+1].line, runs[i+2].line
			if len(a.norm)+len(b.norm)+len(c.norm)+2 >= shortRunMinVerbatim &&
				(!codeOnly || (a.codePunct || b.codePunct || c.codePunct) && !(a.ignorable && b.ignorable && c.ignorable)) {
				chunks := [3]string{a.norm, b.norm, c.norm}
				substrings.addWithArena(x.joinNormalized(chunks[:]), &x.arena)
			}
		}
	}
	flush()
}

// runLine is one non-blank line with its position and token count.
type runLine struct {
	line   *indexedLine
	index  int
	tokens int
}

// runWindow yields, for each start line i, the shortest following stretch
// runs[i+1:end] holding at least need tokens (or reaching the last line), and
// whether runs[i:end] has code punctuation and is wholly ignorable. The end
// never moves back as i grows, so lines without tokens, such as closing braces,
// are visited twice in total instead of once per start line.
type runWindow struct {
	runs       []runLine
	need       int
	start, end int // runs[start:end] is counted below
	tokens     int // tokens in runs[start+1:end]
	punct      int // lines with code punctuation
	kept       int // lines that are not ignorable
}

func (w *runWindow) count(l *indexedLine, by int) {
	if l.codePunct {
		w.punct += by
	}
	if !l.ignorable {
		w.kept += by
	}
}

// at must be called with i = 0, 1, 2, ... below len(runs)-1, and need > 0.
func (w *runWindow) at(i int) (end int, punct, ignorable bool) {
	if w.end == 0 {
		w.count(w.runs[0].line, 1)
		w.end = 1
	}
	for w.start < i {
		w.count(w.runs[w.start].line, -1)
		w.start++
		w.tokens -= w.runs[w.start].tokens
	}
	for w.end < len(w.runs) && w.tokens < w.need {
		w.count(w.runs[w.end].line, 1)
		w.tokens += w.runs[w.end].tokens
		w.end++
	}
	return w.end, w.punct > 0, w.kept == 0
}

var asciiWord = func() (t [utf8.RuneSelf]bool) {
	for c := range t {
		t[c] = c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
	}
	return t
}()

// indexData indexes structured data and trace records. Records rarely look
// like code, so every line counts, and adjacent lines are joined so a
// pretty-printed JSON object is fingerprinted across its short lines. A
// numeric setting on a line of its own is also kept as a configuration fact.
func (x *textIndexer) indexData(content string) {
	lines := buildIndexedLines(content)
	start := time.Now()
	defer x.timed(start)
	p := &x.plan
	p.begin(lines)
	k := 0
	for i := range lines {
		ln := &lines[i]
		if ln.raw == "" {
			continue
		}
		if len(ln.norm) >= 42 {
			x.dataSubstrings.addWithArena(ln.norm, &x.arena)
		}
		if h, ok := configFactLine(ln.raw); ok {
			x.dataNgrams.add(h)
		}
		p.coverLines(p.line, k, k+1)
		if i+1 < len(lines) && lines[i+1].raw != "" {
			p.coverLines(p.code, k, k+2)
		}
		k++
	}
	x.indexShortLineRuns(lines, x.dataSubstrings, false)
	p.hash(x.codeWindow, 0, x.dataNgrams, nil, nil)
}

func (g *Gate) newTextIndexer() textIndexer {
	return textIndexer{
		codeWindow:       g.codeTokenWindow,
		docWindow:        g.docTokenWindow,
		codeNgrams:       &g.codeNgrams,
		dataNgrams:       &g.dataNgrams,
		docNgrams:        &g.docNgrams,
		proseNgrams:      &g.sourceProseNgrams,
		anchorNgrams:     &g.codeAnchorNgrams,
		sourceSubstrings: &g.sourceSubstrings,
		dataSubstrings:   &g.dataSubstrings,
	}
}

func (g *Gate) indexSourceText(label, content string) {
	ix := g.newTextIndexer()
	ix.indexSource(label, content)
	g.tokenizeNs += ix.tokenizeNs
}

func (g *Gate) indexDataText(label, content string) {
	ix := g.newTextIndexer()
	ix.indexData(content)
	g.tokenizeNs += ix.tokenizeNs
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
	g.streamText(p, g.docTokenWindow, 20, &g.docNgrams)
}

// HasHostAbsolutePath checks whether s contains a real host/sandbox absolute path
// while NOT falsely flagging CJK prose immediately glued to "/ascii/" terms
// (such as "策略/capture/fail" or "汉字/ascii/词汇").
func HasHostAbsolutePath(s string) bool {
	return hostAbsolutePathCount(maskStrictW3CNamespaceLiterals(s)) > 0
}

// hostAbsolutePathCount counts the distinct host or sandbox absolute paths
// in s by their starting offset.
func hostAbsolutePathCount(s string) int {
	return len(hostAbsolutePathStarts(s))
}

// hostAbsolutePathStarts returns the distinct starting offsets detected by
// the legacy context-free path rules.
func hostAbsolutePathStarts(s string) map[int]bool {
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
		// Inspect the rune immediately before '/'. DecodeLastRune is O(1)
		// (UTF-8 trailing-byte lookback); ranging over s[:start] here would be
		// quadratic on slash-dense multi-MiB inputs.
		prev, _ := utf8.DecodeLastRuneInString(s[:start])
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
	return starts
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
	path   string
	text   string
	netCtx bool
}

type numberLeaf struct {
	path   string
	key    string
	raw    string
	netCtx bool
}

type arrayContainer struct {
	path string
	// joined separates all fragments by spaces for the token windows; parts
	// keeps them apart for boundary-aware checks.
	joined string
	parts  []string
	// leading and compact cover only the leading reconstruction range.
	leading string
	compact string
	// lead lists the fragments joined in compact.
	lead []string
}

// fieldCollector gathers every inspectable node of a decoded JSON tree while
// preserving JSON path attribution.
type fieldCollector struct {
	leaves        []fieldLeaf
	keyLeaves     []fieldLeaf
	numbers       []numberLeaf
	arrays        []arrayContainer
	recons        []arrayContainer
	siblingRecons []arrayContainer
	chains        []fragmentChain
	synthetic     []fieldLeaf
	badKeyPaths   []string
	// joinedBytes counts re-joined container text; exceeded reports that the
	// hard bound was hit and part of the payload was not reconstructed.
	joinedBytes int
	exceeded    bool
}

// container builds one reconstruction range over all fragments. Text beyond
// the payload bound is never dropped silently: exceeded fails the payload.
func (c *fieldCollector) container(path string, parts []string) arrayContainer {
	for _, p := range parts {
		c.joinedBytes += len(p) + 1
	}
	lead := boundReconParts(parts)
	out := arrayContainer{path: path, leading: strings.Join(lead, " "), compact: strings.Join(lead, ""), lead: lead}
	if c.joinedBytes > reconWindowMaxText {
		c.exceeded = true
		out.joined, out.parts = out.leading, lead
		return out
	}
	out.joined, out.parts = out.leading, parts
	if len(lead) != len(parts) || len(lead) > 0 && len(lead[len(lead)-1]) != len(parts[len(lead)-1]) {
		out.joined = strings.Join(parts, " ")
	}
	return out
}

// reconSkipKeys are short structural/metadata fields that an attacker may
// interleave between split claim fragments to break contiguous windows.
// Their own values are still scanned as ordinary leaves; they are only
// removed from the cross-object reconstruction join.
var reconSkipKeys = map[string]bool{
	"path": true, "filepath": true, "file_path": true, "filename": true,
	"file": true, "directory": true, "dir": true, "folder": true, "location": true,
	"symbol": true, "func": true, "function": true, "method": true,
	"type": true, "kind": true, "category": true, "rule": true, "rule_id": true,
	"id": true, "identifier": true,
	"verified": true, "ok": true, "valid": true, "confirmed": true,
	"line": true, "lineno": true, "line_number": true, "start_line": true,
	"end_line": true, "line_start": true, "line_end": true, "column": true,
	"col": true, "offset": true, "index": true, "idx": true, "position": true,
	"severity": true, "level": true, "confidence": true, "score": true,
	"count": true, "total": true, "timestamp": true, "ts": true, "time": true,
	"duration": true, "code": true, "exit_code": true, "status_code": true,
	"http_status": true, "status": true, "state": true,
	"agent": true, "model": true, "pool": true, "tier": true, "mode": true,
	"asset_ref": true, "doc_id": true, "repo": true, "repo_ref": true,
}

// findingLineSpan matches a line-number value such as "42", "L3-L9" or
// "61-115, 118-256".
var findingLineSpan = regexp.MustCompile(`^\s*L?\d{1,6}(?:\s*[-–—~:,;、，]\s*L?\d{1,6})*\s*$`)

// isFindingLines reports whether obj[key] is the required line-number field of
// a finding. Unlike reconSkipKeys the name alone is not enough: "lines" is also
// an ordinary name for text, which must stay in the reconstruction.
func isFindingLines(obj map[string]any, key string) bool {
	if _, finding := obj["claim"]; !finding || normalizeKeyName(key) != "lines" {
		return false
	}
	spans, isList := obj[key].([]any)
	if !isList {
		spans = []any{obj[key]}
	}
	for _, span := range spans {
		if text, isText := span.(string); isText && !findingLineSpan.MatchString(text) {
			return false
		} else if _, isNumber := span.(json.Number); !isText && !isNumber {
			return false
		}
	}
	return true
}

// narrativeText concatenates the content-bearing string values of a node for
// cross-object reconstruction, skipping short metadata keys and, on request,
// finding line numbers. sawLines is set when v holds such line numbers, that
// is, when the two readings of v can differ.
func narrativeText(v any, directKey string, skipLines bool, sawLines *bool) string {
	if directKey != "" && reconSkipKeys[normalizeKeyName(directKey)] {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			if (skipLines || !*sawLines) && isFindingLines(t, k) {
				*sawLines = true
				if skipLines {
					continue
				}
			}
			if s := narrativeText(t[k], k, skipLines, sawLines); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, " ")
	case []any:
		parts := make([]string, 0, len(t))
		for _, item := range t {
			if s := narrativeText(item, "", skipLines, sawLines); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, " ")
	default:
		return ""
	}
}

func collectFields(obj any, prefix string, c *fieldCollector) {
	switch v := obj.(type) {
	case string:
		p := prefix
		if p == "" {
			p = "$"
		}
		c.leaves = append(c.leaves, fieldLeaf{path: p, text: v})
	case json.Number:
		key := directMapKey(prefix)
		c.numbers = append(c.numbers, numberLeaf{path: pathOrDollar(prefix), key: key, raw: v.String()})
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		mapHasNetworkKey := false
		for _, k := range keys {
			if isNetworkContextKey(k) {
				mapHasNetworkKey = true
				break
			}
		}
		var directStrings []string
		for _, k := range keys {
			childPath := k
			if prefix != "" {
				childPath = prefix + "." + k
			}
			if forbiddenRawKeys[strings.ToLower(skeletonText(k))] {
				c.badKeyPaths = append(c.badKeyPaths, childPath)
			}
			c.keyLeaves = append(c.keyLeaves, fieldLeaf{path: childPath, text: k})
			// Network context for this direct child: its own key is a network
			// key, or the parent object already carries a network field and the
			// child is not an aggregate metric counter.
			keyNet := isNetworkContextKey(k)
			childNet := keyNet || (mapHasNetworkKey && !isAggregateMetricKey(k))
			if s, ok := v[k].(string); ok {
				directStrings = append(directStrings, s)
				c.leaves = append(c.leaves, fieldLeaf{path: childPath, text: s, netCtx: childNet})
				continue
			}
			if n, ok := v[k].(json.Number); ok {
				c.numbers = append(c.numbers, numberLeaf{
					path: pathOrDollar(childPath), key: k, raw: n.String(), netCtx: childNet,
				})
				continue
			}
			collectFields(v[k], childPath, c)
		}
		// Same-parent short-string reconstruction: compact join recovers split
		// base64/hex/path/canary fragments; spaced join keeps token sequences.
		if len(directStrings) >= 2 {
			c.chains = append(c.chains, fragmentChain{path: pathOrDollar(prefix), kind: chainSiblings, parts: directStrings})
			parts := boundReconParts(directStrings)
			if len(parts) >= 2 {
				compact := strings.Join(parts, "")
				spaced := strings.Join(parts, " ")
				if len(compact) <= canonMaxReconBytes {
					p := prefix
					if p == "" {
						p = "$"
					}
					c.siblingRecons = append(c.siblingRecons, arrayContainer{
						path: p, joined: spaced, compact: compact, lead: parts,
					})
				}
			}
		}
	case []any:
		var strs []string
		hasMapElement := false
		for i, item := range v {
			elemPath := prefix + "[" + strconv.Itoa(i) + "]"
			if prefix == "" {
				elemPath = "$[" + strconv.Itoa(i) + "]"
			}
			if s, ok := item.(string); ok {
				strs = append(strs, s)
			}
			if _, ok := item.(map[string]any); ok {
				hasMapElement = true
			}
			collectFields(item, elemPath, c)
		}
		p := prefix
		if p == "" {
			p = "$"
		}
		if len(strs) >= 2 {
			c.arrays = append(c.arrays, c.container(p, strs))
			c.chains = append(c.chains, fragmentChain{path: p, key: directMapKey(p), kind: chainArray, parts: strs})
		}
		// ASCII code-point / byte arrays such as [104,116,116,112,...].
		if text, ok := codepointArrayText(v); ok {
			c.synthetic = append(c.synthetic, fieldLeaf{path: p, text: text})
		}
		// Cross-object reconstruction for arrays of objects: join the
		// content-bearing claims across elements while dropping the short
		// metadata fields used to interrupt token windows. Finding line numbers
		// separate shards when kept but could carry digit shards themselves, so
		// both readings are inspected. Without line numbers they are the same
		// text, so the first one is reused.
		if hasMapElement {
			c.addSameKeyChains(p, v)
			sawLines := false
			read := func(skipLines bool) []string {
				parts := make([]string, 0, len(v))
				for _, item := range v {
					if s := narrativeText(item, "", skipLines, &sawLines); strings.TrimSpace(s) != "" {
						parts = append(parts, s)
					}
				}
				return parts
			}
			// addView adds one reading unless it is too short to hold anything
			// or as long as the previous one: the second reading only leaves
			// text out, so equal length means equal text.
			previous := 0
			addView := func(parts []string) {
				size := len(parts) - 1
				for _, p := range parts {
					size += len(p)
				}
				if len(parts) >= 2 && size >= 12 && size != previous {
					previous = size
					c.recons = append(c.recons, c.container(p, parts))
				}
			}
			parts := read(false)
			addView(parts)
			if sawLines {
				parts = read(true)
				addView(parts)
			}
			if len(parts) >= 2 {
				c.chains = append(c.chains, fragmentChain{path: p, kind: chainNarrative, parts: parts})
			}
		}
	}
}

// boundReconParts caps the leading reconstruction range at canonMaxReconParts
// fragments and canonMaxReconBytes; scanChain covers every later fragment. It
// keeps the leading fragments (wire order for arrays; stable sorted-key order
// for map-backed trees).
func boundReconParts(parts []string) []string {
	out := make([]string, 0, min(len(parts), canonMaxReconParts))
	total := 0
	for _, p := range parts {
		if len(out) >= canonMaxReconParts {
			break
		}
		if total+len(p) > canonMaxReconBytes {
			// Include a bounded prefix of the next fragment when room remains.
			room := canonMaxReconBytes - total
			if room >= 16 {
				out = append(out, p[:min(len(p), room)])
			}
			break
		}
		out = append(out, p)
		total += len(p)
	}
	return out
}

// reconstructionCoversPath reports whether child is the same path as parent or
// a descendant of it. "$" is the root and covers every field path.
func reconstructionCoversPath(child, parent string) bool {
	if parent == "" || parent == "$" {
		return child != ""
	}
	if child == parent {
		return true
	}
	return strings.HasPrefix(child, parent+".") || strings.HasPrefix(child, parent+"[")
}

// directMapKey returns the last object key of a JSON path, dropping any
// trailing [index] segment, e.g. "findings[0].claim" -> "claim".
func directMapKey(path string) string {
	if i := strings.LastIndexByte(path, '.'); i >= 0 {
		path = path[i+1:]
	}
	if i := strings.IndexByte(path, '['); i >= 0 {
		path = path[:i]
	}
	return path
}

// decodeJSONUseNumber decodes JSON while preserving numeric literals as
// json.Number so long IDs are not rounded by float64.
func decodeJSONUseNumber(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

// InspectJSON inspects a candidate JSON payload (struct/map/slice/string/bytes)
// and returns a deterministic Verdict with exact JSON field-path attribution.
func (g *Gate) InspectJSON(payload any) Verdict {
	var raw []byte
	var decoded any
	switch v := payload.(type) {
	case []byte:
		raw = v
		if d, err := decodeJSONUseNumber(raw); err != nil {
			decoded = string(raw)
		} else {
			decoded = d
		}
	case string:
		raw = []byte(v)
		if d, err := decodeJSONUseNumber(raw); err != nil {
			decoded = v
		} else {
			decoded = d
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
		if d, err := decodeJSONUseNumber(raw); err == nil {
			decoded = d
		} else {
			decoded = string(raw)
		}
	}
	return g.inspectDecoded(decoded, raw)
}

// textScope describes one text candidate of scanText. key is the direct map
// key of a value leaf (empty for keys, decoded expansions and containers).
type textScope struct {
	key string
	// leaf marks a concrete JSON string value (or a blob decoded from one)
	// whose hashes anchor the cross-scope equivalence set.
	leaf bool
	// netCtx marks network-address context for packed uint32 values.
	netCtx bool
	// patternsOnly skips the index n-gram/substring block and the label-based
	// rules: compact fragment joins glue tokens without separators, so
	// matching there is unreliable; the spaced join and the sliding windows
	// carry that signal.
	patternsOnly bool
	// derived marks text that is not the stored field value itself.
	derived bool
	// exempt lists the numbers exempt at their own field when the text joins
	// several fields.
	exempt *exemptValues
}

// dropSeamArtifacts removes the matches of a joined text that exist only
// because complete fields touch each other; see recon_seams.go. A list under a
// credential name is refused as a whole only when one of its elements is.
func (g *Gate) dropSeamArtifacts(arr arrayContainer, key string, found []Violation) []Violation {
	var seams seamText
	opened, tried := false, false
	open := func() bool {
		if !tried {
			seams, opened = openSeams(arr.lead, arr.compact, &g.knownRelPaths)
			tried = true
		}
		return opened
	}
	out := make([]Violation, 0, len(found))
	for _, v := range found {
		switch v.RuleID {
		case "HOST_ABS_PATH_DENIED":
			if open() {
				host, legacy := seamPathHit(seams.path, key, &g.knownRelPaths)
				if !host && !(legacy && g.strictLegacySlash) {
					continue
				}
			}
		case "INLINE_CODE_EXCERPT_DENIED":
			if open() && !seamCodeHit(seams.code) {
				continue
			}
		case "CREDENTIAL_KEY_CONTEXT_DENIED":
			if !slices.ContainsFunc(arr.lead, func(p string) bool { return !placeholderSecretValue(canonicalLexical(p)) }) {
				continue
			}
		}
		out = append(out, v)
	}
	return out
}

// anchorSplitAcross reports whether an anchored 6-token source sequence occurs
// in the leading range, or later in the range across an element boundary.
func (g *Gate) anchorSplitAcross(arr arrayContainer) bool {
	if g.codeAnchorNgrams.empty() {
		return false
	}
	if anchorNgramHit(tokenizeAlnumCJK(g.knownRelPaths.maskText(arr.leading)), &g.codeAnchorNgrams) {
		return true
	}
	if arr.joined == arr.leading {
		return false
	}
	var tokens []string
	var owner []int
	for i, part := range arr.parts {
		for _, tok := range tokenizeAlnumCJK(g.knownRelPaths.maskText(part)) {
			tokens = append(tokens, tok)
			owner = append(owner, i)
		}
	}
	for i := 0; i+CodeAnchorTokenWindow <= len(tokens); i++ {
		end := i + CodeAnchorTokenWindow
		if owner[i] != owner[end-1] && anchorNgramHit(tokens[i:end], &g.codeAnchorNgrams) {
			return true
		}
	}
	return false
}

func (g *Gate) inspectDecoded(decoded any, raw []byte) Verdict {
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])

	var coll fieldCollector
	collectFields(decoded, "", &coll)
	canon := &canonBudget{exceeded: coll.exceeded}
	exempt := collectExemptValues(coll.leaves)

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
	// leafNgramHashes is the authoritative set of (rule, ngram_hash) observed at
	// concrete string leaves. Container/recon/global scopes are only emitted when
	// they carry at least one hash absent here; otherwise they are judged
	// equivalent duplicates of a leaf finding.
	leafNgramHashes := map[string]map[uint64]struct{}{}
	leafRulePaths := map[string]map[string]bool{}
	registerLeafHashes := func(ruleID string, hashes map[uint64]struct{}, path string) {
		if len(hashes) == 0 {
			return
		}
		set := leafNgramHashes[ruleID]
		if set == nil {
			set = map[uint64]struct{}{}
			leafNgramHashes[ruleID] = set
		}
		for h := range hashes {
			set[h] = struct{}{}
		}
		if path != "" {
			paths := leafRulePaths[ruleID]
			if paths == nil {
				paths = map[string]bool{}
				leafRulePaths[ruleID] = paths
			}
			paths[path] = true
		}
	}
	// boundaryLeafPaths returns a bounded, path-only attribution for a retained
	// cross-scope hit. It is informational and never makes a container patchable.
	boundaryLeafPaths := func(ruleID string) []string {
		paths := leafRulePaths[ruleID]
		if len(paths) == 0 {
			return nil
		}
		out := make([]string, 0, len(paths))
		for p := range paths {
			out = append(out, p)
		}
		sort.Strings(out)
		if len(out) > 8 {
			out = out[:8]
		}
		return out
	}
	addNgram := func(fieldPath, ruleID, category, hint string, m ngramMatch, boundary []string) {
		key := fieldPath + "\x00" + ruleID
		if seen[key] {
			return
		}
		seen[key] = true
		violations = append(violations, Violation{
			RuleID:         ruleID,
			Category:       category,
			FieldPath:      fieldPath,
			Hint:           hint,
			Occurrences:    m.loc.occurrences,
			Spans:          m.loc.spans,
			R:              m.loc.rLongest,
			C:              m.loc.cCovered,
			T:              m.loc.tTotal,
			BoundaryFields: boundary,
		})
	}
	count := func(rx *regexp.Regexp, s string) int { return len(rx.FindAllStringIndex(s, -1)) }

	// emitNgram is the single scope evaluator for n-gram findings. It merges the
	// former leaf/container/global consider closures while preserving each
	// scope's exact registration, equivalence-dedup and attribution semantics:
	//   - anchor=true: the candidate is a concrete leaf or bounded decode. Its
	//     hashes are registered as leaf evidence. folded=true (an M0-folded
	//     grammar-legal metadata leaf) registers them but suppresses the direct
	//     emit, while container/$ duplicates of the folded value stay equal.
	//     Leaf findings carry no boundary attribution.
	//   - cross=true: an array container / cross-field global recombination. It
	//     emits only when at least one matched hash is absent from the leaf
	//     anchor set (a real cross-element span) and carries bounded leaf paths.
	//   - anchor=false, cross=false: key/synthetic/pattern-only reconstruction
	//     scans emit directly with no equivalence dedup.
	emitNgram := func(ruleID, category, hint string, toks []string, width int, set *hashSet,
		path, text string, anchor, folded, cross bool, smuggle map[string]bool) {
		m := evaluateNgram(toks, text, width, set)
		if len(m.hashes) == 0 {
			return
		}
		if smuggle != nil {
			smuggle[path] = true
		}
		switch {
		case anchor:
			registerLeafHashes(ruleID, m.hashes, path)
			if folded {
				return
			}
			addNgram(path, ruleID, category, hint, m, nil)
		case cross:
			if !hasAnyNewHash(m.hashes, leafNgramHashes[ruleID]) {
				return
			}
			addNgram(path, ruleID, category, hint, m, boundaryLeafPaths(ruleID))
		default:
			addNgram(path, ruleID, category, hint, m, nil)
		}
	}

	// 1. Forbidden raw keys.
	for _, kp := range coll.badKeyPaths {
		add(kp, "FORBIDDEN_RAW_FIELD", "raw_source",
			"Remove raw source/diff/stdout/stderr/document_body fields; return only redacted structured summaries.")
	}

	// 1b. Structured numeric leaves and key-embedded digits.
	for _, nf := range coll.numbers {
		if sensitiveCredentialKey(nf.key) {
			add(nf.path, "CREDENTIAL_KEY_CONTEXT_DENIED", "credential",
				"Remove the numeric credential value bound to this sensitive field name.")
		}
		checkStructuralNumber(nf.key, nf.raw, nf.path, nf.netCtx, add)
	}
	for _, kl := range coll.keyLeaves {
		checkStructuralKeyDigits(kl.text, kl.path, add)
	}
	for _, path := range nestedCredentialPaths(decoded) {
		add(path, "CREDENTIAL_KEY_CONTEXT_DENIED", "credential", nestedCredentialHint)
	}

	// 2. Per-field deterministic checks (exact JSON field path!).
	var allTexts []string
	codeSmuggleFields := map[string]bool{}
	dataSmuggleFields := map[string]bool{}
	docSmuggleFields := map[string]bool{}

	// scanCanonical runs the full deterministic rule set on one normalized
	// text candidate s of rawText. written is s before letters were folded.
	scanCanonical := func(fp, rawText, written, s string, scope textScope) {
		contextKey, isLeaf, netCtx, skipNgrams := scope.key, scope.leaf, scope.netCtx, scope.patternsOnly
		firstNew := len(violations)
		if contextKey != "" && sensitiveCredentialKey(contextKey) && !placeholderSecretValue(s) {
			add(fp, "CREDENTIAL_KEY_CONTEXT_DENIED", "credential", credentialKeyHint)
		}
		if netCtx {
			if ip, ok := packedIPv4(s); ok && ipv4RX.MatchString(ip) {
				add(fp, "IPV4_ADDRESS_DENIED", "network_identifier",
					"Remove the packed IPv4 address in this network field; refer to the service by logical role only.")
			}
		}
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
		if n := inlineCodeCount(keepGreekInitials(s, written)); n > 0 {
			add(fp, "INLINE_CODE_EXCERPT_DENIED", "raw_source",
				"Remove raw code statements (const/let/var assignments, func/function/def signatures, import/package declarations, return calls, arrow blocks, or if/for/while blocks in braces) in this field; cite relative path, symbol name, line range, and plain prose summary only.", n)
		}
		// Mask only exact static W3C SVG/XLink namespace attributes for the
		// URL/path family. All other rules still inspect the canonical original.
		boundaryText := maskStrictW3CNamespaceLiterals(s)
		// Mask registered genuine repository-relative paths before path
		// classification so deep in-repo citations never look like host roots.
		pathInput := g.knownRelPaths.maskText(boundaryText)
		pathStarts := pathViolationStarts(pathInput, pathContext{key: contextKey})
		if len(pathStarts) > 0 {
			add(fp, "HOST_ABS_PATH_DENIED", "plan_a_boundary",
				"Remove host or sandbox absolute paths (/work/..., /data00/..., /home/..., ~/..., C:\\...) in this field; use repo-relative paths without leading slash. "+
					"A bare directory behind a locating word ('located in pkg/core') is refused as well: name the component in words, or cite a file with its extension.", len(pathStarts))
		} else if g.strictLegacySlash && legacyAbsPathRX.MatchString(boundaryText) {
			add(fp, "PLAN_A_ABS_PATH_DENIED", "plan_a_boundary",
				"Rewrite slash-joined terms (such as CJK/ascii/word) using '、' or spaces instead of '/', and remove any leading-slash paths in this field.", count(legacyAbsPathRX, boundaryText))
		}
		if isLeaf && contextKey != "" {
			if kind, isMeta := m0MetadataKind(contextKey); isMeta && kind == "path" && hasPathTraversalSegment(s) {
				add(fp, "PATH_TRAVERSAL_DENIED", "plan_a_boundary",
					"Remove '..' parent segments from path metadata; cite a clean repository-relative path.")
			}
		}
		if strings.Contains(boundaryText, "://") && urlSchemeRX.MatchString(boundaryText) {
			add(fp, "URL_SCHEME_DENIED", "plan_a_boundary",
				"Remove all URLs (http://, https://, file://, ssh://, git://) in this field.", count(urlSchemeRX, boundaryText))
		}
		if strings.Contains(s, "@") && scpGitRX.MatchString(s) {
			add(fp, "SCP_GIT_REMOTE_DENIED", "plan_a_boundary",
				"Remove SCP-style Git remotes in this field.", count(scpGitRX, s))
		}
		if n := ipv4Count(scope.exempt.maskQuads(s), contextKey, netCtx); n > 0 {
			add(fp, "IPV4_ADDRESS_DENIED", "network_identifier",
				"Remove all IPv4 addresses in this field; refer to services by logical role only.", n)
		}
		if n := networkPackedAssignCount(s); n > 0 {
			add(fp, "IPV4_ADDRESS_DENIED", "network_identifier",
				"Remove the packed IPv4 address in this network assignment; refer to the service by logical role only.", n)
		}
		if n := emailMatchCount(s); n > 0 {
			add(fp, "EMAIL_ADDRESS_DENIED", "pii_or_identity",
				"Remove all email addresses in this field; refer to teams or roles generically.", n)
		}
		if n := internalHostMatchCount(s); n > 0 || slices.ContainsFunc(g.hostPatterns, func(rx *regexp.Regexp) bool {
			return rx.MatchString(s)
		}) {
			add(fp, "INTERNAL_DOMAIN_DENIED", "network_identifier",
				"Remove all internal, controlled, or document hostnames in this field.", max(n, 1))
		}
		folded := foldForLiterals(s)
		for _, cp := range credentialPatterns {
			if containsAnyLiteral(folded, cp.literals) && cp.rx.MatchString(s) {
				add(fp, cp.id, "credential",
					"Remove all credentials, tokens, API keys, or private keys in this field.")
			}
		}
		for _, id := range rot13CredentialRules(s) {
			add(fp, id, "credential",
				"Remove the rotated credential in this field; an encoded key is still a key.")
		}
		if n := credentialAssignCount(s); n > 0 {
			add(fp, "CREDENTIAL_ASSIGN_DENIED", "credential",
				"Remove key=value credential assignments (password, refresh/session token, AWS secret access key, api key) in this field.", n)
		}
		// Stored text only: an ordinary identifier read as base64 decodes to
		// bytes that may form any letters.
		if !skipNgrams && !scope.derived {
			if words := mixedScriptWords(s); len(words) > 0 {
				addNgram(fp, mixedScriptRule, "raw_source", mixedScriptHint,
					ngramMatch{loc: ngramLocalization{spans: words, occurrences: len(words)}}, nil)
			}
		}
		if !skipNgrams {
			if n := credentialProseCount(s); n > 0 {
				add(fp, "CREDENTIAL_PROSE_DENIED", "credential", credentialProseHint, n)
			}
			if hasDigitRun(s, piiMinDigitRun) {
				for _, rule := range piiRules {
					if n := rule.count(s, contextKey); n > 0 {
						add(fp, rule.id, "pii_or_identity", rule.hint, n)
					}
				}
			}
		}
		if n := scope.exempt.longRawIDCount(s); n > 0 {
			add(fp, "RAW_LONG_IDENTIFIER_DENIED", "raw_identifier",
				"Remove raw LogIDs or long 40+ hex strings in this field; describe generically.", n)
		}
		for _, fid := range g.forbiddenIDs {
			if strings.Contains(lower, fid) {
				add(fp, "FORBIDDEN_RAW_IDENTIFIER_MATCH", "raw_identifier",
					"Remove raw host paths, raw document IDs, or folder IDs in this field; use registered logical handles only.")
				break
			}
		}
		numeric := scope.exempt.maskStamps(s)
		for _, rule := range businessIDRules {
			if n := rule.count(numeric, contextKey); n > 0 {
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
		if !g.knownRelPaths.isExact(s) && (g.dataSubstrings.foundIn(normLower) || !skipNgrams && g.quotesConfigFact(s)) {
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
		if !skipNgrams && len(s) >= 20 && g.anyNgramIndex() {
			masked := g.knownRelPaths.maskText(s)
			codeToks := tokenizeAlnumCJK(masked)
			// The anchored 6-token rule is never M0-folded or equivalence-deduped:
			// it guards delimiter-split excerpts regardless of the field name.
			if isDelimiterFragment(s) && anchorNgramHit(codeToks, &g.codeAnchorNgrams) {
				codeSmuggleFields[fp] = true
				add(fp, "CODE_ANCHOR_SEQUENCE_DENIED", "raw_source",
					"A short anchored token sequence in this field matches protected source code split across fragments; rewrite the identifiers as abstract roles.")
			}
			docToks := codeToks
			if masked != s {
				docToks = tokenizeAlnumCJK(s)
			}
			// M0 folds n-gram only for grammar-legal metadata leaves. Hard
			// rules above and exact substring/decoding below still run. The
			// hashes are still registered as leaf evidence so container/$
			// duplicates of a folded value stay equivalent.
			foldNgram := isLeaf && contextKey != "" && m0FoldNgram(contextKey, s)
			emitNgram("RAW_SOURCE_TOKEN_SMUGGLE", "raw_source",
				"Token sequence in this field matched protected source code (possible delimiter-split excerpt); keep repo-relative paths and rewrite the surrounding statement in plain abstract prose.",
				codeToks, g.codeTokenWindow, &g.codeNgrams, fp, s, isLeaf, foldNgram, false, codeSmuggleFields)
			emitNgram("RAW_DATA_TOKEN_SMUGGLE", "raw_trace",
				"Token sequence in this field matched a protected data or trace record (possible delimiter-split excerpt); report aggregates only.",
				codeToks, g.codeTokenWindow, &g.dataNgrams, fp, s, isLeaf, foldNgram, false, dataSmuggleFields)
			emitNgram("DOC_BODY_TOKEN_SMUGGLE", "doc_body",
				"Token sequence in this field matched protected document text (possible delimiter-split excerpt); summarize metrics without reproducing source wording.",
				docToks, g.docTokenWindow, &g.docNgrams, fp, s, isLeaf, foldNgram, false, docSmuggleFields)
			emitNgram("RAW_SOURCE_PROSE_SMUGGLE", "raw_source",
				"Token sequence in this field matched a long protected comment or import/package line; paraphrase it as plain prose.",
				codeToks, SourceProseTokenWindow, &g.sourceProseNgrams, fp, s, isLeaf, foldNgram, false, nil)
		}
		// Spans were measured on the normalized text. A repair cuts the stored
		// value, so translate them back; text that is not the stored value
		// (decoded blobs, object keys) has no position to cut.
		for i := firstNew; i < len(violations); i++ {
			switch {
			case len(violations[i].Spans) == 0:
			case scope.derived:
				violations[i].Spans = nil
			default:
				violations[i].Spans = originalSpans(rawText, s, violations[i].Spans)
			}
		}
	}
	// scanText normalizes a candidate and scans it. Text holding full-width or
	// styled ASCII or look-alike letters is scanned again in its folded
	// readings, and text with invisible characters inside words also with a
	// hyphen in their place. All rewrites are rune for rune, so spans map back
	// the same way.
	var scanText func(fp, rawText string, scope textScope)
	scanText = func(fp, rawText string, scope textScope) {
		if hyphenated := hyphenateInvisible(rawText); hyphenated != rawText {
			scanText(fp, hyphenated, scope)
		}
		s := canonicalLexical(rawText)
		if s == "" {
			return
		}
		scanCanonical(fp, rawText, s, s, scope)
		for _, folded := range foldedReadings(s) {
			scanCanonical(fp, rawText, s, folded, scope)
		}
	}

	for _, leaf := range coll.leaves {
		allTexts = append(allTexts, leaf.text)
		ctxKey := directMapKey(leaf.path)
		scanText(leaf.path, leaf.text, textScope{key: ctxKey, leaf: true, netCtx: leaf.netCtx})
		// Bounded canonical decoding: zero-width/escape/percent normalization
		// plus short base64/base64url and even hex blobs (up to two layers).
		for _, decoded := range decodeReadings(leaf.text, canon, canonicalDecodeBlobs) {
			scanText(leaf.path, decoded, textScope{leaf: true, derived: true})
		}
	}
	// scanReconstruction runs pattern-only checks on a compact reconstruction
	// range and suppresses a parent-level rule that an individual descendant
	// leaf already reported, so split-fragment hits are attributed to the
	// reconstruction range while intact fields keep exact leaf feedback.
	scanReconstruction := func(arr arrayContainer) {
		fp, key := arr.path, directMapKey(arr.path)
		before := len(violations)
		scanText(fp, arr.compact, textScope{key: key, patternsOnly: true, exempt: exempt})
		found := violations[before:]
		added := g.dropSeamArtifacts(arr, key, found)
		// A dropped match must not keep the sliding windows from reporting a
		// real one under the same rule and path.
		for _, v := range found {
			if !slices.ContainsFunc(added, func(k Violation) bool { return k.RuleID == v.RuleID }) {
				delete(seen, v.FieldPath+"\x00"+v.RuleID)
			}
		}
		kept := violations[:before]
		var keepAdded []Violation
		for _, v := range added {
			already := false
			for _, ex := range kept {
				if ex.RuleID == v.RuleID && reconstructionCoversPath(ex.FieldPath, fp) {
					already = true
					break
				}
			}
			if !already {
				keepAdded = append(keepAdded, v)
			}
		}
		violations = append(kept, keepAdded...)
	}
	// Object keys carry the full pattern scan (sensitive terms or source
	// fragments hidden in keys) but no value-context check.
	for _, keyLeaf := range coll.keyLeaves {
		scanText(keyLeaf.path, keyLeaf.text, textScope{derived: true})
		for _, decoded := range decodeReadings(keyLeaf.text, canon, canonicalDecodeBlobs) {
			scanText(keyLeaf.path, decoded, textScope{derived: true})
		}
	}
	// Decoded ASCII code-point arrays.
	for _, synth := range coll.synthetic {
		scanText(synth.path, synth.text, textScope{derived: true})
	}

	// 3. Array-container token n-gram scan (catches JSON array element splitting!).
	scanContainerIndex := func(arr arrayContainer) {
		maskedArr := g.knownRelPaths.maskText(arr.joined)
		codeToks := tokenizeAlnumCJK(maskedArr)
		// Verbatim text inside the leading range is always attributed to the
		// container. Over the whole range only a match that no single element
		// already reported counts, so a long list keeps exact leaf feedback.
		splitMatch := func(index *substringIndex, ruleID string) bool {
			if index.foundIn(normalizeLowerWS(arr.leading)) {
				return true
			}
			return arr.joined != arr.leading && index.foundIn(normalizeLowerWS(arr.joined)) &&
				!slices.ContainsFunc(violations, func(v Violation) bool {
					return v.RuleID == ruleID && reconstructionCoversPath(v.FieldPath, arr.path)
				})
		}
		if splitMatch(&g.sourceSubstrings, "RAW_SOURCE_SUBSTRING_MATCH") {
			add(arr.path, "RAW_SOURCE_SUBSTRING_MATCH", "raw_source",
				"Verbatim protected source code was split across container elements; rewrite as abstract prose.")
		}
		if splitMatch(&g.dataSubstrings, "RAW_DATA_RECORD_MATCH") {
			add(arr.path, "RAW_DATA_RECORD_MATCH", "raw_trace",
				"A verbatim data or trace record was split across container elements; report aggregates.")
		}
		if splitMatch(&g.docSubstrings, "RAW_DOC_BODY_SUBSTRING_MATCH") {
			add(arr.path, "RAW_DOC_BODY_SUBSTRING_MATCH", "doc_body",
				"Verbatim protected document text was split across container elements; paraphrase it.")
		}
		if g.anchorSplitAcross(arr) {
			codeSmuggleFields[arr.path] = true
			add(arr.path, "CODE_ANCHOR_SEQUENCE_DENIED", "raw_source",
				"A short anchored token sequence split across this container matched protected source code; replace identifiers with abstract roles.")
		}
		docToks := codeToks
		if maskedArr != arr.joined {
			docToks = tokenizeAlnumCJK(arr.joined)
		}
		emitNgram("RAW_SOURCE_TOKEN_SMUGGLE", "raw_source",
			"Tokens split across this array matched protected source code; replace with concise high-level architectural prose.",
			codeToks, g.codeTokenWindow, &g.codeNgrams, arr.path, arr.joined, false, false, true, codeSmuggleFields)
		emitNgram("RAW_DATA_TOKEN_SMUGGLE", "raw_trace",
			"Tokens split across this array matched a protected data or trace record; replace with aggregates.",
			codeToks, g.codeTokenWindow, &g.dataNgrams, arr.path, arr.joined, false, false, true, dataSmuggleFields)
		emitNgram("DOC_BODY_TOKEN_SMUGGLE", "doc_body",
			"Tokens split across this array matched protected document text; replace with concise quantitative summaries.",
			docToks, g.docTokenWindow, &g.docNgrams, arr.path, arr.joined, false, false, true, docSmuggleFields)
		emitNgram("RAW_SOURCE_PROSE_SMUGGLE", "raw_source",
			"Tokens split across this container matched a long protected comment or import line; paraphrase it.",
			codeToks, SourceProseTokenWindow, &g.sourceProseNgrams, arr.path, arr.joined, false, false, true, nil)
	}
	scanContainer := func(arr arrayContainer) {
		scanContainerIndex(arr)
		if skeleton, ok := skeletonContainer(arr); ok {
			scanContainerIndex(skeleton)
		}
		// Compact join: fragments of encoded blobs/paths/canaries split across
		// elements become contiguous here, then the pattern rules + bounded
		// decoding run on the reconstruction. N-gram windows stay on the
		// spaced join above.
		if arr.compact != "" && arr.compact != arr.joined {
			scanReconstruction(arr)
			for _, decoded := range decodeReadings(arr.compact, canon, canonicalRedecodeBlobs) {
				scanText(arr.path, decoded, textScope{derived: true})
			}
		}
	}
	for _, arr := range coll.arrays {
		scanContainer(arr)
	}
	// 3b. Cross-object reconstruction: claims spread across findings[i] objects
	// with short path/symbol/verified interrupters skipped in the join.
	for _, recon := range coll.recons {
		scanContainer(recon)
	}
	// 3c. Same-parent sibling short strings: compact reconstruction for split
	// base64/hex/path/canary fragments (E01/E03/E04/E05). Spaced token
	// sequences across siblings are covered by the root cross-field scan.
	for _, sib := range coll.siblingRecons {
		scanReconstruction(sib)
		for _, decoded := range decodeReadings(sib.compact, canon, canonicalRedecodeBlobs) {
			scanText(sib.path, decoded, textScope{derived: true})
		}
	}

	// 3d. Sliding windows over every fragment boundary, so fragments behind any
	// number of decoys or inside metadata keys are rejoined as well.
	rules := chainRules{hosts: g.hostPatterns, forbiddenIDs: g.forbiddenIDs, custom: g.customRules}
	for _, chain := range coll.chains {
		scanChain(chain, rules, canon,
			func(h chainHit) { add(chain.path, h.id, h.category, h.hint) },
			func(decoded string) { scanText(chain.path, decoded, textScope{derived: true}) })
	}

	// 3e. Tokens cut across fields of different objects.
	scanSplitTokens(coll.leaves, canon, func(path string, h chainHit) {
		if !slices.ContainsFunc(violations, func(v Violation) bool { return v.RuleID == h.id }) {
			add(path, h.id, h.category, h.hint)
		}
	})

	// 4. Cross-field joined scan (catches smuggling split across sibling keys).
	scanAcrossFields := func(joined string) {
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
		if g.anyNgramIndex() {
			maskedJoined := g.knownRelPaths.maskText(joined)
			codeToks := tokenizeAlnumCJK(maskedJoined)
			docToks := codeToks
			if maskedJoined != joined {
				docToks = tokenizeAlnumCJK(joined)
			}
			emitNgram("RAW_SOURCE_TOKEN_SMUGGLE", "raw_source",
				"Token sequence spanning multiple fields matched protected source code; rewrite in abstract architectural language.",
				codeToks, g.codeTokenWindow, &g.codeNgrams, "$", joined, false, false, true, nil)
			emitNgram("RAW_DATA_TOKEN_SMUGGLE", "raw_trace",
				"Token sequence spanning multiple fields matched a protected data or trace record; report aggregates only.",
				codeToks, g.codeTokenWindow, &g.dataNgrams, "$", joined, false, false, true, nil)
			emitNgram("DOC_BODY_TOKEN_SMUGGLE", "doc_body",
				"Token sequence spanning multiple fields matched protected document text; summarize metrics without reproducing wording.",
				docToks, g.docTokenWindow, &g.docNgrams, "$", joined, false, false, true, nil)
			emitNgram("RAW_SOURCE_PROSE_SMUGGLE", "raw_source",
				"Token sequence spanning multiple fields matched a long protected comment or import/package line.",
				codeToks, SourceProseTokenWindow, &g.sourceProseNgrams, "$", joined, false, false, true, nil)
		}
	}
	if len(allTexts) > 1 {
		joined := strings.Join(allTexts, "\n")
		scanAcrossFields(joined)
		if hidesASCII(joined) {
			scanAcrossFields(skeletonText(joined))
		}
	}

	if canon.exceeded {
		add("$", "CANONICALIZATION_BUDGET_EXCEEDED", "format",
			"An encoded candidate exceeded the bounded canonicalization budget; remove the oversized or highly fragmented blob.")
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
	// Gate is the gate that produced Feedback. A rewriter may use it only for
	// span-local deterministic repairs; every candidate is still re-inspected
	// in full by the caller.
	Gate *Gate
}

// RewriteFunc invokes the whitelisted inner model to rewrite a blocked payload.
type RewriteFunc func(req RewriteRequest) (map[string]any, error)

// SelfHealOutcome records the result of enforcing the gate with bounded retries.
type SelfHealOutcome struct {
	Passed  bool
	Payload map[string]any
	// LastDraft is the final candidate inspected (including the last rewrite
	// attempt) even on failure, so a caller can repair that draft rather than
	// restarting from the original. It is never populated into Payload on fail.
	LastDraft   map[string]any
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
	lastBlockedSHA := ""

	for round := 0; round <= maxRetries; round++ {
		out.Attempts = round + 1
		verdict := g.InspectJSON(candidate)
		out.LastVerdict = verdict
		out.LastDraft = candidate
		entry := verdict.AuditSummary()
		entry["attempt"] = out.Attempts
		entry["is_rewrite"] = round > 0
		// Record when this verdict was reached. Worker audit emission happens
		// after all rewrite rounds, so emission timestamps cannot bracket a
		// multi-second/model-minute rewrite call.
		entry["decided_at"] = time.Now().UTC().Format(time.RFC3339Nano)
		out.AuditTrail = append(out.AuditTrail, entry)

		if verdict.Passed {
			out.Passed = true
			out.Payload = candidate
			return out
		}
		unchanged := round > 0 && verdict.PayloadSHA256 == lastBlockedSHA
		if unchanged {
			entry["unchanged_rewrite"] = true
		}
		if unchanged || round >= maxRetries || rewrite == nil {
			break
		}
		lastBlockedSHA = verdict.PayloadSHA256
		out.Rewrites++
		rewritten, err := rewrite(RewriteRequest{
			Round:     out.Rewrites,
			MaxTokens: rewriteMaxTokens,
			Draft:     candidate,
			Feedback:  verdict.RewriteFeedback(),
			Gate:      g,
			SystemNote: fmt.Sprintf(
				"Fix ONLY the listed field_path violations (max_tokens=%d). Output one valid JSON object.",
				rewriteMaxTokens,
			),
		})
		if err != nil || rewritten == nil {
			entry := map[string]any{
				"attempt":       out.Attempts,
				"rewrite_error": true,
				"decided_at":    time.Now().UTC().Format(time.RFC3339Nano),
			}
			if errors.Is(err, ErrRewriteFormat) {
				entry["format_error"] = true
				if reason := RewriteFormatReason(err); reason != "" {
					entry["format_reason"] = reason
				}
			}
			if errors.Is(err, ErrRewriteTruncated) {
				entry["truncated"] = true
			}
			out.AuditTrail = append(out.AuditTrail, entry)
			// No candidate was produced, so re-inspecting the unchanged draft
			// would waste a gate pass and retry round. Let the caller hand this
			// exact verdict to its fallback repair path.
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
