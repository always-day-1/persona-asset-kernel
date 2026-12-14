package receipt

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// SchemaVersion is the only receipt schema accepted by the control plane.
// v2 adds structured issues with derived severity counts, a strict gate_summary
// grammar, an optional public title alias, and reference-only artifact URLs.
const SchemaVersion = "ControlPlaneReceipt.v2"

const (
	StatusOK                  = "OK"
	StatusGateFailed          = "GATE_FAILED"
	StatusOutOfBoundsReverted = "OUT_OF_BOUNDS_REVERTED"
	StatusBudgetExceeded      = "BUDGET_EXCEEDED"
	StatusPolicyDenied        = "POLICY_DENIED"
	StatusError               = "ERROR"
)

const (
	NextActionNone               = "NONE"
	NextActionReviewDraftPR      = "REVIEW_DRAFT_PR"
	NextActionFixGate            = "FIX_GATE"
	NextActionEscalateInnerBrain = "ESCALATE_INNER_BRAIN"
	NextActionConfirmPolicy      = "CONFIRM_POLICY"
)

const (
	CodeControlPlaneLeakBlocked = "CONTROL_PLANE_LEAK_BLOCKED"
	CodeOutOfBoundsReverted     = "OUT_OF_BOUNDS_REVERTED"
	CodeGateFailed              = "GATE_FAILED"
	CodeBudgetExceeded          = "BUDGET_EXCEEDED"
	CodeIssueConflict           = "ISSUE_SEVERITY_CONFLICT"
)

const (
	SeverityP0 = "P0"
	SeverityP1 = "P1"
	SeverityP2 = "P2"
	SeverityP3 = "P3"
)

const (
	MaxTaskIDChars      = 96
	MaxGateSummaryChars = 128
	MaxTitleAliasChars  = 64
	MaxErrorCodes       = 16
	MaxIssues           = 64
	MaxArtifactURLs     = 16
	MaxArtifactURLLen   = 256
	MaxAssertionRows    = 32
)

type Metrics struct {
	DurationMs     int64 `json:"duration_ms"`
	Turns          int   `json:"turns"`
	DiffFilesCount int   `json:"diff_files_count"`
}

// Audit levels and artifact binding states of AuditStatus.
const (
	AuditLevelPacket = "packet"
	AuditLevelBundle = "bundle"

	BindingBound    = "bound"    // artifact_sha256 bound to >=1 successful trace line
	BindingDisabled = "disabled" // tracing is off; nothing to bind
	BindingFailed   = "failed"   // binding was required and failed; never OK
	BindingNone     = "none"     // no accepted artifact (packet not OK)
)

// AuditStatus separates attempt, packet and bundle audit state so a failed
// bundle is never confused with the bound digests of its completed packets.
// It holds enums and counts only.
type AuditStatus struct {
	Level           string `json:"level"`
	Attempts        int    `json:"attempts"`
	AttemptsOK      int    `json:"attempts_ok"`
	AttemptsError   int    `json:"attempts_error"`
	PacketStatus    string `json:"packet_status,omitempty"`
	ArtifactBinding string `json:"artifact_binding"`
	BundleStatus    string `json:"bundle_status,omitempty"`
	PacketsOK       int    `json:"packets_ok"`
	PacketsNotOK    int    `json:"packets_not_ok"`
	PacketsMissing  int    `json:"packets_missing"`
	PacketsBound    int    `json:"packets_bound"`
}

// Issue is a structured finding. Only the identifier and severity enum cross
// the control-plane boundary; titles and bodies stay in-domain.
type Issue struct {
	IssueID  string `json:"issue_id"`
	Severity string `json:"severity"`
	// Optional structural location: a repository-relative path, a line and a
	// machine rule code. No finding text crosses.
	Path              string   `json:"path,omitempty"`
	Line              int      `json:"line,omitempty"`
	RuleCode          string   `json:"rule_code,omitempty"`
	ImpactClass       string   `json:"impact_class,omitempty"`
	RuleFamily        string   `json:"rule_family,omitempty"`
	AffectedSymbols   []string `json:"affected_symbols,omitempty"`
	CrossFileRefCount int      `json:"cross_file_ref_count,omitempty"`
}

const (
	ReviewImpacts  = "DATA_LOSS|SECURITY_BREACH|WRONG_RESULT|UNAVAILABLE|PERFORMANCE|MAINTAINABILITY|UNKNOWN"
	ReviewFamilies = "AUTHORIZATION|VALIDATION|STATE_TRANSITION|CONCURRENCY|ERROR_HANDLING|COMPATIBILITY|RESOURCE_LIFETIME|INVARIANT|TEST_COVERAGE|OTHER"
	ReviewSymbols  = "FUNCTION|METHOD|TYPE|CONSTANT|VARIABLE|MODULE|STATE|TEST"
)

func validSemantics(issue Issue) bool {
	if issue.ImpactClass != "" && !slices.Contains(strings.Split(ReviewImpacts, "|"), issue.ImpactClass) ||
		issue.RuleFamily != "" && !slices.Contains(strings.Split(ReviewFamilies, "|"), issue.RuleFamily) ||
		issue.CrossFileRefCount < 0 || issue.CrossFileRefCount > 31 {
		return false
	}
	kinds := strings.Split(ReviewSymbols, "|")
	for index, kind := range issue.AffectedSymbols {
		if !slices.Contains(kinds, kind) || slices.Contains(issue.AffectedSymbols[:index], kind) {
			return false
		}
	}
	return true
}

// SeverityCounts is always derived from deduplicated Issues by the kernel.
type SeverityCounts struct {
	P0 int `json:"p0"`
	P1 int `json:"p1"`
	P2 int `json:"p2"`
	P3 int `json:"p3"`
}

// Assertion kinds that may appear in an assertion matrix row.
var AssertionKinds = []string{
	"unit_changed", "unit_untouched", "scope_within", "nonempty_change", "pattern_absent",
	"literals_present", "min_length_ratio", "gate_pass", "symbol_changed", "revision_advanced",
}

// AssertionRow is the kernel's verdict on one pre-registered assertion. It
// carries the identifier, kind enum, verdict, a SHA-256 over the in-domain
// evidence and an optional machine diagnostic in gate_summary grammar.
type AssertionRow struct {
	AssertionID   string `json:"assertion_id"`
	Kind          string `json:"kind"`
	Required      bool   `json:"required"`
	Passed        bool   `json:"passed"`
	WitnessDigest string `json:"witness_digest"`
	Diagnostic    string `json:"diagnostic,omitempty"`
}

// ControlPlaneReceipt is the strict schema returned to the L1 control plane.
type ControlPlaneReceipt struct {
	SchemaVersion    string          `json:"schema_version"`
	TaskID           string          `json:"task_id"`
	Domain           string          `json:"domain"`
	Status           string          `json:"status"`
	TitleAlias       string          `json:"title_alias,omitempty"`
	GateSummary      string          `json:"gate_summary"`
	ErrorCodes       []string        `json:"error_codes"`
	Issues           []Issue         `json:"issues"`
	Facts            []ReviewFact    `json:"facts,omitempty"`
	SeverityCounts   SeverityCounts  `json:"severity_counts"`
	Metrics          Metrics         `json:"metrics"`
	ArtifactURLs     []string        `json:"artifact_urls"`
	NextActionType   string          `json:"next_action_type"`
	Audit            *AuditStatus    `json:"audit,omitempty"`
	CheckpointSHA256 string          `json:"checkpoint_sha256,omitempty"`
	Diagnostic       *GateDiagnostic `json:"diagnostic,omitempty"`
	PlanID           string          `json:"plan_id,omitempty"`
	AssertionsSHA256 string          `json:"assertions_sha256,omitempty"`
	AssertionMatrix  []AssertionRow  `json:"assertion_matrix,omitempty"`
	Revision         string          `json:"revision,omitempty"`
}

func Checkpoint(domain string, request, baseline any, artifact string) string {
	encoded, err := json.Marshal([]any{"packet.v1", domain, request, baseline, artifact})
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(encoded))
}

// Policy carries deployment-specific limits that are not part of the schema.
type Policy struct {
	// AllowedArtifactHosts restricts artifact URL hosts when non-empty.
	AllowedArtifactHosts []string
}

var (
	validDomains = map[string]bool{
		"doc":    true,
		"repo":   true,
		"review": true,
	}
	validStatuses = map[string]bool{
		StatusOK:                  true,
		StatusGateFailed:          true,
		StatusOutOfBoundsReverted: true,
		StatusBudgetExceeded:      true,
		StatusPolicyDenied:        true,
		StatusError:               true,
	}
	validNextActions = map[string]bool{
		NextActionNone:               true,
		NextActionReviewDraftPR:      true,
		NextActionFixGate:            true,
		NextActionEscalateInnerBrain: true,
		NextActionConfirmPolicy:      true,
	}
	validSeverity = map[string]bool{SeverityP0: true, SeverityP1: true, SeverityP2: true, SeverityP3: true}
	digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

	taskIDPattern    = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,96}$`)
	planIDPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	assertionIDRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)
	errorCodePattern = regexp.MustCompile(`^[A-Z][A-Z0-9_:-]{1,63}$`)
	issueIDPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,47}$`)
	// gate_summary is a machine token with an optional compact argument list,
	// e.g. PASS(2/2), REVERTED(oob=1), FAIL(turns=3/3).
	gateSummaryPattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,47}(\([A-Za-z0-9_=/,.:+-]{0,72}\))?$`)
	// Severity counts must come from issues, never from summaries.
	severityTokenPattern = regexp.MustCompile(`(?i)(^|[^A-Za-z0-9])P[0-3]\s*[=:]`)
	titleAliasPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _.:#()/-]{0,63}$`)
	revisionPattern      = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	urlPathPattern       = regexp.MustCompile(`^[A-Za-z0-9._~/-]*$`)

	// Forbidden leakage patterns: code snippets, diff hunks, doc body prose, credentials.
	leakPatterns = []*regexp.Regexp{
		regexp.MustCompile("```"),
		regexp.MustCompile(`(?m)^(diff --git|\+\+\+ [ab]/|--- [ab]/|@@ -[0-9,]+ \+[0-9,]+ @@)`),
		regexp.MustCompile(`(?i)\b(func\s+[a-z0-9_]+\s*\(|package\s+[a-z0-9_]+|import\s*\(|class\s+[a-z0-9_]+|def\s+[a-z0-9_]+\s*\(|SELECT\s+.+\s+FROM\s+|PRIVATE\s+KEY|Bearer\s+[A-Za-z0-9._-]+|sk-[A-Za-z0-9_-]{8,}|eyJ[A-Za-z0-9_-]{6,}\.)`),
		regexp.MustCompile(`[\r\n]`),
		regexp.MustCompile(`[{};]{2,}`),
	}
)

// ContainsLeak reports whether free text contains forbidden code snippets,
// diff hunks, multiline body text, or credential material.
func ContainsLeak(s string) bool {
	if strings.TrimSpace(s) == "" {
		return false
	}
	return len(s) > MaxGateSummaryChars || containsLeakPattern(s)
}

func containsLeakPattern(s string) bool {
	for _, re := range leakPatterns {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

// ValidGateSummary reports whether s satisfies the strict gate_summary grammar.
func ValidGateSummary(s string) bool {
	return len(s) <= MaxGateSummaryChars && gateSummaryPattern.MatchString(s) &&
		!severityTokenPattern.MatchString(s) && !ContainsLeak(s)
}

func DeriveIssues(in []Issue) ([]Issue, SeverityCounts, []string) {
	var violations []string
	byID := map[string]int{}
	out := []Issue{}
	for _, raw := range in {
		id := strings.TrimSpace(raw.IssueID)
		sev := strings.ToUpper(strings.TrimSpace(raw.Severity))
		if !issueIDPattern.MatchString(id) || ContainsLeak(id) {
			violations = append(violations, "issue_id_invalid")
			continue
		}
		if !validSeverity[sev] {
			violations = append(violations, "issue_severity_invalid")
			continue
		}
		if !validSemantics(raw) {
			violations = append(violations, "issue_semantics_invalid")
			continue
		}
		if idx, ok := byID[id]; ok {
			if out[idx].Severity != "" && out[idx].Severity != sev {
				out[idx].Severity = ""
				violations = append(violations, "issue_severity_conflict")
			}
			continue
		}
		if len(out) >= MaxIssues {
			violations = append(violations, "issues_truncated")
			break
		}
		issue := Issue{IssueID: id, Severity: sev, Path: raw.Path, Line: raw.Line, RuleCode: raw.RuleCode,
			ImpactClass: raw.ImpactClass, RuleFamily: raw.RuleFamily, AffectedSymbols: slices.Clone(raw.AffectedSymbols), CrossFileRefCount: raw.CrossFileRefCount}
		if issue.Path != "" && (len(issue.Path) > 512 || !diagPath.MatchString(issue.Path)) || issue.Line < 0 || issue.Line >= 10_000_000 ||
			issue.Line > 0 && issue.Path == "" || issue.RuleCode != "" && !diagRule.MatchString(issue.RuleCode) {
			violations = append(violations, "issue_location_invalid")
			issue.Path, issue.Line, issue.RuleCode = "", 0, ""
		}
		byID[id] = len(out)
		out = append(out, issue)
	}
	out = slices.DeleteFunc(out, func(issue Issue) bool { return issue.Severity == "" })
	var counts SeverityCounts
	for _, is := range out {
		switch is.Severity {
		case SeverityP0:
			counts.P0++
		case SeverityP1:
			counts.P1++
		case SeverityP2:
			counts.P2++
		case SeverityP3:
			counts.P3++
		}
	}
	return out, counts, violations
}

// RedactForControlPlane applies RedactWithPolicy with an empty policy.
func RedactForControlPlane(in ControlPlaneReceipt) (ControlPlaneReceipt, []string) {
	return RedactWithPolicy(in, Policy{})
}

// RedactWithPolicy deterministically validates and redacts a receipt before it
// crosses to the L1 control plane. Any violation is stripped, listed, tagged
// with CONTROL_PLANE_LEAK_BLOCKED, and prevents status OK.
func RedactWithPolicy(in ControlPlaneReceipt, policy Policy) (ControlPlaneReceipt, []string) {
	out := ControlPlaneReceipt{
		SchemaVersion:  SchemaVersion,
		TaskID:         strings.TrimSpace(in.TaskID),
		Domain:         strings.TrimSpace(in.Domain),
		Status:         strings.TrimSpace(in.Status),
		TitleAlias:     strings.TrimSpace(in.TitleAlias),
		GateSummary:    strings.TrimSpace(in.GateSummary),
		ErrorCodes:     []string{},
		Metrics:        in.Metrics,
		ArtifactURLs:   []string{},
		NextActionType: strings.TrimSpace(in.NextActionType),
		Revision:       strings.TrimSpace(in.Revision),
	}
	var violations []string

	if in.CheckpointSHA256 != "" {
		if digestPattern.MatchString(in.CheckpointSHA256) && in.Audit != nil && in.Audit.Level == AuditLevelPacket {
			out.CheckpointSHA256 = in.CheckpointSHA256
		} else {
			violations = append(violations, "invalid_checkpoint")
		}
	}
	if ValidDiagnostic(in.Diagnostic) {
		if in.Diagnostic != nil {
			d := *in.Diagnostic
			out.Diagnostic = &d
		}
	} else {
		violations = append(violations, "diagnostic_invalid")
	}
	violations = append(violations, redactAssertions(in, &out)...)
	if out.Metrics.DurationMs < 0 {
		out.Metrics.DurationMs = 0
	}
	if out.Metrics.Turns < 0 {
		out.Metrics.Turns = 0
	}
	if out.Metrics.DiffFilesCount < 0 {
		out.Metrics.DiffFilesCount = 0
	}

	if !taskIDPattern.MatchString(out.TaskID) || ContainsLeak(out.TaskID) {
		violations = append(violations, "invalid_or_leaky_task_id")
		out.TaskID = "redacted-task"
	}
	if !validDomains[out.Domain] {
		violations = append(violations, "invalid_domain")
		out.Domain = "repo"
	}
	if !validStatuses[out.Status] {
		violations = append(violations, "invalid_status")
		out.Status = StatusError
	}
	if !validNextActions[out.NextActionType] {
		violations = append(violations, "invalid_next_action_type")
		out.NextActionType = NextActionEscalateInnerBrain
	}

	if out.TitleAlias != "" && (!titleAliasPattern.MatchString(out.TitleAlias) || ContainsLeak(out.TitleAlias)) {
		violations = append(violations, "title_alias_blocked")
		out.TitleAlias = ""
	}
	if out.Revision != "" && (!revisionPattern.MatchString(out.Revision) || ContainsLeak(out.Revision)) {
		violations = append(violations, "revision_blocked")
		out.Revision = ""
	}

	switch {
	case out.GateSummary == "":
		out.GateSummary = "NONE"
	case severityTokenPattern.MatchString(out.GateSummary):
		violations = append(violations, "gate_summary_severity_forbidden")
		out.GateSummary = "REDACTED_BY_CONTROL_PLANE_GATE"
	case !ValidGateSummary(out.GateSummary):
		violations = append(violations, "gate_summary_leak_blocked")
		out.GateSummary = "REDACTED_BY_CONTROL_PLANE_GATE"
	}

	if in.Audit != nil {
		a, ok := normalizeAuditStatus(*in.Audit)
		// A failed artifact binding can never accompany an OK result.
		if !ok || (a.ArtifactBinding == BindingFailed && out.Status == StatusOK) {
			violations = append(violations, "audit_status_invalid")
		}
		out.Audit = &a
	}

	issues, counts, issueViolations := DeriveIssues(in.Issues)
	violations = append(violations, issueViolations...)
	if in.SeverityCounts != (SeverityCounts{}) && in.SeverityCounts != counts {
		violations = append(violations, "severity_counts_not_derived")
	}
	out.Issues = issues
	out.SeverityCounts = counts
	if len(in.Facts) > 0 {
		if in.Domain != "review" || (in.Status != StatusOK && in.Status != StatusGateFailed) ||
			len(in.Facts) > MaxReviewFacts || slices.ContainsFunc(in.Facts, func(item ReviewFact) bool { return !item.Valid() }) {
			violations = append(violations, "review_facts_invalid")
		} else {
			out.Facts = slices.Clone(in.Facts)
		}
	}

	seenCode := map[string]bool{}
	if slices.Contains(issueViolations, "issue_severity_conflict") {
		out.ErrorCodes = append(out.ErrorCodes, CodeIssueConflict)
		seenCode[CodeIssueConflict] = true
		out.Status = StatusGateFailed
		out.GateSummary = CodeIssueConflict
		out.NextActionType = NextActionEscalateInnerBrain
	}
	for _, code := range in.ErrorCodes {
		c := strings.TrimSpace(code)
		if c == "" {
			continue
		}
		// One slot stays reserved for CONTROL_PLANE_LEAK_BLOCKED.
		if len(out.ErrorCodes) >= MaxErrorCodes-1 {
			violations = append(violations, "error_codes_truncated")
			break
		}
		if !errorCodePattern.MatchString(c) || ContainsLeak(c) {
			violations = append(violations, "error_code_leak_blocked")
			continue
		}
		if !seenCode[c] {
			seenCode[c] = true
			out.ErrorCodes = append(out.ErrorCodes, c)
		}
	}

	for _, rawURL := range in.ArtifactURLs {
		uStr := strings.TrimSpace(rawURL)
		if uStr == "" {
			continue
		}
		if len(out.ArtifactURLs) >= MaxArtifactURLs {
			violations = append(violations, "artifact_urls_truncated")
			break
		}
		if !IsSafeArtifactURL(uStr, policy) {
			violations = append(violations, "artifact_url_blocked")
			continue
		}
		out.ArtifactURLs = append(out.ArtifactURLs, uStr)
	}

	if len(violations) > 0 {
		out.Facts = nil
		if !seenCode[CodeControlPlaneLeakBlocked] && slices.ContainsFunc(violations, func(reason string) bool { return reason != "issue_severity_conflict" }) {
			out.ErrorCodes = append(out.ErrorCodes, CodeControlPlaneLeakBlocked)
		}
		if out.Status == StatusOK {
			out.Status = StatusPolicyDenied
			out.NextActionType = NextActionEscalateInnerBrain
		}
	}
	// The audit block always mirrors the final status of its own level.
	if out.Audit != nil {
		switch out.Audit.Level {
		case AuditLevelPacket:
			out.Audit.PacketStatus = out.Status
			out.Audit.BundleStatus = ""
		case AuditLevelBundle:
			out.Audit.BundleStatus = out.Status
			out.Audit.PacketStatus = ""
		}
	}
	return out, violations
}

// redactAssertions copies the plan binding and assertion matrix. A matrix
// row that is malformed, a missing row for a bound plan, or a failed required
// row can never accompany OK.
func redactAssertions(in ControlPlaneReceipt, out *ControlPlaneReceipt) []string {
	var violations []string
	if in.PlanID != "" {
		if planIDPattern.MatchString(in.PlanID) {
			out.PlanID = in.PlanID
		} else {
			violations = append(violations, "plan_id_invalid")
		}
	}
	if in.AssertionsSHA256 != "" {
		if digestPattern.MatchString(in.AssertionsSHA256) && out.PlanID != "" {
			out.AssertionsSHA256 = in.AssertionsSHA256
		} else {
			violations = append(violations, "assertions_sha256_invalid")
		}
	}
	if len(in.AssertionMatrix) > MaxAssertionRows {
		violations = append(violations, "assertion_matrix_truncated")
	}
	seen := map[string]bool{}
	failedRequired := false
	for i, row := range in.AssertionMatrix {
		if i >= MaxAssertionRows {
			break
		}
		if !assertionIDRe.MatchString(row.AssertionID) || seen[row.AssertionID] || !slices.Contains(AssertionKinds, row.Kind) ||
			!digestPattern.MatchString(row.WitnessDigest) || row.Diagnostic != "" && !ValidGateSummary(row.Diagnostic) {
			violations = append(violations, "assertion_row_invalid")
			continue
		}
		seen[row.AssertionID] = true
		failedRequired = failedRequired || row.Required && !row.Passed
		out.AssertionMatrix = append(out.AssertionMatrix, row)
	}
	if out.Status == StatusOK && failedRequired {
		violations = append(violations, "assertion_failed_reported_ok")
	}
	if out.Status == StatusOK && out.AssertionsSHA256 != "" && len(out.AssertionMatrix) == 0 {
		violations = append(violations, "assertion_matrix_missing")
	}
	return violations
}

var validBindings = map[string]bool{BindingBound: true, BindingDisabled: true, BindingFailed: true, BindingNone: true}

func normalizeAuditStatus(a AuditStatus) (AuditStatus, bool) {
	ok := true
	if a.Level != AuditLevelPacket && a.Level != AuditLevelBundle {
		ok = false
		a.Level = AuditLevelPacket
	}
	if !validBindings[a.ArtifactBinding] {
		ok = false
		a.ArtifactBinding = BindingNone
	}
	if a.PacketStatus != "" && !validStatuses[a.PacketStatus] {
		ok = false
	}
	if a.BundleStatus != "" && !validStatuses[a.BundleStatus] {
		ok = false
	}
	for _, n := range []*int{&a.Attempts, &a.AttemptsOK, &a.AttemptsError, &a.PacketsOK, &a.PacketsNotOK, &a.PacketsMissing, &a.PacketsBound} {
		if *n < 0 {
			ok = false
			*n = 0
		}
	}
	if a.AttemptsOK+a.AttemptsError != a.Attempts {
		ok = false
	}
	return a, ok
}

// ValidateControlPlaneJSON enforces strict schema compliance (no duplicate or
// extra fields such as body/diff/content/stdout) and verifies zero violations.
func ValidateControlPlaneJSON(raw []byte) error {
	return ValidateControlPlaneJSONWithPolicy(raw, Policy{})
}

func ValidateControlPlaneJSONWithPolicy(raw []byte, policy Policy) error {
	if err := rejectDuplicateKeys(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var r ControlPlaneReceipt
	if err := dec.Decode(&r); err != nil {
		return fmt.Errorf("strict control-plane receipt decode failed: %w", err)
	}
	if r.SchemaVersion != SchemaVersion {
		return fmt.Errorf("unexpected schema_version %q", r.SchemaVersion)
	}
	clean, violations := RedactWithPolicy(r, policy)
	if len(violations) > 0 {
		return errors.New("control-plane receipt violations: " + strings.Join(violations, ","))
	}
	if clean.SeverityCounts != r.SeverityCounts {
		return errors.New("control-plane receipt violations: severity_counts_not_derived")
	}
	if len(clean.Issues) != len(r.Issues) {
		return errors.New("control-plane receipt violations: issues_not_deduplicated")
	}
	if r.Audit != nil && (clean.Audit == nil || *clean.Audit != *r.Audit) {
		return errors.New("control-plane receipt violations: audit_status_not_derived")
	}
	return nil
}

// ReviewReceiptRequest is the only accepted input for review receipts.
type ReviewReceiptRequest struct {
	TaskID       string   `json:"task_id"`
	TitleAlias   string   `json:"title_alias,omitempty"`
	Issues       []Issue  `json:"issues"`
	ArtifactURLs []string `json:"artifact_urls,omitempty"`
}

// BuildReviewReceipt derives a review receipt from structured issues only.
func BuildReviewReceipt(req ReviewReceiptRequest, policy Policy) ControlPlaneReceipt {
	issues, counts, _ := DeriveIssues(req.Issues)
	next := NextActionNone
	if counts.P0+counts.P1 > 0 {
		next = NextActionFixGate
	}
	out, _ := RedactWithPolicy(ControlPlaneReceipt{
		TaskID:         req.TaskID,
		Domain:         "review",
		Status:         StatusOK,
		TitleAlias:     req.TitleAlias,
		GateSummary:    fmt.Sprintf("REVIEW_DONE(issues=%d)", len(issues)),
		Issues:         req.Issues,
		ArtifactURLs:   req.ArtifactURLs,
		NextActionType: next,
	}, policy)
	return out
}

// NormalizeArtifactURL reduces a kernel-generated link to a reference: it
// drops userinfo, query and fragment. Links supplied by callers are not
// normalized; they must already pass IsSafeArtifactURL.
func NormalizeArtifactURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	return u.String()
}

// IsSafeArtifactURL accepts only https references without userinfo, query,
// fragment, percent-escapes or free-text path characters.
func IsSafeArtifactURL(raw string, policy Policy) bool {
	if len(raw) > MaxArtifactURLLen || strings.ContainsAny(raw, " \t\r\n?#@%\\") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if u.Scheme != "https" || u.Host == "" || u.User != nil || u.Opaque != "" {
		return false
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return false
	}
	if !urlPathPattern.MatchString(u.Path) {
		return false
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if len(seg) > 64 || seg == ".." {
			return false
		}
	}
	if len(policy.AllowedArtifactHosts) > 0 && !slices.Contains(policy.AllowedArtifactHosts, strings.ToLower(u.Hostname())) {
		return false
	}
	return true
}

func rejectDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var walk func() error
	walk = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return err
				}
				key, _ := keyTok.(string)
				if seen[key] {
					return fmt.Errorf("strict control-plane receipt decode failed: duplicate key %q", key)
				}
				seen[key] = true
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			return err
		case '[':
			for dec.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			return err
		}
		return nil
	}
	if err := walk(); err != nil {
		if errors.Is(err, io.EOF) {
			return errors.New("strict control-plane receipt decode failed: empty input")
		}
		return err
	}
	return nil
}
