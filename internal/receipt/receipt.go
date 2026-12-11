package receipt

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

const SchemaVersionV1 = "ControlPlaneReceipt.v1"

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
)

const (
	MaxTaskIDChars      = 96
	MaxGateSummaryChars = 160
	MaxErrorCodes       = 16
	MaxArtifactURLs     = 16
	MaxArtifactURLLen   = 256
)

type Metrics struct {
	DurationMs     int64 `json:"duration_ms"`
	Turns          int   `json:"turns"`
	DiffFilesCount int   `json:"diff_files_count"`
}

// ControlPlaneReceipt is the strict v1 schema returned to the L1 control plane.
type ControlPlaneReceipt struct {
	SchemaVersion  string   `json:"schema_version"`
	TaskID         string   `json:"task_id"`
	Domain         string   `json:"domain"`
	Status         string   `json:"status"`
	GateSummary    string   `json:"gate_summary"`
	ErrorCodes     []string `json:"error_codes"`
	Metrics        Metrics  `json:"metrics"`
	ArtifactURLs   []string `json:"artifact_urls"`
	NextActionType string   `json:"next_action_type"`
}

var (
	validDomains = map[string]bool{
		"doc":  true,
		"repo": true,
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
	taskIDPattern    = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,96}$`)
	errorCodePattern = regexp.MustCompile(`^[A-Z][A-Z0-9_:-]{1,63}$`)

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
	for _, re := range leakPatterns {
		if re.MatchString(s) {
			return true
		}
	}
	// Block prose-like long sentences or multi-sentence document excerpts.
	if len(s) > MaxGateSummaryChars {
		return true
	}
	return false
}

// RedactForControlPlane deterministically validates and redacts a ControlPlaneReceipt
// before crossing the boundary to the L1 control plane. Any leak violation is stripped, logged in violations,
// tagged with CONTROL_PLANE_LEAK_BLOCKED, and prevents status OK.
func RedactForControlPlane(in ControlPlaneReceipt) (ControlPlaneReceipt, []string) {
	out := ControlPlaneReceipt{
		SchemaVersion:  SchemaVersionV1,
		TaskID:         strings.TrimSpace(in.TaskID),
		Domain:         strings.TrimSpace(in.Domain),
		Status:         strings.TrimSpace(in.Status),
		GateSummary:    strings.TrimSpace(in.GateSummary),
		ErrorCodes:     []string{},
		Metrics:        in.Metrics,
		ArtifactURLs:   []string{},
		NextActionType: strings.TrimSpace(in.NextActionType),
	}
	var violations []string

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

	if out.GateSummary == "" {
		out.GateSummary = "NONE"
	} else if ContainsLeak(out.GateSummary) {
		violations = append(violations, "gate_summary_leak_blocked")
		out.GateSummary = "REDACTED_BY_CONTROL_PLANE_GATE"
	}

	seenCode := map[string]bool{}
	for _, code := range in.ErrorCodes {
		c := strings.TrimSpace(code)
		if c == "" {
			continue
		}
		if len(out.ErrorCodes) >= MaxErrorCodes {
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
		if !isSafeArtifactURL(uStr) {
			violations = append(violations, "artifact_url_blocked")
			continue
		}
		out.ArtifactURLs = append(out.ArtifactURLs, uStr)
	}

	if len(violations) > 0 {
		if !seenCode[CodeControlPlaneLeakBlocked] {
			out.ErrorCodes = append(out.ErrorCodes, CodeControlPlaneLeakBlocked)
		}
		if out.Status == StatusOK {
			out.Status = StatusPolicyDenied
			out.NextActionType = NextActionEscalateInnerBrain
		}
	}
	return out, violations
}

// ValidateControlPlaneJSON enforces strict schema compliance (no extra fields like
// body/diff/content/stdout) and verifies zero redaction violations.
func ValidateControlPlaneJSON(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var r ControlPlaneReceipt
	if err := dec.Decode(&r); err != nil {
		return fmt.Errorf("strict control-plane receipt decode failed: %w", err)
	}
	if r.SchemaVersion != SchemaVersionV1 {
		return fmt.Errorf("unexpected schema_version %q", r.SchemaVersion)
	}
	_, violations := RedactForControlPlane(r)
	if len(violations) > 0 {
		return errors.New("control-plane receipt violations: " + strings.Join(violations, ","))
	}
	return nil
}

func isSafeArtifactURL(raw string) bool {
	if len(raw) > MaxArtifactURLLen || strings.ContainsAny(raw, " \t\r\n") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return false
	}
	if u.Host == "" {
		return false
	}
	if u.User != nil {
		return false
	}
	// Reject raw text smuggled in query or fragment.
	if len(u.RawQuery) > 128 || len(u.Fragment) > 64 {
		return false
	}
	return true
}
