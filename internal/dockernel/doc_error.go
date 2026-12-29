package dockernel

import (
	"regexp"
	"sort"
	"strings"
)

// Stable lifecycle codes shared across sidecar and mcp. REQUEST_CANCELLED is
// the single cancellation code (queued and in-flight alike); DOC_COMMIT_TIMEOUT
// marks a commit/provider deadline rather than an external cancel;
// DEADLINE_EXCEEDED covers model/command deadlines outside doc commit.
const (
	CodeRequestCancelled = "REQUEST_CANCELLED"
	CodeDeadlineExceeded = "DEADLINE_EXCEEDED"
	CodeCommitTimeout    = "DOC_COMMIT_TIMEOUT"
	CodeMetaFailed       = "DOC_META_FAILED"
	CodePatchFailed      = "DOC_PATCH_FAILED"
)

// Structured doc commit codes. They are safe machine tokens that may cross to
// L1: no body text, paths or identifiers beyond registered section IDs.
const (
	// CodePartialCommit means at least one target section was acknowledged and
	// read back, but a later section failed deterministically.
	CodePartialCommit = "DOC_PARTIAL_COMMIT"
	// CodeBaseChanged is the optimistic-lock conflict code.
	CodeBaseChanged = "DOC_BASE_CHANGED"
	// CodeNoChangedSections means every supplied update equals the snapshot.
	CodeNoChangedSections = "DOC_NO_CHANGED_SECTIONS"
	// CodeWriteBusy means another local commit for the same document holds the
	// write slot and the caller did not queue.
	CodeWriteBusy = "DOC_WRITE_BUSY"
	// CodeWriteDisabled means the provider's policy explicitly disables writes
	// (deterministic zero-write, no reconciliation required when nothing landed).
	CodeWriteDisabled = "DOC_WRITE_DISABLED"
	// CodeOperationConflict means the provider saw the same opaque operation_id
	// with a different payload. Unless the provider also returns a verifiable
	// terminal state for the original operation, the kernel fails closed with
	// write_unknown=true and reconcile_required=true.
	CodeOperationConflict = "DOC_OPERATION_CONFLICT"
	// CodeBlockUnsupported means a section cannot be safely patched (e.g.
	// explicit can_patch: false or provider-rejected rich block).
	CodeBlockUnsupported = "DOC_BLOCK_UNSUPPORTED"
	// CodeProtectedSectionMissing means a section ID configured in
	// domains.doc_protected_sections is absent from the document outline
	// (fail-closed rather than silently dropping protection).
	CodeProtectedSectionMissing = "DOC_PROTECTED_SECTION_MISSING"
	// CodePatchTooLarge means a section update exceeds HardMaxDocPatchBytes.
	CodePatchTooLarge = "DOC_PATCH_TOO_LARGE"
)

// DocCommitError carries the structured details L1 needs to recover without a
// full list_assets round trip: the document's current revision and the
// sections whose content moved. Error() stays the bare head code so legacy
// content rendering and existing callers keep working.
type DocCommitError struct {
	Code             string   `json:"code"`
	CurrentRevision  string   `json:"current_revision,omitempty"`
	ConflictSections []string `json:"conflict_sections,omitempty"`
	ChangedSections  []string `json:"changed_sections,omitempty"`
	Revision         string   `json:"revision,omitempty"`
	OperationID      string   `json:"operation_id,omitempty"`
	Partial          bool     `json:"partial,omitempty"`
	Uncertain        bool     `json:"uncertain,omitempty"`
	Detail           string   `json:"detail,omitempty"`

	// Phase/Action/Reason classify where the commit failed and why. They are
	// stable tokens, never provider prose.
	Phase  string `json:"phase,omitempty"`
	Action string `json:"action,omitempty"`
	Reason string `json:"reason,omitempty"`
	// WriteStarted reports whether executeWrites emitted at least one Patch
	// (not whether the ctx was created).
	WriteStarted bool `json:"write_started,omitempty"`
	// Provider metadata is safe (codes/numbers/hashes); raw stderr never lives
	// here or crosses to L1.
	ProviderCode string `json:"provider_code,omitempty"`
	ExitCode     int    `json:"exit_code,omitempty"`
	StderrSHA256 string `json:"stderr_sha256,omitempty"`
	// NonRecoverable suppresses the default recoverable=true hint in L1 details
	// for deterministic policy/configuration refusals (e.g. DOC_WRITE_DISABLED).
	NonRecoverable bool `json:"-"`

	Cause error `json:"-"`
}

func (e *DocCommitError) Error() string {
	if e == nil || e.Code == "" {
		return CodeBaseChanged
	}
	return e.Code
}

// ErrorCode returns the stable head code for callers that need it.
func (e *DocCommitError) ErrorCode() string { return e.Error() }

// Unwrap preserves the underlying context/provider cause for errors.Is.
func (e *DocCommitError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// L1ErrorDetails renders the recovery envelope consumed by the MCP error
// renderer. Every value passes the same closed enum/format whitelist, so a
// compromised provider cannot add arbitrary fields or identifiers.
func (e *DocCommitError) L1ErrorDetails() map[string]any {
	if e == nil {
		return nil
	}
	out := map[string]any{
		"code":        e.Code,
		"error_code":  e.Code,
		"recoverable": !e.NonRecoverable,
	}
	if e.CurrentRevision != "" {
		out["current_revision"] = e.CurrentRevision
	}
	if len(e.ConflictSections) > 0 {
		out["conflict_sections"] = append([]string(nil), e.ConflictSections...)
	}
	if len(e.ChangedSections) > 0 {
		out["changed_sections"] = append([]string(nil), e.ChangedSections...)
	}
	if e.Revision != "" {
		out["revision"] = e.Revision
	}
	if e.OperationID != "" {
		out["operation_id"] = e.OperationID
	}
	if e.Partial {
		out["partial"] = true
	}
	if e.Uncertain {
		out["uncertain"] = true
	}
	if e.Phase != "" {
		out["phase"] = e.Phase
	}
	if e.Action != "" {
		out["action"] = e.Action
	}
	if e.Reason != "" {
		out["reason"] = e.Reason
	}
	if e.WriteStarted {
		out["write_started"] = true
	}
	if e.ProviderCode != "" {
		out["provider_code"] = e.ProviderCode
	}
	if e.ExitCode != 0 {
		out["exit_code"] = e.ExitCode
	}
	if e.StderrSHA256 != "" {
		out["stderr_sha256"] = e.StderrSHA256
	}
	return SanitizeL1Details(out)
}

var (
	safeRevisionRX    = regexp.MustCompile(`^[0-9A-Za-z._-]{1,128}$`)
	safeSectionIDRX   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	safeOperationIDRX = regexp.MustCompile(`^[0-9a-fA-F]{32}(?:-[0-9]+)?$`)
	safeSHA256RX      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	safeTokenRX       = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
)

// knownL1Codes is the closed set of terminal codes allowed in an L1 error
// envelope. Unknown provider or model text is replaced by DOC_PATCH_FAILED.
var knownL1Codes = map[string]bool{
	CodeRequestCancelled: true,
	CodeDeadlineExceeded: true,
	CodeCommitTimeout:    true,
	CodeMetaFailed:       true,
	CodePatchFailed:      true,

	CodePartialCommit:              true,
	CodeBaseChanged:                true,
	CodeNoChangedSections:          true,
	CodeWriteBusy:                  true,
	CodeWriteDisabled:              true,
	CodeOperationConflict:          true,
	CodeProtectedSectionMissing:    true,
	CodePatchTooLarge:              true,
	CodeWriteUncertain:             true,
	CodeJournalFailed:              true,
	CodeDraftOnly:                  true,
	CodeReadbackBoundaryChanged:    true,
	CodeReadbackDuplicateHeading:   true,
	CodeReadbackProtectedChanged:   true,
	CodeReadbackTargetMissing:      true,
	CodeReadbackTargetUnchanged:    true,
	"DOC_ACK_INVALID":              true,
	"DOC_BATCH_READ_UNSUPPORTED":   true,
	"DOC_BLOCK_IDENTITY_INVALID":   true,
	"DOC_BLOCK_UNSUPPORTED":        true,
	"DOC_NOT_FOUND":                true,
	"DOC_OPERATION_MISMATCH":       true,
	"DOC_OPERATION_REQUIRED":       true,
	"DOC_PREVIEW_READ_ONLY":        true,
	"DOC_PROTECTED_SECTION":        true,
	"DOC_PROTECTED_SECTION_DENIED": true,
	"DOC_PROVIDER_EXIT":            true,
	"DOC_PROVIDER_FAILED":          true,
	"DOC_PROVIDER_INVALID_JSON":    true,
	"DOC_PROVIDER_UNCONFIGURED":    true,
	"DOC_READBACK_FAILED":          true,
	"DOC_READBACK_MISMATCH":        true,
	"DOC_READ_SECTION_FAILED":      true,
	"DOC_REVISION_CONFLICT":        true,
	"DOC_REVISION_INVALID":         true,
	"DOC_REVISION_MISMATCH":        true,
	"DOC_SCOPE_REQUIRED":           true,
	"DOC_SECTION_NOT_FOUND":        true,
	"DOC_SECTION_PROTECTED":        true,
	"DOC_SECTION_READ_FAILED":      true,
	"DOC_SNAPSHOT_INCOMPLETE":      true,
	"DOC_TARGETS_OVERLAP":          true,
}

// KnownL1Code reports whether code is an allowed stable terminal code.
func KnownL1Code(code string) bool { return knownL1Codes[code] }

// StableErrorCode reports whether code has the shape of a machine token. It is
// used only to recognize an existing typed envelope, not to permit arbitrary
// codes through SanitizeL1Details.
func StableErrorCode(code string) bool {
	if len(code) < 2 || len(code) > 64 || code[0] < 'A' || code[0] > 'Z' {
		return false
	}
	for i := 1; i < len(code); i++ {
		c := code[i]
		if c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func safeRevisionValue(v any) (string, bool) {
	s, ok := v.(string)
	if !ok || !safeRevisionRX.MatchString(s) {
		return "", false
	}
	return s, true
}

func safeSectionList(v any) ([]string, bool) {
	var raw []string
	switch xs := v.(type) {
	case []string:
		raw = xs
	case []any:
		for _, item := range xs {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			raw = append(raw, s)
		}
	default:
		return nil, false
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		if !safeSectionIDRX.MatchString(s) || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
		if len(out) == 256 {
			break
		}
	}
	sort.Strings(out)
	return out, true
}

func safeExitCode(v any) (int, bool) {
	var n int
	switch x := v.(type) {
	case int:
		n = x
	case int64:
		n = int(x)
	case float64:
		if x != float64(int(x)) {
			return 0, false
		}
		n = int(x)
	default:
		return 0, false
	}
	if n == -1 || n >= 0 && n <= 255 {
		return n, true
	}
	return 0, false
}

// SanitizeL1Details rebuilds a terminal error detail map from a closed schema.
// Unknown keys, provider prose, malformed revisions/section IDs/operation IDs
// and unknown codes are dropped or replaced before the map crosses to L1.
func SanitizeL1Details(in map[string]any) map[string]any {
	if len(in) == 0 {
		return nil
	}
	out := map[string]any{}
	rawCode, _ := in["code"].(string)
	rawErrorCode, _ := in["error_code"].(string)
	code := ""
	switch {
	case KnownL1Code(rawCode):
		code = rawCode
	case KnownL1Code(rawErrorCode):
		code = rawErrorCode
	case rawCode != "" || rawErrorCode != "":
		code = CodePatchFailed
	}
	if code != "" {
		out["code"] = code
		out["error_code"] = code
	}
	if recoverable, ok := in["recoverable"].(bool); ok {
		out["recoverable"] = recoverable
	}
	for _, key := range []string{"phase", "action", "reason"} {
		if s, ok := in[key].(string); ok && safeTokenRX.MatchString(s) {
			switch key {
			case "phase":
				if s == "worker_run" || s == "doc_commit" || s == "doc_export" || s == "doc_preview" {
					out[key] = s
				}
			case "action":
				switch s {
				case "doc_meta", "doc_outline", "doc_read_snapshot", "doc_read_section", "doc_patch", "commit_lock", "content_conflicts":
					out[key] = s
				}
			case "reason":
				switch s {
				case "cancelled", "deadline_exceeded", "timeout", "provider_error", "exit", "invalid_json", "interrupted":
					out[key] = s
				}
			}
		}
	}
	for _, key := range []string{"revision", "current_revision"} {
		if s, ok := safeRevisionValue(in[key]); ok {
			out[key] = s
		}
	}
	if op, ok := in["operation_id"].(string); ok && safeOperationIDRX.MatchString(op) {
		out["operation_id"] = op
	}
	for _, key := range []string{"changed_sections", "conflict_sections"} {
		if list, ok := safeSectionList(in[key]); ok && len(list) > 0 {
			out[key] = list
		}
	}
	for _, key := range []string{"partial", "uncertain", "write_started"} {
		if b, ok := in[key].(bool); ok && b {
			out[key] = true
		}
	}
	if providerCode, ok := in["provider_code"].(string); ok && knownProviderCode(providerCode) != "" {
		out["provider_code"] = providerCode
	}
	if exitCode, ok := safeExitCode(in["exit_code"]); ok && exitCode != 0 {
		out["exit_code"] = exitCode
	}
	if hash, ok := in["stderr_sha256"].(string); ok && safeSHA256RX.MatchString(hash) {
		out["stderr_sha256"] = hash
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// knownProviderCode keeps only stable provider error tokens. Unknown values
// (including arbitrary text or a canary) are omitted at the provider entry.
func knownProviderCode(code string) string {
	code = strings.TrimSpace(code)
	if code == "" {
		return ""
	}
	if knownL1Codes[code] {
		return code
	}
	switch code {
	case "UNSUPPORTED_ACTION", "UNSUPPORTED_OP", "DOC_BATCH_READ_UNSUPPORTED",
		"DOC_REVISION_CONFLICT", "DOC_REVISION_MISMATCH", "REVISION_CONFLICT", "REVISION_MISMATCH",
		"DOC_BLOCK_UNSUPPORTED", "DOC_BLOCK_IDENTITY_INVALID", "DOC_SNAPSHOT_INCOMPLETE",
		"DOC_SECTION_PROTECTED", "DOC_ACK_INVALID", "DOC_READBACK_MISMATCH",
		"DOC_READBACK_PROTECTED_CHANGED", "DOC_OPERATION_REQUIRED", "DOC_JOURNAL_FAILED",
		"DOC_WRITE_BUSY", "DOC_DRAFT_ONLY":
		return code
	}
	return ""
}

// sortedUniqueSections normalizes section id lists for stable receipts.
func sortedUniqueSections(ids []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}
