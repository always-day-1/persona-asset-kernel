package dockernel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/procenv"
)

type OutlineNode struct {
	SectionID string `json:"section_id"`
	Level     int    `json:"level"`
	Heading   string `json:"heading"`
	Anchor    string `json:"anchor,omitempty"`
	// Protected marks a provider-locked section the kernel never writes.
	Protected bool `json:"protected,omitempty"`
}

type DocMeta struct {
	DocID                string `json:"doc_id"`
	Title                string `json:"title"`
	DocType              string `json:"doc_type"`
	FolderID             string `json:"folder_id,omitempty"`
	Revision             string `json:"revision,omitempty"`
	ConditionalWrite     bool   `json:"conditional_write"`
	RevisionCheckedWrite bool   `json:"revision_checked_write,omitempty"`
	URL                  string `json:"url,omitempty"`
}

type PatchRequest struct {
	DocID            string          `json:"doc_id"`
	SectionID        string          `json:"section_id"`
	ExpectedRevision string          `json:"expected_revision,omitempty"`
	Mode             string          `json:"mode"`
	Content          string          `json:"content"`
	OperationID      string          `json:"-"`
	BeforeBlocks     json.RawMessage `json:"-"`
}

type PatchResult struct {
	DocID       string `json:"doc_id"`
	SectionID   string `json:"section_id"`
	Revision    string `json:"revision,omitempty"`
	Applied     bool   `json:"applied"`
	URL         string `json:"url,omitempty"`
	OperationID string `json:"operation_id,omitempty"`
	DraftOnly   bool   `json:"draft_only,omitempty"`
	Uncertain   bool   `json:"uncertain,omitempty"`
	ErrorCode   string `json:"error_code,omitempty"`
}

// DocProvider is the pluggable backend for cloud/local document operations.
type DocProvider interface {
	Outline(ctx context.Context, docID string) ([]OutlineNode, error)
	Meta(ctx context.Context, docID string) (DocMeta, error)
	Patch(ctx context.Context, req PatchRequest) (PatchResult, error)
	ReadSection(ctx context.Context, docID, sectionID string) (string, error)
}

// CommandDocProvider bridges to an external executable via stdin/stdout JSON.
type CommandDocProvider struct {
	cfg     config.CommandProviderConfig
	noBatch atomic.Bool
}

func NewCommandDocProvider(cfg config.CommandProviderConfig) *CommandDocProvider {
	return &CommandDocProvider{cfg: cfg}
}

// Output caps of one doc provider call; a whole-document snapshot stays far
// below the stdout cap.
const (
	providerOutputLimit = 64 << 20
	providerStderrLimit = 1 << 20
	// providerStderrTail caps the in-process diagnostic tail retained on a
	// ProviderCallError. It is never serialized to L1.
	providerStderrTail = 2048
)

// ProviderCallError preserves why one external provider invocation failed
// (timeout/cancel/exit/protocol) without leaking raw stderr. StderrTail and Err
// stay in-process (json:"-"): only Kind/ProviderCode/ExitCode and a
// stderr_sha256 may cross to the L1 envelope.
type ProviderCallError struct {
	Action       string
	Kind         string // deadline_exceeded | cancelled | exit | invalid_json | provider_error
	ProviderCode string
	ExitCode     int
	StderrTail   string `json:"-"`
	StderrSHA256 string `json:"stderr_sha256,omitempty"`
	Err          error  `json:"-"`
}

func (e *ProviderCallError) Error() string {
	if e == nil {
		return "DOC_PROVIDER_FAILED"
	}
	// Stable head token first so legacy code reducers classify the cause even
	// before errors.As; no stderr or provider prose is embedded.
	head := "DOC_PROVIDER_FAILED"
	switch e.Kind {
	case "deadline_exceeded":
		head = CodeCommitTimeout
	case "cancelled":
		head = CodeRequestCancelled
	case "exit":
		head = "DOC_PROVIDER_EXIT"
	case "invalid_json":
		head = "DOC_PROVIDER_INVALID_JSON"
	}
	if e.Action != "" {
		return head + ":" + e.Action
	}
	return head
}

func (e *ProviderCallError) Unwrap() error { return e.Err }

// providerCallError builds the typed failure from the run result. It inspects
// both the outer ctx and the per-call ctx because a killed child often reports
// only "signal: killed" and does not satisfy errors.Is(DeadlineExceeded).
func providerCallError(action string, ctx, callCtx context.Context, runErr error, envCode string, stderrBuf *procenv.LimitedBuffer, jsonErr error) error {
	kind := "provider_error"
	cause := runErr
	switch {
	case errors.Is(callCtx.Err(), context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded):
		kind = "deadline_exceeded"
		if callCtx.Err() != nil {
			cause = callCtx.Err()
		} else if ctx.Err() != nil {
			cause = ctx.Err()
		}
	case errors.Is(callCtx.Err(), context.Canceled) || errors.Is(ctx.Err(), context.Canceled):
		kind = "cancelled"
		if callCtx.Err() != nil {
			cause = callCtx.Err()
		} else if ctx.Err() != nil {
			cause = ctx.Err()
		}
	case jsonErr != nil && runErr == nil:
		kind = "invalid_json"
		cause = jsonErr
	default:
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			kind = "exit"
		}
	}
	e := &ProviderCallError{
		Action:       action,
		Kind:         kind,
		ProviderCode: knownProviderCode(envCode),
		Err:          cause,
	}
	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			e.ExitCode = exitErr.ExitCode()
		}
	}
	if stderrBuf != nil {
		raw := stderrBuf.Bytes()
		if len(raw) > 0 {
			e.StderrSHA256 = sha256Hex(string(raw))
			if len(raw) > providerStderrTail {
				raw = raw[len(raw)-providerStderrTail:]
			}
			e.StderrTail = string(raw)
		}
	}
	return e
}

// providerCallErrorOf returns the typed ProviderCallError in the chain, or nil.
func providerCallErrorOf(err error) *ProviderCallError {
	var pce *ProviderCallError
	if errors.As(err, &pce) {
		return pce
	}
	return nil
}

func (p *CommandDocProvider) call(ctx context.Context, action string, params map[string]any, dst any) error {
	if strings.TrimSpace(p.cfg.Command) == "" {
		return errors.New("DOC_PROVIDER_UNCONFIGURED: no doc provider command configured")
	}
	timeout := time.Duration(p.cfg.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(callCtx, p.cfg.Command, p.cfg.Args...)
	reqBytes, err := json.Marshal(map[string]any{
		"action": action,
		"params": params,
	})
	if err != nil {
		return err
	}
	cmd.Stdin = bytes.NewReader(reqBytes)
	cmd.Env = procenv.Scrubbed(os.Environ())
	stdout := procenv.LimitedBuffer{Max: providerOutputLimit}
	stderr := procenv.LimitedBuffer{Max: providerStderrLimit}
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	procenv.ConfigureProcessGroup(cmd)
	runErr := cmd.Run()
	procenv.KillProcessGroup(cmd)
	if stdout.Exceeded() {
		return fmt.Errorf("doc provider %s: %w", action, procenv.ErrOutputLimit)
	}
	var env struct {
		OK        bool            `json:"ok"`
		ErrorCode string          `json:"error_code,omitempty"`
		Error     string          `json:"error,omitempty"`
		Data      json.RawMessage `json:"data,omitempty"`
	}
	if jsonErr := json.Unmarshal(stdout.Bytes(), &env); jsonErr != nil {
		if runErr != nil {
			return providerCallError(action, ctx, callCtx, runErr, env.ErrorCode, &stderr, jsonErr)
		}
		return providerCallError(action, ctx, callCtx, nil, "", &stderr, jsonErr)
	}
	if !env.OK {
		switch env.ErrorCode {
		case "DOC_BASE_CHANGED":
			return errBaseChanged
		case "DOC_SNAPSHOT_INCOMPLETE":
			return errIncomplete
		case "DOC_SECTION_NOT_FOUND", "DOC_BLOCK_IDENTITY_INVALID":
			return errIdentity
		case CodeWriteDisabled:
			return errWriteDisabled
		case CodeOperationConflict:
			return errOperationConflict
		case CodeBlockUnsupported:
			return errBlockUnsupported
		case CodePatchTooLarge:
			return errPatchTooLarge
		}
		if code := knownProviderCode(env.ErrorCode); code != "" {
			// Keep the stable code for in-process classification but never copy
			// provider prose into the error chain: L1 only ever sees the code.
			return fmt.Errorf("%s: doc provider rejected %s", code, action)
		}
		return errors.New("DOC_PROVIDER_FAILED")
	}
	if runErr != nil {
		return providerCallError(action, ctx, callCtx, runErr, env.ErrorCode, &stderr, nil)
	}
	if dst != nil && len(env.Data) > 0 {
		if err := json.Unmarshal(env.Data, dst); err != nil {
			return fmt.Errorf("decode doc provider %s data: %w", action, err)
		}
	}
	return nil
}

func (p *CommandDocProvider) Outline(ctx context.Context, docID string) ([]OutlineNode, error) {
	return p.outlineAt(ctx, docID, "")
}

var truncationPlaceholderRX = regexp.MustCompile(`(?i)</?(?:excerpt|page_truncated|truncated|next_page_token)(?:\s[^>]*)?/?>`)

func hasTruncationPlaceholder(text string) bool {
	return text != "" && truncationPlaceholderRX.MatchString(text)
}

func (p *CommandDocProvider) outlineAt(ctx context.Context, docID, revision string) ([]OutlineNode, error) {
	var out struct {
		DocID         string        `json:"doc_id"`
		Revision      string        `json:"revision"`
		Complete      bool          `json:"complete"`
		Truncated     bool          `json:"truncated"`
		HasMore       bool          `json:"has_more"`
		NextPageToken string        `json:"next_page_token"`
		PageToken     string        `json:"page_token"`
		Outline       []OutlineNode `json:"outline"`
	}
	if err := p.call(ctx, "doc_outline", map[string]any{"doc_id": docID, "expected_revision": revision}, &out); err != nil {
		return nil, err
	}
	if revision != "" && out.Revision != revision {
		return nil, errBaseChanged
	}
	if !out.Complete || out.Truncated || out.HasMore ||
		strings.TrimSpace(out.NextPageToken) != "" || strings.TrimSpace(out.PageToken) != "" ||
		out.DocID != docID {
		return nil, errIncomplete
	}
	seen := make(map[string]bool, len(out.Outline))
	for _, node := range out.Outline {
		if hasTruncationPlaceholder(node.Heading) || hasTruncationPlaceholder(node.SectionID) {
			return nil, errIncomplete
		}
		if strings.TrimSpace(node.SectionID) == "" || seen[node.SectionID] || node.Level < 1 {
			return nil, errIdentity
		}
		seen[node.SectionID] = true
	}
	return out.Outline, nil
}

func (k *Kernel) outlineAt(ctx context.Context, docID, revision string) ([]OutlineNode, error) {
	var (
		outline []OutlineNode
		err     error
	)
	if provider, ok := k.provider.(*CommandDocProvider); ok {
		outline, err = provider.outlineAt(ctx, docID, revision)
	} else {
		outline, err = k.provider.Outline(ctx, docID)
	}
	if err != nil {
		return nil, err
	}
	return k.applyConfiguredProtection(docID, outline)
}

func (k *Kernel) configuredProtectedSections(docID string) []string {
	if k == nil || k.cfg == nil || len(k.cfg.Domains.DocProtectedSections) == 0 {
		return nil
	}
	return k.cfg.Domains.DocProtectedSections[docID]
}

// applyConfiguredProtection unions domains.doc_protected_sections[docID] into
// the provider outline without ever clearing provider-reported Protected flags.
// Any configured section ID absent from the outline fails closed.
func (k *Kernel) applyConfiguredProtection(docID string, outline []OutlineNode) ([]OutlineNode, error) {
	denyIDs := k.configuredProtectedSections(docID)
	if len(denyIDs) == 0 {
		return outline, nil
	}
	out := make([]OutlineNode, len(outline))
	copy(out, outline)
	indexByID := make(map[string]int, len(out))
	for i, node := range out {
		if strings.TrimSpace(node.SectionID) == "" {
			return nil, errIdentity
		}
		if _, dup := indexByID[node.SectionID]; dup {
			return nil, errIdentity
		}
		indexByID[node.SectionID] = i
	}
	for _, id := range denyIDs {
		idx, ok := indexByID[id]
		if !ok {
			return nil, fmt.Errorf("%w: %s", errProtectedSectionMissing, id)
		}
		out[idx].Protected = true
	}
	return out, nil
}

func (p *CommandDocProvider) Meta(ctx context.Context, docID string) (DocMeta, error) {
	var out DocMeta
	if err := p.call(ctx, "doc_meta", map[string]any{"doc_id": docID}, &out); err != nil {
		return DocMeta{}, err
	}
	return out, nil
}

func (p *CommandDocProvider) Patch(ctx context.Context, req PatchRequest) (PatchResult, error) {
	if req.ExpectedRevision == "" || req.OperationID == "" {
		return PatchResult{}, errors.New("DOC_OPERATION_REQUIRED")
	}
	var out PatchResult
	params := map[string]any{
		"doc_id":            req.DocID,
		"section_id":        req.SectionID,
		"expected_revision": req.ExpectedRevision,
		"operation_id":      req.OperationID,
		"mode":              req.Mode,
		"content":           req.Content,
	}
	if len(req.BeforeBlocks) > 0 {
		params["before_blocks"] = req.BeforeBlocks
	}
	if err := p.call(ctx, "doc_patch", params, &out); err != nil {
		return PatchResult{}, err
	}
	if out.OperationID != req.OperationID {
		return PatchResult{}, errors.New("DOC_OPERATION_MISMATCH")
	}
	return out, nil
}

func (p *CommandDocProvider) ReadSection(ctx context.Context, docID, sectionID string) (string, error) {
	snap, err := p.snapshot(ctx, docID, sectionID, "")
	return snap.Content, err
}

var (
	errIncomplete              = errors.New("DOC_SNAPSHOT_INCOMPLETE")
	errIdentity                = errors.New("DOC_BLOCK_IDENTITY_INVALID")
	errWriteDisabled           = errors.New(CodeWriteDisabled)
	errOperationConflict       = errors.New(CodeOperationConflict)
	errBlockUnsupported        = errors.New(CodeBlockUnsupported)
	errProtectedSectionMissing = errors.New(CodeProtectedSectionMissing)
	errPatchTooLarge           = errors.New(CodePatchTooLarge)
)

func boolPtr(v bool) *bool { return &v }

func cloneBoolPtr(v *bool) *bool {
	if v == nil {
		return nil
	}
	cp := *v
	return &cp
}

func canPatchExplicitFalse(v *bool) bool { return v != nil && !*v }
func canPatchExplicitTrue(v *bool) bool  { return v != nil && *v }

type sectionSnapshot struct {
	DocID         string          `json:"doc_id"`
	SectionID     string          `json:"section_id"`
	Revision      string          `json:"revision"`
	Content       string          `json:"content"`
	Blocks        json.RawMessage `json:"blocks"`
	Complete      bool            `json:"complete"`
	Truncated     bool            `json:"truncated"`
	HasMore       bool            `json:"has_more,omitempty"`
	NextPageToken string          `json:"next_page_token,omitempty"`
	PageToken     string          `json:"page_token,omitempty"`
	SourceBytes   *int            `json:"source_bytes"`
	// CanPatch is tri-state: nil (omitted/unknown, backward compatible),
	// explicit true, or explicit false (rejected with DOC_BLOCK_UNSUPPORTED).
	CanPatch *bool `json:"can_patch,omitempty"`
}

func (p *CommandDocProvider) snapshot(ctx context.Context, docID, sectionID, revision string) (sectionSnapshot, error) {
	var out sectionSnapshot
	if err := p.call(ctx, "doc_read_section", map[string]any{
		"doc_id":            docID,
		"section_id":        sectionID,
		"expected_revision": revision,
	}, &out); err != nil {
		return sectionSnapshot{}, err
	}
	return validSnapshot(out, docID, sectionID, revision)
}

// validSnapshot accepts only a complete, untruncated section whose size,
// identity and revision match and whose blocks start at the section id.
func validSnapshot(out sectionSnapshot, docID, sectionID, revision string) (sectionSnapshot, error) {
	if out.DocID != docID || out.SectionID != sectionID || revision != "" && out.Revision != revision {
		return sectionSnapshot{}, errBaseChanged
	}
	var blocks []struct {
		ID string `json:"block_id"`
	}
	if !out.Complete || out.Truncated || out.HasMore ||
		strings.TrimSpace(out.NextPageToken) != "" || strings.TrimSpace(out.PageToken) != "" ||
		hasTruncationPlaceholder(out.Content) ||
		out.SourceBytes == nil || *out.SourceBytes != len(out.Content) ||
		json.Unmarshal(out.Blocks, &blocks) != nil || len(blocks) == 0 || blocks[0].ID != sectionID {
		return sectionSnapshot{}, errIncomplete
	}
	seen := map[string]bool{}
	for _, block := range blocks {
		if block.ID == "" || seen[block.ID] {
			return sectionSnapshot{}, errIncomplete
		}
		seen[block.ID] = true
	}
	return out, nil
}

var errBatchUnsupported = errors.New("DOC_BATCH_READ_UNSUPPORTED")

func isUnsupportedBatchError(err error) bool {
	if err == nil {
		return false
	}
	head, _, _ := strings.Cut(strings.TrimSpace(err.Error()), ":")
	return head == "UNSUPPORTED_ACTION" || head == "UNSUPPORTED_OP"
}

// snapshotAll reads every section of one pinned revision in a single
// optional doc_read_snapshot call. Adapters that do not implement it answer
// UNSUPPORTED_ACTION or UNSUPPORTED_OP once; the provider then stays on
// per-section reads. Transient or incomplete batch failures are NOT negatively
// cached and discard all batch sections.
func (p *CommandDocProvider) snapshotAll(ctx context.Context, docID, revision string) (map[string]sectionSnapshot, error) {
	if revision == "" || p.noBatch.Load() {
		return nil, errBatchUnsupported
	}
	var out struct {
		DocID         string            `json:"doc_id"`
		Revision      string            `json:"revision"`
		Complete      bool              `json:"complete"`
		Truncated     bool              `json:"truncated"`
		HasMore       bool              `json:"has_more"`
		NextPageToken string            `json:"next_page_token"`
		PageToken     string            `json:"page_token"`
		Sections      []sectionSnapshot `json:"sections"`
	}
	if err := p.call(ctx, "doc_read_snapshot", map[string]any{"doc_id": docID, "expected_revision": revision}, &out); err != nil {
		if isUnsupportedBatchError(err) {
			p.noBatch.Store(true)
			return nil, errBatchUnsupported
		}
		return nil, err
	}
	if out.DocID != docID || out.Revision != revision {
		return nil, errBaseChanged
	}
	if !out.Complete || out.Truncated || out.HasMore ||
		strings.TrimSpace(out.NextPageToken) != "" || strings.TrimSpace(out.PageToken) != "" {
		return nil, errIncomplete
	}
	all := make(map[string]sectionSnapshot, len(out.Sections))
	for _, raw := range out.Sections {
		snap, err := validSnapshot(raw, docID, raw.SectionID, revision)
		if err != nil {
			return nil, err
		}
		if _, dup := all[snap.SectionID]; dup {
			return nil, errIncomplete
		}
		all[snap.SectionID] = snap
	}
	return all, nil
}

func (k *Kernel) snapshotAll(ctx context.Context, docID, revision string) (map[string]sectionSnapshot, error) {
	if revision == "" {
		return nil, errBatchUnsupported
	}
	if cmd, ok := k.provider.(*CommandDocProvider); ok && cmd.noBatch.Load() {
		return nil, errBatchUnsupported
	}
	if provider, ok := k.provider.(interface {
		snapshotAll(context.Context, string, string) (map[string]sectionSnapshot, error)
	}); ok {
		k.addProviderRead(1)
		return provider.snapshotAll(ctx, docID, revision)
	}
	return nil, errBatchUnsupported
}

func (k *Kernel) snapshot(ctx context.Context, docID, sectionID, revision string) (sectionSnapshot, error) {
	k.addProviderRead(1)
	if provider, ok := k.provider.(interface {
		snapshot(context.Context, string, string, string) (sectionSnapshot, error)
	}); ok {
		return provider.snapshot(ctx, docID, sectionID, revision)
	}
	text, err := k.provider.ReadSection(ctx, docID, sectionID)
	return sectionSnapshot{DocID: docID, SectionID: sectionID, Content: text, Revision: revision, Complete: err == nil}, err
}
