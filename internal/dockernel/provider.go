package dockernel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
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

func (p *CommandDocProvider) outlineAt(ctx context.Context, docID, revision string) ([]OutlineNode, error) {
	var out struct {
		DocID     string        `json:"doc_id"`
		Revision  string        `json:"revision"`
		Complete  bool          `json:"complete"`
		Truncated bool          `json:"truncated"`
		Outline   []OutlineNode `json:"outline"`
	}
	if err := p.call(ctx, "doc_outline", map[string]any{"doc_id": docID, "expected_revision": revision}, &out); err != nil {
		return nil, err
	}
	if revision != "" && out.Revision != revision {
		return nil, errBaseChanged
	}
	if !out.Complete || out.Truncated || out.DocID != docID {
		return nil, errIncomplete
	}
	return out.Outline, nil
}

func (k *Kernel) outlineAt(ctx context.Context, docID, revision string) ([]OutlineNode, error) {
	if provider, ok := k.provider.(*CommandDocProvider); ok {
		return provider.outlineAt(ctx, docID, revision)
	}
	return k.provider.Outline(ctx, docID)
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

var errIncomplete = errors.New("DOC_SNAPSHOT_INCOMPLETE")
var errIdentity = errors.New("DOC_BLOCK_IDENTITY_INVALID")

type sectionSnapshot struct {
	DocID       string          `json:"doc_id"`
	SectionID   string          `json:"section_id"`
	Revision    string          `json:"revision"`
	Content     string          `json:"content"`
	Blocks      json.RawMessage `json:"blocks"`
	Complete    bool            `json:"complete"`
	Truncated   bool            `json:"truncated"`
	SourceBytes *int            `json:"source_bytes"`
	CanPatch    bool            `json:"can_patch,omitempty"`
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
	if !out.Complete || out.Truncated || out.SourceBytes == nil || *out.SourceBytes != len(out.Content) ||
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

// snapshotAll reads every section of one pinned revision in a single
// optional doc_read_snapshot call. Adapters that do not implement it answer
// UNSUPPORTED_ACTION once; the provider then stays on per-section reads.
func (p *CommandDocProvider) snapshotAll(ctx context.Context, docID, revision string) (map[string]sectionSnapshot, error) {
	if revision == "" || p.noBatch.Load() {
		return nil, errBatchUnsupported
	}
	var out struct {
		DocID    string            `json:"doc_id"`
		Revision string            `json:"revision"`
		Complete bool              `json:"complete"`
		Sections []sectionSnapshot `json:"sections"`
	}
	if err := p.call(ctx, "doc_read_snapshot", map[string]any{"doc_id": docID, "expected_revision": revision}, &out); err != nil {
		if code := err.Error(); strings.HasPrefix(code, "UNSUPPORTED_ACTION") || strings.HasPrefix(code, "UNSUPPORTED_OP") {
			p.noBatch.Store(true)
			return nil, errBatchUnsupported
		}
		return nil, err
	}
	if out.DocID != docID || out.Revision != revision {
		return nil, errBaseChanged
	}
	if !out.Complete {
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
	if provider, ok := k.provider.(interface {
		snapshotAll(context.Context, string, string) (map[string]sectionSnapshot, error)
	}); ok {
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
