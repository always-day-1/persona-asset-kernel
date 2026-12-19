package sidecar

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
)

// previewBudget bounds each in-memory doc preview. Preview never calls a real
// provider and must not consume the commit/write deadline.
const previewBudget = 60 * time.Second

// PhaseError is the stable, L1-safe error raised at a lifecycle phase boundary.
// It carries only machine codes and metadata: never model text, provider stderr
// or host paths. Error() stays the bare head code so legacy callers and the MCP
// code reducer keep working.
type PhaseError struct {
	Code         string `json:"code"`
	Phase        string `json:"phase,omitempty"`
	Action       string `json:"action,omitempty"`
	Reason       string `json:"reason,omitempty"`
	WriteStarted bool   `json:"write_started,omitempty"`
	Cause        error  `json:"-"`
}

func (e *PhaseError) Error() string {
	if e == nil || e.Code == "" {
		return dockernel.CodeRequestCancelled
	}
	return e.Code
}

func (e *PhaseError) Unwrap() error { return e.Cause }

// ErrorCode exposes the stable terminal code to the shared MCP classifiers.
func (e *PhaseError) ErrorCode() string { return e.Error() }

// L1ErrorDetails renders the recovery envelope. It contains no raw cause/stderr.
func (e *PhaseError) L1ErrorDetails() map[string]any {
	if e == nil {
		return nil
	}
	out := map[string]any{"code": e.Code, "error_code": e.Code}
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
	return dockernel.SanitizeL1Details(out)
}

// runLifecycle owns the distinct parent contexts of one Worker.Run.
//
// request is the original request context (CANCEL-09 cancels it immediately).
// modelCtx (created by Run, shared by every model attempt) is derived from it
// and carries the shared model budget. Harvest/preview/write contexts are
// created at their own phase entry from request, so a long model phase never
// pre-spends the commit budget. The write deadline is created at most once per
// Run and reused by internal revision retries/readback; it is never reset.
type runLifecycle struct {
	request  context.Context
	finalize time.Duration
	preview  time.Duration

	mu          sync.Mutex
	writeCtx    context.Context
	writeCancel context.CancelFunc
}

func newRunLifecycle(request context.Context, finalizeBudget time.Duration) *runLifecycle {
	if request == nil {
		request = context.Background()
	}
	if finalizeBudget <= 0 {
		finalizeBudget = time.Duration(config.DefaultSidecarCleanupTimeoutSeconds) * time.Second
	}
	return &runLifecycle{request: request, finalize: finalizeBudget, preview: previewBudget}
}

// harvestContext starts a fresh bounded harvest window at the harvest entry.
func (lc *runLifecycle) harvestContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(lc.request, lc.finalize)
}

// previewContext starts a fresh short window for one in-memory doc preview.
func (lc *runLifecycle) previewContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(lc.request, lc.preview)
}

// writeContext returns the single commit/publish deadline for this Run. The
// first call creates it from the original request; later calls reuse the same
// context so section patches and revision retries share one total budget and
// cannot restart the timer. An already-cancelled request fails before any write.
func (lc *runLifecycle) writeContext(phase string) (context.Context, context.CancelFunc, error) {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	if lc.writeCtx != nil {
		return lc.writeCtx, lc.writeCancel, nil
	}
	if err := lc.request.Err(); err != nil {
		return nil, nil, &PhaseError{
			Code:   dockernel.CodeRequestCancelled,
			Phase:  phase,
			Reason: "cancelled",
			Cause:  err,
		}
	}
	ctx, cancel := context.WithTimeout(lc.request, lc.finalize)
	lc.writeCtx, lc.writeCancel = ctx, cancel
	return ctx, cancel, nil
}

// hasTerminalEnvelope reports whether any layer of the error chain already
// carries a stable terminal code. It walks both single unwraps and joined
// errors so an inner DocCommitError is not hidden by an outer wrapper.
func hasTerminalEnvelope(err error) bool {
	return terminalEnvelopeAt(err, 0)
}

func terminalEnvelopeAt(err error, depth int) bool {
	if err == nil || depth > 32 {
		return false
	}
	if coded, ok := err.(interface{ ErrorCode() string }); ok && dockernel.StableErrorCode(coded.ErrorCode()) {
		return true
	}
	if detailed, ok := err.(interface{ L1ErrorDetails() map[string]any }); ok {
		details := detailed.L1ErrorDetails()
		code, _ := details["code"].(string)
		if !dockernel.StableErrorCode(code) {
			code, _ = details["error_code"].(string)
		}
		if dockernel.StableErrorCode(code) {
			return true
		}
	}
	switch u := err.(type) {
	case interface{ Unwrap() []error }:
		for _, child := range u.Unwrap() {
			if terminalEnvelopeAt(child, depth+1) {
				return true
			}
		}
		return false
	case interface{ Unwrap() error }:
		return terminalEnvelopeAt(u.Unwrap(), depth+1)
	default:
		return false
	}
}

// normalizeRunError maps a terminal run error to the stable lifecycle code.
// Existing typed envelopes (doc commit/timeout/conflict) are returned untouched
// so their inner phase, action and write facts survive. Bare context stops are
// wrapped once at the single Worker.Run exit; normalization is idempotent.
func (lc *runLifecycle) normalizeRunError(err error) error {
	if err == nil || hasTerminalEnvelope(err) {
		return err
	}
	switch {
	case lc.request.Err() != nil && errors.Is(err, context.Canceled):
		return &PhaseError{Code: dockernel.CodeRequestCancelled, Phase: "worker_run", Reason: "cancelled", Cause: err}
	case errors.Is(err, context.DeadlineExceeded):
		return &PhaseError{Code: dockernel.CodeDeadlineExceeded, Phase: "worker_run", Reason: "deadline_exceeded", Cause: err}
	default:
		return err
	}
}
