package mcp

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// CodeRequestCancelled is the single stable cancellation code for both queued
// stops (the call never entered the handler) and in-flight stops (the worker
// returned context.Canceled). The structured fields started and
// budget_reserved distinguish the two cases so L1 knows whether any work or
// budget was consumed without learning a second synonymous code.
const CodeRequestCancelled = dockernel.CodeRequestCancelled

// requestCancelledError marks an l2_worker_run stopped by cancellation after the
// handler started. It preserves context.Canceled in its chain and carries the
// reservation facts needed by the terminal frame.
type requestCancelledError struct {
	budgetReserved bool
	reservationSeq int
	cause          error
}

func (e *requestCancelledError) Error() string { return CodeRequestCancelled }

// ErrorCode aligns the cancellation marker with the typed lifecycle envelopes.
func (e *requestCancelledError) ErrorCode() string { return CodeRequestCancelled }

func (e *requestCancelledError) Unwrap() error {
	if e.cause != nil {
		return e.cause
	}
	return context.Canceled
}

// cancellationResponse builds the unified REQUEST_CANCELLED tool result. The
// budget is read live at assembly time (the return moment), never reused from
// the reservation snapshot.
func (s *Server) cancellationResponse(ctx context.Context, id json.RawMessage,
	started, budgetReserved bool, reservationSeq int, cause error) *rpcResponse {
	sc := map[string]any{
		"code":            CodeRequestCancelled,
		"error_code":      CodeRequestCancelled,
		"started":         started,
		"budget_reserved": budgetReserved,
		"worker_budget":   s.terminalBudget(ctx, reservationSeq),
	}
	mergeLifecycleDetails(sc, cause)
	return &rpcResponse{JSONRPC: "2.0", ID: id, internalCancel: true, Result: map[string]any{
		"isError": true,
		"content": []map[string]any{
			{"type": "text", "text": CodeRequestCancelled},
		},
		"structuredContent": sc,
	}}
}

// asCancelled reports whether err is a cancellation and returns the typed
// marker when the handler wrapped one. A bare context.Canceled or a typed doc
// commit error carrying REQUEST_CANCELLED is accepted as the defensive
// fallback.
func asCancelled(err error) (typed *requestCancelledError, ok bool) {
	if err == nil {
		return nil, false
	}
	var ce *requestCancelledError
	if errors.As(err, &ce) {
		return ce, true
	}
	if isWorkerCancellation(err) {
		return &requestCancelledError{cause: err}, true
	}
	return nil, false
}

// mergeLifecycleDetails copies the typed doc lifecycle facts (phase, action,
// write_started, partial, operation_id, changed_sections, ...) into a terminal
// frame without overwriting the fields the frame already owns, so a cancel or
// timeout during commit still tells L1 whether a write landed.
func mergeLifecycleDetails(sc map[string]any, err error) {
	for k, v := range errorL1Details(err) {
		if _, exists := sc[k]; !exists {
			sc[k] = v
		}
	}
}

// callBudgetState is a per-tools/call carrier populated by the l2_worker_run
// handler once it reserves a budget slot. The outer response assembly reads it
// to attach the reservation sequence to error terminal frames without wrapping
// every returned error type.
type callBudgetState struct {
	reserved bool
	seq      int
	relPaths *redaction.RelPathSet
}

type callBudgetStateKey struct{}
