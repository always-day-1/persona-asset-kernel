package mcp

import (
	"context"
	"encoding/json"
)

// BudgetScopeDaemonProcess is the fixed scope of the worker-call guardrail:
// the counter lives in the resident daemon process and is shared across
// reconnects of one bridge instance, but it resets when the daemon restarts.
// It is an anti-runaway guard, not a persistent billing quota.
const BudgetScopeDaemonProcess = "daemon_process"

// budgetSnapshot is the per-session worker-call budget exposed in list_assets
// and in every recoverable error/envelope. It is a live snapshot: used is the
// number of calls already reserved on the session.
type budgetSnapshot struct {
	Used      int `json:"used"`
	Max       int `json:"max"`
	Remaining int `json:"remaining"`
	// Scope states the lifetime boundary of the counter.
	Scope string `json:"scope"`
	// ModeMaxWorkerCalls exposes lower per-mode ceilings while Used remains a
	// shared per-session count across all modes.
	ModeMaxWorkerCalls map[string]int `json:"mode_max_worker_calls,omitempty"`
	// ReservationSeq is this call's own reservation number (1-based) and is
	// only populated on l2_worker_run terminal frames. It lets a caller tell
	// its sequence apart from the live shared used count under concurrency.
	ReservationSeq int `json:"reservation_seq,omitempty"`
}

func budgetOf(used, maxCalls int) budgetSnapshot {
	remaining := maxCalls - used
	if remaining < 0 {
		remaining = 0
	}
	return budgetSnapshot{Used: used, Max: maxCalls, Remaining: remaining, Scope: BudgetScopeDaemonProcess}
}

func budgetPtr(b budgetSnapshot) *budgetSnapshot { return &b }

// modeDeniedProblem builds the MODE_DENIED envelope carrying exactly the
// modes the target asset allows (from its configuration).
func (s *Server) modeDeniedProblem(ref string, allowedModes []string, ctx context.Context) *argumentProblem {
	return recoveryProblem("MODE_DENIED", "mode", "MODE_NOT_ALLOWED_FOR_ASSET").
		withAllowed(allowedModes...).
		withAction(actionUseAllowedModes).
		withHint("Choose one of the allowed_modes for this asset_ref from list_assets and retry.").
		withBudget(s.currentBudget(ctx))
}

// currentBudget reads the session budget without reserving a call. Sessions
// created outside ServeStdio (direct HandleMessage tests) still carry one via
// withSession; a missing session reports used=0 rather than inventing state.
func (s *Server) currentBudget(ctx context.Context) budgetSnapshot {
	max := s.sidecarMaxWorkerCalls()
	budget := budgetOf(currentWorkerCalls(ctx), max)
	budget.ModeMaxWorkerCalls = s.modeWorkerLimits()
	return budget
}

// terminalBudget builds the worker_budget for an l2_worker_run terminal frame
// (success or error). used/remaining are read from the shared live counter at
// assembly time, so under concurrency they reflect every reservation made so
// far; reservation_seq preserves this call's own reservation number. Without a
// session there is no shared counter, so used falls back to the reservation
// sequence to avoid reporting 0 for a call that reserved locally.
func (s *Server) terminalBudget(ctx context.Context, reservationSeq int) budgetSnapshot {
	return s.terminalBudgetForMode(ctx, reservationSeq, "")
}

func (s *Server) terminalBudgetForMode(ctx context.Context, reservationSeq int, mode string) budgetSnapshot {
	maxCalls := s.sidecarMaxWorkerCallsForMode(mode)
	if sess, ok := ctx.Value(sessionKey{}).(*session); ok && sess != nil {
		b := s.currentBudget(ctx)
		b.Max = maxCalls
		b.Remaining = max(maxCalls-b.Used, 0)
		b.ModeMaxWorkerCalls = s.modeWorkerLimits()
		b.ReservationSeq = reservationSeq
		return b
	}
	used := reservationSeq
	return budgetSnapshot{
		Used:           used,
		Max:            maxCalls,
		Remaining:      max(maxCalls-used, 0),
		Scope:          BudgetScopeDaemonProcess,
		ReservationSeq: reservationSeq,
	}
}

func currentWorkerCalls(ctx context.Context) int {
	sess, ok := ctx.Value(sessionKey{}).(*session)
	if !ok || sess == nil {
		return 0
	}
	sess.mu.Lock()
	budget, calls := sess.budget, sess.workerCalls
	sess.mu.Unlock()
	// A session bound to a bridge instance spends the shared instance budget,
	// so the live view must read it (it also survives reconnects).
	if budget != nil {
		budget.mu.Lock()
		defer budget.mu.Unlock()
		return budget.calls
	}
	return calls
}

// compactRecovery is the small JSON object appended to content[]. It exists so
// old MCP clients that ignore structuredContent still receive actionable
// recovery data. It carries ONLY safe vocabulary: machine codes, fixed enum
// values, registered asset_ref handles and field names — never user text,
// paths, URLs or values.
type compactRecovery struct {
	Code         string          `json:"code"`
	Field        string          `json:"field,omitempty"`
	Reason       string          `json:"reason,omitempty"`
	Allowed      []string        `json:"allowed,omitempty"`
	Recoverable  bool            `json:"recoverable"`
	NextAction   string          `json:"next_action,omitempty"`
	WorkerBudget *budgetSnapshot `json:"worker_budget,omitempty"`
}

func compactRecoveryJSON(p *argumentProblem) string {
	if p == nil || p.Code == "" {
		return ""
	}
	cr := compactRecovery{
		Code:         p.Code,
		Field:        p.Field,
		Reason:       p.Reason,
		Allowed:      p.Allowed,
		Recoverable:  p.Recoverable,
		NextAction:   p.NextAction,
		WorkerBudget: p.WorkerBudget,
	}
	raw, err := json.Marshal(cr)
	if err != nil {
		return ""
	}
	return string(raw)
}

// recoveryProblem is the shared constructor for every structured tool error
// on BOTH the in-process server path and the stdio bridge preflight path, so
// the two surfaces can never drift into different error shapes.
func recoveryProblem(code, field, reason string) *argumentProblem {
	return &argumentProblem{
		Code:        code,
		ErrorCode:   code,
		Field:       field,
		Reason:      reason,
		Recoverable: true,
	}
}

func (p *argumentProblem) withAllowed(allowed ...string) *argumentProblem {
	p.Allowed = allowed
	return p
}

func (p *argumentProblem) withAction(action string) *argumentProblem {
	p.NextAction = action
	return p
}

func (p *argumentProblem) withHint(hint string) *argumentProblem {
	p.Hint = hint
	return p
}

func (p *argumentProblem) withBudget(b budgetSnapshot) *argumentProblem {
	p.WorkerBudget = &b
	return p
}

func (p *argumentProblem) markNonRecoverable() *argumentProblem {
	p.Recoverable = false
	return p
}

// Recovery actions are fixed machine vocabulary shared by server and bridge.
const (
	actionRewriteField     = "rewrite_the_named_field_and_retry"
	actionOmitPool         = "omit_pool"
	actionFinishReportGaps = "stop_dispatching_and_report_gaps"
	actionUseListAssets    = "call_list_assets_and_pick_a_registered_asset_ref"
	actionUseAllowedModes  = "choose_an_allowed_mode_for_this_asset"
	actionTrimInput        = "shorten_the_named_field_within_the_limit"
)
