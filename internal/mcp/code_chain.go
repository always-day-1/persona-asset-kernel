package mcp

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Code-chain admission bounds the total L2 time one L1 session spends on
// serial mode=code calls against one asset. Each call is a cold agent start
// on the same worktree, so a chain that has already used most of the
// caller's end-to-end budget cannot finish another call and still leave the
// caller time for its final answer. Admission refuses that call before the
// cold start with the existing hard budget code and the remaining time.
//
// The policy is off unless ASSET_KERNEL_CODE_CHAIN_BUDGET_SECONDS is set
// (it is a host/evaluation setting, not a config.yaml key), so the default
// product behavior is unchanged.
const (
	EnvCodeChainBudgetSeconds  = "ASSET_KERNEL_CODE_CHAIN_BUDGET_SECONDS"
	EnvCodeChainReserveSeconds = "ASSET_KERNEL_CODE_CHAIN_L1_RESERVE_SECONDS"
	EnvCodeChainMinCallSeconds = "ASSET_KERNEL_CODE_CHAIN_MIN_CALL_SECONDS"

	DefaultCodeChainReserveSeconds = 300
	DefaultCodeChainMinCallSeconds = 300
	maxCodeChainSeconds            = 24 * 60 * 60

	// codeChainReason is the reason of the WORKER_CALL_BUDGET_EXCEEDED
	// envelope when the time budget, not the call count, is exhausted.
	codeChainReason = "CODE_CHAIN_TIME_BUDGET"
)

type codeChainPolicy struct {
	budget  time.Duration
	reserve time.Duration
	minCall time.Duration
}

func (p codeChainPolicy) enabled() bool { return p.budget > 0 }

// codeChainPolicyFromEnv reads the admission policy. An unset, malformed or
// out-of-range budget disables admission; malformed optional values fall
// back to their defaults.
func codeChainPolicyFromEnv(lookup func(string) (string, bool)) codeChainPolicy {
	seconds := func(key string, def int) (int, bool) {
		raw, ok := lookup(key)
		if !ok || strings.TrimSpace(raw) == "" {
			return def, false
		}
		n, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || n < 0 || n > maxCodeChainSeconds {
			return def, false
		}
		return n, true
	}
	budget, ok := seconds(EnvCodeChainBudgetSeconds, 0)
	if !ok || budget <= 0 {
		return codeChainPolicy{}
	}
	reserve, _ := seconds(EnvCodeChainReserveSeconds, DefaultCodeChainReserveSeconds)
	minCall, _ := seconds(EnvCodeChainMinCallSeconds, DefaultCodeChainMinCallSeconds)
	return codeChainPolicy{
		budget:  time.Duration(budget) * time.Second,
		reserve: time.Duration(reserve) * time.Second,
		minCall: time.Duration(minCall) * time.Second,
	}
}

// codeChainSnapshot is the content-free time budget of one session/asset
// chain, attached to the worker_budget of a refused call.
type codeChainSnapshot struct {
	BudgetSeconds    int `json:"budget_seconds"`
	ElapsedSeconds   int `json:"elapsed_seconds"`
	ReserveSeconds   int `json:"l1_reserve_seconds"`
	MinCallSeconds   int `json:"min_call_seconds"`
	RemainingSeconds int `json:"remaining_seconds"`
}

// codeChainLedger tracks, per asset, the union of the intervals in which a
// code worker of this session was running. Serial calls add their full
// duration; overlapping calls are never double counted.
type codeChainLedger struct {
	mu     sync.Mutex
	assets map[string]*codeChainState
}

type codeChainState struct {
	used      time.Duration
	running   int
	busySince time.Time
}

func (st *codeChainState) elapsed(now time.Time) time.Duration {
	if st == nil {
		return 0
	}
	d := st.used
	if st.running > 0 && now.After(st.busySince) {
		d += now.Sub(st.busySince)
	}
	return d
}

func chainSnapshot(p codeChainPolicy, elapsed time.Duration) codeChainSnapshot {
	remaining := p.budget - p.reserve - elapsed
	if remaining < 0 {
		remaining = 0
	}
	return codeChainSnapshot{
		BudgetSeconds:    int(p.budget / time.Second),
		ElapsedSeconds:   int(elapsed / time.Second),
		ReserveSeconds:   int(p.reserve / time.Second),
		MinCallSeconds:   int(p.minCall / time.Second),
		RemainingSeconds: int(remaining / time.Second),
	}
}

// allow decides one code call at now. A call is refused when the chain's
// elapsed time plus the smallest useful call plus the caller's final-answer
// reserve would exceed the budget. An allowed call is accounted as running
// until done is called with its end time.
func (l *codeChainLedger) allow(asset string, now time.Time, p codeChainPolicy) (codeChainSnapshot, bool, func(time.Time)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.assets == nil {
		l.assets = map[string]*codeChainState{}
	}
	st := l.assets[asset]
	if st == nil {
		st = &codeChainState{}
		l.assets[asset] = st
	}
	elapsed := st.elapsed(now)
	snap := chainSnapshot(p, elapsed)
	if elapsed+p.minCall+p.reserve > p.budget {
		return snap, false, func(time.Time) {}
	}
	if st.running == 0 {
		st.busySince = now
	}
	st.running++
	var once sync.Once
	return snap, true, func(end time.Time) {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			st.running--
			if st.running == 0 && end.After(st.busySince) {
				st.used += end.Sub(st.busySince)
			}
		})
	}
}

// codeChainLedgerFor returns the ledger of the caller's budget scope: the
// shared bridge-instance budget when bound (it survives reconnects), else
// the connection session. Without a session there is no chain to account.
func codeChainLedgerFor(ctx context.Context) *codeChainLedger {
	sess, ok := ctx.Value(sessionKey{}).(*session)
	if !ok || sess == nil {
		return nil
	}
	sess.mu.Lock()
	budget := sess.budget
	sess.mu.Unlock()
	if budget != nil {
		return &budget.codeChains
	}
	return &sess.codeChains
}

func (s *Server) chainClock() time.Time {
	if s.chainNow != nil {
		return s.chainNow()
	}
	return time.Now()
}

// allowCodeChain applies the code-chain policy to one l2_worker_run. It
// returns a structured budget problem for a refused call, or a done func
// (possibly a no-op) to account an allowed call's end.
func (s *Server) allowCodeChain(ctx context.Context, mode, assetRef string, maxCalls int) (func(), *argumentProblem) {
	noop := func() {}
	if mode != "code" || !s.codeChain.enabled() {
		return noop, nil
	}
	ledger := codeChainLedgerFor(ctx)
	if ledger == nil {
		return noop, nil
	}
	snap, ok, done := ledger.allow(assetRef, s.chainClock(), s.codeChain)
	if !ok {
		budget := budgetOf(currentWorkerCalls(ctx), maxCalls)
		budget.ModeMaxWorkerCalls = s.modeWorkerLimits()
		budget.CodeChain = &snap
		return noop, recoveryProblem("WORKER_CALL_BUDGET_EXCEEDED", "worker_budget", codeChainReason).
			markNonRecoverable().
			withAction(actionFinishReportGaps).
			withHint("The code-chain time budget for this asset cannot fit another worker call plus the final-answer reserve; finish with the evidence and gaps already collected.").
			withBudget(budget)
	}
	return func() { done(s.chainClock()) }, nil
}
