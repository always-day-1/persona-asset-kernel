package mcp

import (
	"context"
	"sync"
	"testing"
	"time"
)

// ---- W11: code-chain time admission before a hopeless cold start ----

func TestW11CodeChainPolicyFromEnv(t *testing.T) {
	env := func(kv map[string]string) func(string) (string, bool) {
		return func(k string) (string, bool) { v, ok := kv[k]; return v, ok }
	}
	sec := time.Second
	cases := []struct {
		name string
		kv   map[string]string
		want codeChainPolicy
	}{
		{name: "unset_is_off", kv: nil, want: codeChainPolicy{}},
		{name: "empty_is_off", kv: map[string]string{EnvCodeChainBudgetSeconds: " "}, want: codeChainPolicy{}},
		{name: "malformed_is_off", kv: map[string]string{EnvCodeChainBudgetSeconds: "40m"}, want: codeChainPolicy{}},
		{name: "negative_is_off", kv: map[string]string{EnvCodeChainBudgetSeconds: "-1"}, want: codeChainPolicy{}},
		{name: "over_range_is_off", kv: map[string]string{EnvCodeChainBudgetSeconds: "90000"}, want: codeChainPolicy{}},
		{name: "budget_with_defaults", kv: map[string]string{EnvCodeChainBudgetSeconds: "2400"},
			want: codeChainPolicy{budget: 2400 * sec, reserve: DefaultCodeChainReserveSeconds * sec, minCall: DefaultCodeChainMinCallSeconds * sec}},
		{name: "explicit_values", kv: map[string]string{EnvCodeChainBudgetSeconds: "2400", EnvCodeChainReserveSeconds: "400", EnvCodeChainMinCallSeconds: "0"},
			want: codeChainPolicy{budget: 2400 * sec, reserve: 400 * sec, minCall: 0}},
		{name: "malformed_optional_defaults", kv: map[string]string{EnvCodeChainBudgetSeconds: "2400", EnvCodeChainReserveSeconds: "x", EnvCodeChainMinCallSeconds: "-5"},
			want: codeChainPolicy{budget: 2400 * sec, reserve: DefaultCodeChainReserveSeconds * sec, minCall: DefaultCodeChainMinCallSeconds * sec}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := codeChainPolicyFromEnv(env(tc.kv)); got != tc.want {
				t.Fatalf("got %+v want %+v", got, tc.want)
			}
		})
	}
}

// Boundary: elapsed + min_call + reserve == budget is allowed; one second
// more is refused with the remaining worker time.
func TestW11CodeChainAdmissionBoundary(t *testing.T) {
	p := codeChainPolicy{budget: 1000 * time.Second, reserve: 400 * time.Second, minCall: 300 * time.Second}
	t0 := time.Unix(1_700_000_000, 0)
	var l codeChainLedger
	_, ok, done := l.allow("repo_main", t0, p)
	if !ok {
		t.Fatal("first call must be allowed")
	}
	done(t0.Add(300 * time.Second))
	snap, ok, done := l.allow("repo_main", t0.Add(400*time.Second), p)
	if !ok || snap.ElapsedSeconds != 300 || snap.RemainingSeconds != 300 {
		t.Fatalf("300+300+400 == 1000 must be allowed: ok=%v %+v", ok, snap)
	}
	done(t0.Add(401 * time.Second))
	snap, ok, _ = l.allow("repo_main", t0.Add(500*time.Second), p)
	if ok {
		t.Fatalf("301+300+400 > 1000 must be refused: %+v", snap)
	}
	want := codeChainSnapshot{BudgetSeconds: 1000, ElapsedSeconds: 301, ReserveSeconds: 400, MinCallSeconds: 300, RemainingSeconds: 299}
	if snap != want {
		t.Fatalf("snapshot %+v want %+v", snap, want)
	}
	if _, ok, _ := l.allow("repo_other", t0.Add(500*time.Second), p); !ok {
		t.Fatal("another asset keeps its own chain")
	}
	if _, ok, _ := l.allow("repo_main", t0.Add(9000*time.Second), p); ok {
		t.Fatal("idle time between calls is not refunded: only worker time counts and it never shrinks")
	}
}

// Overlapping calls count their busy-interval union, never the sum, and a
// running call is part of the elapsed time.
func TestW11CodeChainCountsBusyUnion(t *testing.T) {
	p := codeChainPolicy{budget: 10_000 * time.Second}
	t0 := time.Unix(1_700_000_000, 0)
	var l codeChainLedger
	_, _, a := l.allow("r", t0, p)
	_, _, b := l.allow("r", t0.Add(10*time.Second), p)
	snap, _, c := l.allow("r", t0.Add(50*time.Second), p)
	if snap.ElapsedSeconds != 50 {
		t.Fatalf("running calls must count: %+v", snap)
	}
	a(t0.Add(100 * time.Second))
	b(t0.Add(100 * time.Second))
	c(t0.Add(100 * time.Second))
	c(t0.Add(900 * time.Second)) // done is idempotent
	snap, _, _ = l.allow("r", t0.Add(200*time.Second), p)
	if snap.ElapsedSeconds != 100 {
		t.Fatalf("overlap must count once: %+v", snap)
	}
}

// A bridge-bound budget shares one ledger across reconnects.
func TestW11CodeChainLedgerFollowsBudgetScope(t *testing.T) {
	shared := &workerBudget{}
	a := context.WithValue(context.Background(), sessionKey{}, &session{budget: shared})
	b := context.WithValue(context.Background(), sessionKey{}, &session{budget: shared})
	if codeChainLedgerFor(a) != codeChainLedgerFor(b) || codeChainLedgerFor(a) != &shared.codeChains {
		t.Fatal("bridge-bound sessions must share the chain ledger")
	}
	c, d := withSession(context.Background()), withSession(context.Background())
	if codeChainLedgerFor(c) == codeChainLedgerFor(d) {
		t.Fatal("unbound connections keep separate ledgers")
	}
	if codeChainLedgerFor(context.Background()) != nil {
		t.Fatal("no session, no ledger")
	}
}

// End to end over stdio: with a 2400s chain, 400s reserve and 300s minimum
// call, two 1000s code calls run and the third cold start is refused before
// the worker starts, without spending a worker-call slot. research is not
// affected, and the default (unset) policy never refuses.
func TestW11CodeChainRefusesHopelessColdStartEndToEnd(t *testing.T) {
	run := func(t *testing.T, policy *codeChainPolicy) (*ctxWorker, []wireResp, wireResp) {
		var mu sync.Mutex
		now := time.Unix(1_700_000_000, 0)
		worker := &ctxWorker{run: func(_ context.Context, req SidecarWorkerRequest) (SidecarWorkerResult, error) {
			if req.Mode == "code" {
				mu.Lock()
				now = now.Add(1000 * time.Second)
				mu.Unlock()
			}
			return okPayload("核实完成"), nil
		}}
		srv := NewServer(newSidecarTestConfig(), nil, nil, worker)
		if policy != nil {
			srv.codeChain = *policy
		}
		srv.chainNow = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
		sess := startStdio(t, srv, nil)
		code := func(id int) map[string]any {
			m := workerCall(id, "implement")
			m["params"].(map[string]any)["arguments"].(map[string]any)["mode"] = "code"
			return m
		}
		var out []wireResp
		for i := 1; i <= 3; i++ {
			sess.send(t, code(i))
			out = append(out, sess.read(t, 1)...)
		}
		sess.send(t, workerCall(4, "inspect"))
		return worker, out, sess.read(t, 1)[0]
	}

	t.Setenv(EnvCodeChainBudgetSeconds, "")
	t.Run("policy_on", func(t *testing.T) {
		policy := codeChainPolicy{budget: 2400 * time.Second, reserve: 400 * time.Second, minCall: 300 * time.Second}
		worker, out, research := run(t, &policy)
		if out[0].code() != "OK" || out[1].code() != "OK" {
			t.Fatalf("first two code calls must run: %s %s", out[0].code(), out[1].code())
		}
		refused := out[2]
		sc := refused.Result.StructuredContent
		if refused.code() != "WORKER_CALL_BUDGET_EXCEEDED" || sc["reason"] != codeChainReason ||
			sc["next_action"] != actionFinishReportGaps || sc["recoverable"] == true {
			t.Fatalf("third call must be a hard chain-budget refusal: %s %+v", refused.code(), sc)
		}
		budget, _ := sc["worker_budget"].(map[string]any)
		chain, _ := budget["code_chain"].(map[string]any)
		want := map[string]float64{"budget_seconds": 2400, "elapsed_seconds": 2000, "l1_reserve_seconds": 400, "min_call_seconds": 300, "remaining_seconds": 0}
		for k, v := range want {
			if chain[k] != v {
				t.Fatalf("code_chain.%s=%v want %v (%+v)", k, chain[k], v, chain)
			}
		}
		if budget["used"].(float64) != 2 || budget["remaining"].(float64) != 3 {
			t.Fatalf("a refused cold start must not spend a worker slot: %+v", budget)
		}
		// two code runs plus the research call; the refused cold start never ran.
		if got := worker.started.Load(); got != 3 {
			t.Fatalf("worker started %d times, want 3 (refusal precedes the cold start)", got)
		}
		if research.code() != "OK" {
			t.Fatalf("research must not be gated by the code chain: %s", research.code())
		}
	})
	t.Run("policy_off_default", func(t *testing.T) {
		worker, out, _ := run(t, nil)
		for i, r := range out {
			if r.code() != "OK" {
				t.Fatalf("default policy must never refuse, call %d: %s", i+1, r.code())
			}
			if b, _ := r.Result.StructuredContent["worker_budget"].(map[string]any); b["code_chain"] != nil {
				t.Fatalf("code_chain must be absent on accepted frames: %+v", b)
			}
		}
		if worker.started.Load() != 4 {
			t.Fatalf("default policy ran %d worker calls, want 3 code + 1 research", worker.started.Load())
		}
	})
}
