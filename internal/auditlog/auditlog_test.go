package auditlog

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLoggerConcurrentWritesAreCompleteLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "security.jsonl")
	l, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	const goroutines = 32
	const perG = 50
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < perG; i++ {
				_ = l.Emit(map[string]any{
					"event": EventWorkerRun,
					"mode":  "research",
					"i":     g*perG + i,
				})
			}
		}(g)
	}
	wg.Wait()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("log mode must be 0600, got %o", info.Mode().Perm())
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			t.Fatal("blank line in log")
		}
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("torn/non-JSON line %q: %v", line, err)
		}
		n++
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if want := goroutines * perG; n != want {
		t.Fatalf("expected %d complete lines, got %d", want, n)
	}
}

func TestNewEmptyPathDiscards(t *testing.T) {
	l, err := New("")
	if err != nil || l.Enabled() {
		t.Fatalf("empty path should yield disabled logger, err=%v", err)
	}
	if err := l.Emit(map[string]any{"event": "x"}); err != nil {
		t.Fatal(err)
	}
	_, _, leave := l.EnterRun()
	leave()
}

func TestSummarizeAggregatesLatencyConcurrencyAndRates(t *testing.T) {
	base := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	lines := []map[string]any{
		{
			"event": EventWorkerRun, "mode": "research", "asset_ref": "a", "result": ResultOK,
			"started_at": base.Format(time.RFC3339Nano), "duration_ms": float64(100),
			"concurrency": float64(1), "attempts": float64(1), "rewrites": float64(0), "fallback": false,
		},
		{
			"event": EventWorkerRun, "mode": "code", "asset_ref": "b", "result": ResultBlocked,
			"started_at": base.Add(50 * time.Millisecond).Format(time.RFC3339Nano), "duration_ms": float64(200),
			"concurrency": float64(2), "attempts": float64(3), "rewrites": float64(2), "fallback": true,
		},
		{
			"event": EventWorkerRun, "mode": "code", "asset_ref": "c", "result": ResultOK,
			"started_at": base.Add(300 * time.Millisecond).Format(time.RFC3339Nano), "duration_ms": float64(400),
			"concurrency": float64(1), "attempts": float64(1), "rewrites": float64(0), "fallback": false,
		},
		{"event": EventRedactionVerdict, "passed": false, "is_rewrite": true},
		{"event": EventRedactionVerdict, "passed": false, "is_rewrite": true},
		{"event": EventRedactionVerdict, "passed": true},
		{"event": EventSecurityDecision, "decision": DecisionCircuitOpen},
		{"event": EventSecurityDecision, "decision": DecisionBudgetExceeded},
		{"event": EventPoolFallback, "from_pool": "p1", "to_pool": "p2"},
	}
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	for _, ev := range lines {
		if err := enc.Encode(ev); err != nil {
			t.Fatal(err)
		}
	}
	s := Summarize(strings.NewReader(buf.String()), time.Time{})
	if s.WorkerRuns != 3 {
		t.Fatalf("worker runs=%d", s.WorkerRuns)
	}
	if s.ByMode["code"] != 2 || s.ByMode["research"] != 1 {
		t.Fatalf("bad mode breakdown %v", s.ByMode)
	}
	if s.ByResult[ResultBlocked] != 1 {
		t.Fatalf("bad result breakdown %v", s.ByResult)
	}
	if s.Latency.Count != 3 || s.Latency.MaxMS != 400 || s.Latency.AvgMS != 233 {
		t.Fatalf("bad latency %+v", s.Latency)
	}
	// Intervals [0,100ms], [50,250ms], [300,700ms] => overlap peak 2.
	if s.ConcurrencyPeak != 2 {
		t.Fatalf("concurrency peak=%d want 2", s.ConcurrencyPeak)
	}
	if s.FallbackRuns != 1 || s.FallbackRate < 0.33 || s.FallbackRate > 0.34 {
		t.Fatalf("fallback rate wrong: %d %.3f", s.FallbackRuns, s.FallbackRate)
	}
	if s.Redaction.Verdicts != 3 || s.Redaction.BlockedVerdicts != 2 {
		t.Fatalf("redaction summary wrong %+v", s.Redaction)
	}
	if s.Redaction.RetryRate != 1.0/3.0 {
		t.Fatalf("retry rate wrong %.3f", s.Redaction.RetryRate)
	}
	if s.CircuitOpens != 1 || s.BudgetExceeded != 1 {
		t.Fatalf("decisions wrong circuit=%d budget=%d", s.CircuitOpens, s.BudgetExceeded)
	}
	if s.ParseErrors != 0 {
		t.Fatalf("parse errors %d", s.ParseErrors)
	}
}

func TestSummarizeSinceFilterAndCorruptLines(t *testing.T) {
	old := time.Now().Add(-48 * time.Hour).UTC().Format(time.RFC3339Nano)
	recent := time.Now().UTC().Format(time.RFC3339Nano)
	content := `{"event":"worker_run","ts":"` + old + `","duration_ms":10}
not-json
{"event":"worker_run","ts":"` + recent + `","duration_ms":20}
`
	s := Summarize(strings.NewReader(content), time.Now().Add(-24*time.Hour))
	if s.WorkerRuns != 1 {
		t.Fatalf("since filter should keep 1 run, got %d", s.WorkerRuns)
	}
	if s.ParseErrors != 1 {
		t.Fatalf("corrupt line should be counted, got %d", s.ParseErrors)
	}
	if s.Latency.MaxMS != 20 {
		t.Fatalf("latency should reflect recent run, got %+v", s.Latency)
	}
}

func TestSanitizeErrorCode(t *testing.T) {
	cases := map[string]string{
		"OUTBOUND_REDACTION_BLOCKED: detail": "OUTBOUND_REDACTION_BLOCKED",
		"KERNEL_ERROR":                       "KERNEL_ERROR",
		"some prose with path /secret/x":     "KERNEL_ERROR",
		"":                                   "KERNEL_ERROR",
	}
	for in, want := range cases {
		if got := SanitizeErrorCode(in); got != want {
			t.Errorf("SanitizeErrorCode(%q)=%q want %q", in, got, want)
		}
	}
}
