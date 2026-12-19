package auditlog

import (
	"bufio"
	"encoding/json"
	"io"
	"math"
	"sort"
	"strings"
	"time"
)

// LatencyStats summarizes duration_ms samples.
type LatencyStats struct {
	Count int   `json:"count"`
	AvgMS int64 `json:"avg_ms"`
	P50MS int64 `json:"p50_ms"`
	P90MS int64 `json:"p90_ms"`
	P99MS int64 `json:"p99_ms"`
	MaxMS int64 `json:"max_ms"`
}

// RedactionStats summarizes gate verdicts and rewrite retries.
type RedactionStats struct {
	Verdicts         int     `json:"verdicts"`
	BlockedVerdicts  int     `json:"blocked_verdicts"`
	BlockRate        float64 `json:"block_rate"`
	RunsWithRewrites int     `json:"runs_with_rewrites"`
	RewriteRounds    int     `json:"rewrite_rounds"`
	RetryRate        float64 `json:"retry_rate"`
}

// Stats is the aggregated view of a JSONL event log.
type Stats struct {
	Since           string         `json:"since,omitempty"`
	LinesRead       int            `json:"lines_read"`
	ParseErrors     int            `json:"parse_errors"`
	EventsByKind    map[string]int `json:"events_by_kind"`
	WorkerRuns      int            `json:"worker_runs"`
	ByMode          map[string]int `json:"by_mode"`
	ByResult        map[string]int `json:"by_result"`
	ByDecision      map[string]int `json:"by_decision"`
	Latency         LatencyStats   `json:"latency_ms"`
	ConcurrencyPeak int            `json:"concurrency_peak"`
	Redaction       RedactionStats `json:"redaction"`
	FallbackRuns    int            `json:"fallback_runs"`
	FallbackRate    float64        `json:"fallback_rate"`
	// CancelledRuns counts worker_run events with result=cancelled. It is an
	// independent dimension: cancellations stay inside WorkerRuns/ByResult but
	// are never counted as by_result.error.
	CancelledRuns int `json:"cancelled_runs"`
	// CircuitOpens/BudgetExceeded are derived ONLY from security_decision
	// events (ByDecision). A single rejection emits both a security_decision
	// and a worker_run, so counting either scalar from both sources double
	// counts every rejection.
	CircuitOpens   int `json:"circuit_open_decisions"`
	BudgetExceeded int `json:"budget_exceeded"`
}

type interval struct {
	start time.Time
	end   time.Time
}

// Summarize reads JSONL events from r and aggregates them. When since is
// non-zero, events whose ts precede it are excluded. Malformed lines are
// counted but never abort aggregation.
func Summarize(r io.Reader, since time.Time) Stats {
	s := Stats{
		EventsByKind: map[string]int{},
		ByMode:       map[string]int{},
		ByResult:     map[string]int{},
		ByDecision:   map[string]int{},
	}
	if !since.IsZero() {
		s.Since = since.UTC().Format(time.RFC3339)
	}
	var durations []int64
	var intervals []interval
	var concurrencyFieldMax int64

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		s.LinesRead++
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			s.ParseErrors++
			continue
		}
		ts, _ := ev["ts"].(string)
		if !since.IsZero() && !tsAllowed(ts, since) {
			continue
		}
		kind, _ := ev["event"].(string)
		if kind == "" {
			kind = "unknown"
		}
		s.EventsByKind[kind]++

		switch kind {
		case EventWorkerRun:
			s.WorkerRuns++
			mode, _ := ev["mode"].(string)
			if mode == "" {
				mode = "unknown"
			}
			s.ByMode[mode]++
			result, _ := ev["result"].(string)
			if result == "" {
				result = ResultError
			}
			s.ByResult[result]++
			if d := asInt64(ev["duration_ms"]); d > 0 {
				durations = append(durations, d)
			}
			if c := asInt64(ev["concurrency"]); c > concurrencyFieldMax {
				concurrencyFieldMax = c
			}
			if peak := asInt64(ev["concurrency_peak"]); peak > concurrencyFieldMax {
				concurrencyFieldMax = peak
			}
			if started, ok := ev["started_at"].(string); ok {
				if st, err := time.Parse(time.RFC3339Nano, started); err == nil {
					d := time.Duration(asInt64(ev["duration_ms"])) * time.Millisecond
					if d > 0 {
						intervals = append(intervals, interval{start: st, end: st.Add(d)})
					}
				}
			}
			if asBool(ev["fallback"]) {
				s.FallbackRuns++
			}
			if rw := asInt64(ev["rewrites"]); rw > 0 {
				s.Redaction.RunsWithRewrites++
			}
		case EventRedactionVerdict:
			s.Redaction.Verdicts++
			if !asBool(ev["passed"]) {
				s.Redaction.BlockedVerdicts++
			}
			if asBool(ev["is_rewrite"]) {
				// A verdict on a rewrite round is a retry round.
				s.Redaction.RewriteRounds++
			}
		case EventSecurityDecision:
			decision, _ := ev["decision"].(string)
			if decision == "" {
				decision = "unknown"
			}
			s.ByDecision[decision]++
		case EventPoolFallback:
			// Counted by kind above; the per-run fallback flag on worker_run
			// is the single denominator source so a fallback is not double
			// counted when both events are present.
		}
	}
	if err := scanner.Err(); err != nil {
		s.ParseErrors++
	}

	s.Latency = latencyStats(durations)
	s.ConcurrencyPeak = max(int(concurrencyFieldMax), peakOverlap(intervals))
	// Single authoritative sources, computed once after the full scan so the
	// paired worker_run + security_decision emission of one rejection counts
	// exactly once. Historical logs that predate the paired emission are read
	// correctly because the decision event alone drives these scalars.
	s.CircuitOpens = s.ByDecision[DecisionCircuitOpen]
	s.BudgetExceeded = s.ByDecision[DecisionBudgetExceeded]
	s.CancelledRuns = s.ByResult[ResultCancelled]
	if s.WorkerRuns > 0 {
		s.Redaction.RetryRate = float64(s.Redaction.RunsWithRewrites) / float64(s.WorkerRuns)
		s.FallbackRate = float64(s.FallbackRuns) / float64(s.WorkerRuns)
	}
	if s.Redaction.Verdicts > 0 {
		s.Redaction.BlockRate = float64(s.Redaction.BlockedVerdicts) / float64(s.Redaction.Verdicts)
	}
	return s
}

func tsAllowed(ts string, since time.Time) bool {
	if ts == "" {
		return true
	}
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return true
	}
	return !t.Before(since)
}

func latencyStats(values []int64) LatencyStats {
	if len(values) == 0 {
		return LatencyStats{}
	}
	sorted := append([]int64(nil), values...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	var sum int64
	for _, v := range sorted {
		sum += v
	}
	return LatencyStats{
		Count: len(sorted),
		AvgMS: sum / int64(len(sorted)),
		P50MS: percentile(sorted, 0.50),
		P90MS: percentile(sorted, 0.90),
		P99MS: percentile(sorted, 0.99),
		MaxMS: sorted[len(sorted)-1],
	}
}

func percentile(sorted []int64, p float64) int64 {
	if len(sorted) == 1 {
		return sorted[0]
	}
	// Nearest-rank: ceil(p*n)-1 (0-based), so p90 with two samples selects
	// the larger sample instead of the floor of the fractional index.
	rank := int(math.Ceil(p*float64(len(sorted)))) - 1
	if rank < 0 {
		rank = 0
	}
	if rank >= len(sorted) {
		rank = len(sorted) - 1
	}
	return sorted[rank]
}

// peakOverlap computes the maximum number of intervals active at once via a
// sweep over start/end events. End events are ordered before starts at the
// same instant, which avoids counting a completed call and a starting call
// as overlapping when they only touch at a boundary.
func peakOverlap(intervals []interval) int {
	if len(intervals) == 0 {
		return 0
	}
	type point struct {
		t     time.Time
		delta int
	}
	points := make([]point, 0, len(intervals)*2)
	for _, in := range intervals {
		points = append(points, point{in.start, +1}, point{in.end, -1})
	}
	sort.Slice(points, func(i, j int) bool {
		if points[i].t.Equal(points[j].t) {
			return points[i].delta < points[j].delta // -1 (end) first
		}
		return points[i].t.Before(points[j].t)
	})
	active, peak := 0, 0
	for _, p := range points {
		active += p.delta
		if active > peak {
			peak = active
		}
	}
	return peak
}

func asInt64(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case float32:
		return int64(n)
	case int:
		return int64(n)
	case int64:
		return n
	case json.Number:
		i, _ := n.Int64()
		return i
	}
	return 0
}

func asBool(v any) bool {
	b, _ := v.(bool)
	return b
}
