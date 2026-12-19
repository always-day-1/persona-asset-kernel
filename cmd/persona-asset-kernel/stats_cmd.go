package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/auditlog"
)

func runStats(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("stats", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	logPath := fs.String("log", "", "path to the security/operations JSONL log")
	since := fs.String("since", "", "only events newer than this (Go duration like 24h, or 7d)")
	asJSON := fs.Bool("json", false, "emit machine-readable JSON")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return nil
		}
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	path := strings.TrimSpace(*logPath)
	if path == "" {
		path = strings.TrimSpace(os.Getenv("ASSET_KERNEL_SECURITY_LOG"))
	}
	if path == "" {
		return fmt.Errorf("--log is required (or set ASSET_KERNEL_SECURITY_LOG)")
	}

	var sinceTime time.Time
	if strings.TrimSpace(*since) != "" {
		d, err := parseSince(*since)
		if err != nil {
			return err
		}
		sinceTime = time.Now().Add(-d)
	}

	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open stats log %s: %w", path, err)
	}
	defer f.Close()
	stats := auditlog.Summarize(f, sinceTime)

	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(stats)
	}
	renderStatsHuman(out, &stats, path)
	return nil
}

// parseSince accepts Go durations (24h, 90m) and whole-day forms (7d, 30d).
func parseSince(raw string) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if strings.HasSuffix(raw, "d") {
		var days int
		if _, err := fmt.Sscanf(raw, "%dd", &days); err != nil || days <= 0 {
			return 0, fmt.Errorf("invalid --since %q (use a Go duration or Nd)", raw)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid --since %q (use a Go duration or Nd)", raw)
	}
	return d, nil
}

func renderStatsHuman(out io.Writer, s *auditlog.Stats, path string) {
	fmt.Fprintf(out, "asset-kernel stats — %s\n", path)
	if s.Since != "" {
		fmt.Fprintf(out, "since: %s\n", s.Since)
	}
	fmt.Fprintf(out, "lines=%d parse_errors=%d events=%v\n", s.LinesRead, s.ParseErrors, s.EventsByKind)
	fmt.Fprintf(out, "\nworker runs: %d (cancelled: %d)\n", s.WorkerRuns, s.CancelledRuns)
	if len(s.ByMode) > 0 {
		fmt.Fprintf(out, "  by mode: %s\n", formatCountMap(s.ByMode))
	}
	if len(s.ByResult) > 0 {
		fmt.Fprintf(out, "  by result: %s\n", formatCountMap(s.ByResult))
	}
	if s.Latency.Count > 0 {
		fmt.Fprintf(out, "  latency ms: avg=%d p50=%d p90=%d p99=%d max=%d (n=%d)\n",
			s.Latency.AvgMS, s.Latency.P50MS, s.Latency.P90MS, s.Latency.P99MS, s.Latency.MaxMS, s.Latency.Count)
	}
	fmt.Fprintf(out, "  concurrency peak: %d\n", s.ConcurrencyPeak)
	fmt.Fprintf(out, "  fallback runs: %d (%.1f%%)\n", s.FallbackRuns, s.FallbackRate*100)
	fmt.Fprintf(out, "  breaker-open decisions: %d; budget-exceeded: %d\n", s.CircuitOpens, s.BudgetExceeded)
	fmt.Fprintf(out, "\nredaction verdicts: %d, blocked: %d (%.1f%%)\n",
		s.Redaction.Verdicts, s.Redaction.BlockedVerdicts, s.Redaction.BlockRate*100)
	fmt.Fprintf(out, "  runs with rewrite: %d (retry rate %.1f%%), rewrite rounds: %d\n",
		s.Redaction.RunsWithRewrites, s.Redaction.RetryRate*100, s.Redaction.RewriteRounds)
	if len(s.ByDecision) > 0 {
		fmt.Fprintf(out, "\nsecurity decisions: %s\n", formatCountMap(s.ByDecision))
	}
}

func formatCountMap(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for i := 0; i < len(keys); i++ {
		for j := i + 1; j < len(keys); j++ {
			if keys[j] < keys[i] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, m[k]))
	}
	return strings.Join(parts, ", ")
}
