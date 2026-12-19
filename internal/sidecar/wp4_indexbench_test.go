package sidecar

import (
	"context"
	"encoding/json"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// TestWP4OdeBench is the env-gated real-repo measurement harness for WP4.
// It is skipped unless BENCH_MODE is set, so the default `go test ./...`
// stays hermetic. Modes:
//
//	wp4cold   : one cold production-path build (fresh Worker/cache)
//	wp4contend: N concurrent production-path builds (singleflight check)
//	wp4budget : direct redaction planner tier (e.g. 64 MiB) on real metadata
//
// Output JSON is written to BENCH_OUT when set. Read-only against the repo.
func TestWP4OdeBench(t *testing.T) {
	mode := os.Getenv("BENCH_MODE")
	if mode == "" {
		t.Skip("BENCH_MODE unset")
	}
	repo := os.Getenv("BENCH_REPO")
	if repo == "" {
		t.Fatal("BENCH_REPO required")
	}
	out := os.Getenv("BENCH_OUT")
	writeJSON := func(v any) {
		if out == "" {
			return
		}
		b, _ := json.MarshalIndent(v, "", "  ")
		if err := os.WriteFile(out, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	switch mode {
	case "wp4cold":
		runWP4Cold(t, repo, writeJSON)
	case "wp4contend":
		runWP4Contend(t, repo, writeJSON)
	case "wp4budget":
		runWP4Budget(t, repo, writeJSON)
	case "wp4fresh":
		runWP4Fresh(t, repo, writeJSON)
	default:
		t.Fatalf("unknown BENCH_MODE %q", mode)
	}
}

func runWP4Fresh(t *testing.T, repo string, writeJSON func(any)) {
	disc := discoverRepoIndexCandidates(repo)
	f := evaluateIndexFreshness(context.Background(), disc)
	rep := map[string]any{
		"mode": "wp4fresh", "repo": repo,
		"candidates":    len(disc.Candidates),
		"walk_failures": disc.WalkFailures,
		"nested_git":    disc.NestedGit,
		"fresh_clean":   f.clean, "reason": f.reason,
		"git_root": f.gitRoot, "tree_oid": f.treeOID,
	}
	writeJSON(rep)
	t.Logf("WP4FRESH candidates=%d clean=%v reason=%s", len(disc.Candidates), f.clean, f.reason)
}

func wp4VmhwmKiB() int64 {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return -1
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "VmHWM:") {
			f := strings.Fields(line)
			if len(f) >= 2 {
				v, _ := strconv.ParseInt(f[1], 10, 64)
				return v
			}
		}
	}
	return -1
}

func runWP4Cold(t *testing.T, repo string, writeJSON func(any)) {
	cfg := config.Default()
	w := NewWorker(cfg, nil, nil, nil, nil)
	ctx := context.Background()
	req := mcp.SidecarWorkerRequest{Mode: "research", TargetPath: repo}

	walkStart := time.Now()
	disc := discoverRepoIndexCandidates(repo)
	walkMS := time.Since(walkStart).Milliseconds()
	if p := os.Getenv("BENCH_CANDIDATES_OUT"); p != "" {
		b, err := json.MarshalIndent(map[string]any{
			"candidates":    disc.Candidates,
			"walk_failures": disc.WalkFailures,
		}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)

	st := time.Now()
	gate, prep, _ := w.buildRepoGate(ctx, req, disc)
	status := prep.status
	buildMS := time.Since(st).Milliseconds()
	stats := gate.IndexStats()

	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)

	rep := map[string]any{
		"mode": "wp4cold", "repo": repo, "cache_status": status,
		"walk_ms":         walkMS,
		"build_ms":        buildMS,
		"vm_hwm_kib":      wp4VmhwmKiB(),
		"vm_hwm_mib":      float64(wp4VmhwmKiB()) / 1024,
		"total_alloc_mib": float64(after.TotalAlloc) / 1024 / 1024,
		"heap_alloc_mib":  float64(after.HeapAlloc) / 1024 / 1024,
		"heap_sys_mib":    float64(after.HeapSys) / 1024 / 1024,
		"heap_objects":    after.HeapObjects,
		"build_count":     w.indexCache.BuildCount(),
		"stats":           stats,
		"discovery": map[string]any{
			"candidates":    len(disc.Candidates),
			"walk_failures": disc.WalkFailures,
			"nested_git":    disc.NestedGit,
		},
		"environment": map[string]any{"go": runtime.Version(), "num_cpu": runtime.NumCPU()},
	}
	writeJSON(rep)
	t.Logf("WP4COLD %s status=%s build=%dms walk=%dms rssHWM=%.0fMiB stats=%+v",
		repo, status, buildMS, walkMS, float64(wp4VmhwmKiB())/1024, stats)
}

func runWP4Contend(t *testing.T, repo string, writeJSON func(any)) {
	n, _ := strconv.Atoi(os.Getenv("BENCH_CONCURRENCY"))
	if n <= 0 {
		n = 32
	}
	cfg := config.Default()
	w := NewWorker(cfg, nil, nil, nil, nil)
	ctx := context.Background()
	req := mcp.SidecarWorkerRequest{Mode: "research", TargetPath: repo}

	// One discovery for the timing baseline; each call still does its own
	// production freshness check and (on the leader) build.
	disc := discoverRepoIndexCandidates(repo)

	var wg sync.WaitGroup
	durs := make([]time.Duration, n)
	statuses := make([]string, n)
	start := time.Now()
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			st := time.Now()
			g, prep, _ := w.buildRepoGate(ctx, req, disc)
			status := prep.status
			durs[i] = time.Since(st)
			statuses[i] = status
			_ = g.IndexStats()
		}(i)
	}
	wg.Wait()
	wall := time.Since(start)

	ms := make([]float64, n)
	for i, d := range durs {
		ms[i] = float64(d.Microseconds()) / 1000
	}
	sort.Float64s(ms)
	statusCount := map[string]int{}
	for _, s := range statuses {
		statusCount[s]++
	}
	rssKiB := wp4VmhwmKiB()
	rep := map[string]any{
		"mode": "wp4contend", "repo": repo, "concurrency": n,
		"wall_ms":     float64(wall.Microseconds()) / 1000,
		"build_count": w.indexCache.BuildCount(),
		"hit_count":   w.indexCache.HitCount(),
		"coalesced":   w.indexCache.CoalescedCount(),
		"statuses":    statusCount,
		"latency_ms": map[string]float64{
			"min_ms": ms[0], "p50_ms": wp4Pct(ms, 0.5), "p90_ms": wp4Pct(ms, 0.9),
			"p99_ms": wp4Pct(ms, 0.99), "max_ms": ms[n-1],
		},
		"rss": map[string]any{
			"vm_hwm_kib": rssKiB, "vm_hwm_mib": float64(rssKiB) / 1024,
		},
		"environment": map[string]any{"go": runtime.Version(), "num_cpu": runtime.NumCPU()},
	}
	writeJSON(rep)
	t.Logf("WP4CONTEND n=%d build=%d status=%v wall=%.0fms p99=%.1fms rssHWM=%.0fMiB",
		n, w.indexCache.BuildCount(), statusCount, float64(wall.Microseconds())/1000, wp4Pct(ms, .99), float64(rssKiB)/1024)
}

func runWP4Budget(t *testing.T, repo string, writeJSON func(any)) {
	totalMB, _ := strconv.ParseInt(os.Getenv("BENCH_TOTAL_MB"), 10, 64)
	if totalMB <= 0 {
		totalMB = 64
	}
	fileMB, _ := strconv.ParseInt(os.Getenv("BENCH_FILE_MB"), 10, 64)
	if fileMB <= 0 {
		fileMB = 4
	}
	disc := discoverRepoIndexCandidates(repo)
	plan := redaction.PlanIndexAllocation(disc.Candidates, totalMB<<20, fileMB<<20)
	type classTally struct {
		Class      string `json:"class"`
		Total      int    `json:"total"`
		Full       int    `json:"full"`
		Sampled    int    `json:"sampled"`
		Partial    int    `json:"partial"`
		Unindexed  int    `json:"unindexed"`
		AllocBytes int64  `json:"alloc_bytes"`
	}
	tallyMap := map[string]*classTally{}
	for _, fp := range plan.Files {
		cls := string(fp.Candidate.Class)
		tl := tallyMap[cls]
		if tl == nil {
			tl = &classTally{Class: cls}
			tallyMap[cls] = tl
		}
		tl.Total++
		tl.AllocBytes += fp.Alloc
		switch fp.State {
		case redaction.AllocFull:
			tl.Full++
		case redaction.AllocSampled:
			tl.Sampled++
		case redaction.AllocPartial:
			tl.Partial++
		case redaction.AllocUnindexed:
			tl.Unindexed++
		}
	}
	tallies := make([]classTally, 0, len(tallyMap))
	for _, tl := range tallyMap {
		tallies = append(tallies, *tl)
	}
	sort.Slice(tallies, func(i, j int) bool { return tallies[i].Class < tallies[j].Class })
	g := redaction.New(redaction.Config{
		Candidates:         disc.Candidates,
		WalkFailures:       disc.WalkFailures,
		MaxIndexFileBytes:  fileMB << 20,
		MaxIndexTotalBytes: totalMB << 20,
	})
	st := g.IndexStats()
	rep := map[string]any{
		"mode": "wp4budget", "repo": repo,
		"total_mb": totalMB, "file_mb": fileMB,
		"discovery": map[string]any{
			"candidates":    len(disc.Candidates),
			"walk_failures": disc.WalkFailures,
		},
		"plan_tallies": tallies,
		"plan_quotas":  map[string]int64{"data": plan.DataQuota, "source": plan.SourceQuota},
		"stats":        st,
		"rss":          map[string]any{"vm_hwm_mib": float64(wp4VmhwmKiB()) / 1024},
	}
	writeJSON(rep)
	t.Logf("WP4BUDGET %dMiB tallies=%+v stats=%+v", totalMB, tallies, st)
}

func wp4Pct(sorted []float64, q float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	i := int(float64(len(sorted)-1) * q)
	if i >= len(sorted) {
		i = len(sorted) - 1
	}
	return sorted[i]
}
