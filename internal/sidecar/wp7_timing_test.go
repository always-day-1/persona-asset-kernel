package sidecar

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/runid"
)

func writeWP7Repo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"internal/pay/refund.go": "package pay\n\n// Refund handles refunds.\nfunc Refund(id string) error {\n\tif id == \"\" {\n\t\treturn errInvalid\n\t}\n\treturn nil\n}\n",
		"internal/pay/charge.go": "package pay\n\nfunc Charge(amount int) error {\n\treturn validate(amount)\n}\n",
		"README.md":              "# Pay\n\nPayment and refund flows.\n",
	}
	for name, content := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestWP7ResearchTimingSegmentsAndReceipt(t *testing.T) {
	dir := writeWP7Repo(t)
	cfg := config.Default()
	worker := NewWorker(cfg, nil, nil, nil, funcExecutor{
		fn: func(_ context.Context, _ mcp.SidecarWorkerRequest, _ *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
			return SessionOutput{
				Payload: map[string]any{"status": "OK", "summary": "research complete"},
				Agent: &llm.AgentRun{
					Turns:         2,
					ModelRequests: 3,
					Telemetry:     &llm.AgentTelemetry{SessionWallMs: 4242},
				},
			}, nil
		},
	})

	id := runid.New()
	ctx := runid.WithContext(context.Background(), id)
	res, err := worker.Run(ctx, mcp.SidecarWorkerRequest{
		Mode: "research", AssetRef: "repo", TargetPath: dir, TaskBrief: "inspect refund", WorkerRunID: id,
	})
	if err != nil {
		t.Fatalf("research run: %v", err)
	}

	tm := res.Timing
	if !tm.IndexApplicable {
		t.Fatal("repo run must mark index_applicable=true")
	}
	// A non-git temp tree is never provably clean, so the RC2 RepoIndex cache
	// is bypassed with a private build this request pays for.
	if tm.CacheStatus != cacheStatusBypass || tm.CacheHit {
		t.Fatalf("non-git tree must bypass the index cache: %+v", tm)
	}
	if tm.IndexMs != tm.IndexKeyMs+tm.IndexWaitMs+tm.IndexBuildMs {
		t.Fatalf("index_ms must equal key+wait+build: %+v", tm)
	}
	if tm.GateBuildMs < 0 || tm.GateEnforceMs < 0 || tm.WalkMs < 0 || tm.IndexMs < 0 || tm.TokenizeMs < 0 {
		t.Fatalf("timings must be non-negative: %+v", tm)
	}
	if tm.GateMs != tm.GateBuildMs+tm.GateEnforceMs {
		t.Fatalf("gate_ms=%d must equal build+enforce (%d+%d)", tm.GateMs, tm.GateBuildMs, tm.GateEnforceMs)
	}
	if tm.TokenizeMs > tm.IndexBuildMs {
		t.Fatalf("tokenize_ms=%d must be a subset of index_build_ms=%d", tm.TokenizeMs, tm.IndexBuildMs)
	}
	if tm.AgentSessionMs != 4242 {
		t.Fatalf("agent_session_ms=%d want 4242", tm.AgentSessionMs)
	}

	// Receipt carries the same segmented ledger under verification.timing.
	raw, err := json.Marshal(res.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var receipt struct {
		Verification struct {
			Timing map[string]any `json:"timing"`
		} `json:"verification"`
	}
	if err := json.Unmarshal(raw, &receipt); err != nil {
		t.Fatal(err)
	}
	tg := receipt.Verification.Timing
	if tg == nil {
		t.Fatalf("receipt missing verification.timing: %s", raw)
	}
	for _, key := range []string{"walk_ms", "index_ms", "tokenize_ms", "cache_hit", "cache_status", "gate_build_ms", "gate_enforce_ms", "gate_ms", "agent_session_ms", "index_applicable"} {
		if _, ok := tg[key]; !ok {
			t.Fatalf("timing missing %s: %+v", key, tg)
		}
	}
	if tg["index_applicable"] != true || tg["cache_status"] != cacheStatusBypass {
		t.Fatalf("receipt timing flags wrong: %+v", tg)
	}

	// The opaque join id must never cross into the L1 payload.
	if strings.Contains(string(raw), id) || strings.Contains(string(raw), "worker_run_id") {
		t.Fatalf("worker_run_id leaked into receipt payload: %s", raw)
	}
}

func TestWP7DocTimingMarksIndexNotApplicable(t *testing.T) {
	cfg := config.Default()
	cfg.Domains.ControlledDocs = []string{"doc-1"}
	cfg.Domains.DocRefs = map[string]string{"target_doc": "doc-1"}
	prov := &memoryDocProvider{
		docID:    "doc-1",
		title:    "决策文档",
		revision: 1,
		sections: []dockernel.WorkspaceSection{{SectionID: "s1", Heading: "结论", Level: 1, Protected: false, Content: "待撰写内容"}},
	}
	docK := dockernel.New(cfg, prov, nil)
	worker := NewWorker(cfg, docK, nil, nil, funcExecutor{
		fn: func(_ context.Context, _ mcp.SidecarWorkerRequest, _ *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
			return SessionOutput{Payload: map[string]any{"status": "OK", "summary": "doc done"}}, nil
		},
	})

	res, err := worker.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "doc", AssetRef: "target_doc", AssetType: "doc", DocID: "doc-1", TaskBrief: "rewrite",
	})
	if err != nil {
		t.Fatalf("doc run: %v", err)
	}
	if res.Timing.IndexApplicable {
		t.Fatal("doc run must set index_applicable=false")
	}
	if res.Timing.CacheStatus != "not_applicable" {
		t.Fatalf("doc cache_status=%q want not_applicable", res.Timing.CacheStatus)
	}
	if res.Timing.WalkMs != 0 || res.Timing.IndexMs != 0 || res.Timing.TokenizeMs != 0 {
		t.Fatalf("doc must not report repo index timings: %+v", res.Timing)
	}
	if res.Timing.GateBuildMs < 0 || res.Timing.GateEnforceMs < 0 || res.Timing.GateMs != res.Timing.GateBuildMs+res.Timing.GateEnforceMs {
		t.Fatalf("doc gate timings invalid: %+v", res.Timing)
	}
	raw, _ := json.Marshal(res.Payload)
	if !strings.Contains(string(raw), `"index_applicable":false`) {
		t.Fatalf("receipt must encode index_applicable=false: %s", raw)
	}
}

// RC2 integration (WP4 x WP7): the RepoIndex cache ledger feeds WorkerTiming.
// A clean-tree miss pays the build; the identical follow-up is a hit that
// reports cache_hit=true with no own build/tokenize time, and on both
// index_ms = key + wait + build.
func TestRC2IndexCacheLedgerFeedsTiming(t *testing.T) {
	dir := wp4InitRepo(t, map[string]string{
		"svc.go": "package svc\n\nfunc Add(a, b int) int { return a + b }\n",
	})
	w := NewWorker(config.Default(), nil, nil, nil, nil)
	req := mcp.SidecarWorkerRequest{Mode: "research", TargetPath: dir}
	var got []mcp.WorkerTiming
	for i := 0; i < 2; i++ {
		_, prep, _ := w.buildRepoGate(context.Background(), req, discoverRepoIndexCandidates(dir))
		var tm mcp.WorkerTiming
		recordIndexTiming(&tm, prep)
		if tm.IndexMs != tm.IndexKeyMs+tm.IndexWaitMs+tm.IndexBuildMs {
			t.Fatalf("run %d: index_ms must equal key+wait+build: %+v", i, tm)
		}
		got = append(got, tm)
	}
	if got[0].CacheStatus != cacheStatusMiss || got[0].CacheHit {
		t.Fatalf("first clean run must be a miss: %+v", got[0])
	}
	if got[1].CacheStatus != cacheStatusHit || !got[1].CacheHit ||
		got[1].IndexBuildMs != 0 || got[1].TokenizeMs != 0 {
		t.Fatalf("second run must be a hit without own build time: %+v", got[1])
	}
}
