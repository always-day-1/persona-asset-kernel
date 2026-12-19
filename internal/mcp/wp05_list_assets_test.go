package mcp

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
)

type wpFakeDocProvider struct {
	outline []dockernel.OutlineNode
}

func (p *wpFakeDocProvider) Outline(context.Context, string) ([]dockernel.OutlineNode, error) {
	return p.outline, nil
}
func (p *wpFakeDocProvider) Meta(context.Context, string) (dockernel.DocMeta, error) {
	return dockernel.DocMeta{DocID: "doc-1", Title: "T", Revision: "rev-1"}, nil
}
func (p *wpFakeDocProvider) Patch(context.Context, dockernel.PatchRequest) (dockernel.PatchResult, error) {
	return dockernel.PatchResult{}, nil
}
func (p *wpFakeDocProvider) ReadSection(context.Context, string, string) (string, error) {
	return "", nil
}

func wpListAssets(t *testing.T, srv *Server, ctx context.Context) map[string]any {
	t.Helper()
	resp := wpCall(t, srv, ctx, "list_assets", map[string]any{})
	if resp == nil || resp.Error != nil {
		t.Fatalf("list_assets rpc error: %+v", resp)
	}
	res := wpResult(t, resp)
	sc, ok := res["structuredContent"].(map[string]any)
	if !ok {
		t.Fatalf("list_assets missing structuredContent: %+v", res)
	}
	return sc
}

func wpAsset(t *testing.T, sc map[string]any, ref string) map[string]any {
	t.Helper()
	assets, ok := sc["assets"].([]any)
	if !ok {
		t.Fatalf("assets not array: %T", sc["assets"])
	}
	for _, a := range assets {
		m := a.(map[string]any)
		if m["asset_ref"] == ref {
			return m
		}
	}
	t.Fatalf("asset %s not found in %+v", ref, sc["assets"])
	return nil
}

func TestWP05ListAssetsPreservesStructuralReadOnlyAndCapsOutline(t *testing.T) {
	outline := []dockernel.OutlineNode{
		{SectionID: "sec_parent", Level: 1, Heading: "Parent"},
		{SectionID: "sec_protected", Level: 2, Heading: "Protected child", Protected: true},
	}
	for i := 0; i < 203; i++ {
		outline = append(outline, dockernel.OutlineNode{
			SectionID: "sec_deep_" + strconv.Itoa(i),
			Level:     3,
			Heading:   "Deep " + strconv.Itoa(i),
		})
	}
	cfg := config.Default()
	cfg.Domains.ControlledDocs = []string{"doc-1"}
	cfg.Domains.DocRefs = map[string]string{"target_doc": "doc-1"}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(cfg, dockernel.New(cfg, &wpFakeDocProvider{outline: outline}, nil), nil, &stubSidecarWorker{})

	sc := wpListAssets(t, srv, withSession(context.Background()))
	doc := wpAsset(t, sc, "target_doc")
	if doc["section_count"].(float64) != 205 {
		t.Fatalf("section_count=%v want 205", doc["section_count"])
	}
	if doc["sections_truncated"] != true {
		t.Fatalf("sections_truncated must be true for 205 nodes: %+v", doc)
	}
	sections := doc["sections"].([]any)
	if len(sections) != dockernel.MaxAssetOutlineSections {
		t.Fatalf("kept %d sections want cap %d", len(sections), dockernel.MaxAssetOutlineSections)
	}
	var parent map[string]any
	for _, s := range sections {
		node := s.(map[string]any)
		if node["section_id"] == "sec_parent" {
			parent = node
		}
	}
	if parent == nil {
		t.Fatal("high-level parent heading must be retained under truncation")
	}
	// The regression: mcp used to overwrite ReadOnly = Protected, turning the
	// structurally read-only parent (protected descendant) into writable.
	if parent["protected"] == true {
		t.Fatal("parent fixture must be non-protected")
	}
	if parent["read_only"] != true {
		t.Fatalf("structural read_only must be preserved, got %+v", parent)
	}
}

func TestWP05ListAssetsRepoTruncationFlagsAndBudget(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "many")
	for i := 0; i < 40; i++ {
		if err := os.MkdirAll(filepath.Join(repo, "d"+strconv.Itoa(i)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 26; i++ {
		unit := filepath.Join(repo, "u"+strconv.Itoa(i))
		if err := os.MkdirAll(unit, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(unit, "go.mod"), []byte("module u\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{tmp}
	cfg.Domains.RepoRefs = map[string]string{"repo_many": repo}
	cfg.Sidecar.MaxWorkerCalls = 5
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(cfg, nil, nil, &stubSidecarWorker{})
	ctx := withSession(context.Background())

	sc := wpListAssets(t, srv, ctx)
	budget, _ := sc["worker_budget"].(map[string]any)
	if budget["used"].(float64) != 0 || budget["max"].(float64) != 5 || budget["remaining"].(float64) != 5 {
		t.Fatalf("initial list budget %+v", budget)
	}
	asset := wpAsset(t, sc, "repo_many")
	if asset["top_level_dirs_truncated"] != true {
		t.Fatalf("top_level_dirs_truncated must be true: %+v", asset)
	}
	if dirs := asset["top_level_dirs"].([]any); len(dirs) != maxTopLevelDirHints {
		t.Fatalf("top_level_dirs len=%d want %d", len(dirs), maxTopLevelDirHints)
	}
	if asset["build_units_truncated"] != true {
		t.Fatalf("build_units_truncated must be true: %+v", asset)
	}
	scale := asset["scale"].(map[string]any)
	units := scale["build_units"].([]any)
	if len(units) != maxBuildUnitHints {
		t.Fatalf("build_units len=%d want %d", len(units), maxBuildUnitHints)
	}

	// A successful worker call advances the live session budget.
	resp := wpCall(t, srv, ctx, "l2_worker_run", map[string]any{
		"mode": "research", "asset_ref": "repo_many", "task_brief": "inspect",
	})
	if resp.Result.(map[string]any)["isError"] == true {
		t.Fatalf("worker call failed: %+v", wpResult(t, resp))
	}
	sc2 := wpListAssets(t, srv, ctx)
	budget2 := sc2["worker_budget"].(map[string]any)
	if budget2["used"].(float64) != 1 || budget2["remaining"].(float64) != 4 {
		t.Fatalf("budget after call %+v", budget2)
	}
}

func TestWP05ListAssetsConfiguredHintsPassGate(t *testing.T) {
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{t.TempDir()}
	cfg.Domains.ControlledHosts = []string{"internal.example.com"}
	cfg.Domains.RepoRefs = map[string]string{"repo_main": cfg.Domains.ControlledPaths[0]}
	cfg.Sidecar.CustomRedactionPatterns = map[string]string{"BLOCKED_KW": `blockedkw`}
	cfg.Domains.AssetHints = map[string]config.AssetHint{
		"repo_main": {
			Description: "Go MCP asset kernel for multi-asset dispatch",
			Keywords:    []string{"mcp", "go", "dispatch", "internal.example.com", "blockedkw"},
		},
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(cfg, nil, nil, &stubSidecarWorker{})
	sc := wpListAssets(t, srv, withSession(context.Background()))
	asset := wpAsset(t, sc, "repo_main")
	if asset["description"] != "Go MCP asset kernel for multi-asset dispatch" {
		t.Fatalf("description missing/mismatch: %+v", asset["description"])
	}
	keywords, _ := asset["keywords"].([]any)
	joined := ""
	for _, k := range keywords {
		joined += k.(string) + ","
	}
	for _, want := range []string{"mcp,", "go,", "dispatch,"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("safe keyword %q missing from %v", want, keywords)
		}
	}
	for _, banned := range []string{"internal.example.com", "blockedkw"} {
		if strings.Contains(joined, banned) {
			t.Fatalf("unsafe/redacted keyword %q must be dropped: %v", banned, keywords)
		}
	}

	// A description that itself hits the gate is omitted entirely.
	cfg2 := config.Default()
	cfg2.Domains.ControlledPaths = []string{t.TempDir()}
	cfg2.Domains.ControlledHosts = []string{"secret-host.example.net"}
	cfg2.Domains.RepoRefs = map[string]string{"repo_main": cfg2.Domains.ControlledPaths[0]}
	cfg2.Domains.AssetHints = map[string]config.AssetHint{
		"repo_main": {Description: "see secret-host.example.net for details"},
	}
	if err := cfg2.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}
	srv2 := NewServer(cfg2, nil, nil, &stubSidecarWorker{})
	sc2 := wpListAssets(t, srv2, withSession(context.Background()))
	asset2 := wpAsset(t, sc2, "repo_main")
	if _, ok := asset2["description"]; ok {
		t.Fatalf("redacted description must be omitted: %+v", asset2)
	}
}

func TestWP05ListAssetsReadOnlyRepoFlag(t *testing.T) {
	cfg := newSidecarTestConfig()
	srv := NewServer(cfg, nil, nil, &stubSidecarWorker{})
	sc := wpListAssets(t, srv, withSession(context.Background()))
	ro := wpAsset(t, sc, "repo_ro")
	if ro["read_only"] != true {
		t.Fatalf("read-only repo must carry read_only=true: %+v", ro)
	}
	main := wpAsset(t, sc, "repo_main")
	if main["read_only"] != false {
		t.Fatalf("writable repo must carry read_only=false: %+v", main)
	}
}
