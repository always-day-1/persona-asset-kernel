package sidecar

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

func codePromptFor(t *testing.T, files map[string]int64, allowed []string) (string, map[string]any) {
	t.Helper()
	repo := t.TempDir()
	for name, size := range files {
		path := filepath.Join(repo, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, make([]byte, size), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Default()
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{
		"p1": {Mode: "worktree_agent", Kind: "anthropic_messages", Endpoint: "http://127.0.0.1:8080/v1/messages", Model: "m1",
			CLIBinary: "/usr/bin/true", AgentMaxTurns: 45},
	}
	stub := &agentCapableStubLLM{}
	ex := &defaultSessionExecutor{cfg: cfg, repo: repokernel.New(cfg, stub), llm: stub}
	if _, _, err := ex.runCodeAgentInCopy(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "code", AssetRef: "repo_main", AssetType: "repo", TargetPath: repo, Pool: "p1",
		TaskBrief: "add a helper and its tests", AllowedPaths: allowed,
	}, repo); err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(stub.reqs[0].UserPrompt), &body); err != nil {
		t.Fatal(err)
	}
	return stub.reqs[0].SystemPrompt, body
}

func TestCodePromptNarrowsTestsOnlyInLargeBuildUnits(t *testing.T) {
	mono := map[string]int64{
		"svc/go.mod": 10, "svc/go.sum": 2 << 20, "svc/pkg/a.go": 10,
		"tools/check/go.mod": 10, "tools/check/main.go": 10,
	}
	system, body := codePromptFor(t, mono, []string{"svc/pkg/a.go", "svc/pkg/a_test.go"})
	if !strings.Contains(system, "LARGE BUILD UNIT EXCEPTION") || body["build_units"] == nil {
		t.Fatalf("large unit change lacks the package-scoped test rule: %+v", body)
	}
	if unit, _ := body["change_build_unit"].(map[string]any); unit["dir"] != "svc" || unit["tier"] != "large" {
		t.Fatalf("change unit not resolved from allowed_paths: %+v", body["change_build_unit"])
	}
	// A change in the small sibling module of the same repository is told
	// which unit is large but gets no change_build_unit of its own.
	_, body = codePromptFor(t, mono, []string{"tools/check/"})
	if _, ok := body["change_build_unit"]; ok {
		t.Fatalf("small unit change marked large: %+v", body)
	}
	// Mixed scopes do not pin one unit.
	_, body = codePromptFor(t, mono, []string{"svc/pkg/a.go", "tools/check/main.go"})
	if _, ok := body["change_build_unit"]; ok {
		t.Fatalf("mixed scope pinned to one unit: %+v", body)
	}
	// Without any large unit the code prompt is unchanged.
	system, body = codePromptFor(t, map[string]int64{"go.mod": 10, "go.sum": 4096, "pkg/a.go": 10}, nil)
	if strings.Contains(system, "LARGE BUILD UNIT") || body["build_units"] != nil {
		t.Fatalf("small repository got the large unit rule: %+v", body)
	}
}
