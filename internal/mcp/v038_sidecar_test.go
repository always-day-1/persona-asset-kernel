package mcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

func TestListAssetsIncludesSanitizedTopLevelDirsAndDropsUnsafeEntries(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "sample-repo")
	outside := filepath.Join(tmp, "outside-secret")
	for _, dir := range []string{
		outside,
		filepath.Join(repo, ".git"),
		filepath.Join(repo, ".codebase"),
		filepath.Join(repo, "ops"),
		filepath.Join(repo, "scripts"),
		filepath.Join(repo, "src"),
		filepath.Join(repo, "node_modules"),
		filepath.Join(repo, "vendor"),
		filepath.Join(repo, "secret_corp_internal"),
		filepath.Join(repo, "bad dir with spaces"),
	} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// Regular file must not appear in top_level_dirs.
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("# demo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Symlink directory must be omitted to avoid symlink traversal hints.
	if err := os.Symlink(outside, filepath.Join(repo, "linked_outside")); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{tmp}
	cfg.Domains.RepoRefs = map[string]string{"repo_main": repo}
	cfg.Sidecar.CustomRedactionPatterns = map[string]string{
		"BLOCKED_DIR": `secret_corp_internal`,
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("config: %v", err)
	}

	srv := NewServer(cfg, nil, nil, &stubSidecarWorker{})
	raw, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params":  map[string]any{"name": "list_assets", "arguments": map[string]any{}},
	})
	resp := srv.HandleMessage(withSession(context.Background()), tier.L1, raw)
	if resp == nil || resp.Error != nil {
		t.Fatalf("list_assets error: %+v", resp)
	}
	bytesResp, _ := json.Marshal(resp.Result)
	if strings.Contains(string(bytesResp), tmp) || strings.Contains(string(bytesResp), "secret_corp_internal") || strings.Contains(string(bytesResp), "linked_outside") {
		t.Fatalf("list_assets leaked unsafe or redacted directory: %s", string(bytesResp))
	}

	resMap := resp.Result.(map[string]any)
	sc := resMap["structuredContent"].(map[string]any)
	assets := sc["assets"].([]map[string]any)
	if len(assets) != 1 {
		t.Fatalf("expected 1 asset, got %d", len(assets))
	}
	gotDirs, ok := assets[0]["top_level_dirs"].([]string)
	if !ok {
		t.Fatalf("expected []string top_level_dirs, got %T (%v)", assets[0]["top_level_dirs"], assets[0]["top_level_dirs"])
	}
	wantDirs := []string{".codebase", "ops", "scripts", "src"}
	if !slices.Equal(gotDirs, wantDirs) {
		t.Fatalf("top_level_dirs got %v, want %v", gotDirs, wantDirs)
	}
}

func TestInitializeInstructionsIncludeParallelAndNegativeClaimGuidance(t *testing.T) {
	srv := NewServer(newSidecarTestConfig(), nil, nil, &stubSidecarWorker{})
	raw, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params":  map[string]any{"protocolVersion": ProtocolVersion},
	})
	resp := srv.HandleMessage(withSession(context.Background()), tier.L1, raw)
	if resp == nil || resp.Error != nil {
		t.Fatalf("initialize error: %+v", resp)
	}
	res := resp.Result.(map[string]any)
	info := res["serverInfo"].(map[string]any)
	if info["version"] != ServerVersion {
		t.Fatalf("expected ServerVersion %s, got %v", ServerVersion, info["version"])
	}
	inst, _ := res["instructions"].(string)
	for _, want := range []string{"parallel", "already-verified", "negative claim"} {
		if !strings.Contains(strings.ToLower(inst), want) {
			t.Fatalf("initialize instructions missing %q: %s", want, inst)
		}
	}
}
