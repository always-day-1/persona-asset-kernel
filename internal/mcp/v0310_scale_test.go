package mcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

func TestListAssetsExposesScaleTiersWithoutCountsOrUnsafeUnits(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "sample-repo")
	files := map[string]int64{
		"README.md":                   10,
		"service/go.mod":              10,
		"service/go.sum":              2 << 20,
		"service/pkg/a.go":            10,
		"tools/check/go.mod":          10,
		"tools/check/main.go":         10,
		"secret_corp_internal/go.mod": 10,
	}
	for name, size := range files {
		path := filepath.Join(repo, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, make([]byte, size), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{tmp}
	cfg.Domains.RepoRefs = map[string]string{"repo_main": repo}
	cfg.Sidecar.CustomRedactionPatterns = map[string]string{"BLOCKED_DIR": `secret_corp_internal`}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("config: %v", err)
	}
	srv := NewServer(cfg, nil, nil, &stubSidecarWorker{})
	raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "list_assets", "arguments": map[string]any{}}})
	resp := srv.HandleMessage(withSession(context.Background()), tier.L1, raw)
	if resp == nil || resp.Error != nil {
		t.Fatalf("list_assets error: %+v", resp)
	}
	out, _ := json.Marshal(resp.Result)
	if strings.Contains(string(out), tmp) || strings.Contains(string(out), "secret_corp_internal") || strings.Contains(string(out), "2097152") {
		t.Fatalf("list_assets leaked a path, a redacted unit or an exact size: %s", out)
	}
	asset := resp.Result.(map[string]any)["structuredContent"].(map[string]any)["assets"].([]map[string]any)[0]
	scale := asset["scale"].(map[string]any)
	if scale["tier"] != "large" || scale["files"] != "<100" {
		t.Fatalf("unexpected repository scale: %+v", scale)
	}
	units := scale["build_units"].([]map[string]any)
	got := map[string]string{}
	for _, unit := range units {
		got[unit["dir"].(string)] = unit["tier"].(string)
		if len(unit) != 2 {
			t.Fatalf("build unit carries more than dir and tier: %+v", unit)
		}
	}
	if got["service"] != "large" || got["tools/check"] != "small" || units[0]["dir"] != "service" {
		t.Fatalf("unexpected build units: %+v", units)
	}
}

func TestFileCountBucketAndUnitDirRules(t *testing.T) {
	for n, want := range map[int]string{5: "<100", 362: "100-1k", 5850: "1k-10k", 20000: "10k-100k", 300000: "100k+"} {
		if got := fileCountBucket(n); got != want {
			t.Fatalf("fileCountBucket(%d) = %s, want %s", n, got, want)
		}
	}
	for dir, ok := range map[string]bool{".": true, "svc": true, "tools/check": true, "a/b/c/d/e": false, "x/node_modules/y": false, "bad dir": false, "../up": false} {
		if safeUnitDir(dir) != ok {
			t.Fatalf("safeUnitDir(%q) != %v", dir, ok)
		}
	}
}
