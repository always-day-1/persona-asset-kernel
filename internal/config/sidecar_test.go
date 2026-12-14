package config

import (
	"testing"
)

func TestSidecarConfigDefaultsAndPoolRouting(t *testing.T) {
	raw := []byte(`
version: 1
domains:
  controlled_paths: ["/srv/ws"]
  repo_refs:
    repo_main: "/srv/ws/demo"
inner_llm:
  default_pool: "primary_agent"
  pools:
    primary_agent:
      kind: "anthropic_messages"
      endpoint: "http://127.0.0.1:8080/v1/messages"
      model: "agent-model-a"
    doc_fast:
      kind: "anthropic_messages"
      endpoint: "http://127.0.0.1:8080/v1/messages"
      model: "doc-model-b"
    restricted_pool:
      kind: "anthropic_messages"
      endpoint: "http://127.0.0.1:8080/v1/messages"
      model: "other-model-c"
sidecar:
  default_pool: "primary_agent"
  doc_pool: "doc_fast"
  allowed_pools: ["primary_agent", "doc_fast"]
  repo_allowed_paths:
    repo_main: ["scripts/", "package.json"]
`)
	cfg, err := ParseBytes(raw)
	if err != nil {
		t.Fatalf("ParseBytes failed: %v", err)
	}
	if cfg.Sidecar.MaxWorkerCalls != 5 || cfg.Sidecar.MaxRedactionRetries != 2 || cfg.Sidecar.RewriteMaxTokens != 8192 {
		t.Fatalf("unexpected sidecar defaults: %+v", cfg.Sidecar)
	}
	if len(cfg.Sidecar.DependencyByproductDirs) == 0 {
		t.Fatal("expected default dependency_byproduct_dirs")
	}

	// Default multi-turn routing: research & code -> primary_agent, doc -> doc_fast.
	for _, tc := range []struct {
		mode, req, want string
		wantErr         bool
	}{
		{"research", "", "primary_agent", false},
		{"code", "", "primary_agent", false},
		{"doc", "", "doc_fast", false},
		{"code", "doc_fast", "doc_fast", false},
		{"doc", "primary_agent", "primary_agent", false},
		{"research", "restricted_pool", "", true},
		{"code", "nonexistent", "", true},
	} {
		got, err := cfg.ResolveSidecarPool(tc.mode, tc.req)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("mode=%s req=%s: expected pool denial, got %q", tc.mode, tc.req, got)
			}
		} else {
			if err != nil || got != tc.want {
				t.Fatalf("mode=%s req=%s: want %q, got %q (err=%v)", tc.mode, tc.req, tc.want, got, err)
			}
		}
	}
}

func TestSidecarConfigRejectsInvalidSettings(t *testing.T) {
	badConfigs := []string{
		`version: 1
sidecar:
  max_worker_calls: 99`,
		`version: 1
sidecar:
  default_pool: "missing"`,
		`version: 1
sidecar:
  repo_allowed_paths:
    repo_main: ["../escape"]`,
		`version: 1
sidecar:
  enabled: true`,
		`version: 1
sidecar:
  dependency_byproduct_dirs: ["bad/dir"]`,
	}
	for _, raw := range badConfigs {
		if _, err := ParseBytes([]byte(raw)); err == nil {
			t.Fatalf("expected invalid sidecar config to fail:\n%s", raw)
		}
	}
}
