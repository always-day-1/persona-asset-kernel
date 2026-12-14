package config

import (
	"os"
	"path/filepath"
	"strings"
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

func TestSidecarStrictLegacySlashAndRuntimeMountsValidation(t *testing.T) {
	// Create a private trusted browser binary and read-only font dir in temp dir.
	base := t.TempDir()
	browserDir := filepath.Join(base, "browser")
	fontDir := filepath.Join(base, "fonts")
	wsDir := filepath.Join(base, "ws")
	for _, d := range []string{browserDir, fontDir, wsDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	browserBin := filepath.Join(browserDir, "chrome-headless-shell")
	if err := os.WriteFile(browserBin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	refFile := filepath.Join(base, "metrics.json")
	if err := os.WriteFile(refFile, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}

	raw := []byte("version: 1\n" +
		"domains:\n" +
		"  controlled_paths: [\"" + wsDir + "\"]\n" +
		"sidecar:\n" +
		"  strict_legacy_slash: true\n" +
		"  min_doc_cards: 2\n" +
		"  doc_reference_files:\n" +
		"    target_doc: [\"" + refFile + "\"]\n" +
		"gates:\n" +
		"  browser_binary: \"" + browserBin + "\"\n" +
		"  extra_ro_mounts:\n" +
		"    \"/opt/fonts\": \"" + fontDir + "\"\n")

	cfg, err := ParseBytes(raw)
	if err != nil {
		t.Fatalf("expected valid config with strict_legacy_slash & browser mounts, got %v", err)
	}
	if !cfg.Sidecar.StrictLegacySlash || cfg.Sidecar.MinDocCards != 2 {
		t.Fatalf("unexpected sidecar flags: %+v", cfg.Sidecar)
	}
	if cfg.Gates.BrowserBinary != browserBin || len(cfg.Gates.ExtraROMounts) != 1 {
		t.Fatalf("unexpected gate mounts: %+v", cfg.Gates)
	}

	// Reject sensitive host paths and unsafe mount targets.
	rejects := []string{
		"version: 1\nsidecar:\n  doc_reference_files:\n    target_doc: [\"/tmp/.ssh/id_rsa\"]\n",
		"version: 1\nsidecar:\n  min_doc_cards: -1\n",
		"version: 1\ngates:\n  extra_ro_mounts:\n    \"/work/escape\": \"" + fontDir + "\"\n",
		"version: 1\ngates:\n  browser_binary: \"" + filepath.Join(wsDir, "bad") + "\"\n",
	}
	for _, r := range rejects {
		if _, err := ParseBytes([]byte(r)); err == nil {
			t.Fatalf("expected config to be rejected:\n%s", r)
		}
	}
}

const modePoolBase = `
version: 1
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
`

func TestSidecarModeAllowedPoolsAreStrictPerMode(t *testing.T) {
	cfg, err := ParseBytes([]byte(modePoolBase + `
sidecar:
  default_pool: "primary_agent"
  mode_pools:
    doc: "doc_fast"
    research: "primary_agent"
    code: "primary_agent"
  allowed_pools: ["primary_agent", "doc_fast", "restricted_pool"]
  mode_allowed_pools:
    code: ["primary_agent"]
    research: ["primary_agent", "doc_fast"]
    doc: ["doc_fast", "primary_agent"]
  mode_fallback_pools:
    doc: "primary_agent"
`))
	if err != nil {
		t.Fatalf("ParseBytes failed: %v", err)
	}
	if cfg.Sidecar.ModeFallbackPools["doc"] != "primary_agent" {
		t.Fatalf("mode_fallback_pools not decoded: %+v", cfg.Sidecar.ModeFallbackPools)
	}
	for _, tc := range []struct {
		mode, req, want string
	}{
		{"code", "", "primary_agent"},
		{"code", "primary_agent", "primary_agent"},
		// Global allowed_pools and doc_pool-style matches no longer allow
		// pools outside the per-mode list.
		{"code", "doc_fast", ""},
		{"code", "restricted_pool", ""},
		{"research", "", "primary_agent"},
		{"research", "doc_fast", "doc_fast"},
		{"research", "restricted_pool", ""},
		{"doc", "", "doc_fast"},
		{"doc", "primary_agent", "primary_agent"},
		{"doc", "restricted_pool", ""},
	} {
		got, err := cfg.ResolveSidecarPool(tc.mode, tc.req)
		if tc.want == "" {
			if err == nil || !strings.HasPrefix(err.Error(), "INNER_LLM_POOL_DENIED") {
				t.Fatalf("mode=%s req=%s: expected INNER_LLM_POOL_DENIED, got %q (err=%v)", tc.mode, tc.req, got, err)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Fatalf("mode=%s req=%s: want %q, got %q (err=%v)", tc.mode, tc.req, tc.want, got, err)
		}
	}
}

func TestSidecarModeAllowedPoolsOnlyNarrowConfiguredModes(t *testing.T) {
	cfg, err := ParseBytes([]byte(modePoolBase + `
sidecar:
  default_pool: "primary_agent"
  doc_pool: "doc_fast"
  allowed_pools: ["primary_agent", "doc_fast"]
  mode_allowed_pools:
    code: ["primary_agent"]
`))
	if err != nil {
		t.Fatalf("ParseBytes failed: %v", err)
	}
	if _, err := cfg.ResolveSidecarPool("code", "doc_fast"); err == nil {
		t.Fatal("code must be limited to mode_allowed_pools")
	}
	// Modes without a per-mode list keep the legacy allowed_pools behaviour.
	if got, err := cfg.ResolveSidecarPool("research", "doc_fast"); err != nil || got != "doc_fast" {
		t.Fatalf("research legacy routing: got %q err=%v", got, err)
	}
	if got, err := cfg.ResolveSidecarPool("doc", ""); err != nil || got != "doc_fast" {
		t.Fatalf("doc legacy doc_pool routing: got %q err=%v", got, err)
	}
	if _, err := cfg.ResolveSidecarPool("research", "restricted_pool"); err == nil {
		t.Fatal("research must still deny pools outside allowed_pools")
	}
}

func TestSidecarModePoolPoliciesRejectInvalidSettings(t *testing.T) {
	for name, sidecar := range map[string]string{
		"allowed unsupported mode": `
  mode_allowed_pools:
    review: ["primary_agent"]`,
		"allowed unknown pool": `
  mode_allowed_pools:
    code: ["missing_pool"]`,
		"allowed omits mode_pools default": `
  mode_pools:
    code: "doc_fast"
  mode_allowed_pools:
    code: ["primary_agent"]`,
		"allowed omits doc_pool default": `
  doc_pool: "doc_fast"
  mode_allowed_pools:
    doc: ["primary_agent"]`,
		"allowed omits inherited default": `
  mode_allowed_pools:
    research: ["doc_fast"]`,
		"fallback unsupported mode": `
  mode_fallback_pools:
    review: "primary_agent"`,
		"fallback unknown pool": `
  mode_fallback_pools:
    doc: "missing_pool"`,
		"fallback outside mode allowed list": `
  mode_allowed_pools:
    doc: ["primary_agent"]
  mode_fallback_pools:
    doc: "doc_fast"`,
	} {
		if _, err := ParseBytes([]byte(modePoolBase + "sidecar:" + sidecar + "\n")); err == nil {
			t.Fatalf("%s: expected config validation error", name)
		} else {
			t.Logf("%s: %v", name, err)
		}
	}
}
