package config

import (
	"strings"
	"testing"
)

// The old allowed_commands default only fed the removed Recipe execution
// layer and never constrained the L2 agent, so it is no longer seeded.
func TestGateDefaultsDropDeadCommandAllowlist(t *testing.T) {
	parsed, err := ParseBytes([]byte("gates:\n  presets: {}"))
	if err != nil {
		t.Fatal(err)
	}
	for _, cfg := range []*Config{Default(), parsed} {
		if len(cfg.Gates.AllowedCommands) != 0 {
			t.Fatalf("dead allowed_commands should not be defaulted: %v", cfg.Gates.AllowedCommands)
		}
		if len(cfg.Gates.ByproductGlobs) == 0 {
			t.Fatal("live byproduct globs default must remain")
		}
	}
}

func TestStrictSecurityConfig(t *testing.T) {
	for _, raw := range []string{
		`{"domains":{"controlled_paths":["/"]}}`,
		`{"domains":{"controlled_paths":["../source"]}}`,
		`{"domains":{"controlled_docs":["*"]}}`,
		`{"domains":{"allowed_folders":[""]}}`,
	} {
		if _, err := ParseBytes([]byte(raw)); err == nil {
			t.Errorf("unsafe policy accepted: %s", raw)
		}
	}
	for _, input := range []string{
		"version: 0",
		"control_plane_mod: false",
		"domains:\n  controlled_path: []",
		"inner_llm:\n  require_audti: true",
		`{"inner_llm":{"pools":{"Fast":{"api_key_envv":"AUTH"}}}}`,
		`{"gates":{"Allowed_commands":["go"]}}`,
		`{"gates":{"allowed_commands":null}}`,
		`{"domains":{"controlled_paths":[null]}}`,
		`{"sidecar":{"max_worker_calls":5,"max_worker_\u0063alls":5}}`,
		"inner_llm:\n  require_audit: true\n  'require_audit': false",
		"domains:\n\tcontrolled_paths: []",
		"domains:\n  controlled_paths: []\n    open_hosts: []",
		"domains:\n  controlled_paths:\n    - /project\n   open_hosts: []",
		"providers:\n  doc:\n    timeout_second: 4",
		"gates:\n  presets:\n    '': go test ./...",
	} {
		if _, err := ParseBytes([]byte(input)); err == nil {
			t.Errorf("accepted invalid configuration %q", input)
		}
	}
	if _, err := ParseBytes([]byte("gates:\n  allowed_command: []")); err == nil || !strings.Contains(err.Error(), "gates") || !strings.Contains(err.Error(), "allowed_command") {
		t.Fatalf("expected error identifying bad field, got %v", err)
	}
}

func TestStrictConfigAllowsDynamicNamesAndExplicitDenyAll(t *testing.T) {
	cfg, err := ParseBytes([]byte(`{
		"inner_llm":{"require_audit":true,"default_pool":"Fast","pools":{"Fast":{"kind":"command"}}},
		"gates":{"allowed_commands":[],"presets":{"Check":"go vet ./..."},"byproduct_globs":["*.out"]}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.InnerLLM.RequireAudit || cfg.InnerLLM.Pools["Fast"].Kind != "command" ||
		len(cfg.Gates.AllowedCommands) != 0 || cfg.Gates.Presets["Check"] == "" || len(cfg.Gates.ByproductGlobs) != 1 {
		t.Fatal("dynamic names or explicit empty allowlist were lost")
	}
}
