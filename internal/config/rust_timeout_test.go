package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeToolchain writes a toolchain directory holding executable bin/cargo and
// bin/rustc stubs.
func fakeToolchain(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"cargo", "rustc"} {
		if err := os.WriteFile(filepath.Join(dir, "bin", tool), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRustRuntimeResolvesToolchainAndCargoHome(t *testing.T) {
	base := t.TempDir()
	if real, err := filepath.EvalSymlinks(base); err == nil {
		base = real
	}
	rustup := filepath.Join(base, "rustup")
	fakeToolchain(t, filepath.Join(rustup, "toolchains", "stable-x86_64-unknown-linux-gnu"))
	if err := os.WriteFile(filepath.Join(rustup, "settings.toml"), []byte("version = \"12\"\ndefault_toolchain = \"stable-x86_64-unknown-linux-gnu\"\nprofile = \"minimal\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cargo := filepath.Join(base, "cargo")
	if err := os.MkdirAll(filepath.Join(cargo, "registry"), 0o755); err != nil {
		t.Fatal(err)
	}
	roots := []string{filepath.Join(base, "workspace")}

	gates := GatesConfig{RustupHome: rustup, CargoHome: cargo}
	toolchain, cargoHome, err := gates.RustRuntime(roots)
	if err != nil || toolchain != filepath.Join(rustup, "toolchains", "stable-x86_64-unknown-linux-gnu") || cargoHome != cargo {
		t.Fatalf("rustup_home resolution: %q %q %v", toolchain, cargoHome, err)
	}
	if err := gates.ValidateRuntimes(roots); err != nil {
		t.Fatal(err)
	}

	explicit := filepath.Join(base, "explicit")
	fakeToolchain(t, explicit)
	gates.RustToolchain = explicit
	if toolchain, _, err := gates.RustRuntime(roots); err != nil || toolchain != explicit {
		t.Fatalf("rust_toolchain must win over rustup_home: %q %v", toolchain, err)
	}
	if toolchain, cargoHome, err := (GatesConfig{}).RustRuntime(roots); err != nil || toolchain != "" || cargoHome != "" {
		t.Fatal("unconfigured Rust must resolve to nothing")
	}
}

func TestRustRuntimeRejectsUnsafeConfiguration(t *testing.T) {
	base := t.TempDir()
	good := filepath.Join(base, "toolchain")
	fakeToolchain(t, good)
	missingRustc := filepath.Join(base, "partial")
	if err := os.MkdirAll(filepath.Join(missingRustc, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(missingRustc, "bin", "cargo"), []byte("#!/bin/sh\n"), 0o755)
	writable := filepath.Join(base, "writable")
	fakeToolchain(t, writable)
	if err := os.Chmod(writable, 0o777); err != nil {
		t.Fatal(err)
	}
	badSettings := filepath.Join(base, "rustup-bad")
	fakeToolchain(t, filepath.Join(badSettings, "toolchains", "x"))
	_ = os.WriteFile(filepath.Join(badSettings, "settings.toml"), []byte("default_toolchain = \"../../etc\"\n"), 0o644)
	sensitive := filepath.Join(base, ".ssh")
	if err := os.MkdirAll(sensitive, 0o755); err != nil {
		t.Fatal(err)
	}
	workspace := filepath.Join(base, "workspace")
	inside := filepath.Join(workspace, "toolchain")
	fakeToolchain(t, inside)

	for name, gates := range map[string]GatesConfig{
		"missing rustc":        {RustToolchain: missingRustc},
		"group writable":       {RustToolchain: writable},
		"settings traversal":   {RustupHome: badSettings},
		"sensitive cargo home": {RustToolchain: good, CargoHome: sensitive},
		"inside workspace":     {RustToolchain: inside},
		"relative":             {RustToolchain: "toolchain"},
	} {
		if _, _, err := gates.RustRuntime([]string{workspace}); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if err := gates.ValidateRuntimes([]string{workspace}); err == nil {
			t.Errorf("%s: ValidateRuntimes accepted", name)
		}
	}
}

func TestRustHomesExpandTilde(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	fakeToolchain(t, filepath.Join(home, "rust", "toolchain"))
	cfg, err := ParseBytes([]byte("version: 1\ngates:\n  rust_toolchain: \"~/rust/toolchain\"\n"))
	if err != nil || cfg.Gates.RustToolchain != filepath.Join(home, "rust", "toolchain") {
		t.Fatalf("rust_toolchain ~ expansion: %v %+v", err, cfg)
	}
}

func TestSidecarModeTimeoutSeconds(t *testing.T) {
	cfg, err := ParseBytes([]byte(`version: 1
inner_llm:
  default_pool: "short"
  pools:
    short:
      kind: "openai_compatible"
      endpoint: "http://127.0.0.1:1/v1"
      model: "m"
sidecar:
  mode_timeout_seconds:
    research: 1200
`))
	if err != nil {
		t.Fatal(err)
	}
	short := cfg.InnerLLM.Pools["short"]
	short.AgentTimeoutSeconds = 300
	cfg.InnerLLM.Pools["short"] = short
	long := short
	long.AgentTimeoutSeconds = 1500
	cfg.InnerLLM.Pools["long"] = long
	for _, tc := range []struct {
		mode, pool string
		want       int
	}{
		{"code", "short", DefaultCodeSessionTimeoutSeconds},
		{"code", "long", 1500},
		{"code", "", DefaultCodeSessionTimeoutSeconds},
		{"research", "short", 1200},
		{"doc", "short", 0},
	} {
		if got := cfg.SidecarSessionTimeout(tc.mode, tc.pool); got != tc.want {
			t.Errorf("SidecarSessionTimeout(%q, %q) = %d, want %d", tc.mode, tc.pool, got, tc.want)
		}
	}
	cfg.Sidecar.ModeTimeoutSeconds["code"] = 600
	if got := cfg.SidecarSessionTimeout("code", "long"); got != 600 {
		t.Errorf("explicit code limit must win, got %d", got)
	}

	for _, bad := range []string{
		"sidecar:\n  mode_timeout_seconds:\n    review: 600\n",
		"sidecar:\n  mode_timeout_seconds:\n    code: 30\n",
		"sidecar:\n  mode_timeout_seconds:\n    code: 7200\n",
	} {
		if _, err := ParseBytes([]byte("version: 1\n" + bad)); err == nil || !strings.Contains(err.Error(), "mode_timeout_seconds") {
			t.Errorf("accepted %q: %v", bad, err)
		}
	}
}
