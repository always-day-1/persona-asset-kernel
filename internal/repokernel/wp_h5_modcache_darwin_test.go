//go:build darwin

package repokernel

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

// Darwin end-to-end positive: a symlink alias is canonicalized and granted
// read-only via the Seatbelt readDirs allow rule, with GOMODCACHE pointing at
// the real path (the sandbox profile does not remap /modules on macOS).
func TestWP5DarwinLauncherReadDirsAndEnvFromAlias(t *testing.T) {
	if _, err := New(config.Default(), nil).executable("sandbox-exec"); err != nil {
		t.Skip(err)
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	real := makeModCacheFixture(t, root, "realmod")
	alias := symlinkAlias(t, root, "home-alias", real)
	controlled := filepath.Join(root, "controlled-repo")
	if err := os.MkdirAll(controlled, 0o755); err != nil {
		t.Fatal(err)
	}
	goPath := installFakeGoSDK(t, root)

	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{controlled}
	cfg.Gates.ModCacheDir = []string{alias}
	cfg.Gates.ToolPaths = map[string]string{"go": goPath}
	k := New(cfg, nil)
	var warnings []string
	k.modCacheWarn = func(message string) { warnings = append(warnings, message) }

	work := filepath.Join(root, "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd, err := k.agentLauncherWithMode(work, work, true)(
		context.Background(), nil, []string{"/bin/true"}, nil)
	if err != nil {
		t.Fatalf("launcher construction failed: %v", err)
	}
	wantEnv := "GOMODCACHE=" + real
	if !launcherHasEnv(cmd.Env, wantEnv) {
		t.Fatalf("missing %s in env: %v", wantEnv, cmd.Env)
	}
	// cmd.Args is ["-p", <profile>, "--", ...]; the read allow block grants
	// (subpath "<real>") for the canonical cache root.
	profile := ""
	for i, arg := range cmd.Args {
		if arg == "-p" && i+1 < len(cmd.Args) {
			profile = cmd.Args[i+1]
		}
	}
	if profile == "" {
		t.Fatalf("missing Seatbelt profile in args: %v", cmd.Args)
	}
	if !strings.Contains(profile, `(subpath "`+real+`")`) {
		t.Fatalf("profile does not grant read on canonical %s:\n%s", real, profile)
	}
	if strings.Contains(profile, `(subpath "`+alias+`")`) {
		t.Fatalf("profile must not grant the alias path directly:\n%s", profile)
	}
	if len(warnings) != 0 {
		t.Fatalf("accepted candidate must not warn: %v", warnings)
	}
}

// Darwin negative: every candidate rejected means no GOMODCACHE and no read
// grant for the untrusted trees; one aggregated warning is emitted.
func TestWP5DarwinLauncherRejectsAllAndWarns(t *testing.T) {
	if _, err := New(config.Default(), nil).executable("sandbox-exec"); err != nil {
		t.Skip(err)
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	controlled := filepath.Join(root, "controlled-repo")
	if err := os.MkdirAll(controlled, 0o755); err != nil {
		t.Fatal(err)
	}
	ctrlAlias := symlinkAlias(t, root, "ctrl-alias", controlled)

	badRoot := makeModCacheFixture(t, root, "bad-root")
	if err := os.Chmod(badRoot, 0o777); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(badRoot, 0o755) })
	rootAlias := symlinkAlias(t, root, "root-alias", badRoot)

	dlRoot := makeModCacheFixture(t, root, "bad-download")
	dl := filepath.Join(dlRoot, "cache", "download")
	if err := os.Chmod(dl, 0o777); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dl, 0o755) })
	dlAlias := symlinkAlias(t, root, "dl-alias", dlRoot)

	goPath := installFakeGoSDK(t, root)
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{controlled}
	cfg.Gates.ModCacheDir = []string{ctrlAlias, rootAlias, dlAlias}
	cfg.Gates.ToolPaths = map[string]string{"go": goPath}
	k := New(cfg, nil)
	var warnings []string
	k.modCacheWarn = func(message string) { warnings = append(warnings, message) }

	work := filepath.Join(root, "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd, err := k.agentLauncherWithMode(work, work, true)(
		context.Background(), nil, []string{"/bin/true"}, nil)
	if err != nil {
		t.Fatalf("launcher construction failed: %v", err)
	}
	for _, entry := range cmd.Env {
		if strings.HasPrefix(entry, "GOMODCACHE=") {
			t.Fatalf("GOMODCACHE must not be set when all candidates rejected: %v", cmd.Env)
		}
	}
	profile := ""
	for i, arg := range cmd.Args {
		if arg == "-p" && i+1 < len(cmd.Args) {
			profile = cmd.Args[i+1]
		}
	}
	for _, bad := range []string{badRoot, dlRoot} {
		if strings.Contains(profile, `(subpath "`+bad+`")`) {
			t.Fatalf("untrusted tree %s must not receive a read grant", bad)
		}
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "3 configured candidate(s) skipped") {
		t.Fatalf("expected one aggregated count-3 warning, got %v", warnings)
	}
}
