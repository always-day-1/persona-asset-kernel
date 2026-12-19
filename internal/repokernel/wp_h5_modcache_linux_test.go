//go:build linux

package repokernel

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

// installFakeLinuxTools creates a trusted-looking bwrap stub and Go SDK tree
// under root. The binaries are never executed by the launcher argument builder;
// the bwrap stub is only probed with --help and exits 0.
func installFakeLinuxTools(t *testing.T, root string) (bwrapPath, goPath string) {
	t.Helper()
	bin := filepath.Join(root, "toolbin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	bwrapPath = filepath.Join(bin, "bwrap")
	if err := os.WriteFile(bwrapPath, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return bwrapPath, installFakeGoSDK(t, root)
}

func launcherHasRoBind(args []string, src, dst string) bool {
	for i := 0; i+2 < len(args); i++ {
		if args[i] == "--ro-bind" && args[i+1] == src && args[i+2] == dst {
			return true
		}
	}
	return false
}

func newLinuxModCacheKernel(t *testing.T, root, controlled string, modCache []string) (*Kernel, *[]string) {
	t.Helper()
	bwrapPath, goPath := installFakeLinuxTools(t, root)
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{controlled}
	cfg.Gates.ModCacheDir = modCache
	cfg.Gates.ToolPaths = map[string]string{"bwrap": bwrapPath, "go": goPath}
	k := New(cfg, nil)
	var warnings []string
	k.modCacheWarn = func(message string) { warnings = append(warnings, message) }
	return k, &warnings
}

// End-to-end positive: a symlink alias to the real module cache reaches the
// bwrap argv as --ro-bind <real> /modules and GOMODCACHE=/modules.
func TestWP5LinuxLauncherBindsCanonicalModCacheFromAlias(t *testing.T) {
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
	k, warnings := newLinuxModCacheKernel(t, root, controlled, []string{alias})

	work := filepath.Join(root, "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	launcher := k.agentLauncherWithMode(work, work, true)
	cmd, err := launcher(context.Background(), nil, []string{"/bin/true"}, nil)
	if err != nil {
		t.Fatalf("launcher construction failed: %v", err)
	}
	if !launcherHasRoBind(cmd.Args, real, "/modules") {
		t.Fatalf("missing canonical bind --ro-bind %s /modules in args:\n%v", real, cmd.Args)
	}
	if launcherHasRoBind(cmd.Args, alias, "/modules") {
		t.Fatalf("alias path must not be bound directly: %v", cmd.Args)
	}
	if !launcherHasEnv(cmd.Env, "GOMODCACHE=/modules") {
		t.Fatalf("missing GOMODCACHE=/modules in env: %v", cmd.Env)
	}
	if len(*warnings) != 0 {
		t.Fatalf("accepted candidate must not warn: %v", *warnings)
	}
}

// End-to-end negative: controlled-root alias, world-writable root alias and
// world-writable download tree are all rejected; no /modules mount or
// GOMODCACHE is emitted and exactly one aggregated warning is produced.
func TestWP5LinuxLauncherRejectsAllModCacheCandidatesAndWarns(t *testing.T) {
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

	k, warnings := newLinuxModCacheKernel(t, root, controlled, []string{ctrlAlias, rootAlias, dlAlias})

	work := filepath.Join(root, "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	launcher := k.agentLauncherWithMode(work, work, true)
	cmd, err := launcher(context.Background(), nil, []string{"/bin/true"}, nil)
	if err != nil {
		t.Fatalf("launcher construction failed: %v", err)
	}
	for _, src := range []string{controlled, badRoot, dlRoot} {
		if launcherHasRoBind(cmd.Args, src, "/modules") {
			t.Fatalf("rejected candidate %s must not be bound to /modules", src)
		}
	}
	if launcherHasEnv(cmd.Env, "GOMODCACHE=/modules") {
		t.Fatalf("GOMODCACHE must not be set when no candidate is accepted: %v", cmd.Env)
	}
	if len(*warnings) != 1 {
		t.Fatalf("expected exactly one warning, got %d: %v", len(*warnings), *warnings)
	}
	msg := (*warnings)[0]
	for _, want := range []string{
		"3 configured candidate(s) skipped",
		modCacheReasonTrustedDir + "=2",
		modCacheReasonDownload + "=1",
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("warning missing %q in %q", want, msg)
		}
	}
	for _, leaked := range []string{root, controlled, ctrlAlias, rootAlias, dlAlias} {
		if strings.Contains(msg, leaked) {
			t.Fatalf("warning leaks host path %q in %q", leaked, msg)
		}
	}
}
