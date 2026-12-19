package repokernel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

// newModCacheTestKernel builds a Kernel whose ControlledPaths are the supplied
// roots and captures modcache warnings instead of writing stderr.
func newModCacheTestKernel(t *testing.T, controlled []string, modCache []string) (*Kernel, *[]string) {
	t.Helper()
	cfg := config.Default()
	cfg.Domains.ControlledPaths = controlled
	cfg.Gates.ModCacheDir = modCache
	k := New(cfg, nil)
	var warnings []string
	k.modCacheWarn = func(message string) { warnings = append(warnings, message) }
	return k, &warnings
}

// makeModCacheFixture creates <root>/<name>/cache/download with a readable
// marker file and returns the canonical real cache root.
func makeModCacheFixture(t *testing.T, root, name string) string {
	t.Helper()
	real := filepath.Join(root, name)
	download := filepath.Join(real, "cache", "download")
	if err := os.MkdirAll(download, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(download, "dummy.mod"), []byte("module dummy\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	canonical, err := filepath.EvalSymlinks(real)
	if err != nil {
		t.Fatal(err)
	}
	return canonical
}

func symlinkAlias(t *testing.T, parent, name, target string) string {
	t.Helper()
	alias := filepath.Join(parent, name)
	if err := os.Symlink(target, alias); err != nil {
		t.Fatal(err)
	}
	return alias
}

// installFakeGoSDK creates a trusted-looking Go SDK tree (bin/go plus
// pkg/tool) under root and returns the explicit go path. The binary is never
// executed by the launcher argument builder.
func installFakeGoSDK(t *testing.T, root string) string {
	t.Helper()
	sdk := filepath.Join(root, "fakesdk")
	for _, dir := range []string{filepath.Join(sdk, "bin"), filepath.Join(sdk, "pkg", "tool")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	goPath := filepath.Join(sdk, "bin", "go")
	if err := os.WriteFile(goPath, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return goPath
}

func launcherHasEnv(env []string, want string) bool {
	for _, entry := range env {
		if entry == want {
			return true
		}
	}
	return false
}

// Positive: a symlink alias to a real cache that contains cache/download is
// canonicalized and accepted, returning the real path (never the alias).
func TestWP5SelectModCacheDirAcceptsSymlinkAlias(t *testing.T) {
	root := t.TempDir()
	real := makeModCacheFixture(t, root, "realmod")
	alias := symlinkAlias(t, root, "home-like-alias", real)
	controlled := t.TempDir()

	k, _ := newModCacheTestKernel(t, []string{controlled}, []string{alias})
	selected, skipped := k.selectModCacheDir()
	if selected != real {
		t.Fatalf("selected = %q, want canonical real %q", selected, real)
	}
	if len(skipped) != 0 {
		t.Fatalf("expected no skipped candidates, got %v", skipped)
	}
	if err := k.runtimeDir(filepath.Join(selected, "cache", "download")); err != nil {
		t.Fatalf("canonical download cache must pass runtimeDir: %v", err)
	}
}

// A bad earlier candidate must not prevent a later valid canonical cache.
func TestWP5SelectModCacheDirFallsThroughToValidCandidate(t *testing.T) {
	root := t.TempDir()
	good := makeModCacheFixture(t, root, "goodmod")
	controlled := t.TempDir()
	badAlias := symlinkAlias(t, t.TempDir(), "ctrl-alias", controlled)

	k, warnings := newModCacheTestKernel(t, []string{controlled}, []string{badAlias, good})
	selected, skipped := k.selectModCacheDir()
	if selected != good {
		t.Fatalf("selected = %q, want %q", selected, good)
	}
	if skipped[modCacheReasonTrustedDir] != 1 {
		t.Fatalf("expected one trusted-dir rejection, got %v", skipped)
	}
	// The launcher only warns when every candidate is rejected.
	if len(*warnings) != 0 {
		t.Fatalf("successful selection must not warn, got %q", *warnings)
	}
}

// Negative: a symlink alias pointing at a controlled repository root is
// rejected by the trusted-runtime gate and never canonicalized into a mount.
func TestWP5SelectModCacheDirRejectsControlledRootAlias(t *testing.T) {
	controlled := t.TempDir()
	aliasParent := t.TempDir()
	alias := symlinkAlias(t, aliasParent, "repo-alias", controlled)

	k, warnings := newModCacheTestKernel(t, []string{controlled}, []string{alias})
	selected, skipped := k.selectModCacheDir()
	if selected != "" {
		t.Fatalf("controlled-root alias must not be selected, got %q", selected)
	}
	if skipped[modCacheReasonTrustedDir] != 1 {
		t.Fatalf("expected trusted_runtime_dir_denied=1, got %v", skipped)
	}
	k.warnModCacheSkipped(skipped)
	if len(*warnings) != 1 {
		t.Fatalf("expected exactly one warning, got %d", len(*warnings))
	}
}

// Negative: a world-writable cache root reached through a symlink alias is
// rejected (untrusted owner/permission), even though the alias itself is valid.
func TestWP5SelectModCacheDirRejectsWorldWritableRootAlias(t *testing.T) {
	root := t.TempDir()
	badReal := makeModCacheFixture(t, root, "writable-mod")
	if err := os.Chmod(badReal, 0o777); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(badReal, 0o755) })
	alias := symlinkAlias(t, root, "writable-alias", badReal)
	controlled := t.TempDir()

	k, _ := newModCacheTestKernel(t, []string{controlled}, []string{alias})
	selected, skipped := k.selectModCacheDir()
	if selected != "" {
		t.Fatalf("world-writable cache must not be selected, got %q", selected)
	}
	if skipped[modCacheReasonTrustedDir] != 1 {
		t.Fatalf("expected trusted_runtime_dir_denied=1, got %v", skipped)
	}
}

// Negative: a canonical, trusted cache root whose cache/download tree is
// world-writable must still be rejected by the retained runtimeDir guard.
func TestWP5SelectModCacheDirRejectsWorldWritableDownload(t *testing.T) {
	root := t.TempDir()
	real := makeModCacheFixture(t, root, "download-writable")
	download := filepath.Join(real, "cache", "download")
	if err := os.Chmod(download, 0o777); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(download, 0o755) })
	alias := symlinkAlias(t, root, "dl-alias", real)
	controlled := t.TempDir()

	k, _ := newModCacheTestKernel(t, []string{controlled}, []string{alias})
	selected, skipped := k.selectModCacheDir()
	if selected != "" {
		t.Fatalf("world-writable download cache must not be selected, got %q", selected)
	}
	if skipped[modCacheReasonDownload] != 1 {
		t.Fatalf("expected download_cache_untrusted_or_missing=1, got %v", skipped)
	}
}

// Warning: all candidates rejected yields one concise warning carrying the
// total count and both categories, and never leaks configured host paths.
func TestWP5WarnModCacheSkippedAggregatedAndPathFree(t *testing.T) {
	root := t.TempDir()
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

	k, warnings := newModCacheTestKernel(t, []string{controlled},
		[]string{ctrlAlias, rootAlias, dlAlias})
	selected, skipped := k.selectModCacheDir()
	if selected != "" {
		t.Fatalf("all candidates must be rejected, selected=%q", selected)
	}
	if skipped[modCacheReasonTrustedDir] != 2 || skipped[modCacheReasonDownload] != 1 {
		t.Fatalf("unexpected category counts: %v", skipped)
	}
	k.warnModCacheSkipped(skipped)
	if len(*warnings) != 1 {
		t.Fatalf("expected one aggregated warning, got %d: %v", len(*warnings), *warnings)
	}
	msg := (*warnings)[0]
	if !strings.Contains(msg, "3 configured candidate(s) skipped") {
		t.Fatalf("warning must report total count 3: %q", msg)
	}
	if !strings.Contains(msg, modCacheReasonTrustedDir+"=2") ||
		!strings.Contains(msg, modCacheReasonDownload+"=1") {
		t.Fatalf("warning must carry per-category counts: %q", msg)
	}
	for _, leaked := range []string{root, controlled, ctrlAlias, rootAlias, dlAlias, badRoot, dlRoot} {
		if strings.Contains(msg, leaked) {
			t.Fatalf("warning leaks host path %q in %q", leaked, msg)
		}
	}
}

// No candidates means no warning and no selection.
func TestWP5SelectModCacheDirEmpty(t *testing.T) {
	k, warnings := newModCacheTestKernel(t, nil, nil)
	selected, skipped := k.selectModCacheDir()
	if selected != "" || len(skipped) != 0 {
		t.Fatalf("empty config must select nothing: %q %v", selected, skipped)
	}
	k.warnModCacheSkipped(skipped)
	if len(*warnings) != 0 {
		t.Fatalf("empty config must not warn: %v", *warnings)
	}
}
