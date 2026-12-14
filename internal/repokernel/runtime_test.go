package repokernel

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRuntimeRejectsUntrustedTools(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	kernel := New(repoTestConfig(dir), nil)
	ctx := context.Background()
	fake := t.TempDir()
	for _, tool := range []string{"git", "bwrap", "go"} {
		if err := os.Symlink(filepath.Join(dir, "go.mod"), filepath.Join(fake, tool)); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", fake)
	if _, err := trustedExecutable("bwrap"); err == nil {
		t.Fatal("untrusted launcher accepted")
	}
	if err := kernel.gitCommand(ctx, dir, "status").Run(); err == nil {
		t.Fatal("untrusted git accepted")
	}
}

func TestExplicitToolPathsAndRevalidation(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	cfg := repoTestConfig(dir)
	cfg.Gates.ToolPaths = map[string]string{}
	for _, name := range []string{"git", "go", "bwrap"} {
		path := os.Getenv("ASSET_KERNEL_TEST_" + strings.ToUpper(name))
		if path == "" {
			var err error
			path, err = trustedExecutable(name)
			if err != nil {
				t.Skip(err)
			}
		}
		cfg.Gates.ToolPaths[name] = path
	}
	t.Setenv("PATH", "")
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}
	kernel := New(cfg, nil)
	for name, path := range cfg.Gates.ToolPaths {
		want, err := filepath.EvalSymlinks(path)
		if err != nil {
			t.Fatal(err)
		}
		got, err := kernel.executable(name)
		if err != nil || got != want {
			t.Fatalf("tool %s skipped explicit path: %s %v", name, got, err)
		}
	}

	// Revalidation must catch a binary replaced with a symlink into controlled_paths.
	tools := t.TempDir()
	binary := filepath.Join(tools, "launcher")
	if err := os.WriteFile(binary, []byte("fixture"), 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(tools, "bwrap")
	if err := os.Symlink(binary, alias); err != nil {
		t.Fatal(err)
	}
	cfg2 := repoTestConfig(dir)
	cfg2.Gates.ToolPaths = map[string]string{"bwrap": alias}
	if err := cfg2.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}
	k2 := New(cfg2, nil)
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "go.mod"), alias); err != nil {
		t.Fatal(err)
	}
	if _, err := k2.executable("bwrap"); err == nil {
		t.Fatal("revalidation accepted symlink into controlled repo")
	}
}

func TestForceRemoveAllReadOnlyTree(t *testing.T) {
	root := t.TempDir()
	nested := filepath.Join(root, "a", "b")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nested, "file.txt"), []byte("x"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(nested, 0o500); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(nested), 0o500); err != nil {
		t.Fatal(err)
	}
	if err := forceRemoveAll(filepath.Dir(nested)); err != nil {
		t.Fatalf("forceRemoveAll failed: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(nested)); !os.IsNotExist(err) {
		t.Fatalf("directory survived forceRemoveAll: %v", err)
	}
}
