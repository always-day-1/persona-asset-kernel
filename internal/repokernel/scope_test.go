package repokernel

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

func TestRepositoryAuthorizationAndObjectScope(t *testing.T) {
	ctx := context.Background()
	dir := initTempGitGoRepo(t, "https://example.com/project/repo.git")
	other := initTempGitGoRepo(t, "")
	kernel := New(repoTestConfig(dir), nil)

	if _, err := New(config.Default(), nil).authorizedDir(dir); err == nil {
		t.Fatal("empty root list must deny access")
	}
	if _, err := kernel.authorizedRepo(ctx, other); err == nil {
		t.Fatal("outside repo must be denied")
	}
	if _, err := kernel.authorizedRepo(ctx, dir); err != nil {
		t.Fatalf("authorized repo rejected: %v", err)
	}

	// Links and traversal must be rejected by safeJoin.
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "target.go"), []byte("outside"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{
		"linked":   outside,
		"dangling": filepath.Join(outside, "new"),
		"alias":    filepath.Join(dir, "calc"),
	} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"linked/target.go", "linked/missing/child", "dangling", "alias/other.go", "../escape", "calc/../go.mod", ".git/config", "/tmp"} {
		if _, err := safeJoin(dir, path); err == nil {
			t.Errorf("unsafe join accepted %q", path)
		}
	}
}

func TestPublishRefusesChangedBaseline(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	kernel := New(repoTestConfig(dir), nil)
	ctx := context.Background()
	snap, err := kernel.takeSnapshot(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	next := snap.edit()
	next.files["calc/calc.go"] = fileState{exists: true, mode: 0o644, data: []byte("package calc\n")}

	// Mutate worktree out-of-band before publish.
	if err := os.WriteFile(filepath.Join(dir, "calc/calc.go"), []byte("concurrent edit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	view := repoSnapshotView{before: snap, after: next}
	if err := view.publish(ctx, view.changes(), func() error { return nil }); !errors.Is(err, errBaseChanged) {
		t.Fatalf("expected errBaseChanged on concurrent mutation, got %v", err)
	}
}

func TestSubdirectoryRefCannotClimbToRepository(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	sub := filepath.Join(dir, "calc")
	cfg := repoTestConfig(dir)
	cfg.Domains.RepoRefs = map[string]string{"sub_only": sub}
	kernel := New(cfg, nil)
	if _, err := kernel.authorizedRepo(context.Background(), sub); err == nil {
		t.Fatal("subdirectory handle widened to enclosing git root")
	}
}
