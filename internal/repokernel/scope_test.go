package repokernel

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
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

func TestPinnedObjectAccessReadsRegularAndRejectsSymlinks(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	realDir, err := canonicalDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(realDir, "calc", "escape.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(realDir, "linked_dir")); err != nil {
		t.Fatal(err)
	}

	// Regular file read through pinned parent succeeds.
	state, err := readObject(realDir, "calc/calc.go", 64*1024)
	if err != nil || !state.exists || len(state.data) == 0 {
		t.Fatalf("readObject(calc/calc.go) failed: state=%+v err=%v", state, err)
	}
	// Symlink file is rejected by readObject and readable only as raw link target via readLinkObject.
	if _, err := readObject(realDir, "calc/escape.txt", 64*1024); err == nil {
		t.Fatal("readObject accepted symlink leaf")
	}
	target, err := readLinkObject(realDir, "calc/escape.txt")
	if err != nil || target != filepath.Join(outside, "secret.txt") {
		t.Fatalf("readLinkObject mismatch: target=%q err=%v", target, err)
	}
	// Traversal through symlinked directory is rejected by both readObject and readLinkObject.
	if _, err := readObject(realDir, "linked_dir/secret.txt", 64*1024); err == nil {
		t.Fatal("readObject traversed symlinked directory")
	}
	if _, err := readLinkObject(realDir, "linked_dir/secret.txt"); err == nil {
		t.Fatal("readLinkObject traversed symlinked directory")
	}
	// Pinned parent creation succeeds for valid nested path and rejects symlink parent.
	var created []createdDir
	parent, full, err := pinParent(realDir, "nested/sub/ok.txt", &created)
	if err != nil {
		t.Fatalf("pinParent(nested/sub/ok.txt) failed: %v", err)
	}
	createdRels := make([]string, len(created))
	for i, entry := range created {
		if !entry.hasID || entry.ino == 0 {
			parent.Close()
			t.Fatalf("missing createdDir identity: %+v", entry)
		}
		createdRels[i] = entry.rel
	}
	if !slices.Equal(createdRels, []string{"nested", "nested/sub"}) {
		parent.Close()
		t.Fatalf("unexpected created dirs %v", createdRels)
	}
	if runtime.GOOS == "linux" {
		wantFDPath := fmt.Sprintf("/proc/self/fd/%d/ok.txt", parent.Fd())
		if full != wantFDPath {
			parent.Close()
			t.Fatalf("unexpected Linux pinned path %q, want %q", full, wantFDPath)
		}
		if resolved, err := os.Readlink(filepath.Dir(full)); err != nil || resolved != filepath.Join(realDir, "nested/sub") {
			parent.Close()
			t.Fatalf("unexpected Linux pinned parent link %q err=%v", resolved, err)
		}
	} else if full != filepath.Join(realDir, "nested/sub/ok.txt") {
		parent.Close()
		t.Fatalf("unexpected pinned path %q", full)
	}
	if err := verifyPinnedParent(realDir, parent, full); err != nil {
		parent.Close()
		t.Fatalf("verifyPinnedParent failed: %v", err)
	}
	parent.Close()
	if p, _, err := pinParent(realDir, "linked_dir/pwn.txt", &created); err == nil {
		p.Close()
		t.Fatal("pinParent traversed symlinked directory")
	}
}
