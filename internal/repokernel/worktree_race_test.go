package repokernel

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

// TestPublishConfinementAndRollbackUnderConcurrentDirectorySwap stresses
// descriptor-relative mutations (mkdirat/openat/renameat/unlinkat on Darwin;
// /proc/self/fd on Linux) while a concurrent actor repeatedly swaps an in-repo
// subdirectory with a symlink to an outside directory. No mutation or rollback
// may ever escape into the outside directory.
func TestPublishConfinementAndRollbackUnderConcurrentDirectorySwap(t *testing.T) {
	repoDir := initTempGitGoRepo(t, "")
	outside := t.TempDir()
	outsideSentinel := filepath.Join(outside, "victim.txt")
	if err := os.WriteFile(outsideSentinel, []byte("DO_NOT_TOUCH\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outsideSub := filepath.Join(outside, "keep_dir")
	if err := os.Mkdir(outsideSub, 0o700); err != nil {
		t.Fatal(err)
	}

	k := New(repoTestConfig(repoDir), nil)
	realRoot, err := canonicalDir(repoDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(realRoot, "swapdir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realRoot, "swapdir", "victim.txt"), []byte("baseline\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var stop atomic.Bool
	var wg sync.WaitGroup
	target := filepath.Join(realRoot, "swapdir")
	moved := filepath.Join(realRoot, ".swapdir_aside")
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			if err := os.Rename(target, moved); err == nil {
				_ = os.Symlink(outside, target)
				_ = os.Remove(target)
				_ = os.Rename(moved, target)
			}
		}
	}()

	rootInfo, err := os.Lstat(realRoot)
	if err != nil {
		t.Fatal(err)
	}
	baseSnap := &wtSnapshot{
		kernel: k,
		root:   realRoot,
		info:   rootInfo,
		files: map[string]fileState{
			"swapdir/victim.txt": {exists: true, mode: 0o644, data: []byte("baseline\n")},
		},
		links: map[string]string{},
	}
	for i := 0; i < 60; i++ {
		var created []string
		_ = replaceObject(baseSnap, "swapdir/victim.txt",
			fileState{exists: true, mode: 0o644, data: []byte("baseline\n")},
			fileState{exists: true, mode: 0o644, data: []byte("updated\n")},
			&created,
		)
		_ = replaceObject(baseSnap, "swapdir/victim.txt",
			fileState{exists: true, mode: 0o644, data: []byte("updated\n")},
			fileState{exists: true, mode: 0o644, data: []byte("baseline\n")},
			nil,
		)
		_ = replaceObject(baseSnap, "swapdir/newsub/extra.txt",
			fileState{},
			fileState{exists: true, mode: 0o644, data: []byte("extra\n")},
			&created,
		)
		_ = restorePaths(baseSnap, &wtSnapshot{
			kernel: k,
			root:   realRoot,
			info:   rootInfo,
			files: map[string]fileState{
				"swapdir/newsub/extra.txt": {exists: true, mode: 0o644, data: []byte("extra\n")},
			},
			links: map[string]string{},
		}, []string{"swapdir/newsub/extra.txt"}, created)
	}
	stop.Store(true)
	wg.Wait()

	// Ensure outside sentinel and outside directory stayed completely untouched.
	got, err := os.ReadFile(outsideSentinel)
	if err != nil || string(got) != "DO_NOT_TOUCH\n" {
		t.Fatalf("outside sentinel modified or removed! got=%q err=%v", string(got), err)
	}
	if entries, err := os.ReadDir(outside); err != nil || len(entries) != 2 {
		t.Fatalf("unexpected mutation inside outside directory: entries=%v err=%v", entries, err)
	}
	if _, err := os.Stat(outsideSub); err != nil {
		t.Fatalf("outsideSub removed during rollback: %v", err)
	}
}

// TestPublishRollbackIntegrityWhenSealFails verifies that a failed seal rolls
// back created nested directories and edited files cleanly, and refuses to
// follow a symlink swapped into a created directory during rollback.
func TestPublishRollbackIntegrityWhenSealFails(t *testing.T) {
	repoDir := initTempGitGoRepo(t, "")
	k := New(repoTestConfig(repoDir), nil)
	snap, _, err := k.SnapshotWorktree(context.Background(), repoDir)
	if err != nil {
		t.Fatal(err)
	}

	next := snap.edit()
	next.files["newdir/sub/added.txt"] = fileState{exists: true, mode: 0o644, data: []byte("temp\n")}
	next.files["calc/calc.go"] = fileState{exists: true, mode: 0o644, data: []byte("package calc\n\nfunc Add(a, b int) int { return a - b }\n")}
	view := repoSnapshotView{before: snap, after: next}
	changes := view.changes()

	sealErr := errors.New("SEAL_ABORTED")
	if err := view.publish(context.Background(), changes, func() error { return sealErr }); !errors.Is(err, sealErr) {
		t.Fatalf("expected sealErr after clean rollback, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(snap.root, "newdir")); !os.IsNotExist(err) {
		t.Fatalf("created directory newdir survived rollback: err=%v", err)
	}
	if !snap.matches(context.Background()) {
		t.Fatal("baseline snapshot no longer matches after rollback")
	}

	// Now swap created directory with a symlink to an outside dir inside seal()
	// so rollback MUST refuse to remove the outside dir and report errUncertain.
	outside := t.TempDir()
	outsideTarget := filepath.Join(outside, "precious")
	if err := os.Mkdir(outsideTarget, 0o700); err != nil {
		t.Fatal(err)
	}
	err = view.publish(context.Background(), changes, func() error {
		_ = os.RemoveAll(filepath.Join(snap.root, "newdir", "sub"))
		_ = os.Symlink(outsideTarget, filepath.Join(snap.root, "newdir", "sub"))
		return sealErr
	})
	if !errors.Is(err, errUncertain) {
		t.Fatalf("expected errUncertain when created dir swapped with symlink, got %v", err)
	}
	if _, statErr := os.Stat(outsideTarget); statErr != nil {
		t.Fatalf("rollback followed symlink and deleted outsideTarget: %v", statErr)
	}
}
