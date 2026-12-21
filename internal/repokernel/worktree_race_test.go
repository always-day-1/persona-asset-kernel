package repokernel

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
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
	defer func() {
		stop.Store(true)
		wg.Wait()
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
	allowedRaceErr := func(err error) bool {
		return err == nil ||
			errors.Is(err, errScope) ||
			errors.Is(err, errBaseChanged) ||
			errors.Is(err, errUncertain) ||
			errors.Is(err, os.ErrNotExist) ||
			errors.Is(err, syscall.ENOENT) ||
			errors.Is(err, syscall.ENOTDIR) ||
			errors.Is(err, syscall.ELOOP) ||
			errors.Is(err, syscall.EEXIST)
	}
	var succeeded, raceBlocked int
	for i := 0; i < 60; i++ {
		var created []createdDir
		if err := replaceObject(baseSnap, "swapdir/victim.txt",
			fileState{exists: true, mode: 0o644, data: []byte("baseline\n")},
			fileState{exists: true, mode: 0o644, data: []byte("updated\n")},
			&created,
		); !allowedRaceErr(err) {
			t.Fatalf("unexpected replaceObject update error: %v", err)
		} else if err == nil {
			succeeded++
		} else {
			raceBlocked++
		}
		if err := replaceObject(baseSnap, "swapdir/victim.txt",
			fileState{exists: true, mode: 0o644, data: []byte("updated\n")},
			fileState{exists: true, mode: 0o644, data: []byte("baseline\n")},
			nil,
		); !allowedRaceErr(err) {
			t.Fatalf("unexpected replaceObject revert error: %v", err)
		}
		extraErr := replaceObject(baseSnap, "swapdir/newsub/extra.txt",
			fileState{},
			fileState{exists: true, mode: 0o644, data: []byte("extra\n")},
			&created,
		)
		if !allowedRaceErr(extraErr) {
			t.Fatalf("unexpected replaceObject newsub error: %v", extraErr)
		}
		for _, c := range created {
			if !c.hasID || c.ino == 0 {
				t.Fatalf("created directory missing (dev, ino) identity: %+v", c)
			}
		}
		if extraErr == nil || len(created) > 0 {
			paths := []string(nil)
			if extraErr == nil {
				paths = []string{"swapdir/newsub/extra.txt"}
			}
			if rerr := restorePaths(baseSnap, &wtSnapshot{
				kernel: k,
				root:   realRoot,
				info:   rootInfo,
				files: map[string]fileState{
					"swapdir/newsub/extra.txt": {exists: true, mode: 0o644, data: []byte("extra\n")},
				},
				links: map[string]string{},
			}, paths, created); rerr != nil && !errors.Is(rerr, errUncertain) {
				t.Fatalf("unexpected restorePaths error: %v", rerr)
			}
		}
	}
	stop.Store(true)
	wg.Wait()
	if succeeded+raceBlocked != 60 {
		t.Fatalf("accounting mismatch: succeeded=%d raceBlocked=%d", succeeded, raceBlocked)
	}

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
	next.files["calc/calc.go"] = fileState{exists: true, mode: 0o644, data: []byte("package calc\n\nfunc Add(a, b int) int { return a + b }\n")}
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
	// Clean up swapped symlink before next sub-cases.
	_ = os.RemoveAll(filepath.Join(snap.root, "newdir"))

	// Keep renamed-aside original directories alive in asideRoot so the OS
	// cannot reuse their (dev, ino) when creating replacement directories.
	asideRoot := t.TempDir()

	// 3a. Empty replacement directory (different inode, zero files inside — an
	//     old rmdir without (dev, ino) verification would delete it!).
	var emptyReplInfo os.FileInfo
	err = view.publish(context.Background(), changes, func() error {
		subPath := filepath.Join(snap.root, "newdir", "sub")
		origInfo, sErr := os.Lstat(subPath)
		if sErr != nil {
			t.Fatal(sErr)
		}
		if mvErr := os.Rename(subPath, filepath.Join(asideRoot, "orig-sub-empty")); mvErr != nil {
			t.Fatal(mvErr)
		}
		if mkErr := os.Mkdir(subPath, 0o755); mkErr != nil {
			t.Fatal(mkErr)
		}
		replInfo, sErr := os.Lstat(subPath)
		if sErr != nil {
			t.Fatal(sErr)
		}
		if os.SameFile(origInfo, replInfo) {
			t.Fatal("replacement directory reused original inode")
		}
		emptyReplInfo = replInfo
		return sealErr
	})
	if !errors.Is(err, errUncertain) {
		t.Fatalf("expected errUncertain when created dir replaced by empty real dir, got %v", err)
	}
	if afterInfo, sErr := os.Lstat(filepath.Join(snap.root, "newdir", "sub")); sErr != nil || !os.SameFile(afterInfo, emptyReplInfo) {
		t.Fatalf("rollback deleted or altered empty replacement directory: info=%v err=%v", afterInfo, sErr)
	}
	_ = os.RemoveAll(filepath.Join(snap.root, "newdir"))

	// 3b. Replacement directory containing a file with the EXACT same name,
	//     mode (0644), and contents ("temp\n") written by publish: rollback MUST
	//     verify created-ancestor (dev, ino) BEFORE touching descendants so the
	//     replacement file is NOT deleted!
	var matchReplInfo os.FileInfo
	err = view.publish(context.Background(), changes, func() error {
		subPath := filepath.Join(snap.root, "newdir", "sub")
		origInfo, sErr := os.Lstat(subPath)
		if sErr != nil {
			t.Fatal(sErr)
		}
		if mvErr := os.Rename(subPath, filepath.Join(asideRoot, "orig-sub-match")); mvErr != nil {
			t.Fatal(mvErr)
		}
		if mkErr := os.Mkdir(subPath, 0o755); mkErr != nil {
			t.Fatal(mkErr)
		}
		replInfo, sErr := os.Lstat(subPath)
		if sErr != nil {
			t.Fatal(sErr)
		}
		if os.SameFile(origInfo, replInfo) {
			t.Fatal("replacement directory reused original inode")
		}
		matchReplInfo = replInfo
		// Exact match of published file: added.txt, 0644, "temp\n"
		if wrErr := os.WriteFile(filepath.Join(subPath, "added.txt"), []byte("temp\n"), 0o644); wrErr != nil {
			t.Fatal(wrErr)
		}
		return sealErr
	})
	if !errors.Is(err, errUncertain) {
		t.Fatalf("expected errUncertain when created dir replaced with matching file, got %v", err)
	}
	if afterInfo, sErr := os.Lstat(filepath.Join(snap.root, "newdir", "sub")); sErr != nil || !os.SameFile(afterInfo, matchReplInfo) {
		t.Fatalf("rollback deleted or altered replacement dir: info=%v err=%v", afterInfo, sErr)
	}
	if data, rerr := os.ReadFile(filepath.Join(snap.root, "newdir", "sub", "added.txt")); rerr != nil || string(data) != "temp\n" {
		t.Fatalf("rollback deleted or modified matching file inside replacement dir: data=%q err=%v", string(data), rerr)
	}
	// Unrelated edited file outside the replaced directory must still be restored to baseline ("a - b").
	if calcData, rerr := os.ReadFile(filepath.Join(snap.root, "calc", "calc.go")); rerr != nil || !strings.Contains(string(calcData), "a - b") {
		t.Fatalf("unrelated file calc/calc.go was not restored during rollback: %q %v", string(calcData), rerr)
	}
}

// TestHarvestWorktreeInPlaceRevalidatesIdentityUnderWorktreeLock verifies that
// HarvestWorktreeInPlaceForTarget reauthorizes and checks os.SameFile +
// read-only policy INSIDE lockWorktree before any destructive cleanup runs.
func TestHarvestWorktreeInPlaceRevalidatesIdentityUnderWorktreeLock(t *testing.T) {
	repoA := initTempGitGoRepo(t, "")
	repoB := initTempGitGoRepo(t, "")
	roRepo := initTempGitGoRepo(t, "")
	// Place an untracked out-of-scope sentinel in repoB and roRepo that in-place
	// harvest would delete if it ever ran against the swapped repository.
	repoBSentinel := filepath.Join(repoB, "untracked_precious.txt")
	if err := os.WriteFile(repoBSentinel, []byte("DO_NOT_DELETE_B\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	roSentinel := filepath.Join(roRepo, "untracked_ro.txt")
	if err := os.WriteFile(roSentinel, []byte("DO_NOT_DELETE_RO\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	baseDir := t.TempDir()
	activeLink := filepath.Join(baseDir, "active")
	if err := os.Symlink(repoA, activeLink); err != nil {
		t.Fatal(err)
	}
	cfg := repoTestConfig(repoA)
	cfg.Domains.ControlledPaths = []string{filepath.Dir(repoA), filepath.Dir(repoB), filepath.Dir(roRepo), baseDir}
	cfg.Domains.RepoRefs = map[string]string{
		"ro":     roRepo,
		"repo_b": repoB,
		"active": activeLink,
	}
	cfg.Domains.ReadOnlyRefs = []string{"ro"}
	k := New(cfg, nil)

	realRepoA, err := canonicalDir(repoA)
	if err != nil {
		t.Fatal(err)
	}
	repoAInfo, err := os.Lstat(realRepoA)
	if err != nil {
		t.Fatal(err)
	}

	// Case 1: Hold lockWorktree(realRepoA), launch HarvestWorktreeInPlaceForTarget,
	// wait deterministically until it reaches lockWorktree(realRepoA), flip
	// activeLink to a DIFFERENT writable repo (repoB), then release. MUST return
	// REPO_BASE_CHANGED and preserve repoB.
	unlock := k.lockWorktree(realRepoA)
	waiting := make(chan struct{}, 1)
	k.mu.Lock()
	k.onWorktreeLockWait = func(string) {
		select {
		case waiting <- struct{}{}:
		default:
		}
	}
	k.mu.Unlock()
	errCh := make(chan error, 1)
	go func() {
		_, herr := k.HarvestWorktreeInPlaceForTarget(context.Background(), activeLink, "", []string{"calc/"}, nil, "active", realRepoA, repoAInfo)
		errCh <- herr
	}()
	<-waiting
	k.mu.Lock()
	k.onWorktreeLockWait = nil
	k.mu.Unlock()
	_ = os.Remove(activeLink)
	if err := os.Symlink(repoB, activeLink); err != nil {
		unlock()
		t.Fatal(err)
	}
	unlock()
	if herr := <-errCh; !errors.Is(herr, errBaseChanged) {
		t.Fatalf("expected REPO_BASE_CHANGED after locked swap to different writable repo, got %v", herr)
	}
	if data, rerr := os.ReadFile(repoBSentinel); rerr != nil || string(data) != "DO_NOT_DELETE_B\n" {
		t.Fatalf("repoB untracked sentinel deleted despite locked identity mismatch: %q %v", string(data), rerr)
	}

	// Case 2: Flip activeLink from repoA to read-only roRepo while waiting on
	// lockWorktree(realRepoA). MUST return MODE_DENIED and preserve roRepo.
	_ = os.Remove(activeLink)
	if err := os.Symlink(repoA, activeLink); err != nil {
		t.Fatal(err)
	}
	unlock = k.lockWorktree(realRepoA)
	waiting = make(chan struct{}, 1)
	k.mu.Lock()
	k.onWorktreeLockWait = func(string) {
		select {
		case waiting <- struct{}{}:
		default:
		}
	}
	k.mu.Unlock()
	go func() {
		_, herr := k.HarvestWorktreeInPlaceForTarget(context.Background(), activeLink, "", []string{"calc/"}, nil, "active", realRepoA, repoAInfo)
		errCh <- herr
	}()
	<-waiting
	k.mu.Lock()
	k.onWorktreeLockWait = nil
	k.mu.Unlock()
	_ = os.Remove(activeLink)
	if err := os.Symlink(roRepo, activeLink); err != nil {
		unlock()
		t.Fatal(err)
	}
	unlock()
	if herr := <-errCh; herr == nil || herr.Error() != "MODE_DENIED" {
		t.Fatalf("expected MODE_DENIED after locked flip to read-only repo, got %v", herr)
	}
	if data, rerr := os.ReadFile(roSentinel); rerr != nil || string(data) != "DO_NOT_DELETE_RO\n" {
		t.Fatalf("roRepo untracked sentinel deleted despite locked read-only flip: %q %v", string(data), rerr)
	}
}

// TestHarvestPublishRevalidatesTargetIdentityUnderWorktreeLock verifies that
// HarvestCopyResultForTarget performs final read-only & os.SameFile identity
// validation inside the worktree lock, rejecting both shifts to read-only repos
// (MODE_DENIED) and shifts to a different writable repo (WORKTREE_BASE_CHANGED).
func TestHarvestPublishRevalidatesTargetIdentityUnderWorktreeLock(t *testing.T) {
	repoA := initTempGitGoRepo(t, "")
	repoB := initTempGitGoRepo(t, "")
	roRepo := initTempGitGoRepo(t, "")
	baseDir := t.TempDir()
	activeLink := filepath.Join(baseDir, "active")
	if err := os.Symlink(repoA, activeLink); err != nil {
		t.Fatal(err)
	}
	cfg := repoTestConfig(repoA)
	cfg.Domains.ControlledPaths = []string{filepath.Dir(repoA), filepath.Dir(repoB), filepath.Dir(roRepo), baseDir}
	cfg.Domains.RepoRefs = map[string]string{
		"ro":     roRepo,
		"repo_b": repoB,
		"active": activeLink,
	}
	cfg.Domains.ReadOnlyRefs = []string{"ro"}
	k := New(cfg, nil)

	// Materialize copy while activeLink points to repoA, then edit copy.
	baseSnap, workCopy, cleanup, err := k.MaterializeIsolatedCopy(context.Background(), activeLink)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if err := os.WriteFile(filepath.Join(workCopy, "calc", "calc.go"), []byte("package calc\n\nfunc Add(a, b int) int { return a + b + 1 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Case 1: Retarget activeLink to a DIFFERENT writable repo (repoB) before publish.
	_ = os.Remove(activeLink)
	if err := os.Symlink(repoB, activeLink); err != nil {
		t.Fatal(err)
	}
	if _, err := k.HarvestCopyResultForTarget(context.Background(), baseSnap, workCopy, nil, nil, true, "active", activeLink); !errors.Is(err, errBaseChanged) {
		t.Fatalf("expected WORKTREE_BASE_CHANGED when target shifted to different writable repo, got %v", err)
	}
	// Neither repoA nor repoB may have been modified.
	for _, repo := range []string{repoA, repoB} {
		data, err := os.ReadFile(filepath.Join(repo, "calc", "calc.go"))
		if err != nil || strings.Contains(string(data), "+ 1") {
			t.Fatalf("repo %s modified despite target identity mismatch: %q %v", repo, string(data), err)
		}
	}

	// Case 2: Hold the worktree lock, start HarvestCopyResultForTarget, and while
	// it waits on the lock flip activeLink back from repoA to roRepo — proves the
	// final read-only revalidation runs INSIDE the worktree lock!
	_ = os.Remove(activeLink)
	if err := os.Symlink(repoA, activeLink); err != nil {
		t.Fatal(err)
	}
	unlock := k.lockWorktree(baseSnap.root)
	waiting := make(chan struct{}, 1)
	k.mu.Lock()
	k.onWorktreeLockWait = func(string) {
		select {
		case waiting <- struct{}{}:
		default:
		}
	}
	k.mu.Unlock()
	errCh := make(chan error, 1)
	go func() {
		_, herr := k.HarvestCopyResultForTarget(context.Background(), baseSnap, workCopy, nil, nil, true, "active", activeLink)
		errCh <- herr
	}()
	// Wait deterministically until HarvestCopyResultForTarget reaches
	// lockWorktree(baseSnap.root), then flip activeLink to roRepo before releasing.
	<-waiting
	k.mu.Lock()
	k.onWorktreeLockWait = nil
	k.mu.Unlock()
	_ = os.Remove(activeLink)
	if err := os.Symlink(roRepo, activeLink); err != nil {
		unlock()
		t.Fatal(err)
	}
	unlock()
	if herr := <-errCh; herr == nil || herr.Error() != "MODE_DENIED" {
		t.Fatalf("expected MODE_DENIED after locked flip to read-only repo, got %v", herr)
	}
	for _, repo := range []string{repoA, roRepo} {
		data, err := os.ReadFile(filepath.Join(repo, "calc", "calc.go"))
		if err != nil || strings.Contains(string(data), "+ 1") {
			t.Fatalf("repo %s modified despite locked read-only flip: %q %v", repo, string(data), err)
		}
	}
}
