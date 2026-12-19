package repokernel

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func writeOld(t *testing.T, path string, old time.Time) {
	t.Helper()
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
}

func TestWP04SweepRemovesExpiredCopiesOnly(t *testing.T) {
	root := t.TempDir()
	now := time.Now()
	old := now.Add(-DefaultCodeCopyTTL - time.Hour)
	recent := now.Add(-time.Minute)

	// Expired, unlocked copy with sidecar lock aged at creation.
	oldCopy := filepath.Join(root, CodeCopyPrefix+"olddeadbeef")
	if err := os.MkdirAll(filepath.Join(oldCopy, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oldCopy, "a.go"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldLock := oldCopy + ".lock"
	if err := os.WriteFile(oldLock, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	writeOld(t, oldLock, old)

	// Fresh copy must survive.
	newCopy := filepath.Join(root, CodeCopyPrefix+"fresh1234")
	if err := os.MkdirAll(newCopy, 0o755); err != nil {
		t.Fatal(err)
	}
	newLock := newCopy + ".lock"
	if err := os.WriteFile(newLock, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	writeOld(t, newLock, recent)

	// Expired but actively locked copy must survive.
	activeCopy := filepath.Join(root, CodeCopyPrefix+"active9999")
	if err := os.MkdirAll(activeCopy, 0o755); err != nil {
		t.Fatal(err)
	}
	activeLockPath := activeCopy + ".lock"
	activeLock, err := os.OpenFile(activeLockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer activeLock.Close()
	if err := syscall.Flock(int(activeLock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	writeOld(t, activeLockPath, old)

	// Orphan expired lock without directory.
	orphanLock := filepath.Join(root, CodeCopyPrefix+"orphanabcd.lock")
	if err := os.WriteFile(orphanLock, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	writeOld(t, orphanLock, old)

	// Unrelated directory and a symlink with the prefix must be untouched.
	other := filepath.Join(root, "unrelated-dir")
	if err := os.Mkdir(other, 0o755); err != nil {
		t.Fatal(err)
	}
	linkName := CodeCopyPrefix + "symlink0000"
	if err := os.Symlink(other, filepath.Join(root, linkName)); err != nil {
		t.Fatal(err)
	}

	res, err := SweepStaleCodeCopies(root, DefaultCodeCopyTTL, now)
	if err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if len(res.RemovedDirs) != 1 || res.RemovedDirs[0] != "asset-kernel-code-copy-olddeadbeef" {
		t.Fatalf("expected only old copy removed, got %+v", res)
	}
	if len(res.RemovedLocks) != 1 || res.RemovedLocks[0] != "asset-kernel-code-copy-orphanabcd.lock" {
		t.Fatalf("expected orphan lock removed, got %+v", res)
	}
	if len(res.ActiveSkipped) != 1 || res.ActiveSkipped[0] != "asset-kernel-code-copy-active9999" {
		t.Fatalf("expected active copy skipped, got %+v", res)
	}
	if _, err := os.Lstat(oldCopy); !os.IsNotExist(err) {
		t.Fatalf("old copy should be gone: %v", err)
	}
	if _, err := os.Lstat(oldLock); !os.IsNotExist(err) {
		t.Fatalf("old lock should be gone: %v", err)
	}
	if _, err := os.Lstat(newCopy); err != nil {
		t.Fatalf("fresh copy must survive: %v", err)
	}
	if _, err := os.Lstat(activeCopy); err != nil {
		t.Fatalf("active copy must survive: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(root, linkName)); err != nil {
		t.Fatalf("symlink entry must never be removed: %v", err)
	}
	if _, err := os.Lstat(other); err != nil {
		t.Fatalf("unrelated dir must survive: %v", err)
	}
}

func TestWP04LockedOldCopyIsActive(t *testing.T) {
	root := t.TempDir()
	copyDir := filepath.Join(root, CodeCopyPrefix+"held")
	if err := os.MkdirAll(copyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	lockFile, err := acquireCopyLock(copyDir)
	if err != nil {
		t.Fatal(err)
	}
	defer lockFile.Close()
	old := time.Now().Add(-DefaultCodeCopyTTL - time.Hour)
	writeOld(t, copyDir+".lock", old)

	res, err := SweepStaleCodeCopies(root, DefaultCodeCopyTTL, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.ActiveSkipped) != 1 || res.ActiveSkipped[0] != CodeCopyPrefix+"held" {
		t.Fatalf("locked old copy must be active-skipped: %+v", res)
	}
	if _, err := os.Lstat(copyDir); err != nil {
		t.Fatalf("locked copy must survive: %v", err)
	}
}
