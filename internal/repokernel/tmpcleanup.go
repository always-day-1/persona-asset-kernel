package repokernel

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	// CodeCopyPrefix is the exact MkdirTemp prefix for isolated code copies.
	CodeCopyPrefix = "asset-kernel-code-copy-"
	// DefaultCodeCopyTTL is how long a copy may survive without an active
	// holder before the janitor removes it.
	DefaultCodeCopyTTL = 6 * time.Hour
	// DefaultCodeCopySweepInterval is the periodic janitor cadence.
	DefaultCodeCopySweepInterval = time.Hour
)

// SweepResult reports what a stale-copy sweep removed or skipped.
type SweepResult struct {
	RemovedDirs   []string `json:"removed_dirs,omitempty"`
	RemovedLocks  []string `json:"removed_locks,omitempty"`
	ActiveSkipped []string `json:"active_skipped,omitempty"`
}

// SweepStaleCodeCopies removes expired isolated code copies under tmpRoot.
// Safety rules:
//   - only entries with the exact CodeCopyPrefix are considered;
//   - symlinks are never followed or removed;
//   - every removed directory must resolve inside tmpRoot;
//   - a copy whose sidecar lock is held (flock LOCK_EX held by a live
//     process) is always treated as active and skipped;
//   - age is measured from the sidecar lock mtime (copy creation) and falls
//     back to directory mtime for copies created before locking existed.
func SweepStaleCodeCopies(tmpRoot string, ttl time.Duration, now time.Time) (SweepResult, error) {
	var res SweepResult
	rootReal, err := filepath.EvalSymlinks(tmpRoot)
	if err != nil {
		return res, err
	}
	entries, err := os.ReadDir(tmpRoot)
	if err != nil {
		return res, err
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, CodeCopyPrefix) {
			continue
		}
		full := filepath.Join(tmpRoot, name)
		if entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		if strings.HasSuffix(name, ".lock") {
			dirName := strings.TrimSuffix(name, ".lock")
			if _, statErr := os.Lstat(filepath.Join(tmpRoot, dirName)); statErr == nil {
				continue // handled together with its directory
			}
			if !expiredAndUnlocked(full, ttl, now) {
				continue
			}
			if err := os.Remove(full); err == nil {
				res.RemovedLocks = append(res.RemovedLocks, name)
			}
			continue
		}
		if !entry.IsDir() {
			continue
		}
		real, err := filepath.EvalSymlinks(full)
		if err != nil || !hasPathPrefix(real, rootReal) {
			continue
		}
		lockPath := full + ".lock"
		if lockHeld(lockPath) {
			res.ActiveSkipped = append(res.ActiveSkipped, name)
			continue
		}
		ageRef := full
		if _, err := os.Stat(lockPath); err == nil {
			ageRef = lockPath
		}
		info, err := os.Stat(ageRef)
		if err != nil {
			continue
		}
		if now.Sub(info.ModTime()) <= ttl {
			continue
		}
		if err := forceRemoveAll(full); err != nil {
			return res, err
		}
		_ = os.Remove(lockPath)
		res.RemovedDirs = append(res.RemovedDirs, name)
	}
	return res, nil
}

// lockHeld reports whether the sidecar lock exists and is currently locked by
// a live process. A missing lock means "no cross-process activity marker".
func lockHeld(lockPath string) bool {
	f, err := os.OpenFile(lockPath, os.O_RDWR, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return true
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return false
}

// expiredAndUnlocked removes nothing itself; it reports whether an orphan
// lock file is both older than ttl and not held.
func expiredAndUnlocked(lockPath string, ttl time.Duration, now time.Time) bool {
	if lockHeld(lockPath) {
		return false
	}
	info, err := os.Stat(lockPath)
	return err == nil && now.Sub(info.ModTime()) > ttl
}

// RunCodeCopyJanitor performs one sweep of every root immediately and then
// repeats on the given interval until ctx is canceled. With no roots it sweeps
// os.TempDir(). Sweep errors are ignored by the ticker path (a later tick
// retries); startup callers can invoke SweepStaleCodeCopies directly to log
// the first result.
func RunCodeCopyJanitor(ctx context.Context, ttl, interval time.Duration, roots ...string) {
	if ttl <= 0 {
		ttl = DefaultCodeCopyTTL
	}
	if interval <= 0 {
		interval = DefaultCodeCopySweepInterval
	}
	if len(roots) == 0 {
		roots = []string{os.TempDir()}
	}
	sweep := func() {
		for _, root := range roots {
			_, _ = SweepStaleCodeCopies(root, ttl, time.Now())
		}
	}
	sweep()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			sweep()
		}
	}
}

// acquireCopyLock creates the sidecar lock file for a freshly materialized
// copy and holds an exclusive flock for the copy's lifetime.
func acquireCopyLock(copyDir string) (*os.File, error) {
	f, err := os.OpenFile(copyDir+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
