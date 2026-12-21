package repokernel

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"syscall"
)

// publishLockPath returns a stable private lock file for a worktree root.
// The lock lives in the OS temp directory so it never pollutes the controlled
// tree; the hash keeps different roots from sharing a lock.
func publishLockPath(root string) string {
	sum := sha256.Sum256([]byte(filepath.Clean(root)))
	return filepath.Join(os.TempDir(), "asset-kernel-publish-"+hex.EncodeToString(sum[:16])+".lock")
}

// acquirePublishLock serializes publishes both inside this process (mutex) and
// across asset-kernel processes (advisory flock on a private lock file). The
// returned release must be called when the publish transaction finishes.
func (k *Kernel) acquirePublishLock(root string) (func(), error) {
	unlockMu := k.lockWorktree(root)
	lockFile, err := os.OpenFile(publishLockPath(root), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		unlockMu()
		return nil, err
	}
	for {
		err = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		_ = lockFile.Close()
		unlockMu()
		return nil, err
	}
	released := false
	return func() {
		if released {
			return
		}
		released = true
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
		unlockMu()
	}, nil
}
