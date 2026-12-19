// Package privatefile implements the hardened on-disk primitives shared by
// the LLM trace/witness store and the security/operations event JSONL:
// owner-only regular files (mode 0600), O_NOFOLLOW, owner and link-count
// checks, advisory flock serialization, and fsync of data plus parent dir.
package privatefile

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// ErrNotPrivate is returned when a path is not a private regular file owned by
// the current user with mode exactly 0600 (or, for a freshly created file, the
// mode enforced by OpenFile).
var ErrNotPrivate = errors.New("private files must be 0600 regular files owned by the service user")

// Open opens path with the given flags, adding O_NOFOLLOW|O_NONBLOCK and the
// 0600 create mode. Existing files must be regular, owned by the effective
// user, non-symlinks and mode 0600; files opened for writing additionally
// must have exactly one link.
func Open(path string, flags int) (*os.File, error) {
	file, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() || (flags != os.O_RDONLY && stat.Nlink != 1) ||
		!info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		_ = file.Close()
		return nil, ErrNotPrivate
	}
	return file, nil
}

// Read reads a private file fully through Open.
func Read(path string) ([]byte, error) {
	file, err := Open(path, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(file)
	return data, errors.Join(err, file.Close())
}

// Lock acquires an exclusive flock on "<path>.lock" (created 0600). The
// returned file must be closed to release the lock.
func Lock(path string) (*os.File, error) {
	lock, err := Open(path+".lock", os.O_CREATE|os.O_RDWR)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		_ = lock.Close()
		return nil, err
	}
	return lock, nil
}

// SyncDir fsyncs a directory so newly created files and renames are durable.
func SyncDir(dir string) error {
	handle, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(handle.Sync(), handle.Close())
}

// Append serializes one complete line against the "<path>.lock" flock and
// appends it durably. Callers must include the trailing newline in line.
func Append(path string, line []byte) error {
	lock, err := Lock(path)
	if err != nil {
		return err
	}
	defer lock.Close()
	return AppendLocked(path, line)
}

// AppendLocked appends one complete line; the caller holds the lock. It
// rejects a file whose last byte is not a newline when it already has data,
// so a torn trailing line can never be silently extended.
func AppendLocked(path string, line []byte) error {
	file, err := Open(path, os.O_CREATE|os.O_RDWR|os.O_APPEND)
	if err != nil {
		return err
	}
	info, err := file.Stat()
	if err == nil && info.Size() > 0 {
		var tail [1]byte
		if _, err = file.ReadAt(tail[:], info.Size()-1); err == nil && tail[0] != '\n' {
			err = errors.New("incomplete line in private log")
		}
	}
	if err == nil && len(line) != 0 {
		_, err = file.Write(line)
	}
	if err = errors.Join(err, file.Sync(), file.Close(), SyncDir(filepath.Dir(path))); err != nil {
		return err
	}
	return nil
}
