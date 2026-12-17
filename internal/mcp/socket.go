package mcp

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

func maxUnixSocketPathBytes() int {
	if runtime.GOOS == "darwin" {
		return 104
	}
	return 108
}

func effectiveUnixSocketPathLen(path string) int {
	n := len(path)
	if runtime.GOOS == "darwin" {
		// macOS resolves /tmp, /var, and /etc to /private/{tmp,var,etc} (+8 bytes).
		// Reject paths whose canonical /private expansion would exceed sun_path so
		// callers using realpathSync (such as BotMux) never fail on connect.
		if strings.HasPrefix(path, "/tmp/") || strings.HasPrefix(path, "/var/") || strings.HasPrefix(path, "/etc/") {
			n += len("/private")
		}
	}
	return n
}

func validateUnixSocketPath(path string) error {
	if limit := maxUnixSocketPathBytes(); effectiveUnixSocketPathLen(path) >= limit {
		return fmt.Errorf("unix socket path too long (%d bytes, exceeds %s sockaddr_un limit of %d bytes); use a shorter runtime/socket directory", effectiveUnixSocketPathLen(path), runtime.GOOS, limit-1)
	}
	return nil
}

type lockedSocket struct {
	*net.UnixListener
	closeSocket func() error
}

func (listener *lockedSocket) Close() error {
	return listener.closeSocket()
}

func (listener *TierListener) Close() error {
	return listener.ln.Close()
}

func ownedByServer(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == os.Geteuid()
}

func lockSocket(path string) (*os.File, error) {
	parent, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	if !parent.IsDir() || !ownedByServer(parent) || parent.Mode().Perm() != 0o700 {
		return nil, errors.New("socket directory must be owned by the server with mode 0700")
	}
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := lock.Stat()
	if err != nil || !info.Mode().IsRegular() || !ownedByServer(info) || info.Mode().Perm() != 0o600 {
		_ = lock.Close()
		return nil, errors.New("unsafe socket lock file")
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("acquire socket lock: %w", err)
	}
	return lock, nil
}

func removeSameSocket(path string, previous os.FileInfo) error {
	current, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if current.Mode()&os.ModeSocket == 0 || !os.SameFile(previous, current) {
		return errors.New("refusing to remove replaced socket")
	}
	return os.Remove(path)
}

func removeStaleSocket(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSocket == 0 || !ownedByServer(info) {
		return errors.New("refusing to replace non-socket or foreign socket")
	}
	conn, err := net.DialTimeout("unix", path, 250*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		return errors.New("socket is already serving")
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return fmt.Errorf("cannot confirm stale socket: %w", err)
	}
	return removeSameSocket(path, info)
}

func listenLocked(path string) (*lockedSocket, error) {
	if err := validateUnixSocketPath(path); err != nil {
		return nil, err
	}
	lock, err := lockSocket(path)
	if err != nil {
		return nil, err
	}
	if err := removeStaleSocket(path); err != nil {
		_ = lock.Close()
		return nil, err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		_ = lock.Close()
		return nil, err
	}
	listener.SetUnlinkOnClose(false)
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSocket == 0 || !ownedByServer(info) {
		_ = listener.Close()
		_ = lock.Close()
		return nil, errors.New("cannot verify bound socket identity")
	}
	closeSocket := sync.OnceValue(func() error {
		err := listener.Close()
		if errors.Is(err, net.ErrClosed) {
			err = nil
		}
		return errors.Join(err, removeSameSocket(path, info), lock.Close())
	})
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, errors.Join(err, closeSocket())
	}
	current, err := os.Lstat(path)
	if err != nil || !os.SameFile(info, current) || current.Mode().Perm() != 0o600 {
		return nil, errors.Join(errors.New("cannot verify socket mode 0600"), closeSocket())
	}
	return &lockedSocket{UnixListener: listener, closeSocket: closeSocket}, nil
}
