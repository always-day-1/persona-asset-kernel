//go:build darwin

package config

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

const (
	darwinOEvtOnly   = 0x8000 // <sys/fcntl.h> O_EVTONLY
	darwinMaxPathLen = 1024   // <sys/syslimits.h> PATH_MAX / MAXPATHLEN
)

func darwinFGetPath(p string) (string, error) {
	fd, err := syscall.Open(p, darwinOEvtOnly|syscall.O_CLOEXEC, 0)
	if err != nil {
		fd, err = syscall.Open(p, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		if err != nil {
			return "", err
		}
	}
	defer syscall.Close(fd)
	var buf [darwinMaxPathLen]byte
	_, _, errno := syscall.Syscall(
		syscall.SYS_FCNTL,
		uintptr(fd),
		uintptr(syscall.F_GETPATH),
		uintptr(unsafe.Pointer(&buf[0])),
	)
	if errno != 0 {
		return "", errno
	}
	if n := bytes.IndexByte(buf[:], 0); n >= 0 {
		return filepath.Clean(string(buf[:n])), nil
	}
	return filepath.Clean(string(buf[:])), nil
}

func darwinMatchDiskEntry(dir, name string) string {
	targetInfo, err := os.Lstat(filepath.Join(dir, name))
	if err != nil {
		return name
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return name
	}
	for _, entry := range entries {
		if !strings.EqualFold(entry.Name(), name) {
			continue
		}
		if info, ierr := entry.Info(); ierr == nil && os.SameFile(targetInfo, info) {
			return entry.Name()
		}
	}
	return name
}

// canonicalPath resolves symlinks and recovers exact APFS/HFS+ on-disk casing
// via Darwin F_GETPATH so controlled-root containment and Homebrew trust checks
// cannot be bypassed with case-mismatched paths.
func canonicalPath(p string) (string, error) {
	eval, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", err
	}
	eval = filepath.Clean(eval)
	if got, ferr := darwinFGetPath(eval); ferr == nil && got != "" {
		return got, nil
	}
	parent := filepath.Dir(eval)
	if parent == eval {
		return eval, nil
	}
	canonParent, perr := canonicalPath(parent)
	if perr != nil {
		return eval, nil
	}
	return filepath.Join(canonParent, darwinMatchDiskEntry(canonParent, filepath.Base(eval))), nil
}
