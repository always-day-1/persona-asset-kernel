//go:build darwin

package config

import (
	"bytes"
	"fmt"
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

func darwinMatchDiskEntry(dir, name string) (string, error) {
	targetInfo, err := os.Lstat(filepath.Join(dir, name))
	if err != nil {
		return "", err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	for _, entry := range entries {
		if !strings.EqualFold(entry.Name(), name) {
			continue
		}
		info, ierr := entry.Info()
		if ierr == nil && os.SameFile(targetInfo, info) {
			return entry.Name(), nil
		}
	}
	return "", fmt.Errorf("cannot verify canonical disk entry for %q in %q", name, dir)
}

// canonicalPath resolves symlinks and recovers exact APFS/HFS+ on-disk casing
// via Darwin F_GETPATH. It fails closed whenever disk spelling or inode
// identity cannot be established (e.g. unreadable parent directory).
func canonicalPath(p string) (string, error) {
	eval, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", err
	}
	eval = filepath.Clean(eval)
	if got, ferr := darwinFGetPath(eval); ferr == nil && got != "" {
		return got, nil
	}
	// Fallback for existing entries that cannot be opened directly (mode 0000
	// files, Unix domain sockets): canonicalize the parent via F_GETPATH and
	// match the leaf entry by inode identity. Any error fails closed.
	parent := filepath.Dir(eval)
	if parent == eval {
		return eval, nil
	}
	canonParent, perr := canonicalPath(parent)
	if perr != nil {
		return "", perr
	}
	diskName, derr := darwinMatchDiskEntry(canonParent, filepath.Base(eval))
	if derr != nil {
		return "", derr
	}
	return filepath.Join(canonParent, diskName), nil
}
