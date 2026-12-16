//go:build darwin

package repokernel

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

const (
	darwinOEvtOnly   = 0x8000 // <sys/fcntl.h> O_EVTONLY: opens vnode metadata without read/FIFO block
	darwinMaxPathLen = 1024   // <sys/syslimits.h> PATH_MAX / MAXPATHLEN
)

// darwinFGetPathFD returns the kernel's canonical on-disk path (exact APFS/HFS+
// catalog case, all symlinks resolved) for an already-opened file descriptor.
func darwinFGetPathFD(fd int) (string, error) {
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

func darwinFGetPath(p string) (string, error) {
	fd, err := syscall.Open(p, darwinOEvtOnly|syscall.O_CLOEXEC, 0)
	if err != nil {
		fd, err = syscall.Open(p, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		if err != nil {
			return "", err
		}
	}
	defer syscall.Close(fd)
	return darwinFGetPathFD(fd)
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

// canonicalPath resolves all symlinks AND recovers the exact on-disk catalog
// casing on case-insensitive APFS/HFS+ via Darwin F_GETPATH so Seatbelt SBPL
// path rules and Go prefix checks cannot drift from kernel vnode paths.
func canonicalPath(p string) (string, error) {
	eval, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", err
	}
	eval = filepath.Clean(eval)
	if got, ferr := darwinFGetPath(eval); ferr == nil && got != "" {
		return got, nil
	}
	// Fallback for non-openable existing entries (e.g. mode 0000 files or Unix
	// domain sockets): canonicalize the parent via F_GETPATH and match the leaf
	// directory entry by inode to recover exact on-disk case.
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

// canonicalizeDarwinPath resolves an existing or not-yet-existing absolute path
// to its canonical APFS/HFS+ disk case by resolving the deepest existing
// ancestor via F_GETPATH and re-attaching any non-existent trailing segments.
func canonicalizeDarwinPath(p string) string {
	clean := filepath.Clean(p)
	if got, err := canonicalPath(clean); err == nil && got != "" {
		return got
	}
	var tail []string
	cur := clean
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if got, err := canonicalPath(cur); err == nil && got != "" {
			for i := len(tail) - 1; i >= 0; i-- {
				got = filepath.Join(got, tail[i])
			}
			return got
		}
	}
	return clean
}
