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

func darwinOpenIgnoringEINTR(p string, mode int, perm uint32) (int, error) {
	for {
		fd, err := syscall.Open(p, mode, perm)
		if err != syscall.EINTR {
			return fd, err
		}
	}
}

func darwinFstatIgnoringEINTR(fd int, st *syscall.Stat_t) error {
	for {
		err := syscall.Fstat(fd, st)
		if err != syscall.EINTR {
			return err
		}
	}
}

func darwinFGetPath(p string) (string, bool, error) {
	fd, err := darwinOpenIgnoringEINTR(p, darwinOEvtOnly|syscall.O_CLOEXEC, 0)
	if err != nil {
		fd, err = darwinOpenIgnoringEINTR(p, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		if err != nil {
			return "", false, err
		}
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err := darwinFstatIgnoringEINTR(fd, &st); err != nil {
		return "", false, err
	}
	multiLink := (st.Mode&syscall.S_IFMT) != syscall.S_IFDIR && st.Nlink > 1
	var buf [darwinMaxPathLen]byte
	for {
		_, _, errno := syscall.Syscall(
			syscall.SYS_FCNTL,
			uintptr(fd),
			uintptr(syscall.F_GETPATH),
			uintptr(unsafe.Pointer(&buf[0])),
		)
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return "", multiLink, errno
		}
		break
	}
	if n := bytes.IndexByte(buf[:], 0); n >= 0 {
		return filepath.Clean(string(buf[:n])), multiLink, nil
	}
	return filepath.Clean(string(buf[:])), multiLink, nil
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
	var foldMatch string
	for _, entry := range entries {
		entryName := entry.Name()
		if entryName != name && !strings.EqualFold(entryName, name) {
			continue
		}
		info, ierr := entry.Info()
		if ierr != nil || !os.SameFile(targetInfo, info) {
			continue
		}
		if entryName == name {
			return entryName, nil
		}
		if foldMatch == "" {
			foldMatch = entryName
		}
	}
	if foldMatch != "" {
		return foldMatch, nil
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
	// Accept F_GETPATH directly for directories and single-link files (preserving
	// APFS firmlinks and Unicode NFC/NFD catalog names); for hard-linked files
	// (nlink > 1), require an exact match or fall back to canonical parent + leaf.
	if got, multiLink, ferr := darwinFGetPath(eval); ferr == nil && got != "" && (!multiLink || got == eval) {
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
