//go:build darwin

package repokernel

import (
	"bytes"
	"errors"
	"fmt"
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
			return "", errno
		}
		break
	}
	if n := bytes.IndexByte(buf[:], 0); n >= 0 {
		return filepath.Clean(string(buf[:n])), nil
	}
	return filepath.Clean(string(buf[:])), nil
}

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
	got, err := darwinFGetPathFD(fd)
	if err != nil {
		return "", multiLink, err
	}
	return got, multiLink, nil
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

// canonicalPath resolves all symlinks AND recovers the exact on-disk catalog
// casing on case-insensitive APFS/HFS+ via Darwin F_GETPATH. It fails closed
// whenever disk spelling or inode identity cannot be established (for example
// when parent enumeration fails on a mode-0111 directory).
func canonicalPath(p string) (string, error) {
	eval, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", err
	}
	eval = filepath.Clean(eval)
	// Directories and single-link files cannot return a sibling hard-link alias
	// from XNU F_GETPATH, so accept F_GETPATH directly to preserve APFS firmlink
	// canonicalization (/System/Volumes/Data/...) and Unicode NFC/NFD catalog
	// names. For hard-linked files (nlink > 1, such as /usr/bin/* Xcode shims),
	// only take the fast path on an exact match; otherwise resolve via the
	// canonical parent directory and leaf inode identity.
	if got, multiLink, ferr := darwinFGetPath(eval); ferr == nil && got != "" && (!multiLink || got == eval) {
		return got, nil
	}
	// Fallback for non-openable existing entries (mode 0000 files, Unix domain
	// sockets): canonicalize parent via F_GETPATH and match the leaf entry by
	// inode identity. Any error fails closed.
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

// resolveDarwinBoundaryPath resolves an absolute boundary path for Seatbelt
// deny rules, explicitly distinguishing truly missing paths from dangling
// symlinks and resolution errors:
//   - Existing entries resolve via canonicalPath (F_GETPATH); dangling links
//     and non-ENOENT errors return an error so the caller fails closed.
//   - Truly missing paths (ENOENT with no dangling symlink or unreadable
//     ancestor) resolve the deepest existing ancestor via canonicalPath and
//     re-attach the missing suffix so Seatbelt still protects paths created
//     after sandbox launch.
func resolveDarwinBoundaryPath(p string) (string, error) {
	if p == "" || !filepath.IsAbs(p) || strings.ContainsAny(p, "\x00\r\n") {
		return "", errScope
	}
	clean := filepath.Clean(p)
	if clean == "/" {
		return "", errScope
	}
	info, lerr := os.Lstat(clean)
	if lerr == nil {
		real, cerr := canonicalPath(clean)
		if cerr != nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return "", fmt.Errorf("dangling or unresolvable symlink %q: %w", p, cerr)
			}
			return "", cerr
		}
		if real == "/" {
			return "", errScope
		}
		return real, nil
	}
	if !errors.Is(lerr, os.ErrNotExist) {
		return "", lerr
	}
	var tail []string
	cur := clean
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", errScope
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		pinfo, perr := os.Lstat(cur)
		if perr == nil {
			realAnc, cerr := canonicalPath(cur)
			if cerr != nil {
				if pinfo.Mode()&os.ModeSymlink != 0 {
					return "", fmt.Errorf("dangling symlink ancestor %q: %w", cur, cerr)
				}
				return "", cerr
			}
			full := realAnc
			for i := len(tail) - 1; i >= 0; i-- {
				full = filepath.Join(full, tail[i])
			}
			if full == "/" {
				return "", errScope
			}
			return full, nil
		}
		if !errors.Is(perr, os.ErrNotExist) {
			return "", perr
		}
	}
}
