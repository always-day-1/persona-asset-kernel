//go:build darwin

package repokernel

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

// Darwin XNU <sys/syscall.h> and <sys/fcntl.h> constants (arm64 and amd64).
const (
	darwinSysOpenat     = 463
	darwinSysRenameat   = 465
	darwinSysFstatat64  = 470
	darwinSysUnlinkat   = 472
	darwinSysReadlinkat = 473
	darwinSysMkdirat    = 475

	darwinAtSymlinkNoFollow = 0x0020
	darwinAtRemoveDir       = 0x0080
)

func darwinOpenat(dirfd int, name string, flags int, mode uint32) (int, error) {
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return -1, err
	}
	for {
		r1, _, errno := syscall.Syscall6(
			darwinSysOpenat,
			uintptr(dirfd),
			uintptr(unsafe.Pointer(p)),
			uintptr(flags),
			uintptr(mode),
			0, 0,
		)
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return -1, errno
		}
		return int(r1), nil
	}
}

func darwinMkdirat(dirfd int, name string, mode uint32) error {
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	for {
		_, _, errno := syscall.Syscall(
			darwinSysMkdirat,
			uintptr(dirfd),
			uintptr(unsafe.Pointer(p)),
			uintptr(mode),
		)
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return errno
		}
		return nil
	}
}

func darwinRenameat(olddirfd int, oldname string, newdirfd int, newname string) error {
	op, err := syscall.BytePtrFromString(oldname)
	if err != nil {
		return err
	}
	np, err := syscall.BytePtrFromString(newname)
	if err != nil {
		return err
	}
	for {
		_, _, errno := syscall.Syscall6(
			darwinSysRenameat,
			uintptr(olddirfd),
			uintptr(unsafe.Pointer(op)),
			uintptr(newdirfd),
			uintptr(unsafe.Pointer(np)),
			0, 0,
		)
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return errno
		}
		return nil
	}
}

func darwinUnlinkat(dirfd int, name string, flags int) error {
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	for {
		_, _, errno := syscall.Syscall(
			darwinSysUnlinkat,
			uintptr(dirfd),
			uintptr(unsafe.Pointer(p)),
			uintptr(flags),
		)
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return errno
		}
		return nil
	}
}

func darwinFstatat(dirfd int, name string, st *syscall.Stat_t, flags int) error {
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	for {
		_, _, errno := syscall.Syscall6(
			darwinSysFstatat64,
			uintptr(dirfd),
			uintptr(unsafe.Pointer(p)),
			uintptr(unsafe.Pointer(st)),
			uintptr(flags),
			0, 0,
		)
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return errno
		}
		return nil
	}
}

func darwinReadlinkat(dirfd int, name string) (string, error) {
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return "", err
	}
	var buf [darwinMaxPathLen]byte
	for {
		r1, _, errno := syscall.Syscall6(
			darwinSysReadlinkat,
			uintptr(dirfd),
			uintptr(unsafe.Pointer(p)),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)),
			0, 0,
		)
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return "", errno
		}
		return string(buf[:r1]), nil
	}
}

// darwinParentMismatch reports whether dir no longer refers to the directory
// currently linked at expectedDirPath (for example, it was concurrently
// unlinked or swapped via rename/rmdir) or whether parent identity cannot be
// confirmed (nil handle, metadata stat failure, or non-directory). On macOS
// APFS, mkdirat/openat/renameat/unlinkat on a dirfd racing with concurrent
// rename/rmdir can return transient EINVAL instead of ENOENT; verifying inode
// identity maps EINVAL to errScope only when the parent directory mismatches
// or cannot be confirmed, without masking genuine invalid-argument bugs on a
// confirmed intact parent.
func darwinParentMismatch(dir *os.File, expectedDirPath string) bool {
	if dir == nil {
		return true
	}
	pinned, err := dir.Stat()
	if err != nil || !pinned.IsDir() {
		return true
	}
	current, err := os.Lstat(expectedDirPath)
	if err != nil || !current.IsDir() || !os.SameFile(pinned, current) {
		return true
	}
	return false
}

func verifyPinnedParent(root string, parent *os.File, full string) error {
	if parent == nil {
		return errScope
	}
	pinnedPath, err := darwinFGetPathFD(int(parent.Fd()))
	runtime.KeepAlive(parent)
	if err != nil || pinnedPath != filepath.Dir(full) || !hasPathPrefix(pinnedPath, root) {
		return errScope
	}
	pinned, err := parent.Stat()
	if err != nil || !pinned.IsDir() {
		return errScope
	}
	current, err := os.Lstat(filepath.Dir(full))
	if err != nil || !current.IsDir() || !os.SameFile(pinned, current) {
		return errScope
	}
	return nil
}

func pinParent(root, rel string, created *[]createdDir) (*os.File, string, error) {
	return pinParentChecked(root, rel, created, nil)
}

func pinParentChecked(root, rel string, created *[]createdDir, expectedDirs map[string]createdDir) (*os.File, string, error) {
	full, err := safeJoin(root, rel)
	if err != nil || full == root {
		return nil, "", errScope
	}
	dir, err := pinDirChecked(root, filepath.Dir(filepath.Clean(rel)), created, expectedDirs)
	if err != nil {
		return nil, "", err
	}
	if err := verifyPinnedParent(root, dir, full); err != nil {
		dir.Close()
		return nil, "", errScope
	}
	return dir, full, nil
}

// pinDir opens dirRel below root one component at a time on Darwin using
// descriptor-relative mkdirat and openat(O_DIRECTORY|O_NOFOLLOW), verifies each
// opened directory descriptor's canonical path via F_GETPATH before advancing,
// and records (dev, ino) identity for newly created directories so rollback can
// verify identity before touching descendants or unlinking.
func pinDir(root, dirRel string, created *[]createdDir) (*os.File, error) {
	return pinDirChecked(root, dirRel, created, nil)
}

func pinDirChecked(root, dirRel string, created *[]createdDir, expectedDirs map[string]createdDir) (*os.File, error) {
	const flags = syscall.O_RDONLY | syscall.O_CLOEXEC | syscall.O_DIRECTORY | syscall.O_NOFOLLOW
	dir, err := os.OpenFile(root, flags, 0)
	if err != nil {
		return nil, err
	}
	rootReal, err := darwinFGetPathFD(int(dir.Fd()))
	runtime.KeepAlive(dir)
	if err != nil || rootReal != root {
		dir.Close()
		return nil, errScope
	}
	curPath := root
	var relative string
	for _, part := range strings.Split(filepath.ToSlash(dirRel), "/") {
		if part == "." || part == "" {
			continue
		}
		if part == ".." || strings.EqualFold(part, ".git") || strings.ContainsAny(part, "/\\\x00\r\n") {
			dir.Close()
			return nil, errScope
		}
		relative = filepath.ToSlash(filepath.Join(relative, part))
		nextPath := filepath.Join(curPath, part)
		justCreated := false
		if created != nil {
			err := darwinMkdirat(int(dir.Fd()), part, 0o755)
			runtime.KeepAlive(dir)
			if err == nil {
				justCreated = true
			} else if !errors.Is(err, syscall.EEXIST) {
				if errors.Is(err, syscall.EINVAL) && darwinParentMismatch(dir, curPath) {
					err = errScope
				}
				dir.Close()
				return nil, err
			}
		}
		nextFD, err := darwinOpenat(int(dir.Fd()), part, flags, 0)
		runtime.KeepAlive(dir)
		if err != nil {
			if errors.Is(err, syscall.EINVAL) && darwinParentMismatch(dir, curPath) {
				err = errScope
			}
			dir.Close()
			return nil, err
		}
		dir.Close()
		next := os.NewFile(uintptr(nextFD), nextPath)
		nextReal, err := darwinFGetPathFD(int(next.Fd()))
		runtime.KeepAlive(next)
		if err != nil || nextReal != nextPath || !hasPathPrefix(nextReal, root) {
			next.Close()
			return nil, errScope
		}
		exp, needCheck := expectedDirs[relative]
		if justCreated || needCheck {
			info, statErr := next.Stat()
			if statErr != nil {
				next.Close()
				return nil, statErr
			}
			st, ok := info.Sys().(*syscall.Stat_t)
			if !ok {
				next.Close()
				return nil, errScope
			}
			if needCheck && (!exp.hasID || uint64(st.Dev) != exp.dev || uint64(st.Ino) != exp.ino) {
				next.Close()
				return nil, errUncertain
			}
			if justCreated {
				*created = append(*created, createdDir{
					rel:   relative,
					dev:   uint64(st.Dev),
					ino:   uint64(st.Ino),
					hasID: true,
				})
			}
		}
		dir = next
		curPath = nextPath
	}
	return dir, nil
}

func randomEditTempName() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return ".repo-edit-" + hex.EncodeToString(b[:]), nil
}

func createTempInPinned(parent *os.File, full string, mode os.FileMode, data []byte) (string, func(), error) {
	dfd := int(parent.Fd())
	const flags = syscall.O_WRONLY | syscall.O_CREAT | syscall.O_EXCL | syscall.O_CLOEXEC | syscall.O_NOFOLLOW
	var (
		name string
		fd   int
		err  error
	)
	for attempt := 0; attempt < 16; attempt++ {
		name, err = randomEditTempName()
		if err != nil {
			return "", nil, err
		}
		fd, err = darwinOpenat(dfd, name, flags, 0o600)
		runtime.KeepAlive(parent)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EEXIST) {
			if errors.Is(err, syscall.EINVAL) && darwinParentMismatch(parent, filepath.Dir(full)) {
				return "", nil, errScope
			}
			return "", nil, err
		}
	}
	if err != nil {
		return "", nil, err
	}
	temp := os.NewFile(uintptr(fd), name)
	cleanup := func() {
		_ = darwinUnlinkat(int(parent.Fd()), name, 0)
		runtime.KeepAlive(parent)
	}
	if _, err = temp.Write(data); err == nil {
		err = temp.Chmod(mode)
	}
	if closeErr := temp.Close(); err != nil || closeErr != nil {
		cleanup()
		return "", nil, errors.New("EDIT_WRITE_FAILED")
	}
	return name, cleanup, nil
}

func statRegularInPinned(parent *os.File, full string) error {
	var st syscall.Stat_t
	err := darwinFstatat(int(parent.Fd()), filepath.Base(full), &st, darwinAtSymlinkNoFollow)
	runtime.KeepAlive(parent)
	if err != nil || (st.Mode&syscall.S_IFMT) != syscall.S_IFREG || st.Nlink != 1 {
		return errScope
	}
	return nil
}

func readStateInPinned(parent *os.File, full string) (fileState, error) {
	state, err := readObjectInPinned(parent, full, maxTreeBytes)
	if errors.Is(err, syscall.ENOENT) || os.IsNotExist(err) {
		return fileState{}, nil
	}
	return state, err
}

func readObjectInPinned(parent *os.File, full string, limit int64) (fileState, error) {
	base := filepath.Base(full)
	fd, err := darwinOpenat(int(parent.Fd()), base, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	runtime.KeepAlive(parent)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return fileState{}, errScope
		}
		if errors.Is(err, syscall.EINVAL) && darwinParentMismatch(parent, filepath.Dir(full)) {
			return fileState{}, errScope
		}
		return fileState{}, err
	}
	file := os.NewFile(uintptr(fd), base)
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return fileState{}, errScope
	}
	if info.Size() > limit {
		return fileState{}, errors.New("SLICE_FILE_TOO_LARGE")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) != info.Size() {
		return fileState{}, errors.New("REPO_READ_INCOMPLETE")
	}
	return fileState{data: data, mode: info.Mode().Perm(), exists: true}, nil
}

func removeInPinned(parent *os.File, full string) error {
	err := darwinUnlinkat(int(parent.Fd()), filepath.Base(full), 0)
	runtime.KeepAlive(parent)
	if errors.Is(err, syscall.EINVAL) && darwinParentMismatch(parent, filepath.Dir(full)) {
		return errScope
	}
	return err
}

func renameInPinned(parent *os.File, tempName, full string) error {
	dfd := int(parent.Fd())
	err := darwinRenameat(dfd, tempName, dfd, filepath.Base(full))
	runtime.KeepAlive(parent)
	if errors.Is(err, syscall.EINVAL) && darwinParentMismatch(parent, filepath.Dir(full)) {
		return errScope
	}
	return err
}

func removeDirInPinned(parent *os.File, full string, expected createdDir) error {
	if !expected.hasID {
		return errUncertain
	}
	dfd := int(parent.Fd())
	base := filepath.Base(full)
	var st syscall.Stat_t
	if err := darwinFstatat(dfd, base, &st, darwinAtSymlinkNoFollow); err != nil {
		runtime.KeepAlive(parent)
		return errUncertain
	}
	if (st.Mode&syscall.S_IFMT) != syscall.S_IFDIR || uint64(st.Dev) != expected.dev || uint64(st.Ino) != expected.ino {
		runtime.KeepAlive(parent)
		return errUncertain
	}
	err := darwinUnlinkat(dfd, base, darwinAtRemoveDir)
	runtime.KeepAlive(parent)
	return err
}

// readLinkObject returns the target of a symbolic link inside root without
// following it, strictly bound to the pinned parent directory descriptor.
func readLinkObject(root, rel string) (string, error) {
	if !filepath.IsLocal(rel) || strings.EqualFold(filepath.Base(rel), ".git") || strings.ContainsAny(rel, "\\\x00\r\n") {
		return "", errScope
	}
	parentPath, err := safeJoin(root, filepath.Dir(rel))
	if err != nil {
		return "", errScope
	}
	dir, err := pinDir(root, filepath.Dir(rel), nil)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	link := filepath.Join(parentPath, filepath.Base(rel))
	if err := verifyPinnedParent(root, dir, link); err != nil {
		return "", errScope
	}
	base := filepath.Base(rel)
	var st syscall.Stat_t
	if err := darwinFstatat(int(dir.Fd()), base, &st, darwinAtSymlinkNoFollow); err != nil {
		runtime.KeepAlive(dir)
		return "", errScope
	}
	if (st.Mode & syscall.S_IFMT) != syscall.S_IFLNK {
		runtime.KeepAlive(dir)
		return "", errScope
	}
	target, err := darwinReadlinkat(int(dir.Fd()), base)
	runtime.KeepAlive(dir)
	return target, err
}

func readObject(root, rel string, limit int64) (fileState, error) {
	parent, full, err := pinParent(root, rel, nil)
	if err != nil {
		return fileState{}, err
	}
	defer parent.Close()
	return readObjectInPinned(parent, full, limit)
}
