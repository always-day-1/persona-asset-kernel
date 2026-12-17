//go:build linux

package repokernel

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func verifyPinnedParent(_ string, _ *os.File, _ string) error { return nil }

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
	parent := fmt.Sprintf("/proc/self/fd/%d", dir.Fd())
	real, err := os.Readlink(parent)
	if err != nil || real != filepath.Dir(full) {
		dir.Close()
		return nil, "", errScope
	}
	return dir, filepath.Join(parent, filepath.Base(full)), nil
}

// pinDir opens dirRel below root one component at a time without following
// links, optionally creating missing components and recording their (dev, ino)
// identity so rollback verifies directory identity before touching descendants
// or unlinking.
func pinDir(root, dirRel string, created *[]createdDir) (*os.File, error) {
	return pinDirChecked(root, dirRel, created, nil)
}

func pinDirChecked(root, dirRel string, created *[]createdDir, expectedDirs map[string]createdDir) (*os.File, error) {
	const flags = os.O_RDONLY | syscall.O_CLOEXEC | syscall.O_DIRECTORY | syscall.O_NOFOLLOW
	dir, err := os.OpenFile(root, flags, 0)
	if err != nil {
		return nil, err
	}
	var relative string
	for _, part := range strings.Split(filepath.ToSlash(dirRel), "/") {
		if part == "." || part == "" {
			continue
		}
		relative = filepath.ToSlash(filepath.Join(relative, part))
		child := fmt.Sprintf("/proc/self/fd/%d/%s", dir.Fd(), part)
		justCreated := false
		if created != nil {
			if err := os.Mkdir(child, 0o755); err == nil {
				justCreated = true
			} else if !os.IsExist(err) {
				dir.Close()
				return nil, err
			}
		}
		next, err := os.OpenFile(child, flags, 0)
		dir.Close()
		if err != nil {
			return nil, err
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
	}
	return dir, nil
}

func createTempInPinned(_ *os.File, full string, mode os.FileMode, data []byte) (string, func(), error) {
	temp, err := os.CreateTemp(filepath.Dir(full), ".repo-edit-*")
	if err != nil {
		return "", nil, err
	}
	tempPath := temp.Name()
	cleanup := func() { _ = os.Remove(tempPath) }
	if _, err = temp.Write(data); err == nil {
		err = temp.Chmod(mode)
	}
	if closeErr := temp.Close(); err != nil || closeErr != nil {
		cleanup()
		return "", nil, errors.New("EDIT_WRITE_FAILED")
	}
	return tempPath, cleanup, nil
}

func statRegularInPinned(_ *os.File, full string) error {
	info, err := os.Lstat(full)
	if err != nil || !regularFile(info) {
		return errScope
	}
	return nil
}

func readStateInPinned(_ *os.File, full string) (fileState, error) {
	file, err := os.OpenFile(full, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return fileState{}, nil
		}
		return fileState{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return fileState{}, errScope
	}
	if info.Size() > maxTreeBytes {
		return fileState{}, errors.New("SLICE_FILE_TOO_LARGE")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxTreeBytes+1))
	if err != nil || int64(len(data)) != info.Size() {
		return fileState{}, errors.New("REPO_READ_INCOMPLETE")
	}
	return fileState{data: data, mode: info.Mode().Perm(), exists: true}, nil
}

func removeInPinned(_ *os.File, full string) error {
	return os.Remove(full)
}

func renameInPinned(_ *os.File, tempPath, full string) error {
	return os.Rename(tempPath, full)
}

func removeDirInPinned(_ *os.File, full string, expected createdDir) error {
	if !expected.hasID {
		return errUncertain
	}
	info, err := os.Lstat(full)
	if err != nil || !info.IsDir() {
		return errUncertain
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || uint64(st.Dev) != expected.dev || uint64(st.Ino) != expected.ino {
		return errUncertain
	}
	return os.Remove(full)
}

// readLinkObject returns the target of a symbolic link inside root without
// following it. Any other object type is out of scope.
func readLinkObject(root, rel string) (string, error) {
	if !filepath.IsLocal(rel) || strings.EqualFold(filepath.Base(rel), ".git") || strings.ContainsAny(rel, "\\\x00\r\n") {
		return "", errScope
	}
	if _, err := safeJoin(root, filepath.Dir(rel)); err != nil {
		return "", errScope
	}
	dir, err := pinDir(root, filepath.Dir(rel), nil)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	link := fmt.Sprintf("/proc/self/fd/%d/%s", dir.Fd(), filepath.Base(rel))
	info, err := os.Lstat(link)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return "", errScope
	}
	return os.Readlink(link)
}

func readObject(root, rel string, limit int64) (fileState, error) {
	parent, path, err := pinParent(root, rel, nil)
	if err != nil {
		return fileState{}, err
	}
	defer parent.Close()
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fileState{}, err
	}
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
