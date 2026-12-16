//go:build darwin

package repokernel

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func verifyPinnedParent(parent *os.File, full string) error {
	if parent == nil {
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

func pinParent(root, rel string, created *[]string) (*os.File, string, error) {
	full, err := safeJoin(root, rel)
	if err != nil || full == root {
		return nil, "", errScope
	}
	dir, err := pinDir(root, filepath.Dir(filepath.Clean(rel)), created)
	if err != nil {
		return nil, "", err
	}
	if err := verifyPinnedParent(dir, full); err != nil {
		dir.Close()
		return nil, "", errScope
	}
	return dir, full, nil
}

// pinDir opens dirRel below root one component at a time on Darwin using
// O_DIRECTORY|O_NOFOLLOW and verifies each opened directory descriptor matches
// the canonical path identity before advancing.
func pinDir(root, dirRel string, created *[]string) (*os.File, error) {
	const flags = os.O_RDONLY | syscall.O_CLOEXEC | syscall.O_DIRECTORY | syscall.O_NOFOLLOW
	dir, err := os.OpenFile(root, flags, 0)
	if err != nil {
		return nil, err
	}
	curPath := root
	var relative string
	for _, part := range strings.Split(filepath.ToSlash(dirRel), "/") {
		if part == "." || part == "" {
			continue
		}
		if part == ".." || strings.EqualFold(part, ".git") {
			dir.Close()
			return nil, errScope
		}
		pinned, err := dir.Stat()
		if err != nil {
			dir.Close()
			return nil, err
		}
		curInfo, err := os.Lstat(curPath)
		if err != nil || !curInfo.IsDir() || !os.SameFile(pinned, curInfo) {
			dir.Close()
			return nil, errScope
		}
		nextPath := filepath.Join(curPath, part)
		if created != nil {
			relative = filepath.Join(relative, part)
			if err := os.Mkdir(nextPath, 0o755); err == nil {
				*created = append(*created, relative)
			} else if !os.IsExist(err) {
				dir.Close()
				return nil, err
			}
		}
		next, err := os.OpenFile(nextPath, flags, 0)
		dir.Close()
		if err != nil {
			return nil, err
		}
		nextReal, err := darwinFGetPathFD(int(next.Fd()))
		if err != nil || nextReal != nextPath || !hasPathPrefix(nextReal, root) {
			next.Close()
			return nil, errScope
		}
		nextStat, err := next.Stat()
		if err != nil {
			next.Close()
			return nil, err
		}
		nextLstat, err := os.Lstat(nextPath)
		if err != nil || !nextLstat.IsDir() || !os.SameFile(nextStat, nextLstat) {
			next.Close()
			return nil, errScope
		}
		dir = next
		curPath = nextPath
	}
	return dir, nil
}

// readLinkObject returns the target of a symbolic link inside root without
// following it. Any other object type is out of scope.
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
	if err := verifyPinnedParent(dir, link); err != nil {
		return "", errScope
	}
	info, err := os.Lstat(link)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return "", errScope
	}
	return os.Readlink(link)
}

func readObject(root, rel string, limit int64) (fileState, error) {
	parent, full, err := pinParent(root, rel, nil)
	if err != nil {
		return fileState{}, err
	}
	defer parent.Close()
	file, err := os.OpenFile(full, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fileState{}, err
	}
	defer file.Close()
	if err := verifyPinnedParent(parent, full); err != nil {
		return fileState{}, errScope
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return fileState{}, errScope
	}
	// Verify opened fd matches the exact entry currently under the pinned parent
	// to close ABA parent-swap races before reading file contents.
	lstatInfo, err := os.Lstat(full)
	if err != nil || !lstatInfo.Mode().IsRegular() || !os.SameFile(info, lstatInfo) {
		return fileState{}, errScope
	}
	if err := verifyPinnedParent(parent, full); err != nil {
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
