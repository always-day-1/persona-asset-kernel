package repokernel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

var errScope = errors.New("PATH_TRAVERSAL_DENIED: unauthorized repository object")

func canonicalDir(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", errScope
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil || real == string(filepath.Separator) {
		return "", errScope
	}
	info, err := os.Stat(real)
	if err != nil || !info.IsDir() {
		return "", errScope
	}
	return real, nil
}

func (k *Kernel) authorizedDir(path string) (string, error) {
	real, err := canonicalDir(path)
	if err != nil {
		return "", err
	}
	for root, identity := range k.roots {
		if !hasPathPrefix(real, root) {
			continue
		}
		current, err := os.Lstat(root)
		if err == nil && os.SameFile(identity, current) {
			rel, err := filepath.Rel(root, real)
			if err == nil {
				return safeJoin(root, rel)
			}
		}
	}
	return "", errors.New("WORKTREE_DENIED: outside configured controlled_paths")
}

func (k *Kernel) authorizedRepo(ctx context.Context, path string) (string, error) {
	dir, err := k.authorizedDir(path)
	if err != nil {
		return "", err
	}
	root, err := k.authorizedDir(k.gitTopLevel(ctx, dir))
	if err != nil || !hasPathPrefix(dir, root) {
		return "", errors.New("INVALID_GIT_WORKTREE")
	}
	return root, nil
}

func (k *Kernel) gitCommand(ctx context.Context, dir string, args ...string) *exec.Cmd {
	git, err := k.executable("git")
	if err != nil {
		return &exec.Cmd{Err: err}
	}
	cmd := exec.CommandContext(ctx, git, append([]string{
		"-C", dir, "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "core.untrackedCache=false",
	}, args...)...)
	cmd.Env = []string{"PATH=" + filepath.Dir(git), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0", "GIT_ALLOW_PROTOCOL="}
	return cmd
}

func safeJoin(base, rel string) (string, error) {
	if !filepath.IsLocal(rel) || strings.ContainsAny(rel, "\\\x00\r\n") {
		return "", errScope
	}
	for _, part := range strings.Split(rel, "/") {
		if part == ".." || strings.EqualFold(part, ".git") {
			return "", errScope
		}
	}
	root, err := canonicalDir(base)
	if err != nil || root != filepath.Clean(base) {
		return "", errScope
	}
	full := filepath.Join(root, rel)
	for current := full; current != root; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || (!info.IsDir() && !regularFile(info)) {
			return "", errScope
		}
		real, err := filepath.EvalSymlinks(current)
		if err != nil || real != current || !hasPathPrefix(real, root) {
			return "", errScope
		}
		break
	}
	return full, nil
}

func regularFile(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.Mode().IsRegular() && stat.Nlink == 1
}

func pinParent(root, rel string, created *[]string) (*os.File, string, error) {
	full, err := safeJoin(root, rel)
	if err != nil || full == root || runtime.GOOS != "linux" {
		return nil, "", errScope
	}
	const flags = os.O_RDONLY | syscall.O_CLOEXEC | syscall.O_DIRECTORY | syscall.O_NOFOLLOW
	dir, err := os.OpenFile(root, flags, 0)
	if err != nil {
		return nil, "", err
	}
	var relative string
	for _, part := range strings.Split(filepath.Dir(filepath.Clean(rel)), "/") {
		if part == "." {
			continue
		}
		child := fmt.Sprintf("/proc/self/fd/%d/%s", dir.Fd(), part)
		if created != nil {
			relative = filepath.Join(relative, part)
			if err := os.Mkdir(child, 0o755); err == nil {
				*created = append(*created, relative)
			} else if !os.IsExist(err) {
				dir.Close()
				return nil, "", err
			}
		}
		next, err := os.OpenFile(child, flags, 0)
		dir.Close()
		if err != nil {
			return nil, "", err
		}
		dir = next
	}
	parent := fmt.Sprintf("/proc/self/fd/%d", dir.Fd())
	real, err := os.Readlink(parent)
	if err != nil || real != filepath.Dir(full) {
		dir.Close()
		return nil, "", errScope
	}
	return dir, filepath.Join(parent, filepath.Base(full)), nil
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
	if err != nil || !regularFile(info) {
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
