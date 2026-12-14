package repokernel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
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
	if err != nil || !hasPathPrefix(dir, root) || !k.withinRef(dir, root) {
		return "", errors.New("INVALID_GIT_WORKTREE")
	}
	return root, nil
}

// withinRef reports whether a repository root found for dir stays inside a
// registered repo_ref root that contains dir. A subdirectory handle thus never
// widens to its whole enclosing repository; a dir no handle covers (direct L2
// worktree use) is governed by controlled_paths alone.
func (k *Kernel) withinRef(dir, root string) bool {
	covered := false
	for _, path := range k.cfg.Domains.RepoRefs {
		ref, err := canonicalDir(path)
		if err != nil || !hasPathPrefix(dir, ref) {
			continue
		}
		if hasPathPrefix(root, ref) {
			return true
		}
		covered = true
	}
	return !covered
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
		if err != nil || (!info.IsDir() && !info.Mode().IsRegular()) {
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
	dir, err := pinDir(root, filepath.Dir(filepath.Clean(rel)), created)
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
// links, optionally creating missing components.
func pinDir(root, dirRel string, created *[]string) (*os.File, error) {
	const flags = os.O_RDONLY | syscall.O_CLOEXEC | syscall.O_DIRECTORY | syscall.O_NOFOLLOW
	dir, err := os.OpenFile(root, flags, 0)
	if err != nil {
		return nil, err
	}
	var relative string
	for _, part := range strings.Split(dirRel, "/") {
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
				return nil, err
			}
		}
		next, err := os.OpenFile(child, flags, 0)
		dir.Close()
		if err != nil {
			return nil, err
		}
		dir = next
	}
	return dir, nil
}

// linkAncestor reports whether rel or one of its parents is a symbolic link
// inside root, so a refusal can name the cause.
func linkAncestor(root, rel string) bool {
	for p := filepath.Clean(rel); p != "." && filepath.IsLocal(p); p = filepath.Dir(p) {
		if _, err := readLinkObject(root, p); err == nil {
			return true
		}
	}
	return false
}

// readLinkObject returns the target of a symbolic link inside root without
// following it. Any other object type is out of scope.
func readLinkObject(root, rel string) (string, error) {
	if !filepath.IsLocal(rel) || strings.EqualFold(filepath.Base(rel), ".git") || strings.ContainsAny(rel, "\\\x00\r\n") || runtime.GOOS != "linux" {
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

func normalizeRelPath(p string) string {
	p = strings.TrimSpace(p)
	p = filepath.ToSlash(filepath.Clean(p))
	p = strings.TrimPrefix(p, "./")
	if p == "." || p == "" {
		return ""
	}
	return p
}

func pathAllowed(rel string, allowed []string) bool {
	norm := normalizeRelPath(rel)
	for _, a := range allowed {
		cleanA := strings.TrimSuffix(a, "/")
		if norm == cleanA || strings.HasPrefix(norm, cleanA+"/") {
			return true
		}
	}
	return false
}

func matchGlob(glob, p string) bool {
	p = path.Clean(strings.ReplaceAll(strings.TrimSpace(p), "\\", "/"))
	p = strings.TrimPrefix(p, "./")
	glob = strings.TrimSpace(glob)
	if !strings.Contains(glob, "/") {
		for _, seg := range strings.Split(p, "/") {
			if ok, _ := path.Match(glob, seg); ok {
				return true
			}
		}
		return false
	}
	re, err := globRegexp(strings.TrimSuffix(glob, "/"))
	if err != nil {
		return false
	}
	if re.MatchString(p) {
		return true
	}
	dirRe, err := globRegexp(strings.TrimSuffix(glob, "/") + "/**")
	return err == nil && dirRe.MatchString(p)
}

func globRegexp(glob string) (*regexp.Regexp, error) {
	var sb strings.Builder
	sb.WriteString("^")
	for i := 0; i < len(glob); i++ {
		ch := glob[i]
		switch {
		case ch == '*' && i+1 < len(glob) && glob[i+1] == '*':
			i++
			if i+1 < len(glob) && glob[i+1] == '/' {
				i++
				sb.WriteString("(?:.*/)?")
			} else {
				sb.WriteString(".*")
			}
		case ch == '*':
			sb.WriteString("[^/]*")
		case ch == '?':
			sb.WriteString("[^/]")
		default:
			sb.WriteString(regexp.QuoteMeta(string(ch)))
		}
	}
	sb.WriteString("$")
	return regexp.Compile(sb.String())
}
