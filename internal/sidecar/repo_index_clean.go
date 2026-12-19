package sidecar

import (
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// indexFreshness is the read-only result of verifying that the discovered
// candidate set belongs to a clean, cacheable tree.
type indexFreshness struct {
	gitRoot string
	gitDir  string
	treeOID string
	clean   bool
	reason  string
}

// gitQueryTimeout bounds metadata-only git queries so a wedged git process
// cannot stall index preparation.
const gitQueryTimeout = 30 * time.Second

func runGitQuery(ctx context.Context, dir string, args ...string) (string, error) {
	qctx, cancel := context.WithTimeout(ctx, gitQueryTimeout)
	defer cancel()
	// --no-optional-locks keeps read-only verification against a reference
	// repository from refreshing/locking its index.
	cmd := exec.CommandContext(qctx, "git", append([]string{"--no-optional-locks", "-C", dir}, args...)...)
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// resolveEnclosingGit returns the canonical toplevel and git dir containing
// root. It is best-effort: empty strings mean "not a git repository".
func resolveEnclosingGit(root string) (gitRoot, gitDir string) {
	out, err := runGitQuery(context.Background(), root, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", ""
	}
	gitRoot = strings.TrimSpace(out)
	if resolved, err := filepath.EvalSymlinks(gitRoot); err == nil {
		gitRoot = resolved
	}
	gd, err := runGitQuery(context.Background(), root, "rev-parse", "--git-dir")
	if err == nil {
		gitDir = strings.TrimSpace(gd)
		if !filepath.IsAbs(gitDir) {
			gitDir = filepath.Join(gitRoot, gitDir)
		}
		if resolved, err := filepath.EvalSymlinks(gitDir); err == nil {
			gitDir = resolved
		}
	}
	return gitRoot, gitDir
}

// evaluateIndexFreshness decides whether a shared snapshot may be published
// for this discovery. The rule is deliberately strict (red-team A.1):
//
//   - the walk root must be inside a git repository with a resolvable HEAD tree;
//   - no nested git/submodule marker among candidates;
//   - the whole porcelain status must be empty (no modified/staged/untracked);
//   - no index candidate may be git-ignored (ignored .env/*.pem still get read);
//   - no candidate may carry assume-unchanged/skip-worktree index flags.
//
// Any query failure yields clean=false so the caller builds a private index.
func evaluateIndexFreshness(ctx context.Context, disc repoIndexDiscovery) indexFreshness {
	f := indexFreshness{}
	if disc.Root == "" {
		f.reason = "empty_root"
		return f
	}
	gitRoot, gitDir := resolveEnclosingGit(disc.Root)
	if gitRoot == "" {
		f.reason = "non_git"
		return f
	}
	f.gitRoot, f.gitDir = gitRoot, gitDir
	if disc.NestedGit {
		f.reason = "nested_git"
		return f
	}

	headSHA, err := runGitQuery(ctx, gitRoot, "rev-parse", "--verify", "HEAD")
	if err != nil || strings.TrimSpace(headSHA) == "" {
		f.reason = "unborn_or_no_head"
		return f
	}

	prefix := ""
	if rel, err := filepath.Rel(gitRoot, disc.Root); err == nil && rel != "." && !strings.HasPrefix(rel, "..") {
		prefix = filepath.ToSlash(rel)
	}
	treeArg := "HEAD^{tree}"
	if prefix != "" {
		treeArg = "HEAD:" + prefix
	}
	treeOID, err := runGitQuery(ctx, gitRoot, "rev-parse", "--verify", treeArg)
	if err != nil {
		f.reason = "tree_resolve_failed"
		return f
	}
	f.treeOID = strings.TrimSpace(treeOID)

	// Whole-worktree porcelain: any entry means the tree is not clean.
	status, err := runGitQuery(ctx, gitRoot, "status", "--porcelain=v1", "-z", "--untracked-files=all")
	if err != nil {
		f.reason = "status_failed"
		return f
	}
	if strings.TrimRight(status, "\x00") != "" {
		f.reason = "dirty"
		return f
	}

	// Ignored candidates are invisible to plain porcelain but still indexed.
	ignoredOut, err := runGitQuery(ctx, gitRoot, "ls-files", "--others", "--ignored", "--exclude-standard", "-z")
	if err != nil {
		f.reason = "ignored_query_failed"
		return f
	}
	ignored := splitNULPaths(ignoredOut)

	// Special index bits (assume-unchanged / skip-worktree) can hide local
	// modifications from status; inspect every tracked candidate explicitly.
	flagsOut, err := runGitQuery(ctx, gitRoot, "ls-files", "-v", "-z")
	if err != nil {
		f.reason = "lsfiles_v_failed"
		return f
	}
	special := map[string]bool{}
	for _, rec := range splitNULRecords(flagsOut) {
		if len(rec) < 3 {
			continue
		}
		flag := rec[0]
		path := strings.TrimPrefix(rec[1:], " ")
		if flag == 'S' || flag == 'h' || (flag != 'H' && flag != '?') {
			special[filepath.ToSlash(path)] = true
		}
	}

	for _, c := range disc.Candidates {
		rel := c.Rel
		if rel == "" {
			if r, err := filepath.Rel(gitRoot, c.Path); err == nil {
				rel = filepath.ToSlash(r)
			}
		}
		if ignored[rel] {
			f.reason = "ignored_candidate"
			return f
		}
		if special[rel] {
			f.reason = "special_index_flag"
			return f
		}
	}

	f.clean = true
	return f
}

func splitNULPaths(out string) map[string]bool {
	m := map[string]bool{}
	for _, p := range strings.Split(out, "\x00") {
		p = strings.TrimSpace(p)
		if p != "" {
			m[filepath.ToSlash(p)] = true
		}
	}
	return m
}

// splitNULRecords splits `ls-files -v -z` output. Each record is
// "<flag> <path>" terminated by NUL.
func splitNULRecords(out string) []string {
	raw := strings.Split(out, "\x00")
	recs := make([]string, 0, len(raw))
	for _, r := range raw {
		if r != "" {
			recs = append(recs, r)
		}
	}
	return recs
}
