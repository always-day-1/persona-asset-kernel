package sidecar

import (
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// repoIndexDiscovery is the metadata-rich result of one index candidate walk.
type repoIndexDiscovery struct {
	// Root is the canonical absolute walk root.
	Root string
	// Candidates are every indexer-visible regular file with size/class.
	Candidates []redaction.IndexCandidate
	// WalkFailures counts directory traversal errors.
	WalkFailures int
	// NestedGit marks a .git directory/file below the walk root that is not the
	// enclosing repository's own git dir. Such trees bypass shared caching.
	NestedGit bool
}

// discoverRepoIndexCandidates walks root with exactly the same skip rules as
// collectRepoIndexFiles but retains file size and risk class for the budget
// planner, and records walk errors instead of silently dropping them.
func discoverRepoIndexCandidates(root string) repoIndexDiscovery {
	disc := repoIndexDiscovery{Root: canonicalIndexRoot(root)}
	if disc.Root == "" {
		return disc
	}
	gitRoot, gitDir := resolveEnclosingGit(disc.Root)
	_ = filepath.WalkDir(disc.Root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			disc.WalkFailures++
			return nil
		}
		if d.IsDir() {
			if p != disc.Root && indexSkipDirs[d.Name()] {
				// A nested .git is a nested repository; mark it before skipping.
				if d.Name() == ".git" && !isEnclosingGitDir(p, gitDir) {
					disc.NestedGit = true
				}
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			// A .git FILE marks a linked worktree/submodule pointer.
			if d.Name() == ".git" {
				disc.NestedGit = true
			}
			return nil
		}
		name := d.Name()
		if indexSkipFiles[name] || strings.HasSuffix(name, ".min.js") {
			return nil
		}
		class, ok := redaction.ClassifyIndexFile(name)
		if !ok {
			return nil
		}
		cand := redaction.IndexCandidate{Path: p, Class: class}
		if info, statErr := d.Info(); statErr == nil {
			cand.Size = info.Size()
			cand.SizeKnown = true
		}
		if gitRoot != "" {
			if rel, relErr := filepath.Rel(gitRoot, p); relErr == nil && !strings.HasPrefix(rel, "..") {
				cand.Rel = filepath.ToSlash(rel)
			}
		}
		if cand.Rel == "" {
			if rel, relErr := filepath.Rel(disc.Root, p); relErr == nil {
				cand.Rel = filepath.ToSlash(rel)
			}
		}
		disc.Candidates = append(disc.Candidates, cand)
		return nil
	})
	return disc
}

// canonicalIndexRoot absolutizes and resolves symlinks for stable cache keys.
func canonicalIndexRoot(root string) string {
	root = strings.TrimSpace(root)
	if root == "" {
		return ""
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		abs = root
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved
	}
	return abs
}

func isEnclosingGitDir(p, gitDir string) bool {
	if gitDir == "" {
		return false
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return false
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		resolved = abs
	}
	return resolved == gitDir
}
