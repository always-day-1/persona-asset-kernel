package repokernel

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Repository scale tiers. They come from read-only filesystem metadata only:
// file counts per build unit and the size of its dependency lock file, so a
// heavy build graph is recognised without naming any repository.
const (
	ScaleSmall  = "small"
	ScaleMedium = "medium"
	ScaleLarge  = "large"

	// A build unit whose lock file reaches largeLockBytes compiles a large
	// dependency graph: in the v0.3.10 A/B, code workers on a unit with a
	// 3.2 MB go.sum spent 90-225 s per model request on cold builds, while
	// units with 150-180 KB lock files stayed at 10-30 s.
	largeUnitFiles  = 5000
	largeLockBytes  = 1 << 20
	mediumUnitFiles = 1000
	mediumLockBytes = 256 << 10
)

// scaleWalkLimit bounds one measurement; a tree that exceeds it is large.
var scaleWalkLimit = 200000

// buildManifests mark the root directory of one build unit.
var buildManifests = map[string]bool{
	"go.mod": true, "package.json": true, "Cargo.toml": true, "pyproject.toml": true,
	"pom.xml": true, "build.gradle": true, "build.gradle.kts": true,
}

// lockFiles hold the resolved dependency graph of the unit they sit in.
var lockFiles = map[string]bool{
	"go.sum": true, "Cargo.lock": true, "package-lock.json": true, "pnpm-lock.yaml": true,
	"yarn.lock": true, "poetry.lock": true, "uv.lock": true,
}

var scaleSkipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, "target": true, "dist": true, "build": true,
	"__pycache__": true, ".venv": true, "venv": true, ".next": true, ".cache": true, ".pnpm-store": true,
}

// BuildUnit is one directory holding a build manifest. Dir is relative to
// the repository root; "." is the root itself.
type BuildUnit struct {
	Dir       string
	Tier      string
	Files     int
	LockBytes int64
}

// RepoScale summarises a repository tree for scheduling decisions.
type RepoScale struct {
	Tier      string
	Files     int
	Truncated bool
	Units     []BuildUnit
}

// UnitFor returns the build unit owning the repository-relative path rel.
func (s RepoScale) UnitFor(rel string) (BuildUnit, bool) {
	rel = filepath.ToSlash(filepath.Clean(strings.TrimPrefix(strings.TrimSpace(rel), "/")))
	best, found := BuildUnit{}, false
	for _, unit := range s.Units {
		if unit.Dir == "." || rel == unit.Dir || strings.HasPrefix(rel, unit.Dir+"/") {
			if !found || len(unit.Dir) > len(best.Dir) || best.Dir == "." {
				best, found = unit, true
			}
		}
	}
	return best, found
}

func tierFor(files int, lockBytes int64) string {
	switch {
	case files >= largeUnitFiles || lockBytes >= largeLockBytes:
		return ScaleLarge
	case files >= mediumUnitFiles || lockBytes >= mediumLockBytes:
		return ScaleMedium
	}
	return ScaleSmall
}

func tierRank(tier string) int {
	switch tier {
	case ScaleLarge:
		return 2
	case ScaleMedium:
		return 1
	}
	return 0
}

// MeasureScale walks root once and returns its scale. Symlinks are never
// followed and dependency or build output directories are skipped.
func MeasureScale(root string) RepoScale {
	if strings.TrimSpace(root) == "" {
		return RepoScale{}
	}
	files := map[string]int{}   // dir -> regular files directly inside
	locks := map[string]int64{} // dir -> lock file bytes
	units := map[string]bool{}  // dirs holding a build manifest
	total, truncated := 0, false
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if total >= scaleWalkLimit {
			truncated = true
			return filepath.SkipAll
		}
		if d.IsDir() {
			if p != root && scaleSkipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		total++
		dir, _ := filepath.Rel(root, filepath.Dir(p))
		dir = filepath.ToSlash(dir)
		files[dir]++
		name := d.Name()
		if buildManifests[name] {
			units[dir] = true
		}
		if lockFiles[name] {
			if info, err := d.Info(); err == nil {
				locks[dir] += info.Size()
			}
		}
		return nil
	})
	// Every file belongs to its nearest enclosing build unit; files outside
	// any unit belong to the root.
	units["."] = true
	counts := map[string]int{}
	for dir, n := range files {
		owner := dir
		for !units[owner] {
			parent := filepath.ToSlash(filepath.Dir(owner))
			if parent == owner {
				owner = "."
				break
			}
			owner = parent
		}
		counts[owner] += n
	}
	scale := RepoScale{Files: total, Truncated: truncated, Tier: tierFor(total, 0)}
	for dir := range units {
		unit := BuildUnit{Dir: dir, Files: counts[dir], LockBytes: locks[dir]}
		if unit.Dir == "." && unit.Files == 0 && unit.LockBytes == 0 {
			continue
		}
		unit.Tier = tierFor(unit.Files, unit.LockBytes)
		if tierRank(unit.Tier) > tierRank(scale.Tier) {
			scale.Tier = unit.Tier
		}
		scale.Units = append(scale.Units, unit)
	}
	if truncated {
		scale.Tier = ScaleLarge
	}
	sort.Slice(scale.Units, func(i, j int) bool {
		a, b := scale.Units[i], scale.Units[j]
		if tierRank(a.Tier) != tierRank(b.Tier) {
			return tierRank(a.Tier) > tierRank(b.Tier)
		}
		return a.Dir < b.Dir
	})
	return scale
}

type scaleEntry struct {
	stamp string
	scale RepoScale
}

var scaleCache = struct {
	sync.Mutex
	m map[string]scaleEntry
}{m: map[string]scaleEntry{}}

// CachedScale returns MeasureScale(root), reusing the last result while the
// repository's git HEAD and index are unchanged.
func CachedScale(root string) RepoScale {
	stamp := scaleStamp(root)
	scaleCache.Lock()
	entry, ok := scaleCache.m[root]
	scaleCache.Unlock()
	if ok && stamp != "" && entry.stamp == stamp {
		return entry.scale
	}
	scale := MeasureScale(root)
	if stamp != "" {
		scaleCache.Lock()
		scaleCache.m[root] = scaleEntry{stamp: stamp, scale: scale}
		scaleCache.Unlock()
	}
	return scale
}

// scaleStamp identifies the checked-out state from git metadata files; it is
// empty when root is not a git checkout, which disables caching.
func scaleStamp(root string) string {
	gitDir := filepath.Join(root, ".git")
	if data, err := os.ReadFile(gitDir); err == nil {
		// A linked worktree stores "gitdir: <path>" in a .git file.
		line := strings.TrimSpace(string(data))
		if !strings.HasPrefix(line, "gitdir:") {
			return ""
		}
		gitDir = strings.TrimSpace(strings.TrimPrefix(line, "gitdir:"))
		if !filepath.IsAbs(gitDir) {
			gitDir = filepath.Join(root, gitDir)
		}
	}
	head, err := os.ReadFile(filepath.Join(gitDir, "HEAD"))
	if err != nil {
		return ""
	}
	stamp := strings.TrimSpace(string(head))
	if info, err := os.Stat(filepath.Join(gitDir, "index")); err == nil {
		stamp += "|" + info.ModTime().UTC().Format(time.RFC3339Nano) + "|" + strings.TrimSpace(filepath.Base(info.Name()))
	}
	return stamp
}
