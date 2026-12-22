package repokernel

import (
	"bytes"
	"context"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Diff scopes. A harvested DiffStat covers only the last call's delta; a
// CumulativeDiffStat covers every uncommitted change against the session
// base commit.
const (
	DiffScopeLastCall    = "last_call_delta"
	DiffScopeSessionBase = "vs_session_base"
)

// DiffStat is a content-free summary of a harvested delta: per-file added
// and deleted line counts, never source text.
type DiffStat struct {
	// Scope is always DiffScopeLastCall: the delta of one call, never a total.
	Scope        string         `json:"scope"`
	FilesChanged int            `json:"files_changed"`
	Insertions   int            `json:"insertions"`
	Deletions    int            `json:"deletions"`
	Files        []FileDiffStat `json:"files"`
	// Truncated reports that Files was capped; the totals stay complete.
	Truncated bool `json:"truncated,omitempty"`
}

// FileDiffStat counts one file's changed lines. Status is added, modified or
// deleted; binary files carry no line counts.
type FileDiffStat struct {
	Path    string `json:"path"`
	Status  string `json:"status"`
	Added   int    `json:"added"`
	Deleted int    `json:"deleted"`
	Binary  bool   `json:"binary,omitempty"`
	// Approximate marks counts taken from line multisets because the changed
	// region was too large for an exact longest-common-subsequence diff.
	Approximate bool `json:"approximate,omitempty"`
}

const (
	maxDiffStatFiles = 200
	// maxExactDiffCells bounds the LCS table of one file's changed region.
	maxExactDiffCells = 4_000_000
)

func diffStatOf(changes []fileChange) *DiffStat {
	if len(changes) == 0 {
		return nil
	}
	stat := &DiffStat{Scope: DiffScopeLastCall, FilesChanged: len(changes)}
	for _, ch := range changes {
		file := FileDiffStat{Path: ch.Path, Status: "modified"}
		switch {
		case !ch.BeforeExists:
			file.Status = "added"
		case !ch.AfterExists:
			file.Status = "deleted"
		}
		if isBinaryText(ch.Before) || isBinaryText(ch.After) {
			file.Binary = true
		} else {
			file.Added, file.Deleted, file.Approximate = lineDiffCounts(splitLines(ch.Before), splitLines(ch.After))
		}
		stat.Insertions += file.Added
		stat.Deletions += file.Deleted
		if len(stat.Files) < maxDiffStatFiles {
			stat.Files = append(stat.Files, file)
		} else {
			stat.Truncated = true
		}
	}
	return stat
}

// isBinaryText applies git's heuristic: a NUL byte in the first 8000 bytes.
func isBinaryText(data string) bool {
	return bytes.IndexByte([]byte(data[:min(len(data), 8000)]), 0) >= 0
}

func splitLines(data string) []string {
	if data == "" {
		return nil
	}
	lines := strings.SplitAfter(data, "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// lineDiffCounts returns the lines added and deleted between before and after
// as a minimal line diff would count them.
func lineDiffCounts(before, after []string) (added, deleted int, approximate bool) {
	prefix := 0
	for prefix < len(before) && prefix < len(after) && before[prefix] == after[prefix] {
		prefix++
	}
	before, after = before[prefix:], after[prefix:]
	suffix := 0
	for suffix < len(before) && suffix < len(after) && before[len(before)-1-suffix] == after[len(after)-1-suffix] {
		suffix++
	}
	before, after = before[:len(before)-suffix], after[:len(after)-suffix]
	if len(before) == 0 || len(after) == 0 {
		return len(after), len(before), false
	}
	if len(before)*len(after) > maxExactDiffCells {
		counts := make(map[string]int, len(before))
		for _, line := range before {
			counts[line]++
		}
		common := 0
		for _, line := range after {
			if counts[line] > 0 {
				counts[line]--
				common++
			}
		}
		return len(after) - common, len(before) - common, true
	}
	row := make([]int, len(after)+1)
	for i := range before {
		diag := 0
		for j := range after {
			up := row[j+1]
			if before[i] == after[j] {
				row[j+1] = diag + 1
			} else if row[j] > row[j+1] {
				row[j+1] = row[j]
			}
			diag = up
		}
	}
	common := row[len(after)]
	return len(after) - common, len(before) - common, false
}

// CumulativeDiffStat totals every uncommitted change of a target worktree
// against its HEAD commit, the base all calls of a session build on. It
// carries totals only: no file list, path or content. Approximate marks a
// total that a size, file or LCS bound made inexact.
type CumulativeDiffStat struct {
	Scope        string `json:"scope"`
	FilesChanged int    `json:"files_changed"`
	Insertions   int    `json:"insertions"`
	Deletions    int    `json:"deletions"`
	Approximate  bool   `json:"approximate"`
}

const (
	cumulativeDiffTimeout = 2 * time.Second
	// maxCumulativeGitOutput bounds each git listing; a larger one yields no
	// cumulative receipt rather than a partial one.
	maxCumulativeGitOutput = 1 << 20
	// maxCumulativeReads bounds the untracked files and HEAD blobs read.
	maxCumulativeReads = maxDiffStatFiles
	maxCumulativeBytes = 16 << 20
)

// CumulativeDiffStat returns the session-base total for the plan's target.
// With pending set, the plan's own (not yet published) delta is applied on
// top of the target's current state. Nil means the total is unknown.
func (p *CopyHarvestPlan) CumulativeDiffStat(ctx context.Context, pending bool) *CumulativeDiffStat {
	if p == nil || p.kernel == nil || p.base == nil || p.base.headSHA == "" {
		return nil
	}
	var changes []fileChange
	if pending {
		changes = p.changes
	}
	return p.kernel.cumulativeDiffStat(ctx, p.base.root, p.base.headSHA, changes)
}

// CumulativeDiffStat returns the session-base total of a worktree whose
// edits are already on disk (the legacy in-place executor).
func (k *Kernel) CumulativeDiffStat(ctx context.Context, root string) *CumulativeDiffStat {
	if k == nil || strings.TrimSpace(root) == "" {
		return nil
	}
	return k.cumulativeDiffStat(ctx, root, "HEAD", nil)
}

type cumulativeFile struct {
	added, deleted int
}

// cumulativeDiffStat asks git for the tracked delta against head and the
// untracked file list (each output capped), counts untracked lines through
// readObject, then replaces the entries of pending changes with HEAD-versus-
// after counts. Every step shares one 2s deadline; a git failure or timeout
// returns nil.
func (k *Kernel) cumulativeDiffStat(ctx context.Context, root, head string, pending []fileChange) *CumulativeDiffStat {
	stat, _ := k.cumulativeDiffFiles(ctx, root, head, pending)
	return stat
}

// PriorChanges is the bounded, content-free summary of the files a target
// worktree already differs from HEAD in (typically the published edits of
// earlier code calls). It carries repo-relative paths and line counts only.
type PriorChanges struct {
	FilesChanged int                `json:"files_changed"`
	Insertions   int                `json:"insertions"`
	Deletions    int                `json:"deletions"`
	Files        []PriorChangedFile `json:"files"`
	// Truncated reports that Files was capped; the totals stay complete.
	Truncated bool `json:"truncated,omitempty"`
}

type PriorChangedFile struct {
	Path    string `json:"path"`
	Added   int    `json:"added"`
	Deleted int    `json:"deleted"`
}

// PriorChanges lists the target's delta against HEAD, sorted by path and
// capped at limit files. Nil means no delta, an unknown delta or limit <= 0.
func (k *Kernel) PriorChanges(ctx context.Context, root string, limit int) *PriorChanges {
	if k == nil || strings.TrimSpace(root) == "" || limit <= 0 {
		return nil
	}
	stat, files := k.cumulativeDiffFiles(ctx, root, "HEAD", nil)
	if stat == nil || len(files) == 0 {
		return nil
	}
	paths := make([]string, 0, len(files))
	for path := range files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	out := &PriorChanges{FilesChanged: stat.FilesChanged, Insertions: stat.Insertions, Deletions: stat.Deletions}
	if len(paths) > limit {
		paths, out.Truncated = paths[:limit], true
	}
	for _, path := range paths {
		f := files[path]
		out.Files = append(out.Files, PriorChangedFile{Path: path, Added: f.added, Deleted: f.deleted})
	}
	return out
}

func (k *Kernel) cumulativeDiffFiles(ctx context.Context, root, head string, pending []fileChange) (*CumulativeDiffStat, map[string]cumulativeFile) {
	ctx, cancel := context.WithTimeout(ctx, cumulativeDiffTimeout)
	defer cancel()
	realRoot, err := k.authorizedRepo(ctx, root)
	if err != nil {
		return nil, nil
	}
	root = realRoot
	stat := &CumulativeDiffStat{Scope: DiffScopeSessionBase}
	tracked, err := k.gitOutputCapped(ctx, root, maxCumulativeGitOutput,
		"diff", "--numstat", "-z", "--no-renames", "--no-ext-diff", "--no-textconv", head, "--")
	if err != nil || ctx.Err() != nil {
		return nil, nil
	}
	files := map[string]cumulativeFile{}
	for _, rec := range strings.Split(string(tracked), "\x00") {
		parts := strings.SplitN(rec, "\t", 3)
		if len(parts) != 3 || parts[2] == "" {
			continue
		}
		a, errA := strconv.Atoi(parts[0])
		d, errD := strconv.Atoi(parts[1])
		if errA != nil || errD != nil {
			a, d = 0, 0 // binary: "-\t-"
		}
		files[parts[2]] = cumulativeFile{a, d}
	}
	untrackedOut, err := k.gitOutputCapped(ctx, root, maxCumulativeGitOutput,
		"ls-files", "--others", "--exclude-standard", "-z")
	if err != nil || ctx.Err() != nil {
		return nil, nil
	}
	reads, budget := 0, int64(maxCumulativeBytes)
	readCapped := func(load func(limit int64) (string, bool)) (string, bool) {
		if reads >= maxCumulativeReads || budget <= 0 || ctx.Err() != nil {
			stat.Approximate = true
			return "", false
		}
		reads++
		data, ok := load(budget)
		if !ok {
			stat.Approximate = true
			return "", false
		}
		budget -= int64(len(data))
		return data, true
	}
	untracked := map[string]bool{}
	for _, rel := range strings.Split(string(untrackedOut), "\x00") {
		if rel == "" {
			continue
		}
		untracked[rel] = true
		data, ok := readCapped(func(limit int64) (string, bool) {
			state, err := readObject(root, rel, limit)
			return string(state.data), err == nil && state.exists
		})
		f := cumulativeFile{}
		if ok && !isBinaryText(data) {
			f.added = len(splitLines(data))
		}
		files[rel] = f
	}
	for _, ch := range pending {
		_, dirty := files[ch.Path]
		before, beforeExists := ch.Before, ch.BeforeExists
		switch {
		case untracked[ch.Path]:
			before, beforeExists = "", false
		case dirty:
			blob, ok := readCapped(func(limit int64) (string, bool) {
				out, err := k.gitOutputCapped(ctx, root, int(limit), "cat-file", "blob", head+":"+ch.Path)
				return string(out), err == nil
			})
			if !ok {
				// HEAD content unknown: keep the target's current counts.
				continue
			}
			before, beforeExists = blob, true
		}
		after := ""
		if ch.AfterExists {
			after = ch.After
		}
		if beforeExists == ch.AfterExists && before == after {
			delete(files, ch.Path)
			continue
		}
		f := cumulativeFile{}
		if !isBinaryText(before) && !isBinaryText(after) {
			var approx bool
			f.added, f.deleted, approx = lineDiffCounts(splitLines(before), splitLines(after))
			stat.Approximate = stat.Approximate || approx
		}
		files[ch.Path] = f
	}
	if ctx.Err() != nil {
		return nil, nil
	}
	for _, f := range files {
		stat.FilesChanged++
		stat.Insertions += f.added
		stat.Deletions += f.deleted
	}
	return stat, files
}
