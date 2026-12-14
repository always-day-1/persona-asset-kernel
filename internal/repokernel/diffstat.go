package repokernel

import (
	"bytes"
	"strings"
)

// DiffStat is a content-free summary of a harvested delta: per-file added
// and deleted line counts, never source text.
type DiffStat struct {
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
	stat := &DiffStat{FilesChanged: len(changes)}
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
