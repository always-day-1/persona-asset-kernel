package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// The host-side git_summary gives a read-only research worker the recent
// commit metadata up front, so it can check an audited range without spending
// turns on git log, and still has it when the sandbox cannot read history. It
// holds short hashes, filtered subjects, repo-relative paths and line counts
// only: never an author, email, remote, host path or diff body.
const (
	gitSummaryTimeout        = 2 * time.Second
	gitSummaryMaxBytes       = 2048
	gitSummaryCommits        = 10
	gitSummaryMaxRawBytes    = 256 << 10
	gitSummaryMaxSubject     = 72
	gitSummaryFilesPerCommit = 8
	gitSummaryHashLen        = 10
)

type gitSummaryFile struct {
	Path    string `json:"path"`
	Added   int    `json:"added"`
	Deleted int    `json:"deleted"`
	Binary  bool   `json:"binary,omitempty"`
}

type gitSummaryCommit struct {
	Commit    string           `json:"commit"`
	Subject   string           `json:"subject,omitempty"`
	Files     []gitSummaryFile `json:"files,omitempty"`
	MoreFiles int              `json:"more_files,omitempty"`
}

// gitSummary is the injected value. Truncated marks a byte-budget cut,
// Dropped counts subjects or paths removed by the redaction checks and
// Shallow reports a shallow clone whose history stops early.
type gitSummary struct {
	Commits   []gitSummaryCommit `json:"commits"`
	Truncated bool               `json:"truncated,omitempty"`
	Dropped   int                `json:"dropped,omitempty"`
	Shallow   bool               `json:"shallow"`
}

var (
	gitSummaryHashRX = regexp.MustCompile(`^[0-9a-f]{7,40}$`)
	// Text the summary never carries: emails, URLs or scheme prefixes,
	// dotted host names, IPv4 addresses and credential-looking assignments.
	gitSummaryEmailRX = regexp.MustCompile(`[^\s@<>]+@[^\s@<>]+`)
	gitSummaryURLRX   = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://|\bwww\.`)
	gitSummaryHostRX  = regexp.MustCompile(`(?i)\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|cn|dev|app|cloud|internal|local|corp|lan|site|xyz|co|edu|gov)\b`)
	gitSummaryIPv4RX  = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
	gitSummarySecret  = regexp.MustCompile(`(?i)(?:passw(?:or)?d|passwd|secret|token|api[_-]?key|private[_-]?key|credential|bearer|authorization)\s*[:=]|\b(?:sk|ghp|gho|xox[abp])[-_][A-Za-z0-9]{8,}`)
)

// collectGitSummary reads the last commits of the repository rooted exactly
// at root with one bounded, read-only git invocation. Any failure (not a git
// repository, no commits, timeout, a redaction hit on the assembled summary)
// returns nil and the caller proceeds without it.
func collectGitSummary(ctx context.Context, root string) *gitSummary {
	root = strings.TrimSpace(root)
	if root == "" {
		return nil
	}
	real, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil
	}
	if _, err := os.Lstat(filepath.Join(real, ".git")); err != nil {
		return nil
	}
	// One deadline covers both git calls.
	ctx, cancel := context.WithTimeout(ctx, gitSummaryTimeout)
	defer cancel()
	raw, ok := runGitLog(ctx, real)
	if !ok {
		return nil
	}
	sum := buildGitSummary(raw)
	// The budget was checked with shallow=false, the longer encoding.
	if sum != nil {
		sum.Shallow = gitIsShallow(ctx, real)
	}
	return sum
}

// gitIsShallow asks git itself whether root is a shallow clone, which also
// resolves a linked worktree's .git file. Any failure reads as not shallow.
func gitIsShallow(ctx context.Context, root string) bool {
	cmd := exec.CommandContext(ctx, "git", "--no-pager", "-C", root, "rev-parse", "--is-shallow-repository")
	cmd.Env = gitSummaryEnv(root)
	out := &cappedBuffer{limit: 64}
	cmd.Stdout = out
	cmd.Stderr = nil
	cmd.WaitDelay = 200 * time.Millisecond
	if err := cmd.Run(); err != nil || ctx.Err() != nil {
		return false
	}
	return strings.TrimSpace(out.buf.String()) == "true"
}

// runGitLog runs git log under a hard timeout with user, system and global
// configuration, pagers, external diff and textconv drivers, signature
// checks and every transport (lazy fetch) disabled, and discovery capped at
// root so a parent repository is never read.
func runGitLog(ctx context.Context, root string) ([]byte, bool) {
	ctx, cancel := context.WithTimeout(ctx, gitSummaryTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git",
		"--no-pager",
		"-c", "core.fsmonitor=",
		"-c", "core.quotepath=false",
		"-c", "log.showSignature=false",
		"-c", "diff.renames=false",
		"-C", root,
		"log", "--no-color", "--no-renames", "--no-ext-diff", "--no-textconv",
		"--abbrev="+strconv.Itoa(gitSummaryHashLen),
		"--format=%x1e%h%x1f%s",
		"--numstat",
		"-n", strconv.Itoa(gitSummaryCommits),
	)
	cmd.Env = gitSummaryEnv(root)
	out := &cappedBuffer{limit: gitSummaryMaxRawBytes}
	cmd.Stdout = out
	cmd.Stderr = nil
	cmd.WaitDelay = 200 * time.Millisecond
	if err := cmd.Run(); err != nil || ctx.Err() != nil {
		return nil, false
	}
	return out.buf.Bytes(), true
}

func gitSummaryEnv(root string) []string {
	env := make([]string, 0, 24)
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		switch {
		case strings.HasPrefix(key, "GIT_"), key == "HOME", key == "XDG_CONFIG_HOME",
			key == "PAGER", key == "LESS", key == "LC_ALL", key == "SSH_ASKPASS":
			continue
		}
		env = append(env, kv)
	}
	return append(env,
		"HOME=/dev/null",
		"XDG_CONFIG_HOME=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CEILING_DIRECTORIES="+filepath.Dir(root),
		"GIT_TERMINAL_PROMPT=0",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_ALLOW_PROTOCOL=none",
		"GIT_PAGER=cat",
		"LC_ALL=C",
	)
}

// cappedBuffer keeps the first limit bytes and drops the rest.
type cappedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if room := c.limit - c.buf.Len(); room > 0 {
		if len(p) > room {
			c.buf.Write(p[:room])
		} else {
			c.buf.Write(p)
		}
	}
	return len(p), nil
}

// buildGitSummary parses the record-separated log and drops any subject or
// path that fails the line checks. It packs breadth first under the byte
// budget: every commit (hash and subject) before any file, then files one
// per commit per round. The result must pass a final whole-summary
// redaction check.
func buildGitSummary(raw []byte) *gitSummary {
	sum := &gitSummary{Commits: []gitSummaryCommit{}}
	var files [][]gitSummaryFile
	for _, rec := range strings.Split(string(raw), "\x1e") {
		rec = strings.Trim(rec, "\n")
		if rec == "" {
			continue
		}
		lines := strings.Split(rec, "\n")
		hash, subject, ok := strings.Cut(lines[0], "\x1f")
		if !ok || !gitSummaryHashRX.MatchString(hash) {
			continue
		}
		if len(hash) > 12 {
			hash = hash[:12]
		}
		c := gitSummaryCommit{Commit: hash}
		if s, ok := cleanGitSubject(subject); ok {
			c.Subject = s
		} else if strings.TrimSpace(subject) != "" {
			sum.Dropped++
		}
		var fs []gitSummaryFile
		for _, line := range lines[1:] {
			f, ok, dropped := parseNumstatLine(line)
			if dropped {
				sum.Dropped++
			}
			if ok {
				fs = append(fs, f)
			}
		}
		c.MoreFiles = len(fs)
		sum.Commits = append(sum.Commits, c)
		files = append(files, fs)
	}
	// Phase 1: bare commits, newest first, while they fit.
	kept := 0
	for kept < len(sum.Commits) && sum.withinBudget(kept+1) {
		kept++
	}
	if kept < len(sum.Commits) {
		sum.Truncated = true
	}
	sum.Commits, files = sum.Commits[:kept], files[:kept]
	// Phase 2: one file per commit per round.
fill:
	for round := 0; round < gitSummaryFilesPerCommit; round++ {
		for i := range sum.Commits {
			if round >= len(files[i]) {
				continue
			}
			c := &sum.Commits[i]
			c.Files = append(c.Files, files[i][round])
			c.MoreFiles--
			if !sum.withinBudget(len(sum.Commits)) {
				c.Files = c.Files[:len(c.Files)-1]
				c.MoreFiles++
				sum.Truncated = true
				break fill
			}
		}
	}
	// The whole-summary check also joins neighbouring leaves (adjacent
	// numeric hashes can read as one long identifier); on a hit, drop the
	// oldest commits until the remainder passes, never emitting a failing one.
	for len(sum.Commits) > 0 {
		if gitSummaryPasses(sum) {
			return sum
		}
		sum.Commits = sum.Commits[:len(sum.Commits)-1]
		sum.Truncated = true
	}
	return nil
}

func gitSummaryPasses(sum *gitSummary) bool {
	encoded, err := json.Marshal(sum)
	return err == nil && len(encoded) <= gitSummaryMaxBytes && !gitSummaryTextUnsafe(string(encoded)) &&
		redaction.InspectStructuralJSON(encoded).Passed
}

// withinBudget reports whether the first n commits encode within the byte
// budget, assuming the truncated flag is set.
func (s *gitSummary) withinBudget(n int) bool {
	trial := gitSummary{Commits: s.Commits[:n], Truncated: true, Dropped: s.Dropped}
	encoded, err := json.Marshal(trial)
	return err == nil && len(encoded) <= gitSummaryMaxBytes
}

func cleanGitSubject(subject string) (string, bool) {
	s := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, subject)
	s = strings.Join(strings.Fields(s), " ")
	if s == "" {
		return "", false
	}
	if utf8.RuneCountInString(s) > gitSummaryMaxSubject {
		s = string([]rune(s)[:gitSummaryMaxSubject]) + "…"
	}
	if gitSummaryTextUnsafe(s) || !gitSummaryLeafPasses("subject", s) {
		return "", false
	}
	return s, true
}

// parseNumstatLine parses "added<TAB>deleted<TAB>path"; dropped is set when
// a well-formed line's path failed the checks.
func parseNumstatLine(line string) (gitSummaryFile, bool, bool) {
	parts := strings.SplitN(line, "\t", 3)
	if len(parts) != 3 {
		return gitSummaryFile{}, false, false
	}
	f := gitSummaryFile{}
	if parts[0] == "-" && parts[1] == "-" {
		f.Binary = true
	} else {
		a, errA := strconv.Atoi(parts[0])
		d, errD := strconv.Atoi(parts[1])
		if errA != nil || errD != nil || a < 0 || d < 0 {
			return gitSummaryFile{}, false, false
		}
		f.Added, f.Deleted = a, d
	}
	p := parts[2]
	if !gitSummaryPathSafe(p) {
		return gitSummaryFile{}, false, true
	}
	f.Path = p
	return f, true, false
}

func gitSummaryPathSafe(p string) bool {
	if p == "" || len(p) > 200 || strings.HasPrefix(p, "\"") || strings.HasPrefix(p, "/") || strings.HasPrefix(p, "~") ||
		strings.ContainsAny(p, "\\%") || windowsAbsPathRX(p) {
		return false
	}
	for _, r := range p {
		if unicode.IsControl(r) {
			return false
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return !gitSummaryTextUnsafe(p) && gitSummaryLeafPasses("path", p)
}

func gitSummaryTextUnsafe(s string) bool {
	return gitSummaryEmailRX.MatchString(s) || gitSummaryURLRX.MatchString(s) ||
		gitSummaryHostRX.MatchString(s) || gitSummaryIPv4RX.MatchString(s) ||
		gitSummarySecret.MatchString(s) || redaction.HasHostAbsolutePath(s)
}

// gitSummaryLeafPasses runs the index-free structural redaction checks on one
// subject or path before it may enter the summary.
func gitSummaryLeafPasses(key, value string) bool {
	encoded, err := json.Marshal(map[string]string{key: value})
	return err == nil && redaction.InspectStructuralJSON(encoded).Passed
}
