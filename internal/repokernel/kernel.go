package repokernel

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/packet"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
)

type Kernel struct {
	cfg *config.Config
	vcs VCSProvider
	llm llm.Client

	mu      sync.Mutex
	bundles map[string]*bundleState
	wtLocks map[string]*sync.Mutex
	roots   map[string]os.FileInfo
	blocked map[string]bool
}

func New(cfg *config.Config, vcs VCSProvider, llmClient llm.Client) *Kernel {
	roots := make(map[string]os.FileInfo)
	for _, path := range cfg.Domains.ControlledPaths {
		if root, err := canonicalDir(path); err == nil {
			if info, err := os.Lstat(root); err == nil && info.IsDir() {
				roots[root] = info
			}
		}
	}
	return &Kernel{
		cfg:     cfg,
		vcs:     vcs,
		llm:     llmClient,
		bundles: map[string]*bundleState{},
		wtLocks: map[string]*sync.Mutex{},
		roots:   roots,
		blocked: map[string]bool{},
	}
}

func (k *Kernel) uncertain(root string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.blocked[root]
}

func (k *Kernel) quarantine(root string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.blocked[root] = true
}

// lockWorktree serializes packet work on one worktree root.
func (k *Kernel) lockWorktree(root string) func() {
	k.mu.Lock()
	l, ok := k.wtLocks[root]
	if !ok {
		l = &sync.Mutex{}
		k.wtLocks[root] = l
	}
	k.mu.Unlock()
	l.Lock()
	return l.Unlock
}

type ClassifyResult struct {
	Controlled             bool   `json:"controlled"`
	Domain                 string `json:"domain"` // controlled | open | unknown
	MatchedHost            string `json:"matched_host,omitempty"`
	MatchedPath            string `json:"matched_path,omitempty"`
	RepoSlug               string `json:"repo_slug,omitempty"`
	WorktreeRoot           string `json:"worktree_root,omitempty"`
	RecommendedChannelTier string `json:"recommended_channel_tier"` // L2_ASSET_KERNEL | L1_OPEN
}

// Classify is a 0-LLM primitive inspecting git remotes and resolved paths against
// configured controlled hosts and controlled path prefixes.
func (k *Kernel) Classify(ctx context.Context, path string) (ClassifyResult, error) {
	if strings.TrimSpace(path) == "" {
		return ClassifyResult{}, errors.New("path is required")
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return ClassifyResult{}, err
	}
	resolved, err := filepath.EvalSymlinks(absPath)
	if err != nil {
		resolved = absPath
	}

	root := k.gitTopLevel(ctx, resolved)
	if root == "" {
		root = resolved
	}
	res := ClassifyResult{
		Domain:                 "unknown",
		WorktreeRoot:           root,
		RecommendedChannelTier: "L1_OPEN",
	}

	// 1. Check controlled_paths prefix match.
	for _, prefix := range k.cfg.Domains.ControlledPaths {
		if prefix == "" {
			continue
		}
		normPrefix := filepath.Clean(prefix)
		if resolvedPrefix, pErr := filepath.EvalSymlinks(normPrefix); pErr == nil {
			normPrefix = resolvedPrefix
		}
		if hasPathPrefix(resolved, normPrefix) || hasPathPrefix(root, normPrefix) {
			res.Controlled = true
			res.Domain = "controlled"
			res.MatchedPath = normPrefix
			res.RecommendedChannelTier = "L2_ASSET_KERNEL"
			break
		}
	}

	// 2. Inspect git remotes for host/slug classification.
	hosts, slug := k.gitRemoteHostAndSlug(ctx, root)
	if slug != "" {
		res.RepoSlug = slug
	}
	for _, h := range hosts {
		lh := strings.ToLower(h)
		if slices.Contains(k.cfg.Domains.ControlledHosts, lh) {
			res.Controlled = true
			res.Domain = "controlled"
			res.MatchedHost = lh
			res.RecommendedChannelTier = "L2_ASSET_KERNEL"
			return res, nil
		}
	}
	if res.Controlled {
		return res, nil
	}
	for _, h := range hosts {
		lh := strings.ToLower(h)
		if slices.Contains(k.cfg.Domains.OpenHosts, lh) {
			res.Controlled = false
			res.Domain = "open"
			res.MatchedHost = lh
			res.RecommendedChannelTier = "L1_OPEN"
			return res, nil
		}
	}
	return res, nil
}

type TreeRequest struct {
	Worktree   string `json:"worktree"`
	Subpath    string `json:"subpath,omitempty"`
	MaxDepth   int    `json:"max_depth,omitempty"`
	MaxEntries int    `json:"max_entries,omitempty"`
}

type TreeResult struct {
	Worktree  string   `json:"worktree"`
	Entries   []string `json:"entries"`
	Truncated bool     `json:"truncated"`
}

// Tree is a 0-LLM deterministic directory listing bounded by depth and entry count.
func (k *Kernel) Tree(ctx context.Context, req TreeRequest) (TreeResult, error) {
	if strings.TrimSpace(req.Worktree) == "" {
		return TreeResult{}, errors.New("worktree is required")
	}
	maxDepth := req.MaxDepth
	if maxDepth <= 0 {
		maxDepth = 4
	}
	maxEntries := req.MaxEntries
	if maxEntries <= 0 || maxEntries > 500 {
		maxEntries = 200
	}

	base, err := k.authorizedDir(req.Worktree)
	if err != nil {
		return TreeResult{}, err
	}
	target := base
	// The emptiness test and the join must see the same value, or a padded
	// subpath is joined verbatim and misses. "." and "./" resolve to the root
	// on their own, so every spelling of the root lands here as the root.
	if subpath := strings.TrimSpace(req.Subpath); subpath != "" {
		joined, err := safeJoin(base, subpath)
		if err != nil {
			return TreeResult{}, err
		}
		target = joined
	}

	var entries []string
	truncated := false
	err = filepath.WalkDir(target, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rel, err := filepath.Rel(base, p)
		if err != nil || rel == "." {
			return nil
		}
		name := d.Name()
		if d.IsDir() && (name == ".git" || name == "node_modules" || name == ".venv") {
			return filepath.SkipDir
		}
		depth := strings.Count(filepath.ToSlash(rel), "/") + 1
		if depth > maxDepth {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if len(entries) >= maxEntries {
			truncated = true
			return fs.SkipAll
		}
		slashRel := filepath.ToSlash(rel)
		if d.IsDir() {
			slashRel += "/"
		}
		entries = append(entries, slashRel)
		return nil
	})
	if err != nil && !errors.Is(err, fs.SkipAll) {
		return TreeResult{}, err
	}
	sort.Strings(entries)
	return TreeResult{
		Worktree:  base,
		Entries:   entries,
		Truncated: truncated,
	}, nil
}

type VerifyGateRequest struct {
	Worktree       string   `json:"worktree"`
	Gate           string   `json:"gate"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty"`
	ByproductGlobs []string `json:"byproduct_globs,omitempty"`
}

type VerifyGateResult struct {
	Diagnostic          *receipt.GateDiagnostic `json:"diagnostic,omitempty"`
	Gate                string                  `json:"gate"`
	Passed              bool                    `json:"passed"`
	ExitCode            int                     `json:"exit_code"`
	RuleCodes           []string                `json:"rule_codes"`
	DurationMs          int64                   `json:"duration_ms"`
	ByproductsCleaned   int                     `json:"byproducts_cleaned"`
	SideEffectsReverted int                     `json:"side_effects_reverted,omitempty"`
}

// VerifyGate executes a deterministic verification command directly (0-LLM),
// populating exit_code and structured rule_codes directly from the OS exit
// status. Declared and default byproducts created by the run are removed.
func (k *Kernel) VerifyGate(ctx context.Context, req VerifyGateRequest) (VerifyGateResult, error) {
	if strings.TrimSpace(req.Worktree) == "" || strings.TrimSpace(req.Gate) == "" {
		return VerifyGateResult{}, errors.New("worktree and gate are required")
	}
	if err := packet.ValidateGate(packet.ExecutableGate{ID: "gate", Command: req.Gate, ByproductGlobs: req.ByproductGlobs}); err != nil {
		return VerifyGateResult{}, err
	}
	root, err := k.authorizedRepo(ctx, req.Worktree)
	if err != nil {
		return VerifyGateResult{}, err
	}
	unlock := k.lockWorktree(root)
	defer unlock()
	if k.uncertain(root) {
		return VerifyGateResult{}, errUncertain
	}
	res, _, err := k.runGate(ctx, gateRun{
		worktree:       root,
		gate:           req.Gate,
		timeoutSeconds: req.TimeoutSeconds,
		byproducts:     req.ByproductGlobs,
	})
	return res, err
}

// gateRun describes one isolated gate execution.
type gateRun struct {
	worktree       string
	gate           string
	timeoutSeconds int
	byproducts     []string
	snapshot       *wtSnapshot
	batch          *gateBatch
}

func matchesAnyGlob(globs []string, rel string) bool {
	for _, g := range globs {
		if strings.TrimSpace(g) != "" && packet.MatchGlob(g, rel) {
			return true
		}
	}
	return false
}

// DraftPR delegates opening a draft PR/MR to the pluggable VCSProvider (0-LLM).
func (k *Kernel) DraftPR(ctx context.Context, req DraftPRRequest) (DraftPRResult, error) {
	if k.vcs == nil {
		return DraftPRResult{}, errors.New("VCS_PROVIDER_UNCONFIGURED")
	}
	if strings.TrimSpace(req.Worktree) == "" || strings.TrimSpace(req.Title) == "" {
		return DraftPRResult{}, errors.New("worktree and title are required")
	}
	root, err := k.authorizedRepo(ctx, req.Worktree)
	if err != nil {
		return DraftPRResult{}, err
	}
	unlock := k.lockWorktree(root)
	defer unlock()
	if k.uncertain(root) {
		return DraftPRResult{}, errUncertain
	}
	info, err := k.Classify(ctx, root)
	head := k.gitCurrentBranch(ctx, root)
	if err != nil || info.RepoSlug == "" || head == "" || head == "HEAD" ||
		(req.RepoSlug != "" && req.RepoSlug != info.RepoSlug) || (req.HeadBranch != "" && req.HeadBranch != head) {
		return DraftPRResult{}, errors.New("DRAFT_TARGET_DENIED")
	}
	req.Worktree, req.RepoSlug, req.HeadBranch = root, info.RepoSlug, head
	if req.BaseBranch == "" {
		req.BaseBranch = "main"
	}
	if strings.HasPrefix(req.BaseBranch, "-") || k.gitCommand(ctx, root, "check-ref-format", "refs/heads/"+req.BaseBranch).Run() != nil {
		return DraftPRResult{}, errors.New("DRAFT_TARGET_DENIED")
	}
	req.Draft = true
	return k.vcs.CreateDraftPR(ctx, req)
}

func classifyGateFailureCodes(bin string, exitCode int, output string) []string {
	codes := []string{fmt.Sprintf("GATE_EXIT_%d", exitCode)}
	upper := strings.ToUpper(output)
	switch {
	case bin == "go" && strings.Contains(upper, "[BUILD FAILED]"):
		codes = append(codes, "GO_CHECK_FAIL")
	case strings.Contains(upper, "FAIL\t") || strings.Contains(upper, "--- FAIL:"):
		codes = append(codes, "UT_FAIL")
	case strings.Contains(upper, "LINT") || strings.Contains(upper, "VET"):
		codes = append(codes, "LINT_FAIL")
	case strings.Contains(upper, "INVARIANT") || strings.Contains(upper, "VIOLATION"):
		codes = append(codes, "INVARIANT_VIOLATION")
	case bin == "go":
		codes = append(codes, "GO_CHECK_FAIL")
	default:
		codes = append(codes, "VERIFY_GATE_FAIL")
	}
	return codes
}

func hasPathPrefix(target, prefix string) bool {
	t := filepath.Clean(target)
	p := filepath.Clean(prefix)
	if t == p {
		return true
	}
	return strings.HasPrefix(t, p+string(filepath.Separator))
}

func (k *Kernel) gitTopLevel(ctx context.Context, dir string) string {
	cmd := k.gitCommand(ctx, dir, "rev-parse", "--show-toplevel")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func (k *Kernel) gitCurrentBranch(ctx context.Context, dir string) string {
	cmd := k.gitCommand(ctx, dir, "rev-parse", "--abbrev-ref", "HEAD")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func (k *Kernel) gitRemoteHostAndSlug(ctx context.Context, dir string) ([]string, string) {
	cmd := k.gitCommand(ctx, dir, "remote", "-v")
	out, err := cmd.Output()
	if err != nil {
		return nil, ""
	}
	var hosts []string
	seen := map[string]bool{}
	var slug string
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		h, s := parseGitRemoteURL(fields[1])
		if h != "" && !seen[h] {
			seen[h] = true
			hosts = append(hosts, h)
		}
		if slug == "" && s != "" {
			slug = s
		}
	}
	return hosts, slug
}

func parseGitRemoteURL(raw string) (host, slug string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ""
	}
	// SCP-like syntax: git@host:org/repo.git
	if !strings.Contains(raw, "://") && strings.Contains(raw, ":") {
		parts := strings.SplitN(raw, ":", 2)
		hostPart := parts[0]
		if at := strings.LastIndex(hostPart, "@"); at >= 0 {
			hostPart = hostPart[at+1:]
		}
		slugPart := strings.TrimSuffix(strings.TrimPrefix(parts[1], "/"), ".git")
		return strings.ToLower(hostPart), slugPart
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", ""
	}
	hostPart := u.Hostname()
	slugPart := strings.TrimSuffix(strings.TrimPrefix(u.Path, "/"), ".git")
	return strings.ToLower(hostPart), slugPart
}
