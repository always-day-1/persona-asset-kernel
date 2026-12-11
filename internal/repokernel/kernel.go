package repokernel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/packet"
)

type Kernel struct {
	cfg *config.Config
	vcs VCSProvider
	llm llm.Client

	mu      sync.Mutex
	bundles map[string]*bundleState
	wtLocks map[string]*sync.Mutex
}

func New(cfg *config.Config, vcs VCSProvider, llmClient llm.Client) *Kernel {
	return &Kernel{
		cfg:     cfg,
		vcs:     vcs,
		llm:     llmClient,
		bundles: map[string]*bundleState{},
		wtLocks: map[string]*sync.Mutex{},
	}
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
	RecommendedChannelTier string `json:"recommended_channel_tier"` // L3_ASSET_KERNEL | L1_OPEN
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

	root := gitTopLevel(ctx, resolved)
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
			res.RecommendedChannelTier = "L3_ASSET_KERNEL"
			break
		}
	}

	// 2. Inspect git remotes for host/slug classification.
	hosts, slug := gitRemoteHostAndSlug(ctx, root)
	if slug != "" {
		res.RepoSlug = slug
	}
	for _, h := range hosts {
		lh := strings.ToLower(h)
		if slices.Contains(k.cfg.Domains.ControlledHosts, lh) {
			res.Controlled = true
			res.Domain = "controlled"
			res.MatchedHost = lh
			res.RecommendedChannelTier = "L3_ASSET_KERNEL"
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

	base, err := filepath.Abs(req.Worktree)
	if err != nil {
		return TreeResult{}, err
	}
	target := base
	if strings.TrimSpace(req.Subpath) != "" {
		joined, err := safeJoin(base, req.Subpath)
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
	Gate           string   `json:"gate"` // preset name or direct allowed command string
	TimeoutSeconds int      `json:"timeout_seconds,omitempty"`
	ByproductGlobs []string `json:"byproduct_globs,omitempty"`
}

type VerifyGateResult struct {
	Gate                string   `json:"gate"`
	Passed              bool     `json:"passed"`
	ExitCode            int      `json:"exit_code"`
	RuleCodes           []string `json:"rule_codes"`
	DurationMs          int64    `json:"duration_ms"`
	ByproductsCleaned   int      `json:"byproducts_cleaned"`
	SideEffectsReverted int      `json:"side_effects_reverted,omitempty"`
}

// VerifyGate executes a deterministic verification command directly (0-LLM),
// populating exit_code and structured rule_codes directly from the OS exit
// status. Declared and default byproducts created by the run are removed.
func (k *Kernel) VerifyGate(ctx context.Context, req VerifyGateRequest) (VerifyGateResult, error) {
	if strings.TrimSpace(req.Worktree) == "" || strings.TrimSpace(req.Gate) == "" {
		return VerifyGateResult{}, errors.New("worktree and gate are required")
	}
	for _, g := range req.ByproductGlobs {
		if err := packet.ValidateGate(packet.ExecutableGate{ID: "gate", Command: req.Gate, ByproductGlobs: []string{g}}); err != nil {
			return VerifyGateResult{}, err
		}
	}
	res, _, err := k.runGate(ctx, gateRun{
		worktree:       req.Worktree,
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
	// enforceScope reverts and fails on non-byproduct changes outside allowed.
	enforceScope bool
	allowed      []string
}

func (k *Kernel) runGate(ctx context.Context, run gateRun) (VerifyGateResult, string, error) {
	rawCmd := strings.TrimSpace(run.gate)
	if preset, ok := k.cfg.Gates.Presets[rawCmd]; ok {
		rawCmd = strings.TrimSpace(preset)
	}
	argv, err := parseSafeCommand(rawCmd, k.cfg.Gates.AllowedCommands)
	if err != nil {
		return VerifyGateResult{
			Gate:      run.gate,
			Passed:    false,
			ExitCode:  126,
			RuleCodes: []string{"GATE_COMMAND_DENIED"},
		}, "", err
	}

	timeout := time.Duration(run.timeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 180 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Snapshot the repository root before the run so byproducts can be told
	// apart from edits. Outside git, isolation is limited to env redirection.
	var pre *wtSnapshot
	snapErr := errors.New("not a git worktree")
	if abs, err := filepath.Abs(run.worktree); err == nil {
		if top := gitTopLevel(ctx, abs); top != "" {
			if resolved, err := filepath.EvalSymlinks(top); err == nil {
				top = resolved
			}
			pre, snapErr = takeSnapshot(ctx, top)
		}
	}

	scratch, err := os.MkdirTemp("", "asset-kernel-gate-")
	if err != nil {
		return VerifyGateResult{}, "", err
	}
	defer os.RemoveAll(scratch)

	start := time.Now()
	cmd := exec.CommandContext(runCtx, argv[0], argv[1:]...)
	cmd.Dir = run.worktree
	// Route interpreter caches and temp files outside the worktree.
	cmd.Env = append(os.Environ(),
		"PYTHONDONTWRITEBYTECODE=1",
		"PYTHONPYCACHEPREFIX="+filepath.Join(scratch, "pycache"),
		"TMPDIR="+scratch,
	)
	var combined bytes.Buffer
	cmd.Stdout = &combined
	cmd.Stderr = &combined
	runErr := cmd.Run()
	elapsed := time.Since(start).Milliseconds()

	exitCode := 0
	var codes []string
	if runErr == nil {
		codes = []string{"GATE_PASS"}
	} else if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		exitCode = 124
		codes = []string{"GATE_TIMEOUT"}
	} else {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = 1
		}
		codes = classifyGateFailureCodes(argv[0], exitCode, combined.String())
	}

	res := VerifyGateResult{
		Gate:       run.gate,
		Passed:     exitCode == 0,
		ExitCode:   exitCode,
		RuleCodes:  codes,
		DurationMs: elapsed,
	}
	if snapErr == nil {
		globs := append(append([]string{}, k.cfg.Gates.ByproductGlobs...), run.byproducts...)
		changed, _ := deltaSince(ctx, pre)
		var byproducts, sideEffects []string
		for _, rel := range changed {
			switch {
			case matchesAnyGlob(globs, rel):
				byproducts = append(byproducts, rel)
			case run.enforceScope && !pathAllowed(rel, run.allowed):
				sideEffects = append(sideEffects, rel)
			}
		}
		restorePaths(ctx, pre, byproducts)
		restorePaths(ctx, pre, sideEffects)
		res.ByproductsCleaned = len(byproducts)
		res.SideEffectsReverted = len(sideEffects)
		if len(sideEffects) > 0 {
			res.Passed = false
			res.RuleCodes = append(res.RuleCodes, packet.CodeGateSideEffect)
		}
	}
	return res, combined.String(), nil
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
	if req.RepoSlug == "" {
		if info, err := k.Classify(ctx, req.Worktree); err == nil {
			req.RepoSlug = info.RepoSlug
		}
	}
	if req.HeadBranch == "" {
		req.HeadBranch = gitCurrentBranch(ctx, req.Worktree)
	}
	if req.BaseBranch == "" {
		req.BaseBranch = "main"
	}
	req.Draft = true
	return k.vcs.CreateDraftPR(ctx, req)
}

func parseSafeCommand(raw string, allowed []string) ([]string, error) {
	if strings.ContainsAny(raw, ";|&`$\n\r<>") {
		return nil, errors.New("GATE_POLICY_DENIED: shell metacharacters are forbidden in gate command")
	}
	argv := strings.Fields(raw)
	if len(argv) == 0 {
		return nil, errors.New("empty gate command")
	}
	bin := filepath.Base(argv[0])
	if !slices.Contains(allowed, bin) {
		return nil, fmt.Errorf("GATE_POLICY_DENIED: executable %q is not in allowed_commands", bin)
	}
	return argv, nil
}

func classifyGateFailureCodes(bin string, exitCode int, output string) []string {
	codes := []string{fmt.Sprintf("GATE_EXIT_%d", exitCode)}
	upper := strings.ToUpper(output)
	switch {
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

func safeJoin(base, rel string) (string, error) {
	cleanRel := filepath.Clean(rel)
	if filepath.IsAbs(cleanRel) || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("PATH_TRAVERSAL_DENIED: %q escapes worktree", rel)
	}
	full := filepath.Join(base, cleanRel)
	if !hasPathPrefix(full, base) {
		return "", fmt.Errorf("PATH_TRAVERSAL_DENIED: %q escapes worktree", rel)
	}
	return full, nil
}

func hasPathPrefix(target, prefix string) bool {
	t := filepath.Clean(target)
	p := filepath.Clean(prefix)
	if t == p {
		return true
	}
	return strings.HasPrefix(t, p+string(filepath.Separator))
}

func gitTopLevel(ctx context.Context, dir string) string {
	cmd := exec.CommandContext(ctx, "git", "-C", dir, "rev-parse", "--show-toplevel")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func gitCurrentBranch(ctx context.Context, dir string) string {
	cmd := exec.CommandContext(ctx, "git", "-C", dir, "rev-parse", "--abbrev-ref", "HEAD")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func gitRemoteHostAndSlug(ctx context.Context, dir string) ([]string, string) {
	cmd := exec.CommandContext(ctx, "git", "-C", dir, "remote", "-v")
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
