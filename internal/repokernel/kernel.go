package repokernel

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
)

type Kernel struct {
	cfg *config.Config
	vcs VCSProvider
	llm llm.Client
}

func New(cfg *config.Config, vcs VCSProvider, llmClient llm.Client) *Kernel {
	return &Kernel{
		cfg: cfg,
		vcs: vcs,
		llm: llmClient,
	}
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

type SliceRequest struct {
	Worktree   string `json:"worktree"`
	File       string `json:"file"`
	StartLine  int    `json:"start_line,omitempty"`
	EndLine    int    `json:"end_line,omitempty"`
	Symbol     string `json:"symbol,omitempty"`
	CallerTier string `json:"caller_tier,omitempty"` // L1 (control plane, denied) | L2 (optional domain reasoner) | L3 (kernel)
}

type SliceResult struct {
	Audience  string `json:"audience"`
	File      string `json:"file"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
	Truncated bool   `json:"truncated"`
	Content   string `json:"content"`
}

// Slice is a 0-LLM structural file/symbol/line-range slicer strictly restricted
// to L2 optional domain-reasoning or L3 kernel consumers (blocked for L1 control plane).
func (k *Kernel) Slice(ctx context.Context, req SliceRequest) (SliceResult, error) {
	tier := strings.ToUpper(strings.TrimSpace(req.CallerTier))
	if tier == "L1" || (k.cfg.ControlPlaneMode && tier != "L2" && tier != "L3") {
		return SliceResult{}, errors.New("POLICY_DENIED: repo_slice is restricted to L2/L3 in-domain consumers and blocked for L1 control plane")
	}
	if strings.TrimSpace(req.Worktree) == "" || strings.TrimSpace(req.File) == "" {
		return SliceResult{}, errors.New("worktree and file are required")
	}
	base, err := filepath.Abs(req.Worktree)
	if err != nil {
		return SliceResult{}, err
	}
	fullPath, err := safeJoin(base, req.File)
	if err != nil {
		return SliceResult{}, err
	}
	f, err := os.Open(fullPath)
	if err != nil {
		return SliceResult{}, err
	}
	defer f.Close()

	var allLines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		allLines = append(allLines, sc.Text())
	}
	if err := sc.Err(); err != nil {
		return SliceResult{}, err
	}
	total := len(allLines)
	if total == 0 {
		return SliceResult{Audience: "L2_L3_DOMAIN_ONLY", File: filepath.ToSlash(req.File)}, nil
	}

	startLine := req.StartLine
	endLine := req.EndLine
	if strings.TrimSpace(req.Symbol) != "" {
		symRe := regexp.MustCompile(`\b(func|type|class|def|function|const|var)\b.*\b` + regexp.QuoteMeta(strings.TrimSpace(req.Symbol)) + `\b`)
		found := -1
		for idx, line := range allLines {
			if symRe.MatchString(line) {
				found = idx + 1
				break
			}
		}
		if found < 0 {
			return SliceResult{}, fmt.Errorf("SYMBOL_NOT_FOUND: %s", req.Symbol)
		}
		startLine = found
		if endLine <= 0 {
			endLine = min(total, found+60)
		}
	}
	if startLine <= 0 {
		startLine = 1
	}
	if endLine <= 0 || endLine > total {
		endLine = min(total, startLine+120)
	}
	if startLine > total {
		startLine = total
	}
	if endLine < startLine {
		endLine = startLine
	}

	maxBytes := k.cfg.MaxSliceBytes
	if maxBytes <= 0 {
		maxBytes = 16384
	}
	var buf strings.Builder
	truncated := false
	actualEnd := startLine - 1
	for ln := startLine; ln <= endLine; ln++ {
		formatted := fmt.Sprintf("%d: %s\n", ln, allLines[ln-1])
		if buf.Len()+len(formatted) > maxBytes {
			truncated = true
			break
		}
		buf.WriteString(formatted)
		actualEnd = ln
	}
	return SliceResult{
		Audience:  "L2_L3_DOMAIN_ONLY",
		File:      filepath.ToSlash(req.File),
		StartLine: startLine,
		EndLine:   max(startLine, actualEnd),
		Truncated: truncated,
		Content:   buf.String(),
	}, nil
}

type VerifyGateRequest struct {
	Worktree       string `json:"worktree"`
	Gate           string `json:"gate"` // preset name or direct allowed command string
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
}

type VerifyGateResult struct {
	Gate       string   `json:"gate"`
	Passed     bool     `json:"passed"`
	ExitCode   int      `json:"exit_code"`
	RuleCodes  []string `json:"rule_codes"`
	DurationMs int64    `json:"duration_ms"`
}

// VerifyGate executes a deterministic verification command directly (0-LLM),
// populating exit_code and structured rule_codes directly from the OS exit status.
func (k *Kernel) VerifyGate(ctx context.Context, req VerifyGateRequest) (VerifyGateResult, error) {
	res, _, err := k.verifyGateInternal(ctx, req)
	return res, err
}

func (k *Kernel) verifyGateInternal(ctx context.Context, req VerifyGateRequest) (VerifyGateResult, string, error) {
	if strings.TrimSpace(req.Worktree) == "" || strings.TrimSpace(req.Gate) == "" {
		return VerifyGateResult{}, "", errors.New("worktree and gate are required")
	}
	rawCmd := strings.TrimSpace(req.Gate)
	if preset, ok := k.cfg.Gates.Presets[rawCmd]; ok {
		rawCmd = strings.TrimSpace(preset)
	}
	argv, err := parseSafeCommand(rawCmd, k.cfg.Gates.AllowedCommands)
	if err != nil {
		return VerifyGateResult{
			Gate:      req.Gate,
			Passed:    false,
			ExitCode:  126,
			RuleCodes: []string{"GATE_COMMAND_DENIED"},
		}, "", err
	}

	timeout := time.Duration(req.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 180 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	cmd := exec.CommandContext(runCtx, argv[0], argv[1:]...)
	cmd.Dir = req.Worktree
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

	return VerifyGateResult{
		Gate:       req.Gate,
		Passed:     exitCode == 0,
		ExitCode:   exitCode,
		RuleCodes:  codes,
		DurationMs: elapsed,
	}, combined.String(), nil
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
