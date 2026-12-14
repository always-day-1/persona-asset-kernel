package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

// SessionExecutor executes a single L2 worker session for research, doc, or code
// mode inside an isolated sandbox and returns the worker's raw structured output
// (and for doc mode, optional updated section map keyed by section_id).
type SessionExecutor interface {
	Execute(ctx context.Context, req mcp.SidecarWorkerRequest, docSnap *dockernel.WorkspaceSnapshot) (SessionOutput, error)
}

// SessionOutput is the in-domain output of one L2 worker session prior to
// host-side harvesting, doc commit, and OutboundRedactionGate enforcement.
type SessionOutput struct {
	Payload    map[string]any
	DocUpdates map[string]string
	Executor   string
	Agent      *llm.AgentRun
}

// Worker implements mcp.SidecarWorker by combining:
//   - repokernel worktree_agent bwrap sandboxes (read-only research / isolated-copy code)
//   - repokernel harvestAgent scope & dependency byproduct enforcement (code mode)
//   - dockernel optimistic-locked, protected-section, readback & doc-craft commit (doc mode)
//   - deterministic OutboundRedactionGate with field-level rewrite feedback & 8192 token budget
type Worker struct {
	cfg        *config.Config
	docs       *dockernel.Kernel
	repo       *repokernel.Kernel
	llm        llm.Client
	executor   SessionExecutor
	defaultEx  *defaultSessionExecutor
	customExec bool
	// MinDocCards sets the minimum required self-contained visual cards for doc mode.
	MinDocCards int
	// StrictLegacySlash enables dual-check compatibility with legacy non-CJK-aware slash rules.
	StrictLegacySlash bool
}

// NewWorker constructs a production Sidecar L2 Worker.
func NewWorker(cfg *config.Config, docs *dockernel.Kernel, repo *repokernel.Kernel, llmClient llm.Client, exec SessionExecutor) *Worker {
	w := &Worker{
		cfg:        cfg,
		docs:       docs,
		repo:       repo,
		llm:        llmClient,
		executor:   exec,
		customExec: exec != nil,
	}
	if exec == nil {
		w.defaultEx = &defaultSessionExecutor{cfg: cfg, repo: repo, llm: llmClient}
		w.executor = w.defaultEx
	}
	return w
}

func isAgentPool(client llm.Client, pool string) bool {
	if client == nil {
		return false
	}
	ap, ok := client.(llm.AgentPools)
	return ok && ap.AgentPool(pool)
}

// Run executes one L2 worker request end-to-end and enforces the deterministic
// OutboundRedactionGate with up to MaxRedactionRetries field-level rewrite rounds.
func (w *Worker) Run(ctx context.Context, req mcp.SidecarWorkerRequest) (mcp.SidecarWorkerResult, error) {
	var (
		docSnap           *dockernel.WorkspaceSnapshot
		docParagraphs     []string
		sourceFiles       []string
		deterministicMeta map[string]any
		out               SessionOutput
		err               error
	)

	switch req.Mode {
	case "research":
		if w.repo != nil && strings.TrimSpace(req.TargetPath) != "" {
			if _, valErr := w.repo.ValidateGitRepo(ctx, req.TargetPath); valErr != nil {
				return mcp.SidecarWorkerResult{}, valErr
			}
		}
		sourceFiles = collectRepoSourceFiles(req.TargetPath, 60)
		out, err = w.executor.Execute(ctx, req, nil)
		if err != nil {
			return mcp.SidecarWorkerResult{}, err
		}
		deterministicMeta = map[string]any{
			"read_only_sandbox": true,
			"asset_ref":         req.AssetRef,
		}
		if out.Executor != "" {
			deterministicMeta["executor"] = out.Executor
		}
		if out.Agent != nil {
			deterministicMeta["agent_turns"] = out.Agent.Turns
			deterministicMeta["model_requests"] = out.Agent.ModelRequests
		}
	case "doc":
		if w.docs == nil {
			return mcp.SidecarWorkerResult{}, errors.New("DOC_KERNEL_UNCONFIGURED")
		}
		snap, expErr := w.docs.ExportWorkspace(ctx, req.DocID)
		if expErr != nil {
			return mcp.SidecarWorkerResult{}, expErr
		}
		docSnap = &snap
		for _, sec := range snap.Sections {
			docParagraphs = append(docParagraphs, strings.Split(sec.Content, "\n")...)
		}
		out, err = w.executor.Execute(ctx, req, docSnap)
		if err != nil {
			return mcp.SidecarWorkerResult{}, err
		}
		commitRes, commitErr := w.docs.CommitWorkspaceUpdates(ctx, req.DocID, *docSnap, out.DocUpdates, w.MinDocCards)
		if commitErr != nil {
			return mcp.SidecarWorkerResult{}, commitErr
		}
		deterministicMeta = map[string]any{
			"doc_gate": map[string]any{
				"passed":           commitRes.Passed,
				"revision":         commitRes.Revision,
				"changed_sections": commitRes.ChangedSections,
				"protected_intact": commitRes.ProtectedIntact,
				"readback_ok":      commitRes.ReadbackOK,
				"craft_passed":     commitRes.CraftPassed,
				"card_count":       commitRes.CardCount,
				"sections":         commitRes.Sections,
			},
		}
	case "code":
		if w.repo == nil {
			return mcp.SidecarWorkerResult{}, errors.New("REPO_KERNEL_UNCONFIGURED")
		}
		// Pre-validate git repository root BEFORE spending any inner-LLM tokens.
		if _, valErr := w.repo.ValidateGitRepo(ctx, req.TargetPath); valErr != nil {
			return mcp.SidecarWorkerResult{}, valErr
		}
		sourceFiles = collectRepoSourceFiles(req.TargetPath, 60)

		if !w.customExec && w.defaultEx != nil && isAgentPool(w.llm, req.Pool) {
			baseSnap, workCopy, cleanup, copyErr := w.repo.MaterializeIsolatedCopy(ctx, req.TargetPath)
			if copyErr != nil {
				return mcp.SidecarWorkerResult{}, copyErr
			}
			defer cleanup()

			out, err = w.defaultEx.executeCodeInCopy(ctx, req, workCopy)
			if err != nil {
				return mcp.SidecarWorkerResult{}, err
			}
			publish := w.cfg.Sidecar.ShouldPublishCode()
			harvestRes, harvestErr := w.repo.HarvestCopyResult(
				ctx,
				baseSnap,
				workCopy,
				req.AllowedPaths,
				w.cfg.Sidecar.DependencyByproductDirs,
				publish,
			)
			if harvestErr != nil {
				return mcp.SidecarWorkerResult{}, harvestErr
			}
			deterministicMeta = map[string]any{
				"modified_files":  harvestRes.ModifiedFiles,
				"reverted_count":  harvestRes.RevertedCount,
				"stripped_count":  harvestRes.StrippedCount,
				"harvest_applied": true,
				"isolated_copy":   true,
				"published":       publish,
				"executor":        "worktree_agent",
			}
			if out.Agent != nil {
				deterministicMeta["agent_turns"] = out.Agent.Turns
				deterministicMeta["model_requests"] = out.Agent.ModelRequests
			}
		} else {
			out, err = w.executor.Execute(ctx, req, nil)
			if err != nil {
				return mcp.SidecarWorkerResult{}, err
			}
			harvestRes, harvestErr := w.repo.HarvestWorktreeInPlace(
				ctx,
				req.TargetPath,
				"",
				req.AllowedPaths,
				w.cfg.Sidecar.DependencyByproductDirs,
			)
			if harvestErr != nil {
				return mcp.SidecarWorkerResult{}, harvestErr
			}
			deterministicMeta = map[string]any{
				"modified_files":  harvestRes.ModifiedFiles,
				"reverted_count":  harvestRes.RevertedCount,
				"stripped_count":  harvestRes.StrippedCount,
				"harvest_applied": true,
				"isolated_copy":   false,
				"published":       true,
			}
			if out.Executor != "" {
				deterministicMeta["executor"] = out.Executor
			}
		}
	default:
		return mcp.SidecarWorkerResult{}, errors.New("UNSUPPORTED_MODE")
	}

	candidate := normalizeCandidate(out.Payload, req, deterministicMeta)
	gate := w.buildGate(sourceFiles, docParagraphs, req)

	maxRetries := w.cfg.Sidecar.MaxRedactionRetries
	if maxRetries <= 0 {
		maxRetries = redaction.DefaultMaxRetries
	}
	rewriteMaxTokens := w.cfg.Sidecar.RewriteMaxTokens
	if rewriteMaxTokens <= 0 {
		rewriteMaxTokens = redaction.DefaultRewriteMaxToken
	}

	var rewriteFn redaction.RewriteFunc
	if w.llm != nil {
		rewriteFn = func(rw redaction.RewriteRequest) (map[string]any, error) {
			return w.rewriteBlockedPayload(ctx, req.Pool, rw)
		}
	}

	outcome := gate.EnforceWithRewrite(
		candidate,
		maxRetries,
		rewriteMaxTokens,
		rewriteFn,
		func(rewritten map[string]any) {
			rewritten["mode"] = req.Mode
			rewritten["asset_ref"] = req.AssetRef
			if deterministicMeta != nil {
				rewritten["verification"] = deterministicMeta
			}
		},
	)
	if !outcome.Passed {
		return mcp.SidecarWorkerResult{}, errors.New(redaction.CodeBlocked)
	}
	outcome.Payload["redaction_gate"] = map[string]any{
		"passed":   true,
		"attempts": outcome.Attempts,
		"rewrites": outcome.Rewrites,
	}
	return mcp.SidecarWorkerResult{Payload: outcome.Payload}, nil
}

func (w *Worker) buildGate(sourceFiles, docParagraphs []string, req mcp.SidecarWorkerRequest) *redaction.Gate {
	hosts := append(slices.Clone(w.cfg.Domains.ControlledHosts), w.cfg.Domains.DocumentHosts...)
	forbiddenIDs := slices.Clone(w.cfg.Domains.Secrets())
	if req.TargetPath != "" {
		forbiddenIDs = append(forbiddenIDs, req.TargetPath)
	}
	if req.DocID != "" {
		forbiddenIDs = append(forbiddenIDs, req.DocID)
	}
	return redaction.New(redaction.Config{
		SourceFiles:             sourceFiles,
		DocParagraphs:           docParagraphs,
		ForbiddenHosts:          hosts,
		ForbiddenRawIdentifiers: forbiddenIDs,
		StrictLegacySlash:       w.StrictLegacySlash,
	})
}

func (w *Worker) rewriteBlockedPayload(ctx context.Context, pool string, rw redaction.RewriteRequest) (map[string]any, error) {
	system := "You are an L2 Redaction Compliance Rewriter. Your previous structured JSON report " +
		"triggered deterministic OutboundRedactionGate violations and was BLOCKED before reaching L1. " +
		"Fix EVERY listed violation at the exact JSON field_path while preserving all accurate " +
		"architectural conclusions, repo-relative paths, symbol names, line numbers, quantitative metrics, " +
		"and deterministic verification results. " +
		"Output ONLY ONE valid JSON object (no markdown fences). " +
		"ZERO fenced code blocks, ZERO diff hunks, ZERO verbatim code/doc excerpts, ZERO host/sandbox absolute paths, " +
		"ZERO URLs, ZERO internal hostnames, ZERO IPv4, ZERO emails, ZERO credentials, ZERO long raw hex IDs."
	if rw.Round > 1 {
		system += " RETRY ESCALATION: Your previous rewrite attempt STILL triggered the listed violation(s). " +
			"For every listed field_path, aggressively simplify and paraphrase the field value into short, plain, " +
			"abstract prose with NO code syntax, NO slashes/hostnames, and NO literal source phrasing, while leaving all non-violating fields untouched."
	}

	userBytes, err := json.Marshal(map[string]any{
		"rewrite_round":       rw.Round,
		"max_tokens":          rw.MaxTokens,
		"violations_to_fix":   rw.Feedback,
		"previous_draft_json": rw.Draft,
	})
	if err != nil {
		return nil, err
	}
	resp, err := w.llm.Complete(ctx, llm.CompletionRequest{
		Pool:         pool,
		SystemPrompt: system,
		UserPrompt:   string(userBytes),
		MaxTokens:    rw.MaxTokens,
		TraceTag:     fmt.Sprintf("sidecar-redaction-rewrite-%d", rw.Round),
	})
	if err != nil {
		return nil, err
	}
	return extractJSONObject(resp.Content)
}

func normalizeCandidate(raw map[string]any, req mcp.SidecarWorkerRequest, deterministicMeta map[string]any) map[string]any {
	out := map[string]any{
		"status":          "OK",
		"mode":            req.Mode,
		"asset_ref":       req.AssetRef,
		"summary":         "",
		"findings":        []any{},
		"recommendations": []any{},
		"gaps":            []any{},
	}
	for k, v := range raw {
		out[k] = v
	}
	out["mode"] = req.Mode
	out["asset_ref"] = req.AssetRef
	if deterministicMeta != nil {
		out["verification"] = deterministicMeta
	}
	return out
}

func collectRepoSourceFiles(root string, limit int) []string {
	if root == "" {
		return nil
	}
	var out []string
	exts := map[string]bool{
		".go": true, ".rs": true, ".py": true, ".mjs": true, ".js": true,
		".ts": true, ".tsx": true, ".md": true, ".sh": true, ".tla": true,
	}
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == "vendor" || name == "target" {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil
		}
		if exts[strings.ToLower(filepath.Ext(d.Name()))] {
			out = append(out, p)
			if len(out) >= limit {
				return filepath.SkipAll
			}
		}
		return nil
	})
	return out
}

func extractJSONObject(raw string) (map[string]any, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("empty json response")
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err == nil && obj != nil {
		return obj, nil
	}
	start := strings.Index(trimmed, "{")
	end := strings.LastIndex(trimmed, "}")
	if start >= 0 && end > start {
		if err := json.Unmarshal([]byte(trimmed[start:end+1]), &obj); err == nil && obj != nil {
			return obj, nil
		}
	}
	return nil, errors.New("failed to parse json object")
}

// defaultSessionExecutor dispatches L2 sessions:
//   - research on worktree_agent pool -> read-only bwrap sandbox (--ro-bind /work)
//   - code on worktree_agent pool     -> isolated copy bwrap sandbox (--bind copy /work)
//   - doc mode or plain http pool     -> single-turn HTTP completion
type defaultSessionExecutor struct {
	cfg  *config.Config
	repo *repokernel.Kernel
	llm  llm.Client
}

func (e *defaultSessionExecutor) Execute(ctx context.Context, req mcp.SidecarWorkerRequest, docSnap *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
	if e.llm == nil {
		return SessionOutput{}, errors.New("INNER_LLM_UNCONFIGURED")
	}
	if req.Mode == "research" && e.repo != nil && isAgentPool(e.llm, req.Pool) {
		return e.executeResearchAgent(ctx, req)
	}
	return e.executeHTTP(ctx, req, docSnap)
}

func (e *defaultSessionExecutor) executeResearchAgent(ctx context.Context, req mcp.SidecarWorkerRequest) (SessionOutput, error) {
	promptMap := map[string]any{
		"mode":            "research",
		"asset_ref":       req.AssetRef,
		"task_brief":      req.TaskBrief,
		"focus_questions": req.FocusQuestions,
	}
	body, err := json.Marshal(promptMap)
	if err != nil {
		return SessionOutput{}, err
	}
	system := "You are an isolated read-only L2 research worker operating inside a bwrap sandbox mounted read-only at the current working directory. " +
		"Use Read, Glob, Grep, and LS to inspect actual repository files and verify every claim before answering. " +
		"Your final response MUST be ONLY one valid JSON object (no markdown fences) with fields: " +
		"status (OK or PARTIAL), summary, findings (array of {path, lines, symbol, claim, verified}), recommendations, gaps. " +
		"CRITICAL REDACTION RULES: every path MUST be repo-relative without any leading slash or /work/ prefix; " +
		"ZERO fenced code blocks, ZERO verbatim source code statements, ZERO raw diffs, ZERO absolute paths, ZERO URLs, ZERO hostnames, ZERO IPv4, ZERO emails, ZERO credentials."
	resp, err := e.llm.Complete(ctx, llm.CompletionRequest{
		Pool:         req.Pool,
		SystemPrompt: system,
		UserPrompt:   string(body),
		MaxTokens:    redaction.DefaultRewriteMaxToken,
		TraceTag:     fmt.Sprintf("sidecar-research-%s", req.AssetRef),
		Agent: &llm.AgentSpec{
			Launch:   e.repo.ReadOnlyAgentLauncher(req.TargetPath, ""),
			ReadOnly: true,
		},
	})
	if err != nil {
		return SessionOutput{}, err
	}
	parsed, err := extractJSONObject(resp.Content)
	if err != nil {
		return SessionOutput{}, err
	}
	return SessionOutput{Payload: parsed, Executor: "worktree_agent", Agent: resp.Agent}, nil
}

func (e *defaultSessionExecutor) executeCodeInCopy(ctx context.Context, req mcp.SidecarWorkerRequest, workCopy string) (SessionOutput, error) {
	if e.llm == nil {
		return SessionOutput{}, errors.New("INNER_LLM_UNCONFIGURED")
	}
	promptMap := map[string]any{
		"mode":            "code",
		"asset_ref":       req.AssetRef,
		"task_brief":      req.TaskBrief,
		"focus_questions": req.FocusQuestions,
	}
	if len(req.AllowedPaths) > 0 {
		promptMap["allowed_paths"] = req.AllowedPaths
	}
	body, err := json.Marshal(promptMap)
	if err != nil {
		return SessionOutput{}, err
	}
	system := "You are an isolated L2 code worker operating inside a bwrap sandbox on an isolated working copy mounted at the current working directory. " +
		"Implement the requested changes strictly within allowed_paths (if specified) and run the relevant local unit tests via Bash to verify your changes. " +
		"Your final response MUST be ONLY one valid JSON object (no markdown fences) with fields: " +
		"status (OK or FAILED), summary, findings (array of {path, lines, symbol, claim, verified}), test_results (summary of executed tests), recommendations, gaps. " +
		"CRITICAL REDACTION RULES: every path MUST be repo-relative without any leading slash or /work/ prefix; " +
		"ZERO fenced code blocks, ZERO verbatim source code excerpts, ZERO raw diffs, ZERO absolute paths, ZERO URLs, ZERO hostnames, ZERO IPv4, ZERO emails, ZERO credentials."
	resp, err := e.llm.Complete(ctx, llm.CompletionRequest{
		Pool:         req.Pool,
		SystemPrompt: system,
		UserPrompt:   string(body),
		MaxTokens:    redaction.DefaultRewriteMaxToken,
		TraceTag:     fmt.Sprintf("sidecar-code-%s", req.AssetRef),
		Agent: &llm.AgentSpec{
			Launch:   e.repo.AgentLauncher(workCopy, ""),
			ReadOnly: false,
		},
	})
	if err != nil {
		return SessionOutput{}, err
	}
	parsed, err := extractJSONObject(resp.Content)
	if err != nil {
		return SessionOutput{}, err
	}
	return SessionOutput{Payload: parsed, Executor: "worktree_agent", Agent: resp.Agent}, nil
}

func (e *defaultSessionExecutor) executeHTTP(ctx context.Context, req mcp.SidecarWorkerRequest, docSnap *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
	promptMap := map[string]any{
		"mode":            req.Mode,
		"asset_ref":       req.AssetRef,
		"task_brief":      req.TaskBrief,
		"focus_questions": req.FocusQuestions,
	}
	if docSnap != nil {
		promptMap["document"] = docSnap
	}
	body, err := json.Marshal(promptMap)
	if err != nil {
		return SessionOutput{}, err
	}
	system := "You are an isolated L2 worker. Return ONLY one valid JSON object with fields: " +
		"status, summary, findings (path, lines, symbol, claim, verified), recommendations, gaps. " +
		"For doc mode also include doc_updates mapping editable section_id to full replacement Markdown. " +
		"Never include fenced code blocks, raw diffs, host absolute paths, URLs, hostnames, emails, or credentials."
	resp, err := e.llm.Complete(ctx, llm.CompletionRequest{
		Pool:         req.Pool,
		SystemPrompt: system,
		UserPrompt:   string(body),
		MaxTokens:    redaction.DefaultRewriteMaxToken,
		TraceTag:     fmt.Sprintf("sidecar-%s-%s", req.Mode, req.AssetRef),
	})
	if err != nil {
		return SessionOutput{}, err
	}
	parsed, err := extractJSONObject(resp.Content)
	if err != nil {
		return SessionOutput{}, err
	}
	var docUpdates map[string]string
	if rawUp, ok := parsed["doc_updates"].(map[string]any); ok {
		docUpdates = make(map[string]string, len(rawUp))
		for k, v := range rawUp {
			if s, ok := v.(string); ok {
				docUpdates[k] = s
			}
		}
		delete(parsed, "doc_updates")
	}
	return SessionOutput{Payload: parsed, DocUpdates: docUpdates, Executor: "http"}, nil
}
