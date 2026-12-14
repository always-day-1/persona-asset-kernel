package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

const (
	defaultResearchMaxTurns = 30
	defaultDocMaxTurns      = 18
	defaultCodeMaxTurns     = 36
	maxSynthesisNoteRunes   = 28000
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
	Payload     map[string]any
	DocUpdates  map[string]string
	Executor    string
	Agent       *llm.AgentRun
	Synthesized bool
	TimedOut    bool
}

// Worker implements mcp.SidecarWorker by combining:
//   - repokernel worktree_agent bwrap sandboxes (read-only research / isolated-copy code / doc workspace)
//   - repokernel harvestAgent scope & dependency byproduct enforcement (code mode)
//   - dockernel optimistic-locked, protected-section, readback & doc-craft commit (doc mode)
//   - trajectory synthesis recovery on error_max_turns / deadline termination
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
	// AuditLog receives one sanitized JSON line per pool fallback (default stderr).
	AuditLog io.Writer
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
		AuditLog:   os.Stderr,
	}
	if cfg != nil {
		w.StrictLegacySlash = cfg.Sidecar.StrictLegacySlash
		w.MinDocCards = cfg.Sidecar.MinDocCards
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

func isPolicyDenied(err error) bool {
	return err != nil && strings.Contains(err.Error(), "POLICY_DENIED")
}

// Run executes one L2 worker request end-to-end. When the run fails closed with
// OUTBOUND_REDACTION_BLOCKED and sidecar.mode_fallback_pools names a different
// pool for the mode, the whole request is re-executed once on that pool, through
// the same OutboundRedactionGate. The retry is part of the same L1 worker call.
func (w *Worker) Run(ctx context.Context, req mcp.SidecarWorkerRequest) (mcp.SidecarWorkerResult, error) {
	res, err := w.runOnce(ctx, req)
	fallback := ""
	if w.cfg != nil {
		fallback = w.cfg.Sidecar.ModeFallbackPools[req.Mode]
	}
	if err == nil || err.Error() != redaction.CodeBlocked || fallback == "" || fallback == req.Pool {
		if err == nil {
			annotatePool(res.Payload, req.Pool, "")
		}
		return res, err
	}
	retry := req
	retry.Pool = fallback
	res, err = w.runOnce(ctx, retry)
	w.auditFallback(req, fallback, err)
	if err != nil {
		return mcp.SidecarWorkerResult{}, err
	}
	annotatePool(res.Payload, fallback, req.Pool)
	return res, nil
}

// annotatePool records the executing pool, and the pool it fell back from, in
// both the top-level pool_routing object and the verification metadata.
func annotatePool(payload map[string]any, pool, fallbackFrom string) {
	if payload == nil || pool == "" {
		return
	}
	routing := map[string]any{"pool": pool}
	if fallbackFrom != "" {
		routing["fallback_from_pool"] = fallbackFrom
		routing["fallback_reason"] = redaction.CodeBlocked
	}
	payload["pool_routing"] = routing
	if ver, ok := payload["verification"].(map[string]any); ok {
		ver["pool"] = pool
		if fallbackFrom != "" {
			ver["fallback_from_pool"] = fallbackFrom
		}
	}
}

func (w *Worker) auditFallback(req mcp.SidecarWorkerRequest, to string, err error) {
	if w.AuditLog == nil {
		return
	}
	entry := map[string]any{
		"event":     "sidecar_pool_fallback",
		"mode":      req.Mode,
		"asset_ref": req.AssetRef,
		"from_pool": req.Pool,
		"to_pool":   to,
		"reason":    redaction.CodeBlocked,
		"outcome":   "ok",
	}
	if err != nil {
		code, _, _ := strings.Cut(err.Error(), ":")
		if code == "" || strings.Trim(code, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") != "" {
			code = "WORKER_ERROR"
		}
		entry["outcome"] = "error"
		entry["error_code"] = code
	}
	line, _ := json.Marshal(entry)
	_, _ = fmt.Fprintf(w.AuditLog, "persona-asset-kernel audit: %s\n", line)
}

func (w *Worker) runOnce(ctx context.Context, req mcp.SidecarWorkerRequest) (mcp.SidecarWorkerResult, error) {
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
		if out.Synthesized {
			deterministicMeta["synthesized"] = true
		}
		if out.TimedOut {
			deterministicMeta["timed_out"] = true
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
		if !w.customExec && w.defaultEx != nil && isAgentPool(w.llm, req.Pool) && w.repo != nil {
			out, deterministicMeta, err = w.runDocAgentSession(ctx, req, docSnap)
			if err != nil {
				return mcp.SidecarWorkerResult{}, err
			}
		} else {
			out, err = w.executor.Execute(ctx, req, docSnap)
			if err != nil {
				return mcp.SidecarWorkerResult{}, err
			}
			commitRes, commitErr := w.docs.CommitWorkspaceUpdates(ctx, req.DocID, *docSnap, out.DocUpdates, w.MinDocCards)
			if commitErr != nil {
				return mcp.SidecarWorkerResult{}, commitErr
			}
			deterministicMeta = buildDocGateMeta(commitRes, out)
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

			resp, parsedPayload, runErr := w.defaultEx.runCodeAgentInCopy(ctx, req, workCopy)
			if isPolicyDenied(runErr) {
				return mcp.SidecarWorkerResult{}, runErr
			}

			// Always harvest the isolated working copy BEFORE cleanup() runs, even
			// when the agent hit error_max_turns or agent_timeout_seconds.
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

			timedOut := errors.Is(runErr, context.DeadlineExceeded)
			synthesized := false
			if parsedPayload == nil {
				hasWork := len(harvestRes.ModifiedFiles) > 0 || len(resp.AgentNotes) > 0 || len(resp.AgentToolNotes) > 0 || strings.TrimSpace(resp.Content) != ""
				if !hasWork && runErr != nil {
					return mcp.SidecarWorkerResult{}, runErr
				}
				synthCtx := map[string]any{
					"modified_files": harvestRes.ModifiedFiles,
					"reverted_count": harvestRes.RevertedCount,
					"stripped_count": harvestRes.StrippedCount,
					"published":      publish,
					"timed_out":      timedOut,
				}
				addCodeReceipt(synthCtx, harvestRes, resp.AgentTestRuns)
				if synth, ok := w.defaultEx.synthesizeFromTrajectory(ctx, req, resp, synthCtx); ok {
					parsedPayload = synth
					synthesized = true
				} else if len(harvestRes.ModifiedFiles) > 0 {
					parsedPayload = map[string]any{
						"status":  "PARTIAL",
						"summary": fmt.Sprintf("Harvested %d in-scope modified file(s) before session termination.", len(harvestRes.ModifiedFiles)),
						"changes": map[string]any{
							"modified_files": harvestRes.ModifiedFiles,
						},
						"gaps": []string{"Worker reached turn or timeout limit before emitting final summary; verify harvested changes and tests."},
					}
					synthesized = true
				} else if runErr != nil {
					return mcp.SidecarWorkerResult{}, runErr
				} else {
					return mcp.SidecarWorkerResult{}, errors.New("empty json response")
				}
			}

			out = SessionOutput{
				Payload:     parsedPayload,
				Executor:    "worktree_agent",
				Agent:       resp.Agent,
				Synthesized: synthesized,
				TimedOut:    timedOut,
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
			addCodeReceipt(deterministicMeta, harvestRes, resp.AgentTestRuns)
			if out.Agent != nil {
				deterministicMeta["agent_turns"] = out.Agent.Turns
				deterministicMeta["model_requests"] = out.Agent.ModelRequests
			}
			if synthesized {
				deterministicMeta["synthesized"] = true
			}
			if timedOut {
				deterministicMeta["timed_out"] = true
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
			addCodeReceipt(deterministicMeta, harvestRes, nil)
			if out.Executor != "" {
				deterministicMeta["executor"] = out.Executor
			}
		}
	default:
		return mcp.SidecarWorkerResult{}, errors.New("UNSUPPORTED_MODE")
	}

	gate := w.buildGate(sourceFiles, docParagraphs, req)
	deterministicMeta = sanitizeReceipt(gate, deterministicMeta)
	candidate := normalizeCandidate(out.Payload, req, deterministicMeta)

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

// addCodeReceipt attaches the machine-readable evidence of a code session to
// meta: the content-free diff_stat, the scratch and binary artifacts stripped
// from the delta, and the receipt of the last test or build command.
func addCodeReceipt(meta map[string]any, harvest repokernel.HarvestScopeResult, runs []llm.TestRunSummary) {
	if harvest.DiffStat != nil {
		meta["diff_stat"] = harvest.DiffStat
	}
	if len(harvest.StrippedArtifacts) > 0 {
		meta["stripped_artifacts"] = harvest.StrippedArtifacts
	}
	if len(runs) > 0 {
		meta["test_run_summary"] = runs[len(runs)-1]
		meta["test_runs_observed"] = len(runs)
	}
}

// sanitizeReceipt replaces receipt strings the outbound gate refuses, such as
// a file name holding a long raw identifier. Rewrites cannot change
// deterministic receipts, so a refused leaf would otherwise always fail closed.
func sanitizeReceipt(gate *redaction.Gate, meta map[string]any) map[string]any {
	if gate == nil || meta == nil {
		return meta
	}
	verdict := gate.InspectJSON(map[string]any{"verification": meta})
	refused := map[string]bool{}
	for _, v := range verdict.Violations {
		if strings.HasPrefix(v.FieldPath, "verification.") {
			refused[strings.TrimPrefix(v.FieldPath, "verification.")] = true
		}
	}
	if len(refused) == 0 {
		return meta
	}
	raw, err := json.Marshal(meta)
	if err != nil {
		return meta
	}
	var generic map[string]any
	if json.Unmarshal(raw, &generic) != nil {
		return meta
	}
	var walk func(value any, path string) any
	walk = func(value any, path string) any {
		switch typed := value.(type) {
		case string:
			if refused[path] {
				return "redacted"
			}
		case map[string]any:
			for key, child := range typed {
				childPath := key
				if path != "" {
					childPath = path + "." + key
				}
				typed[key] = walk(child, childPath)
			}
		case []any:
			for i, child := range typed {
				typed[i] = walk(child, fmt.Sprintf("%s[%d]", path, i))
			}
		}
		return value
	}
	walk(generic, "")
	return generic
}

func buildDocGateMeta(commitRes dockernel.WorkspaceCommitResult, out SessionOutput) map[string]any {
	meta := map[string]any{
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
	if out.Executor != "" {
		meta["executor"] = out.Executor
	}
	if out.Agent != nil {
		meta["agent_turns"] = out.Agent.Turns
		meta["model_requests"] = out.Agent.ModelRequests
	}
	if out.Synthesized {
		meta["synthesized"] = true
	}
	if out.TimedOut {
		meta["timed_out"] = true
	}
	return meta
}

func (w *Worker) runDocAgentSession(ctx context.Context, req mcp.SidecarWorkerRequest, docSnap *dockernel.WorkspaceSnapshot) (SessionOutput, map[string]any, error) {
	docWorkDir, err := os.MkdirTemp("", "asset-kernel-docwork-")
	if err != nil {
		return SessionOutput{}, nil, err
	}
	defer os.RemoveAll(docWorkDir)

	secDir := filepath.Join(docWorkDir, "sections")
	if err := os.Mkdir(secDir, 0o700); err != nil {
		return SessionOutput{}, nil, err
	}

	var roMounts []llm.AgentMount
	metaSections := make([]dockernel.DocWorkspaceMetaSection, 0, len(docSnap.Sections))
	editableFiles := make([]string, 0, len(docSnap.Sections))
	secSummary := make([]map[string]any, 0, len(docSnap.Sections))

	for _, sec := range docSnap.Sections {
		sp := filepath.Join(secDir, sec.SectionID+".md")
		if err := os.WriteFile(sp, []byte(sec.Content), 0o600); err != nil {
			return SessionOutput{}, nil, err
		}
		if sec.Protected {
			roMounts = append(roMounts, llm.AgentMount{
				Source:   sp,
				Target:   "/work/sections/" + sec.SectionID + ".md",
				Writable: false,
			})
		} else {
			editableFiles = append(editableFiles, "sections/"+sec.SectionID+".md")
		}
		metaSections = append(metaSections, dockernel.DocWorkspaceMetaSection{
			SectionID:     sec.SectionID,
			Heading:       sec.Heading,
			Level:         sec.Level,
			Protected:     sec.Protected,
			InitialSHA256: sec.SHA256,
		})
		secSummary = append(secSummary, map[string]any{
			"section_id": sec.SectionID,
			"heading":    sec.Heading,
			"protected":  sec.Protected,
		})
	}

	minCards := w.MinDocCards
	if minCards <= 0 {
		minCards = 2
	}
	metaObj := dockernel.DocWorkspaceMeta{
		Title:        docSnap.Title,
		Revision:     docSnap.Revision,
		MinimumCards: minCards,
		Sections:     metaSections,
	}
	metaBytes, err := json.MarshalIndent(metaObj, "", "  ")
	if err != nil {
		return SessionOutput{}, nil, err
	}
	metaPath := filepath.Join(docWorkDir, "_doc_meta.json")
	if err := os.WriteFile(metaPath, metaBytes, 0o600); err != nil {
		return SessionOutput{}, nil, err
	}
	roMounts = append(roMounts, llm.AgentMount{
		Source:   metaPath,
		Target:   "/work/_doc_meta.json",
		Writable: false,
	})

	var fixtureNames []string
	if w.cfg != nil && len(w.cfg.Sidecar.DocReferenceFiles[req.AssetRef]) > 0 {
		fixDir := filepath.Join(docWorkDir, "fixtures")
		if err := os.Mkdir(fixDir, 0o700); err != nil {
			return SessionOutput{}, nil, err
		}
		for _, refFile := range w.cfg.Sidecar.DocReferenceFiles[req.AssetRef] {
			info, statErr := os.Lstat(refFile)
			if statErr != nil || !info.Mode().IsRegular() {
				continue
			}
			base := filepath.Base(refFile)
			dst := filepath.Join(fixDir, base)
			if copyErr := copyRegularFile(refFile, dst); copyErr != nil {
				return SessionOutput{}, nil, copyErr
			}
			fixtureNames = append(fixtureNames, base)
		}
		if len(fixtureNames) > 0 {
			roMounts = append(roMounts, llm.AgentMount{
				Source:   fixDir,
				Target:   "/work/fixtures",
				Writable: false,
			})
		}
	}

	resp, parsedPayload, runErr := w.defaultEx.runDocAgentInWorkspace(
		ctx, req, docWorkDir, secSummary, editableFiles, fixtureNames, minCards, roMounts,
	)
	if isPolicyDenied(runErr) {
		return SessionOutput{}, nil, runErr
	}

	// Harvest edited non-protected section files BEFORE temp workspace cleanup.
	docUpdates := make(map[string]string)
	for _, sec := range docSnap.Sections {
		if sec.Protected {
			continue
		}
		sp := filepath.Join(secDir, sec.SectionID+".md")
		info, statErr := os.Lstat(sp)
		if statErr != nil || !info.Mode().IsRegular() {
			continue
		}
		raw, readErr := os.ReadFile(sp)
		if readErr != nil {
			continue
		}
		newContent := string(raw)
		if newContent != sec.Content {
			docUpdates[sec.SectionID] = newContent
		}
	}

	commitRes, commitErr := w.docs.CommitWorkspaceUpdates(ctx, req.DocID, *docSnap, docUpdates, w.MinDocCards)
	if commitErr != nil {
		return SessionOutput{}, nil, commitErr
	}

	timedOut := errors.Is(runErr, context.DeadlineExceeded)
	synthesized := false
	if parsedPayload == nil {
		hasWork := len(commitRes.ChangedSections) > 0 || len(resp.AgentNotes) > 0 || len(resp.AgentToolNotes) > 0 || strings.TrimSpace(resp.Content) != ""
		if !hasWork && runErr != nil {
			return SessionOutput{}, nil, runErr
		}
		synthCtx := map[string]any{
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
			"timed_out": timedOut,
		}
		if synth, ok := w.defaultEx.synthesizeFromTrajectory(ctx, req, resp, synthCtx); ok {
			parsedPayload = synth
			synthesized = true
		} else if len(commitRes.ChangedSections) > 0 {
			parsedPayload = map[string]any{
				"status":  "PARTIAL",
				"summary": fmt.Sprintf("Committed %d updated document section(s) before session termination.", len(commitRes.ChangedSections)),
				"gaps":    []string{"Worker reached turn or timeout limit before emitting final summary; verify committed sections via doc_gate."},
			}
			synthesized = true
		} else if runErr != nil {
			return SessionOutput{}, nil, runErr
		} else {
			return SessionOutput{}, nil, errors.New("empty json response")
		}
	}

	out := SessionOutput{
		Payload:     parsedPayload,
		DocUpdates:  docUpdates,
		Executor:    "worktree_agent",
		Agent:       resp.Agent,
		Synthesized: synthesized,
		TimedOut:    timedOut,
	}
	return out, buildDocGateMeta(commitRes, out), nil
}

func copyRegularFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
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
		"ZERO URLs, ZERO internal hostnames, ZERO IPv4, ZERO emails, ZERO credentials, ZERO long raw hex IDs. " +
		"For PLAN_A_ABS_PATH_DENIED on slash-joined words (such as mixed CJK/ASCII terms like wordA/wordB/wordC) or leading-slash route prefixes (such as '/@fs/' or '/api/'), " +
		"replace '/' between words with '、' or spaces and write route names without leading or trailing slashes (e.g. '@fs route', 'api route'), keeping '/' ONLY inside clean repo-relative file paths."
	system += " TARGETED RULE BRIEF: rule_category_brief groups the violations by rule category with the exact field paths and a remediation for that category. " +
		"Apply each category's remediation to exactly its listed fields, remove every reported occurrence (occurrences counts the matches inside a field, so fix all of them, not only the first), " +
		"and leave unlisted fields unchanged. Never reintroduce removed content elsewhere."
	if rw.Round > 1 {
		system += " RETRY ESCALATION: Your previous rewrite attempt STILL triggered the listed violation(s). " +
			"For every listed field_path, aggressively shorten and replace the field value with a single concise plain-language sentence " +
			"containing ZERO code syntax, ZERO leading slashes, ZERO slash-joined terms, ZERO hostnames, and ZERO literal source phrasing, while leaving all non-violating fields untouched."
	}

	userBytes, err := json.Marshal(map[string]any{
		"rewrite_round":       rw.Round,
		"max_tokens":          rw.MaxTokens,
		"rule_category_brief": redaction.BriefByCategory(rw.Feedback),
		"violations_to_fix":   rw.Feedback,
		"previous_draft_json": rw.Draft,
	})
	if err != nil {
		return nil, err
	}
	resp, err := w.llm.Complete(ctx, llm.CompletionRequest{
		Pool:           pool,
		SystemPrompt:   system,
		UserPrompt:     string(userBytes),
		MaxTokens:      rw.MaxTokens,
		TraceTag:       fmt.Sprintf("sidecar-redaction-rewrite-%d", rw.Round),
		FormatFeedback: jsonFormatFeedback,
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

func jsonFormatFeedback(raw string) string {
	if _, err := extractJSONObject(raw); err != nil {
		return "response must be a single valid JSON object without markdown fences"
	}
	return ""
}

func joinAgentNotes(notes []string, extra string, maxRunes int) string {
	parts := make([]string, 0, len(notes)+1)
	for _, n := range notes {
		if trimmed := strings.TrimSpace(n); trimmed != "" {
			parts = append(parts, trimmed)
		}
	}
	if trimmed := strings.TrimSpace(extra); trimmed != "" {
		if len(parts) == 0 || parts[len(parts)-1] != trimmed {
			parts = append(parts, trimmed)
		}
	}
	joined := strings.Join(parts, "\n\n")
	if maxRunes <= 0 {
		return joined
	}
	runes := []rune(joined)
	if len(runes) > maxRunes {
		return string(runes[len(runes)-maxRunes:])
	}
	return joined
}

// defaultSessionExecutor dispatches L2 sessions:
//   - research on worktree_agent pool -> read-only bwrap sandbox (--ro-bind /work) + trajectory synthesis fallback
//   - doc on worktree_agent pool      -> isolated doc bwrap sandbox + doc-check + trajectory synthesis fallback
//   - code on worktree_agent pool     -> isolated copy bwrap sandbox (--bind copy /work) + harvest-before-cleanup
//   - plain http pool                 -> single-turn HTTP completion using configured pool MaxTokens
type defaultSessionExecutor struct {
	cfg  *config.Config
	repo *repokernel.Kernel
	llm  llm.Client
}

func (e *defaultSessionExecutor) poolMaxTokens(poolName string) int {
	if e.cfg == nil {
		return 0
	}
	name := strings.TrimSpace(poolName)
	if name == "" {
		name = e.cfg.InnerLLM.DefaultPool
	}
	if pool, ok := e.cfg.InnerLLM.Pools[name]; ok && pool.MaxTokens > 0 {
		return pool.MaxTokens
	}
	return 0
}

func (e *defaultSessionExecutor) effectiveModeMaxTurns(poolName string, modeCap int) int {
	turns := modeCap
	if e.cfg != nil {
		name := strings.TrimSpace(poolName)
		if name == "" {
			name = e.cfg.InnerLLM.DefaultPool
		}
		if pool, ok := e.cfg.InnerLLM.Pools[name]; ok && pool.AgentMaxTurns > 0 && pool.AgentMaxTurns < turns {
			turns = pool.AgentMaxTurns
		}
	}
	return turns
}

// sessionTimeout returns the configured per-mode session limit, or 0 to keep
// the pool's agent_timeout_seconds.
func (e *defaultSessionExecutor) sessionTimeout(req mcp.SidecarWorkerRequest) int {
	if e.cfg == nil {
		return 0
	}
	pool := strings.TrimSpace(req.Pool)
	if pool == "" {
		pool = e.cfg.InnerLLM.DefaultPool
	}
	return e.cfg.SidecarSessionTimeout(req.Mode, pool)
}

func (e *defaultSessionExecutor) synthesisMaxTokens(poolName string) int {
	maxTok := e.poolMaxTokens(poolName)
	if maxTok > 0 {
		return maxTok
	}
	if e.cfg != nil && e.cfg.Sidecar.RewriteMaxTokens > 0 {
		return e.cfg.Sidecar.RewriteMaxTokens
	}
	return redaction.DefaultRewriteMaxToken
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

func collectSynthesisNotes(resp llm.CompletionResponse, maxRunes int) string {
	if maxRunes <= 0 {
		maxRunes = maxSynthesisNoteRunes
	}
	hasAssistant := len(resp.AgentNotes) > 0 || strings.TrimSpace(resp.Content) != ""
	hasTools := len(resp.AgentToolNotes) > 0
	if !hasAssistant && !hasTools {
		return ""
	}
	if !hasTools {
		return joinAgentNotes(resp.AgentNotes, resp.Content, maxRunes)
	}
	if !hasAssistant {
		return joinAgentNotes(resp.AgentToolNotes, "", maxRunes)
	}
	assistantBudget := maxRunes / 2
	assistantPart := joinAgentNotes(resp.AgentNotes, resp.Content, assistantBudget)
	remaining := maxRunes - len([]rune(assistantPart))
	if remaining < maxRunes/2 {
		remaining = maxRunes / 2
	}
	toolPart := joinAgentNotes(resp.AgentToolNotes, "", remaining)
	if assistantPart == "" {
		return toolPart
	}
	if toolPart == "" {
		return assistantPart
	}
	return assistantPart + "\n\n--- Verified Tool Execution Trajectory (in-domain only) ---\n" + toolPart
}

func (e *defaultSessionExecutor) synthesizeFromTrajectory(
	ctx context.Context,
	req mcp.SidecarWorkerRequest,
	resp llm.CompletionResponse,
	deterministicCtx map[string]any,
) (map[string]any, bool) {
	if e.llm == nil || ctx.Err() != nil {
		return nil, false
	}
	notes := collectSynthesisNotes(resp, maxSynthesisNoteRunes)
	if notes == "" && deterministicCtx == nil {
		return nil, false
	}
	system := "You are an L2 Trajectory Compliance Synthesizer. The preceding isolated multi-turn L2 worker session " +
		"reached its turn or time budget before emitting a final structured JSON report. " +
		"Convert the collected verified investigation/work notes, in-domain tool execution trajectory (files read, grep matches, test commands and pass/fail/skip summaries), and deterministic verification facts into ONE clean, " +
		"complete raw JSON object (NO markdown fences, NO prose outside JSON) with fields: " +
		"status (OK or PARTIAL), summary, findings (array of {path, lines, symbol, claim, verified}), " +
		"recommendations, gaps, and optional metrics, decisions, changes, or test_results if supported by the notes. " +
		"If the tool trajectory and deterministic context confirm that all requested edits were harvested and tests passed with exit code 0, 0 failures, and 0 skips, report status OK with exact verified test counts rather than PARTIAL. " +
		"NEVER fabricate files, line numbers, symbols, contacts, or test results not present in the notes or deterministic context. " +
		"CRITICAL REDACTION RULES: every path MUST be repo-relative without any leading slash; " +
		"ZERO fenced code blocks, ZERO raw code statements (const/let/var/func/def/import/package/return/:=/=>), " +
		"ZERO diff hunks, ZERO verbatim source/document excerpts, ZERO absolute paths, ZERO URLs, ZERO hostnames, " +
		"ZERO IPv4 addresses, ZERO emails, ZERO credentials, ZERO raw long hex IDs. " +
		"Avoid slash-joined prose words (use '、' or spaces instead of '/'), keeping '/' ONLY in clean repo-relative file paths."

	userObj := map[string]any{
		"mode":            req.Mode,
		"asset_ref":       req.AssetRef,
		"task_brief":      req.TaskBrief,
		"focus_questions": req.FocusQuestions,
		"finish_reason":   resp.FinishReason,
		"collected_notes": notes,
	}
	if resp.Agent != nil {
		userObj["agent_turns"] = resp.Agent.Turns
		userObj["model_requests"] = resp.Agent.ModelRequests
	}
	if deterministicCtx != nil {
		userObj["deterministic_context"] = deterministicCtx
	}
	userBytes, err := json.Marshal(userObj)
	if err != nil {
		return nil, false
	}
	synthResp, err := e.llm.Complete(ctx, llm.CompletionRequest{
		Pool:           req.Pool,
		SystemPrompt:   system,
		UserPrompt:     string(userBytes),
		MaxTokens:      e.synthesisMaxTokens(req.Pool),
		TraceTag:       fmt.Sprintf("sidecar-synth-%s-%s", req.Mode, req.AssetRef),
		FormatFeedback: jsonFormatFeedback,
	})
	if err != nil {
		return nil, false
	}
	parsed, err := extractJSONObject(synthResp.Content)
	if err != nil {
		return nil, false
	}
	return parsed, true
}

func (e *defaultSessionExecutor) executeResearchAgent(ctx context.Context, req mcp.SidecarWorkerRequest) (SessionOutput, error) {
	maxTurns := e.effectiveModeMaxTurns(req.Pool, defaultResearchMaxTurns)
	targetTurn := max(6, maxTurns-6)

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
	system := fmt.Sprintf(
		"You are an isolated read-only L2 codebase investigator operating inside a bwrap sandbox mounted read-only at the current working directory. "+
			"Use Read, Glob, Grep, and LS to inspect actual repository files and verify every claim before answering. "+
			"EFFICIENCY AND CONVERGENCE BUDGET (CRITICAL): You have a hard cap of %d turns. Aim to complete all reads and greps in 6 to %d turns and emit your final JSON BEFORE turn %d. "+
			"Batch multiple independent Read/Grep/Glob tool calls in parallel in the same turn. Prefer targeted Grep/Glob followed by line-ranged Read instead of repeatedly re-reading large files. Focus strictly on files directly relevant to task_brief and focus_questions (entrypoints, configs, branch conditions, counterexamples, routing docs). "+
			"As soon as you have verified the main path, key branches, and counterexamples, STOP calling tools and immediately emit your final JSON. "+
			"Check exact line numbers, symbol/config-key names, and clearly separate verified facts from unverified gaps; never fabricate unseen code or contacts. "+
			"Your final response MUST be ONLY one valid JSON object (no markdown fences) with fields: "+
			"status (OK or PARTIAL), summary, findings (array of {path, lines, symbol, claim, verified}), recommendations, gaps. "+
			"CRITICAL REDACTION RULES: every path MUST be repo-relative without any leading slash; "+
			"ZERO fenced code blocks, ZERO verbatim source code statements (no const/let/var/func/def/import/package/return/:=/=>), ZERO raw diffs, ZERO absolute paths, ZERO URLs, ZERO hostnames, ZERO IPv4, ZERO emails, ZERO credentials. "+
			"Avoid slash-joined prose words (use '、' or spaces instead of '/') and write route prefixes without leading slashes (e.g. '@fs route' instead of '/@fs/'), keeping '/' ONLY inside clean repo-relative file paths.",
		maxTurns, targetTurn, targetTurn,
	)
	resp, err := e.llm.Complete(ctx, llm.CompletionRequest{
		Pool:         req.Pool,
		SystemPrompt: system,
		UserPrompt:   string(body),
		MaxTokens:    e.poolMaxTokens(req.Pool),
		TraceTag:     fmt.Sprintf("sidecar-research-%s", req.AssetRef),
		Agent: &llm.AgentSpec{
			Launch:                e.repo.ReadOnlyAgentLauncher(req.TargetPath, ""),
			ReadOnly:              true,
			MaxTurns:              maxTurns,
			SessionTimeoutSeconds: e.sessionTimeout(req),
		},
	})
	if isPolicyDenied(err) {
		return SessionOutput{}, err
	}
	if err == nil {
		if parsed, parseErr := extractJSONObject(resp.Content); parseErr == nil {
			return SessionOutput{Payload: parsed, Executor: "worktree_agent", Agent: resp.Agent}, nil
		}
	}
	timedOut := errors.Is(err, context.DeadlineExceeded)
	if synth, ok := e.synthesizeFromTrajectory(ctx, req, resp, map[string]any{"timed_out": timedOut}); ok {
		return SessionOutput{
			Payload:     synth,
			Executor:    "worktree_agent",
			Agent:       resp.Agent,
			Synthesized: true,
			TimedOut:    timedOut,
		}, nil
	}
	if err != nil {
		return SessionOutput{}, err
	}
	return SessionOutput{}, errors.New("failed to parse json object")
}

func (e *defaultSessionExecutor) runDocAgentInWorkspace(
	ctx context.Context,
	req mcp.SidecarWorkerRequest,
	docWorkDir string,
	secSummary []map[string]any,
	editableFiles []string,
	fixtureNames []string,
	minCards int,
	roMounts []llm.AgentMount,
) (llm.CompletionResponse, map[string]any, error) {
	maxTurns := e.effectiveModeMaxTurns(req.Pool, defaultDocMaxTurns)
	secSummaryJSON, _ := json.Marshal(secSummary)
	editableJSON, _ := json.Marshal(editableFiles)
	fixturesJSON, _ := json.Marshal(fixtureNames)

	promptMap := map[string]any{
		"mode":            "doc",
		"asset_ref":       req.AssetRef,
		"task_brief":      req.TaskBrief,
		"focus_questions": req.FocusQuestions,
	}
	body, err := json.Marshal(promptMap)
	if err != nil {
		return llm.CompletionResponse{}, nil, err
	}

	fixtureHint := "No extra fixture files mounted; read protected sections in sections/ for source data."
	if len(fixtureNames) > 0 {
		fixtureHint = fmt.Sprintf("Read-only reference fixture files in fixtures/: %s. Read BOTH fixtures/ and protected sections in parallel on Turn 1.", string(fixturesJSON))
	}

	system := fmt.Sprintf(
		"You are an isolated L2 native document authoring worker running inside a sandboxed document workspace at the current working directory. "+
			"WORKSPACE LAYOUT: sections/<section_id>.md holds each document section. Section inventory: %s. "+
			"Editable section files (MUST ALL be substantively written): %s. "+
			"Protected sections (protected=true) are mounted READ-ONLY; NEVER modify them, read them for source data. %s "+
			"DETERMINISTIC CHECKER: After editing sections, run `/opt/kernel/persona-asset-kernel doc-check --dir .` via Bash to verify craft_passed=true, unchanged_sections=[], has_external_links=false, and card_count>=%d. "+
			"EFFICIENCY BUDGET (CRITICAL — hard cap %d turns, finish in 6 to 10 turns!): "+
			"Turn 1: Read all protected sections and any fixtures/ files in parallel. "+
			"Turn 2-3: Write ALL editable section files cleanly in parallel, leaving ZERO placeholder text. "+
			"Follow doc-craft rigorously: first editable section MUST present first-screen conclusion, quantified metrics, explicit decision items (options, recommendation, trade-offs), and next steps within its first 30 lines; heading depth <= 3 (#, ##, ### ONLY — never ####); Markdown tables <= 12 data rows and <= 6 columns; ZERO boilerplate fluff phrases; ZERO native whiteboard references; embed at least %d compact self-contained <svg viewBox=\"0 0 820 320\" xmlns=\"http://www.w3.org/2000/svg\">...</svg> visual cards (~25-45 lines each) with ZERO external http/https src or href links. "+
			"Turn 4: Run `/opt/kernel/persona-asset-kernel doc-check --dir .` via Bash; fix any reported issue, and as soon as passed is true STOP editing and emit your final JSON immediately. "+
			"Your final stdout response MUST be ONLY ONE valid JSON object (NO markdown fences) with fields: "+
			"status (OK or PARTIAL), summary, findings (array of {path, symbol, claim, verified}), metrics, decisions, recommendations, gaps. "+
			"CRITICAL REDACTION RULES: ZERO verbatim document paragraphs copied from protected sections/fixtures, ZERO fenced code blocks, ZERO absolute paths, ZERO URLs, ZERO hostnames, ZERO credentials, ZERO raw long hex IDs; avoid slash-joined prose words (use '、' or spaces instead of '/').",
		string(secSummaryJSON), string(editableJSON), fixtureHint, minCards, maxTurns, minCards,
	)

	resp, err := e.llm.Complete(ctx, llm.CompletionRequest{
		Pool:         req.Pool,
		SystemPrompt: system,
		UserPrompt:   string(body),
		MaxTokens:    e.poolMaxTokens(req.Pool),
		TraceTag:     fmt.Sprintf("sidecar-doc-%s", req.AssetRef),
		Agent: &llm.AgentSpec{
			Launch:                e.repo.AgentLauncher(docWorkDir, ""),
			ReadOnly:              false,
			MaxTurns:              maxTurns,
			SessionTimeoutSeconds: e.sessionTimeout(req),
			ExtraMounts:           roMounts,
		},
	})
	if err != nil {
		return resp, nil, err
	}
	parsed, parseErr := extractJSONObject(resp.Content)
	if parseErr != nil {
		return resp, nil, nil
	}
	return resp, parsed, nil
}

func (e *defaultSessionExecutor) runCodeAgentInCopy(ctx context.Context, req mcp.SidecarWorkerRequest, workCopy string) (llm.CompletionResponse, map[string]any, error) {
	if e.llm == nil {
		return llm.CompletionResponse{}, nil, errors.New("INNER_LLM_UNCONFIGURED")
	}
	maxTurns := e.effectiveModeMaxTurns(req.Pool, defaultCodeMaxTurns)
	targetTurn := max(12, maxTurns-6)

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
		return llm.CompletionResponse{}, nil, err
	}

	browserNote := ""
	if e.repo != nil && e.repo.HasBrowserConfigured() {
		browserNote = " A read-only headless browser is mounted inside the sandbox with the CHROME environment variable already set; run browser tests directly without installing browsers."
	}
	if e.repo != nil && e.repo.HasRustConfigured() {
		browserNote += " A read-only Rust toolchain is on PATH (cargo, rustc) with an offline read-only crate registry; CARGO_HOME and the build target directory are sandbox-temporary, so run cargo build and cargo test with --offline directly."
	}

	system := fmt.Sprintf(
		"You are an isolated L2 software engineering worker operating inside a bwrap sandbox on an isolated working copy at the current working directory. "+
			"Implement the requested changes strictly within allowed_paths (if specified). NEVER run npm install or create dependency directories (such as node_modules); out-of-scope edits and dependency byproducts are automatically stripped.%s "+
			"EFFICIENCY AND CONVERGENCE BUDGET (CRITICAL): Hard cap %d turns; aim to finish in 12 to %d turns. Batch independent Read/Grep calls in parallel. "+
			"Explore all relevant implementation and test files first, apply clean minimal fixes covering every requested edge condition and caller entry point, add thorough deterministic regression tests, and run both targeted tests and any repository-level full or end-to-end test scripts available offline via Bash until ALL tests pass with exit code 0 and 0 skips (report exact commands and pass, fail, and skip counts). "+
			"Delete any scratch probe files you created (for example zz_scratch* or .tmp_* files) and never leave compiled binaries in the working copy; new ones are stripped and never delivered. "+
			"As soon as tests pass with 0 failures and 0 skips, STOP editing immediately and emit your final JSON response. "+
			"Your final response MUST be ONLY one valid JSON object (no markdown fences) with fields: "+
			"status (OK, PARTIAL, or FAILED), summary, findings (array of {path, lines, symbol, claim, verified}), changes ({modified_files, symbols_changed, behavior_summary}), test_results, recommendations, gaps. "+
			"CRITICAL REDACTION RULES: every path MUST be repo-relative without any leading slash; "+
			"ZERO fenced code blocks, ZERO verbatim source code statements (no const/let/var/func/def/import/package/return/:=/=>), ZERO raw diffs, ZERO absolute paths, ZERO URLs, ZERO hostnames, ZERO IPv4, ZERO emails, ZERO credentials. "+
			"Avoid slash-joined prose words (use '、' or spaces instead of '/') and write route prefixes without leading slashes (e.g. '@fs route' instead of '/@fs/'), keeping '/' ONLY inside clean repo-relative file paths.",
		browserNote, maxTurns, targetTurn,
	)

	resp, err := e.llm.Complete(ctx, llm.CompletionRequest{
		Pool:         req.Pool,
		SystemPrompt: system,
		UserPrompt:   string(body),
		MaxTokens:    e.poolMaxTokens(req.Pool),
		TraceTag:     fmt.Sprintf("sidecar-code-%s", req.AssetRef),
		Agent: &llm.AgentSpec{
			Launch:                e.repo.AgentLauncher(workCopy, ""),
			ReadOnly:              false,
			MaxTurns:              maxTurns,
			SessionTimeoutSeconds: e.sessionTimeout(req),
		},
	})
	if err != nil {
		return resp, nil, err
	}
	parsed, parseErr := extractJSONObject(resp.Content)
	if parseErr != nil {
		return resp, nil, nil
	}
	return resp, parsed, nil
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
	system := "You are an isolated L2 worker. Return ONLY one valid JSON object (no markdown fences) with fields: " +
		"status, summary, findings (path, lines, symbol, claim, verified), recommendations, gaps. " +
		"For doc mode also include doc_updates mapping EVERY editable (protected=false) section_id to full replacement Markdown " +
		"following doc-craft (first-screen conclusion, heading depth <= 3, tables <= 12x6, compact self-contained SVG cards with zero external URLs). " +
		"Never include fenced code blocks, raw diffs, host absolute paths, URLs, hostnames, emails, or credentials; avoid slash-joined prose words."
	resp, err := e.llm.Complete(ctx, llm.CompletionRequest{
		Pool:           req.Pool,
		SystemPrompt:   system,
		UserPrompt:     string(body),
		MaxTokens:      e.poolMaxTokens(req.Pool),
		TraceTag:       fmt.Sprintf("sidecar-%s-%s", req.Mode, req.AssetRef),
		FormatFeedback: jsonFormatFeedback,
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
