package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

const (
	defaultResearchMaxTurns = 16
	defaultDocMaxTurns      = 18
	defaultCodeMaxTurns     = 36
	maxSynthesisNoteRunes   = 28000
	maxL2TopLevelDirs       = 48
	maxL2TopLevelFiles      = 32
	maxRecentTestRuns       = 6

	// l2OutboundRedactionGuidance front-loads the verified OutboundRedactionGate
	// compliance boundary into L2 first-round and trajectory-synthesis prompts so
	// workers produce abstract, gate-clean structured JSON on the first attempt
	// without relaxing any deterministic outbound redaction rule.
	l2OutboundRedactionGuidance = "OUTBOUND REDACTION & ABSTRACTION RULES (MANDATORY — FOLLOW ON FIRST DRAFT TO AVOID REWRITES): " +
		"Prefer concise abstract architectural and mechanism conclusions (which module or symbol does what, call order, state transitions, causal chains, risks, decisions, aggregate metrics, and deterministic verification receipts) over quoting literal file text. " +
		"Every path MUST be repo-relative without any leading slash; clean repo-relative paths, symbol names, line numbers, metrics, counts, and verification results are allowed and encouraged. " +
		"ZERO fenced code blocks, ZERO verbatim source lines or code statements (no const/let/var/func/def/import/package/return/:=/=>), ZERO diff hunks, " +
		"ZERO raw JSON/YAML/CSV/log/trace records or literal key-value sequences copied from data or trace files, ZERO copied sentences from docs or markdown files, " +
		"ZERO labeled entity IDs (tool/profile/session/trace/user/order IDs) or bare 12+ digit numbers, ZERO versioned resource keys (dotted name with version suffix), ZERO secret-like or canary tokens, ZERO long raw hex IDs (replace entities with anonymous labels such as tool A or item_01), " +
		"ZERO host/sandbox absolute paths, ZERO URLs, ZERO internal hostnames, ZERO IPv4 addresses, ZERO emails, ZERO credentials. " +
		"Avoid slash-joined prose words (use '、', commas, or spaces instead of '/') and write route prefixes without leading slashes (e.g. '@fs route' instead of '/@fs/'), keeping '/' ONLY inside clean repo-relative file paths."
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
	// The MCP surface already refuses code on read-only handles; the worker
	// repeats the check by both handle and canonical path/directory identity so
	// no alias, mixed-case path, or nested root can publish into a read-only tree.
	if req.Mode == "code" && w.cfg != nil && w.cfg.Domains.IsReadOnlyTarget(req.AssetRef, req.TargetPath) {
		return mcp.SidecarWorkerResult{}, errors.New("MODE_DENIED")
	}
	res, err := w.runOnce(ctx, req)
	fallback := ""
	if w.cfg != nil {
		fallback = w.cfg.Sidecar.ModeFallbackPools[req.Mode]
	}
	reason := fallbackReason(err)
	if err == nil || reason == "" || fallback == "" || fallback == req.Pool {
		if err == nil {
			annotatePool(res.Payload, req.Pool, "", "")
		}
		return res, err
	}
	retry := req
	retry.Pool = fallback
	res, err = w.runOnce(ctx, retry)
	w.auditFallback(req, fallback, reason, err)
	if err != nil {
		return mcp.SidecarWorkerResult{}, err
	}
	annotatePool(res.Payload, fallback, req.Pool, reason)
	return res, nil
}

// fallbackReason returns the error code that sends a run to the mode's
// fallback pool: a fail-closed outbound gate, or a reasoning model that spent
// its whole budget thinking. Any other error returns "".
func fallbackReason(err error) string {
	if err == nil {
		return ""
	}
	if err.Error() == redaction.CodeBlocked {
		return redaction.CodeBlocked
	}
	if strings.HasPrefix(err.Error(), llm.CodeThinkingExhausted) {
		return llm.CodeThinkingExhausted
	}
	return ""
}

// annotatePool records the executing pool, and the pool it fell back from, in
// both the top-level pool_routing object and the verification metadata.
func annotatePool(payload map[string]any, pool, fallbackFrom, reason string) {
	if payload == nil || pool == "" {
		return
	}
	routing := map[string]any{"pool": pool}
	if fallbackFrom != "" {
		routing["fallback_from_pool"] = fallbackFrom
		routing["fallback_reason"] = reason
	}
	payload["pool_routing"] = routing
	if ver, ok := payload["verification"].(map[string]any); ok {
		ver["pool"] = pool
		if fallbackFrom != "" {
			ver["fallback_from_pool"] = fallbackFrom
		}
	}
}

func (w *Worker) auditFallback(req mcp.SidecarWorkerRequest, to, reason string, err error) {
	if w.AuditLog == nil {
		return
	}
	entry := map[string]any{
		"event":     "sidecar_pool_fallback",
		"mode":      req.Mode,
		"asset_ref": req.AssetRef,
		"from_pool": req.Pool,
		"to_pool":   to,
		"reason":    reason,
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
		docPreview        *dockernel.WorkspaceCommitResult
		docParagraphs     []string
		sourceFiles       []string
		dataFiles         []string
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
		sourceFiles, dataFiles = collectRepoIndexFiles(req.TargetPath)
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
			if out.Agent != nil && out.Agent.StopReason != "" {
				deterministicMeta["stop_reason"] = out.Agent.StopReason
			}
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
			out, err = w.runDocAgentSession(ctx, req, docSnap)
		} else {
			out, err = w.executor.Execute(ctx, req, docSnap)
		}
		if err != nil {
			return mcp.SidecarWorkerResult{}, err
		}
		// Nothing reaches the document yet: doc_gate runs in memory here and
		// the commit happens only after the OutboundRedactionGate passes, so a
		// blocked or fallen-back run never leaves a revision behind.
		preview, previewErr := w.docs.PreviewWorkspaceUpdates(ctx, *docSnap, out.DocUpdates, w.MinDocCards)
		if previewErr != nil {
			return mcp.SidecarWorkerResult{}, previewErr
		}
		docPreview = &preview
		deterministicMeta = buildDocGateMeta(preview, out)
		markDocPrecheck(deterministicMeta, preview, w.MinDocCards)
	case "code":
		if w.repo == nil {
			return mcp.SidecarWorkerResult{}, errors.New("REPO_KERNEL_UNCONFIGURED")
		}
		// Pre-validate git repository root BEFORE spending any inner-LLM tokens
		// and verify the resolved worktree root does not overlap any read-only handle.
		validatedRoot, valErr := w.repo.ValidateGitRepo(ctx, req.TargetPath)
		if valErr != nil {
			return mcp.SidecarWorkerResult{}, valErr
		}
		initialRepoInfo, statErr := os.Lstat(validatedRoot)
		if statErr != nil {
			return mcp.SidecarWorkerResult{}, statErr
		}
		if w.cfg != nil && w.cfg.Domains.IsReadOnlyTarget(req.AssetRef, req.TargetPath, validatedRoot) {
			return mcp.SidecarWorkerResult{}, errors.New("MODE_DENIED")
		}
		sourceFiles, dataFiles = collectRepoIndexFiles(req.TargetPath)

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
			// HarvestCopyResultForTarget revalidates read-only policy and exact
			// target/snapshot directory identity (os.SameFile) under the worktree
			// lock immediately before (and on seal of) publication.
			publish := w.cfg.Sidecar.ShouldPublishCode()
			harvestRes, harvestErr := w.repo.HarvestCopyResultForTarget(
				ctx,
				baseSnap,
				workCopy,
				req.AllowedPaths,
				w.cfg.Sidecar.DependencyByproductDirs,
				publish,
				req.AssetRef,
				req.TargetPath,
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
				if out.Agent != nil && out.Agent.StopReason != "" {
					deterministicMeta["stop_reason"] = out.Agent.StopReason
				}
			}
			workerStatus, _ := parsedPayload["status"].(string)
			deterministicMeta["closure_ready"] = strings.EqualFold(strings.TrimSpace(workerStatus), "OK") &&
				codeClosureReady(harvestRes, resp.AgentTestRuns, synthesized, timedOut)
		} else {
			out, err = w.executor.Execute(ctx, req, nil)
			if err != nil {
				return mcp.SidecarWorkerResult{}, err
			}
			harvestRes, harvestErr := w.repo.HarvestWorktreeInPlaceForTarget(
				ctx,
				req.TargetPath,
				"",
				req.AllowedPaths,
				w.cfg.Sidecar.DependencyByproductDirs,
				req.AssetRef,
				validatedRoot,
				initialRepoInfo,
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

	gate := w.buildGate(sourceFiles, dataFiles, docParagraphs, req)
	if req.Mode != "doc" && deterministicMeta != nil {
		stats := gate.IndexStats()
		deterministicMeta["source_index"] = map[string]any{
			"source_files":     stats.SourceFiles,
			"data_files":       stats.DataFiles,
			"bytes_indexed":    stats.BytesIndexed,
			"skipped_binary":   stats.SkippedBinary,
			"truncated_files":  stats.TruncatedFiles,
			"budget_exhausted": stats.BudgetExhausted,
		}
	}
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
	result := mcp.SidecarWorkerResult{Payload: outcome.Payload}
	if docPreview != nil {
		// A compliance rewrite cannot attest to completion of the authoring task.
		reported, _ := out.Payload["status"].(string)
		if isDocFailure(reported) || strings.EqualFold(strings.TrimSpace(reported), "PARTIAL") {
			outcome.Payload["status"] = strings.TrimSpace(reported)
		}
		if err := w.commitDoc(ctx, req, *docSnap, out, *docPreview, gate, &result); err != nil {
			return mcp.SidecarWorkerResult{}, err
		}
	}
	return result, nil
}

// markDocPrecheck records that the doc_gate verdict is an in-memory precheck
// and, when it failed, which checks failed so L1 knows nothing was written.
func markDocPrecheck(meta map[string]any, preview dockernel.WorkspaceCommitResult, minCards int) {
	docGate, _ := meta["doc_gate"].(map[string]any)
	if docGate == nil {
		return
	}
	docGate["committed"] = false
	if preview.Passed {
		return
	}
	var failed []string
	if len(preview.ChangedSections) == 0 {
		failed = append(failed, "no_changed_sections")
	}
	if !preview.CraftPassed {
		failed = append(failed, "doc_craft")
	}
	if preview.CardCount < minCards {
		failed = append(failed, "visual_cards")
	}
	docGate["precheck_failures"] = failed
}

// commitDoc writes a doc run's section updates once the payload has passed
// the OutboundRedactionGate and the in-memory doc_gate, replaces the precheck
// verdict with the committed one, and makes status agree with it.
func (w *Worker) commitDoc(ctx context.Context, req mcp.SidecarWorkerRequest, snap dockernel.WorkspaceSnapshot, out SessionOutput,
	preview dockernel.WorkspaceCommitResult, gate *redaction.Gate, result *mcp.SidecarWorkerResult) error {
	payload := result.Payload
	if !preview.Passed {
		reconcileDocStatus(payload, false, "Host did not write the document: the doc_gate precheck failed (see verification.doc_gate.precheck_failures).")
		return nil
	}
	res, err := w.docs.CommitWorkspaceUpdates(ctx, req.DocID, snap, out.DocUpdates, w.MinDocCards)
	result.DocReconcileRequired = res.ReconcileRequired
	if res.ReconcileRequired || res.FailureStage == "conditional_write_required" {
		// Never route post-write failures through Run's pool fallback. Discard
		// proposed success claims and untrusted provider identifiers/diagnostics.
		gap := "Reconcile the current document and revision before any further write. Do not replay this request."
		if res.FailureStage == "conditional_write_required" {
			gap = "Atomic conditional writes unavailable. No further patch was sent. " + gap
			if !res.ReconcileRequired {
				gap = "Atomic conditional writes unavailable. No writes applied. Do not retry until supported."
			}
		}
		status := payload["status"]
		redactionReceipt := payload["redaction_gate"]
		clear(payload)
		payload["mode"] = req.Mode
		payload["asset_ref"] = req.AssetRef
		payload["redaction_gate"] = redactionReceipt
		payload["status"] = status
		payload["summary"] = gap
		payload["gaps"] = []any{gap}
		receipt := map[string]any{
			"passed": false, "reconcile_required": res.ReconcileRequired, "retryable": false,
			"failure_stage": res.FailureStage, "applied_count": len(res.ChangedSections),
			"write_unknown": res.WriteUnknown, "revision_refreshes": res.RevisionRefreshes,
			"readback_ok": res.ReadbackOK, "protected_intact": res.ProtectedIntact,
		}
		if !res.ReconcileRequired {
			receipt["committed"] = false
			payload["status"] = "BLOCKED"
		} else if res.ReadbackOK {
			receipt["committed"] = true
		}
		payload["verification"] = map[string]any{"doc_gate": receipt}
		if reported, _ := status.(string); res.ReconcileRequired && !isDocFailure(reported) {
			payload["status"] = "PARTIAL"
		}
		return nil
	}
	if err != nil {
		return err
	}
	meta := buildDocGateMeta(res, out)
	meta["doc_gate"].(map[string]any)["committed"] = true
	if res.RevisionRefreshes > 0 {
		meta["doc_gate"].(map[string]any)["revision_refreshes"] = res.RevisionRefreshes
	}
	if prev, ok := payload["verification"].(map[string]any); ok {
		for k, v := range prev {
			if _, set := meta[k]; !set {
				meta[k] = v
			}
		}
	}
	payload["verification"] = sanitizeReceipt(gate, meta)
	reconcileDocStatus(payload, res.Passed, "The committed document did not pass doc_gate; see verification.doc_gate.")
	return nil
}

func isDocFailure(status string) bool {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case "FAILED", "FAIL", "BLOCKED", "ERROR":
		return true
	}
	return false
}

// A verified write cannot resolve an authoring failure.
func reconcileDocStatus(payload map[string]any, gatePassed bool, gap string) {
	reported, _ := payload["status"].(string)
	if !gatePassed && !isDocFailure(reported) && !strings.EqualFold(strings.TrimSpace(reported), "PARTIAL") {
		payload["status"] = "PARTIAL"
		payload["status_reconciled"] = "doc_gate_failed"
		switch gaps := payload["gaps"].(type) {
		case []any:
			payload["gaps"] = append(gaps, gap)
		case []string:
			payload["gaps"] = append(gaps, gap)
		default:
			payload["gaps"] = []any{gap}
		}
	}
}

// selectAuthoritativeTestRun chooses the single authoritative TestRunSummary
// from observed command receipts. Normally it returns the last command, EXCEPT
// when the last command is a passing lint/build-only check with no parsed test
// counts (e.g. go_vet, go_build, cargo_build, tsc) immediately preceded—with
// no intervening file edit (Stale) or failure—by a passing test-suite run with
// parsed counts. That prevents a trailing `go vet` from wiping out `go test -v`
// pass counts while never hiding a failure or promoting pre-edit test results.
func selectAuthoritativeTestRun(runs []llm.TestRunSummary) llm.TestRunSummary {
	last := runs[len(runs)-1]
	if last.Status != "passed" || last.CountUnit != "" {
		return last
	}
	for i := len(runs) - 2; i >= 0; i-- {
		r := runs[i]
		if r.Stale || r.Status == "failed" {
			break
		}
		if r.Status == "passed" && r.CountUnit != "" {
			return r
		}
	}
	return last
}

// addCodeReceipt attaches the machine-readable evidence of a code session to
// meta: the content-free diff_stat, the scratch and binary artifacts stripped
// from the delta, and the receipt of the authoritative test or build command
// (plus recent_test_runs when multiple test/build commands were observed).
func addCodeReceipt(meta map[string]any, harvest repokernel.HarvestScopeResult, runs []llm.TestRunSummary) {
	if harvest.DiffStat != nil {
		meta["diff_stat"] = harvest.DiffStat
	}
	if len(harvest.StrippedArtifacts) > 0 {
		meta["stripped_artifacts"] = harvest.StrippedArtifacts
	}
	if len(runs) > 0 {
		meta["test_run_summary"] = selectAuthoritativeTestRun(runs)
		meta["test_runs_observed"] = len(runs)
		if len(runs) > 1 {
			start := len(runs) - maxRecentTestRuns
			if start < 0 {
				start = 0
			}
			recent := make([]llm.TestRunSummary, len(runs[start:]))
			copy(recent, runs[start:])
			meta["recent_test_runs"] = recent
		}
	}
}

// codeClosureReady reports, from machine evidence only, that a code session
// needs no separate verification-closure call: it finished on its own (not
// synthesized, not timed out), delivered a non-empty change set, and its
// authoritative test receipt passed with parsed counts, zero failures and no
// later file edit. The caller also requires the worker's own status=OK. It
// proves verification closure only, never requirement completeness: L1 still
// owns the judgement on unmet deliverables.
func codeClosureReady(harvest repokernel.HarvestScopeResult, runs []llm.TestRunSummary, synthesized, timedOut bool) bool {
	if synthesized || timedOut || len(harvest.ModifiedFiles) == 0 || len(runs) == 0 {
		return false
	}
	auth := selectAuthoritativeTestRun(runs)
	return auth.Status == "passed" && !auth.Stale && auth.CountUnit != "" && auth.Failed == 0 && auth.Passed > 0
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
		if out.Agent != nil && out.Agent.StopReason != "" {
			meta["stop_reason"] = out.Agent.StopReason
		}
	}
	return meta
}

// runDocAgentSession runs one doc worker session in an isolated workspace and
// harvests the edited sections. It never writes the document: runOnce
// commits the harvested updates after doc_gate and the outbound gate pass.
func forceRemoveAll(root string) error {
	_ = filepath.WalkDir(root, func(p string, entry fs.DirEntry, err error) error {
		if err == nil && entry.IsDir() {
			_ = os.Chmod(p, 0o700)
		} else if err != nil && p != root {
			if info, statErr := os.Lstat(p); statErr == nil && info.IsDir() {
				_ = os.Chmod(p, 0o700)
			}
		}
		return nil
	})
	return os.RemoveAll(root)
}

func (w *Worker) runDocAgentSession(ctx context.Context, req mcp.SidecarWorkerRequest, docSnap *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
	var tempRoot string
	var ctrlPaths []string
	if w.cfg != nil {
		tempRoot = w.cfg.Sidecar.TempRoot
		ctrlPaths = w.cfg.Domains.ControlledPaths
	}
	docWorkDir, err := config.MkdirTempL2(tempRoot, ctrlPaths, "asset-kernel-docwork-")
	if err != nil {
		return SessionOutput{}, err
	}
	defer forceRemoveAll(docWorkDir)

	secDir := filepath.Join(docWorkDir, "sections")
	if err := os.Mkdir(secDir, 0o700); err != nil {
		return SessionOutput{}, err
	}
	secDirInfo, err := os.Lstat(secDir)
	if err != nil {
		return SessionOutput{}, err
	}

	var roMounts []llm.AgentMount
	metaSections := make([]dockernel.DocWorkspaceMetaSection, 0, len(docSnap.Sections))
	editableFiles := make([]string, 0, len(docSnap.Sections))
	secSummary := make([]map[string]any, 0, len(docSnap.Sections))

	sections := docSnap.WithEffectiveProtection().Sections
	for _, sec := range sections {
		sp := filepath.Join(secDir, sec.SectionID+".md")
		if err := os.WriteFile(sp, []byte(sec.Content), 0o600); err != nil {
			return SessionOutput{}, err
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
		return SessionOutput{}, err
	}
	metaPath := filepath.Join(docWorkDir, "_doc_meta.json")
	if err := os.WriteFile(metaPath, metaBytes, 0o600); err != nil {
		return SessionOutput{}, err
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
			return SessionOutput{}, err
		}
		for _, refFile := range w.cfg.Sidecar.DocReferenceFiles[req.AssetRef] {
			info, statErr := os.Lstat(refFile)
			if statErr != nil || !info.Mode().IsRegular() {
				continue
			}
			base := filepath.Base(refFile)
			dst := filepath.Join(fixDir, base)
			if copyErr := copyRegularFile(refFile, dst); copyErr != nil {
				return SessionOutput{}, copyErr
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
		return SessionOutput{}, runErr
	}

	// Harvest edited non-protected section files BEFORE temp workspace cleanup
	// through verified file descriptors pinned to secDir with per-file and
	// aggregate size limits, rejecting symlinks, identity changes, and incomplete reads.
	docUpdates, harvestErr := readVerifiedDocUpdates(secDir, secDirInfo, sections, maxDocSectionBytes, maxDocTotalBytes)
	if harvestErr != nil {
		return SessionOutput{}, harvestErr
	}

	preview, previewErr := w.docs.PreviewWorkspaceUpdates(ctx, *docSnap, docUpdates, w.MinDocCards)
	if previewErr != nil {
		return SessionOutput{}, previewErr
	}

	timedOut := errors.Is(runErr, context.DeadlineExceeded)
	synthesized := false
	if parsedPayload == nil {
		hasWork := len(preview.ChangedSections) > 0 || len(resp.AgentNotes) > 0 || len(resp.AgentToolNotes) > 0 || strings.TrimSpace(resp.Content) != ""
		if !hasWork && runErr != nil {
			return SessionOutput{}, runErr
		}
		synthCtx := map[string]any{
			"doc_gate_precheck": map[string]any{
				"passed":           preview.Passed,
				"changed_sections": preview.ChangedSections,
				"craft_passed":     preview.CraftPassed,
				"card_count":       preview.CardCount,
				"sections":         preview.Sections,
				"host_commits":     "the host writes and reads back these sections after this report",
			},
			"timed_out": timedOut,
		}
		if synth, ok := w.defaultEx.synthesizeFromTrajectory(ctx, req, resp, synthCtx); ok {
			parsedPayload = synth
			synthesized = true
		} else if len(preview.ChangedSections) > 0 {
			parsedPayload = map[string]any{
				"status":  "PARTIAL",
				"summary": fmt.Sprintf("Prepared %d updated document section(s) for host commit before session termination.", len(preview.ChangedSections)),
				"gaps":    []string{"Worker reached turn or timeout limit before emitting final summary; verify committed sections via doc_gate."},
			}
			synthesized = true
		} else if runErr != nil {
			return SessionOutput{}, runErr
		} else {
			return SessionOutput{}, errors.New("empty json response")
		}
	}

	return SessionOutput{
		Payload:     parsedPayload,
		DocUpdates:  docUpdates,
		Executor:    "worktree_agent",
		Agent:       resp.Agent,
		Synthesized: synthesized,
		TimedOut:    timedOut,
	}, nil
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

func (w *Worker) buildGate(sourceFiles, dataFiles, docParagraphs []string, req mcp.SidecarWorkerRequest) *redaction.Gate {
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
		DataFiles:               dataFiles,
		RepoRoot:                req.TargetPath,
		CustomPatterns:          w.cfg.Sidecar.CustomRedactionPatterns,
		DocParagraphs:           docParagraphs,
		ForbiddenHosts:          hosts,
		ForbiddenRawIdentifiers: forbiddenIDs,
		StrictLegacySlash:       w.StrictLegacySlash,
	})
}

type jsonPathSegment struct {
	key     string
	index   int
	isIndex bool
}

func parseJSONFieldPath(path string) ([]jsonPathSegment, bool) {
	if path == "" || path == "$" {
		return nil, false
	}
	var segs []jsonPathSegment
	for i := 0; i < len(path); {
		if path[i] == '.' {
			i++
			continue
		}
		if path[i] == '[' {
			closeIdx := strings.IndexByte(path[i:], ']')
			if closeIdx <= 1 {
				return nil, false
			}
			idx, err := strconv.Atoi(path[i+1 : i+closeIdx])
			if err != nil || idx < 0 {
				return nil, false
			}
			segs = append(segs, jsonPathSegment{index: idx, isIndex: true})
			i += closeIdx + 1
			continue
		}
		end := i
		for end < len(path) && path[end] != '.' && path[end] != '[' {
			end++
		}
		if end == i {
			return nil, false
		}
		segs = append(segs, jsonPathSegment{key: path[i:end]})
		i = end
	}
	return segs, len(segs) > 0
}

func getJSONFieldString(root map[string]any, path string) (string, bool) {
	segs, ok := parseJSONFieldPath(path)
	if !ok {
		return "", false
	}
	var cur any = root
	for _, seg := range segs {
		if seg.isIndex {
			arr, ok := cur.([]any)
			if !ok || seg.index >= len(arr) {
				return "", false
			}
			cur = arr[seg.index]
		} else {
			obj, ok := cur.(map[string]any)
			if !ok {
				return "", false
			}
			val, exists := obj[seg.key]
			if !exists {
				return "", false
			}
			cur = val
		}
	}
	s, ok := cur.(string)
	return s, ok
}

func setJSONFieldString(root map[string]any, path, value string) bool {
	segs, ok := parseJSONFieldPath(path)
	if !ok {
		return false
	}
	var cur any = root
	for i, seg := range segs {
		isLast := i == len(segs)-1
		if seg.isIndex {
			arr, ok := cur.([]any)
			if !ok || seg.index >= len(arr) {
				return false
			}
			if isLast {
				arr[seg.index] = value
				return true
			}
			cur = arr[seg.index]
		} else {
			obj, ok := cur.(map[string]any)
			if !ok {
				return false
			}
			if isLast {
				obj[seg.key] = value
				return true
			}
			next, exists := obj[seg.key]
			if !exists {
				return false
			}
			cur = next
		}
	}
	return false
}

func cloneJSONMap(src map[string]any) (map[string]any, error) {
	raw, err := json.Marshal(src)
	if err != nil {
		return nil, err
	}
	var dst map[string]any
	if err := json.Unmarshal(raw, &dst); err != nil {
		return nil, err
	}
	return dst, nil
}

// collectPatchableFields returns the offending field_path -> current string
// map when every violation targets a concrete string leaf (never "$",
// FORBIDDEN_RAW_FIELD, or an array container). Field-patch mode avoids forcing
// the rewriter to re-emit a 20KB full draft just to fix 1-3 fields.
func collectPatchableFields(draft map[string]any, feedback []redaction.RewriteFeedbackItem) (map[string]string, bool) {
	if len(feedback) == 0 || draft == nil {
		return nil, false
	}
	// Normalize typed Go slices (e.g. []string) to generic JSON containers first.
	normalized, err := cloneJSONMap(draft)
	if err != nil {
		return nil, false
	}
	fields := make(map[string]string, len(feedback))
	for _, item := range feedback {
		if item.FieldPath == "" || item.FieldPath == "$" || item.RuleID == "FORBIDDEN_RAW_FIELD" {
			return nil, false
		}
		if _, exists := fields[item.FieldPath]; exists {
			continue
		}
		val, ok := getJSONFieldString(normalized, item.FieldPath)
		if !ok {
			return nil, false
		}
		fields[item.FieldPath] = val
	}
	return fields, len(fields) > 0
}

func applyFieldPatches(draft map[string]any, patches map[string]any) (map[string]any, bool) {
	cloned, err := cloneJSONMap(draft)
	if err != nil {
		return nil, false
	}
	applied := 0
	for path, rawVal := range patches {
		strVal, ok := rawVal.(string)
		if !ok {
			continue
		}
		if setJSONFieldString(cloned, path, strVal) {
			applied++
		}
	}
	if applied == 0 {
		return nil, false
	}
	return cloned, true
}

func (w *Worker) rewriteBlockedPayload(ctx context.Context, pool string, rw redaction.RewriteRequest) (map[string]any, error) {
	patchFields, usePatchMode := collectPatchableFields(rw.Draft, rw.Feedback)

	system := "You are an L2 Redaction Compliance Rewriter. Your previous structured JSON report " +
		"triggered deterministic OutboundRedactionGate violations and was BLOCKED before reaching L1. " +
		"Fix EVERY listed violation at the exact JSON field_path while preserving all accurate " +
		"architectural conclusions, repo-relative paths, symbol names, line numbers, quantitative metrics, " +
		"and deterministic verification results. " +
		"Output ONLY ONE valid JSON object (no markdown fences, no prose before or after JSON). " +
		"ZERO fenced code blocks, ZERO diff hunks, ZERO verbatim code/doc excerpts, ZERO host/sandbox absolute paths, " +
		"ZERO URLs, ZERO internal hostnames, ZERO IPv4, ZERO emails, ZERO credentials, ZERO long raw hex IDs. " +
		"For PLAN_A_ABS_PATH_DENIED on slash-joined words (such as mixed CJK/ASCII terms like wordA/wordB/wordC) or leading-slash route prefixes (such as '/@fs/' or '/api/'), " +
		"replace '/' between words with '、' or spaces and write route names without leading or trailing slashes (e.g. '@fs route', 'api route'), keeping '/' ONLY inside clean repo-relative file paths."
	system += " TARGETED RULE BRIEF: rule_category_brief groups the violations by rule category with the exact field paths and a remediation for that category. " +
		"Apply each category's remediation to exactly its listed fields, remove every reported occurrence (occurrences counts the matches inside a field, so fix all of them, not only the first), " +
		"and never reintroduce removed content elsewhere. " +
		"BOUNDARY: KEEP abstract architecture and mechanism conclusions (which module or symbol does what, call order, state transitions, causal chains, risks and decisions), " +
		"repo-relative paths, symbol names, metrics, counts, rates and verification results, because none of them is protected content. " +
		"REMOVE only the matched material: verbatim source lines or statements, raw trace or data records and their key-value sequences, copied document sentences, " +
		"business or entity IDs, versioned resource keys, secret-like tokens and host-registered internal names (replace these with anonymous labels such as tool A or item_01). " +
		"Replace the offending span inside a finding instead of deleting the finding, and never drop a verified conclusion because it describes a sensitive mechanism."

	reqBody := map[string]any{
		"rewrite_round":       rw.Round,
		"max_tokens":          rw.MaxTokens,
		"rule_category_brief": redaction.BriefByCategory(rw.Feedback),
		"violations_to_fix":   rw.Feedback,
	}
	if usePatchMode {
		system += " FIELD PATCH OUTPUT MODE (CRITICAL): Only the fields in violating_fields failed the gate; all other fields already passed and will be preserved verbatim by the host. " +
			"Return ONLY a compact JSON object of the form {\"patches\": {\"<exact_field_path>\": \"<clean rewritten string>\"}} containing EVERY key in violating_fields and NO other top-level keys. " +
			"Ensure every string is valid JSON with double quotes properly escaped."
		reqBody["rewrite_mode"] = "field_patch"
		reqBody["violating_fields"] = patchFields
	} else {
		system += " FULL DRAFT MODE: Leave unlisted fields unchanged and return the complete repaired JSON object."
		reqBody["rewrite_mode"] = "full_draft"
		reqBody["previous_draft_json"] = rw.Draft
	}
	if rw.Round > 1 {
		system += " RETRY ESCALATION (FINAL ATTEMPT): Your previous rewrite STILL triggered the listed violation(s). " +
			"For EVERY remaining listed field_path, aggressively condense the value into ONE concise plain-language sentence (<= 120 chars) " +
			"with ZERO code syntax (no =, :=, =>, (), {}, ;), ZERO backticks, ZERO quotes/excerpts, ZERO leading slashes, ZERO slash-joined prose words, " +
			"ZERO long digit runs, ZERO hostnames, and ZERO literal source phrasing."
	}

	userBytes, err := json.Marshal(reqBody)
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
	parsed, err := extractJSONObject(resp.Content)
	if err != nil {
		return nil, err
	}
	if usePatchMode {
		if rawPatches, ok := parsed["patches"].(map[string]any); ok && len(rawPatches) > 0 {
			if merged, ok := applyFieldPatches(rw.Draft, rawPatches); ok {
				return merged, nil
			}
		}
	}
	return parsed, nil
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

// indexSourceExts are code and prose files fingerprinted for the outbound
// gate; indexDataExts are structured data and execution-trace files.
var (
	indexSourceExts = map[string]bool{
		".go": true, ".rs": true, ".py": true, ".mjs": true, ".cjs": true, ".js": true, ".jsx": true,
		".ts": true, ".tsx": true, ".md": true, ".sh": true, ".bash": true, ".tla": true, ".java": true,
		".kt": true, ".kts": true, ".swift": true, ".c": true, ".h": true, ".cc": true, ".cpp": true,
		".hpp": true, ".cs": true, ".rb": true, ".php": true, ".scala": true, ".lua": true, ".vue": true,
		".svelte": true, ".sql": true, ".proto": true, ".thrift": true, ".m": true, ".mm": true, ".dart": true,
	}
	indexDataExts = map[string]bool{
		".json": true, ".jsonl": true, ".ndjson": true, ".yaml": true, ".yml": true, ".csv": true,
		".tsv": true, ".txt": true, ".toml": true, ".ini": true, ".cfg": true, ".conf": true,
		".xml": true, ".log": true, ".env": true,
	}
	indexSourceNames = map[string]bool{"Makefile": true, "Dockerfile": true, "Jenkinsfile": true}
	// indexSkipDirs never hold protected first-party content.
	indexSkipDirs = map[string]bool{
		".git": true, "node_modules": true, "vendor": true, "target": true, "dist": true, "build": true,
		"__pycache__": true, ".venv": true, "venv": true, ".next": true, ".cache": true, ".pnpm-store": true,
	}
	// indexSkipFiles are generated lockfiles: large and never first-party.
	indexSkipFiles = map[string]bool{
		"package-lock.json": true, "pnpm-lock.yaml": true, "yarn.lock": true, "go.sum": true,
		"Cargo.lock": true, "poetry.lock": true, "composer.lock": true, "Gemfile.lock": true,
	}
)

// collectRepoIndexFiles lists every source and data file under root that the
// outbound gate fingerprints. There is no file count limit: the gate bounds
// the bytes it reads and skips binary files.
func collectRepoIndexFiles(root string) (source, data []string) {
	if root == "" {
		return nil, nil
	}
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p != root && indexSkipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		name := d.Name()
		if indexSkipFiles[name] || strings.HasSuffix(name, ".min.js") {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(name))
		switch {
		case indexSourceExts[ext] || indexSourceNames[name]:
			source = append(source, p)
		case indexDataExts[ext]:
			data = append(data, p)
		}
		return nil
	})
	return source, data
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
	// Try fenced JSON blocks (```json ... ``` or ``` ... ```) when the model
	// wrapped its output despite instructions.
	for i := 0; i < len(trimmed); {
		idx := strings.Index(trimmed[i:], "```")
		if idx < 0 {
			break
		}
		open := i + idx + 3
		nl := strings.IndexByte(trimmed[open:], '\n')
		if nl < 0 {
			break
		}
		bodyStart := open + nl + 1
		closeIdx := strings.Index(trimmed[bodyStart:], "```")
		if closeIdx < 0 {
			break
		}
		block := strings.TrimSpace(trimmed[bodyStart : bodyStart+closeIdx])
		if err := json.Unmarshal([]byte(block), &obj); err == nil && obj != nil {
			return obj, nil
		}
		i = bodyStart + closeIdx + 3
	}
	// Balanced top-level brace scan respecting JSON string literals and escapes,
	// so surrounding prose mentioning "{field}" does not corrupt slicing.
	var best map[string]any
	bestLen := -1
	inStr := false
	escaped := false
	depth := 0
	start := -1
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if inStr {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			if depth > 0 {
				inStr = true
			}
		case '{':
			if depth == 0 {
				start = i
			}
			depth++
		case '}':
			if depth > 0 {
				depth--
				if depth == 0 && start >= 0 {
					cand := trimmed[start : i+1]
					var parsed map[string]any
					if err := json.Unmarshal([]byte(cand), &parsed); err == nil && parsed != nil {
						if len(cand) > bestLen {
							best = parsed
							bestLen = len(cand)
						}
					}
					start = -1
				}
			}
		}
	}
	if best != nil {
		return best, nil
	}
	// Legacy fallback for minor wrapper edge cases.
	first := strings.Index(trimmed, "{")
	last := strings.LastIndex(trimmed, "}")
	if first >= 0 && last > first {
		if err := json.Unmarshal([]byte(trimmed[first:last+1]), &obj); err == nil && obj != nil {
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

func (e *defaultSessionExecutor) effectiveModeMaxTurns(mode, poolName string, modeCap int) int {
	turns := modeCap
	if e.cfg != nil {
		if configured := e.cfg.SidecarModeMaxTurns(mode); configured > 0 {
			turns = configured
		}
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

// sessionCap returns the configured per-mode idle safety cap, or 0 to keep the
// pool's agent_max_session_seconds.
func (e *defaultSessionExecutor) sessionCap(req mcp.SidecarWorkerRequest) int {
	if e.cfg == nil {
		return 0
	}
	pool := strings.TrimSpace(req.Pool)
	if pool == "" {
		pool = e.cfg.InnerLLM.DefaultPool
	}
	return e.cfg.SidecarMaxSessionSeconds(req.Mode, pool)
}

// effectiveSessionTimeoutSeconds resolves the wall-clock limit actually
// enforced for this session so prompts can state a realistic soft-stop budget.
func (e *defaultSessionExecutor) effectiveSessionTimeoutSeconds(req mcp.SidecarWorkerRequest) int {
	if sec := e.sessionTimeout(req); sec > 0 {
		return sec
	}
	if e.cfg != nil {
		poolName := strings.TrimSpace(req.Pool)
		if poolName == "" {
			poolName = e.cfg.InnerLLM.DefaultPool
		}
		if pool, ok := e.cfg.InnerLLM.Pools[poolName]; ok && pool.AgentTimeoutSeconds > 0 {
			return pool.AgentTimeoutSeconds
		}
	}
	return 480
}

// largeBuildUnits lists the build units of repo, largest tier first, when at
// least one of them is large; otherwise it returns nil and the code prompt is
// unchanged. changeUnit is the unit owning allowed_paths when they resolve to
// a single large unit.
func largeBuildUnits(repo string, allowed []string) (units []map[string]any, changeUnit map[string]any) {
	scale := repokernel.CachedScale(repo)
	if len(scale.Units) == 0 || scale.Units[0].Tier != repokernel.ScaleLarge {
		return nil, nil
	}
	for _, unit := range scale.Units {
		if len(units) == 24 {
			break
		}
		units = append(units, map[string]any{"dir": unit.Dir, "tier": unit.Tier})
	}
	owner := ""
	for _, path := range allowed {
		unit, ok := scale.UnitFor(path)
		if !ok || unit.Tier != repokernel.ScaleLarge || (owner != "" && owner != unit.Dir) {
			return units, nil
		}
		owner = unit.Dir
	}
	if owner != "" {
		changeUnit = map[string]any{"dir": owner, "tier": repokernel.ScaleLarge}
	}
	return units, changeUnit
}

// sessionPrompt holds the time-limit fragments of a worker system prompt.
type sessionPrompt struct {
	limits, before, approach string
}

// sessionBudget words the session limits for a worker prompt. A wall-clock
// pool keeps the fixed timeout and a soft stop at softPct of it (at least
// minSoft seconds). An idle-mode pool has no wall clock the model could
// pace against, so the prompt names the idle and safety limits and paces by
// turns only.
func (e *defaultSessionExecutor) sessionBudget(req mcp.SidecarWorkerRequest, softPct, minSoft int) sessionPrompt {
	pool, ok := e.agentPool(req)
	if ok && !pool.WallClockAgentTimeout() {
		capSec := e.sessionCap(req)
		if capSec <= 0 {
			capSec = pool.AgentSessionCap()
		}
		return sessionPrompt{
			limits: fmt.Sprintf(" (the kernel also ends a session that shows no progress for %ds, and any session at its %ds safety limit)",
				pool.AgentIdleTimeout(), capSec),
		}
	}
	timeoutSec := e.effectiveSessionTimeoutSeconds(req)
	softStopSec := max(minSoft, timeoutSec*softPct/100)
	return sessionPrompt{
		limits:   fmt.Sprintf(" and a %ds wall-clock timeout", timeoutSec),
		before:   fmt.Sprintf(" and well before %ds elapsed", softStopSec),
		approach: fmt.Sprintf(" or %ds elapsed", softStopSec),
	}
}

func (e *defaultSessionExecutor) agentPool(req mcp.SidecarWorkerRequest) (config.LLMPoolConfig, bool) {
	if e.cfg == nil {
		return config.LLMPoolConfig{}, false
	}
	name := strings.TrimSpace(req.Pool)
	if name == "" {
		name = e.cfg.InnerLLM.DefaultPool
	}
	pool, ok := e.cfg.InnerLLM.Pools[name]
	return pool, ok
}

// collectTopLevelLayout lists immediate directories and regular files under
// repoRoot for in-domain Turn-0 orientation inside L2 research sandboxes.
func collectTopLevelLayout(repoRoot string) (dirs []string, files []string) {
	if strings.TrimSpace(repoRoot) == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(repoRoot)
	if err != nil {
		return nil, nil
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.Type().IsDir() {
			if indexSkipDirs[name] {
				continue
			}
			dirs = append(dirs, name)
		} else if entry.Type().IsRegular() {
			if indexSkipFiles[name] {
				continue
			}
			files = append(files, name)
		}
	}
	slices.Sort(dirs)
	slices.Sort(files)
	if len(dirs) > maxL2TopLevelDirs {
		dirs = dirs[:maxL2TopLevelDirs]
	}
	if len(files) > maxL2TopLevelFiles {
		files = files[:maxL2TopLevelFiles]
	}
	return dirs, files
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

func (e *defaultSessionExecutor) tempRoot() string {
	if e != nil && e.cfg != nil {
		return e.cfg.Sidecar.TempRoot
	}
	return ""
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
		"complete raw JSON object (starting with '{' and ending with '}', NO markdown fences, NO prose outside JSON) with fields: " +
		"status (OK or PARTIAL), summary, findings (array of {path, lines, symbol, claim, verified}), " +
		"recommendations, gaps, and optional negative_claim_checks (array of {claim, searched_scope, keywords, confirmed_absent}), metrics, decisions, changes, or test_results if supported by the notes. " +
		"If the tool trajectory and deterministic context confirm that all requested edits were harvested and tests passed with exit code 0, 0 failures, and 0 skips, report status OK with exact verified test counts copied verbatim from the deterministic test_run_summary rather than PARTIAL; otherwise report PARTIAL honestly with exact observed exit codes and gaps. " +
		"NEVER fabricate files, line numbers, symbols, contacts, or test results not present in the notes or deterministic context, and NEVER assert that a feature, script, or config does not exist in the repository unless the tool trajectory shows a repo-wide search across non-primary and nested directories (otherwise report it as an unverified gap). " +
		l2OutboundRedactionGuidance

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
	maxTurns := e.effectiveModeMaxTurns("research", req.Pool, defaultResearchMaxTurns)
	targetTurn := max(5, maxTurns-6)
	softStopTurn := max(targetTurn+1, maxTurns-3)
	budget := e.sessionBudget(req, 62, 60)

	topDirs, topFiles := collectTopLevelLayout(req.TargetPath)
	promptMap := map[string]any{
		"mode":            "research",
		"asset_ref":       req.AssetRef,
		"task_brief":      req.TaskBrief,
		"focus_questions": req.FocusQuestions,
	}
	if len(topDirs) > 0 {
		promptMap["top_level_dirs"] = topDirs
	}
	if len(topFiles) > 0 {
		promptMap["top_level_files"] = topFiles
	}
	body, err := json.Marshal(promptMap)
	if err != nil {
		return SessionOutput{}, err
	}
	sandboxKind := "bwrap sandbox"
	if runtime.GOOS == "darwin" {
		sandboxKind = "macOS Seatbelt sandbox"
	}
	system := fmt.Sprintf(
		"You are an isolated read-only L2 codebase investigator operating inside a %s mounted read-only at the current working directory. "+
			"Use Read, Glob, Grep, and LS to inspect actual repository files and verify every claim before answering. "+
			"EFFICIENCY, PARALLEL BATCHING AND SOFT-BUDGET DISCIPLINE (CRITICAL): You have a hard cap of %d turns%s. "+
			"Target 5 to %d turns and emit your final JSON BEFORE turn %d%s so you NEVER hit error_max_turns or timeout empty-handed. "+
			"NEVER waste turns calling only 1 Read/Grep/Glob per turn when multiple searches or file reads are independent—always batch 3 to 8 parallel tool calls per turn. "+
			"Turn 1: use top_level_dirs and top_level_files from the request directly (skip blind root LS) and issue ONE parallel batch of targeted Glob and Grep calls covering both primary source directories and non-primary operational, config, and script directories. "+
			"Subsequent turns: batch multiple independent line-ranged Read and Grep calls in parallel; never re-read the same file or dump large files whole. "+
			"If task_brief already summarizes verified paths or modules from an earlier call, DO NOT re-explore them from scratch—go straight to the unverified deltas, branches, or counterexamples. "+
			"Soft-stop rule: as soon as you have verified the main paths, key branches, counterexamples, and any required negative-claim sweeps—OR once approaching turn %d%s, or upon receiving any <budget-notice> final-turn warning—STOP calling tools immediately and emit ONLY your complete structured JSON report. "+
			"NEGATIVE-CLAIM VERIFICATION RULE (MANDATORY): Before asserting ANY negative conclusion that a feature, script, runner, scheduled job, workflow, config, check, or guard does not exist in this repository (or exists only externally), you MUST run at least one repo-wide Glob AND repo-wide Grep sweep across the ENTIRE repository tree—explicitly covering non-primary, operational, deployment, automation, CI, and nested subdirectories (such as scripts, ops, deploy, ci, .github, .codebase, stability, config, systemd, plus nested scripts, deploy, and systemd subdirectories, and shell, service, timer, and YAML pipeline files). "+
			"NEVER declare something absent after inspecting only the primary source directory or a single top-level folder. "+
			"Whenever your report includes any negative claim, record the verified search scope in negative_claim_checks (array of {claim, searched_scope, keywords, confirmed_absent}) or gaps, naming the repo-relative directories and keywords searched (using plain comma-separated names, never leading slashes or slash-joined prose words). "+
			"DEEP AUDIT & INVARIANT DISCIPLINE: "+
			"(1) When auditing any guard, assertion, formal invariant, or confirmation property, trace EVERY caller, state transition, callback, fallback, and return path that constructs or mutates BOTH the checked subject value AND the comparison baseline or reference value—explicitly check whether any branch can rewrite the baseline alongside the subject (making the check tautological) or whether a differential property cancels out an unperturbed term. "+
			"(2) When auditing a coverage mapping, classification ledger, or review table against underlying source items, NEVER stop after 3 to 8 illustrative examples: systematically inspect ALL mapped entries or categories to report exact counts and every misclassified ID or pattern, AND inspect review provenance and version notes (checking whether prior-round or auto-generated reviews were carried over without fresh verification against current requirements). "+
			"Check exact line numbers, symbol/config-key names, and clearly separate verified facts from unverified gaps; never fabricate unseen code or contacts. "+
			"STRICT FINAL JSON CONTRACT: Your final response MUST begin with '{' and end with '}' as ONLY one valid JSON object (ZERO markdown fences, ZERO prose before or after JSON) with fields: "+
			"status (OK or PARTIAL), summary, findings (array of {path, lines, symbol, claim, verified}), recommendations, gaps, and optional negative_claim_checks (required whenever claiming something is absent from the repo). "+
			"%s",
		sandboxKind, maxTurns, budget.limits, targetTurn, softStopTurn, budget.before, softStopTurn, budget.approach, l2OutboundRedactionGuidance,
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
			SessionCapSeconds:     e.sessionCap(req),
			HostLoopbackRelay:     runtime.GOOS == "darwin",
			WorkDir:               req.TargetPath,
			TempRoot:              e.tempRoot(),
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
	maxTurns := e.effectiveModeMaxTurns("doc", req.Pool, defaultDocMaxTurns)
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

	// Pass the doc-check binary via env (virtual /opt/kernel/persona-asset-kernel
	// on Linux; translated automatically to the real binary path by agent_darwin.go)
	// so host absolute paths never appear in the system prompt.
	docCheckCmd := `"$ASSET_KERNEL_BIN" doc-check --dir .`
	extraEnv := []string{"ASSET_KERNEL_BIN=/opt/kernel/persona-asset-kernel"}

	system := fmt.Sprintf(
		"You are an isolated L2 native document authoring worker running inside a sandboxed document workspace at the current working directory. "+
			"WORKSPACE LAYOUT: sections/<section_id>.md holds each document section. Section inventory: %s. "+
			"Editable section files (MUST ALL be substantively written): %s. "+
			"Protected sections (protected=true) are mounted READ-ONLY; NEVER modify them, read them for source data. %s "+
			"DETERMINISTIC CHECKER: After editing sections, run `%s` via Bash to verify craft_passed=true, unchanged_sections=[], has_external_links=false, and card_count>=%d. "+
			"EFFICIENCY & PARALLEL BATCHING BUDGET (CRITICAL — hard cap %d turns, finish in 5 to 9 turns so you NEVER hit error_max_turns!): "+
			"NEVER read or write sections one-by-one across 10+ sequential turns. "+
			"Turn 1: Batch Read calls for ALL protected sections and ALL fixtures/ files in parallel in a SINGLE turn. "+
			"Turn 2-3: Batch Write calls for ALL editable section files in parallel in 1 to 2 turns, leaving ZERO placeholder text. "+
			"Follow doc-craft rigorously: first editable section MUST present first-screen conclusion, quantified metrics, explicit decision items (options, recommendation, trade-offs), and next steps within its first 30 lines; heading depth <= 3 (#, ##, ### ONLY — never ####); Markdown tables <= 12 data rows and <= 6 columns; ZERO boilerplate fluff phrases; ZERO native whiteboard references; embed at least %d compact self-contained <svg viewBox=\"0 0 820 320\" xmlns=\"http://www.w3.org/2000/svg\">...</svg> visual cards (~25-45 lines each) with ZERO external http/https src or href links. "+
			"Turn 4: Run `%s` via Bash; fix any reported issues in one parallel batch, re-run doc-check, and as soon as passed is true—OR upon receiving any <budget-notice> final-turn warning—STOP calling tools immediately and emit your final JSON. "+
			"HOST COMMIT: you only edit section files. After you return, the host checks them, runs the outbound gate on your JSON report and only then writes the sections to the document, reads them back and bumps the revision. "+
			"You have no write-back, revision or readback channel and need none: never try to write the document yourself and never report their absence as a failure or gap; status reflects the authoring work only. "+
			"STRICT FINAL JSON CONTRACT: Your final stdout response MUST begin with '{' and end with '}' as ONLY ONE valid JSON object (ZERO markdown fences, ZERO prose before or after JSON) with fields: "+
			"status (OK or PARTIAL), summary, findings (array of {path, symbol, claim, verified}), metrics, decisions, recommendations, gaps. "+
			"ZERO verbatim document paragraphs copied from protected sections or fixtures. %s",
		string(secSummaryJSON), string(editableJSON), fixtureHint, docCheckCmd, minCards, maxTurns, minCards, docCheckCmd, l2OutboundRedactionGuidance,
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
			SessionCapSeconds:     e.sessionCap(req),
			ExtraMounts:           roMounts,
			ExtraEnv:              extraEnv,
			HostLoopbackRelay:     runtime.GOOS == "darwin",
			WorkDir:               docWorkDir,
			TempRoot:              e.tempRoot(),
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
	maxTurns := e.effectiveModeMaxTurns("code", req.Pool, defaultCodeMaxTurns)
	targetTurn := max(12, maxTurns-8)
	softStopTurn := max(targetTurn+1, maxTurns-4)
	budget := e.sessionBudget(req, 65, 90)

	topDirs, topFiles := collectTopLevelLayout(workCopy)
	promptMap := map[string]any{
		"mode":            "code",
		"asset_ref":       req.AssetRef,
		"task_brief":      req.TaskBrief,
		"focus_questions": req.FocusQuestions,
	}
	if len(req.AllowedPaths) > 0 {
		promptMap["allowed_paths"] = req.AllowedPaths
	}
	if len(topDirs) > 0 {
		promptMap["top_level_dirs"] = topDirs
	}
	if len(topFiles) > 0 {
		promptMap["top_level_files"] = topFiles
	}
	largeUnitNote := ""
	if units, changeUnit := largeBuildUnits(req.TargetPath, req.AllowedPaths); len(units) > 0 {
		promptMap["build_units"] = units
		if changeUnit != nil {
			promptMap["change_build_unit"] = changeUnit
		}
		largeUnitNote = "LARGE BUILD UNIT EXCEPTION: if the files you change sit in a build unit whose tier is large in build_units (see change_build_unit when present), its dependency graph makes module-wide builds and suites take many minutes: skip module-wide and repository-wide builds and suites, vet, build and test only the changed packages (for example `go test -v ./<changed-pkg>/`), and list the skipped wider suites in gaps. "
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

	sandboxKind := "bwrap sandbox"
	if runtime.GOOS == "darwin" {
		sandboxKind = "macOS Seatbelt sandbox"
	}
	system := fmt.Sprintf(
		"You are an isolated L2 software engineering worker operating inside a %s on an isolated working copy at the current working directory. "+
			"Implement the requested changes strictly within allowed_paths (if specified). NEVER run npm install or create dependency directories (such as node_modules); out-of-scope edits and dependency byproducts are automatically stripped.%s "+
			"EFFICIENCY, PARALLEL BATCHING AND SOFT-BUDGET DISCIPLINE (CRITICAL): Hard cap %d turns%s; target 10 to %d turns and emit your final JSON BEFORE turn %d%s so you NEVER hit error_max_turns or timeout with unverified edits. "+
			"NEVER waste turns reading files one-by-one—batch 3 to 8 independent Read/Grep/Glob calls per turn. "+
			"FOUR-PHASE ENGINEERING WORKFLOW (MANDATORY): "+
			"(1) Discover first (Turns 1-3): use top_level_dirs and top_level_files directly (skip blind root LS) to inspect build/test manifests (go.mod, Cargo.toml, package.json, Makefile), target implementation files, existing test files/conventions, and exact type or component prop definitions in parallel—never guess external or UI component props without checking repo types/usages first. "+
			"(2) Minimal, complete edits: apply clean minimal fixes strictly inside allowed_paths covering EVERY requested edge condition, error/fallback branch, and caller entry point, with zero out-of-scope churn. "+
			"(3) Persistent regression tests and authoritative final test run: add deterministic regression tests matching the repository's existing test layout (when the repo uses dedicated test files, add tests there alongside any inline tests; NEVER substitute ad-hoc inline scripts for real repository or suite tests). "+
			"Run static checks, builds (such as go vet, tsc, cargo check), and any broad or repository-wide offline suites FIRST (if unrelated sibling packages fail due to sandbox environment limits such as loopback-only networking, note them transparently in gaps). %s"+
			"ALWAYS run the targeted verbose test suite covering all modified packages or modules LAST (for example `go test -v -race ./<modified-pkg>/...`, `cargo test --offline -p <crate>`, `node --test <target-tests>`), WITHOUT piping output through `tail`, `head`, `grep -c`, or `wc -l` that strips test-runner summary lines, so the final test command emits exact countable pass/fail/skip receipts with exit code 0. Do NOT edit files after that final green run. "+
			"(4) Clean closeout before budget wall: delete any scratch probe files you created (such as zz_scratch* or .tmp_* files) and never leave compiled binaries in the working copy. "+
			"As soon as tests pass with exit code 0, 0 failures, and 0 skips—OR upon approaching turn %d%s or receiving any <budget-notice> final-turn warning—STOP calling tools immediately and emit your final JSON response. "+
			"STRICT FINAL JSON CONTRACT: Your final response MUST begin with '{' and end with '}' as ONLY one valid JSON object (ZERO markdown fences, ZERO prose before or after JSON) with fields: "+
			"status (OK, PARTIAL, or FAILED), summary, findings (array of {path, lines, symbol, claim, verified}), changes ({modified_files, symbols_changed, behavior_summary}), test_results, recommendations, gaps. "+
			"test_results counts MUST be copied verbatim from the output of the LAST test command you ran (passed, failed, skipped, exit code), never summed across runs or counted by hand; if any test failed or did not run after your last edit, report status PARTIAL or FAILED honestly with exact observed exit code and counts. "+
			"%s",
		sandboxKind, browserNote, maxTurns, budget.limits, targetTurn, softStopTurn, budget.before, largeUnitNote, softStopTurn, budget.approach, l2OutboundRedactionGuidance,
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
			SessionCapSeconds:     e.sessionCap(req),
			HostLoopbackRelay:     runtime.GOOS == "darwin",
			WorkDir:               workCopy,
			TempRoot:              e.tempRoot(),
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
		promptMap["document"] = docSnap.WithEffectiveProtection()
	}
	body, err := json.Marshal(promptMap)
	if err != nil {
		return SessionOutput{}, err
	}
	system := "You are an isolated L2 worker. Return ONLY one valid JSON object starting with '{' and ending with '}' (no markdown fences, no surrounding prose) with fields: " +
		"status, summary, findings (path, lines, symbol, claim, verified), recommendations, gaps. " +
		"For doc mode also include doc_updates mapping EVERY editable (protected=false) section_id to full replacement Markdown " +
		"following doc-craft (first-screen conclusion, heading depth <= 3, tables <= 12x6, compact self-contained SVG cards with zero external URLs). " +
		"In doc mode the host, not you, writes doc_updates to the document after you return, then reads them back and runs doc_gate: " +
		"never report the missing write, revision or readback channel as a failure or gap; status reflects whether doc_updates is complete. " +
		l2OutboundRedactionGuidance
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
