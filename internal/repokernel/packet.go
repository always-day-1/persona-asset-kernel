package repokernel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/packet"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
)

type RepoExecPacketRequest struct {
	TaskID            string   `json:"task_id"`
	BundleID          string   `json:"bundle_id,omitempty"`
	Intent            string   `json:"intent"`
	Worktree          string   `json:"worktree"`
	AllowedPaths      []string `json:"allowed_paths"`
	SpecRef           string   `json:"spec_ref,omitempty"`
	RequiredGates     []string `json:"required_gates,omitempty"`
	MaxTurns          int      `json:"max_turns,omitempty"`
	ForbiddenPatterns []string `json:"forbidden_patterns,omitempty"`
	MaxDiffLines      int      `json:"max_diff_lines,omitempty"`
	Pool              string   `json:"pool,omitempty"`

	packet.Contract
}

type textReplacement struct {
	Old string `json:"old"`
	New string `json:"new"`
}

type repoLLMPlan struct {
	Edits []struct {
		Path         string            `json:"path"`
		Content      string            `json:"content,omitempty"`
		Replacements []textReplacement `json:"replacements,omitempty"`
	} `json:"edits"`
}

func (k *Kernel) receiptPolicy() receipt.Policy {
	return receipt.Policy{AllowedArtifactHosts: k.cfg.Receipt.AllowedArtifactHosts}
}

func violationCodes(vs []packet.Violation) []string {
	out := make([]string, 0, len(vs))
	for _, v := range vs {
		out = append(out, v.ErrorCode())
	}
	return out
}

// packetGates merges legacy required_gates with contract executable_gates.
func packetGates(req RepoExecPacketRequest) []packet.ExecutableGate {
	var gates []packet.ExecutableGate
	for i, g := range req.RequiredGates {
		if strings.TrimSpace(g) == "" {
			continue
		}
		gates = append(gates, packet.ExecutableGate{ID: fmt.Sprintf("required-%d", i+1), Command: g})
	}
	return append(gates, req.ExecutableGates...)
}

// ExecPacket executes a bounded inner-model code change inside a git worktree
// under an acceptance contract:
//   - short stateless sessions (max_turns <= 3)
//   - the packet delta is measured against a snapshot taken at packet start,
//     so earlier packets of a bundle and pre-existing edits are not attributed
//   - out-of-bounds paths are reverted (OUT_OF_BOUNDS_REVERTED)
//   - must_not patterns over added lines are a hard deny with full revert
//   - executable gates run with byproduct isolation; must_change and
//     invariants are checked after gates; OK only when every check passes
//   - the result is a strictly redacted ControlPlaneReceipt.
func (k *Kernel) ExecPacket(ctx context.Context, req RepoExecPacketRequest) receipt.ControlPlaneReceipt {
	start := time.Now()
	taskID := strings.TrimSpace(req.TaskID)
	if taskID == "" {
		taskID = fmt.Sprintf("repo-%d", start.UnixMilli())
	}
	bundleID := strings.TrimSpace(req.BundleID)

	var root string
	var attempts llm.AttemptTally
	binding := receipt.BindingNone
	finalize := func(r receipt.ControlPlaneReceipt) receipt.ControlPlaneReceipt {
		r.SchemaVersion = receipt.SchemaVersion
		r.TaskID = taskID
		r.Domain = "repo"
		r.Metrics.DurationMs = time.Since(start).Milliseconds()
		if r.Status != receipt.StatusOK && binding == receipt.BindingBound {
			binding = receipt.BindingNone
		}
		r.Audit = packetAudit(attempts, binding)
		clean, _ := receipt.RedactWithPolicy(r, k.receiptPolicy())
		if bundleID != "" && root != "" {
			k.recordBundlePacket(bundleID, root, taskID, clean.Status, clean.Audit.ArtifactBinding)
		}
		return clean
	}

	if strings.TrimSpace(req.Intent) == "" || strings.TrimSpace(req.Worktree) == "" {
		return finalize(receipt.ControlPlaneReceipt{
			Status:         receipt.StatusError,
			GateSummary:    "INVALID_INPUT",
			ErrorCodes:     []string{"REPO_PACKET_INVALID_INPUT"},
			NextActionType: receipt.NextActionEscalateInnerBrain,
		})
	}
	if len(req.AllowedPaths) == 0 {
		return finalize(receipt.ControlPlaneReceipt{
			Status:         receipt.StatusPolicyDenied,
			GateSummary:    "MISSING_ALLOWED_PATHS",
			ErrorCodes:     []string{"ALLOWED_PATHS_REQUIRED"},
			NextActionType: receipt.NextActionConfirmPolicy,
		})
	}
	contract, cErr := req.Contract.Compile()
	if cErr != nil {
		return finalize(receipt.ControlPlaneReceipt{
			Status:         receipt.StatusPolicyDenied,
			GateSummary:    "CONTRACT_INVALID",
			ErrorCodes:     []string{packet.CodeContractInvalid},
			NextActionType: receipt.NextActionConfirmPolicy,
		})
	}
	gates := packetGates(req)
	if len(gates) == 0 {
		return finalize(receipt.ControlPlaneReceipt{
			Status:         receipt.StatusPolicyDenied,
			GateSummary:    "MISSING_GATES",
			ErrorCodes:     []string{"EXECUTABLE_GATES_REQUIRED"},
			NextActionType: receipt.NextActionConfirmPolicy,
		})
	}
	if bundleID != "" && !bundleIDPattern.MatchString(bundleID) {
		bundleID = ""
		return finalize(receipt.ControlPlaneReceipt{
			Status:         receipt.StatusPolicyDenied,
			GateSummary:    "CONTRACT_INVALID",
			ErrorCodes:     []string{packet.CodeContractInvalid, "BUNDLE_ID_INVALID"},
			NextActionType: receipt.NextActionConfirmPolicy,
		})
	}
	if k.llm == nil {
		return finalize(receipt.ControlPlaneReceipt{
			Status:         receipt.StatusPolicyDenied,
			GateSummary:    "INNER_LLM_MISSING",
			ErrorCodes:     []string{"INNER_LLM_UNCONFIGURED"},
			NextActionType: receipt.NextActionConfirmPolicy,
		})
	}

	worktreeAbs, err := filepath.Abs(req.Worktree)
	if err == nil {
		root = gitTopLevel(ctx, worktreeAbs)
	}
	if root == "" {
		return finalize(receipt.ControlPlaneReceipt{
			Status:         receipt.StatusError,
			GateSummary:    "NOT_A_GIT_WORKTREE",
			ErrorCodes:     []string{"INVALID_GIT_WORKTREE"},
			NextActionType: receipt.NextActionConfirmPolicy,
		})
	}
	if resolved, rErr := filepath.EvalSymlinks(root); rErr == nil {
		root = resolved
	}
	unlock := k.lockWorktree(root)
	defer unlock()

	if bundleID != "" {
		if bErr := k.openBundle(ctx, bundleID, root); bErr != nil {
			return finalize(receipt.ControlPlaneReceipt{
				Status:         receipt.StatusPolicyDenied,
				GateSummary:    "BUNDLE_WORKTREE_MISMATCH",
				ErrorCodes:     []string{"BUNDLE_WORKTREE_MISMATCH"},
				NextActionType: receipt.NextActionConfirmPolicy,
			})
		}
	}

	snap, err := takeSnapshot(ctx, root)
	if err != nil {
		return finalize(receipt.ControlPlaneReceipt{
			Status:         receipt.StatusError,
			GateSummary:    "GIT_DIFF_CHECK_FAILED",
			ErrorCodes:     []string{"GIT_DIFF_FAILED"},
			NextActionType: receipt.NextActionEscalateInnerBrain,
		})
	}

	maxTurns := req.MaxTurns
	if maxTurns <= 0 {
		maxTurns = k.cfg.DefaultMaxTurns
	}
	if maxTurns <= 0 || maxTurns > config.HardMaxTurns {
		maxTurns = config.HardMaxTurns
	}

	maxDiffLines := req.MaxDiffLines
	if maxDiffLines <= 0 {
		maxDiffLines = k.cfg.MaxDiffLines
	}

	allowedNorm := make([]string, 0, len(req.AllowedPaths))
	for _, p := range req.AllowedPaths {
		np := normalizeRelPath(p)
		if np != "" {
			allowedNorm = append(allowedNorm, np)
		}
	}

	var forbiddenRegexes []*regexp.Regexp
	for _, pat := range req.ForbiddenPatterns {
		if strings.TrimSpace(pat) == "" {
			continue
		}
		re, rErr := regexp.Compile(pat)
		if rErr != nil {
			return finalize(receipt.ControlPlaneReceipt{
				Status:         receipt.StatusError,
				GateSummary:    "INVALID_FORBIDDEN_PATTERN",
				ErrorCodes:     []string{"INVALID_FORBIDDEN_PATTERN"},
				NextActionType: receipt.NextActionConfirmPolicy,
			})
		}
		forbiddenRegexes = append(forbiddenRegexes, re)
	}

	gateIDs := make([]string, 0, len(gates))
	for _, g := range gates {
		gateIDs = append(gateIDs, g.ID)
	}
	contractBrief := map[string]any{
		"must_change": req.MustChange,
		"must_not":    req.MustNot,
		"invariants":  req.Invariants,
		"gates":       gateIDs,
	}

	var prevErrorCodes []string
	var lastGateSummary string
	var lastGateExcerpt string
	var executedTraceTags []string
	turnsUsed := 0
	diffFilesCount := 0
	baseCtxAudit, _ := llm.TraceAuditFromContext(ctx)

	for turn := 1; turn <= maxTurns; turn++ {
		turnsUsed = turn
		fileContext, sliceAudit := loadAllowedFileContextWithAudit(root, allowedNorm, req.Intent+" "+req.SpecRef, 24576, 114688)
		if baseCtxAudit.ArtifactSHA256 != "" {
			sliceAudit.ArtifactSHA256 = baseCtxAudit.ArtifactSHA256
		}
		traceTag := fmt.Sprintf("%s/turn-%d", taskID, turn)
		turnCtx := llm.WithTraceAudit(ctx, sliceAudit)
		promptPayload, _ := json.Marshal(map[string]any{
			"intent":               req.Intent,
			"spec_ref":             req.SpecRef,
			"allowed_paths":        allowedNorm,
			"files":                fileContext,
			"acceptance_contract":  contractBrief,
			"previous_error_codes": prevErrorCodes,
			"previous_gate_output": lastGateExcerpt,
			"turn":                 turn,
			"max_turns":            maxTurns,
		})
		resp, callErr := k.llm.Complete(turnCtx, llm.CompletionRequest{
			Pool:       req.Pool,
			TraceTag:   traceTag,
			TraceAudit: &sliceAudit,
			SystemPrompt: "You are a bounded code executor inside an asset kernel. " +
				"Return ONLY JSON matching {\"edits\":[{\"path\":\"rel/path\",\"content\":\"full file content\"}]} " +
				"OR targeted search-replace {\"edits\":[{\"path\":\"rel/path\",\"replacements\":[{\"old\":\"exact old text\",\"new\":\"new text\"}]}]}. " +
				"Modify ONLY files within allowed_paths. Satisfy every acceptance_contract item: change each must_change path, " +
				"never add lines matching must_not, and keep invariant counts unchanged. Prefer replacements for minimal surgical edits on existing files.",
			UserPrompt: string(promptPayload),
		})
		attempts.Add(resp, callErr)
		if callErr != nil {
			status, errCode := classifyLLMError(callErr)
			return finalize(receipt.ControlPlaneReceipt{
				Status:         status,
				GateSummary:    "INNER_LLM_BLOCKED",
				ErrorCodes:     []string{errCode},
				Metrics:        receipt.Metrics{Turns: turnsUsed},
				NextActionType: receipt.NextActionConfirmPolicy,
			})
		}
		executedTraceTags = append(executedTraceTags, traceTag)

		plan, parseErr := decodeRepoPlan(resp.Content)
		if parseErr != nil {
			prevErrorCodes = []string{"REPO_PLAN_INVALID_JSON"}
			lastGateSummary = "PLAN_PARSE_FAIL"
			continue
		}

		// Apply proposed edits inside worktree (preventing path traversal).
		replacementFailed := false
		for _, ed := range plan.Edits {
			fullPath, jErr := safeJoin(root, ed.Path)
			if jErr != nil {
				delta, _ := deltaSince(ctx, snap)
				restorePaths(ctx, snap, delta)
				return finalize(receipt.ControlPlaneReceipt{
					Status:         receipt.StatusOutOfBoundsReverted,
					GateSummary:    "PATH_TRAVERSAL_BLOCKED",
					ErrorCodes:     []string{receipt.CodeOutOfBoundsReverted, "PATH_TRAVERSAL_DENIED"},
					Metrics:        receipt.Metrics{Turns: turnsUsed},
					NextActionType: receipt.NextActionEscalateInnerBrain,
				})
			}
			if err := os.MkdirAll(filepath.Dir(fullPath), 0o755); err != nil {
				return finalize(receipt.ControlPlaneReceipt{
					Status:         receipt.StatusError,
					GateSummary:    "WRITE_EDIT_FAILED",
					ErrorCodes:     []string{"EDIT_WRITE_FAILED"},
					Metrics:        receipt.Metrics{Turns: turnsUsed},
					NextActionType: receipt.NextActionEscalateInnerBrain,
				})
			}
			finalContent := ed.Content
			if len(ed.Replacements) > 0 {
				origBytes, rErr := os.ReadFile(fullPath)
				if rErr != nil {
					prevErrorCodes = []string{"REPLACEMENT_TARGET_MISSING"}
					lastGateSummary = "REPLACEMENT_APPLY_FAIL"
					lastGateExcerpt = fmt.Sprintf("file not found for replacement: %s", ed.Path)
					replacementFailed = true
					break
				}
				updated := string(origBytes)
				for _, rep := range ed.Replacements {
					if rep.Old == "" || !strings.Contains(updated, rep.Old) {
						prevErrorCodes = []string{"REPLACEMENT_TEXT_NOT_FOUND"}
						lastGateSummary = "REPLACEMENT_APPLY_FAIL"
						lastGateExcerpt = fmt.Sprintf("old snippet not found in %s", ed.Path)
						replacementFailed = true
						break
					}
					updated = strings.Replace(updated, rep.Old, rep.New, 1)
				}
				if replacementFailed {
					break
				}
				finalContent = updated
			}
			if err := os.WriteFile(fullPath, []byte(finalContent), 0o644); err != nil {
				return finalize(receipt.ControlPlaneReceipt{
					Status:         receipt.StatusError,
					GateSummary:    "WRITE_EDIT_FAILED",
					ErrorCodes:     []string{"EDIT_WRITE_FAILED"},
					Metrics:        receipt.Metrics{Turns: turnsUsed},
					NextActionType: receipt.NextActionEscalateInnerBrain,
				})
			}
		}
		if replacementFailed {
			continue
		}

		// Deterministic post-edit check on the packet delta.
		delta, diffErr := deltaSince(ctx, snap)
		if diffErr != nil {
			return finalize(receipt.ControlPlaneReceipt{
				Status:         receipt.StatusError,
				GateSummary:    "GIT_DIFF_CHECK_FAILED",
				ErrorCodes:     []string{"GIT_DIFF_FAILED"},
				Metrics:        receipt.Metrics{Turns: turnsUsed},
				NextActionType: receipt.NextActionEscalateInnerBrain,
			})
		}

		var outOfBounds []string
		for _, f := range delta {
			if !pathAllowed(f, allowedNorm) {
				outOfBounds = append(outOfBounds, f)
			}
		}
		if len(outOfBounds) > 0 {
			restorePaths(ctx, snap, outOfBounds)
			remaining, _ := deltaSince(ctx, snap)
			return finalize(receipt.ControlPlaneReceipt{
				Status:         receipt.StatusOutOfBoundsReverted,
				GateSummary:    fmt.Sprintf("REVERTED(oob=%d)", len(outOfBounds)),
				ErrorCodes:     []string{receipt.CodeOutOfBoundsReverted},
				Metrics:        receipt.Metrics{Turns: turnsUsed, DiffFilesCount: len(remaining)},
				NextActionType: receipt.NextActionEscalateInnerBrain,
			})
		}
		diffFilesCount = len(delta)
		changes := changesSince(ctx, snap, delta)

		// Legacy forbidden_patterns: whole-content deny on changed files.
		for _, ch := range changes {
			for _, re := range forbiddenRegexes {
				if ch.AfterExists && re.MatchString(ch.After) {
					restorePaths(ctx, snap, delta)
					return finalize(receipt.ControlPlaneReceipt{
						Status:         receipt.StatusPolicyDenied,
						GateSummary:    "FORBIDDEN_PATTERN_REVERTED",
						ErrorCodes:     []string{"FORBIDDEN_PATTERN_BLOCKED"},
						Metrics:        receipt.Metrics{Turns: turnsUsed, DiffFilesCount: 0},
						NextActionType: receipt.NextActionEscalateInnerBrain,
					})
				}
			}
		}

		// must_not: hard deny over added lines, full revert.
		if vs := contract.CheckMustNot(changes); len(vs) > 0 {
			restorePaths(ctx, snap, delta)
			return finalize(receipt.ControlPlaneReceipt{
				Status:         receipt.StatusPolicyDenied,
				GateSummary:    fmt.Sprintf("MUST_NOT_REVERTED(hits=%d)", len(vs)),
				ErrorCodes:     violationCodes(vs),
				Metrics:        receipt.Metrics{Turns: turnsUsed, DiffFilesCount: 0},
				NextActionType: receipt.NextActionEscalateInnerBrain,
			})
		}

		// Diff line budget over the packet delta.
		if maxDiffLines > 0 {
			lines := 0
			for _, ch := range changes {
				lines += packet.LineDelta(ch.Before, ch.After)
			}
			if lines > maxDiffLines {
				return finalize(receipt.ControlPlaneReceipt{
					Status:         receipt.StatusBudgetExceeded,
					GateSummary:    fmt.Sprintf("DIFF_LIMIT_EXCEEDED(%d/%d)", lines, maxDiffLines),
					ErrorCodes:     []string{receipt.CodeBudgetExceeded, "DIFF_LINES_EXCEEDED"},
					Metrics:        receipt.Metrics{Turns: turnsUsed, DiffFilesCount: diffFilesCount},
					NextActionType: receipt.NextActionEscalateInnerBrain,
				})
			}
		}

		// Executable gates with byproduct isolation.
		passedGates := 0
		var failedCodes []string
		var gateNotes []string
		for _, gate := range gates {
			gRes, rawOut, _ := k.runGate(ctx, gateRun{
				worktree:       root,
				gate:           gate.Command,
				timeoutSeconds: gate.TimeoutSeconds,
				byproducts:     gate.ByproductGlobs,
				enforceScope:   true,
				allowed:        allowedNorm,
			})
			if gRes.Passed && gRes.ExitCode == 0 {
				passedGates++
			} else {
				failedCodes = append(failedCodes, gRes.RuleCodes...)
				excerpt := strings.TrimSpace(rawOut)
				if len(excerpt) > 1500 {
					excerpt = excerpt[len(excerpt)-1500:]
				}
				if excerpt != "" {
					gateNotes = append(gateNotes, fmt.Sprintf("[%s exit=%d]\n%s", gate.ID, gRes.ExitCode, excerpt))
				}
			}
		}

		// Contract checks on the final state (gates may legitimately format).
		delta, _ = deltaSince(ctx, snap)
		diffFilesCount = len(delta)
		changes = changesSince(ctx, snap, delta)
		contractViolations := contract.CheckMustChange(changes)
		contractViolations = append(contractViolations, contract.CheckInvariants(newRepoSnapshotView(ctx, snap, delta))...)
		if vs := contract.CheckMustNot(changes); len(vs) > 0 {
			restorePaths(ctx, snap, delta)
			return finalize(receipt.ControlPlaneReceipt{
				Status:         receipt.StatusPolicyDenied,
				GateSummary:    fmt.Sprintf("MUST_NOT_REVERTED(hits=%d)", len(vs)),
				ErrorCodes:     violationCodes(vs),
				Metrics:        receipt.Metrics{Turns: turnsUsed, DiffFilesCount: 0},
				NextActionType: receipt.NextActionEscalateInnerBrain,
			})
		}

		if passedGates == len(gates) && len(contractViolations) == 0 {
			// The artifact digest covers the bytes on disk after gates; it is
			// witnessed and bound before OK, and any failure blocks OK.
			var bindErr error
			binding, bindErr = sealRepoArtifact(taskID, executedTraceTags, changes)
			if bindErr != nil {
				return finalize(receipt.ControlPlaneReceipt{
					Status:         receipt.StatusError,
					GateSummary:    "ARTIFACT_AUDIT_FAILED",
					ErrorCodes:     []string{auditFailureCode(bindErr)},
					Metrics:        receipt.Metrics{Turns: turnsUsed, DiffFilesCount: diffFilesCount},
					NextActionType: receipt.NextActionEscalateInnerBrain,
				})
			}
			return finalize(receipt.ControlPlaneReceipt{
				Status:         receipt.StatusOK,
				GateSummary:    fmt.Sprintf("PASS(gates=%d/%d,contract=%d)", passedGates, len(gates), contractItemCount(req.Contract)),
				ErrorCodes:     []string{},
				Metrics:        receipt.Metrics{Turns: turnsUsed, DiffFilesCount: diffFilesCount},
				NextActionType: receipt.NextActionReviewDraftPR,
			})
		}

		lastGateSummary = fmt.Sprintf("FAIL(gates=%d/%d,contract_violations=%d)", passedGates, len(gates), len(contractViolations))
		prevErrorCodes = nil
		if passedGates < len(gates) {
			prevErrorCodes = append(prevErrorCodes, receipt.CodeGateFailed)
		}
		prevErrorCodes = append(prevErrorCodes, failedCodes...)
		prevErrorCodes = append(prevErrorCodes, violationCodes(contractViolations)...)
		lastGateExcerpt = strings.Join(gateNotes, "\n---\n")
	}

	// Never return OK when gates or contract checks did not pass.
	return finalize(receipt.ControlPlaneReceipt{
		Status:         receipt.StatusGateFailed,
		GateSummary:    lastGateSummary,
		ErrorCodes:     prevErrorCodes,
		Metrics:        receipt.Metrics{Turns: turnsUsed, DiffFilesCount: diffFilesCount},
		NextActionType: receipt.NextActionFixGate,
	})
}

func contractItemCount(c packet.Contract) int {
	return len(c.MustChange) + len(c.MustNot) + len(c.Invariants)
}

func countTextLines(s string) int {
	if s == "" {
		return 0
	}
	norm := strings.ReplaceAll(s, "\r\n", "\n")
	return len(strings.Split(strings.TrimSuffix(norm, "\n"), "\n"))
}

// sealRepoArtifact digests the accepted worktree changes, persists an
// in-domain read-back record when the witness directory is set, and strictly
// binds the digest to the packet's successful trace lines.
func sealRepoArtifact(taskID string, traceTags []string, changes []packet.Change) (string, error) {
	artSHA := computeRepoArtifactSHA256(changes)
	if artSHA == "" {
		return receipt.BindingFailed, errors.New("TRACE_ARTIFACT_BIND_FAILED: empty artifact digest")
	}
	if llm.WitnessEnabled() {
		type fileRec struct {
			Path        string `json:"path"`
			AfterExists bool   `json:"after_exists"`
			AfterSHA256 string `json:"after_sha256"`
		}
		w := &llm.InputWitness{}
		files := make([]fileRec, 0, len(changes))
		for _, ch := range changes {
			fr := fileRec{Path: ch.Path, AfterExists: ch.AfterExists}
			if ch.AfterExists {
				fr.AfterSHA256 = w.AddBlob([]byte(ch.After))
			}
			files = append(files, fr)
		}
		sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
		if _, err := llm.WriteWitnessRecord("repo_artifact", taskID, map[string]any{
			"schema":          "AssetKernelArtifactReadback.v1",
			"task_id":         taskID,
			"trace_tags":      traceTags,
			"artifact_sha256": artSHA,
			"files":           files,
		}, w.Blobs); err != nil {
			return receipt.BindingFailed, err
		}
	}
	return bindArtifact(traceTags, artSHA)
}

// bindArtifact strictly binds artSHA to traceTags and reports the binding
// state; a disabled trace is not an error.
func bindArtifact(traceTags []string, artSHA string) (string, error) {
	if _, err := llm.BindTraceArtifactsCount(traceTags, artSHA); err != nil {
		if errors.Is(err, llm.ErrTraceDisabled) {
			return receipt.BindingDisabled, nil
		}
		return receipt.BindingFailed, fmt.Errorf("TRACE_ARTIFACT_BIND_FAILED: %w", err)
	}
	return receipt.BindingBound, nil
}

func auditFailureCode(err error) string {
	if strings.Contains(err.Error(), "AUDIT_WITNESS") {
		return "AUDIT_WITNESS_FAILED"
	}
	return "TRACE_ARTIFACT_BIND_FAILED"
}

// classifyLLMError maps an inner-LLM call error to a receipt status and code.
func classifyLLMError(err error) (string, string) {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "POLICY_DENIED"):
		return receipt.StatusPolicyDenied, "INNER_LLM_POOL_DENIED"
	case strings.Contains(msg, "AUDIT_WITNESS"):
		return receipt.StatusError, "AUDIT_WITNESS_FAILED"
	}
	return receipt.StatusError, "INNER_LLM_CALL_FAILED"
}

func packetAudit(t llm.AttemptTally, binding string) *receipt.AuditStatus {
	return &receipt.AuditStatus{
		Level:           receipt.AuditLevelPacket,
		Attempts:        t.Total,
		AttemptsOK:      t.Total - t.Failed,
		AttemptsError:   t.Failed,
		ArtifactBinding: binding,
	}
}

// computeRepoArtifactSHA256 produces a deterministic SHA-256 over the final
// accepted worktree changes without recording any source text.
func computeRepoArtifactSHA256(changes []packet.Change) string {
	type fileDigest struct {
		Path        string `json:"path"`
		AfterExists bool   `json:"after_exists"`
		AfterSHA256 string `json:"after_sha256"`
	}
	items := make([]fileDigest, 0, len(changes))
	for _, ch := range changes {
		digest := ""
		if ch.AfterExists {
			digest = llm.SHA256Hex([]byte(ch.After))
		}
		items = append(items, fileDigest{
			Path:        ch.Path,
			AfterExists: ch.AfterExists,
			AfterSHA256: digest,
		})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Path < items[j].Path })
	raw, err := json.Marshal(items)
	if err != nil {
		return ""
	}
	return llm.SHA256Hex(raw)
}

var hintTokenRe = regexp.MustCompile(`[A-Za-z][A-Za-z0-9_/-]{2,}|[A-Z]{2,}-[0-9]+`)

func extractHintKeywords(hint string) []string {
	raw := hintTokenRe.FindAllString(hint, -1)
	seen := map[string]bool{}
	var out []string
	for _, tok := range raw {
		if len(tok) < 4 || seen[tok] {
			continue
		}
		seen[tok] = true
		out = append(out, tok)
		if len(out) >= 24 {
			break
		}
	}
	return out
}

func decodeRepoPlan(raw string) (repoLLMPlan, error) {
	cleaned := extractJSONPayload(raw)
	var plan repoLLMPlan
	if err := json.Unmarshal([]byte(cleaned), &plan); err != nil {
		return repoLLMPlan{}, err
	}
	return plan, nil
}

func extractJSONPayload(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.Index(s, "```json"); idx >= 0 {
		sub := s[idx+len("```json"):]
		if end := strings.Index(sub, "```"); end >= 0 {
			return strings.TrimSpace(sub[:end])
		}
	}
	if idx := strings.Index(s, "```"); idx >= 0 {
		sub := s[idx+len("```"):]
		if end := strings.Index(sub, "```"); end >= 0 {
			cand := strings.TrimSpace(sub[:end])
			if strings.HasPrefix(cand, "{") {
				return cand
			}
		}
	}
	first := strings.Index(s, "{")
	last := strings.LastIndex(s, "}")
	if first >= 0 && last > first {
		return strings.TrimSpace(s[first : last+1])
	}
	return s
}

func normalizeRelPath(p string) string {
	p = strings.TrimSpace(p)
	p = filepath.ToSlash(filepath.Clean(p))
	p = strings.TrimPrefix(p, "./")
	if p == "." || p == "" {
		return ""
	}
	return p
}

func pathAllowed(rel string, allowed []string) bool {
	norm := normalizeRelPath(rel)
	for _, a := range allowed {
		cleanA := strings.TrimSuffix(a, "/")
		if norm == cleanA || strings.HasPrefix(norm, cleanA+"/") {
			return true
		}
	}
	return false
}

func gitChangedFiles(ctx context.Context, worktree string) (tracked []string, untracked []string, err error) {
	// git diff --name-only covers unstaged tracked changes; --cached covers staged tracked changes.
	seenTracked := map[string]bool{}
	for _, args := range [][]string{
		{"-C", worktree, "-c", "core.quotePath=false", "diff", "--name-only"},
		{"-C", worktree, "-c", "core.quotePath=false", "diff", "--cached", "--name-only"},
	} {
		out, cmdErr := exec.CommandContext(ctx, "git", args...).Output()
		if cmdErr != nil {
			return nil, nil, cmdErr
		}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			f := normalizeRelPath(line)
			if f != "" && !seenTracked[f] {
				seenTracked[f] = true
				tracked = append(tracked, f)
			}
		}
	}
	out, cmdErr := exec.CommandContext(ctx, "git", "-C", worktree, "-c", "core.quotePath=false", "ls-files", "--others", "--exclude-standard").Output()
	if cmdErr != nil {
		return nil, nil, cmdErr
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := normalizeRelPath(line)
		if f != "" {
			untracked = append(untracked, f)
		}
	}
	return tracked, untracked, nil
}
