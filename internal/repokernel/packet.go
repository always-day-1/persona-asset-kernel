package repokernel

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/assertion"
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
	PlanBinding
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
	allowedNorm := make([]string, 0, len(req.AllowedPaths))
	var bound *assertion.Binding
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
		if bound != nil {
			r.PlanID, r.AssertionsSHA256 = bound.PlanID, bound.Fingerprint
		}
		clean, _ := receipt.RedactWithPolicy(r, k.receiptPolicy())
		if bundleID != "" && root != "" {
			k.recordBundlePacket(bundleID, root, taskID, clean, allowedNorm)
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
	if len(gates) == 0 && req.PlanID == "" && len(req.PreRegisteredAssertions) == 0 && req.AssertionsSHA256 == "" {
		return finalize(receipt.ControlPlaneReceipt{
			Status:         receipt.StatusPolicyDenied,
			GateSummary:    "MISSING_GATES",
			ErrorCodes:     []string{"EXECUTABLE_GATES_REQUIRED"},
			NextActionType: receipt.NextActionConfirmPolicy,
		})
	}
	if len(gates) > packet.MaxContractItems || k.validateRecipes(gates) != nil {
		return finalize(receipt.ControlPlaneReceipt{
			Status: receipt.StatusPolicyDenied, GateSummary: "GATE_POLICY_DENIED",
			ErrorCodes: []string{"GATE_COMMAND_DENIED"}, NextActionType: receipt.NextActionConfirmPolicy,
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

	var err error
	root, err = k.authorizedRepo(ctx, req.Worktree)
	if err != nil {
		return finalize(receipt.ControlPlaneReceipt{
			Status:         receipt.StatusPolicyDenied,
			GateSummary:    "WORKTREE_DENIED",
			ErrorCodes:     []string{"WORKTREE_DENIED"},
			NextActionType: receipt.NextActionConfirmPolicy,
		})
	}
	unlock := k.lockWorktree(root)
	defer unlock()
	if k.uncertain(root) {
		return finalize(repoFailure(errUncertain.Error()))
	}
	for _, path := range req.AllowedPaths {
		full, joinErr := safeJoin(root, path)
		if joinErr == nil {
			if info, err := os.Lstat(full); err == nil && !info.IsDir() && !regularFile(info) {
				joinErr = errScope
			}
		}
		if joinErr != nil && linkAncestor(root, path) {
			return finalize(receipt.ControlPlaneReceipt{
				Status: receipt.StatusPolicyDenied, GateSummary: "SYMLINK_IN_SCOPE",
				ErrorCodes: []string{"SNAPSHOT_SYMLINK_IN_SCOPE"}, NextActionType: receipt.NextActionConfirmPolicy,
			})
		}
		if joinErr != nil || path != strings.TrimSpace(path) || normalizeRelPath(path) == "" {
			return finalize(receipt.ControlPlaneReceipt{
				Status: receipt.StatusPolicyDenied, GateSummary: "PATH_TRAVERSAL_BLOCKED",
				ErrorCodes: []string{"PATH_TRAVERSAL_DENIED"}, NextActionType: receipt.NextActionConfirmPolicy,
			})
		}
		allowedNorm = append(allowedNorm, normalizeRelPath(path))
	}

	var denied *receipt.ControlPlaneReceipt
	if bound, denied = k.bindPlan(req.PlanBinding, root, allowedNorm, contract.Invariants); denied != nil {
		return finalize(*denied)
	}
	if len(gates) == 0 && (bound == nil || bound.Required() == 0) {
		return finalize(receipt.ControlPlaneReceipt{
			Status:         receipt.StatusPolicyDenied,
			GateSummary:    "MISSING_GATES",
			ErrorCodes:     []string{"EXECUTABLE_GATES_REQUIRED"},
			NextActionType: receipt.NextActionConfirmPolicy,
		})
	}
	snap, err := k.takeSnapshot(ctx, root)
	if err != nil {
		return finalize(receipt.ControlPlaneReceipt{
			Status:         receipt.StatusError,
			GateSummary:    "GIT_DIFF_CHECK_FAILED",
			ErrorCodes:     []string{"GIT_DIFF_FAILED"},
			NextActionType: receipt.NextActionEscalateInnerBrain,
		})
	}
	if snap.linkInScope(allowedNorm) {
		return finalize(receipt.ControlPlaneReceipt{
			Status: receipt.StatusPolicyDenied, GateSummary: "SYMLINK_IN_SCOPE",
			ErrorCodes: []string{"SNAPSHOT_SYMLINK_IN_SCOPE"}, NextActionType: receipt.NextActionConfirmPolicy,
		})
	}
	if bundleID != "" {
		if bErr := k.openBundle(bundleID, snap); bErr != nil {
			return finalize(receipt.ControlPlaneReceipt{
				Status:         receipt.StatusPolicyDenied,
				GateSummary:    "BUNDLE_WORKTREE_MISMATCH",
				ErrorCodes:     []string{"BUNDLE_WORKTREE_MISMATCH"},
				NextActionType: receipt.NextActionConfirmPolicy,
			})
		}
	}
	view := repoSnapshotView{before: snap, after: snap.edit()}

	maxTurns := req.MaxTurns
	if maxTurns <= 0 {
		maxTurns = k.cfg.DefaultMaxTurns
	}
	if maxTurns <= 0 || maxTurns > config.HardMaxTurns {
		maxTurns = config.HardMaxTurns
	}

	// A worktree session iterates internally; the kernel allows up to two
	// repair sessions, each fed the previous gate verdict. How many fit is
	// derived from the session timeout rather than fixed, so raising the
	// timeout cannot push a packet past the transport budget and have the
	// caller read a truncated frame instead of a receipt.
	agent := k.agentPacket(req.Pool)
	agentSeconds := 0
	if agent {
		agentSeconds = k.cfg.InnerLLM.Pools[req.Pool].AgentTimeoutSeconds
		if fits := config.TransportBudgetSeconds / max(agentSeconds, 1); agentSeconds > 0 && fits < maxTurns {
			maxTurns = max(fits, 1)
		}
	}
	reverted := 0

	maxDiffLines := req.MaxDiffLines
	if maxDiffLines <= 0 {
		maxDiffLines = k.cfg.MaxDiffLines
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
	if bound != nil {
		contractBrief["pre_registered_assertions"] = bound.Assertions
	}

	packetStart := time.Now()
	var prevErrorCodes []string
	var lastGateSummary string
	var lastGateFeedback string
	var diagnostic *receipt.GateDiagnostic
	var executedTraceTags []string
	var matrix []receipt.AssertionRow
	turnsUsed := 0
	diffFilesCount := 0
	baseCtxAudit, _ := llm.TraceAuditFromContext(ctx)

	batch := &gateBatch{}
	defer batch.close()
	for turn := 1; turn <= maxTurns; turn++ {
		diagnostic = nil
		turnsUsed = turn
		// Build objects never outlive one turn.
		batch.reset()
		traceTag := fmt.Sprintf("%s/turn-%d", taskID, turn)
		var next *wtSnapshot
		sessionOK := true
		if agent {
			session, resp, callErr := k.agentEdit(ctx, view, allowedNorm, gates, llm.CompletionRequest{
				Pool: req.Pool, TraceTag: traceTag, SystemPrompt: agentSystemPrompt,
				UserPrompt: k.agentPrompt(req, allowedNorm, contractBrief, gates, turn, maxTurns, prevErrorCodes, lastGateFeedback),
			})
			attempts.Add(resp, callErr)
			if session.next == nil {
				status, errCode := classifyLLMError(callErr)
				if callErr == nil {
					status, errCode = receipt.StatusError, "AGENT_HARVEST_FAILED"
				}
				return finalize(receipt.ControlPlaneReceipt{
					Status: status, GateSummary: "INNER_AGENT_BLOCKED", ErrorCodes: []string{errCode},
					Metrics: receipt.Metrics{Turns: turnsUsed}, NextActionType: receipt.NextActionConfirmPolicy,
				})
			}
			if sessionOK = callErr == nil; sessionOK {
				executedTraceTags = append(executedTraceTags, traceTag)
			}
			reverted += session.reverted
			next = session.next
		} else {
			fileContext, sliceAudit := view.after.fileContext(allowedNorm, req.Intent+" "+req.SpecRef, 24576, 114688)
			if baseCtxAudit.ArtifactSHA256 != "" {
				sliceAudit.ArtifactSHA256 = baseCtxAudit.ArtifactSHA256
			}
			turnCtx := llm.WithTraceAudit(ctx, sliceAudit)
			promptPayload, _ := json.Marshal(map[string]any{
				"intent":                 req.Intent,
				"spec_ref":               req.SpecRef,
				"allowed_paths":          allowedNorm,
				"files":                  fileContext,
				"acceptance_contract":    contractBrief,
				"previous_error_codes":   prevErrorCodes,
				"previous_gate_feedback": lastGateFeedback,
				"turn":                   turn,
				"max_turns":              maxTurns,
			})
			resp, callErr := k.llm.Complete(turnCtx, llm.CompletionRequest{
				FormatFeedback: func(raw string) string {
					if plan, err := decodeRepoPlan(raw); err != nil || plan.Edits == nil {
						return "edits must be an array of edit objects"
					}
					return ""
				},
				Pool:       req.Pool,
				TraceTag:   traceTag,
				TraceAudit: &sliceAudit,
				SystemPrompt: `Return only {"edits":[{"path":"rel/path","replacements":[{"old":"exact text","new":"replacement"}]}]}. ` +
					`Use "content" instead of replacements for new files. Batch dependent edits in one turn within allowed_paths. ` +
					"Meet every acceptance_contract item. Repair previous_gate_feedback against the current files.",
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

			next = view.after.edit()
			replacementFailed := false
			for _, ed := range plan.Edits {
				rel := normalizeRelPath(ed.Path)
				if _, err := safeJoin(root, ed.Path); err != nil || ed.Path != strings.TrimSpace(ed.Path) || !pathAllowed(rel, allowedNorm) {
					return finalize(receipt.ControlPlaneReceipt{
						Status:         receipt.StatusOutOfBoundsReverted,
						GateSummary:    "PATH_TRAVERSAL_BLOCKED",
						ErrorCodes:     []string{receipt.CodeOutOfBoundsReverted, "PATH_TRAVERSAL_DENIED"},
						Metrics:        receipt.Metrics{Turns: turnsUsed},
						NextActionType: receipt.NextActionEscalateInnerBrain,
					})
				}
				state := next.files[rel]
				finalContent := ed.Content
				if len(ed.Replacements) > 0 {
					if !state.exists {
						prevErrorCodes = []string{"REPLACEMENT_TARGET_MISSING"}
						lastGateSummary = "REPLACEMENT_APPLY_FAIL"
						lastGateFeedback = fmt.Sprintf("file not found for replacement: %s", ed.Path)
						replacementFailed = true
						break
					}
					updated := string(state.data)
					for _, rep := range ed.Replacements {
						if rep.Old == "" || !strings.Contains(updated, rep.Old) {
							prevErrorCodes = []string{"REPLACEMENT_TEXT_NOT_FOUND"}
							lastGateSummary = "REPLACEMENT_APPLY_FAIL"
							lastGateFeedback = fmt.Sprintf("old snippet not found in %s", ed.Path)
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
				if !state.exists {
					state.mode = 0o644
				}
				state.exists, state.data = true, []byte(finalContent)
				next.files[rel] = state
			}
			if replacementFailed {
				continue
			}
		}

		view.after = next
		changes := view.changes()
		diffFilesCount = len(changes)

		// Legacy forbidden_patterns: whole-content deny on changed files.
		for _, ch := range changes {
			for _, re := range forbiddenRegexes {
				if ch.AfterExists && re.MatchString(ch.After) {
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
		cache := gateCache{}
		for _, gate := range gates {
			gRes, runErr := k.contractGate(ctx, batch, cache, view.after, gate)
			if runErr != nil {
				return finalize(repoFailure(gRes.RuleCodes[0]))
			}
			if gRes.Passed && gRes.ExitCode == 0 {
				passedGates++
			} else {
				if diagnostic == nil {
					diagnostic = gRes.Diagnostic
				}
				failedCodes = append(failedCodes, "GATE_FAILED:"+packet.CodeID(gate.ID))
				failedCodes = append(failedCodes, gRes.RuleCodes...)
				if gRes.Diagnostic != nil {
					feedback, _ := json.Marshal(gRes.Diagnostic)
					gateNotes = append(gateNotes, string(feedback))
				}
			}
		}

		contractViolations := contract.CheckMustChange(changes)
		content := scopedContent{view, allowedNorm}
		contractViolations = append(contractViolations, contract.CheckInvariants(content)...)

		// The kernel judges every registered assertion itself on the exact
		// tree it would publish; the receipt carries the matrix, never content.
		var assertionCodes []string
		assertionSummary := ""
		if bound != nil {
			var evalErr error
			matrix, evalErr = k.evaluatePlan(ctx, taskID, batch, bound, content, changes, cache)
			if evalErr != nil {
				return finalize(planFailure(evalErr))
			}
			assertionCodes = bound.Blocking(matrix)
			if diagnostic == nil {
				diagnostic = cache.requiredDiagnostic(bound)
				if diagnostic != nil {
					feedback, _ := json.Marshal(diagnostic)
					gateNotes = append(gateNotes, string(feedback))
				}
			}
			assertionSummary = "," + assertion.Summary(matrix)
		}

		// An unfinished session is never sealed: its delta has no successful
		// trace attempt to bind, so the next session confirms it.
		if passedGates == len(gates) && len(contractViolations) == 0 && len(assertionCodes) == 0 && sessionOK {
			// The artifact digest covers the bytes on disk after gates; it is
			// witnessed and bound before OK, and any failure blocks OK.
			var bindErr error
			publishErr := view.publish(ctx, changes, func() error {
				binding, bindErr = sealRepoArtifact(taskID, executedTraceTags, changes, attempts, k.cfg.InnerLLM.RequireAudit)
				return bindErr
			})
			if publishErr != nil {
				switch {
				case errors.Is(publishErr, errUncertain):
					k.quarantine(root)
					return finalize(repoFailure(errUncertain.Error()))
				case errors.Is(publishErr, errBaseChanged):
					return finalize(repoFailure(errBaseChanged.Error()))
				case bindErr == nil:
					return finalize(repoFailure("EDIT_WRITE_FAILED"))
				}
				return finalize(receipt.ControlPlaneReceipt{
					Status:         receipt.StatusError,
					GateSummary:    "ARTIFACT_AUDIT_FAILED",
					ErrorCodes:     []string{auditFailureCode(bindErr)},
					Metrics:        receipt.Metrics{Turns: turnsUsed},
					NextActionType: receipt.NextActionEscalateInnerBrain,
				})
			}
			return finalize(receipt.ControlPlaneReceipt{
				Status:           receipt.StatusOK,
				CheckpointSHA256: receipt.Checkpoint("repo", []any{req, k.cfg.Gates, k.cfg.InnerLLM, planFingerprint(bound)}, snap.fingerprint(), computeRepoArtifactSHA256(changes)),
				GateSummary:      fmt.Sprintf("PASS(gates=%d/%d,contract=%d%s%s)", passedGates, len(gates), contractItemCount(req.Contract), assertionSummary, revertedNote(reverted)),
				AssertionMatrix:  matrix,
				ErrorCodes:       []string{},
				Metrics:          receipt.Metrics{Turns: turnsUsed, DiffFilesCount: diffFilesCount},
				NextActionType:   receipt.NextActionReviewDraftPR,
			})
		}

		lastGateSummary = fmt.Sprintf("FAIL(gates=%d/%d,contract_violations=%d%s%s)", passedGates, len(gates), len(contractViolations), assertionSummary, revertedNote(reverted))
		prevErrorCodes = nil
		if passedGates < len(gates) {
			prevErrorCodes = append(prevErrorCodes, receipt.CodeGateFailed)
		}
		prevErrorCodes = append(prevErrorCodes, failedCodes...)
		prevErrorCodes = append(prevErrorCodes, violationCodes(contractViolations)...)
		prevErrorCodes = append(prevErrorCodes, assertionCodes...)
		if !sessionOK {
			prevErrorCodes = append(prevErrorCodes, "AGENT_SESSION_INCOMPLETE")
		}
		lastGateFeedback = strings.Join(gateNotes, "\n")
		if diagnostic != nil && diagnostic.RuleCode == "GATE_TIMEOUT" {
			break
		}
		// A session that would not fit in what is left of the transport budget
		// is not started at all, so the packet returns a usable receipt instead
		// of being cut off mid-session. Repeating a verdict is deliberately not
		// a reason to stop: the same coarse code can cover real progress from
		// one failing case to the next, and maxTurns already bounds the spend.
		// The budget is the transport contract measured from the first turn;
		// a caller that imposed its own deadline tightens it further. A
		// caller-supplied deadline alone is not enough: the control plane
		// serves a packet without one, which left this guard inert.
		if turn < maxTurns {
			elapsed := time.Since(packetStart)
			remaining := config.TransportBudgetSeconds*time.Second - elapsed
			if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < remaining {
				remaining = time.Until(deadline)
			}
			if remaining < elapsed/time.Duration(turn) {
				prevErrorCodes = append(prevErrorCodes, "PACKET_BUDGET_EXHAUSTED")
				break
			}
		}
	}

	// Never return OK when gates or contract checks did not pass.
	return finalize(receipt.ControlPlaneReceipt{
		Status:          receipt.StatusGateFailed,
		GateSummary:     lastGateSummary,
		Diagnostic:      diagnostic,
		ErrorCodes:      prevErrorCodes,
		AssertionMatrix: matrix,
		Metrics:         receipt.Metrics{Turns: turnsUsed, DiffFilesCount: diffFilesCount},
		NextActionType:  receipt.NextActionFixGate,
	})
}

// revertedNote counts session edits outside allowed_paths that were dropped.
func revertedNote(n int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf(",reverted=%d", n)
}

func planFingerprint(bound *assertion.Binding) string {
	if bound == nil {
		return ""
	}
	return bound.Fingerprint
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
func (snap *wtSnapshot) fingerprint() string {
	digests := make(map[string]string, len(snap.files)+len(snap.links))
	for path, state := range snap.files {
		digests[path] = fmt.Sprintf("%o:%x", state.mode, sha256.Sum256(state.data))
	}
	for path, target := range snap.links {
		digests[path] = fmt.Sprintf("link:%x", sha256.Sum256([]byte(target)))
	}
	return receipt.Checkpoint("tree", snap.root, digests, "")
}

func sealRepoArtifact(taskID string, traceTags []string, changes []packet.Change, attempts llm.AttemptTally, required bool) (string, error) {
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
	return bindArtifact(traceTags, artSHA, attempts, required)
}

// bindArtifact strictly binds artSHA to traceTags and reports the binding
// state; a disabled trace is not an error.
func bindArtifact(traceTags []string, artSHA string, attempts llm.AttemptTally, required bool) (string, error) {
	if err := attempts.BindTraceArtifacts(traceTags, artSHA, required); err != nil {
		if !required && errors.Is(err, llm.ErrTraceDisabled) {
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
	if code := llm.AuditFailureCode(err); code != "" {
		return receipt.StatusError, code
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "POLICY_DENIED"):
		return receipt.StatusPolicyDenied, "INNER_LLM_POOL_DENIED"
	case strings.Contains(msg, "AUDIT_WITNESS"):
		return receipt.StatusError, "AUDIT_WITNESS_FAILED"
	// A transport-level success whose body failed the format contract, a
	// session the deadline cut short and a session that ran out of turns are
	// three different defects. Reporting them as one call failure is what made
	// the round-03 error codes unattributable.
	case strings.Contains(msg, "INNER_OUTPUT_INVALID"):
		return receipt.StatusError, "INNER_OUTPUT_INVALID"
	case errors.Is(err, context.DeadlineExceeded):
		return receipt.StatusError, "INNER_AGENT_DEADLINE_EXCEEDED"
	case errors.Is(err, context.Canceled):
		return receipt.StatusError, "INNER_AGENT_CANCELLED"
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

func repoFailure(code string) receipt.ControlPlaneReceipt {
	return receipt.ControlPlaneReceipt{
		Status: receipt.StatusError, GateSummary: code,
		ErrorCodes: []string{code}, NextActionType: receipt.NextActionEscalateInnerBrain,
	}
}
