package repokernel

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
)

type RepoExecPacketRequest struct {
	TaskID            string   `json:"task_id"`
	Intent            string   `json:"intent"`
	Worktree          string   `json:"worktree"`
	AllowedPaths      []string `json:"allowed_paths"`
	SpecRef           string   `json:"spec_ref,omitempty"`
	RequiredGates     []string `json:"required_gates"`
	MaxTurns          int      `json:"max_turns,omitempty"`
	ForbiddenPatterns []string `json:"forbidden_patterns,omitempty"`
	MaxDiffLines      int      `json:"max_diff_lines,omitempty"`
	Pool              string   `json:"pool,omitempty"`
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

// ExecPacket executes a bounded inner-model code change inside a git worktree:
// - Enforces short stateless sessions (max_turns <= 3)
// - Runs git diff --name-only and untracked checks after edits
// - Automatically reverts out-of-bounds paths and reports OUT_OF_BOUNDS_REVERTED
// - Runs every required gate deterministically; strictly forbids OK on any gate failure
// - Returns a strictly redacted ControlPlaneReceipt v1.
func (k *Kernel) ExecPacket(ctx context.Context, req RepoExecPacketRequest) receipt.ControlPlaneReceipt {
	start := time.Now()
	taskID := strings.TrimSpace(req.TaskID)
	if taskID == "" {
		taskID = fmt.Sprintf("repo-%d", start.UnixMilli())
	}

	finalize := func(r receipt.ControlPlaneReceipt) receipt.ControlPlaneReceipt {
		r.SchemaVersion = receipt.SchemaVersionV1
		r.TaskID = taskID
		r.Domain = "repo"
		r.Metrics.DurationMs = time.Since(start).Milliseconds()
		clean, _ := receipt.RedactForControlPlane(r)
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
	if k.llm == nil {
		return finalize(receipt.ControlPlaneReceipt{
			Status:         receipt.StatusPolicyDenied,
			GateSummary:    "INNER_LLM_MISSING",
			ErrorCodes:     []string{"INNER_LLM_UNCONFIGURED"},
			NextActionType: receipt.NextActionConfirmPolicy,
		})
	}

	worktreeAbs, err := filepath.Abs(req.Worktree)
	if err != nil || gitTopLevel(ctx, worktreeAbs) == "" {
		return finalize(receipt.ControlPlaneReceipt{
			Status:         receipt.StatusError,
			GateSummary:    "NOT_A_GIT_WORKTREE",
			ErrorCodes:     []string{"INVALID_GIT_WORKTREE"},
			NextActionType: receipt.NextActionConfirmPolicy,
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

	var prevErrorCodes []string
	var lastGateSummary string
	var lastGateExcerpt string
	turnsUsed := 0
	diffFilesCount := 0

	for turn := 1; turn <= maxTurns; turn++ {
		turnsUsed = turn
		fileContext := loadAllowedFileContext(worktreeAbs, allowedNorm, req.Intent+" "+req.SpecRef, 24576, 114688)
		promptPayload, _ := json.Marshal(map[string]any{
			"intent":               req.Intent,
			"spec_ref":             req.SpecRef,
			"allowed_paths":        allowedNorm,
			"files":                fileContext,
			"required_gates":       req.RequiredGates,
			"previous_error_codes": prevErrorCodes,
			"previous_gate_output": lastGateExcerpt,
			"turn":                 turn,
			"max_turns":            maxTurns,
		})
		resp, callErr := k.llm.Complete(ctx, llm.CompletionRequest{
			Pool: req.Pool,
			SystemPrompt: "You are a bounded code executor inside an asset kernel. " +
				"Return ONLY JSON matching {\"edits\":[{\"path\":\"rel/path\",\"content\":\"full file content\"}]} " +
				"OR targeted search-replace {\"edits\":[{\"path\":\"rel/path\",\"replacements\":[{\"old\":\"exact old text\",\"new\":\"new text\"}]}]}. " +
				"Modify ONLY files within allowed_paths. Prefer replacements for minimal surgical edits on existing files.",
			UserPrompt: string(promptPayload),
		})
		if callErr != nil {
			errCode := "INNER_LLM_CALL_FAILED"
			status := receipt.StatusError
			if strings.Contains(callErr.Error(), "POLICY_DENIED") {
				errCode = "INNER_LLM_POOL_DENIED"
				status = receipt.StatusPolicyDenied
			}
			return finalize(receipt.ControlPlaneReceipt{
				Status:         status,
				GateSummary:    "INNER_LLM_BLOCKED",
				ErrorCodes:     []string{errCode},
				Metrics:        receipt.Metrics{Turns: turnsUsed},
				NextActionType: receipt.NextActionConfirmPolicy,
			})
		}

		plan, parseErr := decodeRepoPlan(resp.Content)
		if parseErr != nil {
			prevErrorCodes = []string{"REPO_PLAN_INVALID_JSON"}
			lastGateSummary = "PLAN_PARSE_FAIL"
			continue
		}

		// Apply proposed edits inside worktree (preventing path traversal).
		replacementFailed := false
		for _, ed := range plan.Edits {
			fullPath, jErr := safeJoin(worktreeAbs, ed.Path)
			if jErr != nil {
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

		// Deterministic post-edit check: git diff --name-only + untracked files.
		trackedChanged, untracked, diffErr := gitChangedFiles(ctx, worktreeAbs)
		if diffErr != nil {
			return finalize(receipt.ControlPlaneReceipt{
				Status:         receipt.StatusError,
				GateSummary:    "GIT_DIFF_CHECK_FAILED",
				ErrorCodes:     []string{"GIT_DIFF_FAILED"},
				Metrics:        receipt.Metrics{Turns: turnsUsed},
				NextActionType: receipt.NextActionEscalateInnerBrain,
			})
		}

		var outTracked, outUntracked []string
		for _, f := range trackedChanged {
			if !pathAllowed(f, allowedNorm) {
				outTracked = append(outTracked, f)
			}
		}
		for _, f := range untracked {
			if !pathAllowed(f, allowedNorm) {
				outUntracked = append(outUntracked, f)
			}
		}

		if len(outTracked) > 0 || len(outUntracked) > 0 {
			_ = revertFiles(ctx, worktreeAbs, outTracked, outUntracked)
			remainingTracked, remainingUntracked, _ := gitChangedFiles(ctx, worktreeAbs)
			return finalize(receipt.ControlPlaneReceipt{
				Status:         receipt.StatusOutOfBoundsReverted,
				GateSummary:    fmt.Sprintf("REVERTED(oob=%d)", len(outTracked)+len(outUntracked)),
				ErrorCodes:     []string{receipt.CodeOutOfBoundsReverted},
				Metrics:        receipt.Metrics{Turns: turnsUsed, DiffFilesCount: len(remainingTracked) + len(remainingUntracked)},
				NextActionType: receipt.NextActionEscalateInnerBrain,
			})
		}

		allChanged := append([]string{}, trackedChanged...)
		allChanged = append(allChanged, untracked...)
		diffFilesCount = len(allChanged)

		// Check forbidden patterns on modified allowed files.
		if len(forbiddenRegexes) > 0 {
			for _, rel := range allChanged {
				data, rErr := os.ReadFile(filepath.Join(worktreeAbs, filepath.FromSlash(rel)))
				if rErr != nil {
					continue
				}
				for _, re := range forbiddenRegexes {
					if re.Match(data) {
						_ = revertFiles(ctx, worktreeAbs, trackedChanged, untracked)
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
		}

		// Check diff line budget.
		if maxDiffLines > 0 {
			if lines := gitDiffLineCount(ctx, worktreeAbs); lines > maxDiffLines {
				return finalize(receipt.ControlPlaneReceipt{
					Status:         receipt.StatusBudgetExceeded,
					GateSummary:    fmt.Sprintf("DIFF_LIMIT_EXCEEDED(%d/%d)", lines, maxDiffLines),
					ErrorCodes:     []string{receipt.CodeBudgetExceeded, "DIFF_LINES_EXCEEDED"},
					Metrics:        receipt.Metrics{Turns: turnsUsed, DiffFilesCount: diffFilesCount},
					NextActionType: receipt.NextActionEscalateInnerBrain,
				})
			}
		}

		// Run all required deterministic verification gates.
		passedGates := 0
		var failedCodes []string
		var gateNotes []string
		for _, gate := range req.RequiredGates {
			gRes, rawOut, _ := k.verifyGateInternal(ctx, VerifyGateRequest{
				Worktree: worktreeAbs,
				Gate:     gate,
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
					gateNotes = append(gateNotes, fmt.Sprintf("[%s exit=%d]\n%s", gate, gRes.ExitCode, excerpt))
				}
			}
		}

		if passedGates == len(req.RequiredGates) {
			return finalize(receipt.ControlPlaneReceipt{
				Status:         receipt.StatusOK,
				GateSummary:    fmt.Sprintf("PASS(%d/%d)", passedGates, len(req.RequiredGates)),
				ErrorCodes:     []string{},
				Metrics:        receipt.Metrics{Turns: turnsUsed, DiffFilesCount: diffFilesCount},
				NextActionType: receipt.NextActionReviewDraftPR,
			})
		}

		lastGateSummary = fmt.Sprintf("FAIL(%d/%d)", passedGates, len(req.RequiredGates))
		prevErrorCodes = append([]string{receipt.CodeGateFailed}, failedCodes...)
		lastGateExcerpt = strings.Join(gateNotes, "\n---\n")
	}

	// Never return OK when required gates did not pass.
	return finalize(receipt.ControlPlaneReceipt{
		Status:         receipt.StatusGateFailed,
		GateSummary:    lastGateSummary,
		ErrorCodes:     prevErrorCodes,
		Metrics:        receipt.Metrics{Turns: turnsUsed, DiffFilesCount: diffFilesCount},
		NextActionType: receipt.NextActionFixGate,
	})
}

func loadAllowedFileContext(worktree string, allowed []string, hint string, perFileCap, totalCap int) map[string]string {
	ctxMap := map[string]string{}
	used := 0
	keywords := extractHintKeywords(hint)
	for _, rel := range allowed {
		if used >= totalCap {
			break
		}
		full, err := safeJoin(worktree, rel)
		if err != nil {
			continue
		}
		st, err := os.Stat(full)
		if err != nil || st.IsDir() {
			continue
		}
		data, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		text := string(data)
		if len(text) > perFileCap {
			text = extractRelevantWindows(text, keywords, perFileCap)
		}
		if used+len(text) > totalCap {
			rem := totalCap - used
			if rem <= 0 {
				break
			}
			text = text[:rem]
		}
		ctxMap[rel] = text
		used += len(text)
	}
	return ctxMap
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

func extractRelevantWindows(text string, keywords []string, maxBytes int) string {
	lines := strings.Split(text, "\n")
	n := len(lines)
	keep := make([]bool, n)
	// Always keep head and tail for structural framing.
	for i := 0; i < min(40, n); i++ {
		keep[i] = true
	}
	for i := max(0, n-40); i < n; i++ {
		keep[i] = true
	}
	for i, line := range lines {
		for _, kw := range keywords {
			if strings.Contains(line, kw) {
				lo := max(0, i-25)
				hi := min(n-1, i+45)
				for j := lo; j <= hi; j++ {
					keep[j] = true
				}
				break
			}
		}
	}
	var sb strings.Builder
	sb.WriteString("/* LARGE FILE SLICED BY KERNEL TO RELEVANT WINDOWS; USE TARGETED replacements */\n")
	inGap := false
	for i, line := range lines {
		if !keep[i] {
			if !inGap {
				inGap = true
			}
			continue
		}
		if inGap {
			sb.WriteString("\n... [omitted lines] ...\n")
			inGap = false
		}
		if sb.Len()+len(line)+1 > maxBytes {
			sb.WriteString("\n... [truncated at budget] ...\n")
			break
		}
		sb.WriteString(line)
		sb.WriteByte('\n')
	}
	return sb.String()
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
		{"-C", worktree, "diff", "--name-only"},
		{"-C", worktree, "diff", "--cached", "--name-only"},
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
	out, cmdErr := exec.CommandContext(ctx, "git", "-C", worktree, "ls-files", "--others", "--exclude-standard").Output()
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

func revertFiles(ctx context.Context, worktree string, tracked, untracked []string) error {
	if len(tracked) > 0 {
		args := append([]string{"-C", worktree, "checkout", "--"}, tracked...)
		_ = exec.CommandContext(ctx, "git", args...).Run()
	}
	for _, rel := range untracked {
		if full, err := safeJoin(worktree, rel); err == nil {
			_ = os.Remove(full)
		}
	}
	return nil
}

func gitDiffLineCount(ctx context.Context, worktree string) int {
	out, err := exec.CommandContext(ctx, "git", "-C", worktree, "diff", "--numstat").Output()
	if err != nil {
		return 0
	}
	total := 0
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if a, err := strconv.Atoi(fields[0]); err == nil {
			total += a
		}
		if d, err := strconv.Atoi(fields[1]); err == nil {
			total += d
		}
	}
	return total
}
