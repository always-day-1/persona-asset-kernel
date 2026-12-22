package sidecar

import (
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

// Deterministic code-closure recovery. The kernel, not the model, owns the
// final completion verdict: a worker may report status=OK while the machine
// evidence shows no fresh counted passing test after the last edit. These
// helpers consume the FULL observed run sequence (so a trailing count-less
// passed go_vet/go_build cannot mask an earlier failed or stale test) and
// emit only fixed vocabulary. Blockers never carry command text, test output,
// source, or paths.
const (
	closureBlockerMissing   = "test_run_missing"
	closureBlockerStale     = "test_run_stale"
	closureBlockerFailed    = "test_run_failed"
	closureBlockerUncounted = "test_run_uncounted"
	closureBlockerSession   = "session_incomplete"
	codeClosureNextAction   = "dispatch_code_closure_with_targeted_tests"
)

// closureBlocker is the sanitized, structured reason a code change set is not
// verification-closed. Observation fields are limited to command category,
// status and exit code; they describe the machine receipt only.
type closureBlocker struct {
	Code             string `json:"code"`
	Retryable        bool   `json:"retryable"`
	ObservedCategory string `json:"observed_category,omitempty"`
	ObservedStatus   string `json:"observed_status,omitempty"`
	ObservedExitCode int    `json:"observed_exit_code,omitempty"`
}

// codeClosureEvaluation is the deterministic verdict for one code session.
type codeClosureEvaluation struct {
	Changed           bool
	Blockers          []closureBlocker
	VerificationReady any  // see codeClosureReady
	Published         bool // the change set reached the target tree
}

// codeClosureTestCategories are command categories that actually execute a
// test suite. Build/lint/type-check categories (go_vet, go_build, cargo_build,
// tsc) are not verification conclusions on their own.
var codeClosureTestCategories = map[string]bool{
	"go_test":         true,
	"cargo_test":      true,
	"pytest":          true,
	"python_unittest": true,
	"node_test":       true,
	"js_test":         true,
	"make_check":      true,
}

func newClosureBlocker(code string, obs llm.TestRunSummary) closureBlocker {
	b := closureBlocker{Code: code, Retryable: true}
	if obs.Category != "" {
		b.ObservedCategory = obs.Category
		b.ObservedStatus = obs.Status
		b.ObservedExitCode = obs.ExitCode
	}
	return b
}

func isCodeTestCategory(category string) bool {
	for _, part := range strings.Split(category, "+") {
		if codeClosureTestCategories[strings.TrimSpace(part)] {
			return true
		}
	}
	return false
}

// lastCodeTestRun returns the final observed command that runs a test suite.
// Trailing vet/build/tsc checks are intentionally ignored for freshness: a
// count-less build check cannot refresh a stale or missing test result.
func lastCodeTestRun(runs []llm.TestRunSummary) (llm.TestRunSummary, bool) {
	for i := len(runs) - 1; i >= 0; i-- {
		if isCodeTestCategory(runs[i].Category) {
			return runs[i], true
		}
	}
	return llm.TestRunSummary{}, false
}

// classifyCodeTestRuns returns the single decisive test-evidence blocker code
// (empty when a fresh, counted, passing test is present) together with the
// receipt it describes. It consumes the whole run sequence.
func classifyCodeTestRuns(runs []llm.TestRunSummary) (string, llm.TestRunSummary) {
	if len(runs) == 0 {
		return closureBlockerMissing, llm.TestRunSummary{}
	}
	auth := selectAuthoritativeTestRun(runs)

	// An unsuperseded failure wins. The selector promotes a failed run even
	// behind trailing count-less passing checks, so a green vet cannot hide it.
	if auth.Status == "failed" || auth.ExitCode != 0 {
		return closureBlockerFailed, auth
	}

	lastTest, hasTest := lastCodeTestRun(runs)
	if !hasTest {
		// Only build/vet/type-check commands were observed: no test command.
		return closureBlockerMissing, auth
	}

	// The last real test command is the temporal authority for freshness.
	if lastTest.Stale {
		return closureBlockerStale, lastTest
	}
	if lastTest.Status == "failed" || lastTest.ExitCode != 0 || lastTest.Failed > 0 {
		return closureBlockerFailed, lastTest
	}
	if lastTest.Status == "passed" && lastTest.CountUnit != "" &&
		lastTest.Passed > 0 && lastTest.Failed == 0 {
		return "", lastTest
	}
	// A test command exited without yielding any usable pass/package counts.
	return closureBlockerUncounted, lastTest
}

// evaluateCodeClosure derives the sanitized closure verdict from machine
// evidence only. A session with no in-scope change is reported as not changed
// and produces no blockers: the no-test rule must not override the existing
// no-change delivery judgement.
func evaluateCodeClosure(harvest repokernel.HarvestScopeResult, runs []llm.TestRunSummary, synthesized, timedOut bool) codeClosureEvaluation {
	ev := codeClosureEvaluation{
		Changed:           len(harvest.ModifiedFiles) > 0,
		Blockers:          []closureBlocker{},
		VerificationReady: codeClosureReady(harvest, runs, synthesized, timedOut),
	}
	if !ev.Changed {
		return ev
	}
	if synthesized || timedOut {
		ev.Blockers = append(ev.Blockers, newClosureBlocker(closureBlockerSession, llm.TestRunSummary{}))
	}
	if code, obs := classifyCodeTestRuns(runs); code != "" {
		ev.Blockers = append(ev.Blockers, newClosureBlocker(code, obs))
	}
	return ev
}

// applyCodeClosureReceipt stamps the deterministic closure fields onto the
// pre-gate verification metadata. The same clean vocabulary is inspected by
// the outbound gate, so it must remain gate-safe.
func applyCodeClosureReceipt(meta map[string]any, ev codeClosureEvaluation) {
	if meta == nil {
		return
	}
	meta["verification_ready"] = ev.VerificationReady
	meta["closure_blockers"] = ev.Blockers
	if len(ev.Blockers) > 0 {
		meta["next_action"] = codeClosureNextAction
	}
}

// reconcileCodeClosure is the FINAL state recovery point. It runs only after
// the outbound gate rewrite has passed and the planned delta has been
// published, because a rewrite may replace the payload or restore status=OK.
// It strips any model-authored next_action (the kernel owns that vocabulary)
// and forces an optimistic OK/empty/unknown status to PARTIAL whenever an
// in-scope change still has blockers. FAILED is never downgraded. With no
// change or no blocker the status is left untouched.
func reconcileCodeClosure(payload map[string]any, ev codeClosureEvaluation) {
	if payload == nil {
		return
	}
	// next_action in a code receipt is kernel-owned; discard model inventions
	// regardless of the verdict.
	delete(payload, "next_action")

	verification, _ := payload["verification"].(map[string]any)
	if verification == nil {
		verification = map[string]any{}
		payload["verification"] = verification
	}
	verification["verification_ready"] = ev.VerificationReady
	verification["closure_blockers"] = ev.Blockers
	// closure_ready is decided only here, on the delivered status: a coverage
	// gap, quarantine or rewrite may have downgraded the draft since.
	closureReady := ev.VerificationReady
	if status, _ := payload["status"].(string); !ev.Published || !strings.EqualFold(strings.TrimSpace(status), "OK") {
		closureReady = false
	}
	verification["closure_ready"] = closureReady

	if !ev.Changed || len(ev.Blockers) == 0 {
		return
	}

	verification["next_action"] = codeClosureNextAction
	payload["next_action"] = codeClosureNextAction

	reportedRaw, _ := payload["status"].(string)
	norm := strings.ToUpper(strings.TrimSpace(reportedRaw))
	if norm == "FAILED" || norm == "FAIL" {
		// A terminal failure is at least as severe as PARTIAL: keep it.
		return
	}
	if norm != "PARTIAL" {
		payload["worker_reported_status"] = reportedRaw
	}
	payload["status"] = "PARTIAL"
	payload["status_reconciled"] = "code_closure_blocked"
}
