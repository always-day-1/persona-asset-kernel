package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

// ---- G1: doc_updates write-gate self-heal + content-free diagnostic ----

const (
	w6DirtyTail = "\n\n参考 /home/u/private/notes.md 后推进。"
	w6CleanTail = "\n\n参考私有笔记后推进。"
)

// w6DocWorker runs a doc request whose executor returns dirtyBody for
// blk_001; every tool-free model call is answered by rewrite.
func w6DocWorker(t *testing.T, dirtyBody string, rewrite func(req llm.CompletionRequest) string) (*Worker, *memoryDocProvider, *stubLLM) {
	t.Helper()
	cfg := docGateTestConfig("")
	prov := docGateTestProvider()
	client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		return llm.CompletionResponse{Content: rewrite(req)}, nil
	}}
	w := NewWorker(cfg, dockernel.New(cfg, prov, nil), nil, client, funcExecutor{
		fn: func(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
			return SessionOutput{
				Payload:    map[string]any{"status": "OK", "summary": "已更新决策节。"},
				DocUpdates: map[string]string{"blk_001": dirtyBody},
			}, nil
		},
	})
	w.AuditLog = nil
	return w, prov, client
}

func w6DocRequest() mcp.SidecarWorkerRequest {
	return mcp.SidecarWorkerRequest{
		Mode: "doc", AssetRef: "target_doc", AssetType: "doc", DocID: "sandbox-doc-1",
		Pool: "docpool", TaskBrief: "更新决策",
	}
}

func w6DocBlockedDiag(t *testing.T, err error) (*docUpdatesBlockedError, map[string]any, string) {
	t.Helper()
	var blocked *docUpdatesBlockedError
	if !errors.As(err, &blocked) || err.Error() != redaction.CodeBlocked {
		t.Fatalf("want docUpdatesBlockedError with the bare code, got %v", err)
	}
	diag := mcp.SanitizeGateDiagnostic(blocked.L1GateDiagnostic())
	raw, _ := json.Marshal(diag)
	return blocked, diag, string(raw)
}

func TestW6_DocUpdatesBlocked_SelfHealCommitsOnce(t *testing.T) {
	w, prov, client := w6DocWorker(t, goodDocBody+w6DirtyTail, func(req llm.CompletionRequest) string {
		return echoDocRewrite(t, req, "blk_001", goodDocBody+w6CleanTail)
	})
	res, err := w.Run(context.Background(), w6DocRequest())
	if err != nil {
		t.Fatalf("self-healed doc run must commit: %v", err)
	}
	if len(client.reqs) != 1 || !strings.HasPrefix(client.reqs[0].TraceTag, "sidecar-redaction-rewrite-") {
		t.Fatalf("want exactly one targeted rewrite call, got %d", len(client.reqs))
	}
	if prov.revision != 2 || !strings.Contains(prov.sections[0].Content, "参考私有笔记后推进") || strings.Contains(prov.sections[0].Content, "/home/u/") {
		t.Fatalf("healed body not committed exactly once: rev=%d body=%q", prov.revision, prov.sections[0].Content)
	}
	if prov.sections[1].Content != "审计锚点，禁止更新。" {
		t.Fatalf("protected section changed: %q", prov.sections[1].Content)
	}
	gate := res.Payload["verification"].(map[string]any)["doc_gate"].(map[string]any)
	if gate["write_gate_self_healed"] != true || gate["committed"] != true {
		t.Fatalf("doc_gate must receipt the self-heal: %+v", gate)
	}
	raw, _ := json.Marshal(res.Payload)
	if strings.Contains(string(raw), "/home/u/") {
		t.Fatalf("dirty body leaked: %s", raw)
	}
}

func TestW6_DocUpdatesBlocked_SecondBlockFailsClosed(t *testing.T) {
	for name, reply := range map[string]string{
		"recheck_failed":    goodDocBody + "\n\n参考 /home/u/other/notes.md 后推进。",
		"unchanged_rewrite": goodDocBody + w6DirtyTail,
	} {
		t.Run(name, func(t *testing.T) {
			w, prov, client := w6DocWorker(t, goodDocBody+w6DirtyTail, func(req llm.CompletionRequest) string {
				return echoDocRewrite(t, req, "blk_001", reply)
			})
			_, err := w.Run(context.Background(), w6DocRequest())
			blocked, diag, raw := w6DocBlockedDiag(t, err)
			// One heal round; inside it the shared rewriter may follow an
			// unusable field patch with its single-field salvage call.
			if len(client.reqs) < 1 || len(client.reqs) > 2 || blocked.healAttempts != 1 {
				t.Fatalf("want one heal round, got calls=%d attempts=%d", len(client.reqs), blocked.healAttempts)
			}
			for _, r := range client.reqs {
				if r.TraceTag != "sidecar-redaction-rewrite-1" {
					t.Fatalf("heal call outside round 1: %s", r.TraceTag)
				}
			}
			if prov.revision != 1 || prov.sections[0].Content != "待撰写" {
				t.Fatalf("blocked doc update was written: rev=%d", prov.revision)
			}
			ids, _ := diag["blocked_section_ids"].([]string)
			rules, _ := diag["rule_ids"].([]string)
			if diag["blocked_scope"] != "doc_updates" || diag["reason"] != mcp.GateDiagReasonDocUpdatesBlocked ||
				len(ids) != 1 || ids[0] != "blk_001" || len(rules) == 0 || diag["self_heal_attempts"] != 1 {
				t.Fatalf("closed doc_updates diagnostic wrong: %s", raw)
			}
			for _, rule := range rules {
				if !regexp.MustCompile(`^(OTHER|[A-Z0-9_]+)$`).MatchString(rule) {
					t.Fatalf("rule id not a closed code: %q", rule)
				}
			}
			for _, leak := range []string{"/home/u/", "notes", "参考", "推进", "结论", "field_path", "hint"} {
				if strings.Contains(raw, leak) {
					t.Fatalf("diagnostic leaked %q: %s", leak, raw)
				}
			}
		})
	}
}

func TestW6_DocUpdatesBlocked_CredentialSkipsHealAndCollapses(t *testing.T) {
	w, prov, client := w6DocWorker(t, goodDocBody+"\n\n接口 uses "+rtBearer+" 调用。", func(llm.CompletionRequest) string {
		t.Fatal("a credential hit must never reach a rewrite call")
		return ""
	})
	_, err := w.Run(context.Background(), w6DocRequest())
	blocked, _, raw := w6DocBlockedDiag(t, err)
	if len(client.reqs) != 0 || blocked.healAttempts != 0 || prov.revision != 1 {
		t.Fatalf("credential must fail closed without heal: calls=%d attempts=%d rev=%d", len(client.reqs), blocked.healAttempts, prov.revision)
	}
	if raw != rtNotAllowed() {
		t.Fatalf("credential doc block must be the fixed not-allowed frame:\n got %s\nwant %s", raw, rtNotAllowed())
	}
}

func TestW6_DocUpdatesBlocked_SectionIDsOnlyFromOutline(t *testing.T) {
	sections := []dockernel.WorkspaceSection{
		{SectionID: "blk_001"}, {SectionID: "blk_002"}, {SectionID: "audit_anchor", Protected: true},
	}
	updates := map[string]string{"blk_001": "a", "blk_002": "b", "ghost": "c", "audit_anchor": "d"}
	v := redaction.Verdict{Violations: []redaction.Violation{{FieldPath: "doc_updates.blk_002"}}}
	if got := blockedDocSections(v, updates, sections); fmt.Sprint(got) != "[blk_002]" {
		t.Fatalf("attributed block: %v", got)
	}
	// Unattributable (ghost id, protected id, root): every updated editable section.
	for _, path := range []string{"doc_updates.ghost", "doc_updates.audit_anchor", "doc_updates", ""} {
		v := redaction.Verdict{Violations: []redaction.Violation{{FieldPath: path}}}
		if got := blockedDocSections(v, updates, sections); fmt.Sprint(got) != "[blk_001 blk_002]" {
			t.Fatalf("path %q: %v", path, got)
		}
	}
}

// ---- G2: summary-only quarantine + closed rewrite telemetry ----

func TestW6_SummaryOnlyQuarantine_PositiveEndToEnd(t *testing.T) {
	payload := map[string]any{"status": "OK", "summary": "片段 ```go 示例 /data00/svc/x.go", "findings": rtCleanFindings(4)}
	w, req := w2aResearchWorker(t, nil, payload)
	res, err := w.Run(context.Background(), req)
	if err != nil {
		t.Fatalf("summary-only violation with clean findings must be salvaged: %v", err)
	}
	if res.Payload["summary"] != summaryQuarantinePlaceholder || res.Payload["status"] != "PARTIAL" {
		t.Fatalf("placeholder summary + PARTIAL required: %+v", res.Payload)
	}
	if findings, _ := res.Payload["findings"].([]any); len(findings) != 4 {
		t.Fatalf("clean findings must be kept whole: %d", len(findings))
	}
	rg := res.Payload["redaction_gate"].(map[string]any)
	if rg["summary_quarantined"] != true || rg["quarantined_findings"] != nil {
		t.Fatalf("summary quarantine receipt wrong: %+v", rg)
	}
	raw, _ := json.Marshal(res.Payload)
	if strings.Contains(string(raw), "```") || strings.Contains(string(raw), "/data00/") || !strings.Contains(string(raw), summaryQuarantineGap) {
		t.Fatalf("summary content survived or gap missing: %s", raw)
	}
}

func TestW6_SummaryOnlyQuarantine_RedLinesStayNotAllowed(t *testing.T) {
	want := rtNotAllowed()
	cases := map[string]struct {
		inspect func(map[string]any) redaction.Verdict
		mode    string
		payload map[string]any
	}{
		"credential_in_summary": {rtInspect, "research",
			map[string]any{"status": "OK", "summary": "token " + rtSKKey, "findings": rtCleanFindings(4)}},
		"credential_in_summary_plus_fence": {rtInspect, "research",
			map[string]any{"status": "OK", "summary": "```go " + rtBearer, "findings": rtCleanFindings(4)}},
		"cross_field_summary": {rtFixed(redaction.Verdict{Violations: []redaction.Violation{{
			RuleID: "RAW_SOURCE_SUBSTRING_MATCH", Category: "raw_source", FieldPath: "summary",
			BoundaryFields: []string{"summary", "findings[0].claim"}}}}), "research",
			map[string]any{"status": "OK", "summary": "ok", "findings": rtCleanFindings(4)}},
		"summary_plus_finding_leaf": {rtInspect, "research",
			map[string]any{"status": "OK", "summary": "```go", "findings": rtWithFinding(rtCleanFindings(10), 0, "claim", "```go")}},
		"no_findings": {rtInspect, "research",
			map[string]any{"status": "OK", "summary": "```go 示例", "findings": []any{}}},
		"nested_summary": {rtFixed(redaction.Verdict{Violations: []redaction.Violation{{
			RuleID: "FENCED_CODE_BLOCK_DENIED", Category: "raw_source", FieldPath: "summary.detail"}}}), "research",
			map[string]any{"status": "OK", "summary": "ok", "findings": rtCleanFindings(4)}},
		"root": {rtFixed(redaction.Verdict{Violations: []redaction.Violation{{
			RuleID: "FENCED_CODE_BLOCK_DENIED", Category: "raw_source", FieldPath: "$"}}}), "research",
			map[string]any{"status": "OK", "summary": "ok", "findings": rtCleanFindings(4)}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			q := quarantineFindings(tc.inspect, tc.mode, tc.payload)
			if q.ok || q.summaryOnly || q.payload != nil {
				t.Fatalf("red line salvaged: %+v", q)
			}
			if got := rtDiag(q); got != want {
				t.Fatalf("envelope differs:\n got %s\nwant %s", got, want)
			}
		})
	}
	// Non-research modes never reach the summary-only path.
	for _, mode := range []string{"code", "doc"} {
		q := quarantineFindings(rtInspect, mode, map[string]any{"status": "OK", "summary": "```go", "findings": rtCleanFindings(4)})
		if q.ok || q.summaryOnly {
			t.Fatalf("mode %s salvaged a summary", mode)
		}
	}
}

func TestW6_SummaryOnlyQuarantine_DenyTierAndUnchangedTelemetry(t *testing.T) {
	tierOf := func(paths ...string) string {
		var v redaction.Verdict
		for _, p := range paths {
			v.Violations = append(v.Violations, redaction.Violation{FieldPath: p})
		}
		return gateDenyTier(v)
	}
	for want, paths := range map[string][]string{
		denyTierLeaf:       {"findings[0].claim", "gaps[0]"},
		denyTierSummary:    {"findings[0].claim", "summary"},
		denyTierCrossField: {"summary", "findings[1]"},
		denyTierRoot:       {"$", "findings[1]", "summary"},
	} {
		if got := tierOf(paths...); got != want {
			t.Fatalf("%v: tier %s want %s", paths, got, want)
		}
	}
	if gateDenyTier(redaction.Verdict{Passed: true}) != denyTierNone {
		t.Fatal("passed verdict must be none")
	}
	tr := rewriteTrace{tier: denyTierSummary, originals: map[string]string{"summary": "x"}}
	for content, want := range map[string]bool{
		`{"patches":{"summary":"x"}}`: true, `{"patches":{"summary":"y"}}`: false,
		`{"value":"x"}`: true, `{"summary":"x","status":"OK"}`: true, `{"status":"OK"}`: false, `not json`: false,
	} {
		if got := tr.unchanged(content); got != want {
			t.Fatalf("unchanged(%s)=%v want %v", content, got, want)
		}
	}

	// The worker labels its rewrite calls: an echoed summary is traced as
	// unchanged at the summary tier, then the summary quarantine salvages.
	dirty := "片段 ```go 示例"
	client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		var in map[string]any
		_ = json.Unmarshal([]byte(req.UserPrompt), &in)
		var out any = map[string]any{"status": "OK", "summary": dirty, "findings": rtCleanFindings(4)}
		switch in["rewrite_mode"] {
		case "field_patch":
			out = map[string]any{"patches": map[string]any{"summary": dirty}}
		case "whole_field":
			out = map[string]any{"value": dirty}
		}
		raw, _ := json.Marshal(out)
		return llm.CompletionResponse{Content: string(raw)}, nil
	}}
	w, req := w2aResearchWorker(t, client, map[string]any{"status": "OK", "summary": dirty, "findings": rtCleanFindings(4)})
	res, err := w.Run(context.Background(), req)
	if err != nil || res.Payload["summary"] != summaryQuarantinePlaceholder {
		t.Fatalf("echoed summary must end in the summary quarantine: err=%v", err)
	}
	labelled := 0
	for _, r := range client.reqs {
		if !strings.HasPrefix(r.TraceTag, "sidecar-redaction-rewrite-") {
			continue
		}
		labelled++
		if r.TraceDenyTier != denyTierSummary || r.TraceUnchanged == nil {
			t.Fatalf("rewrite call not labelled: tier=%q", r.TraceDenyTier)
		}
		patch, _ := json.Marshal(map[string]any{"patches": map[string]any{"summary": dirty}})
		value, _ := json.Marshal(map[string]any{"value": dirty})
		if !r.TraceUnchanged(string(patch)) && !r.TraceUnchanged(string(value)) {
			t.Fatal("echoed summary must read as unchanged")
		}
	}
	if labelled == 0 {
		t.Fatal("no rewrite call was made")
	}
}

// ---- G3: authoritative caliber ----

func TestW6_AuthoritativeCaliber_DBUnverifiedPassedOfflineOnly(t *testing.T) {
	run := llm.TestRunSummary{Category: "go_test", Status: "passed", Passed: 5, TopLevelPassed: 2, SubtestPassed: 3, CountUnit: "tests", DBUnverified: true}
	for name, stored := range map[string]any{
		"struct": run,
		"map":    map[string]any{"status": "passed", "passed": 5},
	} {
		t.Run(name, func(t *testing.T) {
			meta := map[string]any{"test_run_summary": stored}
			payload := map[string]any{"status": "OK", "summary": "ok"}
			applyEvidenceVerify(payload, meta, evidenceInputs{mode: "code", testRuns: []llm.TestRunSummary{run}, hasTests: true})
			raw, _ := json.Marshal(meta["test_run_summary"])
			var got map[string]any
			_ = json.Unmarshal(raw, &got)
			if got["status"] != "passed_offline_only" || got["verification_scope"] != "sandbox_offline_db_unverified" {
				t.Fatalf("db_unverified pass must be offline-only: %s", raw)
			}
			if meta["db_unverified"] != true || !strings.Contains(fmt.Sprint(payload["gaps"]), dbUnverifiedGap) {
				t.Fatalf("db_unverified receipt/gap missing: %+v", meta)
			}
		})
	}
	// A run that exercised the database keeps passed and no scope.
	clean := run
	clean.DBUnverified = false
	meta := map[string]any{"test_run_summary": clean}
	applyEvidenceVerify(map[string]any{"status": "OK"}, meta, evidenceInputs{mode: "code", testRuns: []llm.TestRunSummary{clean}, hasTests: true})
	if got := meta["test_run_summary"].(llm.TestRunSummary); got.Status != "passed" || got.VerificationScope != "" {
		t.Fatalf("verified run must stay passed: %+v", got)
	}
	// A failed run is never relabelled as a pass.
	failed := run
	failed.Status = "failed"
	meta = map[string]any{"test_run_summary": failed}
	applyEvidenceVerify(map[string]any{"status": "OK"}, meta, evidenceInputs{mode: "code", testRuns: []llm.TestRunSummary{failed}, hasTests: true})
	if got := meta["test_run_summary"].(llm.TestRunSummary); got.Status != "failed" {
		t.Fatalf("failed run relabelled: %+v", got)
	}
}

func TestW6_AuthoritativeCaliber_HeadlineUnit(t *testing.T) {
	for want, run := range map[string]llm.TestRunSummary{
		llm.HeadlineTopLevelTests: {TopLevelPassed: 2, SubtestPassed: 3, CountUnit: "tests"},
		llm.HeadlineTests:         {Passed: 4, CountUnit: "tests"},
		llm.HeadlinePackages:      {Passed: 3, CountUnit: "packages"},
		"":                        {},
	} {
		if got := llm.HeadlineUnitOf(run); got != want {
			t.Fatalf("%+v: headline %q want %q", run, got, want)
		}
	}
	meta := map[string]any{}
	addCodeReceipt(meta, repokernel.HarvestScopeResult{}, []llm.TestRunSummary{{Status: "passed", TopLevelPassed: 2, CountUnit: "tests"}})
	if got := meta["test_run_summary"].(llm.TestRunSummary); got.HeadlineUnit != llm.HeadlineTopLevelTests {
		t.Fatalf("receipt headline unit: %+v", got)
	}
}

// w6ReverseRun drives one code session that reverses a 2,100-line file, a
// change the pre-publish projection can only approximate (LCS bound).
// synthesize makes the agent's final text unparseable so the run recovers
// through the synthesized path.
func w6ReverseRun(t *testing.T, synthesize bool) (map[string]any, string) {
	t.Helper()
	parentDir, repoDir := initReceiptRepo(t)
	var lines []string
	for i := 0; i < 2100; i++ {
		lines = append(lines, fmt.Sprintf("export const v%04d = %d;", i, i))
	}
	big := filepath.Join(repoDir, "scripts", "big.mjs")
	if err := os.WriteFile(big, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"add", "-A"}, {"commit", "-m", "big"}} {
		if out, err := exec.Command("git", append([]string{"-C", repoDir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, out)
		}
	}
	reversed := make([]string, len(lines))
	for i, l := range lines {
		reversed[len(lines)-1-i] = l
	}
	publish := true
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{parentDir}
	cfg.Sidecar.CodePublish = &publish
	cfg.InnerLLM.DefaultPool = "agent_pool"
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{
		"agent_pool": {Mode: "worktree_agent", MaxTokens: 16384, AgentTimeoutSeconds: 300},
	}
	client := &stubAgentLLM{agentPool: true, fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		if req.Agent == nil {
			// Trajectory synthesis is unavailable: the host falls back to
			// its own synthesized PARTIAL payload.
			return llm.CompletionResponse{}, errors.New("synthesis unavailable")
		}
		work := copyPathFromLaunch(t, req.Agent)
		_ = os.WriteFile(filepath.Join(work, "scripts", "big.mjs"), []byte(strings.Join(reversed, "\n")+"\n"), 0o644)
		content := `{"status":"OK","summary":"Reordered constants.","findings":[]}`
		if synthesize {
			content = "ran out of turns"
		}
		return llm.CompletionResponse{Content: content, Agent: &llm.AgentRun{Turns: 3, ModelRequests: 3}}, nil
	}}
	worker := NewWorker(cfg, nil, repokernel.New(cfg, nil), client, nil)
	res, err := worker.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "code", AssetRef: "repo_main", AssetType: "repo", TargetPath: repoDir,
		Pool: "agent_pool", TaskBrief: "reorder constants", AllowedPaths: []string{"scripts/"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return res.Payload["verification"].(map[string]any), repoDir
}

func TestW6_AuthoritativeCaliber_SynthesizedRecoveryRebindsCumulativeDiff(t *testing.T) {
	ver, repoDir := w6ReverseRun(t, true)
	if ver["synthesized"] != true || ver["delivery"] != "published" {
		t.Fatalf("run did not take the synthesized publish path: %+v", ver)
	}
	out, err := exec.Command("git", "-C", repoDir, "diff", "--numstat", "HEAD").CombinedOutput()
	if err != nil {
		t.Fatalf("git numstat: %v", err)
	}
	var add, del int
	var file string
	if _, err := fmt.Sscanf(strings.TrimSpace(string(out)), "%d\t%d\t%s", &add, &del, &file); err != nil || file != "scripts/big.mjs" {
		t.Fatalf("unexpected numstat %q", out)
	}
	cum := ver["cumulative_diff_stat"].(*repokernel.CumulativeDiffStat)
	if cum.Approximate || cum.FilesChanged != 1 || cum.Insertions != add || cum.Deletions != del {
		t.Fatalf("synthesized receipt must equal the published git diff +%d/-%d, got %+v", add, del, cum)
	}

	// Control: the non-synthesized path keeps the pre-publish projection,
	// which the LCS bound leaves approximate for the same change.
	ctl, _ := w6ReverseRun(t, false)
	if ctl["synthesized"] == true {
		t.Fatal("control run must not be synthesized")
	}
	if c := ctl["cumulative_diff_stat"].(*repokernel.CumulativeDiffStat); !c.Approximate {
		t.Fatalf("control projection expected approximate, got %+v", c)
	}
}

// ---- G5: clean claims without a verified anchor ----

func TestW6_VerifyCleanClaims_DowngradesUnanchoredCleanClaims(t *testing.T) {
	root := t.TempDir()
	rtWrite(t, filepath.Join(root, "src", "ok.go"), []byte("a\nb\n"))
	payload := map[string]any{
		"status": "OK",
		"findings": []any{
			map[string]any{"path": "src/missing.go", "claim": "该路径健全，无截断"},                    // clean, refuted
			map[string]any{"path": "src/ok.go", "lines": "1-2", "claim": "the loop is sound"}, // clean, verified
			map[string]any{"path": "src/missing2.go", "claim": "该路径不健全，存在截断"},                 // negated
			map[string]any{"claim": "no issue found in the retry path"},                       // clean, unanchored
		},
		"coverage": []any{
			map[string]any{"q": 1, "status": "answered", "finding": 1},
			map[string]any{"q": 2, "status": "answered", "finding": 2},
			map[string]any{"q": 3, "status": "answered", "finding": 4},
		},
	}
	meta := map[string]any{}
	applyEvidenceVerify(payload, meta, evidenceInputs{mode: "research", codeRoot: root, questions: 3})
	receipt := meta["evidence_verify"].(map[string]any)
	if receipt["clean_claims_unverified"] != 2 {
		t.Fatalf("clean_claims_unverified=%v want 2", receipt["clean_claims_unverified"])
	}
	cov := payload["coverage"].([]any)
	if cov[0].(map[string]any)["status"] != "unverified" || cov[1].(map[string]any)["status"] != "answered" || cov[2].(map[string]any)["status"] != "unverified" {
		t.Fatalf("coverage downgrade wrong: %+v", cov)
	}
	if statuses := receipt["finding_status"].([]string); statuses[1] != mcp.EvidenceVerified {
		t.Fatalf("anchored clean claim must stay verified: %v", statuses)
	}
	if !strings.Contains(fmt.Sprint(payload["gaps"]), cleanClaimsGap) {
		t.Fatalf("clean-claims gap missing: %v", payload["gaps"])
	}
	// The post-gate pass keeps the count and accumulates nothing new.
	applyEvidenceVerify(payload, meta, evidenceInputs{mode: "research", codeRoot: root, questions: 3})
	receipt = meta["evidence_verify"].(map[string]any)
	if receipt["clean_claims_unverified"] != 2 || receipt["clean_claims_coverage_revoked"] != 2 {
		t.Fatalf("second pass drifted: %+v", receipt)
	}
	// Other modes never count clean claims.
	meta = map[string]any{}
	applyEvidenceVerify(map[string]any{"findings": []any{map[string]any{"claim": "sound"}}}, meta, evidenceInputs{mode: "code", codeRoot: root})
	if _, ok := meta["evidence_verify"].(map[string]any)["clean_claims_unverified"]; ok {
		t.Fatal("clean claims are research-only")
	}
}
