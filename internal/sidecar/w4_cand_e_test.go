package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

// ---- E1: per-question coverage, missing_q and the OK downgrade ------------

func TestW4_CoverageMissingAndInvalidQExact(t *testing.T) {
	payload := map[string]any{"coverage": []any{
		map[string]any{"q": 1, "status": "answered", "finding": 1},
		map[string]any{"q": 2, "status": "partial"},
		map[string]any{"status": "unverified"},              // missing q
		map[string]any{"q": 0, "status": "unverified"},      // zero is not question 1
		map[string]any{"q": "x", "status": "unverified"},    // not an integer
		map[string]any{"q": 9, "status": "answered"},        // out of range
		map[string]any{"question": 2, "status": "answered"}, // legacy key, same question
	}}
	tel := reconcileCoverage(payload, []string{mcp.EvidenceVerified}, 4)
	if tel.InvalidQ != 4 {
		t.Fatalf("invalid_q=%d, want 4 (%+v)", tel.InvalidQ, tel)
	}
	// q1 stays answered: an invalid entry is never folded into question 1.
	if tel.Answered != 1 || tel.AnchoredVerified != 1 || tel.Partial != 1 || tel.Unverified != 0 {
		t.Fatalf("per-question merge wrong: %+v", tel)
	}
	if tel.MissingQ != 2 || tel.Answered+tel.Partial+tel.Unverified+tel.MissingQ != tel.Questions {
		t.Fatalf("missing_q=%d does not close the question count: %+v", tel.MissingQ, tel)
	}
	// Without a question count nothing is "missing".
	if tel := reconcileCoverage(map[string]any{}, nil, 0); tel.MissingQ != 0 {
		t.Fatalf("missing_q without questions: %+v", tel)
	}
	encoded, _ := json.Marshal(tel)
	if !strings.Contains(string(encoded), `"missing_q":2`) {
		t.Fatalf("missing_q not in receipt: %s", encoded)
	}
}

func TestW4_CoverageGapDowngradesSelfReportedOK(t *testing.T) {
	run := func(status string, coverage []any, questions int) (map[string]any, map[string]any) {
		payload := map[string]any{"status": status, "findings": []any{}, "gaps": []any{}}
		if coverage != nil {
			payload["coverage"] = coverage
		}
		meta := map[string]any{}
		in := evidenceInputs{mode: "research", questions: questions}
		applyEvidenceVerify(payload, meta, in)
		// The post-gate pass runs again on the same payload.
		applyEvidenceVerify(payload, meta, in)
		return payload, meta
	}
	countGap := func(p map[string]any) int {
		n := 0
		for _, g := range p["gaps"].([]any) {
			if g == coverageMissingGap {
				n++
			}
		}
		return n
	}
	// One question left without an entry: OK -> PARTIAL, one fixed gap.
	p, meta := run("OK", []any{map[string]any{"q": 1, "status": "answered"}}, 2)
	if p["status"] != "PARTIAL" || countGap(p) != 1 {
		t.Fatalf("missing coverage must downgrade OK once: %v %v", p["status"], p["gaps"])
	}
	tel := meta["evidence_verify"].(map[string]any)["coverage_telemetry"].(coverageTelemetry)
	if tel.MissingQ != 1 {
		t.Fatalf("missing_q=%d", tel.MissingQ)
	}
	// No coverage at all is a gap for every question.
	if p, _ := run("ok", nil, 3); p["status"] != "PARTIAL" || countGap(p) != 1 {
		t.Fatalf("absent coverage must downgrade: %v", p)
	}
	// A real gap reported per question is honest: OK is kept and the entry
	// is never rewritten to answered.
	full := []any{map[string]any{"q": 1, "status": "answered"}, map[string]any{"q": 2, "status": "unverified"}}
	if p, _ := run("OK", full, 2); p["status"] != "OK" || countGap(p) != 0 || full[1].(map[string]any)["status"] != "unverified" {
		t.Fatalf("complete coverage must not change status or entries: %v", p)
	}
	// FAILED/PARTIAL are kept; no questions means no reconciliation.
	if p, _ := run("FAILED", nil, 2); p["status"] != "FAILED" {
		t.Fatalf("FAILED must be kept: %v", p["status"])
	}
	if p, _ := run("OK", nil, 0); p["status"] != "OK" || countGap(p) != 0 {
		t.Fatalf("no focus questions must not downgrade: %v", p)
	}
	// The gap is content-free and passes the structural redaction check.
	encoded, _ := json.Marshal(map[string]any{"gaps": []string{coverageMissingGap}})
	if !redaction.InspectStructuralJSON(encoded).Passed || redaction.HasHostAbsolutePath(coverageMissingGap) {
		t.Fatal("coverage gap must pass the structural redaction checks")
	}
}

// ---- E2: doc source_ref semantics ------------------------------------------

func TestW4_DocAnchorSourceRefSemantics(t *testing.T) {
	registered := map[string]bool{"doc_main": true, "repo_main": true}
	check := docAnchorChecker(w3DocSnap(), registered)
	cases := []struct {
		name    string
		finding map[string]any
		status  string
		reason  string
	}{
		{"valid_section_empty_ref", map[string]any{"section_id": "blk_001", "source_ref": ""}, mcp.EvidenceVerified, ""},
		{"valid_section_blank_ref", map[string]any{"section_id": "blk_001", "source_ref": "   "}, mcp.EvidenceVerified, ""},
		{"valid_section_relative_ref", map[string]any{"section_id": "blk_001", "source_ref": "docs/guide.md#L3"}, mcp.EvidenceVerified, ""},
		{"valid_block_revision_mark", map[string]any{"block_id": "blk_002", "source_ref": "§2.1 修订 67→77"}, mcp.EvidenceVerified, ""},
		{"extra_ref_alone_is_no_anchor", map[string]any{"source_ref": "docs/guide.md"}, mcp.EvidenceUnverified, ""},
		{"blank_ref_alone_is_no_anchor", map[string]any{"source_ref": " "}, mcp.EvidenceUnverified, ""},
		{"forged_handle_still_refuted", map[string]any{"section_id": "blk_001", "source_ref": "doc_forged"}, mcp.EvidenceRefuted, reasonUnregisteredRef},
		{"forged_handle_alone_refuted", map[string]any{"source_ref": "doc_forged"}, mcp.EvidenceRefuted, reasonUnregisteredRef},
		{"registered_namespace_suffix_refuted", map[string]any{"source_ref": "repo_main/internal/x"}, mcp.EvidenceRefuted, reasonUnregisteredRef},
		{"forged_section_with_valid_ref", map[string]any{"section_id": "blk_999", "source_ref": "doc_main"}, mcp.EvidenceRefuted, reasonUnknownSectionID},
		{"forged_section_with_extra_ref", map[string]any{"section_id": "blk_999", "source_ref": "docs/x.md"}, mcp.EvidenceRefuted, reasonUnknownSectionID},
		{"forged_section_with_blank_ref", map[string]any{"section_id": "blk_999", "source_ref": ""}, mcp.EvidenceRefuted, reasonUnknownSectionID},
		{"registered_handle_verified", map[string]any{"source_ref": " doc_main "}, mcp.EvidenceVerified, ""},
	}
	for _, tc := range cases {
		status, reason := check(tc.finding)
		if status != tc.status || reason != tc.reason {
			t.Errorf("%s: got (%s,%s) want (%s,%s)", tc.name, status, reason, tc.status, tc.reason)
		}
	}
	// Without a snapshot a blank ref adds no anchor (unverified, not blocked).
	if status, _ := docAnchorChecker(nil, registered)(map[string]any{"source_ref": ""}); status != mcp.EvidenceUnverified {
		t.Fatalf("blank ref without snapshot: %s", status)
	}
}

func TestW4_DocSourceRefNeverForgesVerifiedOrP0(t *testing.T) {
	payload := map[string]any{"findings": []any{
		map[string]any{"section_id": "blk_001", "source_ref": "docs/x.md", "claim": "a", "verified": true, "severity": "P0"},
		map[string]any{"source_ref": "docs/x.md", "claim": "b", "verified": true, "severity": "P0"},
		map[string]any{"section_id": "blk_999", "source_ref": "", "claim": "c", "verified": true, "severity": "P0"},
		map[string]any{"section_id": "blk_001", "source_ref": "doc_forged", "claim": "d", "verified": true, "severity": "P0"},
	}}
	keys := func(m map[string]any) int { return len(m) }
	before := make([]int, 0, 4)
	for _, f := range payload["findings"].([]any) {
		before = append(before, keys(f.(map[string]any)))
	}
	meta := map[string]any{}
	applyEvidenceVerify(payload, meta, evidenceInputs{mode: "doc", docSnap: w3DocSnap(), registered: map[string]bool{"doc_main": true}})
	receipt := meta["evidence_verify"].(map[string]any)
	want := []string{mcp.EvidenceVerified, mcp.EvidenceUnverified, mcp.EvidenceRefuted, mcp.EvidenceRefuted}
	got := receipt["finding_status"].([]string)
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("finding %d status %s, want %s", i, got[i], want[i])
		}
	}
	findings := payload["findings"].([]any)
	if f := findings[0].(map[string]any); f["verified"] != true || f["severity"] != "P0" {
		t.Fatalf("section-anchored finding lost its host verdict: %v", f)
	}
	for i := 1; i < 4; i++ {
		f := findings[i].(map[string]any)
		if f["verified"] != false || f["severity"] != "P1" {
			t.Fatalf("finding %d kept an unconfirmed verified/P0: %v", i, f)
		}
	}
	// No field is ever added to a finding.
	for i, f := range findings {
		if keys(f.(map[string]any)) != before[i] {
			t.Fatalf("finding %d gained a field: %v", i, f)
		}
	}
	doc := receipt["doc"].(docEvidence)
	if doc.UnverifiedExtraRefs != 2 || doc.SourceRefsCited != 1 || doc.SourceRefsRefuted != 1 || doc.SourceRefsVerified != 0 {
		t.Fatalf("source_ref receipt split wrong: %+v", doc)
	}
	if doc.SectionsCited != 3 || doc.SectionsVerified != 2 || doc.SectionsRefuted != 1 {
		t.Fatalf("section receipt wrong: %+v", doc)
	}
}

// ---- E1/E2/E4: unified L2 prompt contracts ---------------------------------

func w4AgentCfg() *config.Config {
	cfg := config.Default()
	cfg.InnerLLM.DefaultPool = "p1"
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{"p1": {
		Mode: "worktree_agent", Kind: "anthropic_messages", Endpoint: "http://127.0.0.1:8080/v1/messages",
		Model: "m1", CLIBinary: "/usr/bin/true", AgentMaxTurns: 45, AgentTimeoutSeconds: 480,
	}}
	return cfg
}

func TestW4_PromptsShareCoverageAndSourceRefContract(t *testing.T) {
	for _, must := range []string{"1-based integer index into focus_questions", "never omitted, never defaulted to 1", "atomic required item", "early-return path"} {
		if !strings.Contains(l2CoverageContract, must) {
			t.Fatalf("coverage contract missing %q", must)
		}
	}
	if !strings.Contains(l2DocFindingsContract, "only a registered asset_ref copied verbatim") ||
		!strings.Contains(l2DocFindingsContract, "go into section_id or claim") {
		t.Fatalf("doc findings contract lacks the source_ref rule: %s", l2DocFindingsContract)
	}

	cfg := w4AgentCfg()
	stub := &agentCapableStubLLM{}
	ex := &defaultSessionExecutor{cfg: cfg, repo: repokernel.New(cfg, stub), llm: stub}
	if _, _, err := ex.runDocAgentInWorkspace(context.Background(),
		mcp.SidecarWorkerRequest{Mode: "doc", AssetRef: "target_doc", Pool: "p1", TaskBrief: "update", FocusQuestions: []string{"q1", "q2"}},
		t.TempDir(), []map[string]any{{"section_id": "s1"}}, []string{"sections/s1.md"}, nil, 0, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ex.executeResearchAgent(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "research", AssetRef: "repo_main", TargetPath: t.TempDir(), Pool: "p1", TaskBrief: "inspect",
	}); err != nil {
		t.Fatal(err)
	}
	docSys, researchSys := stub.reqs[0].SystemPrompt, stub.reqs[1].SystemPrompt
	for _, must := range []string{l2CoverageContract, l2DocFindingsContract, "CARRIER CHECK", "html_containers and figure_elements", "a bare <svg> is not one"} {
		if !strings.Contains(docSys, must) {
			t.Fatalf("doc agent prompt missing %q", must)
		}
	}
	if !strings.Contains(researchSys, l2CoverageContract) || !strings.Contains(researchSys, "shallow=true") {
		t.Fatal("research prompt must carry the coverage contract and the shallow rule")
	}

	var synthSys, httpSys []string
	capture := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		if strings.Contains(req.SystemPrompt, "Trajectory Compliance Synthesizer") {
			synthSys = append(synthSys, req.SystemPrompt)
		} else {
			httpSys = append(httpSys, req.SystemPrompt)
		}
		return llm.CompletionResponse{Content: `{"status":"OK","summary":"ok","findings":[]}`}, nil
	}}
	ex2 := &defaultSessionExecutor{cfg: cfg, llm: capture}
	if _, ok := ex2.synthesizeFromTrajectory(context.Background(), mcp.SidecarWorkerRequest{Mode: "doc", AssetRef: "a"},
		llm.CompletionResponse{AgentNotes: []string{"note"}}, nil); !ok {
		t.Fatal("synthesis failed")
	}
	if _, err := ex2.executeHTTP(context.Background(), mcp.SidecarWorkerRequest{Mode: "doc", AssetRef: "a", TaskBrief: "t"}, nil); err != nil {
		t.Fatal(err)
	}
	for name, sys := range map[string]string{"synth": synthSys[0], "http": httpSys[0]} {
		if !strings.Contains(sys, l2CoverageContract) || !strings.Contains(sys, l2DocFindingsContract) {
			t.Fatalf("%s doc prompt lacks the unified q/source_ref contract", name)
		}
		if strings.Contains(sys, "coverage entries {q, status") {
			t.Fatalf("%s doc prompt still carries the old untyped q contract", name)
		}
	}
}

// ---- E3: one authoritative cumulative diff and test-count caliber ----------

func TestW4_CodeCumulativeDiffStatReconcilesAcrossCalls(t *testing.T) {
	parentDir, repoDir := initReceiptRepo(t)
	publish := true
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{parentDir}
	cfg.Sidecar.CodePublish = &publish
	cfg.InnerLLM.DefaultPool = "agent_pool"
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{
		"agent_pool": {Mode: "worktree_agent", MaxTokens: 16384, AgentTimeoutSeconds: 300},
	}
	round := 0
	var codeSys string
	client := &stubAgentLLM{agentPool: true, fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		if req.Agent == nil {
			return llm.CompletionResponse{}, errors.New("unexpected call")
		}
		codeSys = req.SystemPrompt
		work := copyPathFromLaunch(t, req.Agent)
		round++
		switch round {
		case 1: // HEAD: a=1, b=2 -> b=3, add c (+2 -1)
			_ = os.WriteFile(filepath.Join(work, "scripts", "app.mjs"), []byte("export const a = 1;\nexport const b = 3;\nexport const c = 4;\n"), 0o644)
		case 2: // edit the same file again and add a new one
			_ = os.WriteFile(filepath.Join(work, "scripts", "app.mjs"), []byte("export const a = 9;\nexport const b = 3;\nexport const c = 4;\n"), 0o644)
			_ = os.WriteFile(filepath.Join(work, "scripts", "util.mjs"), []byte("export const u = 1;\nexport const v = 2;\n"), 0o644)
		}
		return llm.CompletionResponse{
			Content: `{"status":"OK","summary":"Updated constants.","findings":[]}`,
			Agent:   &llm.AgentRun{Turns: 4, ModelRequests: 4},
			AgentTestRuns: []llm.TestRunSummary{
				{Category: "go_test", Status: "passed", Passed: 5, TopLevelPassed: 2, SubtestPassed: 3, PackagesPassed: 1, CountUnit: "tests"},
			},
		}, nil
	}}
	worker := NewWorker(cfg, nil, repokernel.New(cfg, nil), client, nil)
	runOnce := func() map[string]any {
		t.Helper()
		res, err := worker.Run(context.Background(), mcp.SidecarWorkerRequest{
			Mode: "code", AssetRef: "repo_main", AssetType: "repo", TargetPath: repoDir,
			Pool: "agent_pool", TaskBrief: "bump constants", AllowedPaths: []string{"scripts/"},
		})
		if err != nil {
			t.Fatal(err)
		}
		encoded, _ := json.Marshal(res.Payload)
		if strings.Contains(string(encoded), "export const") || strings.Contains(string(encoded), parentDir) {
			t.Fatal("receipt leaked source text or a host path")
		}
		return res.Payload["verification"].(map[string]any)
	}

	ver1 := runOnce()
	last1 := ver1["diff_stat"].(*repokernel.DiffStat)
	cum1 := ver1["cumulative_diff_stat"].(*repokernel.CumulativeDiffStat)
	if last1.Scope != repokernel.DiffScopeLastCall || last1.Insertions != 2 || last1.Deletions != 1 {
		t.Fatalf("round 1 diff_stat %+v", last1)
	}
	if *cum1 != (repokernel.CumulativeDiffStat{Scope: repokernel.DiffScopeSessionBase, FilesChanged: 1, Insertions: 2, Deletions: 1}) {
		t.Fatalf("round 1 cumulative %+v", cum1)
	}

	ver2 := runOnce()
	last2 := ver2["diff_stat"].(*repokernel.DiffStat)
	cum2 := ver2["cumulative_diff_stat"].(*repokernel.CumulativeDiffStat)
	// Last call alone: app.mjs a=1->9 (+1 -1), util.mjs (+2).
	if last2.FilesChanged != 2 || last2.Insertions != 3 || last2.Deletions != 1 {
		t.Fatalf("round 2 diff_stat %+v", last2)
	}
	// Against HEAD: app.mjs (+3 -2), util.mjs (+2). Summing the two calls
	// (+5 -2 over 3 files) would be wrong.
	if *cum2 != (repokernel.CumulativeDiffStat{Scope: repokernel.DiffScopeSessionBase, FilesChanged: 2, Insertions: 5, Deletions: 2}) {
		t.Fatalf("round 2 cumulative %+v", cum2)
	}
	// The pre-publish projection equals git's own view after publication.
	out, err := exec.Command("git", "-C", repoDir, "diff", "--numstat", "HEAD").CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "3\t2\tscripts/app.mjs" {
		t.Fatalf("git numstat after publish: %q %v", out, err)
	}
	if onDisk := repokernel.New(cfg, nil).CumulativeDiffStat(context.Background(), repoDir); onDisk == nil || *onDisk != *cum2 {
		t.Fatalf("on-disk cumulative %+v != projected %+v", onDisk, cum2)
	}

	run := ver2["test_run_summary"].(llm.TestRunSummary)
	if run.EnvScope != "sandbox_isolated" || run.CountUnit != "tests" || run.TopLevelPassed != 2 || run.SubtestPassed != 3 || run.PackagesPassed != 1 {
		t.Fatalf("test caliber labels %+v", run)
	}
	if !strings.Contains(codeSys, l2CoverageContract) {
		t.Fatal("code prompt must carry the unified coverage contract")
	}
}

func TestW4_CodeCumulativeSkipsDiscardedDelta(t *testing.T) {
	parentDir, repoDir := initReceiptRepo(t)
	publish := false
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{parentDir}
	cfg.Sidecar.CodePublish = &publish
	cfg.InnerLLM.DefaultPool = "agent_pool"
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{
		"agent_pool": {Mode: "worktree_agent", MaxTokens: 16384, AgentTimeoutSeconds: 300},
	}
	client := &stubAgentLLM{agentPool: true, fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		work := copyPathFromLaunch(t, req.Agent)
		_ = os.WriteFile(filepath.Join(work, "scripts", "app.mjs"), []byte("export const a = 1;\n"), 0o644)
		return llm.CompletionResponse{Content: `{"status":"OK","summary":"s","findings":[]}`, Agent: &llm.AgentRun{Turns: 2}}, nil
	}}
	res, err := NewWorker(cfg, nil, repokernel.New(cfg, nil), client, nil).Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "code", AssetRef: "repo_main", AssetType: "repo", TargetPath: repoDir, Pool: "agent_pool", TaskBrief: "t",
	})
	if err != nil {
		t.Fatal(err)
	}
	ver := res.Payload["verification"].(map[string]any)
	if ver["diff_stat"].(*repokernel.DiffStat).Deletions != 1 {
		t.Fatalf("last-call delta %+v", ver["diff_stat"])
	}
	if cum := ver["cumulative_diff_stat"].(*repokernel.CumulativeDiffStat); cum.FilesChanged != 0 || cum.Insertions != 0 || cum.Deletions != 0 {
		t.Fatalf("a discarded delta must not accumulate: %+v", cum)
	}
}

func TestW4_AddCodeReceiptCaliberLabels(t *testing.T) {
	meta := map[string]any{}
	runs := []llm.TestRunSummary{
		{Category: "go_test", Status: "passed", Passed: 4, TopLevelPassed: 1, SubtestPassed: 3, CountUnit: "tests"},
		{Category: "go_vet", Status: "passed"},
	}
	addCodeReceipt(meta, repokernel.HarvestScopeResult{}, runs)
	auth := meta["test_run_summary"].(llm.TestRunSummary)
	if auth.EnvScope != testEnvSandboxIsolated || auth.Passed != 4 || auth.TopLevelPassed+auth.SubtestPassed != auth.Passed {
		t.Fatalf("authoritative run lost its caliber: %+v", auth)
	}
	// The source runs are not mutated and no second count field set exists.
	if runs[0].EnvScope != "" {
		t.Fatal("addCodeReceipt mutated the observed runs")
	}
	encoded, _ := json.Marshal(auth)
	for _, banned := range []string{"total_passed", "tests_passed", "count_scope"} {
		if strings.Contains(string(encoded), banned) {
			t.Fatalf("duplicate count field %q in %s", banned, encoded)
		}
	}
	empty := map[string]any{}
	addCodeReceipt(empty, repokernel.HarvestScopeResult{}, nil)
	if _, ok := empty["test_run_summary"]; ok {
		t.Fatal("no runs must leave no summary")
	}
}

// ---- E4: doc craft metrics under verification.doc_gate ---------------------

func TestW4_DocGateCarriesCraftMetrics(t *testing.T) {
	body := "结论：采用方案甲；下一步：灰度。\n\n## 背景\n#\n<svg viewBox=\"0 0 10 10\"></svg>\n<figure><svg viewBox=\"0 0 1 1\"></svg></figure>\n"
	meta := buildDocGateMeta(dockernel.WorkspaceCommitResult{Passed: true, ChangedSections: []string{"blk_001"}},
		SessionOutput{DocUpdates: map[string]string{"blk_001": body, "blk_002": "## untouched"}})
	gate := meta["doc_gate"].(map[string]any)
	m, ok := gate["doc_craft_metrics"].(dockernel.DocCraftMetrics)
	if !ok {
		t.Fatalf("doc_craft_metrics missing: %v", gate)
	}
	if m.ChangedSections != 1 || m.PlaceholderHeadingCount != 1 || m.SVGElements != 2 || m.FigureElements != 1 || m.HTMLContainers != 0 || !m.LeadSummaryOK {
		t.Fatalf("metrics %+v", m)
	}
	encoded, _ := json.Marshal(gate["doc_craft_metrics"])
	if strings.Contains(string(encoded), "方案") || strings.Contains(string(encoded), "背景") || strings.Contains(string(encoded), "blk_") {
		t.Fatalf("craft metrics leaked text or ids: %s", encoded)
	}
}

// ---- E5: shallow-aware git_summary -----------------------------------------

func w4Git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func TestW4_GitSummaryShallowAwareness(t *testing.T) {
	full := w3GitRepo(t)
	sum := collectGitSummary(context.Background(), full)
	if sum == nil || sum.Shallow || len(sum.Commits) != 3 {
		t.Fatalf("full clone: %+v", sum)
	}

	parent := t.TempDir()
	shallow := filepath.Join(parent, "shallow")
	w4Git(t, parent, "clone", "-q", "--depth", "1", "file://"+full, shallow)
	sum = collectGitSummary(context.Background(), shallow)
	if sum == nil || !sum.Shallow || len(sum.Commits) != 1 {
		t.Fatalf("shallow clone must report shallow=true: %+v", sum)
	}

	// A linked worktree of the shallow clone has a .git file, not a dir.
	wt := filepath.Join(parent, "wt")
	w4Git(t, shallow, "worktree", "add", "-q", "--detach", wt)
	if info, err := os.Lstat(filepath.Join(wt, ".git")); err != nil || info.IsDir() {
		t.Fatalf("expected a .git file in the linked worktree: %v", err)
	}
	sum = collectGitSummary(context.Background(), wt)
	if sum == nil || !sum.Shallow {
		t.Fatalf("shallow worktree must report shallow=true: %+v", sum)
	}
	encoded, _ := json.Marshal(sum)
	if len(encoded) > gitSummaryMaxBytes || !strings.Contains(string(encoded), `"shallow":true`) {
		t.Fatalf("summary budget or flag wrong: %d %s", len(encoded), encoded)
	}
	for _, leak := range []string{parent, full, "file://", "example.internal", "corp-mail"} {
		if strings.Contains(string(encoded), leak) {
			t.Fatalf("summary leaked %q: %s", leak, encoded)
		}
	}
	if redaction.HasHostAbsolutePath(string(encoded)) || !redaction.InspectStructuralJSON(encoded).Passed {
		t.Fatalf("summary fails the redaction checks: %s", encoded)
	}
	// An already-cancelled context degrades to no summary instead of a guess.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if collectGitSummary(ctx, shallow) != nil {
		t.Fatal("cancelled context must yield no summary")
	}
}
