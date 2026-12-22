package sidecar

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

// ---- D1: doc anchor contract -------------------------------------------

func w3DocSnap() *dockernel.WorkspaceSnapshot {
	return &dockernel.WorkspaceSnapshot{Revision: "r7", Sections: []dockernel.WorkspaceSection{
		{SectionID: "blk_001"}, {SectionID: "blk_002"}, {SectionID: "audit_anchor", Protected: true},
	}}
}

func TestW3DocAnchorCheckerContract(t *testing.T) {
	registered := map[string]bool{"doc_main": true}
	check := docAnchorChecker(w3DocSnap(), registered)
	cases := []struct {
		name    string
		finding map[string]any
		status  string
		reason  string
	}{
		{"path_only_stays_unverified", map[string]any{"path": "sections/blk_001.md", "symbol": "x"}, mcp.EvidenceUnverified, ""},
		{"no_anchor", map[string]any{"claim": "c"}, mcp.EvidenceUnverified, ""},
		{"non_string_section_id", map[string]any{"section_id": 1}, mcp.EvidenceUnverified, ""},
		{"section_id_valid", map[string]any{"section_id": "blk_001"}, mcp.EvidenceVerified, ""},
		{"section_id_trimmed", map[string]any{"section_id": " blk_002 "}, mcp.EvidenceVerified, ""},
		{"section_id_unknown", map[string]any{"section_id": "blk_999"}, mcp.EvidenceRefuted, reasonUnknownSectionID},
		{"section_id_prefix_is_not_match", map[string]any{"section_id": "blk_00"}, mcp.EvidenceRefuted, reasonUnknownSectionID},
		{"block_id_fallback_valid", map[string]any{"block_id": "blk_002"}, mcp.EvidenceVerified, ""},
		{"block_id_fallback_unknown", map[string]any{"block_id": "blk_404"}, mcp.EvidenceRefuted, reasonUnknownBlockID},
		{"block_id_case_is_exact", map[string]any{"block_id": "BLK_002"}, mcp.EvidenceRefuted, reasonUnknownBlockID},
		{"block_id_with_path_still_needs_valid_block", map[string]any{"block_id": "nope", "path": "sections/blk_001.md"}, mcp.EvidenceRefuted, reasonUnknownBlockID},
		{"source_ref_valid", map[string]any{"source_ref": "doc_main"}, mcp.EvidenceVerified, ""},
		{"source_ref_unregistered", map[string]any{"source_ref": "doc_other"}, mcp.EvidenceRefuted, reasonUnregisteredRef},
		{"dual_valid", map[string]any{"section_id": "blk_001", "source_ref": "doc_main"}, mcp.EvidenceVerified, ""},
		{"dual_bad_ref", map[string]any{"section_id": "blk_001", "source_ref": "doc_other"}, mcp.EvidenceRefuted, reasonUnregisteredRef},
		{"dual_bad_section", map[string]any{"section_id": "blk_999", "source_ref": "doc_main"}, mcp.EvidenceRefuted, reasonUnknownSectionID},
		{"block_and_ref_valid", map[string]any{"block_id": "blk_001", "source_ref": "doc_main"}, mcp.EvidenceVerified, ""},
		{"block_valid_ref_bad", map[string]any{"block_id": "blk_001", "source_ref": "doc_other"}, mcp.EvidenceRefuted, reasonUnregisteredRef},
		{"section_valid_block_bad", map[string]any{"section_id": "blk_001", "block_id": "blk_404"}, mcp.EvidenceRefuted, reasonUnknownBlockID},
	}
	for _, tc := range cases {
		status, reason := check(tc.finding)
		if status != tc.status || reason != tc.reason {
			t.Errorf("%s: got (%s,%s) want (%s,%s)", tc.name, status, reason, tc.status, tc.reason)
		}
	}
	// No snapshot: an anchored finding is blocked (not checkable), never verified.
	if status, reason := docAnchorChecker(nil, registered)(map[string]any{"block_id": "blk_001"}); status != mcp.EvidenceBlocked || reason != reasonDocSnapshotAbsent {
		t.Fatalf("missing snapshot must block: %s %s", status, reason)
	}
}

// A doc run whose findings follow the new contract keeps verified anchors and
// verified self-reports; bare path findings are still revoked.
func TestW3DocContractEndToEndReceipt(t *testing.T) {
	payload := map[string]any{"findings": []any{
		map[string]any{"section_id": "blk_001", "claim": "a", "verified": true, "severity": "P0"},
		map[string]any{"block_id": "blk_002", "claim": "b", "verified": true},
		map[string]any{"source_ref": "doc_main", "claim": "c", "verified": true},
		map[string]any{"path": "sections/blk_001.md", "symbol": "s", "claim": "d", "verified": true, "severity": "P0"},
		map[string]any{"section_id": "ghost", "claim": "e", "verified": true},
	}}
	meta := map[string]any{}
	snap := w3DocSnap()
	preview := &dockernel.WorkspaceCommitResult{Revision: "r7", ChangedSections: []string{"blk_001"}}
	applyEvidenceVerify(payload, meta, evidenceInputs{mode: "doc", docSnap: snap, docPreview: preview,
		docUpdates: map[string]string{"blk_001": "text"}, registered: map[string]bool{"doc_main": true}})
	ev := meta["evidence_verify"].(map[string]any)
	pi := ev["provenance_integrity"].(provenanceIntegrity)
	if pi.Verified != 3 || pi.Unverified != 1 || pi.Refuted != 1 || pi.VerifiedRevoked != 2 || pi.P0Downgraded != 1 {
		t.Fatalf("doc integrity wrong: %+v", pi)
	}
	findings := payload["findings"].([]any)
	if findings[0].(map[string]any)["severity"] != "P0" || findings[0].(map[string]any)["verified"] != true {
		t.Fatalf("anchored doc finding must keep its labels: %+v", findings[0])
	}
	if findings[3].(map[string]any)["verified"] != false || findings[3].(map[string]any)["severity"] != "P1" {
		t.Fatalf("a bare path is no doc anchor: %+v", findings[3])
	}
	doc := ev["doc"].(docEvidence)
	// block_id counts as the section anchor where no section_id is given.
	if doc.SectionsCited != 3 || doc.SectionsVerified != 2 || doc.SectionsRefuted != 1 || doc.SourceRefsVerified != 1 || !doc.RevisionBound {
		t.Fatalf("doc evidence counters wrong: %+v", doc)
	}
	if got := ev["refuted_reason_counts"].(map[string]int); len(got) != 1 || got[reasonUnknownSectionID] != 1 {
		t.Fatalf("refuted reasons wrong: %+v", got)
	}
}

// WP3-10 regression: a revision mismatch never carries a card count, also for
// findings anchored by block_id.
func TestW3DocBlockIDRevisionMismatchZeroCards(t *testing.T) {
	card := `<svg viewBox="0 0 820 320" xmlns="http://www.w3.org/2000/svg"><text>a</text></svg>`
	payload := map[string]any{"findings": []any{map[string]any{"block_id": "blk_001"}}}
	stale := &dockernel.WorkspaceCommitResult{Revision: "r8", ChangedSections: []string{"blk_001"}}
	ev := buildDocEvidence(payload, w3DocSnap(), stale, map[string]string{"blk_001": card}, nil)
	if ev.RevisionBound || ev.Cards != (dockernel.VisualCardClassification{}) {
		t.Fatalf("mismatched revision must zero cards: %+v", ev)
	}
}

// ---- D2: authoritative DB caliber ---------------------------------------

func TestW3BuildTestEvidenceAuthoritativeDB(t *testing.T) {
	skip := llm.TestRunSummary{Category: "go_test", Status: "passed", Passed: 2, Skipped: 1, CountUnit: "tests", DBUnverified: true}
	cases := []struct {
		name         string
		runs         []llm.TestRunSummary
		dbUnverified bool
		auth         bool
		skippedRuns  int
	}{
		{"early_skip_then_clean_verbose_pass", []llm.TestRunSummary{skip,
			{Category: "go_test", Status: "passed", Passed: 9, CountUnit: "tests"}}, false, false, 1},
		{"authoritative_skip_forces_true", []llm.TestRunSummary{
			{Category: "go_test", Status: "passed", Passed: 9, CountUnit: "tests"}, skip}, true, true, 1},
		{"authoritative_early_return_no_skip_count", []llm.TestRunSummary{
			{Category: "go_test", Status: "passed", Passed: 9, CountUnit: "tests", DBUnverified: true}}, true, true, 1},
		{"package_level_final_run_cannot_clear", []llm.TestRunSummary{skip,
			{Category: "go_test", Status: "passed", Passed: 3, CountUnit: "packages"}}, true, false, 1},
		{"final_run_with_skips_cannot_clear", []llm.TestRunSummary{skip,
			{Category: "go_test", Status: "passed", Passed: 9, Skipped: 1, CountUnit: "tests"}}, true, false, 1},
		{"build_only_final_run_cannot_clear", []llm.TestRunSummary{skip,
			{Category: "go_build", Status: "passed"}}, true, true, 1},
		{"stale_final_run_cannot_clear", []llm.TestRunSummary{skip,
			{Category: "go_test", Status: "passed", Passed: 9, CountUnit: "tests", Stale: true}}, true, false, 1},
		{"failed_final_run_cannot_clear", []llm.TestRunSummary{skip,
			{Category: "go_test", Status: "failed", Passed: 8, Failed: 1, ExitCode: 1, CountUnit: "tests"}}, true, false, 1},
		{"trailing_vet_keeps_clean_verbose_authority", []llm.TestRunSummary{skip,
			{Category: "go_test", Status: "passed", Passed: 9, CountUnit: "tests"},
			{Category: "go_vet", Status: "passed"}}, false, false, 1},
		{"no_skip_anywhere", []llm.TestRunSummary{{Category: "go_test", Status: "passed", Passed: 3, CountUnit: "tests"}}, false, false, 0},
	}
	for _, tc := range cases {
		ev := buildTestEvidence(tc.runs)
		if ev.DBUnverified != tc.dbUnverified || ev.AuthoritativeDB != tc.auth || ev.DBSkippedRuns != tc.skippedRuns {
			t.Errorf("%s: got %+v want db_unverified=%v authoritative=%v runs=%d", tc.name, ev, tc.dbUnverified, tc.auth, tc.skippedRuns)
		}
	}
}

func TestW3EvidenceVerifyHistoricalSkipNoLongerPollutes(t *testing.T) {
	payload := map[string]any{"status": "OK"}
	meta := map[string]any{}
	runs := []llm.TestRunSummary{
		{Category: "go_test", Status: "passed", Passed: 2, Skipped: 1, CountUnit: "tests", DBUnverified: true},
		{Category: "go_test", Status: "passed", Passed: 9, CountUnit: "tests"},
	}
	applyEvidenceVerify(payload, meta, evidenceInputs{mode: "code", hasTests: true, testRuns: runs})
	if meta["db_unverified"] != false {
		t.Fatalf("a clean authoritative run must clear an earlier unrelated skip: %+v", meta)
	}
	tests := meta["evidence_verify"].(map[string]any)["tests"].(testEvidence)
	if tests.DBSkippedRuns != 1 || tests.AuthoritativeDB {
		t.Fatalf("history must stay counted: %+v", tests)
	}
	raw, _ := json.Marshal(payload)
	if strings.Contains(string(raw), dbUnverifiedGap) {
		t.Fatalf("no db gap expected: %s", raw)
	}
	// A worker self-report of db_unverified=true is never downgraded.
	honest := map[string]any{"db_unverified": true}
	applyEvidenceVerify(honest, map[string]any{}, evidenceInputs{mode: "code", hasTests: true, testRuns: runs})
	if honest["db_unverified"] != true {
		t.Fatalf("self-reported db_unverified must stay true: %+v", honest)
	}
	// WP3-12: the authoritative run returning early forces the flag and gap.
	forced := map[string]any{"db_unverified": false}
	fmeta := map[string]any{}
	applyEvidenceVerify(forced, fmeta, evidenceInputs{mode: "code", hasTests: true, testRuns: []llm.TestRunSummary{
		{Category: "go_test", Status: "passed", Passed: 9, CountUnit: "tests"},
		{Category: "go_test", Status: "passed", Passed: 9, CountUnit: "tests", DBUnverified: true},
	}})
	raw, _ = json.Marshal(forced)
	if fmeta["db_unverified"] != true || forced["db_unverified"] != true || !strings.Contains(string(raw), dbUnverifiedGap) {
		t.Fatalf("authoritative early return must force db_unverified: meta=%+v payload=%s", fmeta, raw)
	}
}

// ---- D3: coverage per question and reason histograms --------------------

func TestW3ReconcileCoverageDedupesByQuestion(t *testing.T) {
	statuses := []string{mcp.EvidenceVerified, mcp.EvidenceRefuted, mcp.EvidenceVerified, mcp.EvidenceBlocked}
	var coverage []any
	// Sixteen duplicate entries for two questions, as a worker may emit one
	// coverage entry per finding.
	for i := 0; i < 8; i++ {
		coverage = append(coverage, map[string]any{"q": 1, "status": "answered", "finding": 1})
		coverage = append(coverage, map[string]any{"q": float64(2), "status": "answered", "finding": 3})
	}
	coverage = append(coverage,
		map[string]any{"q": 2, "status": "answered", "finding": 2}, // cites a refuted finding
		map[string]any{"status": "answered", "finding": 1},         // no q
		map[string]any{"q": 3, "status": "answered", "finding": 1}, // out of range
		map[string]any{"q": 0, "status": "partial"},
		map[string]any{"question": "1", "status": "partial"},
	)
	payload := map[string]any{"coverage": coverage}
	tel := reconcileCoverage(payload, statuses, 2)
	want := coverageTelemetry{Questions: 2, Answered: 0, Partial: 1, Unverified: 1, AnsweredRevoked: 1, AnchoredVerified: 0, InvalidQ: 3}
	if tel != want {
		t.Fatalf("coverage telemetry: got %+v want %+v", tel, want)
	}
	if tel.Answered+tel.Partial+tel.Unverified > tel.Questions {
		t.Fatalf("per-question counts exceed questions: %+v", tel)
	}

	// Anchored answers: q1 all answered entries verified; q2 one unanchored.
	payload = map[string]any{"coverage": []any{
		map[string]any{"q": 1, "status": "answered", "finding": 1},
		map[string]any{"q": 1, "status": "answered", "finding": 3},
		map[string]any{"q": 2, "status": "answered", "finding": 1},
		map[string]any{"q": 2, "status": "answered"},
		map[string]any{"q": 3, "status": "unknown-status"},
	}}
	tel = reconcileCoverage(payload, statuses, 3)
	want = coverageTelemetry{Questions: 3, Answered: 2, Unverified: 1, AnchoredVerified: 1}
	if tel != want {
		t.Fatalf("anchored telemetry: got %+v want %+v", tel, want)
	}
	// Blocked citation revokes; a blocked anchor is never an answer.
	payload = map[string]any{"coverage": []any{map[string]any{"q": 1, "status": "answered", "finding": 4}}}
	if tel = reconcileCoverage(payload, statuses, 1); tel.Unverified != 1 || tel.AnsweredRevoked != 1 {
		t.Fatalf("blocked citation must revoke: %+v", tel)
	}
	// Without a question count every entry is counted as before.
	payload = map[string]any{"coverage": []any{
		map[string]any{"q": 1, "status": "answered", "finding": 1},
		map[string]any{"q": 1, "status": "partial"},
		map[string]any{"q": 9, "status": "answered"},
	}}
	if tel = reconcileCoverage(payload, statuses, 0); tel.Answered != 2 || tel.Partial != 1 || tel.InvalidQ != 0 || tel.AnchoredVerified != 1 {
		t.Fatalf("legacy counting changed: %+v", tel)
	}
}

func TestW3EvidencePathTildeRangeAndReasonHistogram(t *testing.T) {
	root := w2aEvidenceRepo(t)
	payload := map[string]any{"findings": []any{
		map[string]any{"path": "pkg/a.go:2~4"},                  // verified via tilde suffix
		map[string]any{"path": "pkg/a.go:4~2"},                  // inverted
		map[string]any{"path": "pkg/a.go", "lines": "0-2"},      // zero
		map[string]any{"path": "pkg/a.go", "lines": "8~11"},     // past EOF
		map[string]any{"path": "pkg/missing.go", "lines": "1"},  // missing in root
		map[string]any{"path": "pkg", "lines": "1"},             // directory with lines
		map[string]any{"path": "/etc/passwd", "lines": "1"},     // absolute
		map[string]any{"path": "../outside.go"},                 // traversal
		map[string]any{"path": "pkg%2fa.go"},                    // encoded
		map[string]any{"path": "pkg/escape.txt", "lines": "1"},  // symlink outside root
		map[string]any{"path": "pkg/a.go", "lines": "near top"}, // unparseable: unverified
	}}
	meta := map[string]any{}
	applyEvidenceVerify(payload, meta, evidenceInputs{mode: "research", codeRoot: root})
	ev := meta["evidence_verify"].(map[string]any)
	got := ev["finding_status"].([]string)
	want := []string{"verified", "refuted", "refuted", "refuted", "refuted", "refuted", "blocked", "blocked", "blocked", "blocked", "unverified"}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("finding %d: %s want %s", i+1, got[i], want[i])
		}
	}
	refuted := ev["refuted_reason_counts"].(map[string]int)
	wantRefuted := map[string]int{reasonLineInverted: 1, reasonLineZero: 1, reasonLineOutOfBounds: 1, reasonMissingInRoot: 1, reasonDirWithLines: 1}
	blocked := ev["blocked_reason_counts"].(map[string]int)
	wantBlocked := map[string]int{reasonAbsolutePath: 1, reasonParentTraversal: 1, reasonEncodedPath: 1, reasonOutsideRoot: 1}
	if fmt.Sprint(refuted) != fmt.Sprint(wantRefuted) || fmt.Sprint(blocked) != fmt.Sprint(wantBlocked) {
		t.Fatalf("reason histograms: refuted=%v blocked=%v", refuted, blocked)
	}
	pi := ev["provenance_integrity"].(provenanceIntegrity)
	sum := func(m map[string]int) (n int) {
		for _, v := range m {
			n += v
		}
		return n
	}
	if sum(refuted) != pi.Refuted || sum(blocked) != pi.Blocked {
		t.Fatalf("histograms must add up to the integrity counters: %+v", pi)
	}
	// The receipt stays content free: closed reason codes and integers only.
	raw, _ := json.Marshal(map[string]any{"r": refuted, "b": blocked})
	for _, leak := range []string{"pkg", "passwd", "escape", root, w2aSourceCanary} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("reason histogram leaked %q: %s", leak, raw)
		}
	}
	for key := range refuted {
		if !evidenceReasonCodes[key] {
			t.Fatalf("open reason key %q", key)
		}
	}
	// No root at all: blocked with a closed reason.
	nm := map[string]any{}
	applyEvidenceVerify(map[string]any{"findings": []any{map[string]any{"path": "a.go"}}}, nm, evidenceInputs{mode: "code"})
	if nm["evidence_verify"].(map[string]any)["blocked_reason_counts"].(map[string]int)[reasonNoRoot] != 1 {
		t.Fatalf("no-root reason missing: %+v", nm)
	}
}

func TestW3ReasonCountsUnknownCollapseToOther(t *testing.T) {
	rep := verifyFindings(map[string]any{"findings": []any{map[string]any{"x": 1}, map[string]any{"x": 2}}},
		func(map[string]any) (string, string) { return "made_up_status", "/abs/path leak" }, 0)
	if rep.blockedReasons[reasonInvalidStatus] != 2 || len(rep.blockedReasons) != 1 {
		t.Fatalf("invalid status must map to invalid_status: %+v", rep.blockedReasons)
	}
	rep = verifyFindings(map[string]any{"findings": []any{map[string]any{"x": 1}}},
		func(map[string]any) (string, string) { return mcp.EvidenceRefuted, "/abs/path leak" }, 0)
	if rep.refutedReasons[reasonOther] != 1 || len(rep.refutedReasons) != 1 {
		t.Fatalf("an open reason must collapse to other: %+v", rep.refutedReasons)
	}
}

// ---- D4: host read-only git_summary -------------------------------------

func w3GitRepo(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", root}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_DATE=2026-01-01T00:00:00Z", "GIT_COMMITTER_DATE=2026-01-01T00:00:00Z")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	write := func(rel, body string) {
		t.Helper()
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run("init", "-q")
	run("config", "user.email", "author.person@example.com")
	run("config", "user.name", "Author Person")
	run("remote", "add", "origin", "https://git.example.internal/team/repo.git")
	write("pkg/a.go", "package pkg\n")
	run("add", "-A")
	run("commit", "-q", "-m", "feat: add pkg a")
	write("pkg/a.go", "package pkg\n\nfunc A() {}\n")
	write("cmd/main.go", "package main\n")
	run("add", "-A")
	run("commit", "-q", "-m", "fix: wire A from main")
	write("pkg/b.go", "package pkg\n")
	run("add", "-A")
	run("commit", "-q", "-m", "chore: see https://git.example.internal/x and mail ops@example.com")
	return root
}

func TestW3GitSummaryCollectsSanitizedMetadata(t *testing.T) {
	root := w3GitRepo(t)
	sum := collectGitSummary(context.Background(), root)
	if sum == nil || len(sum.Commits) != 3 {
		t.Fatalf("expected 3 commits, got %+v", sum)
	}
	raw, _ := json.Marshal(sum)
	if len(raw) > gitSummaryMaxBytes {
		t.Fatalf("summary over budget: %d", len(raw))
	}
	for _, leak := range []string{"@", "example.com", "Author", "https", "example.internal", root, "package pkg", "func A"} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("git_summary leaked %q: %s", leak, raw)
		}
	}
	newest := sum.Commits[0]
	if newest.Subject != "" || sum.Dropped != 1 {
		t.Fatalf("subject with URL/email must be dropped: %+v dropped=%d", newest, sum.Dropped)
	}
	if len(newest.Commit) < 8 || len(newest.Commit) > 12 {
		t.Fatalf("short hash length out of range: %q", newest.Commit)
	}
	mid := sum.Commits[1]
	if mid.Subject != "fix: wire A from main" || len(mid.Files) != 2 {
		t.Fatalf("middle commit wrong: %+v", mid)
	}
	for _, f := range mid.Files {
		if strings.HasPrefix(f.Path, "/") || (f.Path != "cmd/main.go" && f.Path != "pkg/a.go") {
			t.Fatalf("file path not repo-relative: %+v", f)
		}
	}
	if mid.Files[0].Added+mid.Files[1].Added != 3 {
		t.Fatalf("numstat added lines wrong: %+v", mid.Files)
	}
}

func TestW3GitSummaryDegradesSilently(t *testing.T) {
	if collectGitSummary(context.Background(), "") != nil {
		t.Fatal("empty root must yield nil")
	}
	if collectGitSummary(context.Background(), t.TempDir()) != nil {
		t.Fatal("non-git directory must yield nil")
	}
	empty := t.TempDir()
	if out, err := exec.Command("git", "-C", empty, "init", "-q").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
	if collectGitSummary(context.Background(), empty) != nil {
		t.Fatal("repository without commits must yield nil")
	}
	// A subdirectory of a repository is not a repository root: discovery
	// never climbs to the parent.
	root := w3GitRepo(t)
	if collectGitSummary(context.Background(), filepath.Join(root, "pkg")) != nil {
		t.Fatal("subdirectory must not read the parent repository")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if collectGitSummary(ctx, root) != nil {
		t.Fatal("cancelled context must yield nil")
	}
}

func TestW3BuildGitSummaryFiltersAndBudget(t *testing.T) {
	rec := func(hash, subject string, files ...string) string {
		return "\x1e" + hash + "\x1f" + subject + "\n\n" + strings.Join(files, "\n") + "\n"
	}
	raw := rec("0123456789ab", "ok subject", "1\t2\tpkg/ok.go", "-\t-\tassets/logo.png", "3\t0\t/abs/host/file.go", "1\t1\t\"quoted\\tname.go\"", "2\t2\tpkg/../escape.go") +
		rec("aaaa111111", "leak user@example.com") +
		rec("bbbb222222", "token=abcd1234efgh5678") +
		rec("cccc333333", "ip 192.0.2.3 config") +
		rec("dddd444444", "path /home/someone/x") +
		rec("not-a-hash", "skipped")
	sum := buildGitSummary([]byte(raw))
	if sum == nil || len(sum.Commits) != 5 {
		t.Fatalf("unexpected summary: %+v", sum)
	}
	first := sum.Commits[0]
	if first.Commit != "0123456789ab" || first.Subject != "ok subject" || len(first.Files) != 2 || !first.Files[1].Binary || first.MoreFiles != 0 {
		t.Fatalf("first commit wrong: %+v", first)
	}
	for _, c := range sum.Commits[1:] {
		if c.Subject != "" {
			t.Fatalf("unsafe subject kept: %+v", c)
		}
	}
	if sum.Dropped != 7 {
		t.Fatalf("dropped count: %d", sum.Dropped)
	}
	// Adjacent all-digit hashes join into a long numeric identifier under the
	// whole-summary check: the oldest commits are dropped until it passes.
	sum = buildGitSummary([]byte(rec("1111111111", "") + rec("2222222222", "") + rec("3333333333", "")))
	if sum == nil || len(sum.Commits) != 1 || !sum.Truncated || !gitSummaryPasses(sum) {
		t.Fatalf("joined numeric hashes must be trimmed to a passing summary: %+v", sum)
	}
	// Byte budget, breadth first: ten commits with many long paths still all
	// appear, with files trimmed and counted in more_files.
	var b strings.Builder
	for i := 0; i < 10; i++ {
		var files []string
		for j := 0; j < 20; j++ {
			files = append(files, fmt.Sprintf("%d\t%d\tinternal/component_%02d/subsystem/handler_with_a_long_name_%02d.go", j, j, i, j))
		}
		b.WriteString(rec(fmt.Sprintf("c0ffee%04x", i+1), fmt.Sprintf("change number %d", i), files...))
	}
	sum = buildGitSummary([]byte(b.String()))
	enc, _ := json.Marshal(sum)
	if sum == nil || len(sum.Commits) != 10 || !sum.Truncated || len(enc) > gitSummaryMaxBytes {
		t.Fatalf("budget packing wrong: commits=%d truncated=%v bytes=%d", len(sum.Commits), sum.Truncated, len(enc))
	}
	for _, c := range sum.Commits {
		if len(c.Files)+c.MoreFiles != 20 {
			t.Fatalf("file accounting wrong: %+v", c)
		}
	}
}

// The research session gets git_summary in its L2 user context (never in the
// system prompt or the L1 frame), stays read-only, and the prompt tells the
// worker to cross-check or to state the gap.
func TestW3ResearchInjectsGitSummaryReadOnly(t *testing.T) {
	repo := w3GitRepo(t)
	cfg := config.Default()
	cfg.InnerLLM.DefaultPool = "p1"
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{"p1": {
		Mode: "worktree_agent", Kind: "anthropic_messages", Endpoint: "http://127.0.0.1:8080/v1/messages",
		Model: "m1", CLIBinary: "/usr/bin/true", AgentMaxTurns: 45, AgentTimeoutSeconds: 480,
	}}
	stub := &agentCapableStubLLM{}
	ex := &defaultSessionExecutor{cfg: cfg, repo: repokernel.New(cfg, stub), llm: stub}
	out, err := ex.executeResearchAgent(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "research", AssetRef: "repo_main", TargetPath: repo, Pool: "p1", TaskBrief: "audit recent commits",
	})
	if err != nil {
		t.Fatal(err)
	}
	req := stub.reqs[0]
	var user map[string]any
	if err := json.Unmarshal([]byte(req.UserPrompt), &user); err != nil {
		t.Fatal(err)
	}
	gs, ok := user["git_summary"].(map[string]any)
	if !ok || len(gs["commits"].([]any)) != 3 || out.GitSummaryCommits != 3 {
		t.Fatalf("git_summary not injected: %v commits=%d", user["git_summary"], out.GitSummaryCommits)
	}
	if req.Agent == nil || !req.Agent.ReadOnly {
		t.Fatal("research must stay read-only")
	}
	if strings.Contains(req.SystemPrompt, "fix: wire A from main") {
		t.Fatal("git_summary must not be copied into the system prompt")
	}
	for _, must := range []string{"COMMIT SCOPE", "git_summary", "per-commit diffs were not verified", "CONDITIONAL RULES", "question-required risk"} {
		if !strings.Contains(req.SystemPrompt, must) {
			t.Fatalf("research prompt missing %q", must)
		}
	}
	// Non-git target: no key at all, receipt zero.
	stub.reqs = nil
	out, err = ex.executeResearchAgent(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "research", AssetRef: "repo_main", TargetPath: t.TempDir(), Pool: "p1", TaskBrief: "inspect",
	})
	if err != nil || strings.Contains(stub.reqs[0].UserPrompt, "git_summary") || out.GitSummaryCommits != 0 {
		t.Fatalf("non-git target must not carry git_summary: %v %s", err, stub.reqs[0].UserPrompt)
	}
}

// ---- D1/D5: L2 prompt contracts -----------------------------------------

func TestW3DocPromptsRequireSectionAnchors(t *testing.T) {
	cfg := config.Default()
	cfg.InnerLLM.DefaultPool = "p1"
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{"p1": {
		Mode: "worktree_agent", Kind: "anthropic_messages", Endpoint: "http://127.0.0.1:8080/v1/messages",
		Model: "m1", CLIBinary: "/usr/bin/true", AgentMaxTurns: 45, AgentTimeoutSeconds: 480,
	}}
	stub := &agentCapableStubLLM{}
	ex := &defaultSessionExecutor{cfg: cfg, repo: repokernel.New(cfg, stub), llm: stub}
	if _, _, err := ex.runDocAgentInWorkspace(context.Background(),
		mcp.SidecarWorkerRequest{Mode: "doc", AssetRef: "target_doc", Pool: "p1", TaskBrief: "update"},
		t.TempDir(), []map[string]any{{"section_id": "s1"}}, []string{"sections/s1.md"}, nil, 0, nil); err != nil {
		t.Fatal(err)
	}
	docSys := stub.reqs[0].SystemPrompt
	for _, must := range []string{"{section_id, source_ref, claim, verified}", "a path alone is never a doc anchor", "column count and status values", "CONDITIONAL RULES"} {
		if !strings.Contains(docSys, must) {
			t.Fatalf("doc prompt missing %q", must)
		}
	}
	if strings.Contains(docSys, "{path, symbol, claim, verified}") {
		t.Fatal("doc prompt still asks for path anchors")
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
	for _, mode := range []string{"doc", "research"} {
		if _, ok := ex2.synthesizeFromTrajectory(context.Background(), mcp.SidecarWorkerRequest{Mode: mode, AssetRef: "a"},
			llm.CompletionResponse{AgentNotes: []string{"note"}}, nil); !ok {
			t.Fatal("synthesis failed")
		}
		if _, err := ex2.executeHTTP(context.Background(), mcp.SidecarWorkerRequest{Mode: mode, AssetRef: "a", TaskBrief: "t"}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(synthSys[0], l2DocFindingsContract) || strings.Contains(synthSys[1], l2DocFindingsContract) || !strings.Contains(synthSys[1], "{path, lines, symbol, claim, verified}") {
		t.Fatal("synthesis findings contract must follow the mode")
	}
	if !strings.Contains(httpSys[0], l2DocFindingsContract) || !strings.Contains(httpSys[1], "findings (path, lines, symbol, claim, verified)") {
		t.Fatal("http findings contract must follow the mode")
	}
}

func TestW3InstructionsSlimConditionalRules(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(promptContractRepoRoot(t), "prompts", "instructions.md"))
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > promptContractMaxInstructionsBytes {
		t.Fatalf("instructions.md is %d bytes, over %d", len(data), promptContractMaxInstructionsBytes)
	}
	text := string(data)
	for _, must := range []string{
		"**Conditional rules** (only when involved)",
		"P0 only for falsifiable blocking defects",
		"keep every question-required risk (unverified if unproven)",
		"As-Is from the least-privilege To-Be",
		"mask sensitive IDs, invent no contacts",
		"minimal re-check steps",
		"confirm the target block's columns and status values first",
		"`verification.git_summary_commits`",
		"`blocked` means unchecked, not fabricated",
		"Lead with conclusions and anchors",
	} {
		if !strings.Contains(text, must) {
			t.Errorf("instructions.md missing %q", must)
		}
	}
	// No global length cap and no unconditional table freeze.
	for _, banned := range []string{"≤160", "<=160", "160 char", "every table column", "byte-identical table"} {
		if strings.Contains(text, banned) || strings.Contains(l2ConditionalGuidance, banned) {
			t.Errorf("banned global rule %q present", banned)
		}
	}
}
