package sidecar

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
)

const w2aSourceCanary = "W2ASRCCANARY_do_not_leak"

func w2aEvidenceRepo(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	lines := make([]string, 10)
	for i := range lines {
		lines[i] = "line " + w2aSourceCanary
	}
	if err := os.MkdirAll(filepath.Join(root, "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "pkg", "a.go"), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(root, "pkg", "escape.txt")); err != nil {
		t.Fatal(err)
	}
	return root
}

// Code/audit domain: host path existence and line bounds, monotonic verified
// revocation and P0 downgrade, closed statuses and zero source content.
func TestW2AEvidenceVerifyCodeAnchors(t *testing.T) {
	root := w2aEvidenceRepo(t)
	payload := map[string]any{
		"findings": []any{
			map[string]any{"path": "pkg/a.go", "lines": "1-5", "verified": true, "severity": "P0"},
			map[string]any{"path": "pkg/a.go", "lines": "8-20", "verified": true, "severity": "P0"},
			map[string]any{"path": "pkg/missing.go", "lines": "1", "verified": true, "priority": "p0"},
			map[string]any{"path": "../outside.go", "verified": true},
			map[string]any{"path": "/srv/abs.go", "verified": true},
			map[string]any{"claim": "no anchor", "verified": true, "severity": "P0"},
			map[string]any{"path": "pkg/a.go:3-4"},
			map[string]any{"path": "pkg/escape.txt"},
			map[string]any{"path": "pkg/a.go", "lines": "L2-L3"},
			map[string]any{"path": "pkg/a.go", "lines": "around the top"},
			map[string]any{"path": "pkg/a.go", "lines": float64(10)},
			map[string]any{"path": "pkg/a.go", "lines": "0-2"},
		},
		"coverage": []any{
			map[string]any{"q": 1, "status": "answered", "finding": 2},
			map[string]any{"q": 2, "status": "answered", "finding": 1},
			map[string]any{"q": 3, "status": "partial"},
		},
	}
	meta := map[string]any{}
	applyEvidenceVerify(payload, meta, evidenceInputs{mode: "research", codeRoot: root, questions: 3})
	ev := meta["evidence_verify"].(map[string]any)
	want := []string{"verified", "refuted", "refuted", "blocked", "blocked", "unverified", "verified", "blocked", "verified", "unverified", "verified", "refuted"}
	got := ev["finding_status"].([]string)
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("finding %d: status %q want %q", i+1, got[i], want[i])
		}
	}
	pi := ev["provenance_integrity"].(provenanceIntegrity)
	if pi.Findings != 12 || pi.Verified != 4 || pi.Refuted != 3 || pi.Blocked != 3 || pi.Unverified != 2 {
		t.Fatalf("integrity counters wrong: %+v", pi)
	}
	findings := payload["findings"].([]any)
	f0, f1, f2, f5 := findings[0].(map[string]any), findings[1].(map[string]any), findings[2].(map[string]any), findings[5].(map[string]any)
	if f0["verified"] != true || f0["severity"] != "P0" {
		t.Fatalf("host-verified finding must keep its labels: %+v", f0)
	}
	if f1["verified"] != false || f1["severity"] != "P1" || f2["priority"] != "p1" || f5["severity"] != "P1" {
		t.Fatalf("unverified anchors must lose verified and P0: %+v %+v %+v", f1, f2, f5)
	}
	if pi.VerifiedRevoked != 5 || pi.P0Downgraded != 3 {
		t.Fatalf("revocation counters wrong: %+v", pi)
	}
	cov := ev["coverage_telemetry"].(coverageTelemetry)
	if cov.Questions != 3 || cov.Answered != 1 || cov.Partial != 1 || cov.Unverified != 1 || cov.AnsweredRevoked != 1 || cov.AnchoredVerified != 1 {
		t.Fatalf("coverage telemetry wrong: %+v", cov)
	}
	if payload["coverage"].([]any)[0].(map[string]any)["status"] != "unverified" {
		t.Fatal("answered coverage citing a refuted finding must be downgraded")
	}
	raw, _ := json.Marshal(map[string]any{"payload": payload, "meta": meta})
	if strings.Contains(string(raw), w2aSourceCanary) || strings.Contains(string(raw), "disputed") || strings.Contains(string(raw), root) {
		t.Fatalf("receipt must be content-free and closed: %s", raw)
	}
	for _, s := range mcp.EvidenceStatuses {
		if !mcp.ValidEvidenceStatus(s) || s == "disputed" {
			t.Fatalf("closed vocabulary violated by %q", s)
		}
	}
	if mcp.ValidEvidenceStatus("disputed") {
		t.Fatal("disputed must not be a host status")
	}
	// A second pass (the post-gate reconcile) never re-promotes anything.
	f1["verified"], f1["severity"] = true, "P0"
	applyEvidenceVerify(payload, meta, evidenceInputs{mode: "research", codeRoot: root, questions: 3})
	if f1["verified"] != false || f1["severity"] != "P1" {
		t.Fatalf("post-gate reconcile must re-apply the downgrade: %+v", f1)
	}
}

// Doc domain: section ids against the exact snapshot revision, source_ref
// against registered handles, and a card classification that separates
// complete visual cards from SVG/HTML elements, images and styled nodes.
func TestW2AEvidenceVerifyDocSectionsAndCards(t *testing.T) {
	var body strings.Builder
	body.WriteString("<figure><svg viewBox=\"0 0 1 1\"><rect/></svg><figcaption>流程</figcaption></figure>\n")
	body.WriteString("<svg viewBox=\"0 0 1 1\"><circle/></svg>\n")
	body.WriteString("<html><body><p>交互卡</p></body></html>\n")
	body.WriteString("![架构](card.png)\n")
	for i := 0; i < 73; i++ {
		body.WriteString("<div style=\"padding:4px\">要点</div>\n")
	}
	body.WriteString("```html\n<svg></svg><div style=\"x\">fenced</div>\n```\n")
	snap := &dockernel.WorkspaceSnapshot{Revision: "r7", Sections: []dockernel.WorkspaceSection{{SectionID: "s1"}, {SectionID: "s2", Protected: true}}}
	preview := &dockernel.WorkspaceCommitResult{Revision: "r7", ChangedSections: []string{"s1"}}
	payload := map[string]any{"findings": []any{
		map[string]any{"section_id": "s1", "verified": true},
		map[string]any{"section_id": "s9", "verified": true},
		map[string]any{"source_ref": "repo_main"},
		map[string]any{"source_ref": "guessed_repo", "verified": true},
	}}
	meta := map[string]any{}
	applyEvidenceVerify(payload, meta, evidenceInputs{
		mode: "doc", docSnap: snap, docPreview: preview,
		docUpdates: map[string]string{"s1": body.String()},
		registered: registeredAssetRefs(map[string]string{"repo_main": "x"}, nil),
	})
	ev := meta["evidence_verify"].(map[string]any)
	if got := strings.Join(ev["finding_status"].([]string), ","); got != "verified,refuted,verified,refuted" {
		t.Fatalf("doc anchor statuses wrong: %s", got)
	}
	doc := ev["doc"].(docEvidence)
	if !doc.RevisionBound || doc.ChangedSections != 1 || doc.SectionsCited != 2 || doc.SectionsVerified != 1 || doc.SectionsRefuted != 1 ||
		doc.SourceRefsCited != 2 || doc.SourceRefsVerified != 1 || doc.SourceRefsRefuted != 1 {
		t.Fatalf("doc evidence counters wrong: %+v", doc)
	}
	c := doc.Cards
	if c.CompleteCards != 3 || c.SVGElements != 2 || c.HTMLContainers != 1 || c.Images != 1 || c.StyledNodes != 73 {
		t.Fatalf("card classification wrong: %+v", c)
	}
	stale := &dockernel.WorkspaceCommitResult{Revision: "r8", ChangedSections: []string{"s1"}}
	if buildDocEvidence(payload, snap, stale, nil, nil).RevisionBound {
		t.Fatal("a preview at another revision must not be reported as bound")
	}
}

// Test/DB domain: early-return or skipped database runs surface the closed
// db_unverified flag and a fixed gap, never a database-verified claim.
func TestW2AEvidenceVerifyDBUnverified(t *testing.T) {
	payload := map[string]any{"status": "OK"}
	meta := map[string]any{}
	runs := []llm.TestRunSummary{
		{Category: "go_test", Status: "passed", Passed: 12, CountUnit: "tests", DBUnverified: true},
	}
	applyEvidenceVerify(payload, meta, evidenceInputs{mode: "code", hasTests: true, testRuns: runs})
	if meta["db_unverified"] != true {
		t.Fatalf("db_unverified must be set: %+v", meta)
	}
	tests := meta["evidence_verify"].(map[string]any)["tests"].(testEvidence)
	if tests.Runs != 1 || tests.DBSkippedRuns != 1 || !tests.AuthoritativeDB {
		t.Fatalf("test evidence wrong: %+v", tests)
	}
	raw, _ := json.Marshal(payload)
	if !strings.Contains(string(raw), dbUnverifiedGap) {
		t.Fatalf("fixed db gap missing: %s", raw)
	}
	clean := map[string]any{}
	applyEvidenceVerify(map[string]any{}, clean, evidenceInputs{mode: "code", hasTests: true, testRuns: []llm.TestRunSummary{{Category: "go_test", Status: "passed", Passed: 3, CountUnit: "tests"}}})
	if clean["db_unverified"] != false {
		t.Fatalf("a normal run must report db_unverified=false: %+v", clean)
	}
}

// End to end through a research run: the receipt carries the integer
// counters and a refuted anchor reaches L1 downgraded.
func TestW2AEvidenceVerifyThroughResearchRun(t *testing.T) {
	root := w2aEvidenceRepo(t)
	payload := map[string]any{"status": "OK", "summary": "核查完成", "findings": []any{
		map[string]any{"path": "pkg/a.go", "lines": "2-4", "claim": "入口在此", "verified": true, "severity": "P0"},
		map[string]any{"path": "pkg/a.go", "lines": "40-44", "claim": "越界引用", "verified": true, "severity": "P0"},
	}}
	w, req := w2aResearchWorker(t, nil, payload)
	req.TargetPath = root
	res, err := w.Run(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	ver := res.Payload["verification"].(map[string]any)
	ev, ok := ver["evidence_verify"].(map[string]any)
	if !ok {
		t.Fatalf("evidence_verify receipt missing: %+v", ver)
	}
	pi := ev["provenance_integrity"].(provenanceIntegrity)
	if pi.Verified != 1 || pi.Refuted != 1 || pi.P0Downgraded != 1 {
		t.Fatalf("research receipt counters wrong: %+v", pi)
	}
	second := res.Payload["findings"].([]any)[1].(map[string]any)
	if second["verified"] != false || second["severity"] != "P1" {
		t.Fatalf("out-of-range anchor must reach L1 downgraded: %+v", second)
	}
	raw, _ := json.Marshal(res.Payload)
	if strings.Contains(string(raw), w2aSourceCanary) {
		t.Fatal("receipt leaked source content")
	}
}
