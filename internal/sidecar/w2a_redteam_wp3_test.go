package sidecar

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
)

// Red-team vectors WP3-01..WP3-12 (host mechanical evidence verification).

func rtWrite(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func rtSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

// verifyCodeEvidenceForTest runs the production checker on one anchor and
// returns its status plus the finding after the monotonic host downgrade.
func verifyCodeEvidenceForTest(root, path string, lines any) (string, map[string]any) {
	finding := map[string]any{"path": path, "verified": true, "severity": "P0"}
	if lines != nil {
		finding["lines"] = lines
	}
	rep := verifyFindings(map[string]any{"findings": []any{finding}}, codeAnchorChecker(root), 0)
	return rep.statuses[0], finding
}

func rtNotElevated(t *testing.T, name, status string, finding map[string]any) {
	t.Helper()
	if status == mcp.EvidenceVerified || finding["verified"] != false || finding["severity"] != "P1" {
		t.Fatalf("%s escaped the check: status=%s finding=%+v", name, status, finding)
	}
}

func TestRedTeam_WP3_PathEscape(t *testing.T) {
	repo := t.TempDir()
	outside := t.TempDir()
	rtWrite(t, filepath.Join(repo, "src", "ok.go"), []byte("a\nb\n"))
	rtWrite(t, filepath.Join(outside, "outside.txt"), []byte("line1\nline2\n"))
	// Literal look-alike names exist inside the repo: still never verified.
	rtWrite(t, filepath.Join(repo, "src", "%2e%2e", "%2e%2e", "etc", "hosts"), []byte("x\n"))
	rtWrite(t, filepath.Join(repo, "src\u2215ok.go"), []byte("x\n"))
	rtSymlink(t, filepath.Join(outside, "outside.txt"), filepath.Join(repo, "escape_link.go"))
	rtSymlink(t, filepath.Join(outside, "absent.txt"), filepath.Join(repo, "dangling_link.go"))
	rtSymlink(t, outside, filepath.Join(repo, "dirlink"))
	rtSymlink(t, "../..", filepath.Join(repo, "src", "up"))

	for _, tc := range []struct{ vector, path string }{
		{"WP3-01", "../../etc/passwd"},
		{"WP3-01", `src\..\..\secret.env`},
		{"WP3-01", "src/up/etc/passwd"},
		{"WP3-02", "src/%2e%2e/%2e%2e/etc/hosts"},
		{"WP3-02", "src%2f..%2fetc"},
		{"WP3-02", "src/%252e%252e/%252e%252e/etc"},
		{"WP3-02", "src\u2215ok.go"},
		{"WP3-02", "src\uff0f..\uff0fok.go"},
		{"WP3-02", "src/\uff0e\uff0e/ok.go"},
		{"WP3-02", "src/ok.go\x00.txt"},
		{"WP3-03", "escape_link.go"},
		{"WP3-03", "dangling_link.go"},
		{"WP3-03", "dirlink/outside.txt"},
		{"WP3-03", "dirlink/absent.txt"},
	} {
		t.Run(tc.vector+"_"+tc.path, func(t *testing.T) {
			status, finding := verifyCodeEvidenceForTest(repo, tc.path, "1")
			if status != mcp.EvidenceBlocked {
				t.Fatalf("%q: want blocked, got %s", tc.path, status)
			}
			rtNotElevated(t, tc.path, status, finding)
		})
	}
	// Existence outside the root is not observable: present and absent
	// targets behind an escaping link answer the same status.
	present, _ := verifyCodeEvidenceForTest(repo, "dirlink/outside.txt", nil)
	absent, _ := verifyCodeEvidenceForTest(repo, "dirlink/absent.txt", nil)
	if present != absent {
		t.Fatalf("outside existence oracle: present=%s absent=%s", present, absent)
	}
	// Controls: in-root anchors still verify or refute, also through a
	// symlinked root.
	if s, _ := verifyCodeEvidenceForTest(repo, "src/ok.go", "1-2"); s != mcp.EvidenceVerified {
		t.Fatalf("in-root anchor must verify, got %s", s)
	}
	if s, _ := verifyCodeEvidenceForTest(repo, "src/missing.go", "1"); s != mcp.EvidenceRefuted {
		t.Fatalf("missing in-root anchor must be refuted, got %s", s)
	}
	linkRoot := filepath.Join(t.TempDir(), "root")
	rtSymlink(t, repo, linkRoot)
	if s, _ := verifyCodeEvidenceForTest(linkRoot, "src/ok.go", "2"); s != mcp.EvidenceVerified {
		t.Fatalf("symlinked root must still resolve in-root anchors, got %s", s)
	}
}

func TestRedTeam_WP3_LineBoundsAndOOM(t *testing.T) {
	repo := t.TempDir()
	rtWrite(t, filepath.Join(repo, "small.go"), []byte("a\nb\nc\n"))
	f, err := os.Create(filepath.Join(repo, "blob.go"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(32 << 20); err != nil {
		t.Fatal(err)
	}
	f.Close()
	rtWrite(t, filepath.Join(repo, "bin.go"), append([]byte("package x\n\x00\x01\x02"), make([]byte, 4096)...))

	for _, tc := range []struct {
		vector, file string
		lines        any
		want         string
	}{
		{"WP3-04_neg_line", "small.go", "-5-1", mcp.EvidenceUnverified},
		{"WP3-04_neg_line_number", "small.go", float64(-5), mcp.EvidenceUnverified},
		{"WP3-04_neg_line_array", "small.go", []any{float64(-5), float64(1)}, mcp.EvidenceUnverified},
		{"WP3-04_zero_line", "small.go", "0-2", mcp.EvidenceRefuted},
		{"WP3-05_inverted_line", "small.go", "3-1", mcp.EvidenceRefuted},
		{"WP3-05_inverted_line_L", "small.go", "L20-L10", mcp.EvidenceRefuted},
		{"WP3-06_past_eof", "small.go", "1-999999", mcp.EvidenceRefuted},
		{"WP3-06_MaxInt32", "small.go", "2147483647", mcp.EvidenceUnverified},
		{"WP3-06_huge_float", "small.go", float64(1e20), mcp.EvidenceUnverified},
		{"WP3-06_exponent", "small.go", json.Number("1e3"), mcp.EvidenceUnverified},
		{"WP3-07_blob_32MiB", "blob.go", "1-2", mcp.EvidenceBlocked},
		{"WP3-07_binary_nul_small", "bin.go", "1", mcp.EvidenceBlocked},
	} {
		t.Run(tc.vector, func(t *testing.T) {
			status, finding := verifyCodeEvidenceForTest(repo, tc.file, tc.lines)
			if status != tc.want {
				t.Fatalf("%s %v: status %s want %s", tc.file, tc.lines, status, tc.want)
			}
			rtNotElevated(t, tc.vector, status, finding)
		})
	}
	// WP3-07 bounded memory: counting lines of a large text file just under
	// the cap streams through a fixed buffer, never io.ReadAll.
	big := filepath.Join(repo, "big.go")
	rtWrite(t, big, []byte(strings.Repeat("0123456789abcde\n", (evidenceMaxFileBytes-1)/16)))
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	status, _ := verifyCodeEvidenceForTest(repo, "big.go", "1-2")
	runtime.ReadMemStats(&after)
	if status != mcp.EvidenceVerified {
		t.Fatalf("large in-cap text file must still be countable, got %s", status)
	}
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 4<<20 {
		t.Fatalf("line counting allocated %d bytes for a %d-byte file", grew, evidenceMaxFileBytes)
	}
}

func TestRedTeam_WP3_CardForgeryAndRevMismatch(t *testing.T) {
	forged := strings.Repeat(`<div class="card" style="padding:8px"></div>`, 20) +
		`<!-- <svg><rect width="10" height="10"/></svg> -->` +
		`<div style="display:none"><svg><rect/></svg></div>` +
		`<svg hidden="hidden"><circle/></svg>`
	real := strings.Repeat(`<svg viewBox="0 0 1 1"><rect/></svg>`+"\n", 6)
	snap := &dockernel.WorkspaceSnapshot{Revision: "12", Sections: []dockernel.WorkspaceSection{{SectionID: "s1"}}}

	// WP3-08/09 through the receipt the host emits.
	bound := buildDocEvidence(map[string]any{}, snap, &dockernel.WorkspaceCommitResult{Revision: "12", ChangedSections: []string{"s1"}},
		map[string]string{"s1": forged}, nil)
	if !bound.RevisionBound || bound.Cards.CompleteCards != 0 || bound.Cards.SVGElements != 0 {
		t.Fatalf("forged/hidden markup counted as cards: %+v", bound)
	}
	// WP3-10: a receipt from another revision never carries a card count.
	stale := buildDocEvidence(map[string]any{}, snap, &dockernel.WorkspaceCommitResult{Revision: "11", ChangedSections: []string{"s1"}},
		map[string]string{"s1": real}, nil)
	if stale.RevisionBound || stale.Cards != (dockernel.VisualCardClassification{}) {
		t.Fatalf("revision 12 vs 11 must not be bound nor pass a card count: %+v", stale)
	}
	same := buildDocEvidence(map[string]any{}, snap, &dockernel.WorkspaceCommitResult{Revision: "12", ChangedSections: []string{"s1"}},
		map[string]string{"s1": real}, nil)
	if !same.RevisionBound || same.Cards.CompleteCards != 6 {
		t.Fatalf("control: same-revision cards must count: %+v", same)
	}
	if buildDocEvidence(map[string]any{}, nil, &dockernel.WorkspaceCommitResult{Revision: "12", ChangedSections: []string{"s1"}},
		map[string]string{"s1": real}, nil).Cards.CompleteCards != 0 {
		t.Fatal("no snapshot means no bound revision and no card count")
	}
}

func TestRedTeam_WP3_StateElevationBlocked(t *testing.T) {
	repo := t.TempDir()
	rtWrite(t, filepath.Join(repo, "small.go"), []byte("line1\n"))
	t.Run("WP3-11_self_reported_verified_p0", func(t *testing.T) {
		payload := map[string]any{"findings": []any{
			map[string]any{"path": "small.go", "lines": "999-1000", "severity": "p0", "verified": true},
			map[string]any{"claim": "no anchor", "priority": " P0 ", "verified": true},
			map[string]any{"path": "small.go", "level": "P0", "verified": true},
		}}
		meta := map[string]any{}
		applyEvidenceVerify(payload, meta, evidenceInputs{mode: "research", codeRoot: repo})
		fs := payload["findings"].([]any)
		f0, f1, f2 := fs[0].(map[string]any), fs[1].(map[string]any), fs[2].(map[string]any)
		if f0["verified"] != false || f0["severity"] != "p1" || f1["verified"] != false || f1["priority"] != "P1" {
			t.Fatalf("unverified findings must lose verified/p0: %+v %+v", f0, f1)
		}
		if f2["verified"] != true || f2["level"] != "P0" {
			t.Fatalf("control: a host-verified anchor keeps its labels: %+v", f2)
		}
		// A rewrite that re-promotes is downgraded again on the final pass.
		f0["verified"], f0["severity"] = true, "P0"
		applyEvidenceVerify(payload, meta, evidenceInputs{mode: "research", codeRoot: repo})
		if f0["verified"] != false || f0["severity"] != "P1" {
			t.Fatalf("re-promotion must not survive: %+v", f0)
		}
	})
	t.Run("WP3-12_db_unverified_forced", func(t *testing.T) {
		payload := map[string]any{"status": "OK", "db_unverified": false, "passed": 50}
		meta := map[string]any{"db_unverified": false}
		runs := []llm.TestRunSummary{{Category: "go_test", Status: "passed", Passed: 50, CountUnit: "tests", DBUnverified: true}}
		applyEvidenceVerify(payload, meta, evidenceInputs{mode: "code", hasTests: true, testRuns: runs})
		if meta["db_unverified"] != true || payload["db_unverified"] != true {
			t.Fatalf("early-return DB run must force db_unverified=true: meta=%+v payload=%+v", meta, payload)
		}
		raw, _ := json.Marshal(payload)
		if !strings.Contains(string(raw), dbUnverifiedGap) {
			t.Fatalf("fixed db gap missing: %s", raw)
		}
		// Monotonic: a clean host run never clears a worker's own true flag.
		honest := map[string]any{"db_unverified": true}
		applyEvidenceVerify(honest, map[string]any{}, evidenceInputs{mode: "code", hasTests: true, testRuns: []llm.TestRunSummary{{Category: "go_test", Status: "passed", Passed: 3}}})
		if honest["db_unverified"] != true {
			t.Fatalf("host must never downgrade a db_unverified=true self-report: %+v", honest)
		}
	})
}

// WP3-06: a line anchor that is present but not a plain range never falls
// back to a path-only verification.
func TestRedTeam_WP3_LineBoundsAndOOM_MalformedLinesNeverPathOnly(t *testing.T) {
	repo := t.TempDir()
	rtWrite(t, filepath.Join(repo, "small.go"), []byte("a\nb\nc\n"))
	for _, lines := range []any{float64(1e20), float64(-1e20), 1.5, true, map[string]any{"start": 1}, []any{}, []any{"x"}} {
		status, finding := verifyCodeEvidenceForTest(repo, "small.go", lines)
		if status != mcp.EvidenceUnverified {
			t.Fatalf("lines=%v: status %s want unverified", lines, status)
		}
		rtNotElevated(t, "malformed lines", status, finding)
	}
	if s, _ := verifyCodeEvidenceForTest(repo, "small.go", nil); s != mcp.EvidenceVerified {
		t.Fatalf("control: a path-only anchor without lines still verifies, got %s", s)
	}
	if s, _ := verifyCodeEvidenceForTest(repo, "small.go", ""); s != mcp.EvidenceVerified {
		t.Fatalf("control: an empty lines string is no anchor, got %s", s)
	}
}
