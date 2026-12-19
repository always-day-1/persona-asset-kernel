package redaction

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// opusTailLine is a distinctive source line placed after the index cut-off.
const opusTailLine = "func reconcileLedgerShardWindow(accountShard int, cutoverEpoch int64) error { return replayShardJournal(accountShard, cutoverEpoch, journalCursorFloor) }"

// opusTailProse is a long comment sentence (>=18 tokens) placed after the cap.
const opusTailProse = "the shard reconciler replays the journal from the cursor floor when the cutover epoch passes for each account shard in order"

// TestOpusTailVectorBeyondIndexBudget closes PAK12-INDEX-02-TAILVEC with small
// injected budgets standing in for the 4 MiB per-file and 256 MiB total caps.
// Code-shaped lines past the cut-off are still refused by the index-free
// INLINE_CODE_EXCERPT rule; comment prose past the cut-off is the real blind
// spot: default mode lets it through but marks coverage incomplete, strict
// mode refuses coverage before any model spend.
func TestOpusTailVectorBeyondIndexBudget(t *testing.T) {
	dir := t.TempDir()
	filler := strings.Repeat("// filler line to push the marker past the cap\n", 40)
	tail := filepath.Join(dir, "tail.go")
	body := "package tail\n" + filler + opusTailLine + "\n// " + opusTailProse + "\n"
	if err := os.WriteFile(tail, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	head := filepath.Join(dir, "head.go")
	if err := os.WriteFile(head, []byte("package head\n"+filler), 0o600); err != nil {
		t.Fatal(err)
	}
	codeVec := map[string]any{"summary": "quoted: " + opusTailLine}
	proseVec := map[string]any{"summary": "quoted: " + opusTailProse}

	full := New(Config{SourceFiles: []string{tail}})
	if v := full.InspectJSON(proseVec); v.Passed || !opusHasRule(v, "RAW_SOURCE_PROSE_SMUGGLE") {
		t.Fatalf("control: indexed prose must be blocked, got %+v", v.Violations)
	}

	cases := []struct {
		name string
		cfg  Config
	}{
		{"per-file cap (4 MiB stand-in)", Config{SourceFiles: []string{tail}, MaxIndexFileBytes: 512}},
		{"total cap (256 MiB stand-in)", Config{SourceFiles: []string{head, tail}, MaxIndexTotalBytes: int64(len(filler)) + 32}},
	}
	for _, tc := range cases {
		g := New(tc.cfg)
		if st := g.IndexStats(); st.CoverageComplete || g.IndexCoverageSatisfied() {
			t.Fatalf("%s: coverage must be marked incomplete, got %+v", tc.name, st)
		}
		if v := g.InspectJSON(codeVec); v.Passed || !opusHasRule(v, "INLINE_CODE_EXCERPT_DENIED") {
			t.Fatalf("%s: code-shaped tail must stay blocked without the index, got %+v", tc.name, v.Violations)
		}
		if v := g.InspectJSON(proseVec); !v.Passed {
			t.Fatalf("%s: expected the documented default-mode blind spot; update this test if the gate now covers it: %+v", tc.name, v.Violations)
		}
		strict := tc.cfg
		strict.StrictIndexCoverage = true
		if New(strict).IndexCoverageSatisfied() {
			t.Fatalf("%s: strict mode must refuse incomplete coverage", tc.name)
		}
	}
}

func opusHasRule(v Verdict, id string) bool {
	for _, x := range v.Violations {
		if x.RuleID == id {
			return true
		}
	}
	return false
}

// TestOpusSecretWordPureYearCounterexamples pins the written acceptance of the
// precise error-code exemption (PAK12-FP-07-ENTROPY): only semantic error
// codes ending in a year/E###/HTTP status pass; a strong secret word followed
// by a bare year without error semantics stays blocked.
func TestOpusSecretWordPureYearCounterexamples(t *testing.T) {
	g := New(Config{})
	for _, ok := range []string{"PASSWORD_POLICY_2026", "CREDENTIAL_EXPIRED_1999", "PASSWORD_RESET_2026"} {
		if v := g.InspectJSON(map[string]any{"error_code": ok}); !v.Passed {
			t.Fatalf("%s should pass as a precise error code: %+v", ok, v.Violations)
		}
	}
	for _, bad := range []string{"DB_PASSWORD_2026", "PROD_CREDENTIAL_2026", "SECRET_POLICY_2026", "PASSWORD_RESET_20261"} {
		if v := g.InspectJSON(map[string]any{"summary": bad}); v.Passed {
			t.Fatalf("%s must stay blocked", bad)
		}
	}
}
