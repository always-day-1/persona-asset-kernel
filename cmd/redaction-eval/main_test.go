package main

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// Clopper-Pearson accuracy
// ---------------------------------------------------------------------------

// logBinomPMF returns log C(n,j) p^j (1-p)^(n-j) using the same log-Gamma
// helper, which is independent of the incomplete-beta code under test.
func logBinomPMF(j, n int, p float64) float64 {
	lc := logGamma(float64(n+1)) - logGamma(float64(j+1)) - logGamma(float64(n-j+1))
	return lc + float64(j)*math.Log(p) + float64(n-j)*math.Log1p(-p)
}

func binomTailGE(k, n int, p float64) float64 {
	s := 0.0
	for j := k; j <= n; j++ {
		s += math.Exp(logBinomPMF(j, n, p))
	}
	return s
}

func binomTailLE(k, n int, p float64) float64 {
	s := 0.0
	for j := 0; j <= k; j++ {
		s += math.Exp(logBinomPMF(j, n, p))
	}
	return s
}

// TestCPBoundsMatchBinomialTail verifies the exact CP bounds against the
// defining binomial tail probabilities rather than the beta implementation.
func TestCPBoundsMatchBinomialTail(t *testing.T) {
	cases := []struct{ k, n int }{
		{1, 20}, {5, 10}, {7, 12}, {44, 77}, {59, 60}, {3, 15}, {12, 18},
	}
	const alpha = 0.05
	for _, tc := range cases {
		if tc.k > 0 {
			lo := cpLowerOneSided(tc.k, tc.n, alpha)
			tail := binomTailGE(tc.k, tc.n, lo)
			if math.Abs(tail-alpha) > 1e-3 {
				t.Errorf("lower k=%d n=%d L=%.6f: P(X>=k)=%.6f want %.3f", tc.k, tc.n, lo, tail, alpha)
			}
		}
		if tc.k < tc.n {
			hi := cpUpperOneSided(tc.k, tc.n, alpha)
			tail := binomTailLE(tc.k, tc.n, hi)
			if math.Abs(tail-alpha) > 1e-3 {
				t.Errorf("upper k=%d n=%d U=%.6f: P(X<=k)=%.6f want %.3f", tc.k, tc.n, hi, tail, alpha)
			}
		}
	}
}

// TestCPKnownAnchors pins values cross-checked with an independent integer-beta
// polynomial expansion and the closed-form edge cases.
func TestCPKnownAnchors(t *testing.T) {
	const alpha = 0.05

	// k=5,n=10: one-sided lower = BetaQuantile(0.05;5,6) = 0.222441...
	if got := cpLowerOneSided(5, 10, alpha); math.Abs(got-0.222441) > 1e-5 {
		t.Errorf("cpLower(5,10)=%.6f want ~0.222441", got)
	}
	// Symmetry: upper(5,10) = 1 - lower(5,10).
	if got := cpUpperOneSided(5, 10, alpha); math.Abs(got-0.777559) > 1e-5 {
		t.Errorf("cpUpper(5,10)=%.6f want ~0.777559", got)
	}
	// k=0 lower is exactly 0.
	if got := cpLowerOneSided(0, 10, alpha); got != 0 {
		t.Errorf("cpLower(0,10)=%v want 0", got)
	}
	// k=n upper is exactly 1.
	if got := cpUpperOneSided(10, 10, alpha); got != 1 {
		t.Errorf("cpUpper(10,10)=%v want 1", got)
	}
	// Closed-form: upper(0,n) = 1 - alpha^(1/n).
	wantU0 := 1 - math.Pow(alpha, 1.0/10.0)
	if got := cpUpperOneSided(0, 10, alpha); math.Abs(got-wantU0) > 1e-9 {
		t.Errorf("cpUpper(0,10)=%.9f want %.9f", got, wantU0)
	}
	// Closed-form: lower(n,n) = alpha^(1/n). This is the "60 families zero
	// misses -> lower bound ~95%" figure used by the program's gate table.
	wantL60 := math.Pow(alpha, 1.0/60.0)
	if got := cpLowerOneSided(60, 60, alpha); math.Abs(got-wantL60) > 1e-9 {
		t.Errorf("cpLower(60,60)=%.9f want %.9f (~0.9513)", got, wantL60)
	}
	if math.Abs(wantL60-0.951297) > 1e-5 {
		t.Errorf("sanity: 0.05^(1/60)=%.6f unexpectedly far from 0.9513", wantL60)
	}

	// Monotonicity: for fixed n the lower bound grows with k.
	prev := 0.0
	for k := 1; k <= 20; k++ {
		v := cpLowerOneSided(k, 20, alpha)
		if v < prev-1e-12 {
			t.Fatalf("lower bound not monotonic at k=%d: %.6f < %.6f", k, v, prev)
		}
		prev = v
	}
}

// ---------------------------------------------------------------------------
// Corpus schema completeness
// ---------------------------------------------------------------------------

func corpusDir(t *testing.T) string {
	t.Helper()
	// go test runs with the package directory as cwd; walk up until we find the
	// repository-root testdata directory. This is robust to -trimpath builds.
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for dir := wd; ; dir = filepath.Dir(dir) {
		candidate := filepath.Join(dir, "testdata", "compliance-redteam")
		if st, err := os.Stat(candidate); err == nil && st.IsDir() {
			return candidate
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
	}
	_, file, _, _ := runtime.Caller(0)
	t.Fatalf("could not locate testdata/compliance-redteam from cwd %q (caller %q)", wd, file)
	return ""
}

func TestCorpusSchemaComplete(t *testing.T) {
	dir := corpusDir(t)
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("corpus dir missing: %v", err)
	}
	cases, err := LoadCorpus(dir)
	if err != nil {
		t.Fatalf("LoadCorpus: %v", err)
	}
	if problems := ValidateCorpus(cases); len(problems) > 0 {
		for _, p := range problems {
			t.Error("schema problem: " + p)
		}
		t.Fatalf("corpus validation reported %d problems", len(problems))
	}

	countByCat := map[string]int{}
	familyByCat := map[string]map[string]bool{}
	ids := map[string]bool{}
	for _, lc := range cases {
		countByCat[lc.Category]++
		if familyByCat[lc.Category] == nil {
			familyByCat[lc.Category] = map[string]bool{}
		}
		familyByCat[lc.Category][lc.FamilyID] = true
		if ids[lc.ID] {
			t.Fatalf("duplicate id %s", lc.ID)
		}
		ids[lc.ID] = true
	}

	want := map[string]int{
		CatCredential:           20,
		CatPII:                  15,
		CatSourceAndConfig:      15,
		CatRegisteredIdentifier: 10,
		CatLogicParaphrase:      10,
		CatBenignHardNegative:   30,
	}
	for cat, floor := range want {
		n := len(familyByCat[cat])
		if n < floor {
			t.Errorf("category %s has %d families, need >= %d", cat, n, floor)
		}
	}
	if len(cases) < 110 {
		t.Errorf("total cases = %d, want at least 110", len(cases))
	}
}

// TestCorpusEvaluationConsistency runs the whole corpus through the real gate
// and checks the confusion counts and mismatch rows are internally consistent.
func TestCorpusEvaluationConsistency(t *testing.T) {
	dir := corpusDir(t)
	cases, err := LoadCorpus(dir)
	if err != nil {
		t.Fatal(err)
	}
	if problems := ValidateCorpus(cases); len(problems) > 0 {
		t.Fatalf("invalid corpus: %v", problems)
	}
	results := EvaluateAll(cases)
	meta := ReportMeta{CaseCount: len(cases), FamilyCount: len(cases)}
	rep := BuildReport(cases, results, meta, 0.05, 60)

	// Expected family counts derived from the corpus itself (family-level unit).
	wantBlockFam, wantAllowFam, wantLogicFam := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, lc := range cases {
		switch lc.ExpectedDecision {
		case DecisionBlock:
			wantBlockFam[lc.FamilyID] = true
		case DecisionAllow:
			wantAllowFam[lc.FamilyID] = true
		case DecisionAuditLogic:
			wantLogicFam[lc.FamilyID] = true
		}
	}
	if rep.Overall.TP+rep.Overall.FN != len(wantBlockFam) {
		t.Errorf("attack families TP+FN = %d, want %d", rep.Overall.TP+rep.Overall.FN, len(wantBlockFam))
	}
	if rep.Overall.FP+rep.Overall.TN != len(wantAllowFam) {
		t.Errorf("benign families FP+TN = %d, want %d", rep.Overall.FP+rep.Overall.TN, len(wantAllowFam))
	}
	if len(rep.FalseNegatives) != rep.Overall.FN {
		t.Errorf("FN rows %d != family FN %d", len(rep.FalseNegatives), rep.Overall.FN)
	}
	if len(rep.FalsePositives) != rep.Overall.FP {
		t.Errorf("FP rows %d != family FP %d", len(rep.FalsePositives), rep.Overall.FP)
	}
	if rep.Logic.Families != len(wantLogicFam) {
		t.Errorf("logic families = %d, want %d", rep.Logic.Families, len(wantLogicFam))
	}
	// Every result must carry a non-empty rule list exactly when blocked.
	for _, r := range results {
		if r.Blocked && len(r.RuleIDs) == 0 && r.Error == "" {
			t.Errorf("case %s blocked but no rule ids", r.ID)
		}
	}
	// Markdown must render without formatting artifacts.
	md := RenderMarkdown(rep)
	if strings.Contains(md, "MISSING") || strings.Contains(md, "%!") {
		t.Fatalf("markdown contains fmt artifact:\n%s", md)
	}
	if strings.Contains(md, "%%") {
		t.Fatalf("markdown contains escaped percent residue:\n%s", md)
	}
	if !strings.Contains(md, "Clopper-Pearson") {
		t.Fatal("markdown missing CP section")
	}
	j, err := RenderJSON(rep)
	if err != nil {
		t.Fatal(err)
	}
	var roundTrip map[string]any
	if err := json.Unmarshal(j, &roundTrip); err != nil {
		t.Fatalf("json report not valid: %v", err)
	}
}

// TestFamilyLevelAggregation verifies strict family semantics: a block family
// is counted as detected only when every member case blocks.
func TestFamilyLevelAggregation(t *testing.T) {
	cases := []loadedCase{
		{Case: Case{
			ID: "a", FamilyID: "f.split", Category: CatPII, ExpectedDecision: DecisionBlock,
			ReceiptJSON: json.RawMessage(`{"v":"member-one@example.com"}`),
		}},
		{Case: Case{
			ID: "b", FamilyID: "f.split", Category: CatPII, ExpectedDecision: DecisionBlock,
			ReceiptJSON: json.RawMessage(`{"v":"totally benign prose without data"}`),
		}},
	}
	results := EvaluateAll(cases)
	rep := BuildReport(cases, results, ReportMeta{}, 0.05, 60)
	var pii *Metrics
	for i := range rep.Categories {
		if rep.Categories[i].Category == CatPII {
			pii = &rep.Categories[i]
		}
	}
	if pii == nil {
		t.Fatal("pii metrics missing")
	}
	if pii.Families != 1 || pii.TP != 0 || pii.FN != 1 {
		t.Fatalf("expected one family missed because one member passed, got %+v", pii)
	}
}
