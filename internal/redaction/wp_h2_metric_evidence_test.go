package redaction

import (
	"strings"
	"testing"
)

func TestMetricFormulaAlternativeStaysGateClean(t *testing.T) {
	g := New(Config{SourceContents: map[string]string{
		"metric.ts": `export function shiftedLeftRate(records) {
  const numerator = records.filter((r) => r.stage === "design").length;
  const denominator = records.filter((r) => r.status !== "unknown").length;
  return denominator === 0 ? null : numerator / denominator;
}
`,
	}})

	copied := map[string]any{
		"status":  "OK",
		"summary": "const numerator = confirmedEarlyCount / allDeterminateCount;",
	}
	if verdict := g.InspectJSON(copied); verdict.Passed {
		t.Fatal("copied source expression must remain blocked")
	}

	abstract := map[string]any{
		"status": "OK",
		"findings": []any{map[string]any{
			"claim": "Numerator: confirmed substantive interventions before the design boundary. " +
				"Denominator: all decidable substantive interventions; unknown cases are excluded. " +
				"Zero denominator: report a missing value rather than zero. " +
				"Synthetic arithmetic only: 3 early among 10 decidable gives 30%; with no eligible records, report unavailable.",
		}},
	}
	if verdict := g.InspectJSON(abstract); !verdict.Passed {
		t.Fatalf("abstract formula with synthetic example should pass: %+v", verdict.Violations)
	}
}

func TestRawSourceRepairBriefOffersMetricAlternative(t *testing.T) {
	briefs := BriefByCategory([]RewriteFeedbackItem{{
		FieldPath: "findings[0].claim",
		RuleID:    "RAW_SOURCE_TOKEN_SMUGGLE",
		Category:  "raw_source",
	}})
	if len(briefs) != 1 {
		t.Fatalf("expected one raw_source brief, got %+v", briefs)
	}
	for _, want := range []string{
		"abstract role names",
		"clearly labeled synthetic arithmetic example",
		"invented small counts",
		"fixture values",
		"do not chain source identifiers",
	} {
		if !strings.Contains(briefs[0].Guidance, want) {
			t.Errorf("raw_source repair guidance missing %q: %s", want, briefs[0].Guidance)
		}
	}
}
