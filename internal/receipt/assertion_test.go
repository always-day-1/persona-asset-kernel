package receipt

import (
	"encoding/json"
	"strings"
	"testing"
)

func matrixReceipt(rows ...AssertionRow) ControlPlaneReceipt {
	return ControlPlaneReceipt{
		SchemaVersion: SchemaVersion, TaskID: "t-1", Domain: "doc", Status: StatusOK,
		GateSummary: "PASS(sections=1,assertions=2/2)", NextActionType: NextActionNone,
		PlanID: "plan-1", AssertionsSHA256: strings.Repeat("a", 64), AssertionMatrix: rows,
	}
}

func row(id string, required, passed bool, diag string) AssertionRow {
	return AssertionRow{AssertionID: id, Kind: "literals_present", Required: required, Passed: passed, WitnessDigest: strings.Repeat("b", 64), Diagnostic: diag}
}

func TestAssertionMatrixCrossesBoundaryOnlyWhenConsistent(t *testing.T) {
	ok, violations := RedactForControlPlane(matrixReceipt(row("keys", true, true, ""), row("hint", false, false, "LITERALS_MISSING(1/3)")))
	if len(violations) != 0 || ok.Status != StatusOK || len(ok.AssertionMatrix) != 2 {
		t.Fatalf("a passing matrix with a failed optional row is OK: %+v %v", ok, violations)
	}
	raw, _ := json.Marshal(ok)
	if err := ValidateControlPlaneJSON(raw); err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		in     ControlPlaneReceipt
		reason string
	}{
		"failed required row reported OK": {matrixReceipt(row("keys", true, false, "LITERALS_MISSING(1/2)")), "assertion_failed_reported_ok"},
		"bound plan without matrix":       {matrixReceipt(), "assertion_matrix_missing"},
		"prose diagnostic":                {matrixReceipt(row("keys", true, true, "missing Q3 revenue figure")), "assertion_row_invalid"},
		"body in diagnostic":              {matrixReceipt(row("keys", true, true, "FAIL(func main() {})")), "assertion_row_invalid"},
		"duplicate row":                   {matrixReceipt(row("keys", true, true, ""), row("keys", true, true, "")), "assertion_row_invalid"},
		"unknown kind": {matrixReceipt(AssertionRow{AssertionID: "k", Kind: "shell", Required: true, Passed: true, WitnessDigest: strings.Repeat("b", 64)}),
			"assertion_row_invalid"},
		"short digest": {matrixReceipt(AssertionRow{AssertionID: "k", Kind: "gate_pass", Required: true, Passed: true, WitnessDigest: "abc"}),
			"assertion_row_invalid"},
		"path as plan id": {func() ControlPlaneReceipt {
			r := matrixReceipt(row("k", true, true, ""))
			r.PlanID = "../plans/x"
			return r
		}(),
			"plan_id_invalid"},
	} {
		out, violations := RedactForControlPlane(tc.in)
		if out.Status == StatusOK || !strings.Contains(strings.Join(violations, ","), tc.reason) ||
			!strings.Contains(strings.Join(out.ErrorCodes, ","), CodeControlPlaneLeakBlocked) {
			t.Errorf("%s: %+v %v", name, out, violations)
		}
		raw, _ := json.Marshal(tc.in)
		if err := ValidateControlPlaneJSON(raw); err == nil {
			t.Errorf("%s: strict validation accepted it", name)
		}
	}

	// A failed receipt may carry failed required rows: that is the point.
	failed := matrixReceipt(row("keys", true, false, "LITERALS_MISSING(1/2)"))
	failed.Status, failed.GateSummary, failed.ErrorCodes = StatusGateFailed, "FAIL(assertions=0/1)", []string{"ASSERTION_FAILED:KEYS"}
	if _, violations := RedactForControlPlane(failed); len(violations) != 0 {
		t.Fatalf("failed rows on a failed receipt are valid: %v", violations)
	}
}
