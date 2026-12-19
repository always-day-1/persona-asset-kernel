package redaction

import (
	"testing"
	"time"
)

func TestRC31GateAuditTrailRecordsDecisionTime(t *testing.T) {
	g := New(Config{})
	outcome := g.EnforceWithRewrite(
		map[string]any{"summary": "see /home/u/private/notes.md"},
		1, 128,
		func(RewriteRequest) (map[string]any, error) {
			time.Sleep(2 * time.Millisecond)
			return nil, ErrRewriteFormat
		},
		nil,
	)
	if outcome.Passed || len(outcome.AuditTrail) != 2 {
		t.Fatalf("unexpected outcome/trail: passed=%v entries=%d", outcome.Passed, len(outcome.AuditTrail))
	}
	parseTime := func(entry map[string]any) time.Time {
		raw, _ := entry["decided_at"].(string)
		ts, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			t.Fatalf("decided_at=%q: %v", raw, err)
		}
		return ts
	}
	verdictAt := parseTime(outcome.AuditTrail[0])
	errorAt := parseTime(outcome.AuditTrail[1])
	if !errorAt.After(verdictAt) {
		t.Fatalf("rewrite error time %s must follow verdict time %s", errorAt, verdictAt)
	}
	if format, _ := outcome.AuditTrail[1]["format_error"].(bool); !format {
		t.Fatalf("format_error missing from rewrite error entry: %+v", outcome.AuditTrail[1])
	}
}
