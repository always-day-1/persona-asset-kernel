package redaction

import (
	"errors"
	"testing"
)

func TestWPA2RewriteErrorsBreakWithoutRescanningSameDraft(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{name: "format_error", err: ErrRewriteFormat},
		{name: "rewrite_error", err: errors.New("upstream unavailable")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := New(Config{})
			draft := map[string]any{"status": "OK", "summary": "see /data00/private/host.go"}
			calls := 0
			out := g.EnforceWithRewrite(draft, 3, 256, func(RewriteRequest) (map[string]any, error) {
				calls++
				return nil, tc.err
			}, nil)
			if out.Passed || !out.FailClosed || out.ErrorCode != CodeBlocked || out.Payload != nil {
				t.Fatalf("rewrite failure must remain fail-closed: %+v", out)
			}
			if calls != 1 || out.Attempts != 1 || len(out.AuditTrail) != 2 {
				t.Fatalf("unchanged draft must not be re-gated: calls=%d attempts=%d trail=%d",
					calls, out.Attempts, len(out.AuditTrail))
			}
			if out.LastVerdict.Passed || len(out.LastVerdict.Violations) == 0 {
				t.Fatalf("last verdict should be the original blocked draft: %+v", out.LastVerdict)
			}
		})
	}
}

func TestWPA2UnchangedRewriteStopsRetryingAndStaysBlocked(t *testing.T) {
	g := New(Config{})
	draft := map[string]any{"status": "OK", "summary": "see /data00/private/host.go"}
	calls := 0
	out := g.EnforceWithRewrite(draft, 3, 256, func(req RewriteRequest) (map[string]any, error) {
		calls++
		return req.Draft, nil
	}, nil)
	if out.Passed || !out.FailClosed || out.ErrorCode != CodeBlocked || out.Payload != nil {
		t.Fatalf("unchanged rewrite must not be released: %+v", out)
	}
	if calls != 1 || out.Attempts != 2 {
		t.Fatalf("want one rewrite and two gate verdicts, calls=%d attempts=%d", calls, out.Attempts)
	}
	found := false
	for _, entry := range out.AuditTrail {
		if unchanged, _ := entry["unchanged_rewrite"].(bool); unchanged {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing unchanged_rewrite audit marker: %+v", out.AuditTrail)
	}
}
