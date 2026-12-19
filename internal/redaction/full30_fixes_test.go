package redaction

import (
	"strings"
	"testing"
)

func TestEnforceStopsImmediatelyOnTruncatedRewrite(t *testing.T) {
	g := newTestGate(true)
	draft := map[string]any{"summary": "策略/capture/fail 仍需修复"}
	calls := 0
	out := g.EnforceWithRewrite(draft, 2, 8192, func(req RewriteRequest) (map[string]any, error) {
		calls++
		return nil, ErrRewriteTruncated
	}, nil)
	if calls != 1 {
		t.Fatalf("truncated rewrite must not be retried with the same budget, calls=%d", calls)
	}
	if out.Passed || !out.FailClosed || out.ErrorCode != CodeBlocked {
		t.Fatalf("truncation must fail closed: %+v", out)
	}
	found := false
	for _, entry := range out.AuditTrail {
		if entry["truncated"] == true {
			found = true
		}
	}
	if !found {
		t.Fatalf("audit trail missing truncated marker: %+v", out.AuditTrail)
	}
}

func TestNormalizeLegacyProsePathsLeavesHostPathsUntouched(t *testing.T) {
	for _, text := range []string{
		"策略/capture/fail 触发回退",
		"调用 /api/v1/gate/check 完成校验",
	} {
		out, changed := NormalizeLegacyProsePaths(text)
		if !changed || strings.Contains(out, "/") {
			t.Fatalf("expected prose/route normalization for %q -> %q changed=%v", text, out, changed)
		}
	}
	for _, text := range []string{
		"读取 /data00/secret/project/file.go",
		"读取 /mcp/internal/runtimepath/local_secrets.go",
	} {
		out, changed := NormalizeLegacyProsePaths(text)
		if changed || out != text {
			t.Fatalf("host-like path must not be normalized: %q -> %q changed=%v", text, out, changed)
		}
	}
}
