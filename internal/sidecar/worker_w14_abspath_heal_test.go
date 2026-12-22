package sidecar

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

func w14AnchorRepo(t *testing.T) (string, string) {
	t.Helper()
	root := t.TempDir()
	file := filepath.Join(root, "model", "cache_key.go")
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	lines := make([]string, 60)
	for i := range lines {
		lines[i] = "synthetic source line"
	}
	if err := os.WriteFile(file, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return root, file
}

func w14AnchorGate(root, file string) *redaction.Gate {
	return redaction.New(redaction.Config{
		RepoRoot:    root,
		SourceFiles: []string{file},
	})
}

func w14Finding(path string) map[string]any {
	return map[string]any{
		"path":     path,
		"lines":    "15-30",
		"symbol":   "cache key builder",
		"claim":    "缓存键使用应用维度",
		"verified": true,
		"severity": "P1",
	}
}

func TestW14KnownRootContainerNormalizationKeepsUnknownPaths(t *testing.T) {
	root, file := w14AnchorRepo(t)
	g := w14AnchorGate(root, file)
	policy := newRuntimePathPolicy(root, nil, "", false)
	known := filepath.ToSlash(file)
	draft := map[string]any{
		"findings": []any{map[string]any{
			"path":  known,
			"claim": "保留这段普通叙述",
		}},
	}
	feedback := []redaction.RewriteFeedbackItem{{
		FieldPath: "findings[0]",
		RuleID:    "HOST_ABS_PATH_DENIED",
		Category:  "plan_a_boundary",
	}}
	out, changed := applyHostPathRelativization(g, draft, feedback, policy)
	if !changed {
		t.Fatal("known runtime root in a container must be normalized")
	}
	finding := out["findings"].([]any)[0].(map[string]any)
	if finding["path"] != "model/cache_key.go" || finding["claim"] != "保留这段普通叙述" {
		t.Fatalf("container normalization changed the wrong leaf: %+v", finding)
	}
	unknown := map[string]any{"findings": []any{map[string]any{"path": "/etc/passwd"}}}
	unknownOut, changed := applyHostPathRelativization(g, unknown, feedback, policy)
	if changed || unknownOut == nil {
		t.Fatalf("unknown host path must stay untouched without a repair: changed=%v out=%v", changed, unknownOut)
	}
	if got := unknownOut["findings"].([]any)[0].(map[string]any)["path"]; got != "/etc/passwd" {
		t.Fatalf("unknown host path changed: %v", got)
	}
}

func TestW14RuntimePolicyIncludesEvalSymlinkRoot(t *testing.T) {
	realRoot := t.TempDir()
	aliasParent := t.TempDir()
	alias := filepath.Join(aliasParent, "repo")
	if err := os.Symlink(realRoot, alias); err != nil {
		t.Fatal(err)
	}
	policy := newRuntimePathPolicy(alias, nil, "", false)
	evalRealRoot, err := filepath.EvalSymlinks(realRoot)
	if err != nil {
		t.Fatal(err)
	}
	resolvedRoot := filepath.ToSlash(evalRealRoot)
	found := false
	for _, root := range policy.repoRoots {
		if root == resolvedRoot {
			found = true
			break
		}
	}
	if !found || policy.realRoot != resolvedRoot {
		t.Fatalf("policy did not include the evaluated root: roots=%v real=%q", policy.repoRoots, policy.realRoot)
	}
}

func TestW14CounterfactualOracleRejectsRedTeamAndSensitiveAnchors(t *testing.T) {
	root, file := w14AnchorRepo(t)
	g := w14AnchorGate(root, file)
	policy := newRuntimePathPolicy(root, nil, "", false)
	cases := []string{
		"/etc/passwd",
		"/home/other/secret",
		"/data00/unrelated/private/module.go",
		"fake/cache_key.go",
		"../../etc/passwd",
		".env.prod",
		"keys/id_rsa",
	}
	for _, path := range cases {
		t.Run(strings.ReplaceAll(path, "/", "_"), func(t *testing.T) {
			candidate := map[string]any{"findings": []any{w14Finding(path)}}
			before, err := cloneJSONMap(candidate)
			if err != nil {
				t.Fatal(err)
			}
			stats := normalizeAnchoredFindingBoundaries(g, candidate, policy)
			if stats.AnchorUnglued != 0 || stats.ChangedFields != 0 {
				t.Fatalf("red-team anchor was unglued: %+v", stats)
			}
			if got := candidate["findings"].([]any)[0].(map[string]any)["path"]; got != before["findings"].([]any)[0].(map[string]any)["path"] {
				t.Fatalf("red-team path changed: %v", got)
			}
		})
	}
}

func TestW14FindingSiblingGlueVerifiedAnchorHealsZeroRewrite(t *testing.T) {
	root, file := w14AnchorRepo(t)
	g := w14AnchorGate(root, file)
	policy := newRuntimePathPolicy(root, nil, "", false)
	glued := func(claim string) map[string]any {
		return map[string]any{
			"findings": []any{map[string]any{
				"path":     "model/cache_key.go",
				"lines":    "15-30",
				"claim":    claim,
				"verified": true,
			}},
		}
	}
	// A plain word in front of a registered path is a natural seam.
	if v := g.InspectJSON(glued("prefix")); !v.Passed {
		t.Fatalf("complete neighbours must pass without any repair: %+v", v.Violations)
	}
	// A slash at the seam could be a split path and stays refused.
	candidate := glued("prefix/")
	before := g.InspectJSON(candidate)
	if before.Passed {
		t.Fatal("sibling-glue precondition must be blocked by the frozen gate")
	}
	onlyHostContainer := false
	for _, violation := range before.Violations {
		if violation.FieldPath == "findings[0]" && violation.RuleID == "HOST_ABS_PATH_DENIED" {
			onlyHostContainer = true
		}
	}
	if !onlyHostContainer {
		t.Fatalf("expected a pure findings[0] host-path container hit: %+v", before.Violations)
	}
	stats := normalizeAnchoredFindingBoundaries(g, candidate, policy)
	if stats.AnchorUnglued != 1 {
		t.Fatalf("five-proof oracle did not unglue the anchor: %+v", stats)
	}
	finding := candidate["findings"].([]any)[0].(map[string]any)
	if finding["path"] != " model/cache_key.go " {
		t.Fatalf("anchor boundary was not wrapped with one space: %v", finding["path"])
	}
	if after := g.InspectJSON(candidate); !after.Passed {
		t.Fatalf("full frozen gate must recheck and pass after ungluing: %+v", after.Violations)
	}
}

func TestW14L2PathSeamUsesOneBatchAndNoTokenSmugglePrompt(t *testing.T) {
	g := redaction.New(redaction.Config{})
	draft := map[string]any{"findings": []any{
		map[string]any{"path": "one.go", "lines": "1", "claim": "第一条叙述", "verified": true},
		map[string]any{"path": "two.go", "lines": "2", "claim": "第二条叙述", "verified": true},
	}}
	feedback := []redaction.RewriteFeedbackItem{{
		FieldPath: "findings[1]",
		RuleID:    "HOST_ABS_PATH_DENIED",
		Category:  "plan_a_boundary",
	}}
	client := &w10LLM{fn: func(_ int, req llm.CompletionRequest, body map[string]any) (string, error) {
		if body["rewrite_mode"] != "field_patch" {
			t.Fatalf("path seam must use field_patch transport: %v", body["rewrite_mode"])
		}
		if strings.Contains(req.SystemPrompt, "CROSS-FIELD DE-COLLISION RULE") {
			t.Fatal("path seam must not receive token-smuggle guidance")
		}
		fields, _ := body["violating_fields"].(map[string]any)
		for path := range fields {
			if path == "findings[1].path" || path == "findings[1].lines" {
				t.Fatalf("locked finding anchor was sent for rewriting: %s", path)
			}
		}
		return `{"patches":{"findings[1].claim":"第二条已改为抽象叙述"}}`, nil
	}}
	out, err := w10Worker(client).rewriteBlockedPayload(context.Background(), "", redaction.RewriteRequest{
		Round: 1, MaxTokens: 2048, Draft: draft, Feedback: feedback, Gate: g,
	})
	if err != nil {
		t.Fatal(err)
	}
	if client.calls() != 1 {
		t.Fatalf("path seam must be one batch, got %d calls", client.calls())
	}
	if got := out["findings"].([]any)[1].(map[string]any)["claim"]; got != "第二条已改为抽象叙述" {
		t.Fatalf("path seam patch not applied: %v", got)
	}
}

func TestW14ArrayContainerPatchRoundTrip(t *testing.T) {
	requested := map[string]string{
		"gaps[0]": "a",
		"gaps[1]": "b",
		"gaps[2]": "c",
	}
	parsed := normalizeRewriteEnvelope(map[string]any{
		"patches": map[string]any{"gaps": []any{"x", "y", "z"}},
	}, requested)
	patches := parsed["patches"].(map[string]any)
	if len(patches) != 3 || patches["gaps[0]"] != "x" || patches["gaps[1]"] != "y" || patches["gaps[2]"] != "z" {
		t.Fatalf("equal-length array container was not expanded: %+v", patches)
	}
}

func TestW14PatchUnappliedContainerDoesNotFanOutAfterRoundOne(t *testing.T) {
	draft := map[string]any{"gaps": []any{"a", "b", "c"}}
	feedback := []redaction.RewriteFeedbackItem{{
		FieldPath: "gaps",
		RuleID:    "HOST_ABS_PATH_DENIED",
		Category:  "plan_a_boundary",
	}}
	client := &w10LLM{fn: func(_ int, _ llm.CompletionRequest, _ map[string]any) (string, error) {
		return `{"patches":{"wrong":"x"}}`, nil
	}}
	_, err := w10Worker(client).rewriteFieldPatchesWith(context.Background(), "", redaction.RewriteRequest{
		Round: 2, MaxTokens: 2048, Draft: draft, Feedback: feedback,
	}, "path seam", map[string]string{
		"gaps[0]": "a", "gaps[1]": "b", "gaps[2]": "c",
	}, patchRepairOptions{strict: false, mode: rewriteModePatchBoundary})
	if err == nil {
		t.Fatal("unapplied container patch must remain fail-closed")
	}
	for _, req := range client.reqs {
		var body map[string]any
		_ = json.Unmarshal([]byte(req.UserPrompt), &body)
		if body["rewrite_mode"] == "whole_field" {
			t.Fatal("round-two container repair must not fan out whole_field calls")
		}
	}
	if client.calls() > 4 {
		t.Fatalf("container repair exceeded bounded calls: %d", client.calls())
	}
}

func TestW14AstraProbeBRecursesOnlyInsideHostContainer(t *testing.T) {
	root, file := w14AnchorRepo(t)
	g := w14AnchorGate(root, file)
	policy := newRuntimePathPolicy(root, nil, "", false)
	draft := map[string]any{"findings": []any{map[string]any{
		"evidence": map[string]any{"path": filepath.ToSlash(file), "note": "普通说明"},
	}}}
	feedback := []redaction.RewriteFeedbackItem{{FieldPath: "findings[0]", RuleID: "HOST_ABS_PATH_DENIED"}}
	out, changed := applyHostPathRelativization(g, draft, feedback, policy)
	if !changed {
		t.Fatal("nested known path must be normalized")
	}
	evidence := out["findings"].([]any)[0].(map[string]any)["evidence"].(map[string]any)
	if evidence["path"] != "model/cache_key.go" || evidence["note"] != "普通说明" {
		t.Fatalf("nested host cleanup touched the wrong leaf: %+v", evidence)
	}
}

func TestW14AstraProbeEAndFRemainFailClosed(t *testing.T) {
	g := redaction.New(redaction.Config{})
	draft := map[string]any{"findings": []any{
		map[string]any{"path": "one.go", "lines": "1", "claim": "原始一", "verified": true},
	}}
	feedback := []redaction.RewriteFeedbackItem{{FieldPath: "findings[0]", RuleID: "HOST_ABS_PATH_DENIED"}}
	unchanged := &w10LLM{fn: func(_ int, _ llm.CompletionRequest, body map[string]any) (string, error) {
		fields, _ := body["violating_fields"].(map[string]any)
		return w10JSON(t, map[string]any{"patches": fields}), nil
	}}
	out, err := w10Worker(unchanged).rewriteBlockedPayload(context.Background(), "", redaction.RewriteRequest{
		Round: 1, MaxTokens: 2048, Draft: draft, Feedback: feedback, Gate: g,
	})
	if err != nil {
		t.Fatal(err)
	}
	if out["findings"].([]any)[0].(map[string]any)["claim"] != "原始一" {
		t.Fatal("unchanged model output must not be treated as a repair")
	}
	locked := &w10LLM{fn: func(_ int, _ llm.CompletionRequest, _ map[string]any) (string, error) {
		return `{"patches":{"findings[0].path":"forged.go"}}`, nil
	}}
	out, err = w10Worker(locked).rewriteBlockedPayload(context.Background(), "", redaction.RewriteRequest{
		Round: 1, MaxTokens: 2048, Draft: draft, Feedback: feedback, Gate: g,
	})
	if err == nil || out != nil {
		t.Fatalf("locked anchor rewrite must be rejected: out=%v err=%v", out, err)
	}
}

func TestW14AstraProbeGAndHKeepLegacyAndQuarantineBoundaries(t *testing.T) {
	root, file := w14AnchorRepo(t)
	g := w14AnchorGate(root, file)
	policy := newRuntimePathPolicy(root, nil, "", false)
	for _, raw := range []string{"~/notes.txt", "/api/v1", "scp://host/path", "C:/work/file.go", "model/cache_key.go"} {
		candidate := map[string]any{"findings": []any{map[string]any{"path": raw}}}
		before := candidate["findings"].([]any)[0].(map[string]any)["path"]
		normalized, _ := applyHostPathRelativization(g, candidate, []redaction.RewriteFeedbackItem{{
			FieldPath: "findings[0]", RuleID: "HOST_ABS_PATH_DENIED",
		}}, policy)
		if got := normalized["findings"].([]any)[0].(map[string]any)["path"]; got != before && raw != "model/cache_key.go" {
			t.Fatalf("legacy or URL path was rewritten by host-only cleanup: %q -> %q", raw, got)
		}
	}
	verdict := redaction.Verdict{Violations: []redaction.Violation{{
		FieldPath: "findings", RuleID: "HOST_ABS_PATH_DENIED", Category: "plan_a_boundary",
	}}}
	draft := map[string]any{"findings": []any{
		map[string]any{"claim": "a"},
		map[string]any{"claim": "b"},
		map[string]any{"claim": "c"},
		map[string]any{"claim": "d"},
	}}
	if blocked, _, deny := quarantineAdmission("research", draft, verdict); blocked != nil || deny != mcp.GateDiagDenyCrossField {
		t.Fatalf("container path violation must never enter quarantine: blocked=%v deny=%s", blocked, deny)
	}
}
