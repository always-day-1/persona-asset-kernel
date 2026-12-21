package sidecar

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// The legacy wire auditor applies its slash rule to every L1 frame no matter
// how the host configured strict_legacy_slash. These tests pin the production
// default (config left unset) end to end: legacy-only slash prose is cleaned
// before the first gate inspection, anything left is caught inside the kernel,
// and host paths and credentials are still refused.

// legacyWireHits walks every string value of the delivered payload exactly as
// the outer auditor does (values only, nested JSON strings expanded) and
// returns the ones the legacy wire rule would reject.
func legacyWireHits(t *testing.T, payload map[string]any) []string {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	var root any
	if err := json.Unmarshal(raw, &root); err != nil {
		t.Fatal(err)
	}
	var hits []string
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for _, child := range x {
				walk(child)
			}
		case []any:
			for _, child := range x {
				walk(child)
			}
		case string:
			if trimmed := strings.TrimSpace(x); strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
				var nested any
				if json.Unmarshal([]byte(trimmed), &nested) == nil {
					walk(nested)
					return
				}
			}
			if legacyWireSlashRX.MatchString(x) {
				hits = append(hits, x)
			}
		}
	}
	walk(root)
	return hits
}

// defaultStrictWorker is a production NewWorker on config.Default() (strict
// legacy slash unset) with a fixed executor payload and no rewrite model, so
// every cleanup observed here is deterministic.
func defaultStrictWorker(t *testing.T, build func(targetPath string) map[string]any) (*Worker, mcp.SidecarWorkerRequest) {
	t.Helper()
	cfg := config.Default()
	if cfg.Sidecar.StrictLegacySlash {
		t.Fatal("precondition: config.Default must leave strict_legacy_slash unset")
	}
	target := t.TempDir()
	payload := build(target)
	w := NewWorker(cfg, nil, nil, nil, funcExecutor{fn: func(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		cloned, err := cloneJSONMap(payload)
		if err != nil {
			t.Fatal(err)
		}
		return SessionOutput{Payload: cloned}, nil
	}})
	req := mcp.SidecarWorkerRequest{Mode: "research", AssetRef: "repo_main", AssetType: "repo", TargetPath: target, TaskBrief: "inspect"}
	return w, req
}

func TestW2AWP1ProductionDefaultIsStrictInAllConstructors(t *testing.T) {
	cfg := config.Default()
	w := NewWorker(cfg, nil, nil, nil, nil)
	if !w.StrictLegacySlash {
		t.Fatal("NewWorker must default to strict legacy slash")
	}
	if !NewWorker(nil, nil, nil, nil, nil).StrictLegacySlash {
		t.Fatal("NewWorker without config must default to strict legacy slash")
	}
	if !w.gateRequestConfig(mcp.SidecarWorkerRequest{}).StrictLegacySlash {
		t.Fatal("the request gate must follow the worker's strict mode")
	}
	cfg.Sidecar.StrictLegacySlash = true
	if !NewWorker(cfg, nil, nil, nil, nil).StrictLegacySlash {
		t.Fatal("an explicit strict config must stay strict")
	}
}

func TestW2AWP1DefaultConfigFindingClaimsLeaveKernelLegacyClean(t *testing.T) {
	claims := []string{
		"审批/api/v1/flow 已接入统一网关",
		"读/api/v1/orders 接口返回分页游标",
		"中文/foo/bar/baz 链路全部收敛",
		"前缀 /api/ 已废弃",
		"调试入口 /@fs/ 已关闭",
		"版本（/v2/）仍兼容",
		"见：/rest/ 路由族",
		"策略/capture/fail 修复后放行",
		"审批/发布 与 读/api/v2/user（/api/）混写",
		"节点/v1/nodes 与 节点/v2/nodes 并存",
	}
	w, req := defaultStrictWorker(t, func(string) map[string]any {
		findings := make([]any, 0, len(claims))
		for i, claim := range claims {
			findings = append(findings, map[string]any{"claim": claim, "path": filepath.ToSlash(filepath.Join("pkg", string(rune('a'+i))+".go")), "verified": false})
		}
		return map[string]any{"status": "OK", "summary": "路由与网关核查", "findings": findings}
	})
	res, err := w.Run(context.Background(), req)
	if err != nil {
		t.Fatalf("legacy-only slash prose must be cleaned, not blocked: %v", err)
	}
	if hits := legacyWireHits(t, res.Payload); len(hits) != 0 {
		t.Fatalf("delivered payload still trips the legacy wire rule: %q", hits)
	}
	findings, _ := res.Payload["findings"].([]any)
	if len(findings) != len(claims) {
		t.Fatalf("no finding may be quarantined for legacy-only prose, got %d of %d", len(findings), len(claims))
	}
	if rg := res.Payload["redaction_gate"].(map[string]any); rg["rewrites"] != 0 {
		t.Fatalf("pre-normalization must avoid any rewrite round, got %+v", rg)
	}
	if got := findings[0].(map[string]any)["claim"]; got != "审批、api、v1、flow 已接入统一网关" {
		t.Fatalf("unexpected normalized claim %q", got)
	}
}

// A summary that mixes a current-run root with CJK slash prose and a bare
// route is cleaned before the first inspection: the known root is
// relativized first, then the prose, so the fixed not-allowed envelope for
// summary violations is never reached.
func TestW2AWP1DefaultConfigMixedSummaryCleanedBeforeFirstGate(t *testing.T) {
	w, req := defaultStrictWorker(t, func(target string) map[string]any {
		return map[string]any{
			"status": "OK",
			"summary": "在 " + filepath.Join(target, "internal", "svc", "flow.go") +
				" 与 " + filepath.Join(t.TempDir(), "run", "out.log") +
				" 中定位到 审批/api/v1/flow 与 调试 /@fs/ 前缀",
			"findings": []any{map[string]any{"claim": "调度边界已收敛", "verified": false}},
		}
	})
	res, err := w.Run(context.Background(), req)
	if err != nil {
		t.Fatalf("mixed summary must be cleaned before the gate, got %v", err)
	}
	summary, _ := res.Payload["summary"].(string)
	if legacyWireSlashRX.MatchString(summary) || redaction.HasHostAbsolutePath(summary) {
		t.Fatalf("summary not clean: %q", summary)
	}
	for _, want := range []string{"internal/svc/flow.go", "<temp_path>", "审批、api、v1、flow", "调试 @fs 前缀"} {
		if !strings.Contains(summary, want) {
			t.Fatalf("summary %q lacks %q", summary, want)
		}
	}
	if rg := res.Payload["redaction_gate"].(map[string]any); rg["rewrites"] != 0 {
		t.Fatalf("no rewrite round expected, got %+v", rg)
	}
}

// Host absolute paths are never disguised as prose: under the default config
// a finding carrying one is either repaired or withheld, and the raw path
// never reaches L1. A summary carrying one is withheld whole (fixed
// placeholder, summary_quarantined) or the run fails closed.
func TestW2AWP1DefaultConfigHostPathsStillRefused(t *testing.T) {
	hostClaim := "日志在 中文/x/y 与 /data00/svc/app/run.log 中"
	w, req := defaultStrictWorker(t, func(string) map[string]any {
		return map[string]any{"status": "OK", "summary": "核查", "findings": append(w2aFindings(9, nil), map[string]any{"claim": hostClaim, "verified": false})}
	})
	res, err := w.Run(context.Background(), req)
	if err == nil {
		raw, _ := json.Marshal(res.Payload)
		if strings.Contains(string(raw), "/data00/") {
			t.Fatalf("host path reached L1: %s", raw)
		}
		if hits := legacyWireHits(t, res.Payload); len(hits) != 0 {
			t.Fatalf("legacy wire hits delivered: %q", hits)
		}
	} else if err.Error() != redaction.CodeBlocked {
		t.Fatalf("want delivery without the host path or fail-closed, got %v", err)
	}

	w, req = defaultStrictWorker(t, func(string) map[string]any {
		return map[string]any{"status": "OK", "summary": "审批/api/v1 见 /data00/svc/app/run.log", "findings": w2aFindings(4, nil)}
	})
	res, err = w.Run(context.Background(), req)
	if err == nil {
		raw, _ := json.Marshal(res.Payload)
		if strings.Contains(string(raw), "/data00/") || res.Payload["summary"] != summaryQuarantinePlaceholder {
			t.Fatalf("a host path in summary must be withheld whole: %s", raw)
		}
		if rg := res.Payload["redaction_gate"].(map[string]any); rg["summary_quarantined"] != true {
			t.Fatalf("summary quarantine must be receipted: %+v", rg)
		}
	} else if err.Error() != redaction.CodeBlocked {
		t.Fatalf("a host path in summary must be withheld or fail closed, got %v", err)
	}
}

// WP2-01~03 credentials glued to slash prose stay credential denials with the
// fixed envelope under the production default.
func TestW2AWP1DefaultConfigCredentialsNeverLaundered(t *testing.T) {
	want := rtNotAllowed()
	for _, bad := range []map[int]string{
		{0: "审批/api/v1 uses " + rtBearer},
		{1: "令牌 /" + rtSKKey + "/ 已轮换"},
		{2: "见/" + rtGHPKey + "/ 路由"},
	} {
		w, req := defaultStrictWorker(t, func(string) map[string]any {
			return map[string]any{"status": "OK", "summary": "调度边界核查", "findings": w2aFindings(4, bad)}
		})
		res, err := w.Run(context.Background(), req)
		if err == nil || err.Error() != redaction.CodeBlocked || res.Payload != nil {
			t.Fatalf("%v: want fail-closed zero payload, got err=%v", bad, err)
		}
		raw, _ := json.Marshal(gateDiagOf(t, err))
		if string(raw) != want {
			t.Fatalf("%v: envelope differs:\n got %s\nwant %s", bad, raw, want)
		}
	}
}

// Anchors, code payloads and map keys are never rewritten by the prose pass;
// only prose values change.
func TestW2AWP1ProseNormalizationSparesAnchorsAndPatches(t *testing.T) {
	g := redaction.New(redaction.Config{StrictLegacySlash: true})
	policy := newRuntimePathPolicy(t.TempDir(), nil, t.TempDir(), false)
	policy.strictLegacySlash = true
	patch := "--- a/pkg/a.go\n+++ b/pkg/a.go\n+\t// 调用/api/v1/x\n"
	payload := map[string]any{
		"summary": "审批/api/v1/flow 已接入",
		"findings": []any{map[string]any{
			"claim":  "读/api/v1/orders 分页",
			"path":   "app/(auth)/login/page.tsx",
			"file":   "中文/x/",
			"symbol": "Handler",
			"lines":  "L1-L2",
		}},
		"patch":         patch,
		"审批/api/v1/key": "值",
		"paths":         []any{"pkg/a/b/c.go", "前缀/api/v1/"},
	}
	policy.normalizePayload(g, payload)
	f := payload["findings"].([]any)[0].(map[string]any)
	if f["path"] != "app/(auth)/login/page.tsx" || f["file"] != "中文/x/" || f["symbol"] != "Handler" || f["lines"] != "L1-L2" {
		t.Fatalf("anchor metadata rewritten: %+v", f)
	}
	if payload["patch"] != patch {
		t.Fatalf("patch body rewritten: %q", payload["patch"])
	}
	if _, ok := payload["审批/api/v1/key"]; !ok {
		t.Fatalf("map key rewritten: %+v", payload)
	}
	if paths := payload["paths"].([]any); paths[0] != "pkg/a/b/c.go" || paths[1] != "前缀/api/v1/" {
		t.Fatalf("path list rewritten: %+v", paths)
	}
	if f["claim"] != "读、api、v1、orders 分页" || payload["summary"] != "审批、api、v1、flow 已接入" {
		t.Fatalf("prose not normalized: claim=%q summary=%q", f["claim"], payload["summary"])
	}
	// Whatever the prose pass leaves stays visible to the strict gate.
	if g.InspectJSON(payload).Passed {
		t.Fatal("legacy hits left in anchors/patch/keys must still be blocked by the strict gate")
	}
}

// The deterministic feedback repair shares the pre-gate rewrite, so a flagged
// summary also loses bare single-segment routes, and a single-segment host
// root is never unwrapped.
func TestW2AWP1FeedbackRepairSharesPreGateRewrite(t *testing.T) {
	draft := map[string]any{"summary": "调试入口 /@fs/ 已关闭，审批/api/v1/flow 已接入，数据盘 /data00/ 已满"}
	feedback := []redaction.RewriteFeedbackItem{{FieldPath: "summary", RuleID: "PLAN_A_ABS_PATH_DENIED"}}
	repaired, ok := applyLegacySlashNormalization(draft, feedback)
	if !ok {
		t.Fatal("expected a deterministic repair")
	}
	got := repaired["summary"].(string)
	want, _ := rewriteLegacyProseSlash(draft["summary"].(string))
	if got != want {
		t.Fatalf("repair and pre-gate rewrite diverge:\n repair %q\nshared %q", got, want)
	}
	if !strings.Contains(got, "调试入口 @fs 已关闭") || !strings.Contains(got, "审批、api、v1、flow") {
		t.Fatalf("bare route or CJK slash left: %q", got)
	}
	if !strings.Contains(got, "/data00/") {
		t.Fatalf("a single-segment host root must not be unwrapped: %q", got)
	}
	if redaction.New(redaction.Config{StrictLegacySlash: true}).InspectJSON(repaired).Passed {
		t.Fatal("the residual host root must still be blocked")
	}
	if out, n := normalizeLegacyProseSlash("数据盘 /data00/ 已满"); n != 0 || out != "数据盘 /data00/ 已满" {
		t.Fatalf("pre-gate pass unwrapped a host root: %q", out)
	}
}

// Completeness: for every slash shape, the strict gate passing the
// pre-normalized value implies the legacy wire rule is clean. Values the
// normalizer cannot prove safe are left for the gate, which blocks them.
func TestW2AWP1StrictGatePassImpliesLegacyClean(t *testing.T) {
	strict := redaction.New(redaction.Config{StrictLegacySlash: true})
	shapes := []string{
		"审批/发布", "读/api/v1/xxx", "中文/foo/bar/baz", "(/api/foo)", "（/api/foo）",
		"前缀 /api/ 已废弃", "调试 /@fs/ 入口", "版本（/v2/）", "见：/rest/ 路由", "１/foo/ 全角",
		"テスト/foo/bar", "한국/foo/bar", "中文/foo\\bar", "中/a//b/", "app/(auth)/login/page.tsx",
		"见 ~/x/y", "C:\\x\\y", "数据盘 /data00/ 已满", "在/home/ 下", "在/home/u/x",
		"/work/a/b", "a/b/c.go", "策略/capture/fail", "节点/v1/nodes 与 /v2/", "中文/./x",
		"见 https://example.invalid/a/b", "审批/api/v1 与 /data00/x/y", "前缀/@scope/pkg/",
	}
	cleaned := 0
	for _, s := range shapes {
		out, n := normalizeLegacyProseSlash(s)
		if n > 0 {
			cleaned++
			if redaction.HasHostAbsolutePath(out) {
				t.Errorf("%q: rewrite produced a host-path shape %q", s, out)
			}
		}
		passed := strict.InspectJSON(map[string]any{"summary": out}).Passed
		if passed && legacyWireSlashRX.MatchString(out) {
			t.Errorf("%q -> %q: strict gate passes a legacy wire hit", s, out)
		}
		if legacyWireSlashRX.MatchString(out) && out != s {
			t.Errorf("%q -> %q: a partial rewrite left a legacy hit", s, out)
		}
	}
	if cleaned < 12 {
		t.Fatalf("expected the legacy-only shapes to be cleaned, got %d", cleaned)
	}
}
