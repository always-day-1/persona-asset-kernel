package repokernel

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
)

func TestSnapshotSkipsGitlinks(t *testing.T) {
	dir := initDocRepo(t)
	head, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("git", "-C", dir, "update-index", "--add", "--cacheinfo", "160000,"+strings.TrimSpace(string(head))+",vendorlib").Run(); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "vendorlib"), 0700); err != nil {
		t.Fatal(err)
	}
	kernel := New(repoTestConfig(dir), nil, nil)
	snap, err := kernel.takeSnapshot(context.Background(), dir)
	if err != nil || snap.files["vendorlib"].exists || !snap.files["docs/runbook.md"].exists {
		t.Fatalf("gitlink snapshot: %v", err)
	}
}

func TestTargetSnapshotIgnoresUnrelatedLargeFile(t *testing.T) {
	dir := initDocRepo(t)
	large, err := os.Create(filepath.Join(dir, "large.bin"))
	if err != nil {
		t.Fatal(err)
	}
	defer large.Close()
	if err := large.Truncate(maxTreeBytes + 1); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(dir, "docs/runbook.md"), filepath.Join(dir, "alias.md")); err != nil {
		t.Fatal(err)
	}
	kernel := New(repoTestConfig(dir), nil, fixedLLM(`{"issues":[]}`))
	ctx := context.Background()
	result := kernel.ReviewPacket(ctx, ReviewPacketRequest{Worktree: dir, Intent: "review", Paths: []string{"docs/runbook.md"}})
	if result.Status != receipt.StatusOK {
		t.Fatalf("%+v", result)
	}
	snap, err := kernel.snapshotPaths(ctx, dir, []string{"alias.md"})
	if err != nil || len(snap.files) != 1 {
		t.Fatal(err)
	}
	if replaceObject(snap, "alias.md", snap.files["alias.md"], fileState{}, nil) == nil {
		t.Fatal("published to hard link")
	}
}

func TestReviewFactAnchors(t *testing.T) {
	dir := initDocRepo(t)
	source := "package check\nfunc ListItems() {}\nvar route = \"/api/items\"\n// 这是一段不应出现在回执里的文字\n"
	if err := os.WriteFile(filepath.Join(dir, "check.go"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	model := fixedLLM(`{"issues":[],"facts":[
		{"path":"check.go","line":2,"symbol":"ListItems","fact":"函数负责查询列表"},
		{"path":"check.go","line":3,"symbol":"api/items","fact":"注册集合路由"},
		{"path":"check.go","line":1,"symbol":"ListItems","fact":"行号错误"},
		{"path":"check.go","line":2,"symbol":"List","fact":"部分匹配"},
		{"path":"check.go","line":2,"symbol":"api/items","fact":"错误路由"},
		{"path":"check.go","line":3,"fact":"这是一段不应出现在回执里的文字"},
		{"path":"check.go","line":3,"fact":"凭据 https://example.org"},
		{"path":"docs/other.md","line":1,"fact":"未列文件"},
		{"path":"check.go","line":5,"fact":"无效行号"}]}`)
	kernel := New(repoTestConfig(dir), nil, model)
	result := kernel.ReviewPacket(context.Background(), ReviewPacketRequest{Worktree: dir, Intent: "review", Paths: []string{"check.go"}})
	raw, _ := json.Marshal(result)
	want := []receipt.ReviewFact{{Path: "check.go", Line: 2, Symbol: "ListItems", Fact: "函数负责查询列表"},
		{Path: "check.go", Line: 3, Fact: "注册集合路由"}, {Path: "check.go", Line: 2, Fact: "部分匹配"}, {Path: "check.go", Line: 2, Fact: "错误路由"}}
	if result.Status != receipt.StatusOK || !reflect.DeepEqual(result.Facts, want) || receipt.ValidateControlPlaneJSON(raw) != nil {
		t.Fatal(string(raw))
	}
}

func TestReviewNumberedSlices(t *testing.T) {
	req := ReviewPacketRequest{Paths: []string{"check.go"}, Intent: "inspect"}
	source := strings.Repeat("short line\n", 3000)
	snap := &wtSnapshot{files: map[string]fileState{"check.go": {exists: true, data: []byte(source)}}}
	files, audit := snap.inputContext(req.Paths, req.Intent, 24576, 114688, true)
	if !strings.Contains(files["check.go"], "3000 short line") || !audit.AnyTruncated ||
		len(reviewFacts([]receipt.ReviewFact{{Path: "check.go", Line: 2000, Fact: "此行未展示"}}, snap, audit)) != 0 {
		t.Fatal("incorrect slice anchors")
	}
}

func TestReviewFactEnclosingMethod(t *testing.T) {
	source := "package check\nfunc (s *Server) List() {\n  send()\n}\nfunc Other() {}\n"
	snap := &wtSnapshot{files: map[string]fileState{"check.go": {exists: true, data: []byte(source)}}}
	_, audit := snap.inputContext([]string{"check.go"}, "", 1024, 1024, true)
	item := receipt.ReviewFact{Path: "check.go", Line: 3, Symbol: "List", Fact: "处理集合请求"}
	outside := item
	outside.Line = 5
	if got := reviewFacts([]receipt.ReviewFact{item, outside}, snap, audit); len(got) != 1 || got[0] != item {
		t.Fatalf("incorrect method scope: %+v", got)
	}
}

func TestReviewPacketReturnsGradesNotSource(t *testing.T) {
	dir := initDocRepo(t)
	model := fixedLLM(`{"issues":[{"issue_id":"stale-step","severity":"P1","path":"docs/runbook.md","line":6,"rule_code":"STALE_INSTRUCTION"},` +
		`{"issue_id":"made-up","severity":"P0","path":"docs/runbook.md","line":99,"rule_code":"OUT_OF_RANGE"}]}`)
	k := New(repoTestConfig(dir), nil, model)
	ctx := context.Background()
	r := k.ReviewPacket(ctx, ReviewPacketRequest{TaskID: "rv", Worktree: dir, Intent: "review runbook", Paths: []string{"docs/runbook.md"}})
	raw, _ := json.Marshal(r)
	if r.Status != receipt.StatusGateFailed || r.SeverityCounts != (receipt.SeverityCounts{P1: 1}) || len(r.Issues) != 1 ||
		!reflect.DeepEqual(r.Issues[0], receipt.Issue{IssueID: "R01", Severity: "P1", Path: "docs/runbook.md", Line: 6, RuleCode: "OTHER"}) ||
		r.GateSummary != "REVIEW_BLOCKED(issues=1,dropped=1)" || receipt.ValidateControlPlaneJSON(raw) != nil {
		t.Fatalf("review receipt: %s", raw)
	}
	for _, leaked := range []string{"copy git repo", "Totals", dir} {
		if strings.Contains(string(raw), leaked) {
			t.Fatalf("review leaked %q", leaked)
		}
	}
	model.calls = 0
	for _, paths := range [][]string{{"../outside.md"}, {dir + "/docs/runbook.md"}, {"docs/./runbook.md"}, {"missing.md"}, {}} {
		if r := k.ReviewPacket(ctx, ReviewPacketRequest{TaskID: "rv", Worktree: dir, Intent: "review", Paths: paths}); r.Status != receipt.StatusPolicyDenied {
			t.Fatalf("paths %v: %+v", paths, r)
		}
	}
	if model.calls != 0 {
		t.Fatal("refused review paths must not reach the model")
	}
}

func TestReviewSemanticsBoundToListedFiles(t *testing.T) {
	dir := initDocRepo(t)
	valid := `{"issues":[{"issue_id":"edge","severity":"P0","path":"docs/runbook.md","line":1,"rule_code":"BAD_EDGE","impact_class":"DATA_LOSS","rule_family":"STATE_TRANSITION","affected_symbols":["METHOD","STATE"],"cross_file_ref_count":1}]}`
	for _, output := range []string{valid, strings.Replace(valid, "DATA_LOSS", "quoted source", 1), strings.Replace(valid, "METHOD", "PrivateName", 1), strings.Replace(valid, "STATE_TRANSITION", "CUSTOM", 1), strings.Replace(valid, `count":1`, `count":2`, 1)} {
		kernel := New(repoTestConfig(dir), nil, fixedLLM(output))
		result := kernel.ReviewPacket(context.Background(), ReviewPacketRequest{Worktree: dir, Intent: "review", Paths: []string{"docs/runbook.md", "docs/other.md"}})
		raw, _ := json.Marshal(result)
		if output == valid {
			if result.Status != receipt.StatusGateFailed || result.SeverityCounts.P0 != 1 || len(result.Issues) != 1 || result.Issues[0].ImpactClass != "DATA_LOSS" || result.Issues[0].CrossFileRefCount != 1 || len(result.Issues[0].AffectedSymbols) != 2 || receipt.ValidateControlPlaneJSON(raw) != nil {
				t.Fatal(string(raw))
			}
		} else if result.Status != receipt.StatusError || len(result.Issues) != 0 || strings.Contains(string(raw), "PrivateName") {
			t.Fatal(string(raw))
		}
	}
}

func TestReviewIssuesKernelNumberedClosedRules(t *testing.T) {
	dir := initDocRepo(t)
	smuggled := "secretpayloadchunk0123"
	model := fixedLLM(`{"issues":[` +
		`{"issue_id":"` + smuggled + `","severity":"P2","path":"docs/runbook.md","line":2,"rule_code":"` + strings.ToUpper(smuggled) + `"},` +
		`{"issue_id":"other-id","severity":"P2","path":"docs/runbook.md","line":2,"rule_code":"ANOTHER_FREE_RULE"},` +
		`{"issue_id":"x","severity":"P3","path":"docs/runbook.md","line":3,"rule_code":"missing_test"}]}`)
	result := New(repoTestConfig(dir), nil, model).ReviewPacket(context.Background(), ReviewPacketRequest{Worktree: dir, Intent: "review", Paths: []string{"docs/runbook.md"}})
	raw, _ := json.Marshal(result)
	want := []receipt.Issue{{IssueID: "R01", Severity: "P2", Path: "docs/runbook.md", Line: 2, RuleCode: "OTHER"},
		{IssueID: "R02", Severity: "P3", Path: "docs/runbook.md", Line: 3, RuleCode: "MISSING_TEST"}}
	if result.Status != receipt.StatusOK || !reflect.DeepEqual(result.Issues, want) || strings.Contains(strings.ToLower(string(raw)), smuggled) {
		t.Fatalf("issues not kernel-made: %s", raw)
	}
}

func TestReviewFactCopyAndEncodingChecks(t *testing.T) {
	source := "package check\n// RetryBudgetExhaustedAfterThreeAttempts marks the limit\nfunc HandleCreate() {\n  validateOrderPayloadStrictly()\n}\n"
	snap := &wtSnapshot{files: map[string]fileState{"check.go": {exists: true, data: []byte(source)}}}
	_, audit := snap.inputContext([]string{"check.go"}, "", 4096, 4096, true)
	fact := func(line int, symbol, text string) receipt.ReviewFact {
		return receipt.ReviewFact{Path: "check.go", Line: line, Symbol: symbol, Fact: text}
	}
	kept := []receipt.ReviewFact{
		fact(3, "HandleCreate", "HandleCreate 在参数无效时返回 HTTP 400"),
		fact(4, "", "handler.go 与 .pb.go 中的校验在此调用"),
		fact(4, "HandleCreate", "创建入口先做严格校验再写入"),
	}
	dropped := []receipt.ReviewFact{
		fact(2, "", "retrybudg，etexhaus，tedafter 三次"),
		fact(2, "", "RETRY budget EXHAUSTED after 三次重试"),
		fact(4, "", "validat，eOrderPa，yloadStr，ictly 调用"),
		fact(4, "", "aZ9kQ2，xW7pL0，mN3bV8，cR5tY1 数据"),
	}
	got := reviewFacts(append(append([]receipt.ReviewFact{}, kept...), dropped...), snap, audit)
	if !reflect.DeepEqual(got, kept) {
		t.Fatalf("facts: %+v", got)
	}
}
