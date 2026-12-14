package receipt

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRedactValidReceipt(t *testing.T) {
	in := ControlPlaneReceipt{
		SchemaVersion: SchemaVersion,
		TaskID:        "task-001",
		Domain:        "repo",
		Status:        StatusOK,
		GateSummary:   "PASS(2/2)",
		ErrorCodes:    []string{},
		Metrics: Metrics{
			DurationMs:     120,
			Turns:          1,
			DiffFilesCount: 2,
		},
		ArtifactURLs:   []string{"https://git.internal.example.com/team/app/pulls/42"},
		NextActionType: NextActionReviewDraftPR,
	}
	out, violations := RedactForControlPlane(in)
	if len(violations) != 0 {
		t.Fatalf("expected zero violations, got %v", violations)
	}
	if out.Status != StatusOK {
		t.Fatalf("expected OK, got %s", out.Status)
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := ValidateControlPlaneJSON(raw); err != nil {
		t.Fatalf("ValidateControlPlaneJSON failed: %v", err)
	}
}

func TestReviewFactBoundary(t *testing.T) {
	for _, text := range []string{"HTTP 400", "条件不满足时返回 HTTP 400（参数错误），重试率 2.5%。", "读取 GET 请求：校验失败。",
		"handler.go 中 HTTP 400 分支处理参数错误", "配置 config.yaml 与 .pb.go 文件，工作流在 .github 目录", "覆盖 go_test, go_vet, lint, build, race 门禁"} {
		if !(ReviewFact{Path: ".github/proto/item.pb.go", Line: 3, Fact: text}).Valid() {
			t.Fatal(text)
		}
	}
	fact := ReviewFact{Path: "src/server.go", Line: 42, Symbol: "ListItems", Fact: "列表仅接受 GET 请求。"}
	input := ControlPlaneReceipt{SchemaVersion: SchemaVersion, TaskID: "read", Domain: "review",
		Status: StatusOK, GateSummary: "PASS", NextActionType: NextActionNone, Facts: []ReviewFact{fact}}
	if clean, problems := RedactForControlPlane(input); len(problems) != 0 || len(clean.Facts) != 1 {
		t.Fatalf("valid review: %v", problems)
	}
	reject := func() {
		t.Helper()
		raw, _ := json.Marshal(input)
		clean, problems := RedactForControlPlane(input)
		if len(clean.Facts) != 0 || len(problems) == 0 || ValidateControlPlaneJSON(raw) == nil {
			t.Fatalf("unsafe review accepted: %s", raw)
		}
	}
	for _, text := range []string{"读取\n正文", "正文 `sample`", "原文“摘录”", "原文 return true", "执行 func run() {}", "凭据 Bearer value",
		"路径 /etc/hosts", "域名 example.com", "链接 https://example.org", "摘要 " + strings.Repeat("a", 64), strings.Repeat("字", 161),
		"aZ9kQ2，xW7pL0，mN3bV8，cR5tY1 数据", "调用 os.Exit 退出", "主机 build.corp"} {
		input.Facts[0].Fact = text
		reject()
	}
	input.Facts[0] = fact
	for _, symbol := range []string{"run()", "api/items", "/api/items", "api/../tmp", "example.net", "gh" + "p_" + strings.Repeat("a", 25)} {
		input.Facts[0].Symbol = symbol
		reject()
	}
	input.Facts[0] = fact
	for _, name := range []string{"../a.go", "/tmp/file", "example.com/a.go", "x@host/a.go"} {
		input.Facts[0].Path = name
		reject()
	}
	input.Facts[0] = fact
	input.Domain = "doc"
	reject()
	input.Domain = "review"
	for len(input.Facts) <= MaxReviewFacts {
		input.Facts = append(input.Facts, fact)
	}
	reject()
}

func TestRedactBlocksCodeDiffBodyAndSecrets(t *testing.T) {
	cases := []struct {
		name    string
		summary string
	}{
		{"code_fence", "PASS ```go\nfunc secret() {}\n```"},
		{"diff_hunk", "@@ -10,4 +10,5 @@ func calc()"},
		{"multiline_doc_body", "Section 1 updated:\nConfidential roadmap paragraph"},
		{"code_declaration", "func handleOrder(ctx context.Context) error"},
		{"oversized_free_text", strings.Repeat("a", MaxGateSummaryChars+20)},
		{"secret_token", "failed with " + "Bear" + "er " + "eyJhbGciOiJIUzI1NiJ9" + ".payload.sig"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := ControlPlaneReceipt{
				TaskID:         "task-leak",
				Domain:         "repo",
				Status:         StatusOK,
				GateSummary:    tc.summary,
				NextActionType: NextActionNone,
			}
			out, violations := RedactForControlPlane(in)
			if len(violations) == 0 {
				t.Fatalf("expected leak violation for %s", tc.name)
			}
			if out.Status == StatusOK {
				t.Fatalf("status must not remain OK when leak blocked")
			}
			if out.GateSummary != "REDACTED_BY_CONTROL_PLANE_GATE" {
				t.Fatalf("expected redacted gate_summary, got %q", out.GateSummary)
			}
			foundCode := false
			for _, c := range out.ErrorCodes {
				if c == CodeControlPlaneLeakBlocked {
					foundCode = true
				}
			}
			if !foundCode {
				t.Fatalf("expected %s in error_codes, got %v", CodeControlPlaneLeakBlocked, out.ErrorCodes)
			}
		})
	}
}

func TestValidateControlPlaneJSONRejectsUnknownFields(t *testing.T) {
	raw := []byte(`{
		"schema_version": "ControlPlaneReceipt.v2",
		"task_id": "t-1",
		"domain": "doc",
		"status": "OK",
		"gate_summary": "PASS(1/1)",
		"error_codes": [],
		"metrics": {"duration_ms": 10, "turns": 1, "diff_files_count": 1},
		"artifact_urls": [],
		"next_action_type": "NONE",
		"raw_body": "smuggled document text"
	}`)
	if err := ValidateControlPlaneJSON(raw); err == nil {
		t.Fatalf("expected ValidateControlPlaneJSON to reject unknown field raw_body")
	}
}

func TestSeverityCountsDerivedOnlyFromDedupedIssues(t *testing.T) {
	in := ControlPlaneReceipt{
		TaskID:      "R1-r1",
		Domain:      "review",
		Status:      StatusOK,
		GateSummary: "REVIEW_DONE(issues=3)",
		Issues: []Issue{
			{IssueID: "SharedLoadLock", Severity: "P0"},
			{IssueID: "SharedLoadLock", Severity: "P0"},
			{IssueID: "EditDelete", Severity: "p1"},
			{IssueID: "bad id with spaces", Severity: "P0"},
			{IssueID: "X-1", Severity: "CRITICAL"},
		},
		NextActionType: NextActionFixGate,
	}
	out, violations := RedactForControlPlane(in)
	if out.SeverityCounts != (SeverityCounts{P0: 1, P1: 1}) || len(out.Issues) != 2 {
		t.Fatalf("unexpected derived counts %+v issues %+v", out.SeverityCounts, out.Issues)
	}
	if len(violations) != 2 || out.Status == StatusOK {
		t.Fatalf("invalid issues must be reported and block OK: %v %s", violations, out.Status)
	}

	// Caller-supplied counts that disagree with issues are rejected.
	in2 := ControlPlaneReceipt{TaskID: "R1", Domain: "review", Status: StatusOK, GateSummary: "REVIEW_DONE(issues=1)",
		Issues: []Issue{{IssueID: "A", Severity: "P2"}}, SeverityCounts: SeverityCounts{P0: 1}, NextActionType: NextActionNone}
	if _, v := RedactForControlPlane(in2); len(v) == 0 {
		t.Fatalf("estimated severity counts must be rejected")
	}

	// Headline-style severity tokens in gate_summary are forbidden.
	for _, s := range []string{"REVIEW_DONE(slices=5,P0=1,P1=5,P2=6)", "DONE(p0:2)"} {
		out, v := RedactForControlPlane(ControlPlaneReceipt{TaskID: "R1", Domain: "review", Status: StatusOK, GateSummary: s, NextActionType: NextActionNone})
		if len(v) == 0 || out.GateSummary != "REDACTED_BY_CONTROL_PLANE_GATE" {
			t.Fatalf("summary %q must be redacted, got %q %v", s, out.GateSummary, v)
		}
	}
}

func TestIssueConflictBlocksInEitherOrder(t *testing.T) {
	for _, levels := range [][]string{{"P1", "P0", "P1"}, {"p0", "P1", "P0"}} {
		out := BuildReviewReceipt(ReviewReceiptRequest{TaskID: "review", Issues: []Issue{
			{IssueID: "same", Severity: levels[0]}, {IssueID: "same ", Severity: levels[1]}, {IssueID: "same", Severity: levels[2]}, {IssueID: "other", Severity: "P2"},
		}}, Policy{})
		if out.Status != StatusGateFailed || len(out.ErrorCodes) != 1 || out.ErrorCodes[0] != CodeIssueConflict || out.SeverityCounts != (SeverityCounts{P2: 1}) || len(out.Issues) != 1 {
			t.Fatalf("conflict passed: %+v", out)
		}
		raw, _ := json.Marshal(out)
		if err := ValidateControlPlaneJSON(raw); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCheckpointBindsPlanBaseAndArtifact(t *testing.T) {
	first := Checkpoint("repo", map[string]int{"a": 1, "b": 2}, "base", "out")
	if first != Checkpoint("repo", map[string]int{"b": 2, "a": 1}, "base", "out") {
		t.Fatal("unstable map")
	}
	for _, other := range []string{Checkpoint("repo", nil, "base", "out"), Checkpoint("repo", map[string]int{"a": 1, "b": 2}, "changed", "out"), Checkpoint("repo", map[string]int{"a": 1, "b": 2}, "base", "new")} {
		if first == other {
			t.Fatal("stale checkpoint reused")
		}
	}
	packet := ControlPlaneReceipt{Domain: "repo", TaskID: "p", Status: StatusOK, GateSummary: "PASS", NextActionType: NextActionNone, Audit: &AuditStatus{Level: AuditLevelPacket, ArtifactBinding: BindingDisabled}, CheckpointSHA256: first}
	clean, issues := RedactForControlPlane(packet)
	if len(issues) != 0 || clean.CheckpointSHA256 != first {
		t.Fatalf("%+v %v", clean, issues)
	}
	packet.CheckpointSHA256 = "invalid"
	if clean, _ = RedactForControlPlane(packet); clean.Status == StatusOK || clean.CheckpointSHA256 != "" {
		t.Fatal("invalid digest accepted")
	}
}

func TestGateSummaryAndTitleAliasGrammar(t *testing.T) {
	okSummaries := []string{"PASS(gates=2/2,contract=3)", "REVERTED(oob=1)", "DIFF_LIMIT_EXCEEDED(10/5)", "INVALID_INPUT"}
	for _, s := range okSummaries {
		if !ValidGateSummary(s) {
			t.Errorf("expected valid summary %q", s)
		}
	}
	badSummaries := []string{"pass", "PASS (2/2)", "PASS(the doc says hello)", "PASS(a)(b)", "备份完成"}
	for _, s := range badSummaries {
		if ValidGateSummary(s) {
			t.Errorf("expected invalid summary %q", s)
		}
	}
	base := ControlPlaneReceipt{TaskID: "t", Domain: "doc", Status: StatusOK, GateSummary: "PASS(1/1)", NextActionType: NextActionNone}
	base.TitleAlias = "D2 eoy gap report"
	if out, v := RedactForControlPlane(base); len(v) != 0 || out.TitleAlias != "D2 eoy gap report" {
		t.Fatalf("public alias must pass: %v", v)
	}
	for _, title := range []string{"年底缺口报告", "Roadmap: secret launch of " + strings.Repeat("x", 80), "a\nb"} {
		base.TitleAlias = title
		out, v := RedactForControlPlane(base)
		if len(v) == 0 || out.TitleAlias != "" || out.Status == StatusOK {
			t.Fatalf("title %q must be blocked", title)
		}
	}
}

func TestArtifactURLPolicy(t *testing.T) {
	good := []string{"https://git.internal.example.com/team/app/pulls/42", "https://docs.example.com/d/AbC_12-x"}
	for _, u := range good {
		if !IsSafeArtifactURL(u, Policy{}) {
			t.Errorf("expected allowed %q", u)
		}
	}
	bad := []string{
		"http://docs.example.com/d/1",
		"https://user:pw@example.com/d/1",
		"https://docs.example.com/d/1?q=secret+roadmap",
		"https://docs.example.com/d/1?",
		"https://docs.example.com/d/1#section-body",
		"https://docs.example.com/d/secret%20roadmap",
		"https://docs.example.com/d/" + strings.Repeat("a", 70),
		"https://docs.example.com/a/../b",
		"ftp://docs.example.com/d/1",
		"mailto:a@example.com",
	}
	for _, u := range bad {
		if IsSafeArtifactURL(u, Policy{}) {
			t.Errorf("expected blocked %q", u)
		}
	}
	policy := Policy{AllowedArtifactHosts: []string{"docs.example.com"}}
	if !IsSafeArtifactURL("https://docs.example.com/d/1", policy) || IsSafeArtifactURL("https://evil.example.net/d/1", policy) {
		t.Fatalf("host allowlist not enforced")
	}
}

func TestValidateRejectsDuplicateKeysAndUnderivedCounts(t *testing.T) {
	dup := []byte(`{"schema_version":"ControlPlaneReceipt.v2","task_id":"t","task_id":"x","domain":"doc","status":"OK","gate_summary":"PASS(1/1)","error_codes":[],"issues":[],"severity_counts":{"p0":0,"p1":0,"p2":0,"p3":0},"metrics":{"duration_ms":1,"turns":1,"diff_files_count":1},"artifact_urls":[],"next_action_type":"NONE"}`)
	if err := ValidateControlPlaneJSON(dup); err == nil || !strings.Contains(err.Error(), "duplicate key") {
		t.Fatalf("expected duplicate key rejection, got %v", err)
	}
	counts := []byte(`{"schema_version":"ControlPlaneReceipt.v2","task_id":"t","domain":"review","status":"OK","gate_summary":"REVIEW_DONE(issues=1)","error_codes":[],"issues":[{"issue_id":"A","severity":"P2"}],"severity_counts":{"p0":1,"p1":0,"p2":0,"p3":0},"metrics":{"duration_ms":1,"turns":1,"diff_files_count":0},"artifact_urls":[],"next_action_type":"NONE"}`)
	if err := ValidateControlPlaneJSON(counts); err == nil {
		t.Fatalf("expected underived severity_counts rejection")
	}
	v1 := []byte(`{"schema_version":"ControlPlaneReceipt.v1","task_id":"t","domain":"doc","status":"OK","gate_summary":"PASS","error_codes":[],"metrics":{"duration_ms":1,"turns":1,"diff_files_count":1},"artifact_urls":[],"next_action_type":"NONE"}`)
	if err := ValidateControlPlaneJSON(v1); err == nil {
		t.Fatalf("v1 receipts must be rejected")
	}
	built := BuildReviewReceipt(ReviewReceiptRequest{TaskID: "R3-r2", Issues: []Issue{{IssueID: "P0-1", Severity: "P0"}, {IssueID: "P1-3", Severity: "P1"}, {IssueID: "P0-1", Severity: "P0"}}}, Policy{})
	raw, _ := json.Marshal(built)
	if err := ValidateControlPlaneJSON(raw); err != nil || built.SeverityCounts.P0 != 1 || built.SeverityCounts.P1 != 1 {
		t.Fatalf("BuildReviewReceipt: %+v err=%v", built, err)
	}
}

func TestNormalizeArtifactURL(t *testing.T) {
	got := NormalizeArtifactURL("https://u:p@example.com/d/1?from=share#h-2")
	if got != "https://example.com/d/1" || !IsSafeArtifactURL(got, Policy{}) {
		t.Fatalf("unexpected normalized url %q", got)
	}
}

func TestAuditStatusMirrorsLevelAndRejectsInconsistency(t *testing.T) {
	base := ControlPlaneReceipt{TaskID: "p1", Domain: "repo", Status: StatusOK, GateSummary: "PASS(1/1)", NextActionType: NextActionReviewDraftPR}

	ok := base
	ok.Audit = &AuditStatus{Level: AuditLevelPacket, Attempts: 3, AttemptsOK: 2, AttemptsError: 1, ArtifactBinding: BindingBound}
	out, v := RedactForControlPlane(ok)
	if len(v) != 0 || out.Status != StatusOK || out.Audit.PacketStatus != StatusOK || out.Audit.BundleStatus != "" {
		t.Fatalf("packet audit must mirror status: %+v %v", out.Audit, v)
	}
	raw, _ := json.Marshal(out)
	if err := ValidateControlPlaneJSON(raw); err != nil {
		t.Fatalf("valid audit rejected: %v", err)
	}
	// A hand-edited packet_status that disagrees with status is rejected.
	tampered := strings.Replace(string(raw), `"packet_status":"OK"`, `"packet_status":"GATE_FAILED"`, 1)
	if err := ValidateControlPlaneJSON([]byte(tampered)); err == nil {
		t.Fatal("audit status not derived from receipt status must be rejected")
	}

	for name, a := range map[string]AuditStatus{
		"failed binding on OK": {Level: AuditLevelPacket, ArtifactBinding: BindingFailed},
		"attempt sum":          {Level: AuditLevelPacket, Attempts: 2, AttemptsOK: 2, AttemptsError: 1, ArtifactBinding: BindingBound},
		"unknown level":        {Level: "attempt", ArtifactBinding: BindingNone},
		"unknown binding":      {Level: AuditLevelPacket, ArtifactBinding: "maybe"},
	} {
		in := base
		in.Audit = &a
		out, v := RedactForControlPlane(in)
		if len(v) == 0 || out.Status == StatusOK {
			t.Fatalf("%s: expected violation and non-OK, got %+v %v", name, out, v)
		}
	}

	bundle := base
	bundle.Status = StatusGateFailed
	bundle.GateSummary = "BUNDLE_INCOMPLETE(missing=0,failed=1)"
	bundle.Audit = &AuditStatus{Level: AuditLevelBundle, ArtifactBinding: BindingBound, PacketsOK: 1, PacketsNotOK: 1, PacketsBound: 1, PacketStatus: StatusOK}
	out, v = RedactForControlPlane(bundle)
	if len(v) != 0 || out.Audit.BundleStatus != StatusGateFailed || out.Audit.PacketStatus != "" || out.Audit.PacketsBound != 1 {
		t.Fatalf("bundle audit must carry bundle status only: %+v %v", out.Audit, v)
	}
}

func TestReviewRuleClosedVocabulary(t *testing.T) {
	for code, want := range map[string]string{"missing_test": "MISSING_TEST", "RACE_CONDITION": "RACE_CONDITION", "SECRET_CHUNK_AB12": "OTHER", "": "OTHER"} {
		if got := ReviewRule(code); got != want {
			t.Fatalf("%q -> %q", code, got)
		}
	}
}
