package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

func TestL1OutboundZeroLeak(t *testing.T) {
	const docToken = "DocTokenAbc123XYZ"
	for _, tc := range []struct {
		value   string
		blocked bool
	}{
		{"Design review / parser: Parse(req Request) error", false},
		{"internal/repokernel/gate.go", false},
		{"UNCHANGED(1/2),assertions=3/4", false},
		{"Build failed: /work/app/main.go:42: missing package", true},
		{"/data00/home/someone/repo", true},
		{"~/workspace/repo", true},
		{`C:\Users\someone\repo`, true},
		{"git" + "@example.com:team/repo.git", true},
		{"https://example.org/team/repo.git", true},
		{"ssh://example.org/team/repo", true},
		{"mirror on GIT.INTERNAL.EXAMPLE.COM team/repo", true},
		{"see team.docs.internal.example.com/docx/abc", true},
		{"see wiki.sheets.example.net/abc", true},
		{"token " + docToken, true},
		{"spec\n```go\nbody", true},
		{"authorization: Bearer " + "sample", true},
		{"func sample() { return }", true},
		{"diff --git a/x b/x", true},
	} {
		srv := newTestServer()
		srv.cfg.Domains.ControlledDocs = append(srv.cfg.Domains.ControlledDocs, docToken)
		srv.cfg.Domains.DocumentHosts = []string{"docs.internal.example.com", "sheets.example.net"}
		for index, tool := range srv.tools {
			if tool.name == "doc_meta" {
				srv.tools[index].handler = func(context.Context, tier.Tier, json.RawMessage) (any, error) {
					return map[string]string{"title": tc.value}, nil
				}
			}
		}
		for _, caller := range []tier.Tier{tier.L1, tier.L2} {
			resp := srv.HandleMessage(context.Background(), caller, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"doc_meta","arguments":{"doc_ref":"spec1"}}}`))
			raw, _ := json.Marshal(resp)
			leaked := strings.Contains(string(raw), receipt.CodeControlPlaneLeakBlocked)
			if caller == tier.L1 && (leaked != tc.blocked || tc.blocked && strings.Contains(string(raw), tc.value)) || caller == tier.L2 && leaked {
				t.Fatalf("%s %q: %s", caller, tc.value, raw)
			}
		}
	}
}

func TestL1ErrorsAreCodesOnly(t *testing.T) {
	for message, want := range map[string]string{
		"DOC_META_FAILED: provider said /srv/docs/x.md at https://team.docs.internal.example.com/docx/abc": "DOC_META_FAILED",
		"PATH_TRAVERSAL_DENIED(/data00/home/someone/repo)":                                                 "PATH_TRAVERSAL_DENIED",
		"invalid_arguments: json: unknown field \"worktree\"":                                              "INVALID_ARGUMENTS",
		"open /data00/home/someone/repo/main.go: permission denied":                                        "KERNEL_ERROR",
		"pkg/main.go:21:8: undefined: Parser\n\tfunc Hidden() {}":                                          "KERNEL_ERROR",
	} {
		srv := newTestServer()
		for index, tool := range srv.tools {
			if tool.name == "doc_meta" {
				srv.tools[index].handler = func(context.Context, tier.Tier, json.RawMessage) (any, error) { return nil, errors.New(message) }
			}
		}
		resp := srv.HandleMessage(context.Background(), tier.L1, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"doc_meta","arguments":{"doc_ref":"spec1"}}}`))
		raw, _ := json.Marshal(resp)
		if got := resp.Result.(map[string]any)["content"].([]map[string]any)[0]["text"]; got != want || strings.Contains(string(raw), "/data00") {
			t.Fatalf("%q -> %s", message, raw)
		}
		l2 := srv.HandleMessage(context.Background(), tier.L2, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"doc_meta","arguments":{"doc_ref":"spec1"}}}`))
		if got := l2.Result.(map[string]any)["content"].([]map[string]any)[0]["text"]; got != message {
			t.Fatalf("in-domain error changed: %v", got)
		}
	}
}

// TestL1ArgumentErrorsAreCodesOnly covers the argument-validation path, which
// builds its body separately from the handler-error path above. It replays the
// four argument shapes the round-03 ledger matched by hash and asserts the
// body is a pure code list, that the example and reason a peer needs to repair
// the call are still delivered in structuredContent, and that a payload which
// really carries a host path or controlled host is still refused outright.
func TestL1ArgumentErrorsAreCodesOnly(t *testing.T) {
	server := newTestServer(t.TempDir())
	server.cfg.Gates.Presets["check"] = "go test ./..."
	server.tools = server.buildTools()
	args := func(gates string) []byte {
		return []byte(`{"name":"repo_exec_packet","arguments":{"repo_ref":"r0","intent":"test",` +
			`"allowed_paths":["x"],"executable_gates":` + gates + `}}`)
	}
	for _, mix := range []struct{ gates, field, reason string }{
		{`"go_test"`, "executable_gates", "WRONG_TYPE"},
		{`["go_test"]`, "executable_gates[0]", "WRONG_TYPE"},
		// UNKNOWN_FIELD names the rejected key, the way REQUIRED names a
		// missing one, so the peer drops that field instead of rebuilding the
		// call blind. With several unknown keys the first in sorted order is
		// reported, so identical calls get identical answers.
		{`[{"name":"check"}]`, "executable_gates[0].name", "UNKNOWN_FIELD"},
		{`[{"zeta":1,"alpha":2}]`, "executable_gates[0].alpha", "UNKNOWN_FIELD"},
		// A key that is not a plain identifier is never echoed; the whole
		// object is blamed so no prose reaches the problem report. (A key that
		// looks like a host path is stopped earlier still, by the raw-asset
		// check, and never reaches argument validation.)
		{`[{"two words":1}]`, "executable_gates[0]", "UNKNOWN_FIELD"},
		{`[{"command":"check"}]`, "executable_gates[0].id", "REQUIRED"},
	} {
		resp := server.handleToolCall(withSession(context.Background()), tier.L1, json.RawMessage("1"), args(mix.gates))
		result := resp.Result.(schema)
		problem := result["structuredContent"].(*argumentProblem)
		if result["isError"] != true || problem.Field != mix.field || problem.Reason != mix.reason {
			t.Fatalf("%s: %+v", mix.gates, problem)
		}
		items := result["content"].([]schema)
		if len(items) == 0 {
			t.Fatalf("%s: empty error body", mix.gates)
		}
		for _, item := range items {
			if text, _ := item["text"].(string); !errorCode.MatchString(text) {
				t.Fatalf("%s: non-code text %q", mix.gates, text)
			}
		}
		if problem.Example == "" && strings.HasPrefix(mix.field, "executable_gates") {
			t.Fatalf("%s: repair example withheld from the peer", mix.gates)
		}
	}
	// The negative half: a real leak is still blocked, and the refusal frame
	// does not echo what was sent.
	for _, leak := range []string{
		`{"repo_ref":"/data00/home/someone/repo","intent":"test","allowed_paths":["x"]}`,
		`{"repo_ref":"r0","intent":"read /data00/home/someone/repo/main.go","allowed_paths":["x"]}`,
		`{"repo_ref":"r0","intent":"see https://team.docs.internal.example.com/docx/abc","allowed_paths":["x"]}`,
	} {
		resp := server.handleToolCall(withSession(context.Background()), tier.L1, json.RawMessage("1"),
			[]byte(`{"name":"repo_exec_packet","arguments":`+leak+`}`))
		raw, _ := json.Marshal(resp)
		if !strings.Contains(string(raw), "DENIED") && !strings.Contains(string(raw), "UNREGISTERED_REF") {
			t.Fatalf("leak not refused: %s", raw)
		}
		if strings.Contains(string(raw), "/data00") || strings.Contains(string(raw), "internal.example.com") {
			t.Fatalf("refusal echoed the payload: %s", raw)
		}
	}
}

func TestL1PreflightBeforeDispatch(t *testing.T) {
	srv := newTestServer()
	srv.cfg.Domains.DocumentHosts = []string{"private.example.xyz", "docs.internal.example.com", "\x66eishu.cn", "\x6carkoffice.com"}
	var cases struct {
		Allow []string `json:"allow"`
		Deny  []string `json:"deny"`
	}
	fixture, err := os.ReadFile("../../integrations/botmux/preflight-cases.json")
	if err != nil || json.Unmarshal(fixture, &cases) != nil || len(cases.Allow) == 0 || len(cases.Deny) == 0 {
		t.Fatal("missing preflight cases", err)
	}
	calls := 0
	for index, tool := range srv.tools {
		if tool.name == "doc_exec_packet" {
			srv.tools[index].handler = func(context.Context, tier.Tier, json.RawMessage) (any, error) {
				calls++
				return true, nil
			}
		}
	}
	for _, unsafe := range append(cases.Deny, "x.PRIVATE.example.xyz") {
		args := map[string]any{"doc_ref": "spec1", "intent": "edit", "pre_registered_assertions": []any{map[string]any{"literals": []string{unsafe}}}}
		params, _ := json.Marshal(map[string]any{"name": "doc_exec_packet", "arguments": args})
		response := srv.handleToolCall(context.Background(), tier.L1, json.RawMessage("1"), params)
		payload, _ := json.Marshal(response.Result)
		result := string(payload)
		if calls != 0 || !strings.Contains(result, `"recoverable":true`) || !strings.Contains(result, "ASSET_RAW_IDENTIFIER_DENIED") || !strings.Contains(result, "doc_ref") || strings.Contains(result, unsafe) {
			t.Fatalf("preflight %q: %s", unsafe, payload)
		}
	}
	for index, intent := range cases.Allow {
		reply := callTool(t, srv, tier.L1, "doc_exec_packet", map[string]any{"doc_ref": "spec1", "intent": intent, "allowed_sections": []string{"s1"}})
		if reply.isError || calls != index+1 {
			t.Fatal(intent, reply, calls)
		}
	}
}

func checkCommittedPacket(t *testing.T, raw json.RawMessage) {
	t.Helper()
	var result struct {
		Receipt receipt.ControlPlaneReceipt `json:"structuredContent"`
	}
	if err := json.Unmarshal(raw, &result); err != nil || len(result.Receipt.CheckpointSHA256) != 64 || result.Receipt.Status != receipt.StatusOK || result.Receipt.Audit == nil || result.Receipt.Audit.ArtifactBinding != receipt.BindingBound {
		t.Fatalf("expected committed, bound packet: %s", raw)
	}
}

func TestObjectPolicyBeforeProvider(t *testing.T) {
	cfg := config.Default()
	cfg.Domains.ControlledDocs = []string{"spec", "draft"}
	cfg.Domains.DocRefs = map[string]string{"spec": "spec", "stale": "retired"}
	cfg.Domains.RepoRefs = map[string]string{"main": "/srv/workspace/main"}
	cfg.InnerLLM.ReasoningPool = "reasoner"
	server := NewServer(cfg, nil, nil)
	for _, test := range []struct {
		caller     tier.Tier
		name, args string
		want       error
	}{
		{tier.L1, "doc_meta", `{"doc_ref":"other"}`, errRefUnknown},
		{tier.L1, "doc_outline", `{"doc_ref":"stale"}`, errRefUnknown},
		{tier.L1, "doc_outline", `{"doc_id":"spec"}`, errRawIdentifier},
		{tier.L2, "doc_exec_packet", `{"doc_id":"spec"}`, errRawIdentifier},
		{tier.L1, "repo_tree", `{"worktree":"/srv/workspace/main"}`, errRawIdentifier},
		{tier.L1, "repo_tree", `{"repo_ref":"main/../../etc"}`, errRefUnknown},
		{tier.L1, "repo_review_packet", `{"repo_ref":"/srv/workspace/main"}`, errRefUnknown},
		{tier.L2, "doc_move", `{"doc_id":"spec","target_folder":"unknown"}`, errTargetDenied},
		{tier.L2, "doc_patch", `{"doc_id":"other"}`, errTargetDenied},
		{tier.L1, "doc_exec_packet", `{"doc_ref":"spec","pool":"reasoner"}`, errTargetDenied},
		{tier.L2, "repo_exec_packet", `{"repo_ref":"main","pool":"unknown"}`, errTargetDenied},
		{tier.L1, "repo_review_packet", `{"repo_ref":"main","pool":"reasoner"}`, errTargetDenied},
	} {
		def, ok := server.lookupTool(test.name)
		if !ok {
			t.Fatal(test.name)
		}
		if _, err := def.handler(context.Background(), test.caller, json.RawMessage(test.args)); err != test.want {
			t.Fatalf("%s %s: %v", test.name, test.args, err)
		}
	}
	for _, name := range []string{"doc_move", "doc_patch", "repo_draft_pr", "repo_slice", "review_receipt", "repo_classify"} {
		raw := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":{}}}`, name)
		reply := server.HandleMessage(context.Background(), tier.L1, []byte(raw))
		if reply.Error == nil || reply.Error.Code != CodeTierMethodForbidden {
			t.Fatalf("%s: %#v", name, reply)
		}
	}
}

func TestTransportContractMatchesManifestAndDesign(t *testing.T) {
	var manifest struct {
		Contributes struct {
			Servers []struct {
				Command  string   `json:"command"`
				Args     []string `json:"args"`
				Requires []string `json:"requires"`
				Allow    []string `json:"allow"`
			} `json:"mcp_servers"`
		} `json:"contributes"`
	}
	data, err := os.ReadFile("../../persona-extension.json")
	if err != nil || json.Unmarshal(data, &manifest) != nil || len(manifest.Contributes.Servers) != 1 {
		t.Fatal("invalid manifest")
	}
	extension := manifest.Contributes.Servers[0]
	common := []string{"doc_outline", "doc_meta", "repo_tree", "repo_verify_gate", "repo_outline"}
	outer := slices.Concat(common, []string{"repo_exec_packet", "doc_exec_packet", "repo_bundle_close", "repo_review_packet", "assertion_register"})
	if extension.Command != "persona-asset-kernel" ||
		!slices.Equal(outer, extension.Allow) ||
		!slices.Equal(extension.Args, []string{"mcp-bridge", "--socket-env", "ASSET_KERNEL_L1_SOCKET"}) ||
		!slices.Equal(extension.Requires, []string{"mcp-bridge", "asset-kernel"}) {
		t.Fatal("extension surface drift")
	}
	sortedOuter := slices.Clone(outer)
	slices.Sort(sortedOuter)
	if !slices.Equal(sortedOuter, AllowedL1Tools()) {
		t.Fatalf("bridge allowlist drift: got %v want %v", AllowedL1Tools(), sortedOuter)
	}
	design, err := os.ReadFile("../../DESIGN.md")
	if err != nil {
		t.Fatal(err)
	}
	server := newTestServer()
	inner := slices.Concat(outer, []string{"doc_move", "doc_patch", "repo_draft_pr", "repo_slice", "review_receipt", "repo_classify"})
	for caller, want := range map[tier.Tier][]string{tier.L1: outer, tier.L2: inner} {
		specs := server.ToolSpecs(caller)
		if len(specs) != len(want) {
			t.Fatal(caller, len(specs))
		}
		for _, spec := range specs {
			name := spec["name"].(string)
			if name == "doc_patch" || name == "doc_exec_packet" {
				props := spec["inputSchema"].(map[string]any)["properties"].(map[string]any)
				if prop, ok := props["expected_revision"].(map[string]any); !ok || prop["type"] != "string" {
					t.Fatal("missing revision guard", name)
				}
			}
			if !slices.Contains(want, name) || !strings.Contains(string(design), "`"+name+"`") {
				t.Fatal(caller, name)
			}
		}
	}
}

func TestL1InitializeInstructionsZeroLeak(t *testing.T) {
	srv := newTestServer()
	resp := srv.HandleMessage(context.Background(), tier.L1, []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`))
	raw, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	res, ok := resp.Result.(map[string]any)
	if !ok || strings.TrimSpace(fmt.Sprint(res["instructions"])) == "" {
		t.Fatalf("expected non-empty L1 initialize instructions: %s", raw)
	}
	if srv.leaksToL1(raw) {
		t.Fatalf("L1 initialize response triggered leaksToL1: %s", raw)
	}
	l2Resp := srv.HandleMessage(context.Background(), tier.L2, []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
	if _, has := l2Resp.Result.(map[string]any)["instructions"]; has {
		t.Fatalf("L2 initialize should not inject L1 instructions: %+v", l2Resp.Result)
	}
}
