package mcp

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/assertion"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

func TestExecutableSchemaAndRepair(t *testing.T) {
	root := t.TempDir()
	server := newTestServer(root)
	server.cfg.Gates.Presets["check"] = "go test ./..."
	server.cfg.Domains.ReadOnlyRefs = []string{"spec1"}
	server.tools = server.buildTools()
	raw, _ := json.Marshal(server.ToolSpecs(tier.L1))
	for _, forbidden := range []string{root, "d-1", "git.internal.example.com", "go test ./..."} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatal("raw identifier or recipe in schema")
		}
	}
	for _, expected := range []string{"r0 writable", "spec1 read_only", "gate_presets: check", "literals_present(units,literals)"} {
		if !strings.Contains(string(raw), expected) {
			t.Fatal(expected)
		}
	}
	for _, domain := range []string{"repo", "doc"} {
		tool, _ := server.lookupTool(domain + "_exec_packet")
		items := tool.spec["inputSchema"].(schema)["properties"].(schema)["pre_registered_assertions"].(schema)["items"].(schema)
		kinds := assertion.RequiredFields(domain)
		if len(kinds) != len(items["oneOf"].([]schema)) {
			t.Fatal("kind drift")
		}
		for _, variant := range items["oneOf"].([]schema) {
			props := variant["properties"].(schema)
			kind := props["kind"].(schema)["enum"].([]string)[0]
			if !slices.Equal(variant["required"].([]string), kinds[kind]) || len(props) != len(kinds[kind])+1 || variant["additionalProperties"] != false {
				t.Fatal(kind)
			}
		}
	}
	ctx := withSession(context.Background())
	call := func(session context.Context, args string) *argumentProblem {
		resp := server.handleToolCall(session, tier.L1, json.RawMessage("1"), json.RawMessage(`{"name":"repo_exec_packet","arguments":`+args+`}`))
		result := resp.Result.(schema)
		if result["isError"] != true {
			t.Fatal("accepted invalid arguments")
		}
		return result["structuredContent"].(*argumentProblem)
	}
	args := `{"repo_ref":"r0","intent":"test","allowed_paths":["x"],"plan_id":"abc","pre_registered_assertions":[{"id":"a","kind":"literals_present","units":["x"]}]}`
	first, second := call(ctx, args), call(ctx, args)
	if first.Field != "pre_registered_assertions[0].literals" || second.Repeat != 2 || second.Hint == "" || call(withSession(context.Background()), args).Repeat != 0 {
		t.Fatal(first, second)
	}
	server.handleToolCall(ctx, tier.L1, json.RawMessage("2"), json.RawMessage(`{"name":"doc_meta","arguments":{"doc_ref":"spec1"}}`))
	if call(ctx, args).Repeat != 0 {
		t.Fatal("successful call did not reset hints")
	}
	bad := call(ctx, `{"repo_ref":"r0","intent":"edit","allowed_paths":["x"],"required_gates":["guess"]}`)
	if bad.Field != "required_gates[0]" || !slices.Equal(bad.Allowed, []string{"check"}) {
		t.Fatal(bad)
	}
	if result := callTool(t, server, tier.L1, "doc_exec_packet", schema{"doc_ref": "spec1", "allowed_sections": []string{"s1"}, "intent": "edit"}); !result.isError {
		t.Fatal("read-only write")
	}
}

func TestKindChoicesReachTextClients(t *testing.T) {
	server := newTestServer(t.TempDir())
	ctx := withSession(context.Background())
	for attempt := 0; attempt < 2; attempt++ {
		response := server.handleToolCall(ctx, tier.L1, json.RawMessage("1"), json.RawMessage(`{"name":"assertion_register","arguments":{"repo_ref":"r0","domain":"repo","plan_id":"p","pre_registered_assertions":[{"id":"a","kind":"invented"}]}}`))
		content := response.Result.(schema)["content"].([]schema)
		var codes []string
		for _, part := range content {
			code := part["text"].(string)
			if !errorCode.MatchString(code) {
				t.Fatal("unexpected raw message", code)
			}
			codes = append(codes, code)
		}
		if !slices.Contains(codes, "KIND_PATTERN_ABSENT_REQUIRES_UNITS_AND_PATTERN") || slices.Contains(codes, "KIND_REVISION_ADVANCED") || slices.Contains(codes, "REBUILD_FROM_TOOL_SCHEMA") != (attempt == 1) {
			t.Fatal(codes)
		}
	}
}

func TestExecutableGatesErrorCarriesValidExample(t *testing.T) {
	server := newTestServer(t.TempDir())
	server.cfg.Gates.Presets["check"] = "go test ./..."
	server.tools = server.buildTools()
	tool, _ := server.lookupTool("repo_exec_packet")
	gates := tool.spec["inputSchema"].(schema)["properties"].(schema)["executable_gates"].(schema)
	example := `[{"command":"check","id":"unit"}]`
	if gates["description"] != "Example: "+example {
		t.Fatal("schema example missing", gates["description"])
	}
	args := func(gate string) string {
		return `{"repo_ref":"r0","intent":"test","allowed_paths":["x"],"executable_gates":` + gate + `}`
	}
	resp := server.handleToolCall(withSession(context.Background()), tier.L1, json.RawMessage("1"), json.RawMessage(`{"name":"repo_exec_packet","arguments":`+args(`[{"name":"check"}]`)+`}`))
	result := resp.Result.(schema)
	problem := result["structuredContent"].(*argumentProblem)
	content, _ := json.Marshal(result["content"])
	// The worked example stays in the tool schema and in structuredContent,
	// which an L1 peer reads, while the error body stays a pure code list: a
	// text item that is not a single code is what the boundary rule refuses.
	if result["isError"] != true || problem.Field != "executable_gates[0].name" || problem.Example != example {
		t.Fatal(problem, string(content))
	}
	if strings.Contains(string(content), example) || !strings.Contains(string(content), "SEE_TOOL_SCHEMA_EXAMPLE") {
		t.Fatal("error body carries raw example text", string(content))
	}
	for _, item := range result["content"].([]schema) {
		if text, _ := item["text"].(string); !errorCode.MatchString(text) {
			t.Fatal("error body carries non-code text", text)
		}
	}
	if problem := server.checkArguments(tool, json.RawMessage(args(problem.Example))); problem != nil {
		t.Fatal("example rejected", problem)
	}
	if other := server.checkArguments(tool, json.RawMessage(args(`[]`))); other != nil && other.Example != "" {
		t.Fatal("example attached to an unrelated problem")
	}
}

func TestRepoReviewPacketRefSchemaAndUnregisteredRefHint(t *testing.T) {
	server := newTestServer(t.TempDir())
	tool, ok := server.lookupTool("repo_review_packet")
	if !ok {
		t.Fatal("missing repo_review_packet")
	}
	desc, _ := tool.spec["description"].(string)
	if !strings.Contains(desc, "registered handles") {
		t.Fatalf("repo_review_packet description missing registered-handle guidance: %q", desc)
	}
	repoRefProp := tool.spec["inputSchema"].(schema)["properties"].(schema)["repo_ref"].(schema)
	pattern, _ := repoRefProp["pattern"].(string)
	if pattern != `^(?:r0)(?:/[^/].*)?$` {
		t.Fatalf("unexpected repo_ref pattern: %q", pattern)
	}
	resp := server.handleToolCall(withSession(context.Background()), tier.L1, json.RawMessage("1"),
		json.RawMessage(`{"name":"repo_review_packet","arguments":{"repo_ref":"guessed_pkg","intent":"check","paths":["a.go"]}}`))
	result := resp.Result.(schema)
	if result["isError"] != true {
		t.Fatal("accepted unregistered repo_ref")
	}
	problem := result["structuredContent"].(*argumentProblem)
	if problem.Code != "ASSET_REF_UNKNOWN" || problem.Reason != "UNREGISTERED_REF" || !slices.Equal(problem.Allowed, []string{"r0"}) || problem.Hint == "" {
		t.Fatalf("unexpected problem: %+v", problem)
	}
	for _, item := range result["content"].([]schema) {
		if text, _ := item["text"].(string); !errorCode.MatchString(text) {
			t.Fatalf("non-code text in L1 error content: %q", text)
		}
	}
}
