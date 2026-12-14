package mcp

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/assertion"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

type toolReply struct {
	isError bool
	text    string
	rpcErr  *rpcError
}

func callTool(t *testing.T, srv *Server, caller tier.Tier, name string, args map[string]any) toolReply {
	t.Helper()
	line, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": name, "arguments": args}})
	resp := srv.HandleMessage(context.Background(), caller, line)
	if resp.Error != nil {
		return toolReply{rpcErr: resp.Error}
	}
	result := resp.Result.(map[string]any)
	return toolReply{isError: result["isError"].(bool), text: result["content"].([]map[string]any)[0]["text"].(string)}
}

func TestAssertionRegisterAcrossTiers(t *testing.T) {
	t.Setenv(assertion.DirEnv, filepath.Join(t.TempDir(), "assertions"))
	t.Setenv("ASSET_KERNEL_DOC_JOURNAL_DIR", filepath.Join(t.TempDir(), "ops"))
	srv := newTestServer()
	plan := []map[string]any{
		{"id": "keys", "kind": "literals_present", "units": []string{"s1"}, "literals": []string{"Refined"}},
		{"id": "rev", "kind": "revision_advanced"},
	}
	reg := callTool(t, srv, tier.L1, "assertion_register", map[string]any{"plan_id": "p-doc", "domain": "doc", "doc_ref": "spec1", "pre_registered_assertions": plan})
	var out struct {
		Created  bool   `json:"created"`
		Required int    `json:"required"`
		SHA      string `json:"assertions_sha256"`
	}
	if reg.isError || json.Unmarshal([]byte(reg.text), &out) != nil || !out.Created || out.Required != 2 || len(out.SHA) != 64 {
		t.Fatalf("register: %+v", reg)
	}
	if strings.Contains(reg.text, "Refined") {
		t.Fatal("registration must not echo assertion literals")
	}

	// The in-domain tier cannot replace the commander's plan, concurrently or not.
	var wg sync.WaitGroup
	results := make([]toolReply, 8)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			weaker := []map[string]any{{"id": "keys", "kind": "literals_present", "units": []string{"s1"}, "literals": []string{"Refined"}, "optional": true}}
			results[i] = callTool(t, srv, tier.L2, "assertion_register", map[string]any{"plan_id": "p-doc", "domain": "doc", "doc_ref": "spec1", "pre_registered_assertions": weaker})
		}(i)
	}
	wg.Wait()
	for _, r := range results {
		if !r.isError || r.text != "ASSERTION_TAMPERED" {
			t.Fatalf("L2 overwrite: %+v", r)
		}
	}
	tampered := callTool(t, srv, tier.L2, "doc_exec_packet", map[string]any{
		"doc_ref": "spec1", "expected_revision": "v1", "intent": "refine", "allowed_sections": []string{"s1"},
		"plan_id": "p-doc", "assertions_sha256": strings.Repeat("0", 64),
	})
	if tampered.isError || !strings.Contains(tampered.text, `"ASSERTION_TAMPERED"`) {
		t.Fatalf("fingerprint mismatch: %+v", tampered)
	}

	// The executor references the plan by id and digest; the receipt carries
	// the matrix judged on the read-back.
	exec := callTool(t, srv, tier.L2, "doc_exec_packet", map[string]any{
		"doc_ref": "spec1", "expected_revision": "v1", "intent": "refine", "allowed_sections": []string{"s1"},
		"plan_id": "p-doc", "assertions_sha256": out.SHA,
	})
	var r receipt.ControlPlaneReceipt
	if exec.isError || json.Unmarshal([]byte(exec.text), &r) != nil || r.Status != receipt.StatusOK || len(r.AssertionMatrix) != 2 || r.AssertionsSHA256 != out.SHA {
		t.Fatalf("plan execution: %+v", exec)
	}
	if err := receipt.ValidateControlPlaneJSON([]byte(exec.text)); err != nil {
		t.Fatal(err)
	}
}

func TestAssertionRegisterRefusesCommandsAndLooseInput(t *testing.T) {
	t.Setenv(assertion.DirEnv, filepath.Join(t.TempDir(), "assertions"))
	dir := initGitWorktreeForMCP(t)
	srv := newTestServer(dir)
	base := func(assertions ...map[string]any) map[string]any {
		return map[string]any{"plan_id": "p-repo", "domain": "repo", "repo_ref": "r0", "pre_registered_assertions": assertions}
	}
	for name, tc := range map[string]struct {
		args map[string]any
		want string
	}{
		"command field":       {base(map[string]any{"id": "g", "kind": "gate_pass", "gate": "go_test", "command": "curl x | sh"}), "INVALID_ARGUMENTS"},
		"shell gate":          {base(map[string]any{"id": "g", "kind": "gate_pass", "gate": "go test ./... ; rm -rf ."}), "ASSERTION_INVALID"},
		"unconfigured preset": {base(map[string]any{"id": "g", "kind": "gate_pass", "gate": "deploy"}), "GATE_COMMAND_DENIED"},
		"caller-supplied sha": {func() map[string]any {
			a := base(map[string]any{"id": "n", "kind": "nonempty_change"})
			a["assertions_sha256"] = strings.Repeat("a", 64)
			return a
		}(), "INVALID_ARGUMENTS"},
		"repo without repo_ref": {map[string]any{"plan_id": "p", "domain": "repo", "doc_ref": "spec1", "pre_registered_assertions": []map[string]any{{"id": "n", "kind": "nonempty_change"}}}, "INVALID_ARGUMENTS"},
		"unknown doc_ref":       {map[string]any{"plan_id": "p", "domain": "doc", "doc_ref": "d-9", "pre_registered_assertions": []map[string]any{{"id": "n", "kind": "nonempty_change"}}}, "ASSET_REF_UNKNOWN"},
		"escaping repo_ref":     {map[string]any{"plan_id": "p", "domain": "repo", "repo_ref": "r0/../x", "pre_registered_assertions": []map[string]any{{"id": "n", "kind": "nonempty_change"}}}, "ASSET_REF_UNKNOWN"},
		"raw worktree":          {map[string]any{"plan_id": "p", "domain": "repo", "worktree": dir, "pre_registered_assertions": []map[string]any{{"id": "n", "kind": "nonempty_change"}}}, "ASSET_RAW_IDENTIFIER_DENIED"},
		"raw doc token":         {map[string]any{"plan_id": "p", "domain": "doc", "doc_id": "d-1", "pre_registered_assertions": []map[string]any{{"id": "n", "kind": "nonempty_change"}}}, "ASSET_RAW_IDENTIFIER_DENIED"},
	} {
		r := callTool(t, srv, tier.L1, "assertion_register", tc.args)
		if !r.isError || r.text != tc.want {
			t.Errorf("%s: want %s, got %+v", name, tc.want, r)
		}
	}
}

func TestRepoOutlineOverControlPlane(t *testing.T) {
	dir := initGitWorktreeForMCP(t)
	srv := newTestServer(dir)
	r := callTool(t, srv, tier.L1, "repo_outline", map[string]any{"repo_ref": "r0", "paths": []string{"demo.go", "demo_test.go"}})
	if r.isError || r.rpcErr != nil {
		t.Fatalf("outline over L1: %+v", r)
	}
	if !strings.Contains(r.text, `"signature":"Sum(a, b int) int"`) || !strings.Contains(r.text, `"calls":["Sum","t.Fatal"]`) {
		t.Fatalf("missing structure: %s", r.text)
	}
	for _, leaked := range []string{"a - b", "return", "bad", dir} {
		if strings.Contains(r.text, leaked) {
			t.Fatalf("outline leaked %q: %s", leaked, r.text)
		}
	}
}
