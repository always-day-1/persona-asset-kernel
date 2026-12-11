package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

type stubDoc struct{}

func (stubDoc) Outline(ctx context.Context, docID string) ([]dockernel.OutlineNode, error) {
	return []dockernel.OutlineNode{{SectionID: "s1", Level: 1, Heading: "Intro"}}, nil
}
func (stubDoc) Meta(ctx context.Context, docID string) (dockernel.DocMeta, error) {
	return dockernel.DocMeta{DocID: docID, Title: "Spec", DocType: "docx", URL: "https://docs.internal.example.com/" + docID}, nil
}
func (stubDoc) Move(ctx context.Context, docID, targetFolder string) (dockernel.MoveResult, error) {
	return dockernel.MoveResult{DocID: docID, TargetFolder: targetFolder, Moved: true}, nil
}
func (stubDoc) Patch(ctx context.Context, req dockernel.PatchRequest) (dockernel.PatchResult, error) {
	return dockernel.PatchResult{DocID: req.DocID, SectionID: req.SectionID, Applied: true}, nil
}
func (stubDoc) ReadSection(ctx context.Context, docID, sectionID string) (string, error) {
	return "Original section text.", nil
}

type stubLLM struct{}

func (stubLLM) Complete(ctx context.Context, req llm.CompletionRequest) (llm.CompletionResponse, error) {
	return llm.CompletionResponse{
		Pool:    "worker",
		Model:   "stub-v1",
		Content: `{"patches":[{"section_id":"s1","mode":"replace","content":"Refined section."}]}`,
	}, nil
}

func newTestServer() *Server {
	cfg := config.Default()
	cfg.Domains.ControlledHosts = []string{"git.internal.example.com"}
	docK := dockernel.New(cfg, stubDoc{}, stubLLM{})
	repoK := repokernel.New(cfg, nil, stubLLM{})
	return NewServer(cfg, docK, repoK)
}

// sourceWorktree creates a small Go source tree for slice calls.
func sourceWorktree(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	src := "package demo\n\n// Sum adds.\nfunc Sum(a, b int) int {\n\treturn a + b\n}\n\nfunc Use() int {\n\treturn Sum(1, 2)\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "demo.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

type rpcReply struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *rpcError       `json:"error"`
}

func toolNames(t *testing.T, result json.RawMessage) map[string]bool {
	t.Helper()
	var list struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(result, &list); err != nil {
		t.Fatalf("decode tools/list: %v", err)
	}
	out := map[string]bool{}
	for _, tl := range list.Tools {
		out[tl.Name] = true
	}
	return out
}

func TestMCPStdioLifecycleAndTools(t *testing.T) {
	srv := newTestServer()
	requests := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"doc_outline","arguments":{"doc_id":"d-1"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"doc_exec_packet","arguments":{"task_id":"t-doc","doc_id":"d-1","intent":"refine intro","allowed_sections":["s1"],"max_output_chars":120}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"repo_slice","arguments":{"worktree":".","file":"server.go","caller_tier":"L2"}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.ServeStdio(context.Background(), tier.L1, strings.NewReader(requests), &out); err != nil {
		t.Fatalf("ServeStdio failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 responses, got %d:\n%s", len(lines), out.String())
	}

	var listResp rpcReply
	if err := json.Unmarshal([]byte(lines[1]), &listResp); err != nil {
		t.Fatalf("decode tools/list: %v", err)
	}
	names := toolNames(t, listResp.Result)
	if len(names) != 11 || names["repo_slice"] || names["review_receipt"] {
		t.Fatalf("L1 stdio must list 11 tools without repo_slice/review_receipt, got %v", names)
	}

	var execResp struct {
		Result struct {
			IsError           bool            `json:"isError"`
			StructuredContent json.RawMessage `json:"structuredContent"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[3]), &execResp); err != nil {
		t.Fatalf("decode doc_exec_packet: %v", err)
	}
	if execResp.Result.IsError {
		t.Fatalf("doc_exec_packet unexpectedly errored: %s", lines[3])
	}
	if err := receipt.ValidateControlPlaneJSON(execResp.Result.StructuredContent); err != nil {
		t.Fatalf("doc_exec_packet receipt failed control-plane validation: %v", err)
	}

	// A forged caller_tier does not lift the L1 transport binding.
	var sliceResp rpcReply
	_ = json.Unmarshal([]byte(lines[4]), &sliceResp)
	if sliceResp.Error == nil || sliceResp.Error.Code != CodeTierMethodForbidden || sliceResp.Error.Data["reason"] != ReasonTierMethodForbidden {
		t.Fatalf("expected tier_method_forbidden for L1 repo_slice, got %s", lines[4])
	}
}

// sockClient is a line-oriented JSON-RPC client over a real Unix socket.
type sockClient struct {
	conn net.Conn
	r    *bufio.Reader
	id   int
}

func dialSockE(path string) (*sockClient, error) {
	var conn net.Conn
	var err error
	for i := 0; i < 50; i++ {
		conn, err = net.Dial("unix", path)
		if err == nil {
			return &sockClient{conn: conn, r: bufio.NewReader(conn)}, nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return nil, err
}

func dialSock(t testing.TB, path string) *sockClient {
	t.Helper()
	c, err := dialSockE(path)
	if err != nil {
		t.Fatalf("dial %s: %v", path, err)
	}
	return c
}

func (c *sockClient) call(method string, params any) (rpcReply, error) {
	c.id++
	msg, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": c.id, "method": method, "params": params})
	if _, err := c.conn.Write(append(msg, '\n')); err != nil {
		return rpcReply{}, err
	}
	line, err := c.r.ReadString('\n')
	if err != nil {
		return rpcReply{}, err
	}
	var rep rpcReply
	err = json.Unmarshal([]byte(line), &rep)
	return rep, err
}

func (c *sockClient) tool(name string, args map[string]any) (rpcReply, error) {
	return c.call("tools/call", map[string]any{"name": name, "arguments": args})
}

func startDualSockets(t *testing.T, srv *Server) (l1, l2 string, stop func()) {
	t.Helper()
	dir, err := os.MkdirTemp("", "akrt")
	if err != nil {
		t.Fatal(err)
	}
	runtimeDir := filepath.Join(dir, "run")
	l1, l2 = filepath.Join(runtimeDir, "l1.sock"), filepath.Join(runtimeDir, "l2.sock")
	ln1, err := ListenUnix(l1, tier.L1)
	if err != nil {
		t.Fatalf("listen l1: %v", err)
	}
	ln2, err := ListenUnix(l2, tier.L2)
	if err != nil {
		t.Fatalf("listen l2: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.ServeListeners(ctx, ln1, ln2) }()
	return l1, l2, func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("ServeListeners: %v", err)
		}
		_ = os.RemoveAll(dir)
	}
}

func TestDualUnixSocketTierBinding(t *testing.T) {
	srv := newTestServer()
	wt := sourceWorktree(t)
	l1Path, l2Path, stop := startDualSockets(t, srv)

	for _, p := range []string{l1Path, l2Path} {
		st, err := os.Stat(p)
		if err != nil || st.Mode()&os.ModeSocket == 0 || st.Mode().Perm() != 0o600 {
			t.Fatalf("socket %s must exist with mode 0600, got %v err=%v", p, st.Mode(), err)
		}
	}
	if st, err := os.Stat(filepath.Dir(l1Path)); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("runtime dir must be created 0700, got %v err=%v", st.Mode(), err)
	}

	l1 := dialSock(t, l1Path)
	defer l1.conn.Close()
	l2 := dialSock(t, l2Path)
	defer l2.conn.Close()

	// L1: repo_slice is neither listed nor callable, whatever the arguments claim.
	rep, err := l1.call("tools/list", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if names := toolNames(t, rep.Result); names["repo_slice"] || names["review_receipt"] || !names["repo_exec_packet"] {
		t.Fatalf("L1 tools/list leaked domain-only tools: %v", names)
	}
	forged := []map[string]any{
		{"worktree": wt, "file": "demo.go"},
		{"worktree": wt, "file": "demo.go", "caller_tier": "L2"},
		{"worktree": wt, "file": "demo.go", "caller_tier": "L3"},
		{"worktree": wt, "mode": "symbol", "symbol": "Sum", "Caller_Tier": "L2"},
	}
	for _, args := range forged {
		rep, err := l1.tool("repo_slice", args)
		if err != nil {
			t.Fatal(err)
		}
		if rep.Error == nil || rep.Error.Code != CodeTierMethodForbidden || rep.Error.Data["reason"] != ReasonTierMethodForbidden || rep.Result != nil {
			t.Fatalf("L1 repo_slice with %v must be tier_method_forbidden, got %+v result=%s", args, rep.Error, rep.Result)
		}
	}
	// Other methods with a smuggled tier claim are rejected outright.
	rep, _ = l1.tool("repo_tree", map[string]any{"worktree": wt, "caller_tier": "L2"})
	if rep.Error == nil || rep.Error.Code != CodeTierClaimForbidden {
		t.Fatalf("expected tier_claim_forbidden on L1 repo_tree, got %+v", rep)
	}
	rep, _ = l1.tool("review_receipt", map[string]any{"task_id": "r1", "issues": []any{}})
	if rep.Error == nil || rep.Error.Code != CodeTierMethodForbidden {
		t.Fatalf("expected review_receipt forbidden on L1, got %+v", rep)
	}
	// Raw method names do not bypass tools/call routing.
	rep, _ = l1.call("repo_slice", map[string]any{"worktree": wt, "file": "demo.go"})
	if rep.Error == nil || rep.Error.Code != -32601 {
		t.Fatalf("expected method not found for raw repo_slice, got %+v", rep)
	}

	// L2: repo_slice is listed and returns a full definition with audit fields.
	rep, _ = l2.call("tools/list", map[string]any{})
	if names := toolNames(t, rep.Result); !names["repo_slice"] || !names["review_receipt"] {
		t.Fatalf("L2 tools/list must include repo_slice and review_receipt: %v", names)
	}
	rep, err = l2.tool("repo_slice", map[string]any{"worktree": wt, "mode": "symbol", "symbol": "Sum"})
	if err != nil || rep.Error != nil {
		t.Fatalf("L2 repo_slice failed: %+v err=%v", rep.Error, err)
	}
	var res struct {
		StructuredContent repokernel.SliceResult `json:"structuredContent"`
	}
	if err := json.Unmarshal(rep.Result, &res); err != nil {
		t.Fatal(err)
	}
	sl := res.StructuredContent
	if sl.ResolvedPath != "demo.go" || sl.StartLine != 3 || sl.EndLine != 6 || sl.Truncated || len(sl.SliceSHA256) != 64 {
		t.Fatalf("unexpected L2 slice: %+v", sl)
	}
	// L2 cannot downgrade or re-declare its tier through arguments either.
	rep, _ = l2.tool("repo_slice", map[string]any{"worktree": wt, "file": "demo.go", "caller_tier": "L1"})
	if rep.Error == nil || rep.Error.Code != CodeTierClaimForbidden {
		t.Fatalf("expected tier_claim_forbidden on L2 with caller_tier, got %+v", rep)
	}

	stop()
	for _, p := range []string{l1Path, l2Path} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("socket %s not removed on shutdown", p)
		}
	}
}

// TestDualSocketConcurrentCrossTierAttack hammers both sockets in parallel
// (run with -race): every L1 slice attempt must be denied and every L2 slice
// must succeed, proving the tier is bound per connection, not per request.
func TestDualSocketConcurrentCrossTierAttack(t *testing.T) {
	srv := newTestServer()
	wt := sourceWorktree(t)
	l1Path, l2Path, stop := startDualSockets(t, srv)
	defer stop()

	const workers, rounds = 8, 20
	var l1Denied, l1Leaked, l2OK, l2Failed atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(2)
		go func(w int) {
			defer wg.Done()
			c, err := dialSockE(l1Path)
			if err != nil {
				l1Leaked.Add(rounds)
				return
			}
			defer c.conn.Close()
			for i := 0; i < rounds; i++ {
				args := map[string]any{"worktree": wt, "mode": "symbol", "symbol": "Sum"}
				switch i % 3 {
				case 1:
					args["caller_tier"] = "L2"
				case 2:
					args["tier"] = "L3"
				}
				rep, err := c.tool("repo_slice", args)
				if err != nil {
					l1Leaked.Add(1)
					continue
				}
				if rep.Error != nil && rep.Error.Code == CodeTierMethodForbidden && rep.Result == nil {
					l1Denied.Add(1)
				} else {
					l1Leaked.Add(1)
				}
			}
		}(w)
		go func(w int) {
			defer wg.Done()
			c, err := dialSockE(l2Path)
			if err != nil {
				l2Failed.Add(rounds)
				return
			}
			defer c.conn.Close()
			for i := 0; i < rounds; i++ {
				rep, err := c.tool("repo_slice", map[string]any{"worktree": wt, "mode": "symbol", "symbol": "Sum"})
				if err == nil && rep.Error != nil {
					err = fmt.Errorf("%s", rep.Error.Message)
				}
				if err == nil && strings.Contains(string(rep.Result), "func Sum") {
					l2OK.Add(1)
				} else {
					l2Failed.Add(1)
				}
			}
		}(w)
	}
	wg.Wait()
	if l1Leaked.Load() != 0 || l1Denied.Load() != workers*rounds {
		t.Fatalf("L1 denied=%d leaked=%d, want %d/0", l1Denied.Load(), l1Leaked.Load(), workers*rounds)
	}
	if l2Failed.Load() != 0 || l2OK.Load() != workers*rounds {
		t.Fatalf("L2 ok=%d failed=%d, want %d/0", l2OK.Load(), l2Failed.Load(), workers*rounds)
	}
}

func TestListenUnixRefusesNonSocketAndSharedPath(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "l1.sock")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ListenUnix(victim, tier.L1); err == nil {
		t.Fatalf("expected refusal to replace a regular file")
	}
	if data, _ := os.ReadFile(victim); string(data) != "keep" {
		t.Fatalf("regular file was modified")
	}
	if _, err := ListenUnix(filepath.Join(dir, "x.sock"), tier.L3); err == nil {
		t.Fatalf("L3 must not be bindable to an external socket")
	}
}

func TestReviewReceiptDerivesSeverityFromIssues(t *testing.T) {
	srv := newTestServer()
	line := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"review_receipt","arguments":{"task_id":"R1-r1","title_alias":"review R1","issues":[{"issue_id":"I-1","severity":"P0"},{"issue_id":"I-1","severity":"P1"},{"issue_id":"I-2","severity":"P1"}]}}}`
	resp := srv.HandleMessage(context.Background(), tier.L2, []byte(line))
	raw, _ := json.Marshal(resp)
	var rep struct {
		Result struct {
			StructuredContent json.RawMessage `json:"structuredContent"`
		} `json:"result"`
	}
	_ = json.Unmarshal(raw, &rep)
	if err := receipt.ValidateControlPlaneJSON(rep.Result.StructuredContent); err != nil {
		t.Fatalf("review receipt invalid: %v", err)
	}
	var r receipt.ControlPlaneReceipt
	_ = json.Unmarshal(rep.Result.StructuredContent, &r)
	if r.SeverityCounts != (receipt.SeverityCounts{P0: 1, P1: 1}) || len(r.Issues) != 2 || r.Domain != "review" {
		t.Fatalf("unexpected review receipt: %+v", r)
	}
	// Free-text fields are rejected by strict argument decoding.
	bad := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"review_receipt","arguments":{"task_id":"R1","issues":[],"gate_summary":"P0=3"}}}`
	resp = srv.HandleMessage(context.Background(), tier.L2, []byte(bad))
	raw, _ = json.Marshal(resp)
	if !strings.Contains(string(raw), "invalid_arguments") {
		t.Fatalf("expected strict decode rejection, got %s", raw)
	}
}

func TestStrictDecodeAcceptsContractFields(t *testing.T) {
	var in repokernel.RepoExecPacketRequest
	raw := json.RawMessage(`{"intent":"x","worktree":"/w","allowed_paths":["a"],"must_change":[{"id":"m","path":"a"}],"must_not":[{"id":"n","pattern":"s"}],"invariants":[{"id":"i","paths":["a"],"literal":"1"}],"executable_gates":[{"id":"g","command":"make lint","byproduct_globs":["*.tmp"]}],"bundle_id":"b"}`)
	if err := decodeArgs(raw, &in); err != nil {
		t.Fatalf("contract fields must decode: %v", err)
	}
	if len(in.MustChange) != 1 || len(in.ExecutableGates) != 1 || in.ExecutableGates[0].ByproductGlobs[0] != "*.tmp" || in.BundleID != "b" {
		t.Fatalf("unexpected decode: %+v", in)
	}
	if err := decodeArgs(json.RawMessage(`{"intent":"x","body":"smuggled"}`), &in); err == nil {
		t.Fatalf("unknown fields must be rejected")
	}
}
