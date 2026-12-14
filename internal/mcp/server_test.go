package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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

// stubDoc is an in-memory provider whose patches really persist, so the
// doc kernel's read-back sees committed bytes.
type stubDoc struct {
	mu       sync.Mutex
	sections map[string]string
	revision string
}

func newStubDoc() *stubDoc {
	return &stubDoc{sections: map[string]string{"s1": "Original section text."}, revision: "v1"}
}

func (*stubDoc) Outline(ctx context.Context, docID string) ([]dockernel.OutlineNode, error) {
	return []dockernel.OutlineNode{{SectionID: "s1", Level: 1, Heading: "Intro"}}, nil
}
func (d *stubDoc) Meta(ctx context.Context, docID string) (dockernel.DocMeta, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return dockernel.DocMeta{DocID: docID, Title: "Spec", DocType: "docx", Revision: d.revision, ConditionalWrite: true, URL: "https://docs.internal.example.com/" + docID}, nil
}
func (*stubDoc) Move(ctx context.Context, docID, targetFolder string) (dockernel.MoveResult, error) {
	return dockernel.MoveResult{DocID: docID, TargetFolder: targetFolder, Moved: true}, nil
}
func (d *stubDoc) Patch(ctx context.Context, req dockernel.PatchRequest) (dockernel.PatchResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if req.ExpectedRevision != d.revision || req.OperationID == "" {
		return dockernel.PatchResult{}, fmt.Errorf("missing write precondition")
	}
	d.revision = "v2"
	if req.Mode == "append" {
		d.sections[req.SectionID] += "\n" + req.Content
	} else {
		d.sections[req.SectionID] = req.Content
	}
	return dockernel.PatchResult{DocID: req.DocID, SectionID: req.SectionID, Applied: true, Revision: d.revision}, nil
}
func (d *stubDoc) ReadSection(ctx context.Context, docID, sectionID string) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.sections[sectionID], nil
}

type stubLLM struct{}

func (stubLLM) Complete(ctx context.Context, req llm.CompletionRequest) (llm.CompletionResponse, error) {
	return llm.CompletionResponse{
		Pool:    "worker",
		Model:   "stub-v1",
		Content: `{"patches":[{"section_id":"s1","mode":"replace","content":"Refined section."}]}`,
	}, nil
}

func newTestServer(roots ...string) *Server {
	cfg := config.Default()
	cfg.Domains.ControlledPaths = roots
	cfg.Domains.ControlledDocs = []string{"d-1"}
	cfg.Domains.ControlledHosts = []string{"git.internal.example.com"}
	cfg.Domains.DocRefs = map[string]string{"spec1": "d-1"}
	cfg.Domains.RepoRefs = map[string]string{}
	for index, root := range roots {
		cfg.Domains.RepoRefs[fmt.Sprintf("r%d", index)] = root
	}
	docK := dockernel.New(cfg, newStubDoc(), stubLLM{})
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
	t.Setenv(dockernel.DocJournalDirEnv, filepath.Join(t.TempDir(), "operations"))
	srv := newTestServer()
	requests := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"doc_outline","arguments":{"doc_ref":"spec1"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"doc_exec_packet","arguments":{"task_id":"t-doc","doc_ref":"spec1","intent":"refine intro","allowed_sections":["s1"],"max_output_chars":120}}}`,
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
	if len(names) != 10 || names["repo_slice"] || names["review_receipt"] || names["doc_move"] || names["doc_patch"] || names["repo_draft_pr"] || names["repo_classify"] || !names["repo_review_packet"] {
		t.Fatalf("unexpected L1 tools: %v", names)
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
	wt := sourceWorktree(t)
	srv := newTestServer(wt)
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
	wt := sourceWorktree(t)
	srv := newTestServer(wt)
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
	if _, err := ListenUnix(filepath.Join(dir, "x.sock"), tier.Tier("L3")); err == nil {
		t.Fatalf("only L1 and L2 exist; L3 must not bind")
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
	if r.Status != receipt.StatusGateFailed || r.GateSummary != receipt.CodeIssueConflict || r.SeverityCounts != (receipt.SeverityCounts{P1: 1}) || len(r.Issues) != 1 || r.Domain != "review" {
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

// review_receipt binding is strict: a requested binding that cannot reach a
// successful trace line fails the call instead of being silently ignored.
func TestReviewReceiptBindingFailureIsAnError(t *testing.T) {
	srv := newTestServer()
	art := strings.Repeat("ab", 32)
	call := func() string {
		line := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"review_receipt","arguments":{"task_id":"R2-r1","issues":[],"artifact_sha256":"` + art + `","trace_tags":["R2-r1/synth"]}}}`
		raw, _ := json.Marshal(srv.HandleMessage(context.Background(), tier.L2, []byte(line)))
		return string(raw)
	}
	t.Setenv("ASSET_KERNEL_LLM_TRACE_FILE", "")
	if out := call(); !strings.Contains(out, "trace_bind_failed") || !strings.Contains(out, "TRACE_DISABLED") || strings.Contains(out, "structuredContent") {
		t.Fatalf("disabled trace must fail the binding call, got %s", out)
	}
	tracePath := filepath.Join(t.TempDir(), "trace.jsonl")
	if err := os.WriteFile(tracePath, []byte(`{"trace_tag":"R2-r1/synth","attempt_status":"error","error":"status 502","artifact_sha256":""}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ASSET_KERNEL_LLM_TRACE_FILE", tracePath)
	if out := call(); !strings.Contains(out, "TRACE_BIND_NO_MATCH") {
		t.Fatalf("no successful trace line must fail the binding call, got %s", out)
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

func initGitWorktreeForMCP(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init")
	run("symbolic-ref", "HEAD", "refs/heads/main")
	run("config", "user.name", "test-user")
	run("config", "user.email", "test@example.com")
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/mcpdemo\n\ngo 1.23\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "demo.go"), []byte("package demo\n\nfunc Sum(a, b int) int {\n\treturn a - b\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "demo_test.go"), []byte("package demo\n\nimport \"testing\"\n\nfunc TestSum(t *testing.T) {\n\tif Sum(2, 3) != 5 { t.Fatal(\"bad\") }\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", ".")
	run("commit", "-m", "init")
	return dir
}

func TestMCPTraceAuditEndToEndAcrossDualSockets(t *testing.T) {
	for _, required := range []bool{false, true} {
		t.Run(fmt.Sprintf("required=%t", required), func(t *testing.T) { testSocketAudit(t, required) })
	}
}

func testSocketAudit(t *testing.T, required bool) {
	if required {
		t.Setenv(llm.WitnessDirEnv, filepath.Join(t.TempDir(), "witness"))
	}
	wt := initGitWorktreeForMCP(t)
	var mu sync.Mutex
	reply := ""
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		c := reply
		mu.Unlock()
		w.Header().Set("x-request-id", "gw-mcp-e2e")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "msg_mcp_e2e",
			"choices": []map[string]any{
				{"finish_reason": "stop", "message": map[string]any{"content": c}},
			},
			"usage": map[string]any{"prompt_tokens": 15, "completion_tokens": 5, "total_tokens": 20},
		})
	}))
	defer llmSrv.Close()

	tracePath := filepath.Join(t.TempDir(), "mcp_trace.jsonl")
	t.Setenv("ASSET_KERNEL_LLM_TRACE_FILE", tracePath)

	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{wt}
	cfg.Domains.ControlledDocs = []string{"d-1"}
	cfg.Domains.RepoRefs = map[string]string{"wt": wt}
	cfg.Domains.DocRefs = map[string]string{"spec1": "d-1"}
	t.Setenv(dockernel.DocJournalDirEnv, filepath.Join(t.TempDir(), "operations"))
	cfg.Gates.Presets["go_test"] = "go test ./..."
	cfg.InnerLLM = config.InnerLLMConfig{
		RequireAudit: required,
		DefaultPool:  "worker",
		Pools: map[string]config.LLMPoolConfig{
			"worker": {Kind: "openai_compatible", Endpoint: llmSrv.URL, Model: "m-mcp", MaxTokens: 256, TimeoutSeconds: 10},
		},
	}
	router := llm.NewRouter(cfg.InnerLLM)
	srv := NewServer(cfg, dockernel.New(cfg, newStubDoc(), router), repokernel.New(cfg, nil, router))

	l1Path, l2Path, stop := startDualSockets(t, srv)
	defer stop()
	l1 := dialSock(t, l1Path)
	defer l1.conn.Close()
	l2 := dialSock(t, l2Path)
	defer l2.conn.Close()

	// 1. L1 doc_exec_packet -> slice_audit="not_applicable" + artifact_sha256 bound.
	mu.Lock()
	reply = `{"patches":[{"section_id":"s1","mode":"replace","content":"Refined via MCP."}]}`
	mu.Unlock()
	rep, err := l1.tool("doc_exec_packet", map[string]any{
		"task_id":           "mcp-doc-1",
		"expected_revision": "v1",
		"doc_ref":           "spec1",
		"intent":            "refine",
		"allowed_sections":  []string{"s1"},
		"max_output_chars":  200,
	})
	if err != nil || rep.Error != nil {
		t.Fatalf("doc_exec_packet failed: %+v err=%v", rep.Error, err)
	}
	checkCommittedPacket(t, rep.Result)

	// 2. L1 repo_exec_packet -> slice_audit="attached" + slice_manifest_sha256 + artifact_sha256 bound.
	mu.Lock()
	reply = `{"edits":[{"path":"demo.go","replacements":[{"old":"return a - b","new":"return a + b"}]}]}`
	mu.Unlock()
	rep, err = l1.tool("repo_exec_packet", map[string]any{
		"task_id":        "mcp-repo-1",
		"intent":         "fix Sum",
		"repo_ref":       "wt",
		"allowed_paths":  []string{"demo.go"},
		"required_gates": []string{"go_test"},
	})
	if err != nil || rep.Error != nil {
		t.Fatalf("repo_exec_packet failed: %+v err=%v", rep.Error, err)
	}
	checkCommittedPacket(t, rep.Result)

	// 2b. L1 repo_review_packet: grades, relative locations and the blocking
	// verdict cross; finding text, source and unverifiable findings do not.
	for _, tc := range []struct {
		reply, status string
		counts        receipt.SeverityCounts
		issues        int
	}{
		{`{"issues":[{"issue_id":"overflow","severity":"P2","path":"demo.go","line":4,"rule_code":"INT_OVERFLOW"},{"issue_id":"ghost","severity":"P3","path":"other.go","line":1,"rule_code":"X_RULE"}]}`,
			receipt.StatusOK, receipt.SeverityCounts{P2: 1}, 1},
		{`{"issues":[{"issue_id":"overflow","severity":"P2","path":"demo.go","line":4,"rule_code":"INT_OVERFLOW"},{"issue_id":"ghost","severity":"P0","path":"other.go","line":1,"rule_code":"X_RULE"}]}`,
			receipt.StatusError, receipt.SeverityCounts{}, 0},
		{`{"issues":[{"issue_id":"sum-sign","severity":"P0","path":"demo.go","line":5,"rule_code":"WRONG_OPERATOR"}]}`,
			receipt.StatusGateFailed, receipt.SeverityCounts{P0: 1}, 1},
		{`{"issues":[{"issue_id":"x","severity":"P1","path":"demo.go","line":5,"rule_code":"R_X","message":"return a + b is wrong"}]}`,
			receipt.StatusError, receipt.SeverityCounts{}, 0},
	} {
		mu.Lock()
		reply = tc.reply
		mu.Unlock()
		rep, err = l1.tool("repo_review_packet", map[string]any{"task_id": "mcp-review", "repo_ref": "wt", "intent": "review Sum", "paths": []string{"demo.go"}})
		var out struct {
			Receipt receipt.ControlPlaneReceipt `json:"structuredContent"`
		}
		if err != nil || rep.Error != nil || json.Unmarshal(rep.Result, &out) != nil {
			t.Fatalf("repo_review_packet: %+v %v", rep, err)
		}
		r := out.Receipt
		if r.Domain != "review" || r.Status != tc.status || r.SeverityCounts != tc.counts || len(r.Issues) != tc.issues ||
			strings.Contains(string(rep.Result), "return a") || strings.Contains(string(rep.Result), wt) {
			t.Fatalf("review receipt: %s", rep.Result)
		}
		if tc.status == receipt.StatusOK && (r.Audit == nil || r.Audit.ArtifactBinding != receipt.BindingBound || r.Issues[0].Path != "demo.go" || r.Issues[0].Line != 4) {
			t.Fatalf("review receipt not bound or located: %s", rep.Result)
		}
		if tc.status == receipt.StatusGateFailed && !slices.Contains(r.ErrorCodes, "REVIEW_BLOCKING") {
			t.Fatalf("blocking verdict missing: %s", rep.Result)
		}
	}

	// 3. L2 repo_slice audit feeds a review call; review_receipt binds artifact_sha256.
	if r := srv.HandleMessage(context.Background(), tier.L2, []byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"repo_slice","arguments":{"worktree":%q,"mode":"symbol","symbol":"Sum"}}}`, wt))); r == nil || r.Error != nil {
		t.Fatalf("L2 repo_slice HandleMessage failed: %+v", r)
	}
	res, err := srv.repo.Slice(context.Background(), tier.L2, repokernel.SliceRequest{Worktree: wt, Mode: "symbol", Symbol: "Sum"})
	if err != nil {
		t.Fatal(err)
	}
	entries, truncated := res.AuditEntries()
	sessAudit := llm.BuildSliceAudit(entries, truncated)
	if llm.WitnessEnabled() {
		sessAudit.Witness = &llm.InputWitness{}
		res.AppendWitness(sessAudit.Witness)
	}
	sessAudit = llm.NormalizeTraceAudit(sessAudit)
	if sessAudit.SliceAudit != llm.SliceAuditAttached || sessAudit.SliceCount != 1 || sessAudit.AnyTruncated || !llm.ValidSHA256Hex(sessAudit.SliceManifestSHA256) {
		t.Fatalf("unexpected slice audit: %+v", sessAudit)
	}
	mu.Lock()
	reply = "review markdown body"
	mu.Unlock()
	if _, err := router.Complete(llm.WithTraceAudit(context.Background(), sessAudit), llm.CompletionRequest{
		SystemPrompt: "review",
		UserPrompt:   "check",
		TraceTag:     "mcp-rev-1/synth",
	}); err != nil {
		t.Fatalf("review Complete failed: %v", err)
	}
	reviewArtSHA := llm.SHA256Hex([]byte("review markdown body"))
	rep, err = l2.tool("review_receipt", map[string]any{
		"task_id":         "mcp-rev-1",
		"issues":          []map[string]string{{"issue_id": "I-1", "severity": "P1"}},
		"artifact_sha256": reviewArtSHA,
		"trace_tags":      []string{"mcp-rev-1/synth"},
	})
	if err != nil || rep.Error != nil {
		t.Fatalf("review_receipt failed: %+v err=%v", rep.Error, err)
	}
	var rr struct {
		IsError           bool            `json:"isError"`
		StructuredContent json.RawMessage `json:"structuredContent"`
	}
	if err := json.Unmarshal(rep.Result, &rr); err != nil || rr.IsError {
		t.Fatalf("review_receipt returned error: %s", rep.Result)
	}
	if err := receipt.ValidateControlPlaneJSON(rr.StructuredContent); err != nil {
		t.Fatalf("review_receipt output broke ControlPlaneReceipt.v2: %v", err)
	}

	// Negative checks on review_receipt audit args.
	for _, badArgs := range []map[string]any{
		{"task_id": "mcp-rev-bad1", "issues": []any{}, "artifact_sha256": "not-a-hash", "trace_tags": []string{"t1"}},
		{"task_id": "mcp-rev-bad2", "issues": []any{}, "artifact_sha256": reviewArtSHA},
		{"task_id": "mcp-rev-bad3", "issues": []any{}, "artifact_sha256": reviewArtSHA, "trace_tags": []string{"bad tag with spaces"}},
	} {
		badRep, err := l2.tool("review_receipt", badArgs)
		if err != nil || !strings.Contains(string(badRep.Result), "invalid_arguments") {
			t.Fatalf("expected invalid_arguments for %v, got %s err=%v", badArgs, badRep.Result, err)
		}
	}

	// Inspect JSONL trace lines written across all three calls.
	raw, err := os.ReadFile(tracePath)
	if err != nil {
		t.Fatal(err)
	}
	records, err := llm.ResolveTraceRecords(raw)
	if err != nil {
		t.Fatal(err)
	}
	byTag := map[string]map[string]any{}
	for _, m := range records {
		byTag[m["trace_tag"].(string)] = m
	}
	if len(byTag) != 4 {
		t.Fatalf("expected 4 trace records, got %d: %v", len(byTag), byTag)
	}
	if rec := byTag["mcp-review/review"]; rec["slice_audit"] != llm.SliceAuditAttached || rec["slice_count"].(float64) != 1 {
		t.Fatalf("mcp review packet trace mismatch: %v", rec)
	}
	docRec := byTag["mcp-doc-1/turn-1"]
	if docRec["slice_audit"] != llm.SliceAuditNotApplicable || docRec["slice_manifest_sha256"] != "" || docRec["slice_count"].(float64) != 0 || docRec["any_truncated"].(bool) || !llm.ValidSHA256Hex(docRec["artifact_sha256"].(string)) {
		t.Fatalf("mcp doc trace mismatch: %v", docRec)
	}
	repoRec := byTag["mcp-repo-1/turn-1"]
	if repoRec["slice_audit"] != llm.SliceAuditAttached || !llm.ValidSHA256Hex(repoRec["slice_manifest_sha256"].(string)) || repoRec["slice_count"].(float64) != 1 || repoRec["any_truncated"].(bool) || !llm.ValidSHA256Hex(repoRec["artifact_sha256"].(string)) {
		t.Fatalf("mcp repo trace mismatch: %v", repoRec)
	}
	revRec := byTag["mcp-rev-1/synth"]
	if revRec["slice_audit"] != llm.SliceAuditAttached || revRec["slice_manifest_sha256"] != sessAudit.SliceManifestSHA256 || revRec["slice_count"].(float64) != 1 || revRec["any_truncated"].(bool) || revRec["artifact_sha256"] != reviewArtSHA {
		t.Fatalf("mcp review trace mismatch: %v", revRec)
	}
}
