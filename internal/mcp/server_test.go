package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

func newTestServer(repoRoots ...string) *Server {
	cfg := config.Default()
	// The breaker is off by default; tests exercise it explicitly.
	cfg.Sidecar.RedactionBreakerThreshold = 5
	root := "/srv/ws"
	repoPath := "/srv/ws/demo"
	if len(repoRoots) > 0 && repoRoots[0] != "" {
		root = filepath.Dir(repoRoots[0])
		repoPath = repoRoots[0]
	}
	cfg.Domains.ControlledPaths = []string{root}
	cfg.Domains.ControlledHosts = []string{"git.internal.example.com"}
	cfg.Domains.DocumentHosts = []string{"docs.internal.example.com"}
	cfg.Domains.RepoRefs = map[string]string{"main": repoPath}
	cfg.Domains.ControlledDocs = []string{"d-1"}
	cfg.Domains.DocRefs = map[string]string{"spec1": "d-1"}
	cfg.InnerLLM.DefaultPool = "primary_agent"
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{
		"primary_agent": {Kind: "anthropic_messages", Endpoint: "http://127.0.0.1:8080/v1/messages", Model: "m-a"},
		"doc_fast":      {Kind: "anthropic_messages", Endpoint: "http://127.0.0.1:8080/v1/messages", Model: "m-b"},
	}
	cfg.Sidecar = config.SidecarConfig{
		MaxWorkerCalls: 5,
		DefaultPool:    "primary_agent",
		DocPool:        "doc_fast",
		AllowedPools:   []string{"primary_agent", "doc_fast"},
	}
	_ = cfg.NormalizeAndValidate()
	return NewServer(cfg, dockernel.New(cfg, nil, nil), repokernel.New(cfg, nil), &stubSidecarWorker{})
}

type sockClient struct {
	conn net.Conn
	r    *bufio.Reader
	seq  int
}

func dialSock(t *testing.T, path string) *sockClient {
	t.Helper()
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("dial %s: %v", path, err)
	}
	return &sockClient{conn: conn, r: bufio.NewReader(conn)}
}

func (c *sockClient) call(method string, params any) (struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
}, error) {
	c.seq++
	req, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": c.seq, "method": method, "params": params})
	var resp struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  json.RawMessage `json:"result"`
		Error   *rpcError       `json:"error"`
	}
	if _, err := c.conn.Write(append(req, '\n')); err != nil {
		return resp, err
	}
	line, err := c.r.ReadBytes('\n')
	if err != nil {
		return resp, err
	}
	return resp, json.Unmarshal(line, &resp)
}

func (c *sockClient) tool(name string, args map[string]any) (struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
}, error) {
	return c.call("tools/call", map[string]any{"name": name, "arguments": args})
}

func startDualSockets(t *testing.T, srv *Server) (string, string, func()) {
	t.Helper()
	dir := filepath.Join(shortSocketDir(t), "run")
	l1Path := filepath.Join(dir, "l1.sock")
	l2Path := filepath.Join(dir, "l2.sock")
	l1, err := ListenUnix(l1Path, tier.L1)
	if err != nil {
		t.Fatal(err)
	}
	l2, err := ListenUnix(l2Path, tier.L2)
	if err != nil {
		_ = l1.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.ServeListeners(ctx, l1, l2) }()
	return l1Path, l2Path, func() {
		cancel()
		<-done
	}
}

type toolReply struct {
	isError bool
	raw     string
}

func callTool(t *testing.T, srv *Server, caller tier.Tier, name string, args map[string]any) toolReply {
	t.Helper()
	params, _ := json.Marshal(map[string]any{"name": name, "arguments": args})
	resp := srv.handleToolCall(withSession(context.Background()), caller, json.RawMessage("1"), params)
	if resp == nil || resp.Error != nil {
		t.Fatalf("unexpected rpc error for %s: %+v", name, resp)
	}
	resMap := resp.Result.(map[string]any)
	raw, _ := json.Marshal(resMap)
	isErr, _ := resMap["isError"].(bool)
	return toolReply{isError: isErr, raw: string(raw)}
}

func TestMCPStdioLifecycleAndPureTwoToolSurface(t *testing.T) {
	srv := newTestServer()
	var in bytes.Buffer
	in.WriteString(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}` + "\n")
	in.WriteString(`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n")
	in.WriteString(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}` + "\n")
	in.WriteString(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_assets","arguments":{}}}` + "\n")
	in.WriteString(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"l2_worker_run","arguments":{"mode":"research","asset_ref":"main","task_brief":"inspect modules"}}}` + "\n")
	in.WriteString(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"repo_tree","arguments":{}}}` + "\n")
	in.WriteString(`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"l2_worker_run","arguments":{"caller_tier":"L2","mode":"research","asset_ref":"main","task_brief":"escalate"}}}` + "\n")

	var out bytes.Buffer
	if err := srv.ServeStdio(context.Background(), tier.L1, &in, &out); err != nil {
		t.Fatalf("ServeStdio failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 6 {
		t.Fatalf("expected 6 JSON-RPC responses (notification excluded), got %d:\n%s", len(lines), out.String())
	}
	// tools/call responses may complete in any order; correlate by id.
	byID := map[string]string{}
	for _, line := range lines {
		var head struct {
			ID json.RawMessage `json:"id"`
		}
		_ = json.Unmarshal([]byte(line), &head)
		byID[string(head.ID)] = line
	}

	var listResp struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(byID["2"]), &listResp); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range listResp.Result.Tools {
		names = append(names, tl.Name)
	}
	slices.Sort(names)
	if !slices.Equal(names, SidecarL1Tools) {
		t.Fatalf("expected exact 2 tools %v, got %v", SidecarL1Tools, names)
	}

	// Legacy tool `repo_tree` must be unknown (-32601).
	var legacyResp rpcResponse
	_ = json.Unmarshal([]byte(byID["5"]), &legacyResp)
	if legacyResp.Error == nil || legacyResp.Error.Code != CodeUnknownTool {
		t.Fatalf("legacy tool repo_tree must return unknown tool: %s", byID["5"])
	}

	// Self-declared caller_tier must be rejected (-32002).
	var tierResp rpcResponse
	_ = json.Unmarshal([]byte(byID["6"]), &tierResp)
	if tierResp.Error == nil || tierResp.Error.Code != CodeTierClaimForbidden {
		t.Fatalf("caller_tier claim must return -32002: %s", byID["6"])
	}
}

func TestListenUnixRefusesNonSocketAndSharedPath(t *testing.T) {
	dir := filepath.Join(shortSocketDir(t), "run")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	reg := filepath.Join(dir, "l1.sock")
	if err := os.WriteFile(reg, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ListenUnix(reg, tier.L1); err == nil {
		t.Fatal("ListenUnix overwrote a regular file")
	}
	if data, err := os.ReadFile(reg); err != nil || string(data) != "keep" {
		t.Fatalf("regular file disturbed: %v %q", err, string(data))
	}
}
