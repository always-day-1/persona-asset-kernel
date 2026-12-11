package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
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

func TestMCPStdioLifecycleAndTools(t *testing.T) {
	srv := newTestServer()
	requests := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"doc_outline","arguments":{"doc_id":"d-1"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"doc_exec_packet","arguments":{"task_id":"t-doc","doc_id":"d-1","intent":"refine intro","allowed_sections":["s1"],"max_output_chars":120}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"repo_slice","arguments":{"worktree":".","file":"server.go","caller_tier":"L1"}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.ServeStdio(context.Background(), strings.NewReader(requests), &out); err != nil {
		t.Fatalf("ServeStdio failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 responses, got %d:\n%s", len(lines), out.String())
	}

	// Verify tools/list exposes all 11 tools.
	var listResp struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &listResp); err != nil {
		t.Fatalf("decode tools/list: %v", err)
	}
	if len(listResp.Result.Tools) != 11 {
		t.Fatalf("expected 11 MCP tools, got %d", len(listResp.Result.Tools))
	}

	// Verify doc_exec_packet returns strict ControlPlaneReceipt v1.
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

	// Verify repo_slice is blocked for L1 control plane.
	if !strings.Contains(lines[4], "POLICY_DENIED") {
		t.Fatalf("expected POLICY_DENIED for L1 repo_slice, got %s", lines[4])
	}
}

func TestMCPUnixSocketTransport(t *testing.T) {
	srv := newTestServer()
	sock := filepath.Join(t.TempDir(), "kernel.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ServeUnixSocket(ctx, sock)
	}()

	var conn net.Conn
	var err error
	for i := 0; i < 30; i++ {
		conn, err = net.Dial("unix", sock)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("dial unix socket: %v", err)
	}
	defer conn.Close()

	_, _ = conn.Write([]byte(`{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}` + "\n"))
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("read unix socket response: %v", err)
	}
	if !strings.Contains(line, `"id":1`) {
		t.Fatalf("unexpected ping response: %s", line)
	}
	cancel()
	<-errCh
}
