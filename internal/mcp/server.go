package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

const (
	ServerName      = "persona-asset-kernel"
	ServerVersion   = "0.1.0"
	ProtocolVersion = "2024-11-05"
)

type Server struct {
	cfg  *config.Config
	docs *dockernel.Kernel
	repo *repokernel.Kernel
}

func NewServer(cfg *config.Config, docs *dockernel.Kernel, repo *repokernel.Kernel) *Server {
	return &Server{
		cfg:  cfg,
		docs: docs,
		repo: repo,
	}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// ServeStdio serves newline-delimited JSON-RPC 2.0 MCP requests over reader/writer.
func (s *Server) ServeStdio(ctx context.Context, r io.Reader, w io.Writer) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	enc := json.NewEncoder(w)

	for sc.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		resp := s.HandleMessage(ctx, []byte(line))
		if resp == nil {
			continue
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return sc.Err()
}

// ServeUnixSocket serves newline-delimited JSON-RPC 2.0 MCP sessions over a Unix socket.
func (s *Server) ServeUnixSocket(ctx context.Context, socketPath string) error {
	_ = os.Remove(socketPath)
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return fmt.Errorf("listen unix %s: %w", socketPath, err)
	}
	_ = os.Chmod(socketPath, 0o600)
	defer func() {
		_ = ln.Close()
		_ = os.Remove(socketPath)
	}()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go func(c net.Conn) {
			defer c.Close()
			_ = s.ServeStdio(ctx, c, c)
		}(conn)
	}
}

func (s *Server) HandleMessage(ctx context.Context, raw []byte) *rpcResponse {
	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return &rpcResponse{
			JSONRPC: "2.0",
			Error:   &rpcError{Code: -32700, Message: "parse error"},
		}
	}
	// Notifications carry no ID.
	if len(req.ID) == 0 && strings.HasPrefix(req.Method, "notifications/") {
		return nil
	}

	switch req.Method {
	case "initialize":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": ProtocolVersion,
				"capabilities": map[string]any{
					"tools": map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    ServerName,
					"version": ServerVersion,
				},
			},
		}
	case "ping":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		}
	case "tools/list":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": s.toolSpecs()},
		}
	case "tools/call":
		return s.handleToolCall(ctx, req.ID, req.Params)
	default:
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: "method not found: " + req.Method},
		}
	}
}

func (s *Server) handleToolCall(ctx context.Context, id json.RawMessage, params json.RawMessage) *rpcResponse {
	var call struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(params, &call); err != nil {
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &rpcError{Code: -32602, Message: "invalid tools/call params"},
		}
	}
	if len(call.Arguments) == 0 {
		call.Arguments = json.RawMessage("{}")
	}

	resObj, err := s.dispatchTool(ctx, call.Name, call.Arguments)
	if err != nil {
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result: map[string]any{
				"isError": true,
				"content": []map[string]any{
					{"type": "text", "text": err.Error()},
				},
			},
		}
	}

	payload, err := json.Marshal(resObj)
	if err != nil {
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &rpcError{Code: -32603, Message: "marshal tool output failed"},
		}
	}
	return &rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result: map[string]any{
			"isError": false,
			"content": []map[string]any{
				{"type": "text", "text": string(payload)},
			},
			"structuredContent": resObj,
		},
	}
}

func (s *Server) dispatchTool(ctx context.Context, name string, args json.RawMessage) (any, error) {
	switch name {
	case "doc_outline":
		var in struct {
			DocID string `json:"doc_id"`
		}
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, err
		}
		nodes, err := s.docs.Outline(ctx, in.DocID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"doc_id": in.DocID, "outline": nodes}, nil

	case "doc_meta":
		var in struct {
			DocID string `json:"doc_id"`
		}
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, err
		}
		return s.docs.Meta(ctx, in.DocID)

	case "doc_move":
		var in struct {
			DocID        string `json:"doc_id"`
			TargetFolder string `json:"target_folder"`
		}
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, err
		}
		return s.docs.Move(ctx, in.DocID, in.TargetFolder)

	case "doc_patch":
		var in dockernel.PatchRequest
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, err
		}
		return s.docs.Patch(ctx, in)

	case "doc_exec_packet":
		var in dockernel.DocExecPacketRequest
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, err
		}
		return s.docs.ExecPacket(ctx, in), nil

	case "repo_classify":
		var in struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, err
		}
		return s.repo.Classify(ctx, in.Path)

	case "repo_tree":
		var in repokernel.TreeRequest
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, err
		}
		return s.repo.Tree(ctx, in)

	case "repo_slice":
		var in repokernel.SliceRequest
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, err
		}
		return s.repo.Slice(ctx, in)

	case "repo_verify_gate":
		var in repokernel.VerifyGateRequest
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, err
		}
		return s.repo.VerifyGate(ctx, in)

	case "repo_draft_pr":
		var in repokernel.DraftPRRequest
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, err
		}
		return s.repo.DraftPR(ctx, in)

	case "repo_exec_packet":
		var in repokernel.RepoExecPacketRequest
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, err
		}
		return s.repo.ExecPacket(ctx, in), nil

	default:
		return nil, fmt.Errorf("unknown tool: %s", name)
	}
}

func (s *Server) toolSpecs() []map[string]any {
	return []map[string]any{
		{
			"name":        "doc_outline",
			"description": "0-LLM deterministic primitive: fetch document heading outline and section IDs via configured doc_provider.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"doc_id"},
				"properties": map[string]any{
					"doc_id": map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "doc_meta",
			"description": "0-LLM deterministic primitive: fetch document canonical metadata (title, type, folder, revision, url).",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"doc_id"},
				"properties": map[string]any{
					"doc_id": map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "doc_move",
			"description": "0-LLM deterministic primitive: move a document into a target folder via configured doc_provider.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"doc_id", "target_folder"},
				"properties": map[string]any{
					"doc_id":        map[string]any{"type": "string"},
					"target_folder": map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "doc_patch",
			"description": "0-LLM deterministic primitive: patch a single named section of a document with bounded content.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"doc_id", "section_id", "content"},
				"properties": map[string]any{
					"doc_id":     map[string]any{"type": "string"},
					"section_id": map[string]any{"type": "string"},
					"mode":       map[string]any{"type": "string", "enum": []string{"replace", "append"}},
					"content":    map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "doc_exec_packet",
			"description": "Bounded inner-LLM execution packet over explicit allowed_sections with word/char caps; returns ControlPlaneReceipt v1.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"doc_id", "intent", "allowed_sections"},
				"properties": map[string]any{
					"task_id":          map[string]any{"type": "string"},
					"doc_id":           map[string]any{"type": "string"},
					"intent":           map[string]any{"type": "string"},
					"allowed_sections": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"max_output_chars": map[string]any{"type": "integer"},
					"max_turns":        map[string]any{"type": "integer"},
					"pool":             map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "repo_classify",
			"description": "0-LLM deterministic primitive: classify a local path/worktree against controlled repo hosts and path prefixes.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"path"},
				"properties": map[string]any{
					"path": map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "repo_tree",
			"description": "0-LLM deterministic primitive: list bounded repository tree entries.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"worktree"},
				"properties": map[string]any{
					"worktree":    map[string]any{"type": "string"},
					"subpath":     map[string]any{"type": "string"},
					"max_depth":   map[string]any{"type": "integer"},
					"max_entries": map[string]any{"type": "integer"},
				},
			},
		},
		{
			"name":        "repo_slice",
			"description": "0-LLM deterministic primitive: slice file lines or symbol body strictly for L2 optional domain-reasoning / L3 kernel consumers (blocked in L1 control-plane mode).",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"worktree", "file"},
				"properties": map[string]any{
					"worktree":    map[string]any{"type": "string"},
					"file":        map[string]any{"type": "string"},
					"start_line":  map[string]any{"type": "integer"},
					"end_line":    map[string]any{"type": "integer"},
					"symbol":      map[string]any{"type": "string"},
					"caller_tier": map[string]any{"type": "string", "enum": []string{"L1", "L2", "L3"}},
				},
			},
		},
		{
			"name":        "repo_verify_gate",
			"description": "0-LLM deterministic primitive: run whitelisted test/lint/verification command and return raw exit_code + rule_codes.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"worktree", "gate"},
				"properties": map[string]any{
					"worktree":        map[string]any{"type": "string"},
					"gate":            map[string]any{"type": "string"},
					"timeout_seconds": map[string]any{"type": "integer"},
				},
			},
		},
		{
			"name":        "repo_draft_pr",
			"description": "0-LLM deterministic primitive: open a draft pull/merge request via configured vcs_provider.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"worktree", "title"},
				"properties": map[string]any{
					"worktree":    map[string]any{"type": "string"},
					"repo_slug":   map[string]any{"type": "string"},
					"base_branch": map[string]any{"type": "string"},
					"head_branch": map[string]any{"type": "string"},
					"title":       map[string]any{"type": "string"},
					"description": map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "repo_exec_packet",
			"description": "Bounded inner-LLM execution packet with allowed_paths git-diff check, auto-revert on OOB (OUT_OF_BOUNDS_REVERTED), mandatory verification gates, and ControlPlaneReceipt v1 output.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"intent", "worktree", "allowed_paths", "required_gates"},
				"properties": map[string]any{
					"task_id":            map[string]any{"type": "string"},
					"intent":             map[string]any{"type": "string"},
					"worktree":           map[string]any{"type": "string"},
					"allowed_paths":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"spec_ref":           map[string]any{"type": "string"},
					"required_gates":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"max_turns":          map[string]any{"type": "integer"},
					"forbidden_patterns": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"max_diff_lines":     map[string]any{"type": "integer"},
					"pool":               map[string]any{"type": "string"},
				},
			},
		},
	}
}
