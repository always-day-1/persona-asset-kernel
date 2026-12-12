package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

const (
	ServerName      = "persona-asset-kernel"
	ServerVersion   = "0.2.0"
	ProtocolVersion = "2024-11-05"
)

// JSON-RPC error codes returned for transport-bound tier violations.
const (
	CodeTierMethodForbidden = -32001
	CodeTierClaimForbidden  = -32002
	CodeInvalidArguments    = -32602
	CodeUnknownTool         = -32601

	ReasonTierMethodForbidden = "tier_method_forbidden"
	ReasonTierClaimForbidden  = "tier_claim_forbidden"
)

type Server struct {
	cfg   *config.Config
	docs  *dockernel.Kernel
	repo  *repokernel.Kernel
	tools []toolDef
}

// toolHandler receives the tier bound to the session transport, never a tier
// claimed by the request payload.
type toolHandler func(ctx context.Context, caller tier.Tier, args json.RawMessage) (any, error)

type toolDef struct {
	name    string
	tiers   []tier.Tier
	spec    map[string]any
	handler toolHandler
}

func NewServer(cfg *config.Config, docs *dockernel.Kernel, repo *repokernel.Kernel) *Server {
	s := &Server{
		cfg:  cfg,
		docs: docs,
		repo: repo,
	}
	s.tools = s.buildTools()
	return s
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
	Code    int            `json:"code"`
	Message string         `json:"message"`
	Data    map[string]any `json:"data,omitempty"`
}

// ServeStdio serves newline-delimited JSON-RPC 2.0 MCP requests over reader/writer.
// The session tier is chosen by the operator that spawned the process.
func (s *Server) ServeStdio(ctx context.Context, caller tier.Tier, r io.Reader, w io.Writer) error {
	if _, ok := ctx.Value(sessionSliceAuditKey{}).(*sessionSliceAudit); !ok {
		ctx = WithSessionSliceAudit(ctx)
	}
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
		resp := s.HandleMessage(ctx, caller, []byte(line))
		if resp == nil {
			continue
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return sc.Err()
}

// TierListener is a Unix socket whose sessions are all bound to one tier.
type TierListener struct {
	Tier tier.Tier
	Path string
	ln   net.Listener
}

// ListenUnix creates a 0600 Unix socket bound to the given tier. The parent
// directory is created with 0700 when missing. An existing non-socket file at
// the path is never removed.
func ListenUnix(socketPath string, bound tier.Tier) (*TierListener, error) {
	if bound != tier.L1 && bound != tier.L2 {
		return nil, fmt.Errorf("unsupported socket tier %q", bound)
	}
	if strings.TrimSpace(socketPath) == "" {
		return nil, errors.New("socket path is required")
	}
	socketPath, err := filepath.Abs(socketPath)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(socketPath), 0o700); err != nil {
		return nil, fmt.Errorf("create socket dir: %w", err)
	}
	ln, err := listenLocked(socketPath)
	if err != nil {
		return nil, fmt.Errorf("listen unix %s: %w", socketPath, err)
	}
	return &TierListener{Tier: bound, Path: socketPath, ln: ln}, nil
}

// ServeUnixSocket serves one tier-bound Unix socket until ctx is cancelled.
func (s *Server) ServeUnixSocket(ctx context.Context, socketPath string, bound tier.Tier) error {
	tl, err := ListenUnix(socketPath, bound)
	if err != nil {
		return err
	}
	return s.ServeListeners(ctx, tl)
}

// ServeListeners serves every tier-bound listener concurrently. It returns when
// ctx is cancelled or any listener fails, closing all listeners, open sessions
// and socket files before returning.
func (s *Server) ServeListeners(ctx context.Context, listeners ...*TierListener) (result error) {
	if len(listeners) == 0 {
		return errors.New("no listeners")
	}
	defer func() {
		for _, listener := range listeners {
			result = errors.Join(result, listener.Close())
		}
	}()
	seenPath := map[string]bool{}
	for _, tl := range listeners {
		if seenPath[tl.Path] {
			return fmt.Errorf("socket path %s bound twice", tl.Path)
		}
		seenPath[tl.Path] = true
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		connMu sync.Mutex
		conns  = map[net.Conn]struct{}{}
		wg     sync.WaitGroup
	)
	errCh := make(chan error, len(listeners))
	for _, tl := range listeners {
		wg.Add(1)
		go func(tl *TierListener) {
			defer wg.Done()
			for {
				conn, err := tl.ln.Accept()
				if err != nil {
					if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
						errCh <- nil
					} else {
						errCh <- err
					}
					return
				}
				if err := checkPeer(conn); err != nil {
					_ = conn.Close()
					continue
				}
				connMu.Lock()
				if ctx.Err() != nil || len(conns) >= 128 {
					connMu.Unlock()
					_ = conn.Close()
					continue
				}
				conns[conn] = struct{}{}
				connMu.Unlock()
				wg.Add(1)
				go func(c net.Conn) {
					defer wg.Done()
					defer func() {
						connMu.Lock()
						delete(conns, c)
						connMu.Unlock()
						_ = c.Close()
					}()
					_ = s.ServeStdio(ctx, tl.Tier, c, c)
				}(conn)
			}
		}(tl)
	}

	var firstErr error
	select {
	case <-ctx.Done():
	case firstErr = <-errCh:
	}
	cancel()
	for _, tl := range listeners {
		if listener, ok := tl.ln.(*lockedSocket); ok {
			_ = listener.UnixListener.Close()
		} else {
			_ = tl.ln.Close()
		}
	}
	connMu.Lock()
	for c := range conns {
		_ = c.Close()
	}
	connMu.Unlock()
	wg.Wait()
	return firstErr
}

// HandleMessage dispatches one JSON-RPC message for a session bound to caller.
func (s *Server) HandleMessage(ctx context.Context, caller tier.Tier, raw []byte) *rpcResponse {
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
			Result:  map[string]any{"tools": s.ToolSpecs(caller)},
		}
	case "tools/call":
		return s.handleToolCall(ctx, caller, req.ID, req.Params)
	default:
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: "method not found: " + req.Method},
		}
	}
}

func (s *Server) handleToolCall(ctx context.Context, caller tier.Tier, id json.RawMessage, params json.RawMessage) *rpcResponse {
	var call struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(params, &call); err != nil {
		return rpcErr(id, CodeInvalidArguments, "invalid tools/call params", nil)
	}
	if len(call.Arguments) == 0 || string(call.Arguments) == "null" {
		call.Arguments = json.RawMessage("{}")
	}

	def, ok := s.lookupTool(call.Name)
	if !ok {
		return rpcErr(id, CodeUnknownTool, "unknown tool: "+call.Name, nil)
	}
	if !slices.Contains(def.tiers, caller) {
		return rpcErr(id, CodeTierMethodForbidden,
			fmt.Sprintf("%s: tool %q is not routed on the %s transport", ReasonTierMethodForbidden, def.name, caller),
			map[string]any{"reason": ReasonTierMethodForbidden, "tier": string(caller), "tool": def.name})
	}
	if claimsTier(call.Arguments) {
		return rpcErr(id, CodeTierClaimForbidden,
			ReasonTierClaimForbidden+": caller tier is bound to the transport and must not appear in arguments",
			map[string]any{"reason": ReasonTierClaimForbidden, "tier": string(caller), "tool": def.name})
	}

	resObj, err := def.handler(ctx, caller, call.Arguments)
	if err != nil {
		message := err.Error()
		if caller == tier.L1 {
			message = receipt.CleanDiagnostic(message)
			if message == "" || unsafeMetadata.MatchString(message) {
				message = receipt.CodeControlPlaneLeakBlocked
			}
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result: map[string]any{
				"isError": true,
				"content": []map[string]any{
					{"type": "text", "text": message},
				},
			},
		}
	}

	payload, err := json.Marshal(resObj)
	if err != nil {
		return rpcErr(id, -32603, "marshal tool output failed", nil)
	}
	if caller == tier.L1 && containsRestrictedValue(payload) {
		return rpcErr(id, -32003, receipt.CodeControlPlaneLeakBlocked, nil)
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

var unsafeMetadata = regexp.MustCompile("```" + `|(?im)^(?:diff --git |@@ -|--- [ab]/|\+\+\+ [ab]/)|-----BEGIN [A-Z ]*PRIVATE\s+KEY-----|\b(?:bearer\s+\S+|(?:access[_-]?token|token|password|api[_-]?key|secret)\s*[:=]\s*\S+|(?:sk-|ghp_|github_pat_)[a-z0-9_-]{8,}|eyJ[a-z0-9_-]{6,}\.)|://[^\s/]+:[^\s/]+@|\b(?:func|def|class)\s+[^{}\n]+\{`)

func containsRestrictedValue(payload []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	for {
		token, err := decoder.Token()
		if err != nil {
			return err != io.EOF
		}
		if value, ok := token.(string); ok && unsafeMetadata.MatchString(value) {
			return true
		}
	}
}

func rpcErr(id json.RawMessage, code int, msg string, data map[string]any) *rpcResponse {
	return &rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &rpcError{Code: code, Message: msg, Data: data},
	}
}

// claimsTier reports whether top-level arguments try to self-declare a tier.
func claimsTier(args json.RawMessage) bool {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(args, &top); err != nil {
		return false
	}
	for k := range top {
		norm := strings.ToLower(strings.NewReplacer("-", "_", " ", "").Replace(k))
		if norm == "caller_tier" || norm == "tier" || norm == "callertier" {
			return true
		}
	}
	return false
}

// decodeArgs decodes tool arguments strictly: unknown fields are rejected so
// no legacy field can silently influence policy.
func decodeArgs(raw json.RawMessage, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid_arguments: %v", err)
	}
	if dec.More() {
		return errors.New("invalid_arguments: trailing data")
	}
	return nil
}

func (s *Server) lookupTool(name string) (toolDef, bool) {
	for _, t := range s.tools {
		if t.name == name {
			return t, true
		}
	}
	return toolDef{}, false
}

// ToolSpecs lists only the tools routed on the caller's transport.
func (s *Server) ToolSpecs(caller tier.Tier) []map[string]any {
	var out []map[string]any
	for _, t := range s.tools {
		if slices.Contains(t.tiers, caller) {
			out = append(out, t.spec)
		}
	}
	return out
}

func (s *Server) receiptPolicy() receipt.Policy {
	return receipt.Policy{AllowedArtifactHosts: s.cfg.Receipt.AllowedArtifactHosts}
}

func (s *Server) allowPool(caller tier.Tier, pool string) bool {
	return pool == "" || pool == s.cfg.InnerLLM.DefaultPool ||
		caller == tier.L2 && pool == s.cfg.InnerLLM.ReasoningPool
}

func (s *Server) allowDoc(id string) bool {
	return id != "" && strings.TrimSpace(id) == id && slices.Contains(s.cfg.Domains.ControlledDocs, id)
}

var errTargetDenied = errors.New("ASSET_TARGET_DENIED")

var (
	controlAndDomain = []tier.Tier{tier.L1, tier.L2}
	domainOnly       = []tier.Tier{tier.L2}
)

func obj(required []string, props map[string]any) map[string]any {
	return map[string]any{
		"type":                 "object",
		"required":             required,
		"properties":           props,
		"additionalProperties": false,
	}
}

var (
	strT    = map[string]any{"type": "string"}
	intT    = map[string]any{"type": "integer"}
	strList = map[string]any{"type": "array", "items": strT}
	objList = map[string]any{"type": "array", "items": map[string]any{"type": "object"}}
)

func spec(name, desc string, schema map[string]any) map[string]any {
	return map[string]any{"name": name, "description": desc, "inputSchema": schema}
}

func (s *Server) buildTools() []toolDef {
	contractProps := map[string]any{
		"must_change":      objList,
		"must_not":         objList,
		"invariants":       objList,
		"executable_gates": objList,
	}
	repoPacketProps := map[string]any{
		"task_id":            strT,
		"bundle_id":          strT,
		"intent":             strT,
		"worktree":           strT,
		"allowed_paths":      strList,
		"spec_ref":           strT,
		"required_gates":     strList,
		"max_turns":          intT,
		"forbidden_patterns": strList,
		"max_diff_lines":     intT,
		"pool":               strT,
	}
	for k, v := range contractProps {
		repoPacketProps[k] = v
	}
	docPacketProps := map[string]any{
		"expected_revision": strT,
		"task_id":           strT,
		"doc_id":            strT,
		"intent":            strT,
		"allowed_sections":  strList,
		"max_output_chars":  intT,
		"max_turns":         intT,
		"pool":              strT,
		"must_change":       objList,
		"must_not":          objList,
		"invariants":        objList,
	}

	return []toolDef{
		{
			name:  "doc_outline",
			tiers: controlAndDomain,
			spec: spec("doc_outline", "0-LLM deterministic primitive: fetch document heading outline and section IDs via configured doc_provider.",
				obj([]string{"doc_id"}, map[string]any{"doc_id": strT})),
			handler: func(ctx context.Context, _ tier.Tier, args json.RawMessage) (any, error) {
				var in struct {
					DocID string `json:"doc_id"`
				}
				if err := decodeArgs(args, &in); err != nil {
					return nil, err
				}
				if !s.allowDoc(in.DocID) {
					return nil, errTargetDenied
				}
				nodes, err := s.docs.Outline(ctx, in.DocID)
				if err != nil {
					return nil, err
				}
				return map[string]any{"doc_id": in.DocID, "outline": nodes}, nil
			},
		},
		{
			name:  "doc_meta",
			tiers: controlAndDomain,
			spec: spec("doc_meta", "0-LLM deterministic primitive: fetch document canonical metadata (title, type, folder, revision, url).",
				obj([]string{"doc_id"}, map[string]any{"doc_id": strT})),
			handler: func(ctx context.Context, _ tier.Tier, args json.RawMessage) (any, error) {
				var in struct {
					DocID string `json:"doc_id"`
				}
				if err := decodeArgs(args, &in); err != nil {
					return nil, err
				}
				if !s.allowDoc(in.DocID) {
					return nil, errTargetDenied
				}
				return s.docs.Meta(ctx, in.DocID)
			},
		},
		{
			name:  "doc_move",
			tiers: domainOnly,
			spec: spec("doc_move", "0-LLM deterministic primitive: move a document into a target folder via configured doc_provider.",
				obj([]string{"doc_id", "target_folder"}, map[string]any{"doc_id": strT, "target_folder": strT})),
			handler: func(ctx context.Context, _ tier.Tier, args json.RawMessage) (any, error) {
				var in struct {
					DocID        string `json:"doc_id"`
					TargetFolder string `json:"target_folder"`
				}
				if err := decodeArgs(args, &in); err != nil {
					return nil, err
				}
				if !s.allowDoc(in.DocID) || !slices.Contains(s.cfg.Domains.AllowedFolders, in.TargetFolder) {
					return nil, errTargetDenied
				}
				return s.docs.Move(ctx, in.DocID, in.TargetFolder)
			},
		},
		{
			name:  "doc_patch",
			tiers: domainOnly,
			spec: spec("doc_patch", "0-LLM deterministic primitive: patch a single named section of a document with bounded content.",
				obj([]string{"doc_id", "section_id", "content"}, map[string]any{
					"expected_revision": strT,
					"doc_id":            strT,
					"section_id":        strT,
					"mode":              map[string]any{"type": "string", "enum": []string{"replace", "append"}},
					"content":           strT,
				})),
			handler: func(ctx context.Context, _ tier.Tier, args json.RawMessage) (any, error) {
				var in dockernel.PatchRequest
				if err := decodeArgs(args, &in); err != nil {
					return nil, err
				}
				if !s.allowDoc(in.DocID) {
					return nil, errTargetDenied
				}
				return s.docs.Patch(ctx, in)
			},
		},
		{
			name:  "doc_exec_packet",
			tiers: controlAndDomain,
			spec: spec("doc_exec_packet", "Bounded inner-LLM execution packet over explicit allowed_sections with char caps and an acceptance contract (must_change, must_not, invariants); returns a ControlPlaneReceipt.",
				obj([]string{"doc_id", "intent", "allowed_sections"}, docPacketProps)),
			handler: func(ctx context.Context, caller tier.Tier, args json.RawMessage) (any, error) {
				var in dockernel.DocExecPacketRequest
				if err := decodeArgs(args, &in); err != nil {
					return nil, err
				}
				if !s.allowDoc(in.DocID) || !s.allowPool(caller, in.Pool) {
					return nil, errTargetDenied
				}
				return s.docs.ExecPacket(ctx, in), nil
			},
		},
		{
			name:  "repo_classify",
			tiers: controlAndDomain,
			spec: spec("repo_classify", "0-LLM deterministic primitive: classify a local path/worktree against controlled repo hosts and path prefixes.",
				obj([]string{"path"}, map[string]any{"path": strT})),
			handler: func(ctx context.Context, _ tier.Tier, args json.RawMessage) (any, error) {
				var in struct {
					Path string `json:"path"`
				}
				if err := decodeArgs(args, &in); err != nil {
					return nil, err
				}
				return s.repo.Classify(ctx, in.Path)
			},
		},
		{
			name:  "repo_tree",
			tiers: controlAndDomain,
			spec: spec("repo_tree", "0-LLM deterministic primitive: list bounded repository tree entries.",
				obj([]string{"worktree"}, map[string]any{"worktree": strT, "subpath": strT, "max_depth": intT, "max_entries": intT})),
			handler: func(ctx context.Context, _ tier.Tier, args json.RawMessage) (any, error) {
				var in repokernel.TreeRequest
				if err := decodeArgs(args, &in); err != nil {
					return nil, err
				}
				return s.repo.Tree(ctx, in)
			},
		},
		{
			name:  "repo_slice",
			tiers: domainOnly,
			spec: spec("repo_slice",
				"0-LLM deterministic source slice for the L2 transport only. mode=lines (default), symbol (full Go func/type/const block, Python def/class, TLA+ operator), const (constant declaration), or callers (enclosing definitions of call sites). Returns resolved_path, start_line, end_line, truncated, next_start_line and slice_sha256 (SHA-256 of the raw source lines).",
				obj([]string{"worktree"}, map[string]any{
					"worktree":    strT,
					"file":        strT,
					"mode":        map[string]any{"type": "string", "enum": []string{"lines", "symbol", "const", "callers"}},
					"symbol":      strT,
					"start_line":  intT,
					"end_line":    intT,
					"subpath":     strT,
					"max_results": intT,
				})),
			handler: func(ctx context.Context, caller tier.Tier, args json.RawMessage) (any, error) {
				var in repokernel.SliceRequest
				if err := decodeArgs(args, &in); err != nil {
					return nil, err
				}
				res, err := s.repo.Slice(ctx, caller, in)
				if err != nil {
					return nil, err
				}
				if err := recordSessionSlice(ctx, res); err != nil {
					return nil, err
				}
				return res, nil
			},
		},
		{
			name:  "repo_verify_gate",
			tiers: controlAndDomain,
			spec: spec("repo_verify_gate", "0-LLM deterministic primitive: run whitelisted test/lint/verification command and return raw exit_code + rule_codes; declared byproduct paths are cleaned after the run.",
				obj([]string{"worktree", "gate"}, map[string]any{"worktree": strT, "gate": strT, "timeout_seconds": intT, "byproduct_globs": strList})),
			handler: func(ctx context.Context, _ tier.Tier, args json.RawMessage) (any, error) {
				var in repokernel.VerifyGateRequest
				if err := decodeArgs(args, &in); err != nil {
					return nil, err
				}
				return s.repo.VerifyGate(ctx, in)
			},
		},
		{
			name:  "repo_draft_pr",
			tiers: domainOnly,
			spec: spec("repo_draft_pr", "0-LLM deterministic primitive: open a draft pull/merge request via configured vcs_provider.",
				obj([]string{"worktree", "title"}, map[string]any{
					"worktree":    strT,
					"repo_slug":   strT,
					"base_branch": strT,
					"head_branch": strT,
					"title":       strT,
					"description": strT,
				})),
			handler: func(ctx context.Context, _ tier.Tier, args json.RawMessage) (any, error) {
				var in repokernel.DraftPRRequest
				if err := decodeArgs(args, &in); err != nil {
					return nil, err
				}
				return s.repo.DraftPR(ctx, in)
			},
		},
		{
			name:  "repo_exec_packet",
			tiers: controlAndDomain,
			spec: spec("repo_exec_packet", "Bounded inner-LLM execution packet governed by an acceptance contract: allowed_paths delta check with auto-revert, must_change, must_not (diff hard-deny), invariants (conservation counts), executable_gates with byproduct isolation, optional bundle_id for joint gates; returns a ControlPlaneReceipt.",
				obj([]string{"intent", "worktree", "allowed_paths"}, repoPacketProps)),
			handler: func(ctx context.Context, caller tier.Tier, args json.RawMessage) (any, error) {
				var in repokernel.RepoExecPacketRequest
				if err := decodeArgs(args, &in); err != nil {
					return nil, err
				}
				if !s.allowPool(caller, in.Pool) {
					return nil, errTargetDenied
				}
				return s.repo.ExecPacket(ctx, in), nil
			},
		},
		{
			name:  "repo_bundle_close",
			tiers: controlAndDomain,
			spec: spec("repo_bundle_close", "Cross-packet joint gate: verify every required packet of a bundle passed, then run joint_gates and joint invariants against the bundle base revision; returns a ControlPlaneReceipt.",
				obj([]string{"bundle_id", "worktree", "required_packets"}, map[string]any{
					"bundle_id":        strT,
					"worktree":         strT,
					"required_packets": strList,
					"checkpoints":      map[string]any{"type": "object", "additionalProperties": strT},
					"joint_gates":      objList,
					"invariants":       objList,
				})),
			handler: func(ctx context.Context, _ tier.Tier, args json.RawMessage) (any, error) {
				var in repokernel.BundleCloseRequest
				if err := decodeArgs(args, &in); err != nil {
					return nil, err
				}
				return s.repo.CloseBundle(ctx, in), nil
			},
		},
		{
			name:  "review_receipt",
			tiers: domainOnly,
			spec: spec("review_receipt", "Build a review ControlPlaneReceipt whose P0-P3 counts are derived only from deduplicated structured issues (issue_id + severity enum); free-text titles are not accepted. Optionally binds artifact_sha256 to trace_tags in the LLM trace log.",
				obj([]string{"task_id", "issues"}, map[string]any{
					"task_id":         strT,
					"title_alias":     strT,
					"issues":          objList,
					"artifact_urls":   strList,
					"artifact_sha256": strT,
					"trace_tags":      strList,
				})),
			handler: func(ctx context.Context, _ tier.Tier, args json.RawMessage) (any, error) {
				var in reviewReceiptArgs
				if err := decodeArgs(args, &in); err != nil {
					return nil, err
				}
				result := receipt.BuildReviewReceipt(in.ReviewReceiptRequest, s.receiptPolicy())
				if result.Status != receipt.StatusOK {
					return result, nil
				}
				if err := bindReviewReceiptTrace(in, s.cfg.InnerLLM.RequireAudit); err != nil {
					return nil, err
				}
				return result, nil
			},
		},
	}
}

var traceTagPattern = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,128}$`)

type reviewReceiptArgs struct {
	receipt.ReviewReceiptRequest
	ArtifactSHA256 string   `json:"artifact_sha256,omitempty"`
	TraceTags      []string `json:"trace_tags,omitempty"`
}

func bindReviewReceiptTrace(in reviewReceiptArgs, required bool) error {
	art := strings.TrimSpace(in.ArtifactSHA256)
	hasArt := art != ""
	hasTags := len(in.TraceTags) > 0
	if !hasArt && !hasTags {
		if required {
			return errors.New("TRACE_REQUIRED")
		}
		return nil
	}
	if hasArt != hasTags {
		return errors.New("invalid_arguments: artifact_sha256 and trace_tags must be provided together")
	}
	if !llm.ValidSHA256Hex(art) {
		return errors.New("invalid_arguments: artifact_sha256 must be a 64-character hex SHA-256 digest")
	}
	if len(in.TraceTags) > 64 {
		return errors.New("invalid_arguments: trace_tags exceeds max 64 entries")
	}
	for _, tag := range in.TraceTags {
		if !traceTagPattern.MatchString(strings.TrimSpace(tag)) {
			return fmt.Errorf("invalid_arguments: invalid trace_tag %q", tag)
		}
	}
	// Binding is strict: a disabled trace, a missing trace file or no
	// successful line for the tags fails the call instead of being ignored.
	bind := llm.BindTraceArtifacts
	if required {
		bind = llm.BindRequiredTraceArtifacts
	}
	if err := bind(in.TraceTags, art); err != nil {
		return fmt.Errorf("trace_bind_failed: %w", err)
	}
	return nil
}

type sessionSliceAuditKey struct{}

type sessionSliceAudit struct {
	mu           sync.Mutex
	witness      llm.InputWitness
	bytes        int
	entries      []llm.SliceAuditEntry
	anyTruncated bool
}

// WithSessionSliceAudit attaches a concurrency-safe L2 slice audit collector to ctx.
func WithSessionSliceAudit(ctx context.Context) context.Context {
	return context.WithValue(ctx, sessionSliceAuditKey{}, &sessionSliceAudit{})
}

func recordSessionSlice(ctx context.Context, res repokernel.SliceResult) error {
	sa, ok := ctx.Value(sessionSliceAuditKey{}).(*sessionSliceAudit)
	if !ok || sa == nil {
		return nil
	}
	entries, tr := res.AuditEntries()
	sa.mu.Lock()
	defer sa.mu.Unlock()
	if len(sa.entries)+len(entries) > 4096 {
		return errors.New("SLICE_AUDIT_LIMIT")
	}
	if llm.WitnessEnabled() && len(entries) > 0 {
		var input llm.InputWitness
		res.AppendWitness(&input)
		total := sa.bytes
		for digest, source := range input.Blobs {
			if _, exists := sa.witness.Blobs[digest]; !exists {
				total += len(source)
			}
		}
		if total > 64<<20 || len(input.Entries) != len(entries) {
			return errors.New("SLICE_WITNESS_LIMIT")
		}
		if sa.witness.Blobs == nil {
			sa.witness.Blobs = map[string][]byte{}
		}
		maps.Copy(sa.witness.Blobs, input.Blobs)
		sa.witness.Entries = append(sa.witness.Entries, input.Entries...)
		sa.bytes = total
	}
	sa.entries = append(sa.entries, entries...)
	if tr {
		sa.anyTruncated = true
	}
	return nil
}

// SessionSliceAudit returns the normalized llm.TraceAudit aggregated from all
// repo_slice calls made in the current L2 MCP session.
func SessionSliceAudit(ctx context.Context) llm.TraceAudit {
	sa, ok := ctx.Value(sessionSliceAuditKey{}).(*sessionSliceAudit)
	if !ok || sa == nil {
		return llm.NotApplicableSliceAudit()
	}
	sa.mu.Lock()
	defer sa.mu.Unlock()
	audit := llm.BuildSliceAudit(sa.entries, sa.anyTruncated)
	if len(sa.witness.Entries) > 0 {
		audit.Witness = &llm.InputWitness{Entries: slices.Clone(sa.witness.Entries), Blobs: maps.Clone(sa.witness.Blobs)}
	}
	return llm.NormalizeTraceAudit(audit)
}
