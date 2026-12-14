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
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/assertion"
	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/packet"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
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
	cfg           *config.Config
	docs          *dockernel.Kernel
	repo          *repokernel.Kernel
	tools         []toolDef
	sidecarMode   bool
	sidecarWorker SidecarWorker
	sidecarGate   *redaction.Gate
	// idleTimeout overrides DefaultIdleTimeout when positive (tests).
	idleTimeout time.Duration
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
	if _, ok := ctx.Value(sessionKey{}).(*session); !ok {
		ctx = withSession(ctx)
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

// MaxTierConnections bounds open sessions per tier: each socket has its own
// pool, so a saturated L1 cannot starve L2.
const MaxTierConnections = 64

// DefaultIdleTimeout closes a session that sends nothing for this long. It
// bounds waiting for the next request only; a running tool call is not timed.
const DefaultIdleTimeout = 15 * time.Minute

// idleConn arms a read deadline before every read.
type idleConn struct {
	net.Conn
	idle time.Duration
}

func (c idleConn) Read(p []byte) (int, error) {
	if err := c.Conn.SetReadDeadline(time.Now().Add(c.idle)); err != nil {
		return 0, err
	}
	return c.Conn.Read(p)
}

func (s *Server) idle() time.Duration {
	if s.idleTimeout > 0 {
		return s.idleTimeout
	}
	return DefaultIdleTimeout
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
		conns  = map[net.Conn]tier.Tier{}
		active = map[tier.Tier]int{}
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
				if ctx.Err() != nil || active[tl.Tier] >= MaxTierConnections {
					connMu.Unlock()
					_ = conn.Close()
					continue
				}
				conns[conn] = tl.Tier
				active[tl.Tier]++
				connMu.Unlock()
				wg.Add(1)
				go func(c net.Conn) {
					defer wg.Done()
					defer func() {
						connMu.Lock()
						delete(conns, c)
						active[tl.Tier]--
						connMu.Unlock()
						_ = c.Close()
					}()
					_ = s.ServeStdio(ctx, tl.Tier, idleConn{Conn: c, idle: s.idle()}, c)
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

const l1InitializeInstructions = "Asset Kernel L1 rules: use only registered repo_ref and doc_ref handles from tools/list, never directory names, worktree names, package names, absolute paths, tilde paths, links, or host names in any field or free text. On repo_review_packet, repo_outline, repo_tree, repo_verify_gate, and repo_exec_packet, keep repo_ref strictly to a registered handle from tools/list and put subdirectories or files in subpath or paths. Never start any path, route, or fragment with a leading slash. For repo_tree at the repository root, omit subpath completely; never pass dot or dot-slash segments. For documents, inspect doc_meta and doc_outline with slots=true before and after doc_exec_packet, always pass expected_revision, avoid protected or read_only sections and parent-child overlap, and verify doc_summary craft_checks_passed and card counts before concluding."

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
		result := map[string]any{
			"protocolVersion": ProtocolVersion,
			"capabilities": map[string]any{
				"tools": map[string]any{"listChanged": false},
			},
			"serverInfo": map[string]any{
				"name":    ServerName,
				"version": ServerVersion,
			},
		}
		if caller == tier.L1 {
			if s.sidecarMode {
				result["instructions"] = sidecarInitializeInstructions
			} else {
				result["instructions"] = l1InitializeInstructions
			}
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  result,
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
		if caller == tier.L1 {
			return rpcErr(id, CodeUnknownTool, "unknown tool", nil)
		}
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

	if caller == tier.L1 && s.rawRequest(call.Arguments) {
		return retryWithRefs(id)
	}
	if caller == tier.L1 && claimsRawAsset(call.Arguments) {
		return retryWithRefs(id)
	}
	if caller == tier.L1 {
		if problem := s.checkArguments(def, call.Arguments); problem != nil {
			return problem.response(ctx, id, def.name)
		}
	}
	resObj, err := def.handler(ctx, caller, call.Arguments)
	if err != nil {
		if caller == tier.L1 && errors.Is(err, errRawIdentifier) {
			return retryWithRefs(id)
		}
		message := err.Error()
		if caller == tier.L1 {
			message = l1ErrorCode(message)
			if message == "INVALID_ARGUMENTS" || message == "ASSERTION_INVALID" {
				return (&argumentProblem{Code: message, Field: "arguments", Reason: "CHECK_SCHEMA", Allowed: propertyNames(def.spec["inputSchema"].(map[string]any))}).response(ctx, id, def.name)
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

	recordProblem(ctx, "")
	payload, err := json.Marshal(resObj)
	if err != nil {
		return rpcErr(id, -32603, "marshal tool output failed", nil)
	}
	if caller == tier.L1 && s.leaksToL1(payload) {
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

// requestPath uses an ASCII boundary so an absolute path glued to CJK text,
// as in 查看/data00/..., is still refused.
var requestPath = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_.~-])(?:/(?:home|Users|data\d*|tmp|var|etc|opt|srv|usr|root|private|Volumes|proc|run|mnt|dev|sys|media|boot)(?:/|$)|~/|[a-z]:[/\\]|\\\\[^\\\s]+\\)|://|\b[a-z0-9._-]+@[a-z0-9.-]+:[a-z0-9_.~/-]`)

func (s *Server) rawRequest(args json.RawMessage) bool {
	hosts := append(slices.Clone(s.cfg.Domains.ControlledHosts), s.cfg.Domains.DocumentHosts...)
	for _, secret := range s.cfg.Domains.Secrets() {
		if len(secret) >= 4 {
			hosts = append(hosts, secret)
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(args))
	for {
		token, err := decoder.Token()
		if err != nil {
			return err != io.EOF
		}
		if value, ok := token.(string); ok {
			lower := strings.ToLower(value)
			if requestPath.MatchString(value) || slices.ContainsFunc(hosts, func(host string) bool {
				return host != "" && strings.Contains(lower, strings.ToLower(host))
			}) {
				return true
			}
		}
	}
}

func retryWithRefs(id json.RawMessage) *rpcResponse {
	const hint = "Remove paths, links and host names from text. Retry with repo_ref or doc_ref and relative file names."
	return &rpcResponse{JSONRPC: "2.0", ID: id, Result: map[string]any{
		"isError":           true,
		"content":           []map[string]any{{"type": "text", "text": errRawIdentifier.Error()}},
		"structuredContent": map[string]any{"code": errRawIdentifier.Error(), "recoverable": true, "hint": hint},
	}}
}

var unsafeMetadata = regexp.MustCompile("```" + `|(?im)^(?:diff --git |@@ -|--- [ab]/|\+\+\+ [ab]/)|-----BEGIN [A-Z ]*PRIVATE\s+KEY-----|\b(?:bearer\s+\S+|(?:access[_-]?token|token|password|api[_-]?key|secret)\s*[:=]\s*\S+|(?:sk-|ghp_|github_pat_)[a-z0-9_-]{8,}|eyJ[a-z0-9_-]{6,}\.)|://[^\s/]+:[^\s/]+@|\b(?:func|def|class)\s+[^{}\n]+\{`)

// l1Denied matches what never crosses to L1 even inside allowed fields:
// absolute local paths, URLs of any scheme and SCP-style Git remotes.
var l1Denied = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_.~-])(?:~?/|[a-z]:\\)[A-Za-z0-9_.@+-]+[/\\]|[a-z][a-z0-9+.-]*://|\b[a-z0-9._-]+@[a-z0-9.-]+:[a-z0-9_.~/-]`)

// l1DeniedSidecar matches URLs and SCP-style Git remotes while delegating
// absolute-path detection to redaction.HasHostAbsolutePath (CJK slash-safe).
var l1DeniedSidecar = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://|\b[a-z0-9._-]+@[a-z0-9.-]+:[a-z0-9_.~/-]`)

// SetSidecarGate attaches an OutboundRedactionGate backstop for Sidecar mode.
func (s *Server) SetSidecarGate(g *redaction.Gate) {
	s.sidecarGate = g
}

// leaksToL1 is the outbound backstop for every L1 response: it rejects
// source and credential markers, absolute paths, URLs, Git remotes and any
// configured raw identifier (controlled roots, document and folder IDs,
// controlled Git hosts, document hosts), case-insensitively.
func (s *Server) leaksToL1(payload []byte) bool {
	secrets := s.cfg.Domains.Secrets()
	decoder := json.NewDecoder(bytes.NewReader(payload))
	for {
		token, err := decoder.Token()
		if err != nil {
			return err != io.EOF
		}
		value, ok := token.(string)
		if !ok {
			continue
		}
		lower := strings.ToLower(value)
		pathOrURLDenied := false
		if s.sidecarMode {
			pathOrURLDenied = redaction.HasHostAbsolutePath(value) || l1DeniedSidecar.MatchString(value)
		} else {
			pathOrURLDenied = l1Denied.MatchString(value)
		}
		if unsafeMetadata.MatchString(value) || pathOrURLDenied ||
			slices.ContainsFunc(secrets, func(secret string) bool { return len(secret) >= 4 && strings.Contains(lower, strings.ToLower(secret)) }) {
			return true
		}
	}
}

var errorCode = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,63}$`)

// l1ErrorCode reduces an error to its leading machine code. Messages,
// arguments, paths and provider output stay in-domain.
func l1ErrorCode(message string) string {
	head, _, _ := strings.Cut(message, ":")
	head, _, _ = strings.Cut(strings.TrimSpace(head), "(")
	switch {
	case head == "invalid_arguments":
		return "INVALID_ARGUMENTS"
	case errorCode.MatchString(head):
		return head
	}
	return "KERNEL_ERROR"
}

type refKey struct{}

// assetRefs are the logical handles a shared-tool call named.
type assetRefs struct{ repo, doc string }

var (
	errRawIdentifier = errors.New("ASSET_RAW_IDENTIFIER_DENIED")
	errRefUnknown    = errors.New("ASSET_REF_UNKNOWN")
)

// withRefs accepts only logical handles on a shared tool: repo_ref and doc_ref
// resolve in-domain to a worktree path or controlled document ID before the
// kernel sees the request. Raw identifiers are refused on both transports.
func (s *Server) withRefs(h toolHandler) toolHandler {
	return func(ctx context.Context, caller tier.Tier, args json.RawMessage) (any, error) {
		var top map[string]json.RawMessage
		if err := json.Unmarshal(args, &top); err != nil {
			return nil, fmt.Errorf("invalid_arguments: %v", err)
		}
		for key := range top {
			if strings.EqualFold(key, "worktree") || strings.EqualFold(key, "doc_id") {
				return nil, errRawIdentifier
			}
		}
		var refs assetRefs
		if raw, ok := top["repo_ref"]; ok {
			_ = json.Unmarshal(raw, &refs.repo)
			root, found := s.cfg.Domains.RepoPath(refs.repo)
			if !found {
				return nil, errRefUnknown
			}
			delete(top, "repo_ref")
			top["worktree"], _ = json.Marshal(root)
		}
		if raw, ok := top["doc_ref"]; ok {
			_ = json.Unmarshal(raw, &refs.doc)
			id, found := s.cfg.Domains.DocID(refs.doc)
			if !found || !s.allowDoc(id) {
				return nil, errRefUnknown
			}
			delete(top, "doc_ref")
			top["doc_id"], _ = json.Marshal(id)
		}
		resolved, err := json.Marshal(top)
		if err != nil {
			return nil, err
		}
		return h(context.WithValue(ctx, refKey{}, refs), caller, resolved)
	}
}

func refsOf(ctx context.Context) assetRefs {
	refs, _ := ctx.Value(refKey{}).(assetRefs)
	return refs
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
	strT = map[string]any{"type": "string"}
	// subpathT advertises exactly the relative shape that survives the
	// transport boundary: named segments, optionally dot-prefixed, and no
	// segment that is only a dot or only two dots. It is published for the
	// caller to compose against; the kernel itself still resolves ".", "./"
	// and an omitted value to the repository root, so a root listing spelled
	// any of those ways is answered rather than refused.
	subpathT = map[string]any{"type": "string",
		"pattern":     `^\.?[A-Za-z0-9_][A-Za-z0-9_.@+-]*(?:/\.?[A-Za-z0-9_][A-Za-z0-9_.@+-]*)*/?$`,
		"description": "Relative directory path, for example internal/llm. Omit the field entirely for the repository root."}
	// repoRefT publishes the same shape the transport boundary accepts: the
	// registered handle on its own, or the handle followed by a relative path
	// of named segments. A handle with a bare trailing slash or a dot segment
	// is refused in transit even though it means the repository root, so the
	// root is spelled as the handle alone.
	repoRefT = map[string]any{"type": "string",
		"pattern": `^[^/]+(?:/\.?[A-Za-z0-9_][A-Za-z0-9_.@+-]*(?:/\.?[A-Za-z0-9_][A-Za-z0-9_.@+-]*)*/?)?$`,
		"description": "Registered repo handle, optionally followed by a relative path such as handle/internal/llm. " +
			"For the whole repository send the handle by itself, with no trailing slash and no dot segment."}
	intT    = map[string]any{"type": "integer"}
	strList = map[string]any{"type": "array", "items": strT}
	objList = map[string]any{"type": "array", "items": map[string]any{"type": "object"}}
)

func spec(name, desc string, schema map[string]any) map[string]any {
	return map[string]any{"name": name, "description": desc, "inputSchema": schema}
}

func (s *Server) buildTools() []toolDef {
	presets := s.gateSchema()
	gates := objectList([]string{"id", "command"}, map[string]any{"id": strT, "command": presets, "timeout_seconds": map[string]any{"type": "integer", "minimum": 0, "maximum": 180}, "byproduct_globs": strList})
	if example := s.gateExample(); example != "" {
		gates["description"] = "Example: " + example
	}
	contractProps := map[string]any{
		"must_change":      objectList([]string{"id", "path"}, map[string]any{"id": strT, "path": strT, "pattern": strT}),
		"must_not":         objectList([]string{"id"}, map[string]any{"id": strT, "path_glob": strT, "pattern": strT}),
		"invariants":       objectList([]string{"id", "paths"}, map[string]any{"id": strT, "paths": strList, "literal": strT, "pattern": strT, "mode": map[string]any{"type": "string", "enum": []string{packet.InvariantPreserve, packet.InvariantNonDecreasing, packet.InvariantExact}}, "expected": intT}),
		"executable_gates": gates,
	}
	planProps := map[string]any{
		"plan_id":                   strT,
		"pre_registered_assertions": assertionSchema(assertion.DomainRepo, presets),
		"assertions_sha256":         strT,
	}
	repoPacketProps := map[string]any{
		"task_id":            strT,
		"bundle_id":          strT,
		"intent":             strT,
		"repo_ref":           strT,
		"allowed_paths":      strList,
		"spec_ref":           strT,
		"required_gates":     map[string]any{"type": "array", "items": presets},
		"max_turns":          intT,
		"forbidden_patterns": strList,
		"max_diff_lines":     intT,
		"pool":               strT,
	}
	maps.Copy(repoPacketProps, contractProps)
	maps.Copy(repoPacketProps, planProps)
	docPacketProps := map[string]any{
		"expected_revision": strT,
		"task_id":           strT,
		"doc_ref":           strT,
		"intent":            strT,
		"allowed_sections":  strList,
		"max_output_chars":  intT,
		"max_turns":         intT,
		"pool":              strT,
		"must_change":       contractProps["must_change"],
		"must_not":          contractProps["must_not"],
		"invariants":        contractProps["invariants"],
	}
	maps.Copy(docPacketProps, planProps)
	docPacketProps["pre_registered_assertions"] = assertionSchema(assertion.DomainDoc, presets)
	bundleProps := map[string]any{
		"bundle_id":        strT,
		"repo_ref":         strT,
		"required_packets": strList,
		"checkpoints":      map[string]any{"type": "object", "additionalProperties": strT},
		"joint_gates":      gates,
		"invariants":       contractProps["invariants"],
	}
	maps.Copy(bundleProps, planProps)

	tools := []toolDef{
		{
			name:  "doc_outline",
			tiers: controlAndDomain,
			spec: spec("doc_outline", "Document skeleton for a doc_ref with masked headings, section IDs, levels, protected and read_only markers. slots=true counts cards, tables, table rows, max_table_rows, max_table_cols, deep_headings, whiteboard_refs, external_media_refs, fluff_hits, paragraphs, numerals, links, chars and UTF-8 bytes per section for up to 64 sections, plus top-level revision and doc_summary (including first_screen_conclusion and craft_checks_passed). No body text crosses.",
				obj([]string{"doc_ref"}, map[string]any{"doc_ref": strT, "slots": map[string]any{"type": "boolean"}})),
			handler: s.withRefs(func(ctx context.Context, _ tier.Tier, args json.RawMessage) (any, error) {
				var in struct {
					DocID string `json:"doc_id"`
					Slots bool   `json:"slots,omitempty"`
				}
				if err := decodeArgs(args, &in); err != nil {
					return nil, err
				}
				nodes, summary, truncated, err := s.docs.SkeletonSummary(ctx, in.DocID, in.Slots)
				if err != nil {
					return nil, err
				}
				out := map[string]any{"doc_ref": refsOf(ctx).doc, "sections": nodes, "slots_truncated": truncated}
				if summary != nil {
					out["doc_summary"] = summary
					if summary.Revision != "" {
						out["revision"] = summary.Revision
					}
				}
				return out, nil
			}),
		},
		{
			name:  "doc_meta",
			tiers: controlAndDomain,
			spec: spec("doc_meta", "0-LLM document metadata for a doc_ref: masked title, type, revision and write capabilities. Links, folders and document tokens stay in-domain.",
				obj([]string{"doc_ref"}, map[string]any{"doc_ref": strT})),
			handler: s.withRefs(func(ctx context.Context, _ tier.Tier, args json.RawMessage) (any, error) {
				var in struct {
					DocID string `json:"doc_id"`
				}
				if err := decodeArgs(args, &in); err != nil {
					return nil, err
				}
				meta, err := s.docs.PublicMeta(ctx, in.DocID)
				if err != nil {
					return nil, err
				}
				out := map[string]any{"doc_ref": refsOf(ctx).doc, "meta": meta}
				if meta.Revision != "" {
					out["revision"] = meta.Revision
				}
				return out, nil
			}),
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
			spec: spec("doc_exec_packet", "Bounded inner-LLM execution packet over explicit allowed_sections with char caps (default 16000, max 32000) and an acceptance contract (must_change, must_not, invariants). Always pass expected_revision from doc_meta so writes commit instead of DOC_DRAFT_ONLY, exclude protected/read_only sections, and do not mix parent and descendant sections in one packet (DOC_TARGETS_OVERLAP). The inner editor receives read-only context from the rest of the document (including protected data sections) to keep facts and numbers consistent. Returns a ControlPlaneReceipt with revision and craft/card gate_summary.",
				obj([]string{"doc_ref", "intent", "allowed_sections"}, docPacketProps)),
			handler: s.withRefs(func(ctx context.Context, caller tier.Tier, args json.RawMessage) (any, error) {
				var in dockernel.DocExecPacketRequest
				if err := decodeArgs(args, &in); err != nil {
					return nil, err
				}
				if !s.allowDoc(in.DocID) || !s.allowPool(caller, in.Pool) {
					return nil, errTargetDenied
				}
				in.Registrant = string(caller)
				return s.docs.ExecPacket(ctx, in), nil
			}),
		},
		{
			name:  "repo_classify",
			tiers: domainOnly,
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
			spec: spec("repo_tree", "List bounded repository-relative tree entries. Use the registered repo_ref unchanged. To list the repository root, send no subpath field at all. To list a directory, send its plain relative path such as internal/llm. A dot-prefixed name such as .github is a normal path; a segment that is only a dot or only two dots is not a path and is refused in transit, so never write subpath as \".\", \"./\" or an empty string.",
				obj([]string{"repo_ref"}, map[string]any{"repo_ref": repoRefT, "subpath": subpathT, "max_depth": intT, "max_entries": intT})),
			handler: s.withRefs(func(ctx context.Context, _ tier.Tier, args json.RawMessage) (any, error) {
				var in repokernel.TreeRequest
				if err := decodeArgs(args, &in); err != nil {
					return nil, err
				}
				tree, err := s.repo.Tree(ctx, in)
				if err != nil {
					return nil, err
				}
				return map[string]any{"repo_ref": refsOf(ctx).repo, "entries": tree.Entries, "truncated": tree.Truncated}, nil
			}),
		},
		{
			name:  "repo_outline",
			tiers: controlAndDomain,
			spec: spec("repo_outline", "0-LLM deterministic symbol outline for up to 32 files: symbol name, kind and line anchors; Go entries add the signature (receiver, parameters, results) and callee names. Bodies, constant values, comments and source lines are never returned.",
				obj([]string{"repo_ref", "paths"}, map[string]any{"repo_ref": repoRefT, "paths": strList})),
			handler: s.withRefs(func(ctx context.Context, _ tier.Tier, args json.RawMessage) (any, error) {
				var in repokernel.OutlineRequest
				if err := decodeArgs(args, &in); err != nil {
					return nil, err
				}
				return s.repo.Outline(ctx, in)
			}),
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
				return s.repo.Slice(ctx, caller, in)
			},
		},
		{
			name:  "repo_verify_gate",
			tiers: controlAndDomain,
			spec: spec("repo_verify_gate", "0-LLM deterministic primitive: run a server gate preset and return exit_code, rule_codes and an abstract diagnostic (category, preset, rule code, failed-test count, relative location); declared byproduct paths are cleaned after the run.",
				obj([]string{"repo_ref", "gate"}, map[string]any{"repo_ref": repoRefT, "gate": presets, "timeout_seconds": map[string]any{"type": "integer", "minimum": 0, "maximum": 180}, "byproduct_globs": strList})),
			handler: s.withRefs(func(ctx context.Context, _ tier.Tier, args json.RawMessage) (any, error) {
				var in repokernel.VerifyGateRequest
				if err := decodeArgs(args, &in); err != nil {
					return nil, err
				}
				return s.repo.VerifyGate(ctx, in)
			}),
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
				obj([]string{"intent", "repo_ref", "allowed_paths"}, repoPacketProps)),
			handler: s.withRefs(func(ctx context.Context, caller tier.Tier, args json.RawMessage) (any, error) {
				var in repokernel.RepoExecPacketRequest
				if err := decodeArgs(args, &in); err != nil {
					return nil, err
				}
				if !s.allowPool(caller, in.Pool) {
					return nil, errTargetDenied
				}
				in.Registrant = string(caller)
				return s.repo.ExecPacket(ctx, in), nil
			}),
		},
		{
			name:  "repo_bundle_close",
			tiers: controlAndDomain,
			spec: spec("repo_bundle_close", "Cross-packet joint gate: verify every required packet of a bundle passed, then run joint_gates, joint invariants and an optional pre-registered plan against the bundle base revision; returns a ControlPlaneReceipt.",
				obj([]string{"bundle_id", "repo_ref", "required_packets"}, bundleProps)),
			handler: s.withRefs(func(ctx context.Context, caller tier.Tier, args json.RawMessage) (any, error) {
				var in repokernel.BundleCloseRequest
				if err := decodeArgs(args, &in); err != nil {
					return nil, err
				}
				in.Registrant = string(caller)
				return s.repo.CloseBundle(ctx, in), nil
			}),
		},
		{
			name:  "repo_review_packet",
			tiers: controlAndDomain,
			spec: spec("repo_review_packet", "Read-only evidence for up to 32 relative files. Set repo_ref strictly to one of the registered handles listed in its schema (never a guessed repo, worktree, package, or directory name; put target files or subdirectories in paths). Put the full question and relevant search terms in intent. Answer from facts (up to 16, each with path, line, optional symbol or relative route, and a paraphrased fact). Cite anchors and distinguish inference from observation. Issues carry P0-P3 grades, rule codes, impact_class, rule_family, affected_symbols (kinds) and cross_file_ref_count. P0/P1 block with REVIEW_BLOCKING. No source or diff.",
				obj([]string{"repo_ref", "intent", "paths"}, map[string]any{"repo_ref": repoRefT, "task_id": strT, "intent": strT, "paths": strList, "pool": strT})),
			handler: s.withRefs(func(ctx context.Context, caller tier.Tier, args json.RawMessage) (any, error) {
				var in repokernel.ReviewPacketRequest
				if err := decodeArgs(args, &in); err != nil {
					return nil, err
				}
				if !s.allowPool(caller, in.Pool) {
					return nil, errTargetDenied
				}
				return s.repo.ReviewPacket(ctx, in), nil
			}),
		},
		{
			name:  "assertion_register",
			tiers: controlAndDomain,
			spec: spec("assertion_register", "0-LLM: pre-register machine-checked acceptance assertions for a plan_id bound to one repo_ref or doc_ref. Registration is append-only: a later call under the plan cannot alter or drop them. Assertions name units, server gate presets, symbols, patterns or literals, never commands. Example: {\"plan_id\":\"p1\",\"domain\":\"doc\",\"doc_ref\":\"target_doc\",\"pre_registered_assertions\":[{\"id\":\"a1\",\"kind\":\"revision_advanced\"},{\"id\":\"a2\",\"kind\":\"unit_changed\",\"units\":[\"blk_001\"]}]}. Returns counts and the assertions_sha256 fingerprint.",
				obj([]string{"plan_id", "domain", "pre_registered_assertions"}, map[string]any{
					"plan_id":                   strT,
					"domain":                    map[string]any{"type": "string", "enum": []string{assertion.DomainRepo, assertion.DomainDoc}},
					"repo_ref":                  strT,
					"doc_ref":                   strT,
					"pre_registered_assertions": assertionSchema("", presets),
				})),
			handler: s.withRefs(func(ctx context.Context, caller tier.Tier, args json.RawMessage) (any, error) {
				var in struct {
					Domain   string `json:"domain"`
					Worktree string `json:"worktree,omitempty"`
					DocID    string `json:"doc_id,omitempty"`
					assertion.Request
				}
				if err := decodeArgs(args, &in); err != nil {
					return nil, err
				}
				if in.AssertionsSHA256 != "" {
					return nil, errors.New("invalid_arguments: assertions_sha256 is returned, not supplied")
				}
				in.Registrant = string(caller)
				var rec assertion.Record
				var created bool
				var err error
				switch {
				case in.Domain == assertion.DomainDoc && in.Worktree == "":
					if !s.allowDoc(in.DocID) {
						return nil, errTargetDenied
					}
					rec, created, err = s.docs.RegisterPlan(ctx, in.DocID, in.Request)
				case in.Domain == assertion.DomainRepo && in.DocID == "":
					rec, created, err = s.repo.RegisterPlan(ctx, in.Worktree, in.Request)
				default:
					return nil, errors.New("invalid_arguments: domain repo needs repo_ref, domain doc needs doc_ref")
				}
				if err != nil {
					// Registry and validation details stay in-domain; kernel
					// refusals are already bare codes.
					code := assertion.Code(err)
					if code == assertion.ErrRegistry.Error() && !errors.Is(err, assertion.ErrRegistry) {
						code = err.Error()
					}
					return nil, errors.New(code)
				}
				required := 0
				for _, a := range rec.Assertions {
					if !a.Optional {
						required++
					}
				}
				return map[string]any{
					"plan_id": rec.PlanID, "domain": rec.Domain, "created": created,
					"assertions": len(rec.Assertions), "required": required, "assertions_sha256": rec.Fingerprint,
				}, nil
			}),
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
	for _, tool := range tools {
		if !slices.Contains(tool.tiers, tier.L1) {
			continue
		}
		props := tool.spec["inputSchema"].(map[string]any)["properties"].(map[string]any)
		for _, field := range []string{"repo_ref", "doc_ref"} {
			if _, ok := props[field]; ok {
				props[field] = s.refSchema(field)
			}
		}
		if props["pre_registered_assertions"] != nil {
			tool.spec["description"] = tool.spec["description"].(string) + " Use plan_id with pre_registered_assertions. " + props["pre_registered_assertions"].(schema)["description"].(string) + ". Use exact lowercase names. Content checks and invariants stay within allowed units. Preset names only, never shell commands. On error correct the indicated field before retrying."
		}
	}
	return tools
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

type sessionKey struct{}

// session carries per-connection argument repair state so repeated invalid
// calls get a merged hint, plus the per-session Sidecar worker call counter.
type session struct {
	mu          sync.Mutex
	lastProblem string
	repeats     int
	workerCalls int
}

// withSession attaches a fresh per-connection session to ctx.
func withSession(ctx context.Context) context.Context {
	return context.WithValue(ctx, sessionKey{}, &session{})
}
