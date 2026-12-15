package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

const (
	ServerName                  = "persona-asset-kernel"
	ServerVersion               = "0.3.12"
	ProtocolVersion             = "2024-11-05"
	CodeControlPlaneLeakBlocked = "CONTROL_PLANE_LEAK_BLOCKED"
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
	sidecarWorker SidecarWorker
	sidecarGate   *redaction.Gate
	breaker       *redactionBreaker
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

// NewServer constructs the 2-tool lightweight Sidecar MCP server exposing ONLY
// `list_assets` and `l2_worker_run`.
func NewServer(cfg *config.Config, docs *dockernel.Kernel, repo *repokernel.Kernel, worker SidecarWorker) *Server {
	if cfg == nil {
		cfg = config.Default()
	}
	hosts := append(slices.Clone(cfg.Domains.ControlledHosts), cfg.Domains.DocumentHosts...)
	s := &Server{
		cfg:           cfg,
		docs:          docs,
		repo:          repo,
		sidecarWorker: worker,
		sidecarGate: redaction.New(redaction.Config{
			ForbiddenHosts:          hosts,
			ForbiddenRawIdentifiers: slices.Clone(cfg.Domains.Secrets()),
			CustomPatterns:          cfg.Sidecar.CustomRedactionPatterns,
			StrictLegacySlash:       cfg.Sidecar.StrictLegacySlash,
		}),
	}
	s.breaker = newRedactionBreaker(cfg.Sidecar.RedactionBreakerThreshold,
		time.Duration(cfg.Sidecar.RedactionBreakerCooldownSeconds)*time.Second)
	s.tools = s.buildSidecarTools()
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

// MaxSessionInflightCalls bounds concurrently running tools/call requests on
// one session. When it is reached the session stops reading until a call
// finishes, so a flooding client is back-pressured instead of spawning work.
const MaxSessionInflightCalls = 16

// ServeStdio serves newline-delimited JSON-RPC 2.0 MCP requests over reader/writer.
// The session tier is chosen by the operator that spawned the process.
//
// tools/call requests that carry an id run concurrently, so independent
// l2_worker_run calls issued in one turn overlap instead of queueing behind
// each other. Every other message (initialize, tools/list, ping,
// notifications, parse errors) is answered inline before the next line is
// read, which keeps the handshake ahead of any call. doc and code runs on the
// same asset are writes, so they still run one after another in arrival
// order, exactly as on a serial session. Response frames are
// written whole under one lock. When the input ends, in-flight calls finish
// and their responses are still written; when ctx is cancelled or the output
// fails, in-flight calls are cancelled. ServeStdio returns only after every
// call it started has returned.
func (s *Server) ServeStdio(ctx context.Context, caller tier.Tier, r io.Reader, w io.Writer) (result error) {
	if _, ok := ctx.Value(sessionKey{}).(*session); !ok {
		ctx = withSession(ctx)
	}
	sess := ctx.Value(sessionKey{}).(*session)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)

	callCtx, cancelCalls := context.WithCancel(ctx)
	var (
		encMu    sync.Mutex
		enc      = json.NewEncoder(w)
		writeErr error
		calls    sync.WaitGroup
		slots    = make(chan struct{}, MaxSessionInflightCalls)
		// writeTail holds, per asset, the completion signal of the last
		// queued write; only the reading loop touches it.
		writeTail = map[string]chan struct{}{}
	)
	write := func(resp *rpcResponse) error {
		encMu.Lock()
		defer encMu.Unlock()
		if writeErr == nil {
			writeErr = enc.Encode(resp)
		}
		return writeErr
	}
	defer func() {
		if result != nil {
			cancelCalls()
		}
		calls.Wait()
		cancelCalls()
		encMu.Lock()
		if result == nil {
			result = writeErr
		}
		encMu.Unlock()
	}()

	for sc.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			if err := write(parseErrorResponse()); err != nil {
				return err
			}
			continue
		}
		if req.Method == "notifications/cancelled" {
			sess.cancelCall(cancelledRequestID(req.Params))
		}
		if req.Method != "tools/call" || len(req.ID) == 0 {
			if resp := s.dispatch(ctx, caller, req); resp != nil {
				if err := write(resp); err != nil {
					return err
				}
			}
			continue
		}

		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return ctx.Err()
		}
		reqCtx, done := sess.startCall(callCtx, canonicalID(req.ID))
		var after <-chan struct{}
		var finished chan struct{}
		if asset := s.writeAsset(req.Params); asset != "" {
			after, finished = writeTail[asset], make(chan struct{})
			writeTail[asset] = finished
		}
		calls.Add(1)
		go func(req rpcRequest) {
			defer calls.Done()
			defer func() { <-slots }()
			defer done()
			if finished != nil {
				defer close(finished)
			}
			if after != nil {
				select {
				case <-after:
				case <-reqCtx.Done():
					if write(requestCancelled(req.ID)) != nil {
						cancelCalls()
					}
					return
				}
			}
			if resp := s.dispatch(reqCtx, caller, req); resp != nil {
				if write(resp) != nil {
					cancelCalls()
				}
			}
		}(req)
	}
	return sc.Err()
}

// writeAsset returns the registered asset a tools/call writes to (an
// l2_worker_run in doc or code mode), or "" for read-only calls.
func (s *Server) writeAsset(params json.RawMessage) string {
	var call struct {
		Name      string `json:"name"`
		Arguments struct {
			Mode     string `json:"mode"`
			AssetRef string `json:"asset_ref"`
		} `json:"arguments"`
	}
	if json.Unmarshal(params, &call) != nil || call.Name != "l2_worker_run" {
		return ""
	}
	mode, ref := strings.TrimSpace(call.Arguments.Mode), strings.TrimSpace(call.Arguments.AssetRef)
	if mode != "doc" && mode != "code" {
		return ""
	}
	_, repo := s.cfg.Domains.RepoRefs[ref]
	_, doc := s.cfg.Domains.DocRefs[ref]
	if !repo && !doc {
		return ""
	}
	return ref
}

// requestCancelled answers a queued write that was cancelled before it ran;
// it consumed no worker call.
func requestCancelled(id json.RawMessage) *rpcResponse {
	return &rpcResponse{JSONRPC: "2.0", ID: id, Result: map[string]any{
		"isError": true,
		"content": []map[string]any{{"type": "text", "text": "REQUEST_CANCELLED"}},
	}}
}

// cancelledRequestID reads the requestId of a notifications/cancelled message.
func cancelledRequestID(params json.RawMessage) string {
	var p struct {
		RequestID json.RawMessage `json:"requestId"`
	}
	if json.Unmarshal(params, &p) != nil || len(p.RequestID) == 0 {
		return ""
	}
	return canonicalID(p.RequestID)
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
	if err := validateUnixSocketPath(socketPath); err != nil {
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

type idleConn struct {
	net.Conn
	idle time.Duration
	sess *session
}

// Read waits at most idle for the next request. The wait is extended while a
// tool call is running and restarts when the last one finishes, so only the
// gap after the last response counts as idle.
func (c idleConn) Read(p []byte) (int, error) {
	deadline := time.Now().Add(c.idle)
	for {
		if err := c.Conn.SetReadDeadline(deadline); err != nil {
			return 0, err
		}
		n, err := c.Conn.Read(p)
		var timeout net.Error
		if n > 0 || c.sess == nil || !errors.As(err, &timeout) || !timeout.Timeout() {
			return n, err
		}
		busy, lastDone := c.sess.activity()
		switch {
		case busy:
			deadline = time.Now().Add(c.idle)
		case time.Since(lastDone) < c.idle:
			deadline = lastDone.Add(c.idle)
		default:
			return n, err
		}
	}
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
					sctx := withSession(ctx)
					defer wg.Done()
					defer func() {
						connMu.Lock()
						delete(conns, c)
						active[tl.Tier]--
						connMu.Unlock()
						_ = c.Close()
					}()
					sess := sctx.Value(sessionKey{}).(*session)
					_ = s.ServeStdio(sctx, tl.Tier, idleConn{Conn: c, idle: s.idle(), sess: sess}, c)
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
		return parseErrorResponse()
	}
	return s.dispatch(ctx, caller, req)
}

func parseErrorResponse() *rpcResponse {
	return &rpcResponse{
		JSONRPC: "2.0",
		Error:   &rpcError{Code: -32700, Message: "parse error"},
	}
}

func (s *Server) dispatch(ctx context.Context, caller tier.Tier, req rpcRequest) *rpcResponse {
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
			result["instructions"] = sidecarInitializeInstructions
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

	if caller == tier.L1 && (s.rawRequest(call.Arguments) || claimsRawAsset(call.Arguments)) {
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
			if message == "INVALID_ARGUMENTS" {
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
		return rpcErr(id, -32003, CodeControlPlaneLeakBlocked, nil)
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
			if requestPath.MatchString(value) || matchesEnterpriseHost(value) || bridgeRawToken.MatchString(value) ||
				slices.ContainsFunc(hosts, func(host string) bool {
					return host != "" && strings.Contains(lower, strings.ToLower(host))
				}) {
				return true
			}
		}
	}
}

func retryWithRefs(id json.RawMessage) *rpcResponse {
	const hint = "Remove host paths, links, host names and credentials from text. Retry with a registered asset_ref from list_assets and relative file names."
	return &rpcResponse{JSONRPC: "2.0", ID: id, Result: map[string]any{
		"isError":           true,
		"content":           []map[string]any{{"type": "text", "text": errRawIdentifier.Error()}},
		"structuredContent": map[string]any{"code": errRawIdentifier.Error(), "recoverable": true, "hint": hint},
	}}
}

var unsafeMetadata = regexp.MustCompile("```" + `|(?im)^(?:diff --git |@@ -|--- [ab]/|\+\+\+ [ab]/)|-----BEGIN [A-Z ]*PRIVATE\s+KEY-----|\b(?:bearer\s+\S+|(?:access[_-]?token|token|password|api[_-]?key|secret)\s*[:=]\s*\S+|(?:sk-|ghp_|github_pat_)[a-z0-9_-]{8,}|eyJ[a-z0-9_-]{6,}\.)|://[^\s/]+:[^\s/]+@|\b(?:func|def|class)\s+[^{}\n]+\{`)

// l1DeniedSidecar matches URLs and SCP-style Git remotes while delegating
// absolute-path detection to redaction.HasHostAbsolutePath (CJK slash-safe).
var l1DeniedSidecar = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://|\b[a-z0-9._-]+@[a-z0-9.-]+:[a-z0-9_.~/-]`)

// SetSidecarGate overrides the OutboundRedactionGate backstop on the server.
func (s *Server) SetSidecarGate(g *redaction.Gate) {
	s.sidecarGate = g
}

// leaksToL1 is the deterministic outbound backstop for every L1 response.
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
		pathOrURLDenied := redaction.HasHostAbsolutePath(value) || l1DeniedSidecar.MatchString(value)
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

var (
	errRawIdentifier = errors.New("ASSET_RAW_IDENTIFIER_DENIED")
	errRefUnknown    = errors.New("ASSET_REF_UNKNOWN")
)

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

// decodeArgs decodes tool arguments strictly: unknown fields are rejected.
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

func (s *Server) allowDoc(id string) bool {
	return id != "" && strings.TrimSpace(id) == id && slices.Contains(s.cfg.Domains.ControlledDocs, id)
}

var controlAndDomain = []tier.Tier{tier.L1, tier.L2}

func obj(required []string, props map[string]any) map[string]any {
	return map[string]any{
		"type":                 "object",
		"required":             required,
		"properties":           props,
		"additionalProperties": false,
	}
}

var strT = map[string]any{"type": "string"}

func spec(name, desc string, schema map[string]any) map[string]any {
	return map[string]any{"name": name, "description": desc, "inputSchema": schema}
}

type sessionKey struct{}

// session carries per-connection argument repair state, the per-session
// Sidecar worker call counter and the tools/call requests in flight.
type session struct {
	mu          sync.Mutex
	lastProblem string
	repeats     int
	workerCalls int
	inflight    map[string][]*inflightCall
	running     int
	lastDone    time.Time
}

type inflightCall struct {
	cancel context.CancelFunc
}

// startCall registers a running tools/call under its request id and returns
// its context plus the function that must run when the call returns.
func (sess *session) startCall(ctx context.Context, id string) (context.Context, func()) {
	ctx, cancel := context.WithCancel(ctx)
	call := &inflightCall{cancel: cancel}
	sess.mu.Lock()
	if sess.inflight == nil {
		sess.inflight = map[string][]*inflightCall{}
	}
	sess.inflight[id] = append(sess.inflight[id], call)
	sess.running++
	sess.mu.Unlock()
	return ctx, func() {
		cancel()
		sess.mu.Lock()
		defer sess.mu.Unlock()
		calls := slices.DeleteFunc(sess.inflight[id], func(c *inflightCall) bool { return c == call })
		if len(calls) == 0 {
			delete(sess.inflight, id)
		} else {
			sess.inflight[id] = calls
		}
		sess.running--
		sess.lastDone = time.Now()
	}
}

// cancelCall cancels every running tools/call with the given request id.
func (sess *session) cancelCall(id string) {
	if id == "" {
		return
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	for _, call := range sess.inflight[id] {
		call.cancel()
	}
}

// activity reports whether a tools/call is running and when the last one ended.
func (sess *session) activity() (bool, time.Time) {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.running > 0, sess.lastDone
}

// withSession attaches a fresh per-connection session to ctx.
func withSession(ctx context.Context) context.Context {
	return context.WithValue(ctx, sessionKey{}, &session{})
}
