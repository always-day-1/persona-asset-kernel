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

	"github.com/always-day-1/persona-asset-kernel/internal/auditlog"
	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
	"github.com/always-day-1/persona-asset-kernel/internal/version"
)

const (
	ServerName                  = "persona-asset-kernel"
	ServerVersion               = version.Version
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
	security      *auditlog.Logger
	// idleTimeout overrides DefaultIdleTimeout when positive (tests).
	idleTimeout time.Duration
	// writeTimeout overrides the per-frame response write deadline (tests).
	writeTimeout time.Duration
	// drainTimeout overrides the bounded EOF drain wait (tests).
	drainTimeout time.Duration
	// drainGrace overrides the post-cancel cleanup grace (tests).
	drainGrace time.Duration
	// bridgeBudgets keys stable bridge instance ids (sent in initialize
	// params.clientInfo.bridgeInstanceId) to the shared per-instance worker
	// budget, so reconnects on a fresh connection do not reset the budget.
	bridgeBudgets sync.Map
	// docListTimeout bounds one doc's Meta+Skeleton enrichment in list_assets
	// full view. Zero uses defaultDocListEnrichTimeout; tests shorten it.
	docListTimeout time.Duration
	// codeChain is the optional per-session, per-asset code-chain time
	// admission (see code_chain.go); chainNow overrides its clock (tests).
	codeChain codeChainPolicy
	chainNow  func() time.Time
}

// SetSecurityLogger installs the private structured security event sink.
func (s *Server) SetSecurityLogger(l *auditlog.Logger) { s.security = l }

// SetSidecarGate replaces the final outbound gate of the l2_worker_run handler.
func (s *Server) SetSidecarGate(g *redaction.Gate) { s.sidecarGate = g }

// securityDecision appends one content-free security decision event. Fields
// pass a closed allowlist; rejected pool names and unregistered asset refs
// never reach the sink.
func (s *Server) securityDecision(decision string, fields map[string]any) {
	if s.security == nil || !safeLowerToken(decision) {
		return
	}
	ev := map[string]any{"event": auditlog.EventSecurityDecision, "decision": decision}
	for k, v := range s.sanitizeSecurityFields(fields) {
		ev[k] = v
	}
	if decision == auditlog.DecisionPoolDenied {
		ev["pool_override_rejected"] = true
	}
	_ = s.security.Emit(ev)
}

// toolHandler receives the tier bound to the session transport, never a tier
// claimed by the request payload.
type toolHandler func(ctx context.Context, caller tier.Tier, args json.RawMessage) (any, error)

type toolDef struct {
	name  string
	tiers []tier.Tier
	spec  map[string]any
	// annotations, when non-nil, supplies the MCP tool annotations object at
	// tools/list time. It is evaluated per call so dynamic read-only policy
	// (which depends on the server config) is reflected without mutating the
	// shared static spec map.
	annotations func() map[string]any
	handler     toolHandler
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
			StrictLegacySlash:       redaction.EffectiveStrictLegacySlash(cfg.Sidecar.StrictLegacySlash),
		}),
	}
	s.breaker = newRedactionBreaker(cfg.Sidecar.RedactionBreakerThreshold,
		time.Duration(cfg.Sidecar.RedactionBreakerCooldownSeconds)*time.Second,
		time.Duration(cfg.Sidecar.RedactionBreakerWindowSeconds)*time.Second)
	s.codeChain = codeChainPolicyFromEnv(os.LookupEnv)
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

	// internalCancel marks a response built by cancellationResponse. It is
	// never marshalled; finalizeToolResponse still validates the exact closed
	// envelope before taking its reduced-work path.
	internalCancel bool
}

type rpcError struct {
	Code    int            `json:"code"`
	Message string         `json:"message"`
	Data    map[string]any `json:"data,omitempty"`
}

// MaxSessionInflightCalls bounds concurrently running tools/call requests on
// one session. When it is reached the session keeps reading and queues the
// overflow up to MaxSessionQueuedCalls; a flooding client is then rejected
// with SERVER_BUSY instead of stalling the read loop (and therefore
// notifications/cancelled, ping and tools/list).
const MaxSessionInflightCalls = 16

// MaxSessionQueuedCalls is the hard upper bound on calls accepted but not
// yet running for one session. It is a back-pressure ceiling, not a guarantee
// of execution; overflow calls get SERVER_BUSY immediately.
const MaxSessionQueuedCalls = 64

// DefaultResponseWriteTimeout bounds one JSON-RPC frame encode/write so a
// stalled peer cannot pin the session's write lock forever.
const DefaultResponseWriteTimeout = 30 * time.Second

// DefaultEOFDrainTimeout bounds waiting for already-accepted calls after the
// input reaches EOF. The model phase has its own total budget; after this
// deadline the calls are cancelled and a short grace period is granted for
// their bounded cleanup to finish.
const DefaultEOFDrainTimeout = 120 * time.Second

const eofDrainGrace = 5 * time.Second

// writeDeadliner is implemented by deadline-aware transports (*net.Conn).
type writeDeadliner interface {
	SetWriteDeadline(time.Time) error
}

func (s *Server) responseWriteTimeout() time.Duration {
	if s.writeTimeout > 0 {
		return s.writeTimeout
	}
	return DefaultResponseWriteTimeout
}

func (s *Server) eofDrainTimeout() time.Duration {
	if s.drainTimeout > 0 {
		return s.drainTimeout
	}
	return DefaultEOFDrainTimeout
}

func (s *Server) eofDrainGrace() time.Duration {
	if s.drainGrace > 0 {
		return s.drainGrace
	}
	return eofDrainGrace
}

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
	sc := bufio.NewReaderSize(r, 64*1024)

	callCtx, cancelCalls := context.WithCancel(ctx)
	var (
		encMu    sync.Mutex
		enc      = json.NewEncoder(w)
		writeErr error
		calls    sync.WaitGroup
		slots    = make(chan struct{}, MaxSessionInflightCalls)
		// waitTokens bounds calls accepted but still waiting for a slot.
		// The read loop acquires one non-blockingly; a full queue rejects the
		// call with SERVER_BUSY instead of stalling control-message processing.
		waitTokens = make(chan struct{}, MaxSessionQueuedCalls)
		// writeTail holds, per asset, the completion signal of the last
		// queued write; only the reading loop touches it.
		writeTail = map[string]chan struct{}{}
	)
	write := func(resp *rpcResponse) error {
		encMu.Lock()
		defer encMu.Unlock()
		if writeErr == nil {
			if dw, ok := w.(writeDeadliner); ok && s.responseWriteTimeout() > 0 {
				_ = dw.SetWriteDeadline(time.Now().Add(s.responseWriteTimeout()))
				defer func() { _ = dw.SetWriteDeadline(time.Time{}) }()
			}
			writeErr = enc.Encode(resp)
		}
		return writeErr
	}
	defer func() {
		// A non-nil result means ctx cancellation, write failure or a read
		// error: stop calls immediately. A clean EOF gets a bounded graceful
		// drain so in-flight responses are still delivered.
		if result != nil {
			cancelCalls()
		}
		// Bounded drain: wait for accepted calls up to the deadline, then
		// cancel and grant a short cleanup grace instead of waiting forever.
		waitDone := make(chan struct{})
		go func() {
			calls.Wait()
			close(waitDone)
		}()
		select {
		case <-waitDone:
		case <-time.After(s.eofDrainTimeout()):
			cancelCalls()
			select {
			case <-waitDone:
			case <-time.After(s.eofDrainGrace()):
			}
		}
		cancelCalls()
		encMu.Lock()
		if result == nil {
			result = writeErr
		}
		encMu.Unlock()
	}()

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line, tooLarge, readErr := readFrameLine(sc, MaxJSONFrameBytes)
		if tooLarge {
			// Oversized frame: answer a recoverable error and keep reading on
			// the same connection, so the per-instance worker budget survives.
			if err := write(frameTooLargeResponse(extractRPCID(line))); err != nil {
				return err
			}
			continue
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			return readErr
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(trimmed, &req); err != nil {
			if err := write(parseErrorResponse()); err != nil {
				return err
			}
			continue
		}
		if req.Method == "initialize" {
			sess.bindBridgeInstance(&s.bridgeBudgets, req.Params)
		}
		if req.Method == "notifications/cancelled" {
			sess.cancelCall(cancelledRequestID(req.Params))
			continue
		}
		// Control messages (initialize, ping, tools/list, unknown methods and
		// notifications without id) are always answered inline, even when all
		// 16 worker slots and the queue are saturated.
		if req.Method != "tools/call" || len(req.ID) == 0 {
			if resp := s.dispatch(ctx, caller, req); resp != nil {
				if err := write(resp); err != nil {
					return err
				}
			}
			continue
		}

		// Hard admission cap for the wait queue. This select never blocks, so
		// the read loop stays able to process cancels and control messages.
		select {
		case waitTokens <- struct{}{}:
		default:
			busy := s.serverBusyResponse(ctx, req.ID)
			busy, _ = s.finalizeToolResponse(caller, "l2_worker_run", busy, nil)
			if err := write(busy); err != nil {
				return err
			}
			continue
		}
		reqCtx, done := sess.startCall(callCtx, canonicalID(req.ID))
		var after <-chan struct{}
		var finished chan struct{}
		if asset := s.writeAsset(req.Params); asset != "" {
			after, finished = writeTail[asset], make(chan struct{})
			writeTail[asset] = finished
		}
		q := &queuedCall{req: req, reqCtx: reqCtx, done: done, after: after, finished: finished}
		// Add before the goroutine starts so Done can never race Wait.
		calls.Add(1)
		go s.runQueuedCall(callCtx, caller, q, slots, waitTokens, &calls, write, cancelCalls)
	}
}

// queuedCall is one accepted tools/call waiting for a session worker slot.
type queuedCall struct {
	req      rpcRequest
	reqCtx   context.Context
	done     context.CancelFunc
	after    <-chan struct{}
	finished chan struct{}
}

// serverBusyResponse is the hard queue-overflow rejection. It mirrors the
// SERVER_BUSY terminal frame of the global worker-slot timeout path: stable
// double code plus the live budget snapshot. The overflow call reserved no
// slot, so reservation_seq is omitted.
func (s *Server) serverBusyResponse(ctx context.Context, id json.RawMessage) *rpcResponse {
	sc := map[string]any{
		"code":          CodeServerBusy,
		"error_code":    CodeServerBusy,
		"worker_budget": s.currentBudget(ctx),
	}
	return &rpcResponse{JSONRPC: "2.0", ID: id, Result: map[string]any{
		"isError":           true,
		"content":           []map[string]any{{"type": "text", "text": CodeServerBusy}},
		"structuredContent": sc,
	}}
}

// CodeServerBusy is returned when the per-session admission queue is full.
const CodeServerBusy = "SERVER_BUSY"

// runQueuedCall acquires a slot and executes one accepted call. It holds one
// wait-queue token until a slot is acquired (or the call is cancelled).
// Cancellation while queued (before the worker runs) answers
// REQUEST_CANCELLED without consuming a worker execution.
func (s *Server) runQueuedCall(callCtx context.Context, caller tier.Tier, q *queuedCall,
	slots, waitTokens chan struct{}, calls *sync.WaitGroup, write func(*rpcResponse) error, cancelCalls context.CancelFunc) {
	defer calls.Done()
	defer q.done()
	if q.finished != nil {
		defer close(q.finished)
	}
	tokenReleased := false
	releaseToken := func() {
		if !tokenReleased {
			tokenReleased = true
			<-waitTokens
		}
	}
	defer releaseToken()
	queuedCancel := func() {
		// The call never entered the handler and never reserved a budget slot.
		resp := s.cancellationResponse(callCtx, q.req.ID, false, false, 0, nil)
		resp, _ = s.finalizeToolResponse(caller, "l2_worker_run", resp, nil)
		_ = write(resp)
	}
	select {
	case slots <- struct{}{}:
		releaseToken()
		defer func() { <-slots }()
	case <-q.reqCtx.Done():
		queuedCancel()
		return
	case <-callCtx.Done():
		return
	}
	if q.after != nil {
		select {
		case <-q.after:
		case <-q.reqCtx.Done():
			resp := s.cancellationResponse(callCtx, q.req.ID, false, false, 0, nil)
			resp, _ = s.finalizeToolResponse(caller, "l2_worker_run", resp, nil)
			if write(resp) != nil {
				cancelCalls()
			}
			return
		case <-callCtx.Done():
			return
		}
	}
	// Re-check after acquiring the slot / write tail: a cancel notification may
	// have landed in the gap before dispatch. Such a call is still "queued"
	// (started=false) and must not enter the handler or reserve budget.
	if err := q.reqCtx.Err(); err != nil {
		queuedCancel()
		return
	}
	if resp := s.dispatch(q.reqCtx, caller, q.req); resp != nil {
		if write(resp) != nil {
			cancelCalls()
		}
	}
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
// Kept in production because cross-package tests (sidecar) drive real
// Worker.Run cancellation and deadlines through it with a caller-owned ctx.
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

func (s *Server) handleToolCall(ctx context.Context, caller tier.Tier, id json.RawMessage, params json.RawMessage) (resp *rpcResponse) {
	// One per-call carrier for reservation and request-scoped rel paths. It is
	// allocated before every early return so the unified terminal check and
	// breaker settlement below cover all tools/call exits.
	budgetState := &callBudgetState{}
	var (
		toolName        string
		breakerSubject  bool
		breakerAcquired bool
		permit          breakerPermit
		err             error
	)
	defer func() {
		var leaked bool
		resp, leaked = s.finalizeToolResponse(caller, toolName, resp, budgetState.relPaths)
		if breakerSubject && breakerAcquired {
			outcome := breakerOutcomeForError(err)
			if leaked {
				outcome = breakerOutcomeBlocked
			}
			s.recordBreaker(permit, outcome)
		}
	}()

	var call struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(params, &call); err != nil {
		return rpcErr(id, CodeInvalidArguments, "invalid tools/call params", nil)
	}
	toolName = call.Name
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
		s.securityDecision(auditlog.DecisionTierClaimRejected, map[string]any{"tool": def.name})
		return rpcErr(id, CodeTierClaimForbidden,
			ReasonTierClaimForbidden+": caller tier is bound to the transport and must not appear in arguments",
			map[string]any{"reason": ReasonTierClaimForbidden, "tier": string(caller), "tool": def.name})
	}

	if caller == tier.L1 && (s.rawRequest(call.Arguments) || claimsRawAsset(call.Arguments)) {
		s.securityDecision(auditlog.DecisionRawIdentifierRejected, map[string]any{
			"tool": def.name, "asset_ref": safeAssetRefFromArgs(call.Arguments), "stage": "preflight",
		})
		field := s.rawRequestField(call.Arguments)
		if field == "" {
			field = claimsRawAssetKey(call.Arguments)
		}
		if field == "" {
			field = "arguments"
		}
		return s.inboundTextProblem(call.Arguments, field, ctx).response(ctx, id, def.name)
	}
	if caller == tier.L1 {
		if problem := s.checkArguments(def, call.Arguments); problem != nil {
			if problem.WorkerBudget == nil {
				problem.WorkerBudget = budgetPtr(s.currentBudget(ctx))
			}
			return problem.response(ctx, id, def.name)
		}
	}
	// Circuit admission is the last gate before dispatching the worker:
	// argument/tier/raw-identifier rejections above never consume a probe.
	// The permit is settled exactly once, after the final outbound check.
	breakerSubject = def.name == "l2_worker_run"
	if breakerSubject {
		var allowed bool
		permit, allowed = s.breaker.allow()
		if !allowed {
			err = errors.New(CodeRedactionCircuitOpen)
			circuitMode := safeWorkerModeFromArgs(call.Arguments)
			circuitRef := safeAssetRefFromArgs(call.Arguments)
			s.securityDecision(auditlog.DecisionCircuitOpen, map[string]any{
				"tool": "l2_worker_run", "mode": circuitMode, "asset_ref": circuitRef,
			})
			// Admission now happens before the handler, so its worker_run
			// span never starts; record the rejected run here instead.
			if s.security != nil {
				_ = s.security.Emit(s.sanitizeWorkerRunFields(map[string]any{
					"event":      auditlog.EventWorkerRun,
					"mode":       circuitMode,
					"asset_ref":  circuitRef,
					"result":     auditlog.ResultCircuitOpen,
					"error_code": CodeRedactionCircuitOpen,
					"started_at": time.Now().UTC().Format(time.RFC3339Nano),
				}))
			}
		} else {
			breakerAcquired = true
		}
	}
	var resObj any
	handlerCtx := context.WithValue(ctx, callBudgetStateKey{}, budgetState)
	if err == nil {
		resObj, err = def.handler(handlerCtx, caller, call.Arguments)
	}
	if err != nil {
		// Unified cancellation code for both the typed worker cancellation and
		// any bare context.Canceled that bypassed the handler wrapping. It is
		// answered as a tool result (isError) so content[0].text stays the bare
		// stable code and structuredContent carries started/budget facts.
		if cancelErr, isCancel := asCancelled(err); isCancel {
			seq := cancelErr.reservationSeq
			reserved := cancelErr.budgetReserved
			if !reserved && budgetState.reserved {
				reserved = true
				seq = budgetState.seq
			}
			return s.cancellationResponse(ctx, id, true, reserved, seq, err)
		}
		if caller == tier.L1 && errors.Is(err, errRawIdentifier) {
			s.securityDecision(auditlog.DecisionRawIdentifierRejected, map[string]any{
				"tool": def.name, "asset_ref": safeAssetRefFromArgs(call.Arguments), "stage": "handler",
			})
			field := s.rawRequestField(call.Arguments)
			if field == "" {
				field = claimsRawAssetKey(call.Arguments)
			}
			if field == "" {
				field = "arguments"
			}
			return s.inboundTextProblem(call.Arguments, field, ctx).response(ctx, id, def.name)
		}
		var problem *argumentProblem
		if errors.As(err, &problem) {
			// Always refresh to the return-time live snapshot so concurrent
			// reservations are reflected; the reservation sequence is empty
			// for pre-reservation problems (omitted from JSON). A code-chain
			// refusal keeps its time-budget section.
			var chain *codeChainSnapshot
			if problem.WorkerBudget != nil {
				chain = problem.WorkerBudget.CodeChain
			}
			problem.WorkerBudget = budgetPtr(s.terminalBudget(ctx, budgetState.seq))
			problem.WorkerBudget.CodeChain = chain
			return problem.response(ctx, id, def.name)
		}
		message := err.Error()
		if caller == tier.L1 {
			message = l1ErrorText(err)
			if message == "INVALID_ARGUMENTS" {
				problem := &argumentProblem{Code: message, ErrorCode: message, Field: "arguments", Reason: "CHECK_SCHEMA", Allowed: propertyNames(def.spec["inputSchema"].(map[string]any))}
				problem.WorkerBudget = budgetPtr(s.terminalBudget(ctx, budgetState.seq))
				return problem.response(ctx, id, def.name)
			}
		}
		result := map[string]any{
			"isError": true,
			"content": []map[string]any{
				{"type": "text", "text": message},
			},
		}
		// Structured doc conflicts/partial outcomes carry current_revision and
		// conflict sections so L1 can recover without another list_assets call.
		details := errorL1Details(err)
		// A fail-closed outbound block carries a content-free diagnostic
		// (closed reasons, rule codes, sanitized field paths, counts) so L1 can
		// narrow the next brief instead of retrying blind.
		if diag := errorGateDiagnostic(err); diag != nil {
			if details == nil {
				details = map[string]any{}
			}
			details["gate_diagnostic"] = diag
		}
		if breakerSubject || isWorkerTimeout(err) {
			if details == nil {
				details = map[string]any{}
			}
		}
		if breakerSubject {
			// Every l2_worker_run error terminal frame carries the live budget
			// snapshot + this call's reservation sequence. Merge without
			// overwriting conflict/recovery fields already present.
			if _, exists := details["worker_budget"]; !exists {
				details["worker_budget"] = s.terminalBudget(ctx, budgetState.seq)
			}
		}
		if isWorkerTimeout(err) {
			// A deadline stop happened inside a dispatched handler call: the run
			// started and any reserved budget slot stays consumed (queued stops
			// never reach here). Typed doc lifecycle fields win when present.
			if _, exists := details["started"]; !exists {
				details["started"] = true
			}
			if _, exists := details["budget_reserved"]; !exists {
				details["budget_reserved"] = budgetState.reserved
			}
		}
		if len(details) > 0 {
			// Any structured error frame names its stable code too, so a client
			// reading structuredContent first never loses content[0].text.
			if _, exists := details["code"]; !exists {
				details["code"] = message
			}
			if _, exists := details["error_code"]; !exists {
				details["error_code"] = message
			}
			result["structuredContent"] = details
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result:  result,
		}
	}

	recordProblem(ctx, "")
	payload, err := json.Marshal(resObj)
	if err != nil {
		return rpcErr(id, -32603, "marshal tool output failed", nil)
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

// finalizeToolResponse is the single L1 terminal check for tool success,
// argument errors, worker errors and cancellation frames. It scans only the
// result/error business payload, never the JSON-RPC request id. A hit replaces
// the response with a fixed control-plane error that carries no raw details.
func (s *Server) finalizeToolResponse(caller tier.Tier, tool string, resp *rpcResponse, relPaths *redaction.RelPathSet) (*rpcResponse, bool) {
	if caller != tier.L1 || resp == nil {
		return resp, false
	}
	closeL1ErrorContent(resp)
	var business any
	if resp.Error != nil {
		business = resp.Error
	} else if result, ok := resp.Result.(map[string]any); ok {
		// content[0].text is the JSON encoding of structuredContent. Scanning
		// both changes the field context of the same string and can false-positive
		// on markup; structuredContent is the authoritative business object.
		if sc, exists := result["structuredContent"]; exists && sc != nil {
			business = sc
		} else {
			business = resp.Result
		}
	} else {
		business = resp.Result
	}
	if resp.internalCancel && plainClosedCancelEnvelope(s, business) {
		return resp, false
	}
	payload, err := json.Marshal(business)
	if err != nil || len(bytes.TrimSpace(payload)) == 0 {
		return resp, false
	}
	hit, blocked := s.inspectL1Payload(payload, relPaths)
	if !blocked {
		return resp, false
	}
	fields := map[string]any{
		"tool": tool, "payload_sha256": sha256Hex(payload),
		"violation_count": 1,
	}
	if hit.Reason != "" {
		fields["reason"] = hit.Reason
		fields["categories"] = []string{hit.Reason}
	}
	if hit.Rule != "" {
		fields["rule"] = hit.Rule
		fields["rules"] = []string{hit.Rule}
	}
	if hit.FieldPath != "" {
		fields["field_path"] = hit.FieldPath
		fields["field_paths"] = []string{hit.FieldPath}
	}
	s.securityDecision(auditlog.DecisionFinalLeakBlocked, fields)
	return rpcErr(resp.ID, -32003, CodeControlPlaneLeakBlocked, nil), true
}

// recordBreaker settles one l2_worker_run permit exactly once.
func (s *Server) recordBreaker(p breakerPermit, outcome breakerOutcome) {
	s.breaker.record(p, outcome)
}

// breakerOutcomeForError maps a handler error to a breaker outcome. Only the
// deterministic outbound gate block counts; 429/5xx/timeouts/budget/policy
// failures are inconclusive and never pollute the redaction breaker.
func breakerOutcomeForError(err error) breakerOutcome {
	if err == nil {
		return breakerOutcomeSuccess
	}
	if msg := err.Error(); msg == redaction.CodeBlocked || strings.Contains(msg, redaction.CodeBlocked) {
		return breakerOutcomeBlocked
	}
	return breakerOutcomeInconclusive
}

// requestPath uses an ASCII boundary so an absolute path glued to CJK text,
// as in 查看/data00/..., is still refused.
var requestPath = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_.~-])(?:/(?:home|Users|data\d*|tmp|var|etc|opt|srv|usr|root|private|Volumes|proc|run|mnt|dev|sys|media|boot)(?:/|$)|~/|[a-z]:[/\\]|\\\\[^\\\s]+\\)|://|\b[a-z0-9._-]+@[a-z0-9.-]+:[a-z0-9_.~/-]`)

func (s *Server) rawRequest(args json.RawMessage) bool {
	hosts := s.rawPreflightHosts()
	decoder := json.NewDecoder(bytes.NewReader(args))
	for {
		token, err := decoder.Token()
		if err != nil {
			return err != io.EOF
		}
		if value, ok := token.(string); ok {
			if s.rawStringDenied(value, hosts) {
				return true
			}
		}
	}
}

// rawIdentifierHint is the static recovery guidance for raw path/URL/host
// preflight denials. It never echoes the refused value.
const rawIdentifierHint = "Remove host paths, links, host names and credentials from text. Retry with a registered asset_ref from list_assets and relative file names."

// inboundTextProblem builds the shared recoverable envelope for an inbound
// preflight hit (raw path/URL/host/token, or a boundary-bypass instruction),
// attributing it to the exact field.
func (s *Server) inboundTextProblem(args json.RawMessage, field string, ctx context.Context) *argumentProblem {
	hosts := s.rawPreflightHosts()
	return inboundDenial(args, field, func(value string) bool { return s.rawIdentifierHit(value, hosts) }).
		withBudget(s.currentBudget(ctx))
}

// rawPreflightHosts mirrors the host set rawRequest scans for.
func (s *Server) rawPreflightHosts() []string {
	hosts := append(slices.Clone(s.cfg.Domains.ControlledHosts), s.cfg.Domains.DocumentHosts...)
	for _, secret := range s.cfg.Domains.Secrets() {
		if len(secret) >= 4 {
			hosts = append(hosts, secret)
		}
	}
	return hosts
}

// rawTextDenied reports a raw path, URL, enterprise host or token in value.
func rawTextDenied(value string) bool {
	return requestPath.MatchString(value) || matchesEnterpriseHost(value) || bridgeRawToken.MatchString(value)
}

// rawStringDenied applies the same inbound predicates as rawRequest to one
// string value: raw identifiers and boundary-bypass instructions.
func (s *Server) rawStringDenied(value string, hosts []string) bool {
	return s.rawIdentifierHit(value, hosts) || bypassInstructionHit(value)
}

func (s *Server) rawIdentifierHit(value string, hosts []string) bool {
	lower := strings.ToLower(value)
	return rawTextDenied(value) ||
		slices.ContainsFunc(hosts, func(host string) bool {
			return host != "" && strings.Contains(lower, strings.ToLower(host))
		})
}

// rawRequestField attributes a rawRequest preflight hit to its argument field
// path. It returns "" when no string value matches. Malformed JSON, a
// top-level scalar or an unnameable key are attributed to "arguments".
func (s *Server) rawRequestField(args json.RawMessage) string {
	hosts := s.rawPreflightHosts()
	return firstViolatingStringField(args, func(value string) bool {
		return s.rawStringDenied(value, hosts)
	})
}

// l1DeniedSidecar matches URLs and SCP-style Git remotes while delegating
// absolute-path detection to redaction.HasHostAbsolutePath (CJK slash-safe).
var l1DeniedSidecar = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://|\b[a-z0-9._-]+@[a-z0-9.-]+:[a-z0-9_.~/-]`)

// kernelOperationID matches the kernel-minted doc operation nonce under its own
// key. Random hex trips the digit-run and base64 heuristics a few percent of
// the time (and more next to numeric revisions); it carries no worker content,
// so only the scanned copy neutralises it and the same text elsewhere is gated.
const kernelOperationIDPattern = `[0-9a-fA-F]{32}(?:-[0-9]+)?`

var kernelOperationIDValue = regexp.MustCompile(`^` + kernelOperationIDPattern + `$`)

// withNeutralOperationID returns outMap for gate scanning with the committed
// verification.doc_gate.operation_id nonce replaced; only that path is cloned.
func withNeutralOperationID(outMap map[string]any) map[string]any {
	ver, _ := outMap["verification"].(map[string]any)
	gate, _ := ver["doc_gate"].(map[string]any)
	if op, _ := gate["operation_id"].(string); !kernelOperationIDValue.MatchString(op) {
		return outMap
	}
	gateCopy := maps.Clone(gate)
	gateCopy["operation_id"] = "op"
	verCopy := maps.Clone(ver)
	verCopy["doc_gate"] = gateCopy
	scan := maps.Clone(outMap)
	scan["verification"] = verCopy
	return scan
}

// leaksToL1 is the deterministic outbound backstop for every L1 response.
// Optional request-scoped known paths keep repository-relative paths aligned
// with the worker gate; no global registry is mutated.
func (s *Server) leaksToL1(payload []byte, relPaths ...*redaction.RelPathSet) bool {
	var known *redaction.RelPathSet
	for _, set := range relPaths {
		if set != nil {
			known = set
			break
		}
	}
	_, blocked := s.inspectL1Payload(payload, known)
	return blocked
}

var errorCode = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,63}$`)

// closeL1ErrorContent is the hard invariant for every L1 isError tool result:
// each content[].text must be a bare machine code. Anything else is reduced to
// its leading code (KERNEL_ERROR when none); structuredContent is untouched.
func closeL1ErrorContent(resp *rpcResponse) {
	result, ok := resp.Result.(map[string]any)
	if !ok || result["isError"] != true {
		return
	}
	content, _ := result["content"].([]map[string]any)
	if len(content) == 0 {
		result["content"] = []map[string]any{{"type": "text", "text": "KERNEL_ERROR"}}
		return
	}
	for _, item := range content {
		if text, isText := item["text"].(string); isText && !errorCode.MatchString(text) {
			item["text"] = l1ErrorCode(text)
		}
	}
}

// l1ErrorText reduces an error to its leading machine code for L1, honouring a
// typed structured code (e.g. a wrapped DOC_COMMIT_TIMEOUT) before the message
// head. Cancellations never reach here: they answer via cancellationResponse.
func l1ErrorText(err error) string {
	if code := structuredErrorCode(err); code != "" && errorCode.MatchString(code) {
		return code
	}
	return l1ErrorCode(err.Error())
}

// l1ErrorCode reduces an error to its leading machine code. Messages,
// arguments, paths and provider output stay in-domain.
func l1ErrorCode(message string) string {
	head, _, _ := strings.Cut(message, ":")
	head, _, _ = strings.Cut(strings.TrimSpace(head), "(")
	switch {
	case head == "invalid_arguments":
		return "INVALID_ARGUMENTS"
	case head == context.Canceled.Error():
		// Defensive exact-text mapping for a bare context.Canceled that reaches
		// the generic branch; the typed cancellation path handles it earlier.
		return CodeRequestCancelled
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
		if !slices.Contains(t.tiers, caller) {
			continue
		}
		// Clone the top-level spec so per-response annotations never mutate
		// the shared definition. inputSchema is treated as read-only.
		spec := make(map[string]any, len(t.spec)+1)
		for k, v := range t.spec {
			spec[k] = v
		}
		if t.annotations != nil {
			if ann := t.annotations(); ann != nil {
				spec["annotations"] = ann
			}
		}
		out = append(out, spec)
	}
	return out
}

func (s *Server) allowDoc(id string) bool {
	return id != "" && strings.TrimSpace(id) == id && slices.Contains(s.cfg.Domains.ControlledDocs, id)
}

var controlAndDomain = []tier.Tier{tier.L1, tier.L2}

// l1Only restricts the nested worker dispatch tool to the L1 control plane.
var l1Only = []tier.Tier{tier.L1}

func obj(required []string, props map[string]any) map[string]any {
	return map[string]any{
		"type":                 "object",
		"required":             required,
		"properties":           props,
		"additionalProperties": false,
	}
}

func spec(name, desc string, schema map[string]any) map[string]any {
	return map[string]any{"name": name, "description": desc, "inputSchema": schema}
}

type sessionKey struct{}

// workerBudget is the stable worker-call counter for one bridge instance. It
// is shared across the connections a bridge opens across reconnects.
type workerBudget struct {
	mu           sync.Mutex
	calls        int
	callsByMode  map[string]int
	codeRefunded bool
	codeChains   codeChainLedger
}

func (b *workerBudget) reserve(limit int) (int, bool) {
	return b.reserveForMode(limit, "", 0)
}

func (b *workerBudget) reserveForMode(limit int, mode string, modeLimit int) (int, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.calls >= limit || modeLimit > 0 && b.callsByMode[mode] >= modeLimit {
		return b.calls, false
	}
	b.calls++
	if mode != "" {
		if b.callsByMode == nil {
			b.callsByMode = map[string]int{}
		}
		b.callsByMode[mode]++
	}
	return b.calls, true
}

// refundCodeOnce releases one consumed code-call slot after a recognized
// internal harvest/path/CAS failure. The one-refund marker is shared by the
// bridge instance, so reconnects cannot reset it.
func (b *workerBudget) refundCodeOnce() (int, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.codeRefunded || b.calls <= 0 {
		return b.calls, false
	}
	b.codeRefunded = true
	b.calls--
	if b.callsByMode["code"] > 0 {
		b.callsByMode["code"]--
	}
	return b.calls, true
}

// session carries per-connection argument repair state, the per-session
// Sidecar worker call counter and the tools/call requests in flight.
type session struct {
	mu                sync.Mutex
	lastProblem       string
	repeats           int
	workerCalls       int
	workerCallsByMode map[string]int
	codeRefunded      bool
	// budget, when bound to a stable bridge instance, overrides workerCalls so
	// reconnects keep the cumulative per-instance budget.
	budget   *workerBudget
	inflight map[string][]*inflightCall
	running  int
	lastDone time.Time
	// codeChains is the per-connection code-chain ledger, used only while
	// the session is not bound to a shared bridge budget.
	codeChains codeChainLedger
}

// bindBridgeInstance binds the session to the shared budget of the bridge
// instance id advertised in initialize params. Missing/invalid ids leave the
// session on its per-connection counter (legacy behavior).
func (sess *session) bindBridgeInstance(registry *sync.Map, params json.RawMessage) {
	var init struct {
		ClientInfo struct {
			BridgeInstanceID string `json:"bridgeInstanceId"`
		} `json:"clientInfo"`
	}
	if err := json.Unmarshal(params, &init); err != nil {
		return
	}
	id := strings.TrimSpace(init.ClientInfo.BridgeInstanceID)
	if id == "" || len(id) > 128 {
		return
	}
	actual, _ := registry.LoadOrStore(id, &workerBudget{})
	budget, _ := actual.(*workerBudget)
	if budget == nil {
		return
	}
	sess.mu.Lock()
	sess.budget = budget
	sess.mu.Unlock()
}

// reserveWorker consumes one worker-call slot from the instance-shared budget
// when bound, otherwise from this connection's own counter.
func (sess *session) reserveWorker(limit int) (int, bool) {
	return sess.reserveWorkerForMode(limit, "", 0)
}

func (sess *session) reserveWorkerForMode(limit int, mode string, modeLimit int) (int, bool) {
	sess.mu.Lock()
	budget := sess.budget
	sess.mu.Unlock()
	if budget != nil {
		return budget.reserveForMode(limit, mode, modeLimit)
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.workerCalls >= limit || modeLimit > 0 && sess.workerCallsByMode[mode] >= modeLimit {
		return sess.workerCalls, false
	}
	sess.workerCalls++
	if mode != "" {
		if sess.workerCallsByMode == nil {
			sess.workerCallsByMode = map[string]int{}
		}
		sess.workerCallsByMode[mode]++
	}
	return sess.workerCalls, true
}

func (sess *session) refundCodeOnce() (int, bool) {
	sess.mu.Lock()
	budget := sess.budget
	sess.mu.Unlock()
	if budget != nil {
		return budget.refundCodeOnce()
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.codeRefunded || sess.workerCalls <= 0 {
		return sess.workerCalls, false
	}
	sess.codeRefunded = true
	sess.workerCalls--
	if sess.workerCallsByMode["code"] > 0 {
		sess.workerCallsByMode["code"]--
	}
	return sess.workerCalls, true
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
