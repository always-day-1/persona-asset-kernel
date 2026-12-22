package mcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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
	"syscall"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/version"
)

const (
	// ExitKernelUnavailable matches BSD EX_UNAVAILABLE and integrations/botmux/mcp.mjs.
	ExitKernelUnavailable = 69

	DefaultBridgeSocketEnv = "ASSET_KERNEL_L1_SOCKET"
	DefaultBridgePolicyEnv = "ASSET_KERNEL_L1_POLICY"

	defaultBridgeHandshakeTimeout = 5 * time.Second
	defaultBridgeReconnectBase    = 200 * time.Millisecond
	// defaultBridgeReconnectMaxDelay caps the post-connect exponential backoff.
	defaultBridgeReconnectMaxDelay = 5 * time.Second
	// defaultProgressInterval is the keepalive cadence for in-flight calls that
	// carried params._meta.progressToken. Tests inject a shorter interval.
	defaultProgressInterval = 60 * time.Second
	// defaultRetryAfterMS advises hosts when to retry a transport-lost call.
	defaultRetryAfterMS = 1000
)

// MaxJSONFrameBytes is the single NDJSON frame limit shared by the Go bridge,
// the Node bridge and the kernel Scanner. It is 8 MiB: frames larger than this
// are rejected with a recoverable error without tearing the connection down, so
// a 9-16 MiB frame cannot force a reconnect that resets the session budget.
const MaxJSONFrameBytes = 8 * 1024 * 1024

// JSON-RPC error codes for bridge transport semantics. -32010 separates a
// recoverable transport loss from the policy-forbidden -32001; -32011 marks a
// frame that exceeded MaxJSONFrameBytes on a connection that stays alive.
const (
	CodeTransportConnectionLost = -32010
	CodeFrameTooLarge           = -32011
)

// FrameTooLargeMessage is the stable machine message for oversized frames.
const FrameTooLargeMessage = "JSON_FRAME_TOO_LARGE"

// TransportLostMessage is the stable machine message for a lost upstream.
const TransportLostMessage = "KERNEL_TRANSPORT_CONNECTION_LOST"

// allowedL1Tools is the sorted 2-tool L1 allowlist enforced by the bridge.
var allowedL1Tools = []string{
	"l2_worker_run",
	"list_assets",
}

// allowedWorkerModes is the sorted set of allowed execution modes on l2_worker_run.
var allowedWorkerModes = []string{
	"code",
	"doc",
	"research",
}

func isAllowedL1Tool(name string) bool {
	_, ok := slices.BinarySearch(allowedL1Tools, name)
	return ok
}

// BridgeError carries a non-zero process exit code for fail-closed bridge exits.
type BridgeError struct {
	Code int
	Err  error
}

func (e *BridgeError) Error() string {
	if e == nil || e.Err == nil {
		return "kernel unavailable"
	}
	return e.Err.Error()
}

func (e *BridgeError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

func unavailableErr(format string, args ...any) error {
	return &BridgeError{
		Code: ExitKernelUnavailable,
		Err:  fmt.Errorf(format, args...),
	}
}

// PreflightPolicy holds salted SHA-256 prefixes of configured controlled domains
// and raw identifiers so the L1 bridge can block them without holding plaintext.
type PreflightPolicy struct {
	salt    string
	sizes   []int
	digests map[string]struct{}
}

type rawPreflightPolicy struct {
	Salt    *string  `json:"salt"`
	Sizes   []int    `json:"sizes"`
	Digests []string `json:"digests"`
}

func preflightDigest(salt, value string) string {
	h := sha256.New()
	_, _ = io.WriteString(h, salt)
	_, _ = h.Write([]byte{0})
	_, _ = io.WriteString(h, value)
	return hex.EncodeToString(h.Sum(nil))[:32]
}

// ParsePreflightPolicy decodes an optional ASSET_KERNEL_L1_POLICY token.
// An empty token returns (nil, nil); a malformed token fails closed.
func ParsePreflightPolicy(token string) (*PreflightPolicy, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, nil
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		decoded, err = base64.URLEncoding.DecodeString(token)
		if err != nil {
			return nil, errors.New("invalid preflight policy encoding")
		}
	}
	var raw rawPreflightPolicy
	if err := json.Unmarshal(decoded, &raw); err != nil {
		return nil, errors.New("invalid preflight policy json")
	}
	if raw.Salt == nil || raw.Sizes == nil || raw.Digests == nil {
		return nil, errors.New("invalid preflight policy fields")
	}
	sizes := make([]int, 0, len(raw.Sizes))
	seenSize := make(map[int]struct{}, len(raw.Sizes))
	for _, size := range raw.Sizes {
		if size < 4 {
			return nil, errors.New("invalid preflight policy size")
		}
		if _, dup := seenSize[size]; !dup {
			seenSize[size] = struct{}{}
			sizes = append(sizes, size)
		}
	}
	digests := make(map[string]struct{}, len(raw.Digests))
	for _, d := range raw.Digests {
		digests[d] = struct{}{}
	}
	return &PreflightPolicy{
		salt:    *raw.Salt,
		sizes:   sizes,
		digests: digests,
	}, nil
}

func (p *PreflightPolicy) matches(value string) bool {
	if p == nil || len(p.digests) == 0 || len(p.sizes) == 0 {
		return false
	}
	runes := []rune(strings.ToLower(value))
	for _, size := range p.sizes {
		if size > len(runes) {
			continue
		}
		for i := 0; i+size <= len(runes); i++ {
			if _, ok := p.digests[preflightDigest(p.salt, string(runes[i:i+size]))]; ok {
				return true
			}
		}
	}
	return false
}

// bridgeEnterpriseHost mirrors enterpriseHost in integrations/botmux/mcp.mjs.
// Trailing (?!\.) is enforced in matchesEnterpriseHost because Go RE2 omits lookahead.
var bridgeEnterpriseHost = regexp.MustCompile(
	`(?i)\b(?:(?:git|code|docs|wiki|intranet|internal|corp)\.(?:[a-z0-9-]+\.)+(?:com|net|org|cn|cloud)|[a-z0-9-]+\.(?:internal|corp)|sandbox\.local|(?:[a-z0-9-]+\.)*(?:\x66eishu\.cn|\x6carkoffice\.com|\x6carksuite\.com))\b`,
)

// bridgeRawToken blocks obvious credential/key material before it crosses l1.sock.
var bridgeRawToken = regexp.MustCompile(
	`(?i)-----BEGIN [A-Z ]*PRIVATE\s+KEY-----|\bbearer\s+\S+|\b(?:sk-|ghp_|github_pat_)[a-z0-9_-]{8,}|\beyJ[a-z0-9_-]{6,}\.[a-z0-9_-]{6,}\.[a-z0-9_-]{6,}`,
)

func matchesEnterpriseHost(value string) bool {
	for _, loc := range bridgeEnterpriseHost.FindAllStringIndex(value, -1) {
		if loc[1] == len(value) || value[loc[1]] != '.' {
			return true
		}
	}
	return false
}

// PreflightL1ArgsField is the attributing variant: it returns the first
// offending field path (for example task_brief or focus_questions[1]), or ""
// when the arguments are clean. Malformed arguments attribute to "arguments".
func PreflightL1ArgsField(args json.RawMessage, policy *PreflightPolicy) string {
	trimmed := bytes.TrimSpace(args)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(trimmed, &top) == nil {
		for key := range top {
			if strings.EqualFold(key, "worktree") || strings.EqualFold(key, "doc_id") ||
				strings.EqualFold(key, "target_path") || strings.EqualFold(key, "repo_path") {
				return key
			}
		}
	}
	field := firstViolatingStringField(trimmed, func(s string) bool {
		return requestPath.MatchString(s) || matchesEnterpriseHost(s) || bridgeRawToken.MatchString(s) || bypassInstructionHit(s) || policy.matches(s)
	})
	return field
}

func bridgeRawIdentifierDenied(id json.RawMessage, field string) *rpcResponse {
	if strings.TrimSpace(field) == "" {
		field = "arguments"
	}
	return recoveryProblem(errRawIdentifier.Error(), field, "RAW_IDENTIFIER_DENIED").
		withAction(actionRewriteField).
		withHint(rawIdentifierHint).
		response(context.Background(), id, "l2_worker_run")
}

// RegisteredRefs holds the registered asset_ref handle set learned from the L1
// daemon's tools/list schema so the bridge can fail closed locally with an
// actionable self-healing hint before sending an unregistered handle.
type RegisteredRefs struct {
	AssetKnown bool
	AssetRefs  map[string]struct{}
}

// ExtractRegisteredRefs parses registered asset_ref handles from a verified
// tools/list result. Returns nil when the schema omits asset_ref choices.
func ExtractRegisteredRefs(raw json.RawMessage) *RegisteredRefs {
	var res struct {
		Tools []struct {
			Name        string `json:"name"`
			InputSchema struct {
				Properties map[string]struct {
					Description string   `json:"description"`
					Enum        []string `json:"enum"`
					Not         any      `json:"not"`
				} `json:"properties"`
			} `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil
	}
	out := &RegisteredRefs{
		AssetRefs: make(map[string]struct{}),
	}
	for _, tool := range res.Tools {
		prop, ok := tool.InputSchema.Properties["asset_ref"]
		if !ok {
			continue
		}
		switch {
		case len(prop.Enum) > 0:
			out.AssetKnown = true
			for _, item := range prop.Enum {
				if item != "" {
					out.AssetRefs[item] = struct{}{}
				}
			}
		case prop.Not != nil:
			out.AssetKnown = true
		case strings.HasPrefix(prop.Description, "asset_refs:"):
			out.AssetKnown = true
			rest := strings.TrimPrefix(prop.Description, "asset_refs:")
			if idx := strings.Index(rest, ". "); idx >= 0 {
				rest = rest[:idx]
			}
			rest = strings.TrimSpace(rest)
			if rest != "" {
				for _, entry := range strings.Split(rest, ",") {
					fields := strings.Fields(entry)
					if len(fields) > 0 {
						out.AssetRefs[fields[0]] = struct{}{}
					}
				}
			}
		}
	}
	if !out.AssetKnown {
		return nil
	}
	return out
}

func sortedRefKeys(refs map[string]struct{}) []string {
	out := make([]string, 0, len(refs))
	for k := range refs {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// PreflightL1RegisteredRefs checks l2_worker_run asset_ref and mode arguments
// locally before forwarding over l1.sock.
func PreflightL1RegisteredRefs(toolName string, args json.RawMessage, refs *RegisteredRefs) *rpcResponse {
	if toolName != "l2_worker_run" {
		return nil
	}
	trimmed := bytes.TrimSpace(args)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
		return nil
	}
	if rawMode, ok := obj["mode"]; ok {
		var mode string
		if err := json.Unmarshal(rawMode, &mode); err != nil || !slices.Contains(allowedWorkerModes, strings.TrimSpace(mode)) {
			return bridgeInvalidMode(nil)
		}
	}
	var decoded schema
	if json.Unmarshal(trimmed, &decoded) == nil {
		if field := leadingSlashField(decoded); field != "" {
			return leadingSlashProblem(field).response(context.Background(), nil, toolName)
		}
	}
	if refs != nil && refs.AssetKnown {
		if rawRef, ok := obj["asset_ref"]; ok {
			var value string
			if err := json.Unmarshal(rawRef, &value); err != nil || strings.ContainsRune(value, '/') {
				return bridgeUnregisteredRef(nil, sortedRefKeys(refs.AssetRefs))
			}
			if _, ok := refs.AssetRefs[strings.TrimSpace(value)]; !ok {
				return bridgeUnregisteredRef(nil, sortedRefKeys(refs.AssetRefs))
			}
		}
	}
	return nil
}

func bridgeInvalidMode(id json.RawMessage) *rpcResponse {
	const hint = "mode must be one of: research, doc, code."
	return recoveryProblem("INVALID_ARGUMENTS", "mode", "NOT_IN_ENUM").
		withAllowed(allowedWorkerModes...).
		withAction(actionRewriteField).
		withHint(hint).
		response(context.Background(), id, "l2_worker_run")
}

func bridgeUnregisteredRef(id json.RawMessage, allowed []string) *rpcResponse {
	allowedLabel := "none"
	if len(allowed) > 0 {
		allowedLabel = strings.Join(allowed, ", ")
	}
	hint := fmt.Sprintf("Use only a registered asset_ref handle from list_assets (%s) verbatim; never pass a guessed repo, directory, worktree, or document name.", allowedLabel)
	return recoveryProblem(errRefUnknown.Error(), "asset_ref", "UNREGISTERED_REF").
		withAllowed(allowed...).
		withAction(actionUseListAssets).
		withHint(hint).
		response(context.Background(), id, "l2_worker_run")
}

func trustedBridgeOwner(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return stat.Uid == 0 || int(stat.Uid) == os.Geteuid()
}

func checkAncestorChain(startDir string, allowTrustedSymlink bool) error {
	for dir, direct := startDir, true; ; dir, direct = filepath.Dir(dir), false {
		info, err := os.Lstat(dir)
		if err != nil {
			return fmt.Errorf("stat socket ancestor %s: %w", dir, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if !allowTrustedSymlink || !trustedBridgeOwner(info) {
				return fmt.Errorf("untrusted symlink in socket ancestor path: %s", dir)
			}
			info, err = os.Stat(dir)
			if err != nil {
				return fmt.Errorf("stat symlink target %s: %w", dir, err)
			}
		}
		if !info.IsDir() {
			return fmt.Errorf("socket ancestor is not a directory: %s", dir)
		}
		if (info.Mode().Perm()&0o022) != 0 && (info.Mode()&os.ModeSticky) == 0 {
			return fmt.Errorf("socket ancestor directory is writable by group or others: %s (mode %04o)", dir, info.Mode().Perm())
		}
		if direct && !trustedBridgeOwner(info) {
			return fmt.Errorf("socket parent directory not owned by current user or root: %s", dir)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil
		}
	}
}

// CheckBridgeSocket verifies that socketPath is an absolute non-symlink Unix
// socket with mode 0600 owned by the current user or root, and that no ancestor
// directory is writable by group or others (sticky directories excepted).
func CheckBridgeSocket(socketPath string) error {
	if strings.TrimSpace(socketPath) == "" || strings.ContainsRune(socketPath, 0) {
		return errors.New("socket path is required")
	}
	if !filepath.IsAbs(socketPath) {
		return errors.New("socket path must be absolute")
	}
	for _, seg := range strings.Split(socketPath, string(filepath.Separator)) {
		if seg == ".." {
			return errors.New("socket path must not contain traversal segments")
		}
	}
	clean := filepath.Clean(socketPath)
	info, err := os.Lstat(clean)
	if err != nil {
		return fmt.Errorf("stat socket: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("socket path must not be a symlink")
	}
	if info.Mode()&os.ModeSocket == 0 {
		return errors.New("socket path is not a unix socket")
	}
	if info.Mode().Perm() != 0o600 {
		return fmt.Errorf("socket mode must be 0600, got %04o", info.Mode().Perm())
	}
	if !trustedBridgeOwner(info) {
		return errors.New("socket must be owned by current user or root")
	}
	parent := filepath.Dir(clean)
	if err := checkAncestorChain(parent, true); err != nil {
		return err
	}
	resolvedParent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return fmt.Errorf("resolve socket parent directory: %w", err)
	}
	return checkAncestorChain(resolvedParent, false)
}

var defaultBridgeInitParams = json.RawMessage(fmt.Sprintf(
	`{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"persona-asset-kernel-bridge","version":%q}}`,
	version.Version,
))

type bridgeConn struct {
	conn *net.UnixConn
	wmu  sync.Mutex
}

func (c *bridgeConn) writeLine(line []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	buf := make([]byte, len(line)+1)
	copy(buf, line)
	buf[len(line)] = '\n'
	_, err := c.conn.Write(buf)
	return err
}

func (c *bridgeConn) closeWrite() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return c.conn.CloseWrite()
}

func (c *bridgeConn) close() error {
	return c.conn.Close()
}

func dialVerifiedSocket(socketPath string, timeout time.Duration) (*bridgeConn, error) {
	if err := CheckBridgeSocket(socketPath); err != nil {
		return nil, err
	}
	rawConn, err := net.DialTimeout("unix", filepath.Clean(socketPath), timeout)
	if err != nil {
		return nil, fmt.Errorf("dial unix socket: %w", err)
	}
	unixConn, ok := rawConn.(*net.UnixConn)
	if !ok {
		_ = rawConn.Close()
		return nil, errors.New("unexpected non-unix connection")
	}
	return &bridgeConn{conn: unixConn}, nil
}

func verifyInitializeResult(raw json.RawMessage) error {
	var res struct {
		ServerInfo struct {
			Name string `json:"name"`
		} `json:"serverInfo"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return fmt.Errorf("invalid initialize result: %w", err)
	}
	if res.ServerInfo.Name != ServerName {
		return fmt.Errorf("unexpected MCP server %q", res.ServerInfo.Name)
	}
	return nil
}

func verifyToolsListResult(raw json.RawMessage) (*RegisteredRefs, error) {
	var res struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, fmt.Errorf("invalid tools/list result: %w", err)
	}
	names := make([]string, 0, len(res.Tools))
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	if !slices.Equal(names, allowedL1Tools) {
		return nil, fmt.Errorf("unexpected L1 tool inventory: got %v", names)
	}
	return ExtractRegisteredRefs(raw), nil
}

type rpcEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func canonicalID(id json.RawMessage) string {
	trimmed := bytes.TrimSpace(id)
	if len(trimmed) == 0 {
		return ""
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, trimmed); err != nil {
		return string(trimmed)
	}
	return buf.String()
}

func bridgeHandshake(ctx context.Context, conn *bridgeConn, initParams json.RawMessage, timeout time.Duration) (*RegisteredRefs, error) {
	if len(bytes.TrimSpace(initParams)) == 0 {
		initParams = defaultBridgeInitParams
	}
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	defer func() { _ = conn.conn.SetDeadline(time.Time{}) }()

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.conn.SetDeadline(time.Now())
		case <-done:
		}
	}()

	reader := bufio.NewReaderSize(conn.conn, 64*1024)
	roundTrip := func(id, method string, params json.RawMessage) (json.RawMessage, error) {
		req, err := json.Marshal(struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      string          `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}{
			JSONRPC: "2.0",
			ID:      id,
			Method:  method,
			Params:  params,
		})
		if err != nil {
			return nil, err
		}
		if err := conn.writeLine(req); err != nil {
			return nil, err
		}
		wantID := canonicalID(json.RawMessage(fmt.Sprintf("%q", id)))
		for {
			line, err := readBoundedLine(reader, MaxJSONFrameBytes)
			if err != nil {
				return nil, err
			}
			line = bytes.TrimSpace(line)
			if len(line) == 0 {
				continue
			}
			var env rpcEnvelope
			if err := json.Unmarshal(line, &env); err != nil {
				return nil, fmt.Errorf("invalid handshake response: %w", err)
			}
			if env.Method != "" {
				continue
			}
			if canonicalID(env.ID) != wantID {
				return nil, fmt.Errorf("unexpected handshake response id %s", string(env.ID))
			}
			if env.JSONRPC != "2.0" || env.Error != nil || len(bytes.TrimSpace(env.Result)) == 0 {
				if env.Error != nil {
					return nil, fmt.Errorf("handshake rpc error %d: %s", env.Error.Code, env.Error.Message)
				}
				return nil, errors.New("invalid handshake rpc response")
			}
			return env.Result, nil
		}
	}

	initResult, err := roundTrip("asset-kernel-bridge-init", "initialize", initParams)
	if err != nil {
		return nil, fmt.Errorf("initialize handshake failed: %w", err)
	}
	if err := verifyInitializeResult(initResult); err != nil {
		return nil, err
	}
	if err := conn.writeLine([]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)); err != nil {
		return nil, fmt.Errorf("send initialized notification: %w", err)
	}
	listResult, err := roundTrip("asset-kernel-bridge-list", "tools/list", json.RawMessage(`{}`))
	if err != nil {
		return nil, fmt.Errorf("tools/list handshake failed: %w", err)
	}
	return verifyToolsListResult(listResult)
}

// errFrameTooLarge is returned by readBoundedLine when a frame exceeds maxBytes.
var errFrameTooLarge = errors.New("json-rpc frame exceeds maximum size")

func readBoundedLine(r *bufio.Reader, maxBytes int) ([]byte, error) {
	line, tooLarge, err := readFrameLine(r, maxBytes)
	if tooLarge {
		return line, errFrameTooLarge
	}
	return line, err
}

// readFrameLine reads one NDJSON line bounded by maxBytes. When the line is too
// large it keeps draining the remainder of the line so the caller can stay on
// the same connection and resynchronize at the next newline. The returned prefix
// is at most maxBytes and may be used for best-effort id extraction.
func readFrameLine(r *bufio.Reader, maxBytes int) (prefix []byte, tooLarge bool, err error) {
	var buf []byte
	for {
		frag, isPrefix, readErr := r.ReadLine()
		if len(frag) > 0 {
			if !tooLarge && len(buf)+len(frag) <= maxBytes {
				buf = append(buf, frag...)
			} else {
				tooLarge = true
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) && len(buf) > 0 && !tooLarge {
				return buf, false, nil
			}
			return buf, tooLarge, readErr
		}
		if !isPrefix {
			return buf, tooLarge, nil
		}
	}
}

// extractRPCID best-effort recovers the JSON-RPC id from a truncated frame
// prefix, so an oversized request still gets a response addressed to its id.
func extractRPCID(prefix []byte) json.RawMessage {
	var env struct {
		ID json.RawMessage `json:"id"`
	}
	if json.Unmarshal(bytes.TrimSpace(prefix), &env) == nil && len(bytes.TrimSpace(env.ID)) > 0 {
		return slices.Clone(env.ID)
	}
	// Field order is not guaranteed; scan the prefix for a leading "id".
	re := regexp.MustCompile(`"id"\s*:\s*("(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null)`)
	if m := re.FindSubmatch(prefix); len(m) == 2 {
		return slices.Clone(m[1])
	}
	return json.RawMessage("null")
}

// frameTooLargeResponse builds the recoverable error for an oversized frame.
func frameTooLargeResponse(id json.RawMessage) *rpcResponse {
	if len(bytes.TrimSpace(id)) == 0 {
		id = json.RawMessage("null")
	}
	return rpcErr(id, CodeFrameTooLarge, FrameTooLargeMessage, map[string]any{
		"reason":      "frame_too_large",
		"recoverable": true,
		"retryable":   true,
		"max_bytes":   MaxJSONFrameBytes,
	})
}

// transportLostResponse builds the split transport error. safeToRetry is true
// only for the idempotent metadata calls the bridge may retry once.
func transportLostResponse(id json.RawMessage, safeToRetry bool, retryAfterMS int) *rpcResponse {
	if len(bytes.TrimSpace(id)) == 0 {
		id = json.RawMessage("null")
	}
	if retryAfterMS <= 0 {
		retryAfterMS = defaultRetryAfterMS
	}
	return rpcErr(id, CodeTransportConnectionLost, TransportLostMessage, map[string]any{
		"reason":         "transport_connection_lost",
		"recoverable":    true,
		"retryable":      true,
		"safe_to_retry":  safeToRetry,
		"retry_after_ms": retryAfterMS,
	})
}

// safeToRetryMethod reports whether a lost request is one of the read-only
// metadata calls allowed a single reconnect-after retry. l2_worker_run is
// never safe to auto-retry because it may execute writes and spend budget.
func safeToRetryMethod(method string, params json.RawMessage) bool {
	switch method {
	case "initialize", "tools/list":
		return true
	case "tools/call":
		var call struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(params, &call) == nil {
			return call.Name == "list_assets"
		}
	}
	return false
}

// bridgeInstanceID returns a fresh random stable bridge identity.
func bridgeInstanceID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// rand.Read on /dev/urandom failing is not recoverable; fall back to a
		// time-based identifier rather than crashing the bridge.
		return fmt.Sprintf("bridge-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// BridgeOptions configures the stdio <-> l1.sock MCP bridge.
type BridgeOptions struct {
	SocketPath string
	Policy     *PreflightPolicy
	// HandshakeTimeout bounds each dial/initialize/tools-list round trip.
	HandshakeTimeout time.Duration
	// ReconnectAttempts caps reconnect attempts after the first successful
	// connect. Zero means continuous reconnection with exponential backoff.
	ReconnectAttempts int
	ReconnectBase     time.Duration
	// ReconnectMaxDelay caps the exponential backoff (default 5 s).
	ReconnectMaxDelay time.Duration
	// ReconnectMaxElapsed, when positive, gives up after this total retry
	// window. Production callers that set it should use a value >= 5 minutes.
	ReconnectMaxElapsed time.Duration
	// ProgressInterval is the keepalive cadence for in-flight calls carrying
	// params._meta.progressToken (default 60 s; tests inject a short tick).
	ProgressInterval time.Duration
	// InstanceID is the stable bridge identity sent in initialize so the
	// kernel keeps the per-session worker budget across reconnects. Empty
	// generates a random id for this bridge process.
	InstanceID string
	Log        io.Writer
}

func (o BridgeOptions) withDefaults() BridgeOptions {
	if o.HandshakeTimeout <= 0 {
		o.HandshakeTimeout = defaultBridgeHandshakeTimeout
	}
	if o.ReconnectBase <= 0 {
		o.ReconnectBase = defaultBridgeReconnectBase
	}
	if o.ReconnectMaxDelay <= 0 {
		o.ReconnectMaxDelay = defaultBridgeReconnectMaxDelay
	}
	if o.ProgressInterval <= 0 {
		o.ProgressInterval = defaultProgressInterval
	}
	if o.InstanceID == "" {
		o.InstanceID = bridgeInstanceID()
	}
	if o.Log == nil {
		o.Log = os.Stderr
	}
	return o
}

// reconnectDelay returns the backoff for the given attempt, capped at maxDelay.
func (o BridgeOptions) reconnectDelay(attempt int) time.Duration {
	if attempt <= 0 {
		return 0
	}
	delay := o.ReconnectBase << attempt
	if delay <= 0 || delay > o.ReconnectMaxDelay {
		return o.ReconnectMaxDelay
	}
	return delay
}

type progressWatch struct {
	cancel context.CancelFunc
}

// queuedRequest is a read-only metadata request lost on a dead connection and
// awaiting its single post-reconnect retry.
type queuedRequest struct {
	idKey  string
	rawID  json.RawMessage
	method string
	params json.RawMessage
	frame  []byte
}

type bridgeRunner struct {
	ctx  context.Context
	opts BridgeOptions
	out  io.Writer

	outMu sync.Mutex

	mu             sync.Mutex
	upstream       *bridgeConn
	registeredRefs *RegisteredRefs
	reconnecting   bool
	reconnCh       chan struct{}
	stdinDone      bool
	lastInit       json.RawMessage
	pending        map[string]json.RawMessage
	pendingKind    map[string]string
	pendingMethod  map[string]string
	pendingParams  map[string]json.RawMessage
	pendingFrame   map[string][]byte
	progress       map[string]*progressWatch
	retried        map[string]bool
	retryQueue     []queuedRequest
	fatalErr       error

	fatalCh   chan error
	doneCh    chan struct{}
	closeDone sync.Once
	cancel    context.CancelFunc
}

func (b *bridgeRunner) writeJSON(v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return b.writeRawLine(raw)
}

func (b *bridgeRunner) writeRawLine(line []byte) error {
	b.outMu.Lock()
	defer b.outMu.Unlock()
	buf := make([]byte, len(line)+1)
	copy(buf, line)
	buf[len(line)] = '\n'
	_, err := b.out.Write(buf)
	return err
}

func (b *bridgeRunner) failFatal(err error) {
	b.mu.Lock()
	if b.fatalErr == nil {
		b.fatalErr = err
	}
	b.mu.Unlock()
	select {
	case b.fatalCh <- err:
	default:
	}
	b.cancel()
}

func (b *bridgeRunner) startProgress(idKey string, params json.RawMessage) {
	if idKey == "" {
		return
	}
	var p struct {
		Meta *struct {
			ProgressToken json.RawMessage `json:"progressToken"`
		} `json:"_meta"`
	}
	if err := json.Unmarshal(params, &p); err != nil || p.Meta == nil {
		return
	}
	token := json.RawMessage(bytes.TrimSpace(p.Meta.ProgressToken))
	if len(token) == 0 || bytes.Equal(token, []byte("null")) {
		return
	}
	token = slices.Clone(token)
	ctx, cancel := context.WithCancel(b.ctx)
	watch := &progressWatch{cancel: cancel}
	b.mu.Lock()
	if b.progress == nil {
		b.progress = make(map[string]*progressWatch)
	}
	if old := b.progress[idKey]; old != nil {
		old.cancel()
	}
	b.progress[idKey] = watch
	b.mu.Unlock()

	go func() {
		ticker := time.NewTicker(b.opts.ProgressInterval)
		defer ticker.Stop()
		progress := 0
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				progress++
				// Re-check cancellation while holding the output lock so a
				// tick that raced the final response can never be written
				// after it: the response path cancels before taking outMu.
				b.writeProgressIfActive(ctx, map[string]any{
					"jsonrpc": "2.0",
					"method":  "notifications/progress",
					"params": map[string]any{
						"progressToken": token,
						"progress":      progress,
					},
				})
			}
		}
	}()
}

func (b *bridgeRunner) writeProgressIfActive(ctx context.Context, v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		return
	}
	b.outMu.Lock()
	defer b.outMu.Unlock()
	select {
	case <-ctx.Done():
		return
	default:
	}
	buf := make([]byte, len(raw)+1)
	copy(buf, raw)
	buf[len(raw)] = '\n'
	_, _ = b.out.Write(buf)
}

func (b *bridgeRunner) stopProgress(idKey string) {
	if idKey == "" {
		return
	}
	b.mu.Lock()
	watch := b.progress[idKey]
	delete(b.progress, idKey)
	b.mu.Unlock()
	if watch != nil {
		watch.cancel()
	}
}

// trackPending records an in-flight request so a connection loss can classify
// it and either answer -32010 or queue it for one safe retry.
func (b *bridgeRunner) trackPending(idKey string, rawID json.RawMessage, method string, params, frame []byte) {
	if idKey == "" {
		return
	}
	b.mu.Lock()
	b.pending[idKey] = slices.Clone(rawID)
	b.pendingMethod[idKey] = method
	b.pendingParams[idKey] = slices.Clone(params)
	b.pendingFrame[idKey] = slices.Clone(frame)
	if method == "initialize" || method == "tools/list" {
		b.pendingKind[idKey] = method
	}
	b.mu.Unlock()
}

// resolvePending removes a request when its final response arrives and stops
// its progress ticker.
func (b *bridgeRunner) resolvePending(idKey string) (kind string) {
	b.mu.Lock()
	kind = b.pendingKind[idKey]
	delete(b.pending, idKey)
	delete(b.pendingKind, idKey)
	delete(b.pendingMethod, idKey)
	delete(b.pendingParams, idKey)
	delete(b.pendingFrame, idKey)
	delete(b.retried, idKey)
	b.mu.Unlock()
	b.stopProgress(idKey)
	return kind
}

func (b *bridgeRunner) readUpstream(ctx context.Context, conn *bridgeConn) {
	reader := bufio.NewReaderSize(conn.conn, 64*1024)
	for {
		line, tooLarge, err := readFrameLine(reader, MaxJSONFrameBytes)
		if tooLarge {
			// The oversized line has already been drained to its newline; stay
			// on this connection and answer the request with a recoverable error.
			id := extractRPCID(line)
			idKey := canonicalID(id)
			if idKey != "" {
				b.resolvePending(idKey)
			}
			_ = b.writeJSON(frameTooLargeResponse(id))
			continue
		}
		if err != nil {
			break
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		var env rpcEnvelope
		if json.Unmarshal(trimmed, &env) == nil && env.Method == "" && len(env.ID) > 0 {
			idKey := canonicalID(env.ID)
			kind := b.resolvePending(idKey)

			if kind == "initialize" && env.Error == nil {
				if err := verifyInitializeResult(env.Result); err != nil {
					_ = conn.close()
					b.failFatal(unavailableErr("bridge verification failed: %v", err))
					return
				}
			}
			if kind == "tools/list" && env.Error == nil {
				refs, err := verifyToolsListResult(env.Result)
				if err != nil {
					_ = conn.close()
					b.failFatal(unavailableErr("bridge verification failed: %v", err))
					return
				}
				if refs != nil {
					b.mu.Lock()
					b.registeredRefs = refs
					b.mu.Unlock()
				}
			}
		}
		if err := b.writeRawLine(trimmed); err != nil {
			_ = conn.close()
			b.failFatal(err)
			return
		}
	}

	b.handleConnLost(conn)
}

type lostRequest struct {
	idKey  string
	rawID  json.RawMessage
	method string
	params json.RawMessage
	frame  []byte
}

// handleConnLost performs the once-only transition away from a dead upstream
// connection: unsafe in-flight calls get -32010 immediately, idempotent
// metadata calls are queued for exactly one post-reconnect retry, and a
// continuous reconnect loop is started unless stdin ended or a fatal error is
// already set.
func (b *bridgeRunner) handleConnLost(conn *bridgeConn) {
	_ = conn.close()

	b.mu.Lock()
	if b.upstream != conn {
		b.mu.Unlock()
		return
	}
	b.upstream = nil
	lost := make([]lostRequest, 0, len(b.pending))
	for idKey, rawID := range b.pending {
		lost = append(lost, lostRequest{
			idKey:  idKey,
			rawID:  rawID,
			method: b.pendingMethod[idKey],
			params: b.pendingParams[idKey],
			frame:  b.pendingFrame[idKey],
		})
	}
	clear(b.pending)
	clear(b.pendingKind)
	clear(b.pendingMethod)
	clear(b.pendingParams)
	clear(b.pendingFrame)
	stdinDone := b.stdinDone
	alreadyFatal := b.fatalErr != nil
	startReconnect := !stdinDone && !alreadyFatal && b.ctx.Err() == nil && !b.reconnecting
	if startReconnect {
		b.reconnecting = true
		b.reconnCh = make(chan struct{})
	}
	b.mu.Unlock()

	var retryQueue []queuedRequest
	for _, req := range lost {
		b.mu.Lock()
		alreadyRetried := b.retried[req.idKey]
		delete(b.retried, req.idKey)
		b.mu.Unlock()
		safe := safeToRetryMethod(req.method, req.params) && len(req.frame) > 0 && !alreadyRetried
		if safe {
			retryQueue = append(retryQueue, queuedRequest{
				idKey:  req.idKey,
				rawID:  req.rawID,
				method: req.method,
				params: req.params,
				frame:  req.frame,
			})
			continue
		}
		b.stopProgress(req.idKey)
		_ = b.writeJSON(transportLostResponse(req.rawID, safeToRetryMethod(req.method, req.params), 0))
	}
	if len(retryQueue) > 0 {
		b.mu.Lock()
		b.retryQueue = append(b.retryQueue, retryQueue...)
		b.mu.Unlock()
	}

	if startReconnect {
		go b.reconnectLoop(b.ctx)
	}
	if stdinDone {
		b.closeDone.Do(func() { close(b.doneCh) })
	}
}

func (b *bridgeRunner) reconnectLoop(ctx context.Context) {
	startedAt := time.Now()
	for attempt := 0; ; attempt++ {
		if b.opts.ReconnectAttempts > 0 && attempt >= b.opts.ReconnectAttempts {
			b.finishReconnect(nil, unavailableErr("kernel connection lost and reconnect failed after %d attempts", attempt))
			return
		}
		if b.opts.ReconnectMaxElapsed > 0 && time.Since(startedAt) >= b.opts.ReconnectMaxElapsed {
			b.finishReconnect(nil, unavailableErr("kernel reconnect window exceeded after %s", b.opts.ReconnectMaxElapsed))
			return
		}
		if delay := b.opts.reconnectDelay(attempt); delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				b.finishReconnect(nil, ctx.Err())
				return
			case <-timer.C:
			}
		}
		candidate, err := dialVerifiedSocket(b.opts.SocketPath, b.opts.HandshakeTimeout)
		if err == nil {
			b.mu.Lock()
			replayInit := slices.Clone(b.lastInit)
			b.mu.Unlock()
			refs, handshakeErr := bridgeHandshake(ctx, candidate, replayInit, b.opts.HandshakeTimeout)
			if handshakeErr == nil {
				if refs != nil {
					b.mu.Lock()
					b.registeredRefs = refs
					b.mu.Unlock()
				}
				b.finishReconnect(candidate, nil)
				return
			}
			_ = candidate.close()
		}
	}
}

func (b *bridgeRunner) finishReconnect(candidate *bridgeConn, err error) {
	b.mu.Lock()
	ch := b.reconnCh
	b.reconnecting = false
	if err != nil || candidate == nil || b.stdinDone || b.fatalErr != nil {
		if candidate != nil {
			_ = candidate.close()
		}
		stdinDone := b.stdinDone
		if err != nil && !stdinDone && b.fatalErr == nil {
			b.fatalErr = err
		}
		b.mu.Unlock()
		if ch != nil {
			close(ch)
		}
		if stdinDone {
			b.closeDone.Do(func() { close(b.doneCh) })
			return
		}
		if err != nil && !errors.Is(err, context.Canceled) {
			b.failFatal(err)
		}
		return
	}
	b.upstream = candidate
	queue := slices.Clone(b.retryQueue)
	b.retryQueue = nil
	b.mu.Unlock()
	if ch != nil {
		close(ch)
	}
	go b.readUpstream(b.ctx, candidate)
	go b.flushRetryQueue(candidate, queue)
}

// flushRetryQueue re-sends metadata requests that were lost before their
// single automatic retry. Each request is marked retried so a second loss is
// answered with -32010 instead of looping forever.
func (b *bridgeRunner) flushRetryQueue(conn *bridgeConn, queue []queuedRequest) {
	for _, req := range queue {
		b.mu.Lock()
		if b.retried == nil {
			b.retried = make(map[string]bool)
		}
		b.retried[req.idKey] = true
		b.pending[req.idKey] = slices.Clone(req.rawID)
		b.pendingMethod[req.idKey] = req.method
		b.pendingParams[req.idKey] = slices.Clone(req.params)
		b.pendingFrame[req.idKey] = slices.Clone(req.frame)
		b.mu.Unlock()
		if err := conn.writeLine(req.frame); err != nil {
			_ = conn.close()
			return
		}
	}
}

type pendingRequest struct {
	idKey  string
	rawID  json.RawMessage
	method string
	params json.RawMessage
	frame  []byte
}

func (b *bridgeRunner) acquireAndTrack(ctx context.Context, req pendingRequest) (*bridgeConn, error) {
	for {
		b.mu.Lock()
		if b.fatalErr != nil {
			err := b.fatalErr
			b.mu.Unlock()
			return nil, err
		}
		if b.upstream != nil {
			conn := b.upstream
			b.mu.Unlock()
			b.trackPending(req.idKey, req.rawID, req.method, req.params, req.frame)
			return conn, nil
		}
		if b.reconnecting && b.reconnCh != nil {
			ch := b.reconnCh
			b.mu.Unlock()
			select {
			case <-ch:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		b.mu.Unlock()
		return nil, unavailableErr("kernel upstream unavailable")
	}
}

func (b *bridgeRunner) handleClientLine(ctx context.Context, line []byte) error {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return nil
	}
	var generic any
	if err := json.Unmarshal(trimmed, &generic); err != nil {
		return b.writeJSON(rpcErr(json.RawMessage("null"), -32700, "parse error", nil))
	}
	if _, ok := generic.(map[string]any); !ok {
		return b.writeJSON(rpcErr(json.RawMessage("null"), -32600, "invalid request", nil))
	}
	var env rpcEnvelope
	if err := json.Unmarshal(trimmed, &env); err != nil {
		return b.writeJSON(rpcErr(json.RawMessage("null"), -32700, "parse error", nil))
	}

	replyID := env.ID
	if len(bytes.TrimSpace(replyID)) == 0 {
		replyID = json.RawMessage("null")
	}
	outbound := trimmed

	// Cancellation stops the progress heartbeat immediately even if the
	// kernel later sends a final response.
	if env.Method == "notifications/cancelled" {
		b.stopProgress(cancelledRequestID(env.Params))
	}

	switch env.Method {
	case "initialize":
		enriched, params, err := withBridgeInstanceID(trimmed, b.opts.InstanceID)
		if err == nil {
			outbound = enriched
			b.mu.Lock()
			b.lastInit = params
			b.mu.Unlock()
		} else {
			b.mu.Lock()
			b.lastInit = slices.Clone(env.Params)
			b.mu.Unlock()
		}
	case "tools/call":
		var call struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(env.Params, &call); err != nil || strings.TrimSpace(call.Name) == "" {
			return b.writeJSON(rpcErr(replyID, CodeInvalidArguments, "invalid tools/call params", nil))
		}
		if !isAllowedL1Tool(call.Name) {
			return b.writeJSON(rpcErr(replyID, CodeTierMethodForbidden,
				fmt.Sprintf("%s: tool is not allowed on the L1 bridge", ReasonTierMethodForbidden),
				map[string]any{"reason": ReasonTierMethodForbidden, "tier": "L1"}))
		}
		if field := PreflightL1ArgsField(call.Arguments, b.opts.Policy); field != "" {
			return b.writeJSON(bridgeRawIdentifierDenied(replyID, field))
		}
		b.mu.Lock()
		refs := b.registeredRefs
		b.mu.Unlock()
		if rejected := PreflightL1RegisteredRefs(call.Name, call.Arguments, refs); rejected != nil {
			rejected.ID = replyID
			return b.writeJSON(rejected)
		}
	}

	idKey := ""
	if env.Method != "" && len(bytes.TrimSpace(env.ID)) > 0 {
		idKey = canonicalID(env.ID)
	}
	conn, err := b.acquireAndTrack(ctx, pendingRequest{
		idKey:  idKey,
		rawID:  env.ID,
		method: env.Method,
		params: env.Params,
		frame:  outbound,
	})
	if err != nil {
		return err
	}

	if err := conn.writeLine(outbound); err != nil {
		// The connection may have closed between acquire and write (idle close
		// race). Run the same loss path so the request gets -32010 or one safe
		// retry instead of vanishing.
		b.handleConnLost(conn)
		return nil
	}
	if idKey != "" {
		b.startProgress(idKey, env.Params)
	}
	return nil
}

// withBridgeInstanceID injects the stable bridge identity into
// params.clientInfo.bridgeInstanceId and returns the enriched frame plus the
// enriched params for handshake replay.
func withBridgeInstanceID(line []byte, instanceID string) ([]byte, json.RawMessage, error) {
	var envelope map[string]any
	if err := json.Unmarshal(line, &envelope); err != nil {
		return nil, nil, err
	}
	params, ok := envelope["params"].(map[string]any)
	if !ok || params == nil {
		params = map[string]any{}
		envelope["params"] = params
	}
	clientInfo, _ := params["clientInfo"].(map[string]any)
	if clientInfo == nil {
		clientInfo = map[string]any{}
	}
	clientInfo["bridgeInstanceId"] = instanceID
	params["clientInfo"] = clientInfo
	frame, err := json.Marshal(envelope)
	if err != nil {
		return nil, nil, err
	}
	paramsRaw, err := json.Marshal(params)
	if err != nil {
		return nil, nil, err
	}
	return frame, paramsRaw, nil
}

// RunBridge verifies the resident L1 Unix socket and bridges NDJSON-RPC 2.0
// between in/out and the daemon, reconnecting transparently across daemon
// restarts and failing closed with ExitKernelUnavailable (69) when unreachable.
func RunBridge(ctx context.Context, opts BridgeOptions, in io.Reader, out io.Writer) error {
	opts = opts.withDefaults()

	probe, err := dialVerifiedSocket(opts.SocketPath, opts.HandshakeTimeout)
	if err != nil {
		return unavailableErr("kernel unavailable (%v)", err)
	}
	initialRefs, err := bridgeHandshake(ctx, probe, defaultBridgeInitParams, opts.HandshakeTimeout)
	if err != nil {
		_ = probe.close()
		return unavailableErr("kernel unavailable (%v)", err)
	}
	_ = probe.close()

	upstream, err := dialVerifiedSocket(opts.SocketPath, opts.HandshakeTimeout)
	if err != nil {
		return unavailableErr("kernel unavailable (%v)", err)
	}

	bridgeCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	runner := &bridgeRunner{
		ctx:            bridgeCtx,
		opts:           opts,
		out:            out,
		upstream:       upstream,
		registeredRefs: initialRefs,
		pending:        make(map[string]json.RawMessage),
		pendingKind:    make(map[string]string),
		pendingMethod:  make(map[string]string),
		pendingParams:  make(map[string]json.RawMessage),
		pendingFrame:   make(map[string][]byte),
		progress:       make(map[string]*progressWatch),
		retried:        make(map[string]bool),
		fatalCh:        make(chan error, 1),
		doneCh:         make(chan struct{}),
		cancel:         cancel,
	}
	go runner.readUpstream(bridgeCtx, upstream)

	type stdinLine struct {
		data     []byte
		tooLarge bool
		err      error
	}
	lineCh := make(chan stdinLine)
	go func() {
		defer close(lineCh)
		reader := bufio.NewReaderSize(in, 64*1024)
		for {
			data, tooLarge, err := readFrameLine(reader, MaxJSONFrameBytes)
			select {
			case lineCh <- stdinLine{data: data, tooLarge: tooLarge, err: err}:
			case <-bridgeCtx.Done():
				return
			}
			if err != nil && !tooLarge {
				return
			}
		}
	}()

	for {
		select {
		case err := <-runner.fatalCh:
			return err
		case <-bridgeCtx.Done():
			runner.mu.Lock()
			fErr := runner.fatalErr
			u := runner.upstream
			runner.mu.Unlock()
			if u != nil {
				_ = u.close()
			}
			if fErr != nil {
				return fErr
			}
			return ctx.Err()
		case ev, ok := <-lineCh:
			if ev.tooLarge {
				// Oversized client frame: answer recoverably and keep the
				// session and its budget alive. The line was already drained.
				_ = runner.writeJSON(frameTooLargeResponse(extractRPCID(ev.data)))
				continue
			}
			if !ok || errors.Is(ev.err, io.EOF) {
				if len(ev.data) > 0 {
					if err := runner.handleClientLine(bridgeCtx, ev.data); err != nil {
						return err
					}
				}
				runner.mu.Lock()
				runner.stdinDone = true
				u := runner.upstream
				runner.mu.Unlock()
				if u == nil {
					cancel()
					return nil
				}
				_ = u.closeWrite()
				select {
				case <-runner.doneCh:
					return nil
				case err := <-runner.fatalCh:
					return err
				case <-ctx.Done():
					_ = u.close()
					return ctx.Err()
				}
			}
			if ev.err != nil {
				runner.mu.Lock()
				u := runner.upstream
				runner.mu.Unlock()
				if u != nil {
					_ = u.close()
				}
				return ev.err
			}
			if err := runner.handleClientLine(bridgeCtx, ev.data); err != nil {
				return err
			}
		}
	}
}
