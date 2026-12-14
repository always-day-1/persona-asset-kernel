package mcp

import (
	"bufio"
	"bytes"
	"context"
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
)

const (
	// ExitKernelUnavailable matches BSD EX_UNAVAILABLE and integrations/botmux/mcp.mjs.
	ExitKernelUnavailable = 69

	DefaultBridgeSocketEnv = "ASSET_KERNEL_L1_SOCKET"
	DefaultBridgePolicyEnv = "ASSET_KERNEL_L1_POLICY"

	defaultBridgeHandshakeTimeout  = 5 * time.Second
	defaultBridgeReconnectAttempts = 5
	defaultBridgeReconnectBase     = 200 * time.Millisecond
	maxBridgeLineBytes             = 16 * 1024 * 1024
)

// allowedL1Tools is the sorted 10-tool L1 allowlist enforced by the bridge.
var allowedL1Tools = []string{
	"assertion_register",
	"doc_exec_packet",
	"doc_meta",
	"doc_outline",
	"repo_bundle_close",
	"repo_exec_packet",
	"repo_outline",
	"repo_review_packet",
	"repo_tree",
	"repo_verify_gate",
}

// AllowedL1Tools returns a sorted copy of the exact L1 bridge tool allowlist.
func AllowedL1Tools() []string {
	return slices.Clone(allowedL1Tools)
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

// EncodePreflightPolicy encodes lowercase entries (length >= 4) using the same
// base64url salted-digest format as integrations/botmux/mcp.mjs.
func EncodePreflightPolicy(entries []string, salt string) string {
	seenVals := make(map[string]struct{}, len(entries))
	seenSizes := make(map[int]struct{})
	var sizes []int
	var digests []string
	for _, entry := range entries {
		lower := strings.ToLower(entry)
		rlen := len([]rune(lower))
		if rlen < 4 {
			continue
		}
		if _, dup := seenVals[lower]; dup {
			continue
		}
		seenVals[lower] = struct{}{}
		if _, ok := seenSizes[rlen]; !ok {
			seenSizes[rlen] = struct{}{}
			sizes = append(sizes, rlen)
		}
		digests = append(digests, preflightDigest(salt, lower))
	}
	slices.Sort(sizes)
	payload, _ := json.Marshal(map[string]any{
		"salt":    salt,
		"sizes":   sizes,
		"digests": digests,
	})
	return base64.RawURLEncoding.EncodeToString(payload)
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

// PreflightL1Args inspects tools/call arguments before sending to l1.sock.
// It returns true when a raw path, URL, enterprise host, token, raw-asset key,
// or salted policy digest is detected.
func PreflightL1Args(args json.RawMessage, policy *PreflightPolicy) bool {
	trimmed := bytes.TrimSpace(args)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return false
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(trimmed, &top) == nil {
		for key := range top {
			if strings.EqualFold(key, "worktree") || strings.EqualFold(key, "doc_id") {
				return true
			}
		}
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	for {
		tok, err := dec.Token()
		if err != nil {
			return err != io.EOF
		}
		if s, ok := tok.(string); ok {
			if requestPath.MatchString(s) || matchesEnterpriseHost(s) || bridgeRawToken.MatchString(s) || policy.matches(s) {
				return true
			}
		}
	}
}

func bridgeRawIdentifierDenied(id json.RawMessage) *rpcResponse {
	const hint = "Remove paths, links and host names from text. Retry with repo_ref or doc_ref and relative file names."
	return &rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result: map[string]any{
			"isError": true,
			"content": []map[string]any{
				{"type": "text", "text": errRawIdentifier.Error()},
				{"type": "text", "text": hint},
			},
			"structuredContent": map[string]any{
				"code":        errRawIdentifier.Error(),
				"recoverable": true,
				"hint":        hint,
			},
		},
	}
}

// RegisteredRefs holds the registered repo_ref and doc_ref handle sets learned
// from the L1 daemon's tools/list schemas so the bridge can fail closed locally
// with an actionable self-healing hint before sending an unregistered handle.
type RegisteredRefs struct {
	RepoKnown bool
	RepoRefs  map[string]struct{}
	DocKnown  bool
	DocRefs   map[string]struct{}
}

// ExtractRegisteredRefs parses registered repo_ref and doc_ref handles from a
// verified tools/list result. Returns nil when the schemas omit ref properties.
func ExtractRegisteredRefs(raw json.RawMessage) *RegisteredRefs {
	var res struct {
		Tools []struct {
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
		RepoRefs: make(map[string]struct{}),
		DocRefs:  make(map[string]struct{}),
	}
	for _, tool := range res.Tools {
		for _, spec := range []struct {
			field  string
			known  *bool
			target map[string]struct{}
		}{
			{"repo_ref", &out.RepoKnown, out.RepoRefs},
			{"doc_ref", &out.DocKnown, out.DocRefs},
		} {
			prop, ok := tool.InputSchema.Properties[spec.field]
			if !ok {
				continue
			}
			switch {
			case len(prop.Enum) > 0:
				*spec.known = true
				for _, item := range prop.Enum {
					if item != "" {
						spec.target[item] = struct{}{}
					}
				}
			case prop.Not != nil:
				*spec.known = true
			case strings.HasPrefix(prop.Description, spec.field+"s:"):
				*spec.known = true
				rest := strings.TrimPrefix(prop.Description, spec.field+"s:")
				if idx := strings.Index(rest, ". "); idx >= 0 {
					rest = rest[:idx]
				}
				rest = strings.TrimSpace(rest)
				if rest != "" {
					for _, entry := range strings.Split(rest, ",") {
						fields := strings.Fields(entry)
						if len(fields) > 0 {
							spec.target[fields[0]] = struct{}{}
						}
					}
				}
			}
		}
	}
	if !out.RepoKnown && !out.DocKnown {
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

// PreflightL1RegisteredRefs checks tools/call repo_ref and doc_ref arguments
// against the registered handles advertised in tools/list.
func PreflightL1RegisteredRefs(args json.RawMessage, refs *RegisteredRefs) (field string, allowed []string, rejected bool) {
	if refs == nil {
		return "", nil, false
	}
	trimmed := bytes.TrimSpace(args)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return "", nil, false
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
		return "", nil, false
	}
	if refs.RepoKnown {
		if rawRef, ok := obj["repo_ref"]; ok {
			var value string
			if err := json.Unmarshal(rawRef, &value); err != nil {
				return "repo_ref", sortedRefKeys(refs.RepoRefs), true
			}
			handle := value
			if slash := strings.IndexByte(value, '/'); slash >= 0 {
				handle = value[:slash]
			}
			if _, ok := refs.RepoRefs[handle]; !ok {
				return "repo_ref", sortedRefKeys(refs.RepoRefs), true
			}
		}
	}
	if refs.DocKnown {
		if rawRef, ok := obj["doc_ref"]; ok {
			var value string
			if err := json.Unmarshal(rawRef, &value); err != nil || strings.ContainsRune(value, '/') {
				return "doc_ref", sortedRefKeys(refs.DocRefs), true
			}
			if _, ok := refs.DocRefs[value]; !ok {
				return "doc_ref", sortedRefKeys(refs.DocRefs), true
			}
		}
	}
	return "", nil, false
}

func bridgeUnregisteredRef(id json.RawMessage, field string, allowed []string) *rpcResponse {
	checkCode := "CHECK_REPO_REF"
	allowedLabel := "none"
	if len(allowed) > 0 {
		allowedLabel = strings.Join(allowed, ", ")
	}
	hint := fmt.Sprintf("Use only a registered repo_ref handle from allowed (%s); never pass a guessed repo, directory, worktree, or package name. Put subdirectories and files in subpath or paths.", allowedLabel)
	if field == "doc_ref" {
		checkCode = "CHECK_DOC_REF"
		hint = fmt.Sprintf("Use only a registered doc_ref handle from allowed (%s) verbatim.", allowedLabel)
	}
	return &rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result: map[string]any{
			"isError": true,
			"content": []map[string]any{
				{"type": "text", "text": errRefUnknown.Error()},
				{"type": "text", "text": checkCode},
				{"type": "text", "text": "UNREGISTERED_REF"},
			},
			"structuredContent": map[string]any{
				"code":        errRefUnknown.Error(),
				"error_code":  errRefUnknown.Error(),
				"field":       field,
				"reason":      "UNREGISTERED_REF",
				"allowed":     allowed,
				"recoverable": true,
				"hint":        hint,
			},
		},
	}
}

// canonicalRelative mirrors canonicalRelative in integrations/botmux/mcp.mjs:
// root spellings ("", ".", "./") collapse to "" so subpath is omitted, and a
// benign leading "./" prefix on a valid relative path is stripped; traversal,
// empty, interior ".", and ".git" segments are left untouched so downstream
// fails closed.
func canonicalRelative(value string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "/" {
		return ""
	}
	trimmed = strings.TrimRight(trimmed, "/")
	trimmed = strings.TrimSuffix(trimmed, "/.")
	for strings.HasPrefix(trimmed, "./") {
		trimmed = strings.TrimPrefix(trimmed, "./")
	}
	if trimmed == "" || trimmed == "." {
		return ""
	}
	for _, part := range strings.Split(trimmed, "/") {
		if part == "" || part == "." || part == ".." || strings.EqualFold(part, ".git") {
			return value
		}
	}
	return trimmed
}

// CanonicalizeL1RootPaths normalizes root subpath ("", ".", "./") by omitting
// subpath and collapses trailing root suffixes on repo_ref handles.
func CanonicalizeL1RootPaths(args json.RawMessage) (json.RawMessage, bool) {
	trimmed := bytes.TrimSpace(args)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return args, false
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
		return args, false
	}
	changed := false
	if rawSub, ok := obj["subpath"]; ok {
		var sub string
		if json.Unmarshal(rawSub, &sub) == nil {
			canonical := canonicalRelative(sub)
			if canonical == "" {
				delete(obj, "subpath")
				changed = true
			} else if canonical != sub {
				if encoded, err := json.Marshal(canonical); err == nil {
					obj["subpath"] = encoded
					changed = true
				}
			}
		}
	}
	if rawRef, ok := obj["repo_ref"]; ok {
		var ref string
		if json.Unmarshal(rawRef, &ref) == nil {
			if slash := strings.IndexByte(ref, '/'); slash >= 0 {
				handle := ref[:slash]
				canonical := canonicalRelative(ref[slash+1:])
				updated := handle
				if canonical != "" {
					updated = handle + "/" + canonical
				}
				if updated != ref {
					if encoded, err := json.Marshal(updated); err == nil {
						obj["repo_ref"] = encoded
						changed = true
					}
				}
			}
		}
	}
	if !changed {
		return args, false
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return args, false
	}
	return out, true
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

var defaultBridgeInitParams = json.RawMessage(`{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"persona-asset-kernel-bridge","version":"0.2.0"}}`)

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
			line, err := readBoundedLine(reader, maxBridgeLineBytes)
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

func readBoundedLine(r *bufio.Reader, maxBytes int) ([]byte, error) {
	var buf []byte
	for {
		frag, isPrefix, err := r.ReadLine()
		if len(frag) > 0 {
			if len(buf)+len(frag) > maxBytes {
				return nil, errors.New("json-rpc frame exceeds maximum size")
			}
			buf = append(buf, frag...)
		}
		if err != nil {
			if errors.Is(err, io.EOF) && len(buf) > 0 {
				return buf, nil
			}
			return nil, err
		}
		if !isPrefix {
			return buf, nil
		}
	}
}

// BridgeOptions configures the stdio <-> l1.sock MCP bridge.
type BridgeOptions struct {
	SocketPath        string
	Policy            *PreflightPolicy
	HandshakeTimeout  time.Duration
	ReconnectAttempts int
	ReconnectBase     time.Duration
	Log               io.Writer
}

func (o BridgeOptions) withDefaults() BridgeOptions {
	if o.HandshakeTimeout <= 0 {
		o.HandshakeTimeout = defaultBridgeHandshakeTimeout
	}
	if o.ReconnectAttempts <= 0 {
		o.ReconnectAttempts = defaultBridgeReconnectAttempts
	}
	if o.ReconnectBase <= 0 {
		o.ReconnectBase = defaultBridgeReconnectBase
	}
	if o.Log == nil {
		o.Log = os.Stderr
	}
	return o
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

func (b *bridgeRunner) readUpstream(ctx context.Context, conn *bridgeConn) {
	reader := bufio.NewReaderSize(conn.conn, 64*1024)
	for {
		line, err := readBoundedLine(reader, maxBridgeLineBytes)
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
			b.mu.Lock()
			kind := b.pendingKind[idKey]
			delete(b.pending, idKey)
			delete(b.pendingKind, idKey)
			b.mu.Unlock()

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

	_ = conn.close()

	b.mu.Lock()
	if b.upstream != conn {
		b.mu.Unlock()
		return
	}
	b.upstream = nil
	lostIDs := make([]json.RawMessage, 0, len(b.pending))
	for _, rawID := range b.pending {
		lostIDs = append(lostIDs, rawID)
	}
	clear(b.pending)
	clear(b.pendingKind)
	stdinDone := b.stdinDone
	alreadyFatal := b.fatalErr != nil
	if !stdinDone && !alreadyFatal && ctx.Err() == nil && !b.reconnecting {
		b.reconnecting = true
		b.reconnCh = make(chan struct{})
		go b.reconnectLoop(ctx)
	}
	b.mu.Unlock()

	for _, id := range lostIDs {
		_ = b.writeJSON(rpcErr(id, CodeTierMethodForbidden, "KERNEL_CONNECTION_LOST", nil))
	}
	if stdinDone {
		b.closeDone.Do(func() { close(b.doneCh) })
	}
}

func (b *bridgeRunner) reconnectLoop(ctx context.Context) {
	var lastErr error
	for attempt := 0; attempt < b.opts.ReconnectAttempts; attempt++ {
		if attempt > 0 {
			delay := b.opts.ReconnectBase << attempt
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
		if err != nil {
			lastErr = err
			continue
		}
		b.mu.Lock()
		replayInit := slices.Clone(b.lastInit)
		b.mu.Unlock()
		refs, err := bridgeHandshake(ctx, candidate, replayInit, b.opts.HandshakeTimeout)
		if err != nil {
			lastErr = err
			_ = candidate.close()
			continue
		}
		if refs != nil {
			b.mu.Lock()
			b.registeredRefs = refs
			b.mu.Unlock()
		}
		b.finishReconnect(candidate, nil)
		return
	}
	b.finishReconnect(nil, unavailableErr("kernel connection lost and reconnect failed: %v", lastErr))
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
		if err != nil {
			b.failFatal(err)
		}
		return
	}
	b.upstream = candidate
	b.mu.Unlock()
	if ch != nil {
		close(ch)
	}
	go b.readUpstream(b.ctx, candidate)
}

func (b *bridgeRunner) acquireAndTrack(ctx context.Context, idKey string, rawID json.RawMessage, method string) (*bridgeConn, error) {
	for {
		b.mu.Lock()
		if b.fatalErr != nil {
			err := b.fatalErr
			b.mu.Unlock()
			return nil, err
		}
		if b.upstream != nil {
			conn := b.upstream
			if idKey != "" {
				b.pending[idKey] = slices.Clone(rawID)
				if method == "initialize" || method == "tools/list" {
					b.pendingKind[idKey] = method
				}
			}
			b.mu.Unlock()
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

	switch env.Method {
	case "initialize":
		b.mu.Lock()
		b.lastInit = slices.Clone(env.Params)
		b.mu.Unlock()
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
		if PreflightL1Args(call.Arguments, b.opts.Policy) {
			return b.writeJSON(bridgeRawIdentifierDenied(replyID))
		}
		effectiveArgs := call.Arguments
		if canonicalArgs, changed := CanonicalizeL1RootPaths(call.Arguments); changed {
			effectiveArgs = canonicalArgs
			var frame map[string]json.RawMessage
			var params map[string]json.RawMessage
			if json.Unmarshal(trimmed, &frame) == nil && json.Unmarshal(frame["params"], &params) == nil {
				params["arguments"] = canonicalArgs
				if newParams, err := json.Marshal(params); err == nil {
					frame["params"] = newParams
					if rebuilt, err := json.Marshal(frame); err == nil {
						outbound = rebuilt
					}
				}
			}
		}
		b.mu.Lock()
		refs := b.registeredRefs
		b.mu.Unlock()
		if badField, allowed, rejected := PreflightL1RegisteredRefs(effectiveArgs, refs); rejected {
			return b.writeJSON(bridgeUnregisteredRef(replyID, badField, allowed))
		}
	}

	idKey := ""
	if env.Method != "" && len(bytes.TrimSpace(env.ID)) > 0 {
		idKey = canonicalID(env.ID)
	}
	conn, err := b.acquireAndTrack(ctx, idKey, env.ID, env.Method)
	if err != nil {
		return err
	}

	if err := conn.writeLine(outbound); err != nil {
		_ = conn.close()
		return nil
	}
	return nil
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
		fatalCh:        make(chan error, 1),
		doneCh:         make(chan struct{}),
		cancel:         cancel,
	}
	go runner.readUpstream(bridgeCtx, upstream)

	type stdinLine struct {
		data []byte
		err  error
	}
	lineCh := make(chan stdinLine)
	go func() {
		defer close(lineCh)
		reader := bufio.NewReaderSize(in, 64*1024)
		for {
			data, err := readBoundedLine(reader, maxBridgeLineBytes)
			select {
			case lineCh <- stdinLine{data: data, err: err}:
			case <-bridgeCtx.Done():
				return
			}
			if err != nil {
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
