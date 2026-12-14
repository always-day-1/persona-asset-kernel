package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

func createTestUnixSocket(t *testing.T, path string, perm os.FileMode) net.Listener {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("listen unix %s: %v", path, err)
	}
	if err := os.Chmod(path, perm); err != nil {
		_ = ln.Close()
		t.Fatalf("chmod %s: %v", path, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

func TestCheckBridgeSocket(t *testing.T) {
	base := t.TempDir()
	privDir := filepath.Join(base, "priv")
	if err := os.Mkdir(privDir, 0o700); err != nil {
		t.Fatal(err)
	}
	goodSock := filepath.Join(privDir, "l1.sock")
	createTestUnixSocket(t, goodSock, 0o600)

	if err := CheckBridgeSocket(goodSock); err != nil {
		t.Fatalf("valid 0600 socket rejected: %v", err)
	}

	// Relative path and traversal must be rejected.
	if err := CheckBridgeSocket("l1.sock"); err == nil {
		t.Fatal("accepted relative socket path")
	}
	if err := CheckBridgeSocket(privDir + "/../priv/l1.sock"); err == nil {
		t.Fatal("accepted traversal segment in socket path")
	}

	// Symlink to valid socket must be rejected.
	linkSock := filepath.Join(privDir, "link.sock")
	if err := os.Symlink(goodSock, linkSock); err != nil {
		t.Fatal(err)
	}
	if err := CheckBridgeSocket(linkSock); err == nil {
		t.Fatal("accepted symlink socket")
	}

	// Regular file with 0600 must be rejected.
	regFile := filepath.Join(privDir, "regular.sock")
	if err := os.WriteFile(regFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckBridgeSocket(regFile); err == nil {
		t.Fatal("accepted regular file as socket")
	}

	// Non-0600 socket modes must be rejected.
	for _, perm := range []os.FileMode{0o660, 0o644, 0o666} {
		badSock := filepath.Join(privDir, "bad-"+perm.String()+".sock")
		createTestUnixSocket(t, badSock, perm)
		if err := CheckBridgeSocket(badSock); err == nil {
			t.Fatalf("accepted unsafe socket mode %04o", perm)
		}
	}

	// Non-sticky group/world-writable ancestor directory must be rejected.
	writableAncestor := filepath.Join(base, "open")
	if err := os.Mkdir(writableAncestor, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(writableAncestor, 0o775); err != nil {
		t.Fatal(err)
	}
	nested := filepath.Join(writableAncestor, "sub")
	if err := os.Mkdir(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	nestedSock := filepath.Join(nested, "l1.sock")
	createTestUnixSocket(t, nestedSock, 0o600)
	if err := CheckBridgeSocket(nestedSock); err == nil {
		t.Fatal("accepted socket under non-sticky group-writable ancestor")
	}

	// Sticky ancestor directory (like /tmp) must be allowed.
	stickyAncestor := filepath.Join(base, "sticky")
	if err := os.Mkdir(stickyAncestor, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stickyAncestor, os.ModeSticky|0o777); err != nil {
		t.Fatal(err)
	}
	stickySub := filepath.Join(stickyAncestor, "run")
	if err := os.Mkdir(stickySub, 0o700); err != nil {
		t.Fatal(err)
	}
	stickySock := filepath.Join(stickySub, "l1.sock")
	createTestUnixSocket(t, stickySock, 0o600)
	if err := CheckBridgeSocket(stickySock); err != nil {
		t.Fatalf("rejected socket under sticky ancestor: %v", err)
	}
}

func TestBridgePreflightAndCanonicalize(t *testing.T) {
	var cases struct {
		Allow []string `json:"allow"`
		Deny  []string `json:"deny"`
	}
	fixture, err := os.ReadFile("../../integrations/botmux/preflight-cases.json")
	if err != nil || json.Unmarshal(fixture, &cases) != nil || len(cases.Allow) == 0 || len(cases.Deny) == 0 {
		t.Fatalf("load preflight-cases.json: %v", err)
	}

	policyToken := EncodePreflightPolicy([]string{"secret-org.example.invalid", "DocToken9988"}, "fixed-salt-01")
	policy, err := ParsePreflightPolicy(policyToken)
	if err != nil {
		t.Fatalf("ParsePreflightPolicy: %v", err)
	}

	for _, safe := range cases.Allow {
		raw, _ := json.Marshal(map[string]any{"repo_ref": "main", "intent": safe})
		if PreflightL1Args(raw, policy) {
			t.Fatalf("false positive preflight block on %q", safe)
		}
	}
	extraDeny := []string{
		"check SECRET-ORG.example.invalid/doc",
		"ref DocToken9988 here",
		"auth " + "Bearer " + "sampletok123",
		"key " + "sk-" + "testtoken1234",
		"-----BEGIN RSA " + "PRIVATE " + "KEY-----",
	}
	for _, unsafe := range append(cases.Deny, extraDeny...) {
		raw, _ := json.Marshal(map[string]any{"doc_ref": "spec1", "intent": unsafe})
		if !PreflightL1Args(raw, policy) {
			t.Fatalf("missed preflight deny on %q", unsafe)
		}
	}
	for _, rawKey := range []string{`{"worktree":"/tmp/x"}`, `{"DOC_ID":"abc"}`} {
		if !PreflightL1Args(json.RawMessage(rawKey), policy) {
			t.Fatalf("missed raw-asset key %s", rawKey)
		}
	}

	// Malformed policy tokens must fail closed.
	for _, bad := range []string{"!!!not-base64!!!", "e30", "eyJzYWx0IjoicyIsInNpemVzIjpbM10sImRpZ2VzdHMiOltdfQ"} {
		if _, err := ParsePreflightPolicy(bad); err == nil {
			t.Fatalf("accepted malformed policy token %q", bad)
		}
	}

	// Root path canonicalization.
	for _, tc := range []struct {
		in      string
		wantSub string // "<omitted>" means subpath key must be absent
		wantRef string
	}{
		{`{"repo_ref":"main","subpath":""}`, "<omitted>", "main"},
		{`{"repo_ref":"main","subpath":"."}`, "<omitted>", "main"},
		{`{"repo_ref":"main","subpath":"./"}`, "<omitted>", "main"},
		{`{"repo_ref":"main","subpath":"/"}`, "<omitted>", "main"},
		{`{"repo_ref":"main","subpath":"  ./  "}`, "<omitted>", "main"},
		{`{"repo_ref":"main","subpath":"internal/mcp/"}`, "internal/mcp", "main"},
		{`{"repo_ref":"main","subpath":"./internal/mcp/"}`, "internal/mcp", "main"},
		{`{"repo_ref":"main","subpath":"../etc"}`, "../etc", "main"},
		{`{"repo_ref":"main","subpath":".git/config"}`, ".git/config", "main"},
		{`{"repo_ref":"main/."}`, "<omitted>", "main"},
		{`{"repo_ref":"main/./"}`, "<omitted>", "main"},
		{`{"repo_ref":"main/./pkg/"}`, "<omitted>", "main/pkg"},
		{`{"repo_ref":"main/pkg/"}`, "<omitted>", "main/pkg"},
		{`{"repo_ref":"main/../etc"}`, "<omitted>", "main/../etc"},
	} {
		out, _ := CanonicalizeL1RootPaths(json.RawMessage(tc.in))
		var got map[string]any
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatalf("unmarshal %s: %v", out, err)
		}
		if tc.wantSub == "<omitted>" {
			if _, exists := got["subpath"]; exists {
				t.Fatalf("%s: expected subpath omitted, got %s", tc.in, out)
			}
		} else if got["subpath"] != tc.wantSub {
			t.Fatalf("%s: subpath=%v want %q", tc.in, got["subpath"], tc.wantSub)
		}
		if got["repo_ref"] != tc.wantRef {
			t.Fatalf("%s: repo_ref=%v want %q", tc.in, got["repo_ref"], tc.wantRef)
		}
	}
}

func startTestL1Server(t *testing.T, sockPath string, repoRoot string) (*Server, context.CancelFunc, <-chan error) {
	t.Helper()
	srv := newTestServer(repoRoot)
	tl, err := ListenUnix(sockPath, tier.L1)
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.ServeListeners(ctx, tl) }()
	return srv, cancel, done
}

func readJSONLine(t *testing.T, r *bufio.Reader) map[string]any {
	t.Helper()
	line, err := r.ReadBytes('\n')
	if err != nil {
		t.Fatalf("read bridge response: %v", err)
	}
	var msg map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(line), &msg); err != nil {
		t.Fatalf("decode bridge response %q: %v", string(line), err)
	}
	return msg
}

func TestBridgeRealUnixSocketRoundTripAndGuards(t *testing.T) {
	repoRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(repoRoot, "hello.txt"), []byte("ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(t.TempDir(), "run", "l1.sock")
	_, stopSrv, srvDone := startTestL1Server(t, sockPath, repoRoot)
	defer func() {
		stopSrv()
		<-srvDone
	}()

	policy, err := ParsePreflightPolicy(EncodePreflightPolicy([]string{"blocked-host.example.invalid"}, "salt-rt"))
	if err != nil {
		t.Fatal(err)
	}

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	bridgeDone := make(chan error, 1)
	go func() {
		bridgeDone <- RunBridge(ctx, BridgeOptions{
			SocketPath: sockPath,
			Policy:     policy,
			Log:        io.Discard,
		}, inR, outW)
		_ = outW.Close()
	}()
	defer inW.Close()

	respReader := bufio.NewReader(outR)
	send := func(line string) {
		t.Helper()
		if _, err := io.WriteString(inW, line+"\n"); err != nil {
			t.Fatalf("write stdin: %v", err)
		}
	}

	// 1. initialize + initialized notification + tools/list
	send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`)
	initResp := readJSONLine(t, respReader)
	serverInfo := initResp["result"].(map[string]any)["serverInfo"].(map[string]any)
	if serverInfo["name"] != ServerName {
		t.Fatalf("unexpected serverInfo: %v", initResp)
	}
	send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	send(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
	listResp := readJSONLine(t, respReader)
	rawTools := listResp["result"].(map[string]any)["tools"].([]any)
	gotNames := make([]string, 0, len(rawTools))
	for _, item := range rawTools {
		gotNames = append(gotNames, item.(map[string]any)["name"].(string))
	}
	slices.Sort(gotNames)
	if !slices.Equal(gotNames, AllowedL1Tools()) {
		t.Fatalf("tools/list mismatch: %v", gotNames)
	}

	// 2. repo_tree with root subpath "./" and "." is canonicalized and succeeds end-to-end.
	for id, sub := range map[int]string{3: "./", 4: ".", 5: ""} {
		req, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"method":  "tools/call",
			"params": map[string]any{
				"name":      "repo_tree",
				"arguments": map[string]any{"repo_ref": "r0", "subpath": sub},
			},
		})
		send(string(req))
		callResp := readJSONLine(t, respReader)
		res := callResp["result"].(map[string]any)
		if res["isError"] != false {
			t.Fatalf("repo_tree subpath=%q failed: %v", sub, callResp)
		}
		rawResp, _ := json.Marshal(res)
		if !strings.Contains(string(rawResp), "hello.txt") {
			t.Fatalf("repo_tree subpath=%q missing hello.txt: %s", sub, rawResp)
		}
	}

	// 3. L2-only and unknown tools are blocked at the bridge before hitting socket.
	for id, toolName := range map[int]string{6: "repo_slice", 7: "doc_patch", 8: "nonexistent_tool"} {
		req, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"method":  "tools/call",
			"params":  map[string]any{"name": toolName, "arguments": map[string]any{}},
		})
		send(string(req))
		denyResp := readJSONLine(t, respReader)
		errObj, ok := denyResp["error"].(map[string]any)
		if !ok || int(errObj["code"].(float64)) != CodeTierMethodForbidden {
			t.Fatalf("tool %s was not blocked with -32001: %v", toolName, denyResp)
		}
	}

	// 4. Inbound raw path and policy digest are blocked with recoverable ASSET_RAW_IDENTIFIER_DENIED.
	for id, badText := range map[int]string{
		9:  "open /data00/home/someone/repo",
		10: "see https://example.org/team/repo",
		11: "visit blocked-host.example.invalid/doc",
	} {
		req, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"method":  "tools/call",
			"params": map[string]any{
				"name":      "doc_meta",
				"arguments": map[string]any{"doc_ref": "spec1", "intent": badText},
			},
		})
		send(string(req))
		preflightResp := readJSONLine(t, respReader)
		raw, _ := json.Marshal(preflightResp)
		if !strings.Contains(string(raw), "ASSET_RAW_IDENTIFIER_DENIED") || !strings.Contains(string(raw), `"recoverable":true`) || strings.Contains(string(raw), badText) {
			t.Fatalf("bad preflight response for %q: %s", badText, raw)
		}
	}

	// 5. Invalid JSON produces -32700 parse error without killing the bridge.
	send(`{not-json`)
	parseResp := readJSONLine(t, respReader)
	if int(parseResp["error"].(map[string]any)["code"].(float64)) != -32700 {
		t.Fatalf("expected -32700 parse error, got %v", parseResp)
	}

	// 6. Clean stdin EOF exits 0.
	_ = inW.Close()
	if err := <-bridgeDone; err != nil {
		t.Fatalf("expected clean exit on EOF, got %v", err)
	}
}

func TestBridgeRejectsWrongTierOrIdentityAndUnavailable(t *testing.T) {
	// 1. Missing socket fails closed with exit 69.
	missing := filepath.Join(t.TempDir(), "missing.sock")
	err := RunBridge(context.Background(), BridgeOptions{
		SocketPath: missing,
		Log:        io.Discard,
	}, strings.NewReader(""), io.Discard)
	var berr *BridgeError
	if !errors.As(err, &berr) || berr.Code != ExitKernelUnavailable {
		t.Fatalf("missing socket must return exit 69, got %v", err)
	}

	// 2. Pointing L1 bridge at an L2 socket (16 tools) must fail closed with exit 69.
	l2Sock := filepath.Join(t.TempDir(), "run", "l2.sock")
	srv := newTestServer(t.TempDir())
	l2Listener, err := ListenUnix(l2Sock, tier.L2)
	if err != nil {
		t.Fatal(err)
	}
	l2Ctx, stopL2 := context.WithCancel(context.Background())
	l2Done := make(chan error, 1)
	go func() { l2Done <- srv.ServeListeners(l2Ctx, l2Listener) }()
	defer func() {
		stopL2()
		<-l2Done
	}()

	err = RunBridge(context.Background(), BridgeOptions{
		SocketPath:       l2Sock,
		HandshakeTimeout: 2 * time.Second,
		Log:              io.Discard,
	}, strings.NewReader(""), io.Discard)
	if !errors.As(err, &berr) || berr.Code != ExitKernelUnavailable {
		t.Fatalf("L2 socket must be rejected with exit 69, got %v", err)
	}

	// 3. Wrong MCP serverInfo.name must fail closed with exit 69.
	fakeDir := filepath.Join(t.TempDir(), "fake")
	if err := os.Mkdir(fakeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	fakeSock := filepath.Join(fakeDir, "l1.sock")
	ln := createTestUnixSocket(t, fakeSock, 0o600)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		sc := bufio.NewScanner(conn)
		if sc.Scan() {
			var req rpcEnvelope
			_ = json.Unmarshal(sc.Bytes(), &req)
			resp, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"protocolVersion": ProtocolVersion,
					"serverInfo":      map[string]any{"name": "impostor-server", "version": "1"},
				},
			})
			_, _ = conn.Write(append(resp, '\n'))
		}
	}()

	err = RunBridge(context.Background(), BridgeOptions{
		SocketPath:       fakeSock,
		HandshakeTimeout: 2 * time.Second,
		Log:              io.Discard,
	}, strings.NewReader(""), io.Discard)
	if !errors.As(err, &berr) || berr.Code != ExitKernelUnavailable {
		t.Fatalf("impostor server must be rejected with exit 69, got %v", err)
	}
}

func TestBridgeReconnectsAcrossDaemonRestart(t *testing.T) {
	repoRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(repoRoot, "after_restart.txt"), []byte("ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(t.TempDir(), "run", "l1.sock")
	_, stopFirst, firstDone := startTestL1Server(t, sockPath, repoRoot)

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	bridgeDone := make(chan error, 1)
	go func() {
		bridgeDone <- RunBridge(ctx, BridgeOptions{
			SocketPath:        sockPath,
			HandshakeTimeout:  2 * time.Second,
			ReconnectAttempts: 6,
			ReconnectBase:     15 * time.Millisecond,
			Log:               io.Discard,
		}, inR, outW)
		_ = outW.Close()
	}()
	defer inW.Close()

	respReader := bufio.NewReader(outR)
	send := func(line string) {
		t.Helper()
		if _, err := io.WriteString(inW, line+"\n"); err != nil {
			t.Fatalf("write stdin: %v", err)
		}
	}

	send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"reconnect-test","version":"1"}}}`)
	_ = readJSONLine(t, respReader)
	send(`{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	_ = readJSONLine(t, respReader)

	// Stop daemon #1 and start daemon #2 on the same socket path.
	stopFirst()
	<-firstDone
	time.Sleep(25 * time.Millisecond)
	_, stopSecond, secondDone := startTestL1Server(t, sockPath, repoRoot)

	// Bridge must reconnect, replay initialize, verify tools/list, and serve next call.
	send(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"repo_tree","arguments":{"repo_ref":"r0","subpath":""}}}`)
	resp := readJSONLine(t, respReader)
	raw, _ := json.Marshal(resp)
	if !strings.Contains(string(raw), "after_restart.txt") {
		t.Fatalf("call after daemon restart failed: %s", raw)
	}

	// Permanently stop daemon #2: bridge must fail closed with exit 69 without hanging.
	stopSecond()
	<-secondDone

	select {
	case err := <-bridgeDone:
		var berr *BridgeError
		if !errors.As(err, &berr) || berr.Code != ExitKernelUnavailable {
			t.Fatalf("expected fail-closed exit 69 after permanent daemon loss, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("bridge did not exit after permanent daemon loss")
	}
}

func TestBridgePreflightRegisteredRefsBlocksBeforeSocket(t *testing.T) {
	repoRoot := t.TempDir()
	sockPath := filepath.Join(t.TempDir(), "run", "l1.sock")
	_, stopSrv, srvDone := startTestL1Server(t, sockPath, repoRoot)
	defer func() {
		stopSrv()
		<-srvDone
	}()

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	bridgeDone := make(chan error, 1)
	go func() {
		bridgeDone <- RunBridge(ctx, BridgeOptions{
			SocketPath:       sockPath,
			HandshakeTimeout: 2 * time.Second,
			Log:              io.Discard,
		}, inR, outW)
		_ = outW.Close()
	}()

	respReader := bufio.NewReader(outR)
	send := func(line string) {
		t.Helper()
		if _, err := io.WriteString(inW, line+"\n"); err != nil {
			t.Fatalf("write stdin: %v", err)
		}
	}

	send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"ref-preflight-test","version":"1"}}}`)
	_ = readJSONLine(t, respReader)

	// Unregistered repo_ref on repo_review_packet must be rejected locally with recoverable hint + allowed handles.
	send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"repo_review_packet","arguments":{"repo_ref":"standalone_pkg","intent":"check export","paths":["vite.config.ts"]}}}`)
	resp := readJSONLine(t, respReader)
	res, _ := resp["result"].(map[string]any)
	if res["isError"] != true {
		t.Fatalf("expected local preflight rejection for unregistered repo_ref, got %v", resp)
	}
	sc, _ := res["structuredContent"].(map[string]any)
	if sc["code"] != "ASSET_REF_UNKNOWN" || sc["reason"] != "UNREGISTERED_REF" || sc["field"] != "repo_ref" || sc["recoverable"] != true {
		t.Fatalf("unexpected structuredContent: %v", sc)
	}
	allowedRaw, _ := sc["allowed"].([]any)
	if len(allowedRaw) != 1 || allowedRaw[0] != "r0" {
		t.Fatalf("expected allowed=[r0], got %v", sc["allowed"])
	}
	for _, item := range res["content"].([]any) {
		text, _ := item.(map[string]any)["text"].(string)
		if !errorCode.MatchString(text) {
			t.Fatalf("non-code text in preflight error content: %q", text)
		}
	}

	// Unregistered doc_ref must also be rejected locally.
	send(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"doc_meta","arguments":{"doc_ref":"spec_unknown"}}}`)
	docResp := readJSONLine(t, respReader)
	docSc, _ := docResp["result"].(map[string]any)["structuredContent"].(map[string]any)
	if docSc["code"] != "ASSET_REF_UNKNOWN" || docSc["reason"] != "UNREGISTERED_REF" || docSc["field"] != "doc_ref" {
		t.Fatalf("unexpected doc_ref preflight rejection: %v", docResp)
	}

	// Valid registered handle still forwards cleanly to the daemon.
	send(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"repo_tree","arguments":{"repo_ref":"r0"}}}`)
	okResp := readJSONLine(t, respReader)
	if okResp["result"].(map[string]any)["isError"] != false {
		t.Fatalf("registered repo_ref unexpectedly rejected: %v", okResp)
	}

	_ = inW.Close()
	select {
	case err := <-bridgeDone:
		if err != nil {
			t.Fatalf("RunBridge returned error on clean EOF: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("bridge did not exit on EOF")
	}
}
