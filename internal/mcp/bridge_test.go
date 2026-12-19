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
	base := shortSocketDir(t)
	privDir := filepath.Join(base, "priv")
	if err := os.Mkdir(privDir, 0o700); err != nil {
		t.Fatal(err)
	}
	goodSock := filepath.Join(privDir, "l1.sock")
	createTestUnixSocket(t, goodSock, 0o600)

	if err := CheckBridgeSocket(goodSock); err != nil {
		t.Fatalf("valid 0600 socket rejected: %v", err)
	}
	if err := CheckBridgeSocket("l1.sock"); err == nil {
		t.Fatal("accepted relative socket path")
	}
	if err := CheckBridgeSocket(privDir + "/../priv/l1.sock"); err == nil {
		t.Fatal("accepted traversal segment in socket path")
	}

	linkSock := filepath.Join(privDir, "link.sock")
	if err := os.Symlink(goodSock, linkSock); err != nil {
		t.Fatal(err)
	}
	if err := CheckBridgeSocket(linkSock); err == nil {
		t.Fatal("accepted symlink socket")
	}

	regFile := filepath.Join(privDir, "regular.sock")
	if err := os.WriteFile(regFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckBridgeSocket(regFile); err == nil {
		t.Fatal("accepted regular file as socket")
	}

	for _, perm := range []os.FileMode{0o660, 0o644, 0o666} {
		badSock := filepath.Join(privDir, "bad-"+perm.String()+".sock")
		createTestUnixSocket(t, badSock, perm)
		if err := CheckBridgeSocket(badSock); err == nil {
			t.Fatalf("accepted unsafe socket mode %04o", perm)
		}
	}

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

func TestBridgePreflightMatchesSharedCasesAndCredentials(t *testing.T) {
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
		raw, _ := json.Marshal(map[string]any{"mode": "research", "asset_ref": "main", "task_brief": safe})
		if PreflightL1ArgsField(raw, policy) != "" {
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
		raw, _ := json.Marshal(map[string]any{"mode": "doc", "asset_ref": "spec1", "task_brief": unsafe})
		if PreflightL1ArgsField(raw, policy) == "" {
			t.Fatalf("missed preflight deny on %q", unsafe)
		}
	}
	for _, rawKey := range []string{`{"worktree":"/tmp/x"}`, `{"DOC_ID":"abc"}`, `{"target_path":"/srv/x"}`, `{"repo_path":"/srv/x"}`} {
		if PreflightL1ArgsField(json.RawMessage(rawKey), policy) == "" {
			t.Fatalf("missed raw-asset key %s", rawKey)
		}
	}

	for _, bad := range []string{"!!!not-base64!!!", "e30", "eyJzYWx0IjoicyIsInNpemVzIjpbM10sImRpZ2VzdHMiOltdfQ"} {
		if _, err := ParsePreflightPolicy(bad); err == nil {
			t.Fatalf("accepted malformed policy token %q", bad)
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
	sockPath := filepath.Join(shortSocketDir(t), "run", "l1.sock")
	srv, stopSrv, srvDone := startTestL1Server(t, sockPath, repoRoot)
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
	bridgeDone := make(chan error, 1)
	go func() {
		bridgeDone <- RunBridge(context.Background(), BridgeOptions{
			SocketPath: sockPath,
			Policy:     policy,
			Log:        io.Discard,
		}, inR, outW)
		_ = outW.Close()
	}()

	reader := bufio.NewReader(outR)
	send := func(line string) {
		if _, err := io.WriteString(inW, line+"\n"); err != nil {
			t.Fatalf("write stdin: %v", err)
		}
	}

	// 1. initialize + tools/list must verify exact 2-tool allowlist.
	send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"bridge-test","version":"1"}}}`)
	initResp := readJSONLine(t, reader)
	if initResp["result"].(map[string]any)["serverInfo"].(map[string]any)["name"] != ServerName {
		t.Fatalf("unexpected initialize reply: %+v", initResp)
	}
	send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	send(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
	listResp := readJSONLine(t, reader)
	toolsRaw := listResp["result"].(map[string]any)["tools"].([]any)
	var toolNames []string
	for _, item := range toolsRaw {
		toolNames = append(toolNames, item.(map[string]any)["name"].(string))
	}
	slices.Sort(toolNames)
	if !slices.Equal(toolNames, allowedL1Tools) {
		t.Fatalf("unexpected tools/list %v", toolNames)
	}

	// 2. list_assets and valid l2_worker_run pass through cleanly.
	send(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_assets","arguments":{}}}`)
	if resp := readJSONLine(t, reader); resp["result"].(map[string]any)["isError"] != false {
		t.Fatalf("list_assets failed: %+v", resp)
	}
	send(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"l2_worker_run","arguments":{"mode":"research","asset_ref":"main","task_brief":"inspect modules"}}}`)
	if resp := readJSONLine(t, reader); resp["result"].(map[string]any)["isError"] != false {
		t.Fatalf("l2_worker_run failed: %+v", resp)
	}

	// 3. Retired legacy tool blocked locally at bridge.
	send(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"repo_tree","arguments":{}}}`)
	if resp := readJSONLine(t, reader); resp["error"] == nil || int(resp["error"].(map[string]any)["code"].(float64)) != CodeTierMethodForbidden {
		t.Fatalf("legacy tool must be blocked at bridge: %+v", resp)
	}

	// 4. Raw identifier / policy host blocked locally before hitting daemon.
	send(`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"l2_worker_run","arguments":{"mode":"research","asset_ref":"main","task_brief":"check blocked-host.example.invalid"}}}`)
	if resp := readJSONLine(t, reader); resp["result"].(map[string]any)["structuredContent"].(map[string]any)["code"] != errRawIdentifier.Error() {
		t.Fatalf("expected raw identifier block: %+v", resp)
	}

	// 5. Unregistered asset_ref and invalid mode blocked locally before hitting daemon.
	send(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"l2_worker_run","arguments":{"mode":"research","asset_ref":"guessed_repo","task_brief":"inspect"}}}`)
	if resp := readJSONLine(t, reader); resp["result"].(map[string]any)["structuredContent"].(map[string]any)["code"] != errRefUnknown.Error() {
		t.Fatalf("expected unregistered asset_ref block: %+v", resp)
	}
	send(`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"l2_worker_run","arguments":{"mode":"deploy","asset_ref":"main","task_brief":"inspect"}}}`)
	if resp := readJSONLine(t, reader); resp["result"].(map[string]any)["structuredContent"].(map[string]any)["field"] != "mode" {
		t.Fatalf("expected invalid mode block: %+v", resp)
	}

	if got := len(srv.sidecarWorker.(*stubSidecarWorker).calls); got != 1 {
		t.Fatalf("blocked calls must never reach worker; got %d worker calls", got)
	}

	_ = inW.Close()
	if err := <-bridgeDone; err != nil {
		t.Fatalf("RunBridge returned error on clean EOF: %v", err)
	}
}

func TestBridgeRejectsWrongIdentityOrToolDriftAndReconnects(t *testing.T) {
	// Wrong tool inventory (e.g. legacy 10-tool or extra tool) must fail closed with exit 69.
	dir := filepath.Join(shortSocketDir(t), "run")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	badSock := filepath.Join(dir, "l1.sock")
	ln := createTestUnixSocket(t, badSock, 0o600)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadBytes('\n')
					if err != nil {
						return
					}
					var req rpcRequest
					_ = json.Unmarshal(line, &req)
					switch req.Method {
					case "initialize":
						_, _ = c.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":{"protocolVersion":"2024-11-05","serverInfo":{"name":"persona-asset-kernel","version":"0.3.9"}}}` + "\n"))
					case "tools/list":
						_, _ = c.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":{"tools":[{"name":"list_assets"},{"name":"l2_worker_run"},{"name":"repo_slice"}]}}` + "\n"))
					}
				}
			}(conn)
		}
	}()
	err := RunBridge(context.Background(), BridgeOptions{SocketPath: badSock, Log: io.Discard}, strings.NewReader(""), io.Discard)
	var berr *BridgeError
	if !errors.As(err, &berr) || berr.Code != ExitKernelUnavailable {
		t.Fatalf("drifted tool inventory must exit 69, got %v", err)
	}

	// Reconnect across daemon restart.
	sockPath := filepath.Join(shortSocketDir(t), "run", "l1.sock")
	_, stop1, done1 := startTestL1Server(t, sockPath, t.TempDir())
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	bridgeDone := make(chan error, 1)
	go func() {
		bridgeDone <- RunBridge(context.Background(), BridgeOptions{
			SocketPath:        sockPath,
			ReconnectAttempts: 6,
			ReconnectBase:     50 * time.Millisecond,
			Log:               io.Discard,
		}, inR, outW)
		_ = outW.Close()
	}()
	reader := bufio.NewReader(outR)
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"reconnect","version":"1"}}}`+"\n")
	_ = readJSONLine(t, reader)

	// Restart daemon on the same socket path.
	stop1()
	<-done1
	_, stop2, done2 := startTestL1Server(t, sockPath, t.TempDir())
	defer func() {
		stop2()
		<-done2
	}()
	time.Sleep(150 * time.Millisecond)
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_assets","arguments":{}}}`+"\n")
	resp := readJSONLine(t, reader)
	if resp["result"].(map[string]any)["isError"] != false {
		t.Fatalf("call after daemon restart failed: %+v", resp)
	}
	_ = inW.Close()
	if err := <-bridgeDone; err != nil {
		t.Fatalf("bridge exit after reconnect: %v", err)
	}
}
