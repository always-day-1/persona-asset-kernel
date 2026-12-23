package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

func TestL1OutboundZeroLeak(t *testing.T) {
	srv := newTestServer()
	for _, bad := range []string{
		`{"summary":"check /data00/home/u/repo/a.go"}`,
		`{"summary":"https://docs.internal.example.com/abc"}`,
		`{"summary":"git@internal.example.com:org/repo.git"}`,
		`{"summary":"docs.internal.example.com"}`,
		`{"summary":"/srv/ws/demo"}`,
		"{\"summary\":\"```go\\nfunc a() {}\\n```\"}",
		`{"summary":"-----BEGIN RSA ` + `PRIVATE ` + `KEY-----"}`,
		`{"claim":"conf/id_\u200b","symbol":"rsa"}`,
		`{"items":["conf/id_\u200b","rsa"]}`,
	} {
		if !srv.leaksToL1([]byte(bad)) {
			t.Fatalf("leaksToL1 missed %s", bad)
		}
	}
	for _, good := range []string{
		`{"summary":"核实完成，策略/capture/fail 正常放行。"}`,
		`{"summary":"检查 internal/mcp/sidecar.go 第 42 行逻辑。"}`,
		`{"claim":"⚠️ 先核对数量。","path":"internal/mcp/sidecar.go\u200b","symbol":"shard_key"}`,
	} {
		if srv.leaksToL1([]byte(good)) {
			t.Fatalf("leaksToL1 false positive on %s", good)
		}
	}
}

func TestL1ErrorsAreCodesOnly(t *testing.T) {
	srv := newTestServer()
	srv.sidecarWorker = &stubSidecarWorker{
		fn: func(req SidecarWorkerRequest) (SidecarWorkerResult, error) {
			return SidecarWorkerResult{}, fmt.Errorf("WORKER_INTERNAL_ERROR: secret /data00/private/path.go")
		},
	}
	reply := callTool(t, srv, tier.L1, "l2_worker_run", map[string]any{
		"mode": "research", "asset_ref": "main", "task_brief": "inspect",
	})
	if !reply.isError || !strings.Contains(reply.raw, "WORKER_INTERNAL_ERROR") || strings.Contains(reply.raw, "/data00/private") {
		t.Fatalf("L1 error leaked internal detail: %s", reply.raw)
	}
}

func TestL1PreflightBeforeDispatch(t *testing.T) {
	srv := newTestServer()
	srv.cfg.Domains.DocumentHosts = append(srv.cfg.Domains.DocumentHosts, "private.example.xyz")
	var cases struct {
		Allow []string `json:"allow"`
		Deny  []string `json:"deny"`
	}
	fixture, err := os.ReadFile("../../integrations/botmux/preflight-cases.json")
	if err != nil || json.Unmarshal(fixture, &cases) != nil || len(cases.Allow) == 0 || len(cases.Deny) == 0 {
		t.Fatal("missing preflight cases", err)
	}
	calls := 0
	srv.sidecarWorker = &stubSidecarWorker{
		fn: func(req SidecarWorkerRequest) (SidecarWorkerResult, error) {
			calls++
			return SidecarWorkerResult{Payload: map[string]any{"status": "OK", "summary": "ok"}}, nil
		},
	}
	for _, unsafe := range append(cases.Deny, "x.PRIVATE.example.xyz") {
		args := map[string]any{
			"mode": "research", "asset_ref": "main", "task_brief": "inspect",
			"focus_questions": []string{unsafe},
		}
		params, _ := json.Marshal(map[string]any{"name": "l2_worker_run", "arguments": args})
		response := srv.handleToolCall(withSession(context.Background()), tier.L1, json.RawMessage("1"), params)
		payload, _ := json.Marshal(response.Result)
		result := string(payload)
		if calls != 0 || !strings.Contains(result, `"recoverable":true`) || !strings.Contains(result, "ASSET_RAW_IDENTIFIER_DENIED") || !strings.Contains(result, "asset_ref") || strings.Contains(result, unsafe) {
			t.Fatalf("preflight %q: %s", unsafe, payload)
		}
	}
	// Allowed briefs never trip the raw-identifier preflight. Those holding a
	// leading-slash segment such as a route name get the recoverable
	// PLAN_A_ABS_PATH_DENIED instead, without dispatch or echo.
	dispatched := 0
	for _, brief := range cases.Allow {
		reply := callTool(t, srv, tier.L1, "l2_worker_run", map[string]any{
			"mode": "research", "asset_ref": "main", "task_brief": brief,
		})
		if redaction.HasLeadingSlashPath(brief) {
			if !reply.isError || !strings.Contains(reply.raw, "PLAN_A_ABS_PATH_DENIED") || strings.Contains(reply.raw, "ASSET_RAW_IDENTIFIER_DENIED") ||
				!strings.Contains(reply.raw, `"field":"task_brief"`) || strings.Contains(reply.raw, brief) || calls != dispatched {
				t.Fatalf("leading-slash brief %q: %+v calls=%d", brief, reply, calls)
			}
			continue
		}
		dispatched++
		if reply.isError || calls != dispatched {
			t.Fatalf("false positive on %q: %+v calls=%d", brief, reply, calls)
		}
	}
	if dispatched == 0 {
		t.Fatal("no allowed brief was dispatched")
	}
}

func TestTransportContractMatchesManifestAndDesign(t *testing.T) {
	var manifest struct {
		Version     string `json:"version"`
		Contributes struct {
			Servers []struct {
				Command  string   `json:"command"`
				Args     []string `json:"args"`
				Requires []string `json:"requires"`
				Allow    []string `json:"allow"`
			} `json:"mcp_servers"`
		} `json:"contributes"`
	}
	data, err := os.ReadFile("../../persona-extension.json")
	if err != nil || json.Unmarshal(data, &manifest) != nil || len(manifest.Contributes.Servers) != 1 {
		t.Fatal("invalid manifest")
	}
	extension := manifest.Contributes.Servers[0]
	wantManifestAllow := []string{"list_assets", "l2_worker_run"}
	if manifest.Version != ServerVersion {
		t.Fatalf("manifest version %q != server version %q", manifest.Version, ServerVersion)
	}
	if extension.Command != "persona-asset-kernel" ||
		!slices.Equal(wantManifestAllow, extension.Allow) ||
		!slices.Equal(extension.Args, []string{"mcp-bridge", "--socket-env", "ASSET_KERNEL_L1_SOCKET"}) ||
		!slices.Equal(extension.Requires, []string{"mcp-bridge", "asset-kernel"}) {
		t.Fatalf("extension surface drift: %+v", extension)
	}
	sortedAllow := slices.Clone(wantManifestAllow)
	slices.Sort(sortedAllow)
	if !slices.Equal(sortedAllow, allowedL1Tools) {
		t.Fatalf("bridge allowlist drift: got %v want %v", allowedL1Tools, sortedAllow)
	}
	design, err := os.ReadFile("../../DESIGN.md")
	if err != nil {
		t.Fatal(err)
	}
	server := newTestServer()
	specs := server.ToolSpecs(tier.L1)
	if len(specs) != len(wantManifestAllow) {
		t.Fatalf("expected %d L1 tools, got %d", len(wantManifestAllow), len(specs))
	}
	for _, spec := range specs {
		name := spec["name"].(string)
		if !slices.Contains(wantManifestAllow, name) || !strings.Contains(string(design), "`"+name+"`") {
			t.Fatalf("tool %q missing from manifest or DESIGN.md", name)
		}
	}
}

func TestL1InitializeInstructionsZeroLeak(t *testing.T) {
	srv := newTestServer()
	resp := srv.HandleMessage(context.Background(), tier.L1, []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`))
	raw, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	res, ok := resp.Result.(map[string]any)
	if !ok || strings.TrimSpace(fmt.Sprint(res["instructions"])) == "" {
		t.Fatalf("expected non-empty L1 initialize instructions: %s", raw)
	}
	if srv.leaksToL1(raw) {
		t.Fatalf("L1 initialize response triggered leaksToL1: %s", raw)
	}
	l2Resp := srv.HandleMessage(context.Background(), tier.L2, []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
	if _, has := l2Resp.Result.(map[string]any)["instructions"]; has {
		t.Fatalf("L2 initialize should not inject L1 instructions: %+v", l2Resp.Result)
	}
}
