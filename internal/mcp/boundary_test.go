package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

func TestOutwardMetadataAndDiagnosticBoundary(t *testing.T) {
	for _, tc := range []struct {
		value   string
		blocked bool
	}{
		{"Build failed: /work/app/main.go:42: missing package", false},
		{"Design review / parser: Parse(req Request) error", false},
		{"spec\n```go\nbody", true},
		{"authorization: Bearer " + "sample", true},
		{"https://example.org/path?access_token=" + "sample", true},
		{"func sample() { return }", true},
	} {
		for _, isError := range []bool{false, true} {
			srv := newTestServer()
			for index, tool := range srv.tools {
				if tool.name == "doc_meta" {
					srv.tools[index].handler = func(context.Context, tier.Tier, json.RawMessage) (any, error) {
						if isError {
							return nil, errors.New(tc.value)
						}
						return map[string]string{"title": tc.value}, nil
					}
				}
			}
			resp := srv.HandleMessage(context.Background(), tier.L1, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"doc_meta","arguments":{"doc_id":"d-1"}}}`))
			raw, _ := json.Marshal(resp)
			if isError && tc.blocked && strings.Contains(string(raw), "[redacted]") && !strings.Contains(string(raw), "sample") {
				continue
			}
			if strings.Contains(string(raw), receipt.CodeControlPlaneLeakBlocked) != tc.blocked || strings.Contains(string(raw), tc.value) == tc.blocked {
				t.Fatalf("unexpected projection: %s", raw)
			}
		}
	}
}

func checkCommittedPacket(t *testing.T, raw json.RawMessage) {
	t.Helper()
	var result struct {
		Receipt receipt.ControlPlaneReceipt `json:"structuredContent"`
	}
	if err := json.Unmarshal(raw, &result); err != nil || len(result.Receipt.CheckpointSHA256) != 64 || result.Receipt.Status != receipt.StatusOK || result.Receipt.Audit == nil || result.Receipt.Audit.ArtifactBinding != receipt.BindingBound {
		t.Fatalf("expected committed, bound packet: %s", raw)
	}
}

func TestObjectPolicyBeforeProvider(t *testing.T) {
	cfg := config.Default()
	cfg.Domains.ControlledDocs = []string{"spec"}
	cfg.InnerLLM.ReasoningPool = "reasoner"
	server := NewServer(cfg, nil, nil)
	for _, test := range []struct {
		caller     tier.Tier
		name, args string
	}{
		{tier.L1, "doc_meta", `{"doc_id":"other"}`},
		{tier.L1, "doc_outline", `{"doc_id":"other"}`},
		{tier.L2, "doc_move", `{"doc_id":"spec","target_folder":"unknown"}`},
		{tier.L2, "doc_patch", `{"doc_id":"other"}`},
		{tier.L1, "doc_exec_packet", `{"doc_id":"spec","pool":"reasoner"}`},
		{tier.L2, "repo_exec_packet", `{"pool":"unknown"}`},
	} {
		def, ok := server.lookupTool(test.name)
		if !ok {
			t.Fatal(test.name)
		}
		if _, err := def.handler(context.Background(), test.caller, json.RawMessage(test.args)); err != errTargetDenied {
			t.Fatalf("%s: %v", test.name, err)
		}
	}
	for _, name := range []string{"doc_move", "doc_patch", "repo_draft_pr", "repo_slice", "review_receipt"} {
		raw := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":{}}}`, name)
		reply := server.HandleMessage(context.Background(), tier.L1, []byte(raw))
		if reply.Error == nil || reply.Error.Code != CodeTierMethodForbidden {
			t.Fatalf("%s: %#v", name, reply)
		}
	}
}

func TestTransportContractMatchesManifestAndDesign(t *testing.T) {
	var manifest struct {
		Contributes struct {
			Servers []struct{ Allow, Args []string } `json:"mcp_servers"`
		} `json:"contributes"`
	}
	data, err := os.ReadFile("../../persona-extension.json")
	if err != nil || json.Unmarshal(data, &manifest) != nil || len(manifest.Contributes.Servers) != 1 {
		t.Fatal("invalid manifest")
	}
	extension := manifest.Contributes.Servers[0]
	common := []string{"doc_outline", "doc_meta", "repo_classify", "repo_tree", "repo_verify_gate"}
	outer := slices.Concat(common, []string{"repo_exec_packet", "doc_exec_packet", "repo_bundle_close"})
	if !slices.Equal(outer, extension.Allow) || !slices.Equal(extension.Args, []string{"mcp-serve", "--stdio-tier", "L1"}) {
		t.Fatal("extension surface drift")
	}
	design, err := os.ReadFile("../../DESIGN.md")
	if err != nil {
		t.Fatal(err)
	}
	server := newTestServer()
	inner := slices.Concat(outer, []string{"doc_move", "doc_patch", "repo_draft_pr", "repo_slice", "review_receipt"})
	for caller, want := range map[tier.Tier][]string{tier.L1: outer, tier.L2: inner} {
		specs := server.ToolSpecs(caller)
		if len(specs) != len(want) {
			t.Fatal(caller, len(specs))
		}
		for _, spec := range specs {
			name := spec["name"].(string)
			if name == "doc_patch" || name == "doc_exec_packet" {
				props := spec["inputSchema"].(map[string]any)["properties"].(map[string]any)
				if prop, ok := props["expected_revision"].(map[string]any); !ok || prop["type"] != "string" {
					t.Fatal("missing revision guard", name)
				}
			}
			if !slices.Contains(want, name) || !strings.Contains(string(design), "`"+name+"`") {
				t.Fatal(caller, name)
			}
		}
	}
}
