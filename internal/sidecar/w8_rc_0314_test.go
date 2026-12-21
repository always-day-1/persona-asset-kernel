package sidecar

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

// Release convergence: the doc receipt and prompts carry no section change
// skeleton, no edge-unchecked clean-claim counter and no separate
// decisive-branch item; the cross-field rewrite rules and the card caliber
// stay.

func w8AssertNoSkeleton(t *testing.T, payload map[string]any) map[string]any {
	t.Helper()
	gate := payload["verification"].(map[string]any)["doc_gate"].(map[string]any)
	if gate["committed"] != true {
		t.Fatalf("doc_gate must commit: %+v", gate)
	}
	if gate["doc_craft_metrics"] == nil {
		t.Fatalf("doc_craft_metrics missing: %+v", gate)
	}
	raw, _ := json.Marshal(payload)
	for _, gone := range []string{"section_change_skeleton", "status_labels", "bullet_count_delta"} {
		if strings.Contains(string(raw), gone) {
			t.Fatalf("receipt still carries %q: %s", gone, raw)
		}
	}
	return gate
}

func TestW8_DocGateReceiptCarriesNoSectionSkeleton(t *testing.T) {
	cfg := docGateTestConfig("")
	prov := docGateTestProvider()
	body := goodDocBody + "\n\n| 项 | 状态 |\n| --- | --- |\n| 甲 | 已完成 |\n| 乙 | 阻塞 |\n\n- 行动一\n- 行动二\n"
	w := NewWorker(cfg, dockernel.New(cfg, prov, nil), nil, nil, funcExecutor{
		fn: func(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
			return SessionOutput{
				Payload:    map[string]any{"status": "OK", "summary": "已更新决策节。"},
				DocUpdates: map[string]string{"blk_001": body},
			}, nil
		},
	})
	w.AuditLog = nil
	res, err := w.Run(context.Background(), w6DocRequest())
	if err != nil {
		t.Fatal(err)
	}
	w8AssertNoSkeleton(t, res.Payload)
}

// The G1 write-gate self-heal still commits once and receipts it, without a
// skeleton.
func TestW8_DocSelfHealKeptWithoutSkeleton(t *testing.T) {
	w, prov, client := w6DocWorker(t, goodDocBody+w6DirtyTail, func(req llm.CompletionRequest) string {
		return echoDocRewrite(t, req, "blk_001", goodDocBody+w6CleanTail)
	})
	res, err := w.Run(context.Background(), w6DocRequest())
	if err != nil {
		t.Fatalf("self-healed doc run must commit: %v", err)
	}
	if len(client.reqs) != 1 || prov.revision != 2 {
		t.Fatalf("want one rewrite and one commit: calls=%d rev=%d", len(client.reqs), prov.revision)
	}
	if gate := w8AssertNoSkeleton(t, res.Payload); gate["write_gate_self_healed"] != true {
		t.Fatalf("doc_gate must receipt the self-heal: %+v", gate)
	}
}

func TestW8_PrunedPromptsStayPruned(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(promptContractRepoRoot(t), "prompts", "instructions.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if len(data) > promptContractMaxInstructionsBytes {
		t.Fatalf("instructions.md is %d bytes, over %d", len(data), promptContractMaxInstructionsBytes)
	}
	for _, gone := range []string{"section_change_skeleton", "clean_claims_edge_unchecked", "Decisive-branch closure", "status_labels"} {
		if strings.Contains(text, gone) {
			t.Errorf("instructions.md still mentions %q", gone)
		}
	}
	for _, must := range []string{"cite `visual_figure_cards`/`standalone_svg_cards`.", "`clean_claims_unverified` > 0"} {
		if !strings.Contains(text, must) {
			t.Errorf("instructions.md missing %q", must)
		}
	}

	cfg := w4AgentCfg()
	stub := &agentCapableStubLLM{}
	ex := &defaultSessionExecutor{cfg: cfg, repo: repokernel.New(cfg, stub), llm: stub}
	if _, _, err := ex.runDocAgentInWorkspace(context.Background(),
		mcp.SidecarWorkerRequest{Mode: "doc", AssetRef: "target_doc", Pool: "p1", TaskBrief: "update"},
		t.TempDir(), []map[string]any{{"section_id": "s1"}}, []string{"sections/s1.md"}, nil, 0, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ex.executeResearchAgent(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "research", AssetRef: "repo_main", TargetPath: t.TempDir(), Pool: "p1", TaskBrief: "inspect",
	}); err != nil {
		t.Fatal(err)
	}
	if len(stub.reqs) != 2 {
		t.Fatalf("want 2 captured prompts, got %d", len(stub.reqs))
	}
	docSys, researchSys := stub.reqs[0].SystemPrompt, stub.reqs[1].SystemPrompt
	if strings.Contains(docSys, "section_change_skeleton") || strings.Contains(docSys, "status_labels") {
		t.Error("doc agent prompt still steers toward the skeleton receipt")
	}
	for _, must := range []string{
		"An incremental edit summary is the deliverable, not a receipt",
		"count cards in the host caliber (visual_figure_cards are",
	} {
		if !strings.Contains(docSys, must) {
			t.Errorf("doc agent prompt missing %q", must)
		}
	}
	for i, sys := range []string{docSys, researchSys} {
		if strings.Contains(sys, "BOUNDARY-SAFETY CLAIMS") {
			t.Errorf("prompt %d still carries the boundary-claim discipline", i)
		}
		if !strings.Contains(sys, "CROSS-FIELD DISCIPLINE") {
			t.Errorf("prompt %d lost the cross-field first-draft rules", i)
		}
	}
}

// A clean claim on a verified anchor is neither counted nor downgraded: only
// the unanchored clean-claim counter remains.
func TestW8_VerifiedCleanClaimNotEdgeCounted(t *testing.T) {
	root := t.TempDir()
	rtWrite(t, filepath.Join(root, "src", "ok.go"), []byte("a\nb\n"))
	payload := map[string]any{
		"status": "OK",
		"findings": []any{
			map[string]any{"path": "src/ok.go", "lines": "1-2", "claim": "按行边界切分，不截断"},
		},
		"coverage": []any{map[string]any{"q": 1, "status": "answered", "finding": 1}},
	}
	meta := map[string]any{}
	applyEvidenceVerify(payload, meta, evidenceInputs{mode: "research", codeRoot: root, questions: 1})
	receipt := meta["evidence_verify"].(map[string]any)
	if _, ok := receipt["clean_claims_edge_unchecked"]; ok {
		t.Fatalf("edge-unchecked counter must be gone: %+v", receipt)
	}
	if receipt["clean_claims_unverified"] != 0 {
		t.Fatalf("clean_claims_unverified=%v want 0", receipt["clean_claims_unverified"])
	}
	if payload["coverage"].([]any)[0].(map[string]any)["status"] != "answered" {
		t.Fatalf("coverage must stay answered: %+v", payload["coverage"])
	}
}
