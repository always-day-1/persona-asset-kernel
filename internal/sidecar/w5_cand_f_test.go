package sidecar

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

// FB2: the doc_gate receipt carries its caliber labels and still passes the
// outbound structural checks with zero section text or ids.
func TestW5_DocGateCraftMetricsCaliberLabels(t *testing.T) {
	body := "结论：保留表格。\n<table><tr><th>状态</th><th>负责人</th></tr><tr><td>进行中</td><td>甲</td></tr></table>\n" +
		"<html><body><figure><svg viewBox=\"0 0 1 1\"></svg></figure></body></html>\n"
	meta := buildDocGateMeta(dockernel.WorkspaceCommitResult{Passed: true, ChangedSections: []string{"blk_001"}},
		SessionOutput{DocUpdates: map[string]string{"blk_001": body}})
	m, ok := meta["doc_gate"].(map[string]any)["doc_craft_metrics"].(dockernel.DocCraftMetrics)
	if !ok {
		t.Fatalf("doc_craft_metrics missing: %v", meta)
	}
	if m.Scope != dockernel.DocCraftScopeChangedSections || m.TableMetricSyntax != dockernel.DocCraftTableSyntax ||
		m.CardCountScope != dockernel.DocCraftCardScopeOutermostAtomic || m.MaxTableRows != 1 || m.MaxTableCols != 2 ||
		m.HTMLContainers != 1 || m.FigureElements != 0 || m.SVGElements != 0 {
		t.Fatalf("metrics %+v", m)
	}
	metrics, _ := json.Marshal(m)
	for _, leak := range []string{"状态", "负责人", "进行中", "blk_"} {
		if strings.Contains(string(metrics), leak) {
			t.Fatalf("craft metrics leaked %q: %s", leak, metrics)
		}
	}
	encoded, _ := json.Marshal(meta)
	if strings.Contains(string(encoded), "进行中") {
		t.Fatalf("doc gate leaked section text: %s", encoded)
	}
	if redaction.HasHostAbsolutePath(string(encoded)) || !redaction.InspectStructuralJSON(encoded).Passed {
		t.Fatalf("doc gate meta fails the redaction checks: %s", encoded)
	}
}

// FB2 + F2: the doc agent is told the receipt caliber and that a summary is
// the deliverable, never a receipt or a claimed full text.
func TestW5_DocAgentPromptCaliberAndSubstance(t *testing.T) {
	cfg := w4AgentCfg()
	stub := &agentCapableStubLLM{}
	ex := &defaultSessionExecutor{cfg: cfg, repo: repokernel.New(cfg, stub), llm: stub}
	if _, _, err := ex.runDocAgentInWorkspace(context.Background(),
		mcp.SidecarWorkerRequest{Mode: "doc", AssetRef: "target_doc", Pool: "p1", TaskBrief: "update"},
		t.TempDir(), []map[string]any{{"section_id": "s1"}}, []string{"sections/s1.md"}, nil, 0, nil); err != nil {
		t.Fatal(err)
	}
	docSys := stub.reqs[0].SystemPrompt
	for _, must := range []string{
		"scope=changed_sections", "table_metric_syntax", "card_count_scope=outermost_atomic",
		"a 0 there never means the document has no table or card",
		"An incremental edit summary is the deliverable, not a receipt",
		"map every topic, entry, decision, metric, risk, or concrete action you changed to its abstract conclusion with its section_id or registered source_ref",
		"a bare skeleton or tally is not enough",
		"never claim to be the complete revised text or source",
		"Paste full card source only when asked",
		"ZERO verbatim document paragraphs",
	} {
		if !strings.Contains(docSys, must) {
			t.Fatalf("doc agent prompt missing %q", must)
		}
	}
	if strings.Contains(docSys, "actual change skeleton") {
		t.Fatalf("doc agent prompt must no longer steer toward actual change skeleton")
	}
}

// F1-F3 and the L1 side of FB2 live in instructions.md as short clauses that
// reuse the existing receipt fields; the size contract still holds.
func TestW5_InstructionsHandoffSubstanceAndCountOrder(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(promptContractRepoRoot(t), "prompts", "instructions.md"))
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > promptContractMaxInstructionsBytes {
		t.Fatalf("instructions.md is %d bytes", len(data))
	}
	text := string(data)
	for _, must := range []string{
		// F1
		"never a long survey, yet keeps stated or implied handoff and acceptance items",
		"masked request ID, first failing component and the shared on-call entry, then route per module",
		"invent no contacts",
		// F2
		"Receipts only corroborate",
		"label a summary as one, never the complete text or source",
		"verbatim source code blocks",
		// F3
		"Headline Go verbose runs by `top_level_passed`",
		"non-verbose runs by `packages_passed`",
		"kernel `passed` includes subtests",
		"separate views, not contradictions",
		// FB2
		"citing `scope`, `table_metric_syntax` and `card_count_scope`",
		"a 0 never proves a missing table or card",
	} {
		if !strings.Contains(text, must) {
			t.Errorf("instructions.md missing %q", must)
		}
	}
	// F3 reuses the existing count fields: no second field set.
	for _, banned := range []string{"total_passed", "tests_passed", "`count_scope`"} {
		if strings.Contains(text, banned) {
			t.Errorf("instructions.md introduces a second count field %q", banned)
		}
	}
}
