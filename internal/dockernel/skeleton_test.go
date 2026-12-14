package dockernel

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
)

func TestSkeletonCarriesStructureNotBody(t *testing.T) {
	testJournal(t)
	prov := newTestDocProvider()
	prov.meta.Title = "2026 Q3 GMV review on team.docs.internal.example.com"
	prov.outline = []OutlineNode{
		{SectionID: "sec_summary", Level: 1, Heading: "Q3 revenue 42.5% via https://team.docs.internal.example.com/docx/abc", Anchor: "https://team.docs.internal.example.com/docx/abc#sec"},
		{SectionID: "sec_secret", Level: 2, Heading: "Restricted /data00/home/someone/notes", Protected: true},
	}
	prov.sections["sec_summary"] = "# Q3\nRevenue Q3=42, margin 17%.\n| a | b |\n| 1 | 2 |\nSee https://example.org/x\n\nSecond paragraph."
	cfg := config.Default()
	cfg.Domains.DocumentHosts = []string{"docs.internal.example.com"}
	k := New(cfg, prov, nil)
	nodes, truncated, err := k.Skeleton(context.Background(), "doc_100", true)
	if err != nil || truncated || len(nodes) != 2 {
		t.Fatal(nodes, truncated, err)
	}
	if got := nodes[0]; got.Heading != "Q# revenue # via [link]" || got.Protected || !got.ReadOnly ||
		*got.Slots != (SectionSlots{Paragraphs: 3, Tables: 1, TableRows: 2, MaxTableRows: 1, MaxTableCols: 2, Numerals: 6, Links: 1, Chars: len([]rune(prov.sections["sec_summary"])), Bytes: len(prov.sections["sec_summary"])}) {
		t.Fatalf("summary skeleton: %+v %+v", got, got.Slots)
	}
	if got := nodes[1]; got.Heading != "Restricted [path]" || !got.Protected || got.Level != 2 {
		t.Fatalf("protected skeleton: %+v", got)
	}
	meta, err := k.PublicMeta(context.Background(), "doc_100")
	raw, _ := json.Marshal(struct {
		Nodes []SkeletonNode
		Meta  PublicMeta
	}{nodes, meta})
	for _, leaked := range []string{"42", "17%", "margin", "Revenue", "docs.internal", "/data00", "doc_100", "fld_root", "docs.internal", "2026"} {
		if err != nil || strings.Contains(string(raw), leaked) {
			t.Fatalf("skeleton leaked %q: %s", leaked, raw)
		}
	}
	if meta.Title != "# Q# GMV review on [link]" || meta.Revision != "rev-1" {
		t.Fatalf("public meta: %+v", meta)
	}
}

func TestProtectedSectionsRefuseWrites(t *testing.T) {
	testJournal(t)
	prov := newTestDocProvider()
	prov.outline[1].Protected = true
	calls := 0
	k := New(config.Default(), prov, &mockLLM{fn: func(llm.CompletionRequest) (llm.CompletionResponse, error) {
		calls++
		return llm.CompletionResponse{Content: `{"patches":[{"section_id":"sec_secret","content":"x"}]}`}, nil
	}})
	r := k.ExecPacket(context.Background(), DocExecPacketRequest{
		TaskID: "protected", DocID: "doc_100", ExpectedRevision: "rev-1", Intent: "edit", AllowedSections: []string{"sec_secret"}, MaxOutputChars: 200,
	})
	if r.Status != receipt.StatusPolicyDenied || len(r.ErrorCodes) != 1 || r.ErrorCodes[0] != "DOC_SECTION_PROTECTED" {
		t.Fatalf("packet on protected section: %+v", r)
	}
	if _, err := k.Patch(context.Background(), PatchRequest{DocID: "doc_100", SectionID: "sec_secret", ExpectedRevision: "rev-1", Content: "x"}); err == nil || err.Error() != "DOC_SECTION_PROTECTED" {
		t.Fatalf("patch on protected section: %v", err)
	}
	// A parent scope that covers a protected child is refused as well.
	prov.outline = []OutlineNode{{SectionID: "sec_summary", Level: 1, Heading: "Summary"}, {SectionID: "sec_secret", Level: 2, Heading: "Restricted", Protected: true}}
	r = k.ExecPacket(context.Background(), DocExecPacketRequest{
		TaskID: "protected-parent", DocID: "doc_100", ExpectedRevision: "rev-1", Intent: "edit", AllowedSections: []string{"sec_summary"}, MaxOutputChars: 200,
	})
	if r.Status != receipt.StatusPolicyDenied || len(prov.patched) != 0 || calls != 0 {
		t.Fatalf("protected child under scope: %+v calls=%d patched=%d", r, calls, len(prov.patched))
	}
}

func TestLargeChunksSingleWriteAndCountOnlyReadback(t *testing.T) {
	testJournal(t)
	first := "```mermaid\nflowchart LR\nA-->B\n```\n| hidden | label |\n| --- | --- |\n"
	second := "<svg>secret</svg>\n<table><tr></tr></table>\n" + strings.Repeat("字", 17000)
	for _, tc := range []struct {
		limit   int
		body    string
		success bool
	}{
		{20000, second, true}, {16000, second, false}, {32000, strings.Repeat("字", 22000), false},
	} {
		prov := newTestDocProvider()
		data, _ := json.Marshal(map[string]any{"patches": []any{map[string]any{"section_id": "sec_summary", "chunks": []string{first, tc.body}}}})
		kernel := New(config.Default(), prov, &mockLLM{fn: func(llm.CompletionRequest) (llm.CompletionResponse, error) {
			return llm.CompletionResponse{Content: string(data)}, nil
		}})
		result := kernel.ExecPacket(context.Background(), DocExecPacketRequest{DocID: "doc_100", TaskID: "chunks", ExpectedRevision: "rev-1", Intent: "edit", AllowedSections: []string{"sec_summary"}, MaxOutputChars: tc.limit})
		if !tc.success {
			if result.Status != receipt.StatusBudgetExceeded || len(prov.patched) != 0 {
				t.Fatal(result)
			}
			continue
		}
		if result.Status != receipt.StatusOK || len(prov.patched) != 1 || prov.sections["sec_summary"] != first+second {
			t.Fatal(result)
		}
		nodes, _, err := kernel.Skeleton(context.Background(), "doc_100", true)
		if err != nil {
			t.Fatal(err)
		}
		slots := nodes[0].Slots
		raw, _ := json.Marshal(nodes)
		if slots.Cards != 2 || slots.Tables != 2 || slots.TableRows != 3 || slots.Bytes != len(first+second) || strings.Contains(string(raw), "secret</") || strings.Contains(string(raw), "hidden") {
			t.Fatal(string(raw))
		}
	}
	if err := validateTargets([]OutlineNode{{SectionID: "parent", Level: 1, Protected: true}, {SectionID: "child", Level: 2}}, map[string]bool{"child": true}); err != errProtected {
		t.Fatal(err)
	}
	for _, input := range []string{`{"patches":[{"content":"a","chunks":["b"]}]}`, `{"patches":[{"chunks":[]}]}`, `{"patches":[{}]}`} {
		if _, err := decodeDocPlan(input); err == nil {
			t.Fatal(input)
		}
	}
}

func TestSkeletonSummaryAndCraftMetrics(t *testing.T) {
	testJournal(t)
	prov := newTestDocProvider()
	prov.outline = []OutlineNode{
		{SectionID: "blk_001", Level: 1, Heading: "Summary"},
		{SectionID: "blk_002", Level: 1, Heading: "Details"},
		{SectionID: "blk_003", Level: 1, Heading: "Archive", Protected: true},
	}
	prov.sections = map[string]string{
		"blk_001": "## 核心结论与下一步\n关键风险已收敛，建议进入验证。\n<svg viewBox=\"0 0 10 10\"><rect width=\"10\" height=\"10\"/></svg>",
		"blk_002": "#### Deep\n| c1 | c2 | c3 | c4 | c5 | c6 | c7 |\n|---|---|---|---|---|---|---|\n| 1 | 2 | 3 | 4 | 5 | 6 | 7 |\n原生画板链接\n<img src=\"https://cdn.example.com/a.png\"/>",
		"blk_003": "受保护原始数据 98.7%",
	}
	k := New(config.Default(), prov, nil)
	nodes, summary, truncated, err := k.SkeletonSummary(context.Background(), "doc_100", true)
	if err != nil || truncated || summary == nil || len(nodes) != 3 {
		t.Fatalf("summary failed: %v %+v %v", err, summary, truncated)
	}
	if summary.Revision != "rev-1" || summary.TotalSections != 3 || summary.ProtectedSections != 1 || summary.EditableSections != 2 {
		t.Fatalf("unexpected section counts: %+v", summary)
	}
	if !summary.UniqueTitles || !summary.FirstScreenConclusion || summary.DeepHeadings != 1 ||
		summary.MaxTableCols != 7 || summary.MaxTableRows != 1 || summary.WhiteboardRefs != 1 ||
		summary.ExternalMediaRefs != 1 || summary.CraftChecksPassed {
		t.Fatalf("unexpected craft summary: %+v", summary)
	}
	if nodes[0].Slots.Cards != 1 || nodes[1].Slots.DeepHeadings != 1 || nodes[1].Slots.MaxTableCols != 7 ||
		nodes[1].Slots.WhiteboardRefs != 1 || nodes[1].Slots.ExternalMediaRefs != 1 {
		t.Fatalf("unexpected per-section slots: %+v %+v", nodes[0].Slots, nodes[1].Slots)
	}
	raw, _ := json.Marshal(struct {
		Nodes   []SkeletonNode
		Summary *DocSummary
	}{nodes, summary})
	for _, leaked := range []string{"98.7%", "cdn.example.com", "关键风险已收敛", "viewBox"} {
		if strings.Contains(string(raw), leaked) {
			t.Fatalf("summary leaked %q: %s", leaked, raw)
		}
	}
}

func TestExecPacketProvidesReadOnlyContextAndRepairsCraftDefects(t *testing.T) {
	testJournal(t)
	prov := newTestDocProvider()
	prov.outline = []OutlineNode{
		{SectionID: "blk_001", Level: 1, Heading: "Conclusion"},
		{SectionID: "blk_002", Level: 1, Heading: "RawData", Protected: true},
	}
	prov.sections = map[string]string{
		"blk_001": "待撰写",
		"blk_002": "metric_gain=14.2%",
	}
	turns := 0
	var sawReadOnlyContext bool
	var sawCraftError bool
	k := New(config.Default(), prov, &mockLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		turns++
		var payload map[string]any
		_ = json.Unmarshal([]byte(req.UserPrompt), &payload)
		if ro, ok := payload["read_only_context"].(map[string]any); ok {
			if txt, _ := ro["blk_002"].(string); strings.Contains(txt, "metric_gain=14.2%") {
				sawReadOnlyContext = true
			}
		}
		if turns == 1 {
			return llm.CompletionResponse{Content: `{"patches":[{"section_id":"blk_001","content":"#### Too Deep\n结论与下一步"}]}`}, nil
		}
		if prev, ok := payload["previous_error_codes"].([]any); ok {
			for _, item := range prev {
				if item == "DOC_CRAFT_DEEP_HEADING" {
					sawCraftError = true
				}
			}
		}
		return llm.CompletionResponse{Content: `{"patches":[{"section_id":"blk_001","content":"### 核心结论\n下一步：基于 14.2% 增益推进。\n<svg viewBox=\"0 0 10 10\"></svg>"}]}`}, nil
	}})
	r := k.ExecPacket(context.Background(), DocExecPacketRequest{
		TaskID:           "craft-repair",
		DocID:            "doc_100",
		ExpectedRevision: "rev-1",
		Intent:           "write conclusion grounded in raw data with one svg card",
		AllowedSections:  []string{"blk_001"},
	})
	if r.Status != receipt.StatusOK || r.Revision != "rev-2" || turns != 2 || !sawReadOnlyContext || !sawCraftError {
		t.Fatalf("unexpected repair result: %+v turns=%d ro=%v craftErr=%v", r, turns, sawReadOnlyContext, sawCraftError)
	}
	if !strings.Contains(r.GateSummary, "cards=1,craft=1") {
		t.Fatalf("expected craft/cards in gate_summary, got %q", r.GateSummary)
	}
}
