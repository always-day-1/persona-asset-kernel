package mcp

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

// FB2: the caliber labels are fixed vocabulary, so a doc receipt carrying
// them reaches L1 through the terminal check unchanged.
func TestW5_DocCraftMetricsLabelsPassL1Backstop(t *testing.T) {
	srv := NewServer(newSidecarTestConfig(), nil, nil, &stubSidecarWorker{})
	metrics := dockernel.DocCraftMetricsFor([]string{"s"}, map[string]string{
		"s": "<table><tr><th>a</th><th>b</th></tr><tr><td>1</td><td>2</td></tr></table>",
	})
	sc := map[string]any{"status": "OK", "verification": map[string]any{
		"doc_gate": map[string]any{"committed": true, "doc_craft_metrics": metrics},
	}}
	payload, _ := json.Marshal(sc)
	resp := &rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("1"), Result: map[string]any{
		"isError": false, "content": []map[string]any{{"type": "text", "text": string(payload)}}, "structuredContent": sc,
	}}
	out, blocked := srv.finalizeToolResponse(tier.L1, "l2_worker_run", resp, nil)
	if blocked || out.Error != nil {
		t.Fatalf("doc receipt with caliber labels was blocked: %+v", out.Error)
	}
	raw, _ := json.Marshal(out.Result)
	for _, want := range []string{`"scope":"changed_sections"`, `"table_metric_syntax":"markdown_pipe_and_html_table"`, `"card_count_scope":"outermost_atomic"`, `"max_table_cols":2`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("missing %s in %s", want, raw)
		}
	}
}
