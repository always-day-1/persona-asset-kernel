package sidecar

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

const docUpdateCanaryBody = "## 决策\n\n结论：参考 /home/u/private/notes.md 与 CANARY_SECRET_X991 后推进。"

func docGateTestConfig(poolMode string) *config.Config {
	cfg := config.Default()
	cfg.Domains.ControlledDocs = []string{"sandbox-doc-1"}
	cfg.Domains.DocRefs = map[string]string{"target_doc": "sandbox-doc-1"}
	cfg.InnerLLM.DefaultPool = "docpool"
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{
		"docpool": {Mode: poolMode, Kind: "anthropic_messages", MaxTokens: 16384},
	}
	cfg.Sidecar.DefaultPool = "docpool"
	cfg.Sidecar.DocPool = "docpool"
	cfg.Sidecar.AllowedPools = []string{"docpool"}
	cfg.Sidecar.ModeFallbackPools = nil
	cfg.Sidecar.RedactionBreakerThreshold = -1
	_ = cfg.NormalizeAndValidate()
	return cfg
}

func docGateTestProvider() *memoryDocProvider {
	return &memoryDocProvider{
		docID: "sandbox-doc-1", title: "受控副本", revision: 1,
		sections: []dockernel.WorkspaceSection{
			{SectionID: "blk_001", Heading: "决策", Level: 1, Content: "待撰写"},
			{SectionID: "audit_anchor", Heading: "保护区", Level: 1, Protected: true, Content: "审计锚点，禁止更新。"},
		},
	}
}

func assertDocUpdateBlocked(t *testing.T, w *Worker, prov *memoryDocProvider) {
	t.Helper()
	_, err := w.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "doc", AssetRef: "target_doc", AssetType: "doc", DocID: "sandbox-doc-1",
		Pool: "docpool", TaskBrief: "更新决策",
	})
	if err == nil || err.Error() != redaction.CodeBlocked {
		t.Fatalf("doc update gate must fail closed with %s, got %v", redaction.CodeBlocked, err)
	}
	if prov.revision != 1 || prov.sections[0].Content != "待撰写" {
		t.Fatalf("blocked doc update was written: revision=%d content=%q", prov.revision, prov.sections[0].Content)
	}
}

func TestDocUpdateGateBlocksHTTPBodyBeforeCommit(t *testing.T) {
	cfg := docGateTestConfig("")
	prov := docGateTestProvider()
	payload, _ := json.Marshal(map[string]any{
		"status":  "OK",
		"summary": "正文已整理。",
		"doc_updates": map[string]string{
			"blk_001": docUpdateCanaryBody,
		},
	})
	client := &stubLLM{fn: func(llm.CompletionRequest) (llm.CompletionResponse, error) {
		return llm.CompletionResponse{Content: string(payload)}, nil
	}}
	w := NewWorker(cfg, dockernel.New(cfg, prov, nil), nil, client, nil)
	w.AuditLog = nil
	assertDocUpdateBlocked(t, w, prov)
}

func TestDocUpdateGateAllowsRetainedEditableOldProse(t *testing.T) {
	cfg := docGateTestConfig("")
	prov := docGateTestProvider()
	const oldProse = "旧段落：保留这段可编辑原文。"
	prov.sections[0].Content = oldProse
	w := NewWorker(cfg, dockernel.New(cfg, prov, nil), nil, nil, funcExecutor{
		fn: func(_ context.Context, _ mcp.SidecarWorkerRequest, snap *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
			return SessionOutput{
				Payload: map[string]any{"status": "OK", "summary": "在原文基础上补充结论。"},
				DocUpdates: map[string]string{
					"blk_001": snap.Sections[0].Content + "\n\n新增结论：继续推进。",
				},
			}, nil
		},
	})
	w.AuditLog = nil
	if _, err := w.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "doc", AssetRef: "target_doc", DocID: "sandbox-doc-1", Pool: "docpool", TaskBrief: "补充",
	}); err != nil {
		t.Fatalf("retaining editable old prose must not trip DOC_BODY: %v", err)
	}
	if prov.revision != 2 || !strings.Contains(prov.sections[0].Content, oldProse) {
		t.Fatalf("expected one commit retaining old prose: rev=%d body=%q", prov.revision, prov.sections[0].Content)
	}
}

func TestInspectDocUpdatesRejectsInvalidUTF8(t *testing.T) {
	g := redaction.New(redaction.Config{})
	v := inspectDocUpdates(g, map[string]string{"blk_001": string([]byte{0xff, 0xfe})})
	if v.Passed {
		t.Fatal("invalid UTF-8 doc update must fail closed")
	}
}

func TestCommitDocRejectsChangesAfterGateDigest(t *testing.T) {
	cfg := docGateTestConfig("")
	prov := docGateTestProvider()
	kernel := dockernel.New(cfg, prov, nil)
	ctx := context.Background()
	snap, err := kernel.ExportWorkspace(ctx, "sandbox-doc-1")
	if err != nil {
		t.Fatal(err)
	}
	updates := map[string]string{"blk_001": goodDocBody}
	preview, err := kernel.PreviewWorkspaceUpdates(ctx, snap, updates, 2)
	if err != nil || !preview.Passed {
		t.Fatalf("test preview must pass: passed=%v err=%v warnings=%+v", preview.Passed, err, preview.Warnings)
	}
	w := NewWorker(cfg, kernel, nil, nil, nil)
	checked := gatedDocUpdates{values: updates, digest: digestDocUpdates(updates), checked: true}
	// Simulate a producer mutating the map after the gate/digest was bound.
	checked.values["blk_001"] += "\nmutated after gate"
	payload := map[string]any{"verification": map[string]any{}}
	err = w.commitDoc(ctx, mcp.SidecarWorkerRequest{DocID: "sandbox-doc-1"}, snap, SessionOutput{},
		preview, redaction.New(redaction.Config{}), &mcp.SidecarWorkerResult{Payload: payload}, checked)
	if err == nil || err.Error() != "DOC_UPDATES_CHANGED_AFTER_GATE" {
		t.Fatalf("commit must reject post-gate mutation, got %v", err)
	}
	if prov.revision != 1 {
		t.Fatalf("digest mismatch must not patch: revision=%d", prov.revision)
	}
}

func TestDocUpdateGateBlocksAgentHarvestedBodyBeforeCommit(t *testing.T) {
	cfg := docGateTestConfig("worktree_agent")
	prov := docGateTestProvider()
	repoK := repokernel.New(cfg, nil)
	client := &stubAgentLLM{agentPool: true, fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		if req.Agent == nil {
			// The only tool-free call is the single write-boundary self-heal;
			// echoing the dirty body back must fail closed (unchanged).
			if !strings.HasPrefix(req.TraceTag, "sidecar-redaction-rewrite-") {
				t.Fatalf("unexpected synthesis call before harvest gate: %s", req.TraceTag)
			}
			return llm.CompletionResponse{Content: echoDocRewrite(t, req, "blk_001", docUpdateCanaryBody)}, nil
		}
		var workDir string
		for _, mount := range req.Agent.ExtraMounts {
			if mount.Target == "/work/sections/audit_anchor.md" {
				workDir = filepath.Dir(filepath.Dir(mount.Source))
			}
		}
		if workDir == "" {
			t.Fatalf("doc workspace mount missing: %+v", req.Agent.ExtraMounts)
		}
		if err := os.WriteFile(filepath.Join(workDir, "sections", "blk_001.md"), []byte(docUpdateCanaryBody), 0o600); err != nil {
			t.Fatal(err)
		}
		return llm.CompletionResponse{
			Content: `{"status":"OK","summary":"正文已整理。"}`,
			Agent:   &llm.AgentRun{Turns: 1, ModelRequests: 1},
		}, nil
	}}
	w := NewWorker(cfg, dockernel.New(cfg, prov, nil), repoK, client, nil)
	w.AuditLog = nil
	assertDocUpdateBlocked(t, w, prov)
}

// echoDocRewrite answers a redaction rewrite of doc_updates.<id> with the
// original body unchanged, in whichever shape the rewrite mode asks for.
func echoDocRewrite(t *testing.T, req llm.CompletionRequest, id, body string) string {
	t.Helper()
	var in map[string]any
	if err := json.Unmarshal([]byte(req.UserPrompt), &in); err != nil {
		t.Fatalf("rewrite prompt is not JSON: %v", err)
	}
	var out any
	switch in["rewrite_mode"] {
	case "field_patch":
		out = map[string]any{"patches": map[string]any{"doc_updates." + id: body}}
	case "whole_field":
		out = map[string]any{"value": body}
	default:
		out = map[string]any{"doc_updates": map[string]any{id: body}}
	}
	raw, _ := json.Marshal(out)
	return string(raw)
}
