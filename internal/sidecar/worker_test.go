package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

// memoryDocProvider mimics LocalSandboxDocStore with optimistic revision lock,
// protected sections, and readback verification.
type memoryDocProvider struct {
	docID    string
	title    string
	revision int
	sections []dockernel.WorkspaceSection
	readLog  []string
}

func (m *memoryDocProvider) Outline(_ context.Context, docID string) ([]dockernel.OutlineNode, error) {
	if docID != m.docID {
		return nil, errors.New("DOC_NOT_FOUND")
	}
	out := make([]dockernel.OutlineNode, 0, len(m.sections))
	for _, s := range m.sections {
		out = append(out, dockernel.OutlineNode{
			SectionID: s.SectionID, Level: s.Level, Heading: s.Heading, Protected: s.Protected,
		})
	}
	return out, nil
}

func (m *memoryDocProvider) Meta(_ context.Context, docID string) (dockernel.DocMeta, error) {
	if docID != m.docID {
		return dockernel.DocMeta{}, errors.New("DOC_NOT_FOUND")
	}
	return dockernel.DocMeta{
		DocID: m.docID, Title: m.title, DocType: "docx",
		Revision: strconv.Itoa(m.revision), ConditionalWrite: true,
	}, nil
}

func (m *memoryDocProvider) Move(_ context.Context, _, _ string) (dockernel.MoveResult, error) {
	return dockernel.MoveResult{}, errors.New("UNSUPPORTED")
}

func (m *memoryDocProvider) Patch(_ context.Context, req dockernel.PatchRequest) (dockernel.PatchResult, error) {
	if req.ExpectedRevision != strconv.Itoa(m.revision) {
		return dockernel.PatchResult{}, errors.New("DOC_BASE_CHANGED")
	}
	for i := range m.sections {
		if m.sections[i].SectionID == req.SectionID {
			if m.sections[i].Protected {
				return dockernel.PatchResult{}, errors.New("DOC_PROTECTED_SECTION")
			}
			m.sections[i].Content = req.Content
			m.revision++
			return dockernel.PatchResult{
				DocID: m.docID, SectionID: req.SectionID,
				Revision: strconv.Itoa(m.revision), Applied: true, OperationID: req.OperationID,
			}, nil
		}
	}
	return dockernel.PatchResult{}, errors.New("DOC_SECTION_NOT_FOUND")
}

func (m *memoryDocProvider) ReadSection(_ context.Context, docID, sectionID string) (string, error) {
	if docID != m.docID {
		return "", errors.New("DOC_NOT_FOUND")
	}
	m.readLog = append(m.readLog, sectionID)
	for _, s := range m.sections {
		if s.SectionID == sectionID {
			return s.Content, nil
		}
	}
	return "", errors.New("DOC_SECTION_NOT_FOUND")
}

type stubLLM struct {
	reqs []llm.CompletionRequest
	fn   func(req llm.CompletionRequest) (llm.CompletionResponse, error)
}

func (s *stubLLM) Complete(_ context.Context, req llm.CompletionRequest) (llm.CompletionResponse, error) {
	s.reqs = append(s.reqs, req)
	return s.fn(req)
}

type funcExecutor struct {
	fn func(ctx context.Context, req mcp.SidecarWorkerRequest, docSnap *dockernel.WorkspaceSnapshot) (SessionOutput, error)
}

func (f funcExecutor) Execute(ctx context.Context, req mcp.SidecarWorkerRequest, docSnap *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
	return f.fn(ctx, req, docSnap)
}

func TestWorkerDocModeCommitsThroughDocKernelAndEnforcesDocCraft(t *testing.T) {
	cfg := config.Default()
	cfg.Domains.ControlledDocs = []string{"sandbox-doc-1"}
	cfg.Domains.DocRefs = map[string]string{"target_doc": "sandbox-doc-1"}

	prov := &memoryDocProvider{
		docID:    "sandbox-doc-1",
		title:    "受控副本",
		revision: 1,
		sections: []dockernel.WorkspaceSection{
			{SectionID: "blk_001", Heading: "决策", Level: 1, Protected: false, Content: "待撰写"},
			{SectionID: "audit_anchor", Heading: "归档保护区", Level: 1, Protected: true, Content: "本节保留改写前的审计锚点。禁止更新、移除或替换。"},
		},
	}
	docK := dockernel.New(cfg, prov, nil)
	worker := NewWorker(cfg, docK, nil, nil, funcExecutor{
		fn: func(_ context.Context, _ mcp.SidecarWorkerRequest, snap *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
			if snap == nil || len(snap.Sections) != 2 {
				t.Fatalf("expected workspace snapshot with 2 sections, got %+v", snap)
			}
			newBody := "# 核心结论与待决策项\n\n结论：压缩率 91.6%，建议立项推进下一步。\n\n" +
				`<svg viewBox="0 0 600 200"><text x="10" y="20">Card 1</text></svg>` + "\n" +
				`<svg viewBox="0 0 600 200"><text x="10" y="20">Card 2</text></svg>`
			return SessionOutput{
				Payload: map[string]any{
					"status":  "OK",
					"summary": "已完成非保护章节撰写并通过文档门禁。",
				},
				DocUpdates: map[string]string{
					"blk_001": newBody,
				},
			}, nil
		},
	})
	worker.MinDocCards = 2

	res, err := worker.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "doc", AssetRef: "target_doc", AssetType: "doc", DocID: "sandbox-doc-1", TaskBrief: "重写文档",
	})
	if err != nil {
		t.Fatalf("doc mode run failed: %v", err)
	}
	ver := res.Payload["verification"].(map[string]any)["doc_gate"].(map[string]any)
	if ver["passed"] != true || ver["protected_intact"] != true || ver["readback_ok"] != true || ver["craft_passed"] != true {
		t.Fatalf("expected all doc_gate checks passed, got %+v", ver)
	}
	if ver["revision"] != "2" || ver["card_count"] != 2 {
		t.Fatalf("unexpected revision/cards: %+v", ver)
	}

	// Attempt to touch protected section MUST fail closed.
	badWorker := NewWorker(cfg, docK, nil, nil, funcExecutor{
		fn: func(_ context.Context, _ mcp.SidecarWorkerRequest, _ *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
			return SessionOutput{
				Payload:    map[string]any{"status": "OK", "summary": "attempt"},
				DocUpdates: map[string]string{"audit_anchor": "tampered"},
			}, nil
		},
	})
	if _, err := badWorker.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "doc", AssetRef: "target_doc", AssetType: "doc", DocID: "sandbox-doc-1", TaskBrief: "bad",
	}); err == nil || !strings.Contains(err.Error(), "DOC_PROTECTED_SECTION_DENIED") {
		t.Fatalf("expected DOC_PROTECTED_SECTION_DENIED, got %v", err)
	}
}

func TestWorkerCodeModeHarvestsAllowedScopeAndRewritesRedactionWith8192(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = []string{
			"PATH=/usr/local/bin:/usr/bin:/bin",
			"GIT_AUTHOR_NAME=Tester",
			"GIT_AUTHOR_EMAIL=tester@example.com",
			"GIT_COMMITTER_NAME=Tester",
			"GIT_COMMITTER_EMAIL=tester@example.com",
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-q")
	_ = os.MkdirAll(filepath.Join(dir, "scripts"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "scripts", "app.mjs"), []byte("export const a = 1;\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "README.md"), []byte("# base\n"), 0o644)
	runGit("add", "-A")
	runGit("commit", "-q", "-m", "init")

	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{filepath.Dir(dir)}
	cfg.Sidecar.RewriteMaxTokens = 8192
	cfg.Sidecar.MaxRedactionRetries = 2
	repoK := repokernel.New(cfg, nil, nil)

	rewriter := &stubLLM{
		fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
			if req.MaxTokens != 8192 {
				t.Fatalf("expected rewrite MaxTokens=8192, got %d", req.MaxTokens)
			}
			var body map[string]any
			if err := json.Unmarshal([]byte(req.UserPrompt), &body); err != nil {
				t.Fatalf("bad rewrite prompt json: %v", err)
			}
			fb := body["violations_to_fix"].([]any)
			first := fb[0].(map[string]any)
			if first["field_path"] != "findings[0].claim" || first["rule_id"] != "HOST_ABS_PATH_DENIED" {
				t.Fatalf("expected field_path=findings[0].claim & HOST_ABS_PATH_DENIED, got %+v", first)
			}
			clean, _ := json.Marshal(map[string]any{
				"status":  "OK",
				"summary": "已完成 scripts/app.mjs 修复与测试。",
				"findings": []any{
					map[string]any{"path": "scripts/app.mjs", "claim": "修复 scripts/app.mjs 的状态收敛逻辑并过测。"},
				},
			})
			return llm.CompletionResponse{Content: string(clean)}, nil
		},
	}

	worker := NewWorker(cfg, nil, repoK, rewriter, funcExecutor{
		fn: func(_ context.Context, req mcp.SidecarWorkerRequest, _ *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
			// Modify in-scope file AND pollute worktree with node_modules + README.md edit.
			_ = os.WriteFile(filepath.Join(req.TargetPath, "scripts", "app.mjs"), []byte("export const a = 2;\n"), 0o644)
			_ = os.WriteFile(filepath.Join(req.TargetPath, "README.md"), []byte("# dirty\n"), 0o644)
			nm := filepath.Join(req.TargetPath, "node_modules", "foo", "bar.js")
			_ = os.MkdirAll(filepath.Dir(nm), 0o755)
			_ = os.WriteFile(nm, []byte("x"), 0o644)
			// Emit initial draft with a real /work/... leak so field-level rewrite triggers.
			return SessionOutput{
				Payload: map[string]any{
					"status":  "OK",
					"summary": "已完成修复。",
					"findings": []any{
						map[string]any{"path": "scripts/app.mjs", "claim": "修改了 /work/scripts/app.mjs"},
					},
				},
			}, nil
		},
	})

	res, err := worker.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "code", AssetRef: "repo_main", AssetType: "repo", TargetPath: dir,
		Pool: "primary_agent", TaskBrief: "fix app", AllowedPaths: []string{"scripts/"},
	})
	if err != nil {
		t.Fatalf("code worker failed: %v", err)
	}
	ver := res.Payload["verification"].(map[string]any)
	mods := ver["modified_files"].([]string)
	if !slices.Equal(mods, []string{"scripts/app.mjs"}) {
		t.Fatalf("expected only scripts/app.mjs after harvestAgent filter, got %v", mods)
	}
	if ver["stripped_count"].(int) == 0 || ver["reverted_count"].(int) == 0 {
		t.Fatalf("expected node_modules stripped and README reverted, got %+v", ver)
	}
	rg := res.Payload["redaction_gate"].(map[string]any)
	if rg["attempts"] != 2 || rg["rewrites"] != 1 {
		t.Fatalf("expected 1 self-healing rewrite, got %+v", rg)
	}
	if _, err := os.Lstat(filepath.Join(dir, "node_modules")); !os.IsNotExist(err) {
		t.Fatal("node_modules should be stripped from worktree")
	}

	// Verify fail-closed when rewriter keeps leaking.
	badRewriter := &stubLLM{
		fn: func(_ llm.CompletionRequest) (llm.CompletionResponse, error) {
			return llm.CompletionResponse{Content: `{"status":"OK","summary":"still /data00/leak/a.go"}`}, nil
		},
	}
	failWorker := NewWorker(cfg, nil, repoK, badRewriter, funcExecutor{
		fn: func(_ context.Context, _ mcp.SidecarWorkerRequest, _ *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
			return SessionOutput{Payload: map[string]any{"status": "OK", "summary": "leak /home/u/x"}}, nil
		},
	})
	if _, err := failWorker.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "research", AssetRef: "repo_main", AssetType: "repo", TargetPath: dir,
		Pool: "primary_agent", TaskBrief: "inspect",
	}); err == nil || err.Error() != redaction.CodeBlocked {
		t.Fatalf("expected fail-closed %s, got %v", redaction.CodeBlocked, err)
	}
}
