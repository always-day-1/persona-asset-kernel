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
	"sync"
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
	mu       sync.Mutex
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
	m.mu.Lock()
	defer m.mu.Unlock()
	if docID != m.docID {
		return dockernel.DocMeta{}, errors.New("DOC_NOT_FOUND")
	}
	return dockernel.DocMeta{
		DocID: m.docID, Title: m.title, DocType: "docx",
		Revision: strconv.Itoa(m.revision), ConditionalWrite: true,
	}, nil
}

func (m *memoryDocProvider) Patch(_ context.Context, req dockernel.PatchRequest) (dockernel.PatchResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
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
	m.mu.Lock()
	defer m.mu.Unlock()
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
	repoK := repokernel.New(cfg, nil)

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

	// Verify fail-closed when rewriter keeps leaking, and verify round 2 includes retry escalation guidance.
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
	if len(badRewriter.reqs) != 2 {
		t.Fatalf("expected 2 rewrite rounds, got %d", len(badRewriter.reqs))
	}
	if strings.Contains(badRewriter.reqs[0].SystemPrompt, "RETRY ESCALATION") {
		t.Fatal("round 1 rewrite prompt should not contain retry escalation")
	}
	if !strings.Contains(badRewriter.reqs[1].SystemPrompt, "RETRY ESCALATION") {
		t.Fatal("round 2 rewrite prompt should contain retry escalation guidance")
	}
}

type stubAgentLLM struct {
	agentPool bool
	reqs      []llm.CompletionRequest
	fn        func(req llm.CompletionRequest) (llm.CompletionResponse, error)
}

func (s *stubAgentLLM) AgentPool(string) bool { return s.agentPool }

func (s *stubAgentLLM) Complete(_ context.Context, req llm.CompletionRequest) (llm.CompletionResponse, error) {
	s.reqs = append(s.reqs, req)
	return s.fn(req)
}

func TestDefaultExecutorPreValidatesGitAndWiresWorktreeAgent(t *testing.T) {
	parentDir := t.TempDir()
	repoDir := filepath.Join(parentDir, "repo")
	if err := os.MkdirAll(filepath.Join(repoDir, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, string(out))
		}
	}
	runGit("init")
	runGit("config", "user.email", "t@example.com")
	runGit("config", "user.name", "t")
	_ = os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("# base\n"), 0o644)
	_ = os.WriteFile(filepath.Join(repoDir, "scripts", "app.mjs"), []byte("export const a = 1;\n"), 0o644)
	runGit("add", "-A")
	runGit("commit", "-m", "init")

	publishFalse := false
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{parentDir}
	cfg.Domains.RepoRefs = map[string]string{"repo_main": repoDir, "parent_dir": parentDir}
	cfg.Sidecar.CodePublish = &publishFalse
	repoK := repokernel.New(cfg, nil)

	agentClient := &stubAgentLLM{
		agentPool: true,
		fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
			if req.Agent == nil || req.Agent.Launch == nil {
				t.Fatalf("expected worktree_agent AgentSpec, got %+v", req.Agent)
			}
			// Simulate research read-only vs code isolated-copy edit.
			if req.Agent.ReadOnly {
				return llm.CompletionResponse{
					Content: `{"status":"OK","summary":"verified scripts/app.mjs","findings":[{"path":"scripts/app.mjs","lines":"1-1","symbol":"a","claim":"exports constant a","verified":true}]}`,
					Agent:   &llm.AgentRun{Turns: 2, ModelRequests: 2, Subtype: "success"},
				}, nil
			}
			// In code mode, find the isolated copy path from the launcher command and edit inside it.
			copyPath := copyPathFromLaunch(t, req.Agent)
			realRepo, _ := filepath.EvalSymlinks(repoDir)
			if copyPath == "" || copyPath == repoDir || copyPath == realRepo {
				t.Fatalf("expected isolated copy bind path different from repoDir, got %q", copyPath)
			}
			_ = os.WriteFile(filepath.Join(copyPath, "scripts", "app.mjs"), []byte("export const a = 99;\n"), 0o644)
			_ = os.WriteFile(filepath.Join(copyPath, "README.md"), []byte("# out of scope\n"), 0o644)
			nm := filepath.Join(copyPath, "node_modules", "pkg", "index.js")
			_ = os.MkdirAll(filepath.Dir(nm), 0o755)
			_ = os.WriteFile(nm, []byte("x"), 0o644)
			return llm.CompletionResponse{
				Content: `{"status":"OK","summary":"updated scripts/app.mjs and verified tests","findings":[{"path":"scripts/app.mjs","lines":"1-1","symbol":"a","claim":"updated constant","verified":true}]}`,
				Agent:   &llm.AgentRun{Turns: 3, ModelRequests: 3, Subtype: "success"},
			}, nil
		},
	}

	worker := NewWorker(cfg, nil, repoK, agentClient, nil)

	// 1. Non-git parent directory must fail fast with ZERO LLM calls.
	if _, err := worker.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "code", AssetRef: "parent_dir", AssetType: "repo", TargetPath: parentDir,
		Pool: "primary_agent", TaskBrief: "edit",
	}); err == nil || !strings.Contains(err.Error(), "INVALID_GIT_WORKTREE") {
		t.Fatalf("expected INVALID_GIT_WORKTREE, got %v", err)
	}
	if len(agentClient.reqs) != 0 {
		t.Fatalf("expected 0 LLM calls on invalid git dir, got %d", len(agentClient.reqs))
	}

	// 2. Research mode wires ReadOnly AgentSpec.
	resResearch, err := worker.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "research", AssetRef: "repo_main", AssetType: "repo", TargetPath: repoDir,
		Pool: "primary_agent", TaskBrief: "inspect scripts/app.mjs",
	})
	if err != nil {
		t.Fatalf("research run failed: %v", err)
	}
	verR := resResearch.Payload["verification"].(map[string]any)
	if verR["executor"] != "worktree_agent" || verR["agent_turns"] != 2 {
		t.Fatalf("unexpected research verification metadata: %+v", verR)
	}

	// 3. Code mode runs in isolated copy, harvests scope, strips node_modules, and keeps repo untouched when code_publish=false.
	resCode, err := worker.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "code", AssetRef: "repo_main", AssetType: "repo", TargetPath: repoDir,
		Pool: "primary_agent", TaskBrief: "update scripts/app.mjs", AllowedPaths: []string{"scripts/"},
	})
	if err != nil {
		t.Fatalf("code run failed: %v", err)
	}
	verC := resCode.Payload["verification"].(map[string]any)
	if verC["executor"] != "worktree_agent" || verC["isolated_copy"] != true || verC["published"] != false {
		t.Fatalf("unexpected code verification metadata: %+v", verC)
	}
	if !slices.Equal(verC["modified_files"].([]string), []string{"scripts/app.mjs"}) {
		t.Fatalf("unexpected modified files: %+v", verC)
	}
	if verC["reverted_count"].(int) != 1 || verC["stripped_count"].(int) == 0 {
		t.Fatalf("expected reverted=1 stripped>0, got %+v", verC)
	}
	// Source repo must remain 100% untouched.
	raw, _ := os.ReadFile(filepath.Join(repoDir, "scripts", "app.mjs"))
	if string(raw) != "export const a = 1;\n" {
		t.Fatalf("source repo mutated despite code_publish=false: %q", string(raw))
	}
}

func mixedProtectionSections() []dockernel.WorkspaceSection {
	return []dockernel.WorkspaceSection{
		{SectionID: "blk_001", Heading: "决策", Level: 1, Content: "待撰写"},
		{SectionID: "audit_anchor", Heading: "归档保护区", Level: 1, Protected: true, Content: "不可修改保护内容"},
		{SectionID: "child", Heading: "附注", Level: 2, Content: "只读子节"},
	}
}

func TestWorkerHTTPDocUsesPoolMaxTokensNotHardcoded8192(t *testing.T) {
	cfg := config.Default()
	cfg.Domains.ControlledDocs = []string{"sandbox-doc-1"}
	cfg.Domains.DocRefs = map[string]string{"target_doc": "sandbox-doc-1"}
	cfg.InnerLLM.DefaultPool = "http_doc"
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{
		"http_doc": {
			Mode:      "http",
			Kind:      "anthropic_messages",
			Endpoint:  "http://127.0.0.1:8080/v1/messages",
			Model:     "model-a",
			MaxTokens: 16384,
		},
	}

	prov := &memoryDocProvider{
		docID:    "sandbox-doc-1",
		title:    "受控副本",
		revision: 1,
		sections: mixedProtectionSections(),
	}
	docK := dockernel.New(cfg, prov, nil)
	httpClient := &stubLLM{
		fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
			var input struct{ Document dockernel.WorkspaceSnapshot }
			if err := json.Unmarshal([]byte(req.UserPrompt), &input); err != nil {
				t.Fatal(err)
			}
			secs := input.Document.Sections
			if len(secs) != 3 || secs[0].Protected || !secs[1].Protected || !secs[2].Protected {
				t.Fatalf("unexpected HTTP protection: %+v", secs)
			}
			if req.MaxTokens != 16384 {
				t.Fatalf("expected pool MaxTokens=16384, got %d", req.MaxTokens)
			}
			body := "# 核心结论与待决策项\n\n结论：通过，下一步推进。\n<svg viewBox=\"0 0 100 50\"></svg><svg viewBox=\"0 0 100 50\"></svg>"
			respJSON, _ := json.Marshal(map[string]any{
				"status":      "OK",
				"summary":     "已完成文档更新。",
				"doc_updates": map[string]string{"blk_001": body},
			})
			return llm.CompletionResponse{Content: string(respJSON)}, nil
		},
	}

	worker := NewWorker(cfg, docK, nil, httpClient, nil)
	res, err := worker.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "doc", AssetRef: "target_doc", AssetType: "doc", DocID: "sandbox-doc-1", Pool: "http_doc", TaskBrief: "撰写",
	})
	if err != nil {
		t.Fatalf("http doc run failed: %v", err)
	}
	ver := res.Payload["verification"].(map[string]any)["doc_gate"].(map[string]any)
	if ver["passed"] != true {
		t.Fatalf("expected doc_gate passed, got %+v", ver)
	}
}

func TestWorkerDocAgentMultiTurnSandboxAndRecovery(t *testing.T) {
	cfg := config.Default()
	cfg.Domains.ControlledDocs = []string{"sandbox-doc-2"}
	cfg.Domains.DocRefs = map[string]string{"target_doc": "sandbox-doc-2"}
	cfg.Sidecar.MinDocCards = 2
	refDir := t.TempDir()
	refFile := filepath.Join(refDir, "ab_table.json")
	_ = os.WriteFile(refFile, []byte(`{"metric":91.6}`), 0o644)
	cfg.Sidecar.DocReferenceFiles = map[string][]string{"target_doc": {refFile}}
	cfg.InnerLLM.DefaultPool = "agent_pool"
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{
		"agent_pool": {Mode: "worktree_agent", MaxTokens: 16384, AgentMaxTurns: 45},
	}

	prov := &memoryDocProvider{
		docID:    "sandbox-doc-2",
		title:    "受控副本",
		revision: 1,
		sections: mixedProtectionSections(),
	}
	docK := dockernel.New(cfg, prov, nil)
	repoK := repokernel.New(cfg, nil)

	agentClient := &stubAgentLLM{
		agentPool: true,
		fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
			if req.Agent != nil {
				if req.Agent.MaxTurns != defaultDocMaxTurns {
					t.Fatalf("expected doc agent MaxTurns=%d, got %d", defaultDocMaxTurns, req.Agent.MaxTurns)
				}
				// Verify protected section and fixtures are passed as read-only ExtraMounts.
				if !strings.Contains(req.SystemPrompt, `Editable section files: ["sections/blk_001.md"].`) {
					t.Fatal("expected only the editable root in the required file list")
				}
				var foundProt, foundChild, foundFix bool
				var workDir string
				for _, m := range req.Agent.ExtraMounts {
					if m.Target == "/work/sections/audit_anchor.md" && !m.Writable {
						foundProt = true
						workDir = filepath.Dir(filepath.Dir(m.Source))
					}
					if m.Target == "/work/sections/child.md" && !m.Writable {
						foundChild = true
					}
					if m.Target == "/work/fixtures" && !m.Writable {
						foundFix = true
					}
				}
				if !foundProt || !foundChild || !foundFix || workDir == "" {
					t.Fatalf("missing protected/fixtures ro mounts: %+v", req.Agent.ExtraMounts)
				}
				newSec := "# 核心结论与待决策项\n\n结论：净压缩 91.6%，建议立项推进下一步。\n\n" +
					`<svg viewBox="0 0 600 200"><text>A</text></svg>` + "\n" +
					`<svg viewBox="0 0 600 200"><text>B</text></svg>`
				_ = os.WriteFile(filepath.Join(workDir, "sections", "blk_001.md"), []byte(newSec), 0o600)
				check, err := dockernel.CheckWorkspaceDir(workDir, 0, false)
				if err != nil || !check.Passed || len(check.UnchangedSections) != 0 {
					t.Fatalf("doc-check: %+v err=%v", check, err)
				}
				// Simulate a runner bypassing the mount. Harvest must still exclude the child.
				if err := os.WriteFile(filepath.Join(workDir, "sections", "child.md"), []byte("tampered"), 0600); err != nil {
					t.Fatal(err)
				}
				// Simulate error_max_turns with empty final result but rich AgentNotes!
				return llm.CompletionResponse{
					FinishReason: "error_max_turns",
					Agent:        &llm.AgentRun{Turns: 18, ModelRequests: 18, Subtype: "error_max_turns"},
					AgentNotes:   []string{"已读取 ab_table.json 并改写 blk_001，插入 2 张 SVG 图卡。"},
				}, nil
			}
			// Trajectory synthesis call (HTTP, no Agent).
			if !strings.HasPrefix(req.TraceTag, "sidecar-synth-doc-") {
				t.Fatalf("unexpected non-agent trace tag: %s", req.TraceTag)
			}
			return llm.CompletionResponse{
				Content: `{"status":"OK","summary":"已完成 blk_001 撰写并插入 2 张自包含图卡，保护节完好。","metrics":{"compression":"91.6%"}}`,
			}, nil
		},
	}

	worker := NewWorker(cfg, docK, repoK, agentClient, nil)
	res, err := worker.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "doc", AssetRef: "target_doc", AssetType: "doc", DocID: "sandbox-doc-2", Pool: "agent_pool", TaskBrief: "重写文档",
	})
	if err != nil {
		t.Fatalf("doc agent run failed: %v", err)
	}
	ver := res.Payload["verification"].(map[string]any)
	dg := ver["doc_gate"].(map[string]any)
	if dg["passed"] != true || dg["revision"] != "2" || dg["card_count"] != 2 || ver["synthesized"] != true {
		t.Fatalf("unexpected doc agent verification: %+v", ver)
	}
	if prov.sections[2].Content != "只读子节" || prov.sections[2].Protected || prov.revision != 2 {
		t.Fatal("inherited child or original outline changed")
	}
	if len(agentClient.reqs) != 2 {
		t.Fatalf("expected 1 agent run + 1 synthesis HTTP call, got %d", len(agentClient.reqs))
	}
}

func TestWorkerResearchTrajectorySynthesisAndPolicyFailClosed(t *testing.T) {
	parentDir := t.TempDir()
	repoDir := filepath.Join(parentDir, "repo")
	_ = os.MkdirAll(repoDir, 0o755)
	runGit := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, string(out))
		}
	}
	runGit("init")
	runGit("config", "user.email", "t@example.com")
	runGit("config", "user.name", "t")
	_ = os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("# demo\n"), 0o644)
	runGit("add", "-A")
	runGit("commit", "-m", "init")

	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{parentDir}
	cfg.InnerLLM.DefaultPool = "agent_pool"
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{
		"agent_pool": {Mode: "worktree_agent", MaxTokens: 16384, AgentMaxTurns: 45},
	}
	repoK := repokernel.New(cfg, nil)

	// 1. error_max_turns with AgentNotes -> synthesizes clean JSON.
	client := &stubAgentLLM{
		agentPool: true,
		fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
			if req.Agent != nil {
				return llm.CompletionResponse{
					FinishReason: "error_max_turns",
					Agent:        &llm.AgentRun{Turns: 22, ModelRequests: 22, Subtype: "error_max_turns"},
					AgentNotes:   []string{"Checked README.md L1-L1: confirms repository demo entry."},
				}, nil
			}
			if !strings.HasPrefix(req.TraceTag, "sidecar-synth-research-") {
				t.Fatalf("expected synthesis trace tag, got %s", req.TraceTag)
			}
			return llm.CompletionResponse{
				Content: `{"status":"OK","summary":"已核实 README.md 入口说明。","findings":[{"path":"README.md","lines":"L1-L1","symbol":"demo","claim":"仓库说明入口","verified":true}]}`,
			}, nil
		},
	}
	worker := NewWorker(cfg, nil, repoK, client, nil)
	res, err := worker.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "research", AssetRef: "repo_main", AssetType: "repo", TargetPath: repoDir, Pool: "agent_pool", TaskBrief: "inspect",
	})
	if err != nil {
		t.Fatalf("research synthesis failed: %v", err)
	}
	ver := res.Payload["verification"].(map[string]any)
	if ver["synthesized"] != true || ver["agent_turns"] != 22 {
		t.Fatalf("expected synthesized=true agent_turns=22, got %+v", ver)
	}

	// 2. POLICY_DENIED must NEVER synthesize.
	policyClient := &stubAgentLLM{
		agentPool: true,
		fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
			return llm.CompletionResponse{AgentNotes: []string{"should not synthesize"}}, errors.New("POLICY_DENIED: unexpected inner agent model")
		},
	}
	pWorker := NewWorker(cfg, nil, repoK, policyClient, nil)
	if _, err := pWorker.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "research", AssetRef: "repo_main", AssetType: "repo", TargetPath: repoDir, Pool: "agent_pool", TaskBrief: "inspect",
	}); err == nil || !strings.Contains(err.Error(), "POLICY_DENIED") {
		t.Fatalf("expected POLICY_DENIED, got %v", err)
	}
	if len(policyClient.reqs) != 1 {
		t.Fatalf("expected no synthesis call after POLICY_DENIED, got %d calls", len(policyClient.reqs))
	}
}

func TestWorkerCodeTimeoutHarvestsCopyBeforeCleanupAndStrictLegacySlash(t *testing.T) {
	parentDir := t.TempDir()
	repoDir := filepath.Join(parentDir, "repo")
	_ = os.MkdirAll(filepath.Join(repoDir, "scripts"), 0o755)
	runGit := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, string(out))
		}
	}
	runGit("init")
	runGit("config", "user.email", "t@example.com")
	runGit("config", "user.name", "t")
	_ = os.WriteFile(filepath.Join(repoDir, "scripts", "shot.mjs"), []byte("export const wait = false;\n"), 0o644)
	runGit("add", "-A")
	runGit("commit", "-m", "init")

	publishTrue := true
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{parentDir}
	cfg.Sidecar.CodePublish = &publishTrue
	cfg.Sidecar.StrictLegacySlash = true
	cfg.InnerLLM.DefaultPool = "agent_pool"
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{
		"agent_pool": {Mode: "worktree_agent", MaxTokens: 16384, AgentMaxTurns: 45},
	}
	repoK := repokernel.New(cfg, nil)

	agentClient := &stubAgentLLM{
		agentPool: true,
		fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
			if req.Agent != nil {
				copyPath := copyPathFromLaunch(t, req.Agent)
				// Edit in-scope file inside isolated copy, then hit DeadlineExceeded!
				_ = os.WriteFile(filepath.Join(copyPath, "scripts", "shot.mjs"), []byte("export const wait = true;\n"), 0o644)
				return llm.CompletionResponse{
					Agent:      &llm.AgentRun{Turns: 30, ModelRequests: 30},
					AgentNotes: []string{"Updated scripts/shot.mjs to wait for visible images before capture."},
				}, context.DeadlineExceeded
			}
			if strings.HasPrefix(req.TraceTag, "sidecar-synth-code-") {
				// Emit a CJK+slash phrase to also verify StrictLegacySlash triggers rewrite!
				return llm.CompletionResponse{
					Content: `{"status":"OK","summary":"已完成策略/capture/fail修复。","findings":[{"path":"scripts/shot.mjs","lines":"L1-L1","symbol":"wait","claim":"启用了等待收敛","verified":true}]}`,
				}, nil
			}
			if strings.HasPrefix(req.TraceTag, "sidecar-redaction-rewrite-") {
				return llm.CompletionResponse{
					Content: `{"status":"OK","summary":"已完成策略 capture 与 fail 修复。","findings":[{"path":"scripts/shot.mjs","lines":"L1-L1","symbol":"wait","claim":"启用了等待收敛","verified":true}]}`,
				}, nil
			}
			return llm.CompletionResponse{}, errors.New("unexpected call")
		},
	}

	worker := NewWorker(cfg, nil, repoK, agentClient, nil)
	if !worker.StrictLegacySlash {
		t.Fatal("expected NewWorker to inherit cfg.Sidecar.StrictLegacySlash=true")
	}
	res, err := worker.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "code", AssetRef: "repo_main", AssetType: "repo", TargetPath: repoDir,
		Pool: "agent_pool", TaskBrief: "fix wait", AllowedPaths: []string{"scripts/"},
	})
	if err != nil {
		t.Fatalf("code timeout recovery failed: %v", err)
	}
	ver := res.Payload["verification"].(map[string]any)
	if !slices.Equal(ver["modified_files"].([]string), []string{"scripts/shot.mjs"}) || ver["timed_out"] != true || ver["synthesized"] != true {
		t.Fatalf("expected harvested modified_files + timed_out + synthesized, got %+v", ver)
	}
	// WP1 stage 2: in strict mode the CJK-glued slash prose is normalized
	// before the first inspection, so the run no longer spends a model rewrite
	// round on it, and the delivered summary satisfies the legacy wire rule.
	rg := res.Payload["redaction_gate"].(map[string]any)
	if rg["rewrites"] != 0 {
		t.Fatalf("expected strict pre-normalization to avoid the rewrite round, got %+v", rg)
	}
	if summary, _ := res.Payload["summary"].(string); legacyWireSlashRX.MatchString(summary) || !strings.Contains(summary, "策略、capture、fail") {
		t.Fatalf("expected normalized legacy-clean summary, got %q", summary)
	}
	// Verify in-scope edit was actually published to repoDir BEFORE cleanup()!
	got, _ := os.ReadFile(filepath.Join(repoDir, "scripts", "shot.mjs"))
	if string(got) != "export const wait = true;\n" {
		t.Fatalf("expected published edit in repoDir, got %q", string(got))
	}
}

func TestWorkerDocCommitAllowsEditableLevel1BeforeProtectedLevel2(t *testing.T) {
	cfg := config.Default()
	cfg.Domains.ControlledDocs = []string{"sandbox-doc-nested"}
	cfg.Domains.DocRefs = map[string]string{"target_doc": "sandbox-doc-nested"}

	protData := `{"baseline":371,"compression":91.6}`
	prov := &memoryDocProvider{
		docID:    "sandbox-doc-nested",
		title:    "受控副本",
		revision: 1,
		sections: []dockernel.WorkspaceSection{
			{SectionID: "blk_001", Heading: "决策", Level: 1, Protected: false, Content: "待撰写"},
			{SectionID: "blk_004", Heading: "演进", Level: 1, Protected: false, Content: "待撰写"},
			{SectionID: "blk_005", Heading: "原始统计", Level: 2, Protected: true, Content: protData},
			{SectionID: "audit_anchor", Heading: "归档保护区", Level: 1, Protected: true, Content: "不可变更"},
		},
	}
	docK := dockernel.New(cfg, prov, nil)
	worker := NewWorker(cfg, docK, nil, nil, funcExecutor{
		fn: func(_ context.Context, _ mcp.SidecarWorkerRequest, _ *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
			return SessionOutput{
				Payload: map[string]any{"status": "OK", "summary": "已改写 blk_001 与 blk_004。"},
				DocUpdates: map[string]string{
					"blk_001": "# 核心结论与待决策项\n\n结论：推进下一步。\n<svg viewBox=\"0 0 100 50\"></svg><svg viewBox=\"0 0 100 50\"></svg>",
					"blk_004": "## 演进路线\n\n分三阶段推进。",
				},
			}, nil
		},
	})
	worker.MinDocCards = 2

	res, err := worker.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "doc", AssetRef: "target_doc", AssetType: "doc", DocID: "sandbox-doc-nested", TaskBrief: "撰写",
	})
	if err != nil {
		t.Fatalf("expected blk_004 before protected level-2 blk_005 to commit cleanly, got %v", err)
	}
	dg := res.Payload["verification"].(map[string]any)["doc_gate"].(map[string]any)
	if dg["passed"] != true || dg["protected_intact"] != true || dg["revision"] != "3" {
		t.Fatalf("unexpected doc_gate: %+v", dg)
	}
	if !slices.Equal(dg["changed_sections"].([]string), []string{"blk_001", "blk_004"}) {
		t.Fatalf("unexpected changed sections: %+v", dg["changed_sections"])
	}
	if prov.sections[2].Content != protData {
		t.Fatalf("protected level-2 section mutated: %q", prov.sections[2].Content)
	}
}

func TestWorkerSynthesizesFromToolTrajectoryWhenAssistantNotesEmpty(t *testing.T) {
	parentDir := t.TempDir()
	repoDir := filepath.Join(parentDir, "repo")
	_ = os.MkdirAll(filepath.Join(repoDir, "scripts"), 0o755)
	runGit := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, string(out))
		}
	}
	runGit("init")
	runGit("config", "user.email", "t@example.com")
	runGit("config", "user.name", "t")
	_ = os.WriteFile(filepath.Join(repoDir, "scripts", "entry.mjs"), []byte("export const ready = false;\n"), 0o644)
	runGit("add", "-A")
	runGit("commit", "-m", "init")

	publishTrue := true
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{parentDir}
	cfg.Sidecar.CodePublish = &publishTrue
	cfg.InnerLLM.DefaultPool = "agent_pool"
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{
		"agent_pool": {Mode: "worktree_agent", MaxTokens: 16384, AgentMaxTurns: 45},
	}
	repoK := repokernel.New(cfg, nil)

	// 1. Research hits error_max_turns with zero assistant text, only tool trajectory notes.
	var capturedResearchSynthPrompt string
	resClient := &stubAgentLLM{
		agentPool: true,
		fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
			if req.Agent != nil {
				if req.Agent.MaxTurns != defaultResearchMaxTurns {
					t.Fatalf("expected research MaxTurns=%d, got %d", defaultResearchMaxTurns, req.Agent.MaxTurns)
				}
				return llm.CompletionResponse{
					FinishReason: "error_max_turns",
					Agent:        &llm.AgentRun{Turns: 30, ModelRequests: 30, Subtype: "error_max_turns"},
					AgentToolNotes: []string{
						"[Read scripts/entry.mjs]: line 1 defines ready flag",
					},
				}, nil
			}
			capturedResearchSynthPrompt = req.UserPrompt
			return llm.CompletionResponse{
				Content: `{"status":"OK","summary":"已核实脚本入口状态标识。","findings":[{"path":"scripts/entry.mjs","lines":"L1-L1","symbol":"ready","claim":"默认就绪标识为假","verified":true}]}`,
			}, nil
		},
	}
	resWorker := NewWorker(cfg, nil, repoK, resClient, nil)
	rOut, err := resWorker.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "research", AssetRef: "repo_main", AssetType: "repo", TargetPath: repoDir, Pool: "agent_pool", TaskBrief: "inspect entry",
	})
	if err != nil {
		t.Fatalf("research tool-trajectory synthesis failed: %v", err)
	}
	if !strings.Contains(capturedResearchSynthPrompt, "scripts/entry.mjs") || !strings.Contains(capturedResearchSynthPrompt, "defines ready flag") {
		t.Fatalf("synthesis prompt did not include AgentToolNotes: %s", capturedResearchSynthPrompt)
	}
	if rOut.Payload["status"] != "OK" {
		t.Fatalf("expected OK synthesized payload, got %+v", rOut.Payload)
	}

	// 2. Code hits error_max_turns after tests pass with zero assistant text; tool trajectory feeds synthesizer.
	var capturedCodeSynthPrompt string
	codeClient := &stubAgentLLM{
		agentPool: true,
		fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
			if req.Agent != nil {
				copyPath := copyPathFromLaunch(t, req.Agent)
				_ = os.WriteFile(filepath.Join(copyPath, "scripts", "entry.mjs"), []byte("export const ready = true;\n"), 0o644)
				return llm.CompletionResponse{
					FinishReason: "error_max_turns",
					Agent:        &llm.AgentRun{Turns: 36, ModelRequests: 36, Subtype: "error_max_turns"},
					AgentToolNotes: []string{
						"[Bash node --test scripts/entry.test.mjs]: tests 30, pass 30, fail 0, skipped 0",
					},
				}, nil
			}
			capturedCodeSynthPrompt = req.UserPrompt
			return llm.CompletionResponse{
				Content: `{"status":"OK","summary":"已更新入口标识并通过全部 30 项测试。","findings":[{"path":"scripts/entry.mjs","lines":"L1-L1","symbol":"ready","claim":"已设为真","verified":true}],"test_results":{"passed":30,"failed":0,"skipped":0}}`,
			}, nil
		},
	}
	codeWorker := NewWorker(cfg, nil, repoK, codeClient, nil)
	cOut, err := codeWorker.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "code", AssetRef: "repo_main", AssetType: "repo", TargetPath: repoDir,
		Pool: "agent_pool", TaskBrief: "enable ready", AllowedPaths: []string{"scripts/"},
	})
	if err != nil {
		t.Fatalf("code tool-trajectory synthesis failed: %v", err)
	}
	if !strings.Contains(capturedCodeSynthPrompt, "pass 30, fail 0, skipped 0") {
		t.Fatalf("code synthesis prompt missing Bash test summary: %s", capturedCodeSynthPrompt)
	}
	// The trajectory synthesis still runs and feeds the tool notes, but an
	// error_max_turns session whose "30 passed" claim exists only as free text
	// (no structured test runs) is not a complete verification closure: the
	// final deterministic reconcile downgrades the synthetic OK to PARTIAL.
	if cOut.Payload["status"] != "PARTIAL" {
		t.Fatalf("expected reconciled PARTIAL for synthesized code session, got %+v", cOut.Payload["status"])
	}
	if cOut.Payload["status_reconciled"] != "code_closure_blocked" {
		t.Fatalf("expected code_closure_blocked reconciliation, got %+v", cOut.Payload["status_reconciled"])
	}
	ver, _ := cOut.Payload["verification"].(map[string]any)
	blockers, _ := ver["closure_blockers"].([]closureBlocker)
	var codes []string
	for _, b := range blockers {
		codes = append(codes, b.Code)
	}
	if !slices.Contains(codes, "session_incomplete") || !slices.Contains(codes, "test_run_missing") {
		t.Fatalf("expected session_incomplete+test_run_missing blockers, got %v", codes)
	}
}
