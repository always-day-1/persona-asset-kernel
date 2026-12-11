package repokernel

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/packet"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

func readRepoTraceLines(t *testing.T, path string) []map[string]any {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var recs []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("invalid jsonl %q: %v", line, err)
		}
		recs = append(recs, m)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return recs
}

func TestRepoExecPacketTraceAuditAttachedTruncatedAndArtifact(t *testing.T) {
	dir := initTempGitGoRepo(t, "git@example.com:team/demo.git")
	// Add a large file (>24 KiB) to exercise window truncation in trace audit.
	var big strings.Builder
	big.WriteString("package calc\n\n")
	for i := 0; i < 600; i++ {
		big.WriteString("// padding line for deterministic window slicing check in audit test\n")
	}
	big.WriteString("func BigHelper() int { return 42 }\n")
	if err := os.WriteFile(filepath.Join(dir, "calc/big.go"), []byte(big.String()), 0o644); err != nil {
		t.Fatal(err)
	}

	replyContent := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("x-request-id", "gw-repo-audit")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "msg_repo_audit",
			"choices": []map[string]any{
				{"finish_reason": "stop", "message": map[string]any{"content": replyContent}},
			},
			"usage": map[string]any{"prompt_tokens": 50, "completion_tokens": 20, "total_tokens": 70},
		})
	}))
	defer srv.Close()

	tracePath := filepath.Join(t.TempDir(), "llm_trace.jsonl")
	t.Setenv("ASSET_KERNEL_LLM_TRACE_FILE", tracePath)

	cfg := config.Default()
	cfg.Gates.Presets["go_test"] = "go test ./..."
	cfg.InnerLLM = config.InnerLLMConfig{
		DefaultPool: "worker",
		Pools: map[string]config.LLMPoolConfig{
			"worker": {Kind: "openai_compatible", Endpoint: srv.URL, Model: "m-repo", MaxTokens: 512, TimeoutSeconds: 10},
		},
	}
	k := New(cfg, nil, llm.NewRouter(cfg.InnerLLM))

	// 1. Existing source file (untruncated) + OK -> attached, any_truncated=false, artifact_sha256 bound.
	replyContent = `{"edits":[{"path":"calc/calc.go","replacements":[{"old":"return a - b","new":"return a + b"}]}]}`
	r1 := k.ExecPacket(context.Background(), RepoExecPacketRequest{
		TaskID:        "repo-audit-1",
		Intent:        "Fix Add",
		Worktree:      dir,
		AllowedPaths:  []string{"calc/calc.go"},
		RequiredGates: []string{"go_test"},
	})
	if r1.Status != receipt.StatusOK {
		t.Fatalf("expected OK for repo-audit-1, got %+v", r1)
	}

	// 2. Large existing source file (>24 KiB) + OK -> attached, any_truncated=true, artifact_sha256 bound.
	replyContent = `{"edits":[{"path":"calc/big.go","replacements":[{"old":"return 42","new":"return 43"}]}]}`
	r2 := k.ExecPacket(context.Background(), RepoExecPacketRequest{
		TaskID:        "repo-audit-2",
		Intent:        "Update BigHelper return value",
		Worktree:      dir,
		AllowedPaths:  []string{"calc/big.go"},
		RequiredGates: []string{"go_test"},
	})
	if r2.Status != receipt.StatusOK {
		t.Fatalf("expected OK for repo-audit-2, got %+v", r2)
	}

	// 3. Brand-new file only (no existing source slice read) -> not_applicable, artifact_sha256 bound.
	replyContent = `{"edits":[{"path":"calc/new_helper.go","content":"package calc\n\nfunc NewHelper() int { return 1 }\n"}]}`
	r3 := k.ExecPacket(context.Background(), RepoExecPacketRequest{
		TaskID:        "repo-audit-3",
		Intent:        "Add NewHelper",
		Worktree:      dir,
		AllowedPaths:  []string{"calc/new_helper.go"},
		RequiredGates: []string{"go_test"},
	})
	if r3.Status != receipt.StatusOK {
		t.Fatalf("expected OK for repo-audit-3, got %+v", r3)
	}

	// 4. must_not revert -> attached, artifact_sha256 remains empty (no accepted artifact).
	replyContent = `{"edits":[{"path":"calc/calc.go","replacements":[{"old":"return a + b","new":"// FORBIDDEN_SECRET\n\treturn a + b"}]}]}`
	r4 := k.ExecPacket(context.Background(), RepoExecPacketRequest{
		TaskID:        "repo-audit-4",
		Intent:        "Should be reverted",
		Worktree:      dir,
		AllowedPaths:  []string{"calc/calc.go"},
		RequiredGates: []string{"go_test"},
		Contract: packet.Contract{
			MustNot: []packet.MustNot{{ID: "no-secret", Pattern: "FORBIDDEN_SECRET"}},
		},
	})
	if r4.Status != receipt.StatusPolicyDenied {
		t.Fatalf("expected POLICY_DENIED for repo-audit-4, got %+v", r4)
	}

	recs := readRepoTraceLines(t, tracePath)
	if len(recs) != 4 {
		t.Fatalf("expected 4 trace lines, got %d", len(recs))
	}

	// Verify #1: attached, untruncated, artifact bound.
	if recs[0]["slice_audit"] != llm.SliceAuditAttached ||
		recs[0]["slice_count"].(float64) != 1 ||
		recs[0]["any_truncated"].(bool) != false ||
		!llm.ValidSHA256Hex(recs[0]["slice_manifest_sha256"].(string)) ||
		!llm.ValidSHA256Hex(recs[0]["artifact_sha256"].(string)) {
		t.Fatalf("trace #1 mismatch: %v", recs[0])
	}
	// Verify #2: attached, truncated=true, artifact bound.
	if recs[1]["slice_audit"] != llm.SliceAuditAttached ||
		recs[1]["slice_count"].(float64) != 1 ||
		recs[1]["any_truncated"].(bool) != true ||
		!llm.ValidSHA256Hex(recs[1]["slice_manifest_sha256"].(string)) ||
		!llm.ValidSHA256Hex(recs[1]["artifact_sha256"].(string)) {
		t.Fatalf("trace #2 mismatch: %v", recs[1])
	}
	// Verify #3: not_applicable, artifact bound.
	if recs[2]["slice_audit"] != llm.SliceAuditNotApplicable ||
		recs[2]["slice_manifest_sha256"] != "" ||
		recs[2]["slice_count"].(float64) != 0 ||
		recs[2]["any_truncated"].(bool) != false ||
		!llm.ValidSHA256Hex(recs[2]["artifact_sha256"].(string)) {
		t.Fatalf("trace #3 mismatch: %v", recs[2])
	}
	// Verify #4: attached, reverted -> empty artifact_sha256.
	if recs[3]["slice_audit"] != llm.SliceAuditAttached ||
		recs[3]["slice_count"].(float64) != 1 ||
		recs[3]["artifact_sha256"] != "" {
		t.Fatalf("trace #4 mismatch: %v", recs[3])
	}
}

func TestSliceAuditFromResultsCallersAndEmpty(t *testing.T) {
	dir := t.TempDir()
	src := "package demo\n\nfunc Helper() int { return 1 }\n\nfunc Call1() int { return Helper() }\n\nfunc Call2() int { return Helper() }\n"
	if err := os.WriteFile(filepath.Join(dir, "demo.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	k := New(config.Default(), nil, nil)
	symRes, err := k.Slice(context.Background(), tier.L2, SliceRequest{Worktree: dir, Mode: SliceModeSymbol, Symbol: "Helper"})
	if err != nil {
		t.Fatalf("symbol slice failed: %v", err)
	}
	callersRes, err := k.Slice(context.Background(), tier.L2, SliceRequest{Worktree: dir, Mode: SliceModeCallers, Symbol: "Helper", MaxResults: 1})
	if err != nil {
		t.Fatalf("callers slice failed: %v", err)
	}
	if !callersRes.Truncated || len(callersRes.Callers) != 1 {
		t.Fatalf("expected truncated callers result, got %+v", callersRes)
	}
	ta := SliceAuditFromResults(symRes, callersRes)
	if ta.SliceAudit != llm.SliceAuditAttached || ta.SliceCount != 2 || !ta.AnyTruncated || !llm.ValidSHA256Hex(ta.SliceManifestSHA256) {
		t.Fatalf("unexpected aggregated SliceAudit: %+v", ta)
	}
	// Empty callers result produces not_applicable.
	emptyCallers, err := k.Slice(context.Background(), tier.L2, SliceRequest{Worktree: dir, Mode: SliceModeCallers, Symbol: "NoSuchFunc"})
	if err != nil {
		t.Fatalf("empty callers slice failed: %v", err)
	}
	emptyAudit := SliceAuditFromResults(emptyCallers)
	if emptyAudit.SliceAudit != llm.SliceAuditNotApplicable || emptyAudit.SliceCount != 0 || emptyAudit.SliceManifestSHA256 != "" {
		t.Fatalf("expected not_applicable for empty callers, got %+v", emptyAudit)
	}
}
