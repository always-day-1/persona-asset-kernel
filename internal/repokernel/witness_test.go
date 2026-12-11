package repokernel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/packet"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
)

type attemptWitnessFile struct {
	TraceTag                     string                  `json:"trace_tag"`
	Attempt                      int                     `json:"attempt"`
	UserPromptSHA256             string                  `json:"user_prompt_sha256"`
	EffectiveSliceManifestSHA256 string                  `json:"effective_slice_manifest_sha256"`
	Inputs                       []llm.InputWitnessEntry `json:"inputs"`
}

// readWitnesses indexes attempt witness files by the SHA-256 of their bytes.
func readWitnesses(t *testing.T, dir string) map[string]attemptWitnessFile {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(dir, "attempts", "*", "*.json"))
	out := map[string]attemptWitnessFile{}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var w attemptWitnessFile
		if err := json.Unmarshal(raw, &w); err != nil {
			t.Fatal(err)
		}
		out[llm.SHA256Hex(raw)] = w
	}
	return out
}

func readBlob(t *testing.T, dir, sum string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "blobs", sum))
	if err != nil {
		t.Fatalf("missing blob %s: %v", sum, err)
	}
	if llm.SHA256Hex(b) != sum {
		t.Fatalf("blob %s content does not match its name", sum)
	}
	return b
}

// Turn 1 edits the file but fails the gate; turn 2 is prompted with the
// edited file. Both inputs must be recomputable from the witness alone.
func TestRepoMultiTurnWitnessReplaysIntermediateInputs(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	var mu sync.Mutex
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		edit := `{"edits":[{"path":"calc/calc.go","replacements":[{"old":"return a - b","new":"return a * b"}]}]}`
		if n > 1 {
			edit = `{"edits":[{"path":"calc/calc.go","replacements":[{"old":"return a * b","new":"return a + b"}]}]}`
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "msg_turn",
			"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"content": edit}}},
		})
	}))
	defer srv.Close()
	tracePath := filepath.Join(t.TempDir(), "trace.jsonl")
	witnessDir := filepath.Join(t.TempDir(), "witness")
	t.Setenv("ASSET_KERNEL_LLM_TRACE_FILE", tracePath)
	t.Setenv(llm.WitnessDirEnv, witnessDir)

	cfg := config.Default()
	cfg.Gates.Presets["go_test"] = "go test ./..."
	cfg.InnerLLM = config.InnerLLMConfig{DefaultPool: "w", Pools: map[string]config.LLMPoolConfig{
		"w": {Kind: "openai_compatible", Endpoint: srv.URL, Model: "m", MaxTokens: 512, TimeoutSeconds: 10},
	}}
	r := New(cfg, nil, llm.NewRouter(cfg.InnerLLM)).ExecPacket(context.Background(), RepoExecPacketRequest{
		TaskID: "c2-multi", Intent: "fix Add", Worktree: dir, AllowedPaths: []string{"calc/calc.go"},
		RequiredGates: []string{"go_test"}, MaxTurns: 2,
	})
	if r.Status != receipt.StatusOK || r.Metrics.Turns != 2 {
		t.Fatalf("expected OK on turn 2, got %+v", r)
	}
	if a := r.Audit; a == nil || a.Attempts != 2 || a.AttemptsOK != 2 || a.ArtifactBinding != receipt.BindingBound || a.PacketStatus != receipt.StatusOK {
		t.Fatalf("packet audit wrong: %+v", r.Audit)
	}

	recs := readRepoTraceLines(t, tracePath)
	witnesses := readWitnesses(t, witnessDir)
	if len(recs) != 2 || len(witnesses) != 2 {
		t.Fatalf("expected 2 trace lines and 2 witnesses, got %d/%d", len(recs), len(witnesses))
	}
	var fileSHAs []string
	for i, rec := range recs {
		if rec["trace_tag"] != []string{"c2-multi/turn-1", "c2-multi/turn-2"}[i] || rec["attempt_status"] != llm.AttemptStatusOK {
			t.Fatalf("trace %d wrong: %v", i, rec)
		}
		w, ok := witnesses[rec["witness_sha256"].(string)]
		if !ok || w.TraceTag != rec["trace_tag"] || w.Attempt != 1 {
			t.Fatalf("trace %d witness_sha256 does not resolve to its witness file", i)
		}
		if llm.ComputeEffectiveSliceManifestSHA256(w.Inputs) != rec["effective_slice_manifest_sha256"] || w.EffectiveSliceManifestSHA256 != rec["effective_slice_manifest_sha256"] {
			t.Fatalf("trace %d effective manifest not recomputable from witness", i)
		}
		in := w.Inputs[0]
		src := readBlob(t, witnessDir, in.WorktreeFileSHA256)
		if in.Mode != "full" || in.TruncationReason != "" || llm.SHA256Hex(src[:in.EffectiveBytes]) != in.EffectiveSliceSHA256 {
			t.Fatalf("trace %d effective slice not recomputable: %+v", i, in)
		}
		// The prompt blob carries exactly the witnessed slice.
		var prompt struct {
			Files map[string]string `json:"files"`
		}
		if err := json.Unmarshal(readBlob(t, witnessDir, w.UserPromptSHA256), &prompt); err != nil {
			t.Fatal(err)
		}
		if llm.SHA256Hex([]byte(prompt.Files["calc/calc.go"])) != in.EffectiveSliceSHA256 {
			t.Fatalf("trace %d prompt does not carry the witnessed slice", i)
		}
		fileSHAs = append(fileSHAs, in.WorktreeFileSHA256)
		if i == 1 && !strings.Contains(string(src), "return a * b") {
			t.Fatalf("turn 2 witness must hold the turn-1 edited version, got %q", src)
		}
	}
	if fileSHAs[0] == fileSHAs[1] {
		t.Fatal("turn 2 must witness a different input version than turn 1")
	}
	if recs[0]["artifact_sha256"] != recs[1]["artifact_sha256"] || !llm.ValidSHA256Hex(recs[1]["artifact_sha256"].(string)) {
		t.Fatalf("both turns must be bound to the accepted artifact: %v", recs)
	}
	arts, _ := filepath.Glob(filepath.Join(witnessDir, "records", "repo_artifact", "*.json"))
	if len(arts) != 1 {
		t.Fatalf("expected one artifact read-back record, got %v", arts)
	}
}

// Budget trimming is witnessed down to the last byte, never splits a rune,
// and omitted files are listed but excluded from the effective manifest.
func TestLoadContextBudgetTrimExactWitness(t *testing.T) {
	dir := t.TempDir()
	witnessDir := filepath.Join(t.TempDir(), "witness")
	t.Setenv(llm.WitnessDirEnv, witnessDir)
	a := strings.Repeat("aaaaaaaaa\n", 10) // 100 bytes, 10 lines
	b := strings.Repeat("中文行内容\n", 6)      // 16 bytes per line
	c := "package c\n"
	d := "package d\n"
	for rel, body := range map[string]string{"a.txt": a, "b.txt": b, "c.txt": c, "d.txt": d} {
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// 37 bytes left after a.txt: b.txt is cut back to 35 (rune boundary),
	// c.txt gets the remaining 2 bytes, d.txt is not sent at all.
	files, audit := loadAllowedFileContextWithAudit(dir, []string{"a.txt", "b.txt", "c.txt", "d.txt"}, "", 4096, 100+37)
	if files["a.txt"] != a || files["c.txt"] != "pa" || len(files) != 3 {
		t.Fatalf("unexpected file map: %v", files)
	}
	sent := files["b.txt"]
	if !utf8.ValidString(sent) || len(sent) != 32+3 || !strings.HasPrefix(b, sent) {
		t.Fatalf("budget trim must stop at a rune boundary, got %d bytes %q", len(sent), sent)
	}
	ents := audit.Witness.Entries
	if len(ents) != 4 {
		t.Fatalf("expected 4 witness entries, got %+v", ents)
	}
	eb := ents[1]
	if !eb.BudgetTrimmed || eb.TruncationReason != llm.TruncationBudgetTrimmed || eb.EffectiveBytes != len(sent) ||
		eb.EffectiveStartLine != 1 || eb.EffectiveEndLine != 3 || eb.EffectiveSliceSHA256 != llm.SHA256Hex([]byte(sent)) {
		t.Fatalf("b.txt witness wrong: %+v", eb)
	}
	// Blobs are collected here and persisted by the router before sending.
	if src := audit.Witness.Blobs[eb.WorktreeFileSHA256]; string(src[:eb.EffectiveBytes]) != sent {
		t.Fatal("effective bytes must be the exact prefix of the witnessed file version")
	}
	if ents[2].EffectiveBytes != 2 || ents[2].EffectiveEndLine != 1 || !ents[2].BudgetTrimmed {
		t.Fatalf("c.txt witness wrong: %+v", ents[2])
	}
	if ents[3].Mode != llm.InputModeOmitted || ents[3].TruncationReason != llm.TruncationBudgetExhausted || ents[3].EffectiveBytes != 0 {
		t.Fatalf("d.txt must be witnessed as omitted: %+v", ents[3])
	}
	if audit.TruncationReason != "budget_exhausted,budget_trimmed" || !audit.AnyTruncated || audit.SliceCount != 3 {
		t.Fatalf("aggregate audit wrong: %+v", audit)
	}
	if audit.EffectiveSliceManifestSHA256 != llm.ComputeEffectiveSliceManifestSHA256(ents[:3]) {
		t.Fatal("effective manifest must exclude omitted inputs")
	}
	if audit.RawSliceManifestSHA256 == audit.EffectiveSliceManifestSHA256 || audit.RawSliceManifestSHA256 == "" {
		t.Fatalf("raw manifest must describe the pre-trim set: %+v", audit)
	}
}

// Windowing plus budget trimming: effective ranges map every sent byte back
// to source lines of the witnessed version.
func TestLoadContextWindowThenBudgetRanges(t *testing.T) {
	dir := t.TempDir()
	var sb strings.Builder
	for i := 1; i <= 400; i++ {
		if i == 200 {
			sb.WriteString("func TargetSymbol() {}\n")
			continue
		}
		sb.WriteString("// filler line for window test\n")
	}
	src := sb.String()
	if err := os.WriteFile(filepath.Join(dir, "big.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	files, audit := loadAllowedFileContextWithAudit(dir, []string{"big.go"}, "TargetSymbol", 6000, 3000)
	e := audit.Witness.Entries[0]
	sent := files["big.go"]
	if e.Mode != "window" || e.TruncationReason != "window,budget_trimmed" || e.EffectiveBytes != len(sent) || len(sent) > 3000 {
		t.Fatalf("window+budget witness wrong: %+v (sent %d)", e, len(sent))
	}
	if e.RawBytes <= e.EffectiveBytes || e.RawSliceSHA256 == e.EffectiveSliceSHA256 {
		t.Fatalf("raw slice must be the pre-trim window: %+v", e)
	}
	// Every witnessed source line is present in order in the sent text, and
	// the last range ends at the last line whose bytes were sent.
	lines := strings.Split(src, "\n")
	pos := 0
	for _, rg := range e.EffectiveRanges {
		for ln := rg[0]; ln <= rg[1]; ln++ {
			want := lines[ln-1]
			if ln == e.EffectiveEndLine {
				rest := sent[pos:]
				if i := strings.Index(rest, want[:min(len(want), len(rest))]); i < 0 {
					t.Fatalf("last effective line %d not at tail of sent text", ln)
				}
				continue
			}
			i := strings.Index(sent[pos:], want+"\n")
			if i < 0 {
				t.Fatalf("line %d missing from sent text", ln)
			}
			pos += i + len(want) + 1
		}
	}
	// Head frame 1-40, keyword window from 175 (200-25), cut by the budget
	// before its natural end at 245.
	if len(e.EffectiveRanges) != 2 || e.EffectiveRanges[0] != [2]int{1, 40} || e.EffectiveRanges[1][0] != 175 ||
		e.EffectiveEndLine != e.EffectiveRanges[1][1] || e.EffectiveEndLine >= 245 {
		t.Fatalf("effective ranges wrong: %+v", e.EffectiveRanges)
	}
}

// A packet that passes its gates but cannot bind its artifact is not OK.
func TestRepoArtifactBindFailureBlocksOK(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	cfg := config.Default()
	cfg.Gates.Presets["go_test"] = "go test ./..."
	fix := &mockRepoLLM{fn: func(int, llm.CompletionRequest) (llm.CompletionResponse, error) {
		return llm.CompletionResponse{Content: `{"edits":[{"path":"calc/calc.go","replacements":[{"old":"return a - b","new":"return a + b"}]}]}`}, nil
	}}
	// Trace enabled, but the mock client writes no trace line for the packet.
	tracePath := filepath.Join(t.TempDir(), "trace.jsonl")
	if err := os.WriteFile(tracePath, []byte(`{"trace_tag":"other/turn-1","attempt_status":"ok","artifact_sha256":""}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ASSET_KERNEL_LLM_TRACE_FILE", tracePath)
	r := New(cfg, nil, fix).ExecPacket(context.Background(), RepoExecPacketRequest{
		TaskID: "bind-fail", Intent: "fix Add", Worktree: dir, AllowedPaths: []string{"calc/calc.go"}, RequiredGates: []string{"go_test"},
	})
	if r.Status != receipt.StatusError || r.ErrorCodes[0] != "TRACE_ARTIFACT_BIND_FAILED" {
		t.Fatalf("bind failure must block OK, got %+v", r)
	}
	if r.Audit.ArtifactBinding != receipt.BindingFailed || r.Audit.PacketStatus != receipt.StatusError {
		t.Fatalf("audit must report the failed binding: %+v", r.Audit)
	}
	raw, _ := json.Marshal(r)
	if err := receipt.ValidateControlPlaneJSON(raw); err != nil {
		t.Fatalf("receipt invalid: %v", err)
	}
}

// A failed bundle still reports which packets completed with bound digests,
// separately from the bundle status itself.
func TestBundleCloseReportsLayeredAuditStatus(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	reply := ""
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		c := reply
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "msg_bundle",
			"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"content": c}}},
		})
	}))
	defer srv.Close()
	t.Setenv("ASSET_KERNEL_LLM_TRACE_FILE", filepath.Join(t.TempDir(), "trace.jsonl"))
	cfg := config.Default()
	cfg.Gates.Presets["go_test"] = "go test ./..."
	cfg.InnerLLM = config.InnerLLMConfig{DefaultPool: "w", Pools: map[string]config.LLMPoolConfig{
		"w": {Kind: "openai_compatible", Endpoint: srv.URL, Model: "m", MaxTokens: 512, TimeoutSeconds: 10},
	}}
	k := New(cfg, nil, llm.NewRouter(cfg.InnerLLM))
	run := func(task, content string, contract packet.Contract) receipt.ControlPlaneReceipt {
		mu.Lock()
		reply = content
		mu.Unlock()
		return k.ExecPacket(context.Background(), RepoExecPacketRequest{
			TaskID: task, BundleID: "b-layers", Intent: "change", Worktree: dir,
			AllowedPaths: []string{"calc/calc.go"}, RequiredGates: []string{"go_test"}, MaxTurns: 1, Contract: contract,
		})
	}
	p1 := run("p1", `{"edits":[{"path":"calc/calc.go","replacements":[{"old":"return a - b","new":"return a + b"}]}]}`, packet.Contract{})
	p2 := run("p2", `{"edits":[{"path":"calc/calc.go","replacements":[{"old":"return a + b","new":"return a + b // same"}]}]}`,
		packet.Contract{MustChange: []packet.MustChange{{ID: "never", Path: "calc/calc.go", Pattern: "NEVER_PRESENT"}}})
	if p1.Status != receipt.StatusOK || p1.Audit.ArtifactBinding != receipt.BindingBound {
		t.Fatalf("p1 must be OK and bound: %+v %+v", p1, p1.Audit)
	}
	if p2.Status == receipt.StatusOK || p2.Audit.ArtifactBinding != receipt.BindingNone {
		t.Fatalf("p2 must fail without a bound artifact: %+v %+v", p2, p2.Audit)
	}
	br := k.CloseBundle(context.Background(), BundleCloseRequest{Worktree: dir, JointContract: packet.JointContract{
		BundleID: "b-layers", RequiredPackets: []string{"p1", "p2", "p3"},
		JointGates: []packet.ExecutableGate{{ID: "joint", Command: "go_test"}},
	}})
	a := br.Audit
	if br.Status != receipt.StatusGateFailed || a == nil || a.Level != receipt.AuditLevelBundle || a.BundleStatus != receipt.StatusGateFailed || a.PacketStatus != "" {
		t.Fatalf("bundle receipt must carry bundle-level status: %+v %+v", br, a)
	}
	if a.PacketsOK != 1 || a.PacketsNotOK != 1 || a.PacketsMissing != 1 || a.PacketsBound != 1 || a.ArtifactBinding != receipt.BindingBound {
		t.Fatalf("bundle must count packets by their own state: %+v", a)
	}
	raw, _ := json.Marshal(br)
	if err := receipt.ValidateControlPlaneJSON(raw); err != nil {
		t.Fatalf("bundle receipt invalid: %v", err)
	}
}
