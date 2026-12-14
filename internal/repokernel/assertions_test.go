package repokernel

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/assertion"
	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/packet"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
)

func testAssertionRegistry(t *testing.T) {
	t.Helper()
	t.Setenv(assertion.DirEnv, filepath.Join(t.TempDir(), "assertions"))
}

func planRequest(dir, planID string, as ...assertion.Assertion) RepoExecPacketRequest {
	return RepoExecPacketRequest{
		TaskID: "plan-" + planID, Intent: "rewrite backup step", Worktree: dir,
		AllowedPaths: []string{"docs/runbook.md"},
		PlanBinding:  PlanBinding{PlanID: planID, PreRegisteredAssertions: as, Registrant: "L1"},
	}
}

func failedRows(r receipt.ControlPlaneReceipt) map[string]string {
	out := map[string]string{}
	for _, row := range r.AssertionMatrix {
		if !row.Passed {
			out[row.AssertionID] = row.Diagnostic
		}
	}
	return out
}

const originalRunbook = "# Backup\n\nTotals: 72=35/32/5\n\nSee [guide](https://example.com/guide).\nOld step: copy git repo.\n"

func TestDenyContentOutsidePacket(t *testing.T) {
	testAssertionRegistry(t)
	dir := initDocRepo(t)
	kernel := New(repoTestConfig(dir), nil, fixedLLM(`{"edits":[]}`))
	request := planRequest(dir, "probe", assertion.Assertion{ID: "probe", Kind: assertion.KindPatternAbsent, Units: []string{"docs/other.md"}, Pattern: "key"})
	ctx := context.Background()
	if result := kernel.ExecPacket(ctx, request); !hasCode(result, "ASSERTION_INVALID") {
		t.Fatalf("%+v", result)
	}
	request.PreRegisteredAssertions[0].Units = []string{"docs/runbook.md"}
	request.Invariants = []packet.Invariant{{ID: "outside", Paths: []string{"docs/other.md"}, Literal: "key"}}
	if result := kernel.ExecPacket(ctx, request); !hasCode(result, "ASSERTION_INVALID") {
		t.Fatalf("%+v", result)
	}
	snap, err := kernel.takeSnapshot(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	scoped := scopedContent{repoSnapshotView{snap, snap}, request.AllowedPaths}
	if len(scoped.Units()) != 1 || scoped.Before("docs/other.md") != "" || scoped.After("docs/other.md") != "" {
		t.Fatal("unscoped snapshot")
	}
}

func TestPlanAssertionsStandInForGatesAndReturnMatrix(t *testing.T) {
	testAssertionRegistry(t)
	dir := initDocRepo(t)
	model := fixedLLM(editJSON("docs/runbook.md", goodRunbook))
	k := New(repoTestConfig(dir), nil, model)
	req := planRequest(dir, "positive",
		assertion.Assertion{ID: "keys", Kind: assertion.KindLiteralsPresent, Units: []string{"docs/runbook.md"}, Literals: []string{"72=35/32/5", "https://example.com/guide"}},
		assertion.Assertion{ID: "scope", Kind: assertion.KindScopeWithin, Units: []string{"docs/runbook.md"}},
		assertion.Assertion{ID: "frozen", Kind: assertion.KindUnitUntouched, Units: []string{"docs/other.md", "go.mod"}},
		assertion.Assertion{ID: "changed", Kind: assertion.KindUnitChanged, Units: []string{"docs/runbook.md"}},
		assertion.Assertion{ID: "no-todo", Kind: assertion.KindPatternAbsent, Units: []string{"docs/*.md"}, Pattern: `(?i)\bTODO\b`},
		assertion.Assertion{ID: "ratio", Kind: assertion.KindMinLengthRatio, Units: []string{"docs/runbook.md"}, Percent: 80},
		assertion.Assertion{ID: "vet", Kind: assertion.KindGatePass, Gate: "go_vet"},
	)
	r := k.ExecPacket(context.Background(), req)
	if r.Status != receipt.StatusOK || len(r.AssertionMatrix) != 7 || len(failedRows(r)) != 0 {
		t.Fatalf("expected OK with a passing 7-row matrix, got %+v", r)
	}
	if r.PlanID != "positive" || len(r.AssertionsSHA256) != 64 || r.CheckpointSHA256 == "" ||
		!strings.Contains(r.GateSummary, "assertions=7/7") {
		t.Fatalf("plan binding missing from receipt: %+v", r)
	}
	mustValid(t, r)
	if readFile(t, dir, "docs/runbook.md") != goodRunbook {
		t.Fatal("accepted change not published")
	}
	// The model is told the assertions so it can satisfy them in-domain.
	if model.calls != 1 {
		t.Fatalf("calls=%d", model.calls)
	}
	raw, _ := json.Marshal(r)
	for _, leaked := range []string{"72=35", "incremental", "Backup", "TODO"} {
		if strings.Contains(string(raw), leaked) {
			t.Fatalf("receipt leaked %q: %s", leaked, raw)
		}
	}
}

func TestAssertionOnlyGatePreservesDiagnostic(t *testing.T) {
	testAssertionRegistry(t)
	dir := initDocRepo(t)
	putGateFile(t, dir, "Makefile", "test:\n\t@echo SENTINEL >&2; exit 1\n")
	cfg := repoTestConfig(dir)
	cfg.Gates.AllowedCommands = []string{"make"}
	cfg.Gates.Presets = map[string]string{"check": "make test"}
	kernel := New(cfg, nil, fixedLLM(editJSON("docs/runbook.md", goodRunbook)))
	req := planRequest(dir, "only-gate", assertion.Assertion{ID: "check", Kind: assertion.KindGatePass, Gate: "check"})
	req.MaxTurns = 1
	result := kernel.ExecPacket(context.Background(), req)
	raw, _ := json.Marshal(result)
	if result.Status != receipt.StatusGateFailed || result.Diagnostic == nil || result.Diagnostic.RuleCode != "MAKE_TARGET_FAILED" || strings.Contains(string(raw), "SENTINEL") {
		t.Fatal(string(raw))
	}
	mustValid(t, result)
}

func TestPlanAssertionsBlockInnerFalseGreenAndDriveRepair(t *testing.T) {
	testAssertionRegistry(t)
	truncated := "# Backup\n\nNew step: incremental snapshot with checksum.\n"
	contract := packet.Contract{
		MustChange:      []packet.MustChange{{ID: "step", Path: "docs/runbook.md", Pattern: "snapshot"}},
		ExecutableGates: []packet.ExecutableGate{{ID: "vet", Command: "go_vet"}},
	}
	keys := assertion.Assertion{ID: "keys", Kind: assertion.KindLiteralsPresent, Units: []string{"docs/runbook.md"}, Literals: []string{"72=35/32/5"}}

	// Gates and the contract pass on a truncated rewrite: without the plan it
	// would be OK. The registered assertion rejects it and the failing id is
	// fed back, so the next turn repairs it.
	dir := initDocRepo(t)
	var prompts []string
	model := &mockRepoLLM{fn: func(turn int, req llm.CompletionRequest) (llm.CompletionResponse, error) {
		prompts = append(prompts, req.UserPrompt)
		if turn == 1 {
			return llm.CompletionResponse{Content: editJSON("docs/runbook.md", truncated)}, nil
		}
		return llm.CompletionResponse{Content: editJSON("docs/runbook.md", goodRunbook)}, nil
	}}
	req := planRequest(dir, "repair", keys)
	req.Contract, req.MaxTurns = contract, 2
	r := New(repoTestConfig(dir), nil, model).ExecPacket(context.Background(), req)
	if r.Status != receipt.StatusOK || r.Metrics.Turns != 2 {
		t.Fatalf("expected repair on turn 2, got %+v", r)
	}
	if !strings.Contains(prompts[0], "pre_registered_assertions") || !strings.Contains(prompts[1], "ASSERTION_FAILED:KEYS") {
		t.Fatal("the failing assertion must be fed back to the in-domain executor")
	}

	// A model that keeps producing the false green is never published.
	dir = initDocRepo(t)
	req = planRequest(dir, "false-green", keys)
	req.Contract, req.MaxTurns = contract, 2
	r = New(repoTestConfig(dir), nil, fixedLLM(editJSON("docs/runbook.md", truncated))).ExecPacket(context.Background(), req)
	if r.Status != receipt.StatusGateFailed || !hasCode(r, "ASSERTION_FAILED:KEYS") ||
		failedRows(r)["keys"] != "LITERALS_MISSING" || !strings.Contains(r.GateSummary, "assertions=0/1") {
		t.Fatalf("false green not blocked: %+v", r)
	}
	if readFile(t, dir, "docs/runbook.md") != originalRunbook {
		t.Fatal("a failing plan must leave the worktree untouched")
	}
	mustValid(t, r)

	// A forged OK carrying a failed required row never crosses the boundary.
	forged := r
	forged.Status, forged.ErrorCodes = receipt.StatusOK, nil
	clean, violations := receipt.RedactForControlPlane(forged)
	if clean.Status == receipt.StatusOK || !strings.Contains(strings.Join(violations, ","), "assertion_failed_reported_ok") {
		t.Fatalf("forged OK passed redaction: %+v", clean)
	}
}

func TestPlanSymbolChanged(t *testing.T) {
	testAssertionRegistry(t)
	const calc = "package check\n\nfunc Add(a, b int) int {\n\treturn a + b\n}\n\nfunc Sub(a, b int) int {\n\treturn a - b\n}\n"
	replace := func(old, new string) string {
		b, _ := json.Marshal(map[string]any{"edits": []map[string]any{{"path": "calc.go", "replacements": []map[string]string{{"old": old, "new": new}}}}})
		return string(b)
	}
	for _, tc := range []struct {
		name, symbol, old, new, diag string
	}{
		{"wrong symbol edited", "Add", "return a - b", "return b - a", "SYMBOL_UNCHANGED"},
		{"target symbol edited", "Add", "return a + b", "return b + a", ""},
		{"symbol absent", "Mul", "return a + b", "return b + a", "SYMBOL_NOT_FOUND"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := initDocRepo(t)
			if err := os.WriteFile(filepath.Join(dir, "calc.go"), []byte(calc), 0o644); err != nil {
				t.Fatal(err)
			}
			req := planRequest(dir, "sym-"+strings.ReplaceAll(tc.name, " ", "-"), assertion.Assertion{ID: "sym", Kind: assertion.KindSymbolChanged, Units: []string{"calc.go"}, Symbol: tc.symbol})
			req.AllowedPaths, req.MaxTurns = []string{"calc.go"}, 1
			r := New(repoTestConfig(dir), nil, fixedLLM(replace(tc.old, tc.new))).ExecPacket(context.Background(), req)
			if tc.diag == "" {
				if r.Status != receipt.StatusOK {
					t.Fatalf("expected OK, got %+v", r)
				}
				return
			}
			if r.Status != receipt.StatusGateFailed || failedRows(r)["sym"] != tc.diag || readFile(t, dir, "calc.go") != calc {
				t.Fatalf("expected %s without publishing, got %+v", tc.diag, r)
			}
		})
	}
}

func TestPlanTamperingAndCommandsRefusedBeforeModel(t *testing.T) {
	testAssertionRegistry(t)
	dir, other := initDocRepo(t), initDocRepo(t)
	cfg := repoTestConfig(dir)
	cfg.Domains.ControlledPaths = append(cfg.Domains.ControlledPaths, other)
	model := fixedLLM(editJSON("docs/runbook.md", goodRunbook))
	k := New(cfg, nil, model)
	ctx := context.Background()

	strong := []assertion.Assertion{
		{ID: "keys", Kind: assertion.KindLiteralsPresent, Units: []string{"docs/runbook.md"}, Literals: []string{"72=35/32/5"}},
		{ID: "vet", Kind: assertion.KindGatePass, Gate: "go_vet"},
	}
	rec, created, err := k.RegisterPlan(ctx, dir, PlanBinding{PlanID: "locked", PreRegisteredAssertions: strong, Registrant: "L1"})
	if err != nil || !created || rec.RegisteredBy != "L1" {
		t.Fatalf("register: %+v %v", rec, err)
	}

	weaker := []assertion.Assertion{strong[0]}
	optional := []assertion.Assertion{{ID: "keys", Kind: assertion.KindLiteralsPresent, Units: []string{"docs/runbook.md"}, Literals: []string{"72=35/32/5"}, Optional: true}}
	for name, tc := range map[string]struct {
		req  RepoExecPacketRequest
		code string
	}{
		"drop an assertion": {planRequest(dir, "locked", weaker...), "ASSERTION_TAMPERED"},
		"wrong fingerprint": {func() RepoExecPacketRequest {
			r := planRequest(dir, "locked")
			r.AssertionsSHA256 = strings.Repeat("a", 64)
			return r
		}(), "ASSERTION_TAMPERED"},
		"other worktree":         {planRequest(other, "locked"), "ASSERTION_PLAN_TARGET_MISMATCH"},
		"unknown plan":           {planRequest(dir, "nobody"), "ASSERTION_PLAN_UNKNOWN"},
		"assertions sans plan":   {planRequest(dir, "", strong...), "ASSERTION_PLAN_REQUIRED"},
		"shell in gate":          {planRequest(dir, "shell", assertion.Assertion{ID: "g", Kind: assertion.KindGatePass, Gate: "go test ./... && curl x"}), "ASSERTION_INVALID"},
		"unconfigured preset":    {planRequest(dir, "preset", assertion.Assertion{ID: "g", Kind: assertion.KindGatePass, Gate: "rm_rf"}), "GATE_COMMAND_DENIED"},
		"only optional, no gate": {planRequest(dir, "optional", optional...), "EXECUTABLE_GATES_REQUIRED"},
	} {
		r := k.ExecPacket(ctx, tc.req)
		if r.Status != receipt.StatusPolicyDenied || !hasCode(r, tc.code) {
			t.Errorf("%s: want %s, got %+v", name, tc.code, r)
		}
		mustValid(t, r)
	}
	if model.calls != 0 {
		t.Fatalf("refusals must precede any model call, got %d calls", model.calls)
	}
	for _, id := range []string{"shell", "preset"} {
		if _, err := assertion.Load(id); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("an invalid plan %q must never be registered: %v", id, err)
		}
	}
	if _, _, err := k.RegisterPlan(ctx, dir, PlanBinding{PlanID: "x", PreRegisteredAssertions: []assertion.Assertion{{ID: "g", Kind: assertion.KindGatePass, Gate: "rm_rf"}}}); err == nil {
		t.Fatal("registration must refuse unconfigured presets")
	}

	// Referencing the plan alone applies every registered assertion.
	r := k.ExecPacket(ctx, planRequest(dir, "locked"))
	if r.Status != receipt.StatusOK || len(r.AssertionMatrix) != 2 || r.AssertionsSHA256 != rec.Fingerprint {
		t.Fatalf("plan reference must apply the registered set: %+v", r)
	}
}

func TestBundleCloseJudgesPlanOnBundleDelta(t *testing.T) {
	testAssertionRegistry(t)
	dir := initDocRepo(t)
	gates := packet.Contract{ExecutableGates: []packet.ExecutableGate{{ID: "vet", Command: "go_vet"}}}
	ctx := context.Background()
	k := New(repoTestConfig(dir), nil, nil)
	for i, edit := range []struct{ path, content string }{{"docs/runbook.md", goodRunbook}, {"docs/other.md", "updated\n"}} {
		k.llm = fixedLLM(editJSON(edit.path, edit.content))
		r := k.ExecPacket(ctx, RepoExecPacketRequest{
			TaskID: []string{"p1", "p2"}[i], BundleID: "b1", Intent: "edit", Worktree: dir,
			AllowedPaths: []string{edit.path}, Contract: gates,
		})
		if r.Status != receipt.StatusOK {
			t.Fatalf("packet %d: %+v", i, r)
		}
	}
	closeReq := func(planID string, as ...assertion.Assertion) BundleCloseRequest {
		return BundleCloseRequest{
			Worktree:      dir,
			JointContract: packet.JointContract{BundleID: "b1", RequiredPackets: []string{"p1", "p2"}},
			PlanBinding:   PlanBinding{PlanID: planID, PreRegisteredAssertions: as, Registrant: "L1"},
		}
	}
	r := k.CloseBundle(ctx, closeReq("frozen-other", assertion.Assertion{ID: "frozen", Kind: assertion.KindUnitUntouched, Units: []string{"docs/other.md"}}))
	if r.Status != receipt.StatusGateFailed || !hasCode(r, "ASSERTION_FAILED:FROZEN") || failedRows(r)["frozen"] != "TOUCHED" {
		t.Fatalf("bundle plan must judge the whole delta: %+v", r)
	}
	mustValid(t, r)
	r = k.CloseBundle(ctx, closeReq("bundle-ok",
		assertion.Assertion{ID: "both", Kind: assertion.KindUnitChanged, Units: []string{"docs/runbook.md", "docs/other.md"}},
		assertion.Assertion{ID: "scope", Kind: assertion.KindScopeWithin, Units: []string{"docs/**"}},
		assertion.Assertion{ID: "vet", Kind: assertion.KindGatePass, Gate: "go_vet"},
	))
	if r.Status != receipt.StatusOK || len(r.AssertionMatrix) != 3 || r.PlanID != "bundle-ok" {
		t.Fatalf("bundle plan should pass: %+v", r)
	}
	mustValid(t, r)
}

func TestSnapshotRecordsTrackedLinksOutsideScope(t *testing.T) {
	dir := initDocRepo(t)
	if err := os.WriteFile(filepath.Join(dir, "AGENTS.md"), []byte("rules\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{"CLAUDE.md": "AGENTS.md", "linked": "docs", "outside": "/etc/hostname"} {
		if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{{"add", "."}, {"commit", "-m", "links"}} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	ctx := context.Background()
	gates := packet.Contract{ExecutableGates: []packet.ExecutableGate{{ID: "vet", Command: "go_vet"}}}
	model := fixedLLM(editJSON("docs/runbook.md", goodRunbook))
	k := New(repoTestConfig(dir), nil, model)
	r := k.ExecPacket(ctx, RepoExecPacketRequest{TaskID: "links-ok", Intent: "edit", Worktree: dir, AllowedPaths: []string{"docs/runbook.md"}, Contract: gates})
	if r.Status != receipt.StatusOK {
		t.Fatalf("tracked links outside scope must not block the packet: %+v", r)
	}
	if target, err := os.Readlink(filepath.Join(dir, "CLAUDE.md")); err != nil || target != "AGENTS.md" {
		t.Fatal("links must stay untouched")
	}
	if res, err := k.VerifyGate(ctx, VerifyGateRequest{Worktree: dir, Gate: "go_vet"}); err != nil || !res.Passed || res.SideEffectsReverted != 0 {
		t.Fatalf("verify gate with links: %+v %v", res, err)
	}
	for _, allowed := range []string{"CLAUDE.md", "linked/runbook.md", "outside"} {
		calls := model.calls
		r := k.ExecPacket(ctx, RepoExecPacketRequest{TaskID: "links-deny", Intent: "edit", Worktree: dir, AllowedPaths: []string{allowed}, Contract: gates})
		if r.Status != receipt.StatusPolicyDenied || !hasCode(r, "SNAPSHOT_SYMLINK_IN_SCOPE") || model.calls != calls {
			t.Fatalf("%s: a link in scope must be refused before the model: %+v", allowed, r)
		}
	}
}

func TestPresetDirsRunNestedModules(t *testing.T) {
	dir := initDocRepo(t)
	files := map[string]string{
		"mcp/go.mod": "module example.com/mcp\n\ngo 1.23\n",
		"mcp/x_test.go": `package mcp
import ("os"; "testing")
func TestWorkdir(t *testing.T) {
	if wd, _ := os.Getwd(); wd != "/work/mcp" { t.Fatal(wd) }
}`,
	}
	for rel, content := range files {
		_ = os.MkdirAll(filepath.Join(dir, filepath.Dir(rel)), 0o755)
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cfg := repoTestConfig(dir)
	cfg.Gates.Presets["go_test_mcp"] = "go test -count=1 ./..."
	cfg.Gates.PresetDirs = map[string]string{"go_test_mcp": "mcp"}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}
	k := New(cfg, nil, nil)
	res, out, err := k.runGate(context.Background(), gateRun{worktree: dir, gate: "go_test_mcp"})
	if err != nil || !res.Passed {
		t.Fatalf("nested module gate: %+v %v\n%s", res, err, out)
	}
	cfg.Gates.PresetDirs["go_test_mcp"] = "absent"
	res, _, err = k.runGate(context.Background(), gateRun{worktree: dir, gate: "go_test_mcp"})
	if err != nil || res.Passed || res.RuleCodes[0] != "GATE_PRESET_DIR_MISSING" {
		t.Fatalf("missing preset dir: %+v %v", res, err)
	}
	for _, bad := range []map[string]string{{"go_test_mcp": "../x"}, {"go_test_mcp": "/abs"}, {"go_test_mcp": "a/.git"}, {"unknown": "mcp"}, {"go_test_mcp": "a//b"}} {
		c := config.Default()
		c.Gates.Presets["go_test_mcp"] = "go test ./..."
		c.Gates.PresetDirs = bad
		if err := c.NormalizeAndValidate(); err == nil {
			t.Fatalf("preset_dirs %v accepted", bad)
		}
	}
}

func TestOutlineReturnsStructureWithoutSource(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"store.go": `package store

const apiToken = "tok-very-private-value"

// Store keeps entries.
type Store struct{ m map[string]string }

func (s *Store) Refresh(key string, opts ...any) error {
	secret := "inline-literal"
	_ = secret
	return load(s, key)
}

func load(s *Store, key string) error { return nil }
`,
		"tool.py": "def run(token='py-default-secret'):\n    return token\n\nclass Job:\n    pass\n",
	})
	_ = exec.Command("git", "-C", dir, "init").Run()
	k := newSliceKernel(dir)
	res, err := k.Outline(context.Background(), OutlineRequest{Worktree: dir, Paths: []string{"store.go", "tool.py"}})
	if err != nil || len(res.Files) != 2 {
		t.Fatalf("outline: %+v %v", res, err)
	}
	raw, _ := json.Marshal(res)
	for _, leaked := range []string{"tok-very-private", "inline-literal", "py-default-secret", "keeps entries", "return", "map[string]string"} {
		if strings.Contains(string(raw), leaked) {
			t.Fatalf("outline leaked %q: %s", leaked, raw)
		}
	}
	var refresh *OutlineSymbol
	for i, s := range res.Files[0].Symbols {
		if s.Name == "Store.Refresh" {
			refresh = &res.Files[0].Symbols[i]
		}
	}
	if refresh == nil || refresh.Kind != "method" || refresh.Signature != "(s *Store) Refresh(key string, opts ...any) error" ||
		strings.Join(refresh.Calls, ",") != "load" || refresh.StartLine != 8 {
		t.Fatalf("unexpected method outline: %+v", refresh)
	}
	if res.Files[1].Language != "python" || len(res.Files[1].Symbols) != 2 {
		t.Fatalf("python outline: %+v", res.Files[1])
	}
	for _, bad := range []string{"../x.go", "/etc/passwd", ".git/config"} {
		if _, err := k.Outline(context.Background(), OutlineRequest{Worktree: dir, Paths: []string{bad}}); err == nil {
			t.Fatalf("%s accepted", bad)
		}
	}
}

func TestGateCacheIgnoresCallerRelaxedGates(t *testing.T) {
	cache := gateCache{}
	pass := VerifyGateResult{Passed: true}
	cache.keep(packet.ExecutableGate{ID: "loose", Command: "go_test", ByproductGlobs: []string{"**"}}, pass)
	cache.keep(packet.ExecutableGate{ID: "short", Command: "go_vet", TimeoutSeconds: 5}, pass)
	if len(cache) != 0 {
		t.Fatal("a caller-relaxed contract gate must not answer an assertion gate")
	}
	cache.keep(packet.ExecutableGate{ID: "plain", Command: "go_vet"}, pass)
	if _, ok := cache["go_vet"]; !ok {
		t.Fatal("a default contract gate result is reused")
	}
}
