package llm

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

// summarizeTestRun reads an output on its own, leaving the visibility verdict,
// which needs the command, out of the comparison.
func summarizeTestRun(category, output string, isError bool) TestRunSummary {
	run := summarizeTestCommand("", output, isError)
	run.Category, run.OutputHidden = category, false
	return run
}

func TestClassifyTestCommand(t *testing.T) {
	for command, want := range map[string]string{
		"cd pkg && go test -race ./... 2>&1 | tail -20": "go_test",
		"go vet ./... && go test ./...":                 "go_test+go_vet",
		"cargo test --offline":                          "cargo_test",
		"cargo +stable check --workspace":               "cargo_build",
		"python3 -m pytest -q tests":                    "pytest",
		"python3 -m unittest -v":                        "python_unittest",
		"node --test scripts/app.test.mjs":              "node_test",
		"npm run test -- --ci":                          "js_test",
		"make check":                                    "make_check",
		"make -s -C web -j 4 V=1 test":                  "make_check",
		"npm --silent --prefix web run -s test":         "js_test",
		"make -C test install":                          "",
		`python3 -m "unittest" '-b' tests.test_a`:       "python_unittest",
		"ls -la && cat go.mod":                          "",
	} {
		if got := classifyTestCommand(command); got != want {
			t.Errorf("classifyTestCommand(%q) = %q, want %q", command, got, want)
		}
	}
}

func TestSummarizeTestRunParsesCommonRunners(t *testing.T) {
	cases := []struct {
		name, category, output string
		isError                bool
		want                   TestRunSummary
	}{
		{"go verbose", "go_test", "=== RUN   TestA\n--- PASS: TestA (0.00s)\n--- FAIL: TestB (0.01s)\n    --- SKIP: TestB/sub (0.00s)\nFAIL\tdemo/calc\t0.02s\n", true,
			TestRunSummary{Category: "go_test", Status: "failed", ExitCode: 1, Passed: 1, Failed: 1, Skipped: 1, CountUnit: "tests", TopLevelPassed: 1}},
		{"go packages piped", "go_test", "ok  \tdemo/calc\t0.01s\nok  \tdemo/api\t0.02s\n?   \tdemo/cmd\t[no test files]\n", false,
			TestRunSummary{Category: "go_test", Status: "passed", Passed: 2, CountUnit: "packages"}},
		{"cargo", "cargo_test", "Exit code 101\nrunning 4 tests\ntest result: FAILED. 3 passed; 1 failed; 0 ignored; 0 measured\n\ntest result: ok. 2 passed; 0 failed; 1 ignored; 0 measured\n", true,
			TestRunSummary{Category: "cargo_test", Status: "failed", ExitCode: 101, Passed: 5, Failed: 1, Skipped: 1, CountUnit: "tests"}},
		{"pytest", "pytest", "collected 5 items\n\n========= 4 passed, 1 skipped in 0.12s =========\n", false,
			TestRunSummary{Category: "pytest", Status: "passed", Passed: 4, Skipped: 1, CountUnit: "tests"}},
		{"node tap", "node_test", "# tests 13\n# pass 12\n# fail 0\n# skipped 1\n", false,
			TestRunSummary{Category: "node_test", Status: "passed", Passed: 12, Skipped: 1, CountUnit: "tests"}},
		{"node plain", "node_test", "tests 12\npass 12\nfail 0\nskipped 0", false,
			TestRunSummary{Category: "node_test", Status: "passed", Passed: 12, CountUnit: "tests"}},
		{"jest", "js_test", "Tests:       1 failed, 2 skipped, 12 passed, 15 total\n", true,
			TestRunSummary{Category: "js_test", Status: "failed", ExitCode: 1, Passed: 12, Failed: 1, Skipped: 2, CountUnit: "tests"}},
		{"unittest", "python_unittest", "Ran 6 tests in 0.010s\n\nFAILED (failures=1, errors=1, skipped=1)\n", true,
			TestRunSummary{Category: "python_unittest", Status: "failed", ExitCode: 1, Passed: 3, Failed: 2, Skipped: 1, CountUnit: "tests"}},
		{"vet clean", "go_vet", "", false, TestRunSummary{Category: "go_vet", Status: "passed"}},
		{"exit code only", "cargo_build", "Exit code 2\nerror[E0425]: cannot find value", true,
			TestRunSummary{Category: "cargo_build", Status: "failed", ExitCode: 2}},
	}
	for _, tc := range cases {
		if got := summarizeTestRun(tc.category, tc.output, tc.isError); got != tc.want {
			t.Errorf("%s: got %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

func TestParseAgentStreamRecordsContentFreeTestRuns(t *testing.T) {
	line := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	toolUse := func(id, name string, input map[string]any) string {
		return line(map[string]any{"type": "assistant", "message": map[string]any{"model": "m", "content": []any{
			map[string]any{"type": "tool_use", "id": id, "name": name, "input": input}}}})
	}
	toolResult := func(id, text string, isError bool) string {
		return line(map[string]any{"type": "user", "message": map[string]any{"content": []any{
			map[string]any{"type": "tool_result", "tool_use_id": id, "content": text, "is_error": isError}}}})
	}
	long := strings.Repeat("noise line\n", 400)
	raw := strings.Join([]string{
		toolUse("t1", "Bash", map[string]any{"command": "cd /work/secret-dir && go test ./... 2>&1 | tail"}),
		toolResult("t1", "ok  \tdemo/calc\t0.01s\n", false),
		toolUse("t2", "Read", map[string]any{"file_path": "/work/go.mod"}),
		toolResult("t2", "module demo", false),
		toolUse("t3", "Bash", map[string]any{"command": "cargo test --offline"}),
		// Counts sit past the head/tail window of the compacted tool note.
		toolResult("t3", "Exit code 101\n"+long+"test result: FAILED. 3 passed; 1 failed; 0 ignored; 0 measured\n"+long, true),
	}, "\n")
	stream := parseAgentStream([]byte(raw))
	if len(stream.TestRuns) != 2 {
		t.Fatalf("expected 2 test runs, got %+v", stream.TestRuns)
	}
	want := TestRunSummary{Category: "cargo_test", Status: "failed", ExitCode: 101, Passed: 3, Failed: 1, CountUnit: "tests", OutputHidden: true}
	if stream.TestRuns[1] != want || stream.TestRuns[0].Category != "go_test" || stream.TestRuns[0].Status != "passed" {
		t.Fatalf("unexpected test runs %+v", stream.TestRuns)
	}
	encoded, _ := json.Marshal(stream.TestRuns)
	if strings.Contains(string(encoded), "secret-dir") || strings.Contains(string(encoded), "/work") {
		t.Fatalf("test run receipt leaked command text: %s", encoded)
	}
}

func TestAgentSessionTimeoutReplacesPoolLimit(t *testing.T) {
	gateway, _ := fakeGateway(t)
	t.Setenv("ASSET_KERNEL_INNER_API_KEY", "fixture")
	t.Setenv(TraceFileEnv, t.TempDir()+"/trace")
	pool := agentPool(t, gateway.URL)
	pool.AgentTimeoutSeconds = 1
	pool.AgentTimeoutMode = config.AgentTimeoutModeWall
	router := NewRouter(config.InnerLLMConfig{DefaultPool: "worker", Pools: map[string]config.LLMPoolConfig{"worker": pool}})
	script := "set -- route-a\n" + callRelay + "sleep 2\n" +
		`echo '{"type":"result","subtype":"success","result":"{\"status\":\"OK\"}","num_turns":1,"modelUsage":{"route-a":{}}}'` + "\n"

	// The pool limit alone (1 s) terminates the 2 s session.
	if _, err := router.Complete(context.Background(), CompletionRequest{UserPrompt: "slow", Agent: scriptLauncher(t, script, nil)}); err != context.DeadlineExceeded {
		t.Fatalf("expected the 1 s pool limit to apply, got %v", err)
	}
	// A longer session limit replaces it.
	spec := scriptLauncher(t, script, nil)
	spec.SessionTimeoutSeconds = 20
	started := time.Now()
	resp, err := router.Complete(context.Background(), CompletionRequest{UserPrompt: "slow", Agent: spec})
	if err != nil || !strings.Contains(resp.Content, "OK") || time.Since(started) < 2*time.Second {
		t.Fatalf("expected session limit to replace pool limit, got %v %q", err, resp.Content)
	}
	// TimeoutSeconds still caps the session limit.
	capped := scriptLauncher(t, script, nil)
	capped.SessionTimeoutSeconds, capped.TimeoutSeconds = 20, 1
	if _, err := router.Complete(context.Background(), CompletionRequest{UserPrompt: "slow", Agent: capped}); err != context.DeadlineExceeded {
		t.Fatalf("expected TimeoutSeconds to cap the session limit, got %v", err)
	}
}

func TestW2ADBUnverifiedDetection(t *testing.T) {
	cases := []struct {
		out  string
		want bool
	}{
		{"=== RUN   TestUpload\n--- SKIP: TestUpload (0.00s)\n    upload_test.go:20: DATABASE_URL not set, skipping\nok  \tpkg\t0.1s\n", true},
		{"test_store.py::test_lock SKIPPED (no database configured)\n1 passed, 1 skipped in 0.2s\n", true},
		{"postgres unavailable; returning early from integration path\nok pkg 0.1s\n", true},
		{"skipping integration: mysql DSN missing\n", true},
		{"--- PASS: TestParse (0.00s)\nok  \tpkg\t0.1s\n", false},
		{"--- PASS: TestDBMigrationOrder (0.01s)\nPASS\nok  \tpkg\t0.2s\n", false},
	}
	for i, tc := range cases {
		if got := summarizeTestRun("go_test", tc.out, false).DBUnverified; got != tc.want {
			t.Errorf("case %d: db_unverified=%v want %v", i, got, tc.want)
		}
	}
}
