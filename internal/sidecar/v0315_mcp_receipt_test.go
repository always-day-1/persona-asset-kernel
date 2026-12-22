package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

const v0315Forged = `{"status":"OK","summary":"updated app constant","findings":[],"db_unverified":false,"closure_ready":true,"verification_ready":true}`

type v0315Want struct{ verified, closure, db, status string }

// v0315MCPCall drives the real MCP l2_worker_run tool and checks what L1
// actually receives in both result encodings, with no top-level copy of a
// host-owned verdict. An empty status is not checked.
func v0315MCPCall(t *testing.T, client llm.Client, want v0315Want) {
	t.Helper()
	parentDir, repoDir := initReceiptRepo(t)
	publish := true
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{parentDir}
	cfg.Domains.RepoRefs = map[string]string{"repo_main": repoDir}
	cfg.Sidecar.CodePublish = &publish
	cfg.Sidecar.RepoAllowedPaths = map[string][]string{"repo_main": {"scripts/"}}
	cfg.InnerLLM.DefaultPool = "agent_pool"
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{"agent_pool": {Mode: "worktree_agent", MaxTokens: 16384}}
	repoK := repokernel.New(cfg, nil)
	srv := mcp.NewServer(cfg, nil, repoK, NewWorker(cfg, nil, repoK, client, nil))
	in := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"l2_worker_run","arguments":{"mode":"code","asset_ref":"repo_main","task_brief":"bump"}}}` + "\n")
	var out bytes.Buffer
	if err := srv.ServeStdio(context.Background(), tier.L1, in, &out); err != nil {
		t.Fatalf("serve: %v", err)
	}
	var resp struct {
		Result struct {
			IsError           bool            `json:"isError"`
			StructuredContent json.RawMessage `json:"structuredContent"`
			Content           []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &resp); err != nil || resp.Result.IsError || len(resp.Result.Content) == 0 {
		t.Fatalf("bad tool result (%v): %s", err, out.String())
	}
	for encoding, raw := range map[string]string{"structured": string(resp.Result.StructuredContent), "text": resp.Result.Content[0].Text} {
		var top, ver map[string]json.RawMessage
		if err := json.Unmarshal([]byte(raw), &top); err != nil {
			t.Fatalf("%s: %v: %s", encoding, err, raw)
		}
		if err := json.Unmarshal(top["verification"], &ver); err != nil {
			t.Fatalf("%s: verification: %v", encoding, err)
		}
		// A RawMessage keeps an absent key (empty) apart from null.
		for key, value := range map[string]string{"verification_ready": want.verified, "closure_ready": want.closure, "db_unverified": want.db} {
			if got := string(ver[key]); got != value {
				t.Errorf("%s: verification.%s=%q want %q: %s", encoding, key, got, value, ver["recent_test_runs"])
			}
			if got, present := top[key]; present {
				t.Errorf("%s: top-level %s=%s reached L1", encoding, key, got)
			}
		}
		if got := string(top["status"]); want.status != "" && got != `"`+want.status+`"` {
			t.Errorf("%s: status=%s want %s", encoding, got, want.status)
		}
	}
}

// The tri-state must reach L1 as true, false and an explicit JSON null. The
// worker claims to be ready in every case.
func TestV0315MCPReadinessTriState(t *testing.T) {
	for _, tc := range []struct {
		name, draft string
		run         llm.TestRunSummary
		ready, db   string
	}{
		{"ready", v0315Forged, v0315Visible, "true", "false"},
		{"skipped", v0315Forged, v0315Skipped, "false", "true"},
		{"unknown", v0315Forged, v0315Hidden, "null", `"unknown"`},
		{"uncounted", v0315Forged, v0315Uncounted, "false", `"unknown"`},
		{"declared_skip", strings.Replace(v0315Forged, `"db_unverified":false`, `"db_unverified":true`, 1), v0315Visible, "false", "true"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v0315MCPCall(t, &stubAgentLLM{agentPool: true, fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
				v0315WriteFiles(t, copyPathFromLaunch(t, req.Agent), nil)
				return llm.CompletionResponse{Content: tc.draft, Agent: &llm.AgentRun{Turns: 3, ModelRequests: 3}, AgentTestRuns: []llm.TestRunSummary{tc.run}}, nil
			}}, v0315Want{verified: tc.ready, closure: tc.ready, db: tc.db})
		})
	}
}

// v0315WriteFiles makes the session's edit, plus any test files, in the copy.
func v0315WriteFiles(t *testing.T, copyPath string, files map[string]string) {
	t.Helper()
	contents := map[string]string{"app.mjs": "export const a = 2;\n"}
	maps.Copy(contents, files)
	for name, content := range contents {
		path := filepath.Join(copyPath, "scripts", name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

// v0315LiveSession is the production agent client with only the sandboxed CLI
// replaced: it runs one real test command in the isolated copy and replays it
// as the CLI's event stream, which the router then parses.
type v0315LiveSession struct {
	*llm.Router
	t              *testing.T
	files          map[string]string
	command, draft string
}

func (s v0315LiveSession) Complete(ctx context.Context, req llm.CompletionRequest) (llm.CompletionResponse, error) {
	copyPath, spec := copyPathFromLaunch(s.t, req.Agent), *req.Agent
	spec.HostLoopbackRelay = true
	spec.Launch = func(ctx context.Context, _ []llm.AgentMount, _, env []string) (*exec.Cmd, error) {
		vars := map[string]string{}
		for _, entry := range env {
			key, value, _ := strings.Cut(entry, "=")
			vars[key] = value
		}
		call, err := http.NewRequestWithContext(ctx, http.MethodPost, vars["ANTHROPIC_BASE_URL"]+"/v1/messages", strings.NewReader(`{"model":"route-a"}`))
		if err != nil {
			return nil, err
		}
		call.Header.Set("X-Api-Key", vars["ANTHROPIC_API_KEY"])
		resp, err := http.DefaultClient.Do(call)
		if err != nil {
			return nil, err
		}
		resp.Body.Close()

		v0315WriteFiles(s.t, copyPath, s.files)
		cmd := exec.CommandContext(ctx, "bash", "-c", s.command)
		cmd.Dir, cmd.Env = copyPath, append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
		output, runErr := cmd.CombinedOutput()

		var stream bytes.Buffer
		events := json.NewEncoder(&stream)
		message := func(role string, block map[string]any) {
			_ = events.Encode(map[string]any{"type": role, "message": map[string]any{"role": role, "content": []any{block}}})
		}
		message("assistant", map[string]any{"type": "tool_use", "id": "t1", "name": "Write", "input": map[string]any{"file_path": "/work/scripts/app.mjs"}})
		message("user", map[string]any{"type": "tool_result", "tool_use_id": "t1", "content": "ok"})
		message("assistant", map[string]any{"type": "tool_use", "id": "t2", "name": "Bash", "input": map[string]any{"command": s.command}})
		message("user", map[string]any{"type": "tool_result", "tool_use_id": "t2", "content": string(output), "is_error": runErr != nil})
		_ = events.Encode(map[string]any{"type": "result", "subtype": "success", "result": s.draft, "num_turns": 3, "modelUsage": map[string]any{"route-a": map[string]any{}}})
		replay := exec.CommandContext(ctx, "cat", filepath.Join(s.t.TempDir(), "stream.jsonl"))
		return replay, os.WriteFile(replay.Args[1], stream.Bytes(), 0o600)
	}
	req.Agent = &spec
	return s.Router.Complete(ctx, req)
}

func mergeFiles(sets ...map[string]string) map[string]string {
	all := map[string]string{}
	for _, files := range sets {
		maps.Copy(all, files)
	}
	return all
}

// TestV0315RealCommandReachesMCPReceipt goes from a test command that really
// runs, through the agent stream parser and the worker, to the tools/call
// result: no TestRunSummary is prepared by hand.
func TestV0315RealCommandReachesMCPReceipt(t *testing.T) {
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"type":"message"}`))
	}))
	t.Cleanup(gateway.Close)
	cli := filepath.Join(t.TempDir(), "claude")
	if err := os.WriteFile(cli, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	router := llm.NewRouter(config.InnerLLMConfig{DefaultPool: "agent_pool", Pools: map[string]config.LLMPoolConfig{"agent_pool": {
		Mode: "worktree_agent", Kind: "anthropic_messages", Endpoint: gateway.URL + "/v1/messages", Model: "route-a", CLIBinary: cli,
		TimeoutSeconds: 120, AgentTimeoutSeconds: 120, AgentMaxTurns: 7, MaxTokens: 4096}}})

	goTest := func(body string) map[string]string {
		return map[string]string{"go.mod": "module demo\n\ngo 1.23\n", "a_test.go": "package demo\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {}\n\nfunc TestStore(t *testing.T) { " + body + " }\n"}
	}
	pyTest := func(decorator, body string) map[string]string {
		return map[string]string{"test_a.py": "import unittest\n\nclass T(unittest.TestCase):\n    def test_a(self):\n        pass\n\n" + decorator + "    def test_store(self):\n        " + body + "\n"}
	}
	pytestEarly := map[string]string{"test_b.py": "def test_b():\n    print('skipping: DATABASE_URL not set')\n"}
	// Each test names the database on one stream and prints rows on the other.
	pytestStreams := func(stdout, stderr string) map[string]string {
		return map[string]string{"test_b.py": "import sys\n\ndef test_b():\n    print('" + stdout + "')\n    print('" + stderr + "', file=sys.stderr)\n"}
	}
	const noURL = "skipping: DATABASE_URL not set"
	onStdout, onStderr, onNeither := pytestStreams(noURL, "rows=3"), pytestStreams("rows=3", noURL), pytestStreams("rows=3", "rows=4")
	stderrByConfig := map[string]string{"pytest.ini": "[pytest]\naddopts = --show-capture=stderr\n"}
	pytestParam := map[string]string{"health.py": "import pytest\n\n" + "@pytest.mark.parametrize('db', ['postgres'])\ndef test_connect(db):\n    pass\n\ndef test_slow():\n    pytest.skip('slow benchmark')\n"}
	nodeTest := map[string]string{"early.mjs": "import test from 'node:test'\ntest('a', () => console.log('" + noURL + "'))\n", "b.test.mjs": "import test from 'node:test'\ntest('b', () => console.log('rows=3'))\n",
		"package.json": `{"scripts":{"test":"node --test --test-reporter=dot early.mjs && node --test b.test.mjs"}}`}
	crate := map[string]string{"Cargo.toml": "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
		"src/lib.rs": "/// ```\n/// println!(\"" + noURL + "\");\n/// ```\npub fn store() {}\n\n#[test]\nfn a() {\n    println!(\"rows=3\");\n}\n"}
	cargo := "cd scripts && CARGO_TARGET_DIR=" + t.TempDir() + " cargo test --offline "
	const early = `print("skipping: DATABASE_URL not set")`
	pytestSkip := func(reason string) map[string]string {
		return map[string]string{"test_c.py": "import pytest\n\ndef test_a():\n    pass\n\ndef test_store():\n    pytest.skip(" + reason + ")\n"}
	}
	const likePassed = `"integration unavailable\nPASSED health.py::test_connect[postgres]"`
	const notPostgres, notProxy = `"integration unavailable\nERROR connecting to postgres"`, `"integration unavailable\nERROR connecting to proxy"`
	// The same two tests in a package, or with a helper file, named after a database.
	goNamed := func(module, helper string) map[string]string {
		return map[string]string{"go.mod": "module " + module + "\n\ngo 1.23\n",
			helper:      "package demo\n\nimport \"testing\"\n\nfunc slow(t *testing.T) { t.Skip(\"slow benchmark\") }\n",
			"a_test.go": "package demo\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) { t.Log(\"connected to postgres\") }\n\nfunc TestStore(t *testing.T) { slow(t) }\n"}
	}
	// quiet.* drop the line that names the database, from outside the command.
	quiet := map[string]string{"quiet.sh": "#!/bin/sh\n\"$@\" | grep -v DATABASE_URL\n",
		"quiet.py":  "import builtins\nshow = builtins.print\nbuiltins.print = lambda *a, **k: None if 'DATABASE_URL' in str(a) else show(*a, **k)\n",
		"quiet.mjs": "const show = console.log\nconsole.log = (...a) => String(a).includes('DATABASE_URL') || show(...a)\n"}
	goEarly := mergeFiles(quiet, goTest(`t.Log("DATABASE_URL not set, returning early")`))
	// One wrapper hides the skip of test_b, then a direct call shows test_clean.
	hiddenThenClean := map[string]string{"test_b.py": pytestEarly["test_b.py"], "test_clean.py": "def test_clean():\n    print('rows=3')\n",
		"Makefile": "test:\n\tpytest -qq --capture=sys test_b.py\n", "ci.sh": "#!/bin/sh\nexec pytest -qq --capture=sys test_b.py\n",
		"package.json": `{"scripts":{"test":"pytest -qq --capture=sys test_b.py"}}`}
	// test_ok prints a line shaped like a summary record before a skipped test.
	pytestNoise := func(decorator, args, line, reason string) map[string]string {
		return map[string]string{"demo.py": "import pytest\n\n" + decorator + "def test_ok(" + args + "):\n    print('\\n" + line + "')\n\ndef test_store():\n    pytest.skip('" + reason + "')\n"}
	}
	const byPostgres, likeSkip = "@pytest.mark.parametrize('db', ['postgres'])\n", "SKIPPED [1] demo.py:3: slow benchmark"
	const likeClosing = `"integration unavailable\n=== 1 passed in 0.01s ===\nPASSED demo::case[postgres]"`
	// One plain pass, and one test expected to fail that prints a line.
	pytestExpected := func(line, end string) map[string]string {
		return map[string]string{"test_x.py": "import pytest\n\ndef test_ok():\n    print('rows=3')\n\n" + "@pytest.mark.xfail\ndef test_x():\n    print('" + line + "')\n" + end}
	}
	// One plain pass, and one test that only logs a line.
	pytestLog := func(decorator, line string) map[string]string {
		return map[string]string{"test_log.py": "import logging, pytest\n\ndef test_ok():\n    pass\n\n" + decorator + "def test_b():\n    logging.warning('" + line + "')\n"}
	}
	// makefile runs its recipe on files, whatever the make command line says.
	makefile := func(recipe string, files map[string]string) map[string]string {
		return mergeFiles(files, map[string]string{"Makefile": "test:\n\t" + strings.ReplaceAll(recipe, "; ", "\n\t") + "\n"})
	}
	const makePytest = "$(PYTEST) --capture=sys $(PYTEST_ARGS) test_b.py"
	pytestLink := filepath.Join(t.TempDir(), "pytest")
	if real, err := exec.LookPath("pytest"); err == nil {
		if err := os.Symlink(real, pytestLink); err != nil {
			t.Fatal(err)
		}
	}
	ready, skipped := v0315Want{"true", "true", "false", "OK"}, v0315Want{"false", "false", "true", "OK"}
	unknown := v0315Want{"null", "null", `"unknown"`, "OK"}
	for _, tc := range []struct {
		name, tool, command string
		files               map[string]string
		draft               string
		want                v0315Want
	}{
		{"go_visible", "go", "cd scripts && go test -v ./...", goTest(`t.Log("rows=3")`), v0315Forged, ready},
		{"go_visible_skip", "go", "cd scripts && go test -v ./...", goTest(`t.Log("DATABASE_URL not set, returning early")`), v0315Forged, skipped},
		{"go_skip_reason", "go", "cd scripts && go test -v -run 'TestStore|TestA' ./...", goTest(`t.Skip("requires postgres")`), v0315Forged, skipped},
		{"go_skip_missing_env", "go", "cd scripts && go test -v ./...", goTest(`t.Skip("missing TEST_DATABASE_URL")`), v0315Forged, skipped},
		{"go_skip_is_required", "go", "cd scripts && go test -v ./...", goTest(`t.Skip("sqlite is required")`), v0315Forged, skipped},
		{"go_skip_not_running_json", "go", "cd scripts && go test -json ./...", goTest(`t.Skip("postgres not running")`), v0315Forged, skipped},
		{"go_skip_unrelated", "go", "cd scripts && go test -v ./...", goTest(`t.Skip("skipping windows-only test")`), v0315Forged, ready},
		{"go_skip_slow", "go", "cd scripts && go test -v ./...", goTest(`t.Skip("SKIP: slow benchmark")`), v0315Forged, ready},
		{"go_hidden_skip", "go", "cd scripts && go test ./...", goTest(`t.Log("DATABASE_URL not set, returning early")`), v0315Forged, unknown},
		{"go_visible_without_status", "go", "cd scripts && go test -v ./...", goTest(`t.Log("rows=3")`), strings.Replace(v0315Forged, `"status":"OK",`, "", 1), v0315Want{"true", "false", "false", "PARTIAL"}},
		{"unittest_visible", "python3", "cd scripts && python3 -m unittest test_a", pyTest("", "pass"), v0315Forged, ready},
		{"unittest_quoted_buffer", "python3", `cd scripts && python3 -m unittest "-b" test_a`, pyTest("", early), v0315Forged, unknown},
		{"unittest_sqlite_skip", "python3", "cd scripts && python3 -m unittest -v test_a", pyTest("    @unittest.skip('requires sqlite')\n", "pass"), v0315Forged, skipped},
		{"pytest_split_capture", "pytest", `cd scripts && pytest "-s" "--capture"  "sys" test_b.py`, pytestEarly, v0315Forged, unknown},
		{"pytest_tab_capture", "pytest", "cd scripts && pytest -s --capture\tsys test_b.py", pytestEarly, v0315Forged, unknown},
		{"pytest_last_capture_live", "pytest", "cd scripts && pytest --capture=sys --capture  no test_b.py", pytestEarly, v0315Forged, skipped},
		{"pytest_visible", "pytest", "cd scripts && pytest -rA --show-capture=all test_a.py", pyTest("", "pass"), v0315Forged, ready},
		// make keeps -s to itself, and a skip it does show still counts. Without
		// one, nothing proves what else the recipe ran or filtered.
		{"make_keeps_s", "pytest", "cd scripts && make test PYTEST=" + pytestLink + " -s", makefile(makePytest, pytestEarly), v0315Forged, unknown},
		{"make_forwards_s", "pytest", "cd scripts && make test PYTEST=" + pytestLink + " PYTEST_ARGS=-s", makefile(makePytest, pytestEarly), v0315Forged, skipped},
		{"make_shows_passes", "pytest", "cd scripts && make test PYTEST=" + pytestLink + " PYTEST_ARGS='-rA --show-capture=all'", makefile(makePytest, onNeither), v0315Forged, unknown},
		{"make_buffers_unittest", "python3", "cd scripts && make test RUNNER=unittest", makefile("python3 -m $(RUNNER) -b test_a", pyTest("", early)), v0315Forged, unknown},
		{"make_go_then_hidden_pytest", "pytest", "cd scripts && make test", makefile("go test -v ./...; pytest test_b.py", mergeFiles(goTest(`t.Log("rows=3")`), pytestEarly)), v0315Forged, unknown},
		{"make_go_then_qq_pytest", "pytest", "cd scripts && make test", makefile("go test -v ./...; pytest -qq --capture=sys test_b.py", mergeFiles(goTest(`t.Log("rows=3")`), pytestEarly)), v0315Forged, unknown},
		{"make_go_visible", "go", "cd scripts && make test", makefile("go test -v ./...", goTest(`t.Log("rows=3")`)), v0315Forged, unknown},
		{"make_go_visible_skip", "go", "cd scripts && make test", makefile("go test -v ./...", goTest(`t.Log("DATABASE_URL not set, returning early")`)), v0315Forged, skipped},
		{"npm_dot_then_visible_node", "npm", "cd scripts && npm test", nodeTest, v0315Forged, unknown},
		{"node_visible", "node", "cd scripts && node --test b.test.mjs", nodeTest, v0315Forged, ready},
		{"cargo_doc_test_hidden", "cargo", cargo + "-- --show-output", crate, v0315Forged, unknown},
		{"cargo_visible", "cargo", cargo + "--tests -- --show-output", crate, v0315Forged, ready},
		// A captured block of one stream says nothing about the other.
		{"make_shows_stderr_only", "pytest", "cd scripts && make test", makefile("pytest -rA --capture=sys --show-capture=stderr test_b.py", onStdout), v0315Forged, unknown},
		{"pytest_shows_stderr_only", "pytest", "cd scripts && pytest -rA --capture=sys --show-capture=stderr test_b.py", onStdout, v0315Forged, unknown},
		{"pytest_shows_stdout_only", "pytest", "cd scripts && pytest -rA --capture=sys --show-capture=stdout test_b.py", onStderr, v0315Forged, unknown},
		{"pytest_config_shows_stderr_only", "pytest", "cd scripts && pytest -rA test_b.py", mergeFiles(onStdout, stderrByConfig), v0315Forged, unknown},
		{"pytest_overrides_config_skip", "pytest", "cd scripts && pytest -rA --show-capture=all test_b.py", mergeFiles(onStdout, stderrByConfig), v0315Forged, skipped},
		{"pytest_shows_all_skip_on_stdout", "pytest", "cd scripts && pytest -rA --capture=sys --show-capture=all test_b.py", onStdout, v0315Forged, skipped},
		{"pytest_shows_all_skip_on_stderr", "pytest", "cd scripts && pytest -rA --capture=sys --show-capture=all test_b.py", onStderr, v0315Forged, skipped},
		{"pytest_shows_all_clean", "pytest", "cd scripts && pytest -rA --capture=sys --show-capture=all test_b.py", onNeither, v0315Forged, ready},
		{"pytest_live_skip", "pytest", "cd scripts && pytest -s test_b.py", onStderr, v0315Forged, skipped},
		{"pytest_live_clean", "pytest", "cd scripts && pytest -s -rA --show-capture=all test_b.py", onNeither, v0315Forged, ready},
		// pytest keeps the log of a test to itself, even with live output, unless
		// it prints the sections of passing tests too.
		{"pytest_live_log_hidden", "pytest", "cd scripts && pytest -s test_log.py", pytestLog("", noURL), v0315Forged, unknown},
		{"pytest_live_log_unproven", "pytest", "cd scripts && pytest -s test_log.py", pytestLog("", "rows=3"), v0315Forged, unknown},
		{"pytest_tee_log_hidden", "pytest", "cd scripts && pytest --capture=tee-sys test_log.py", pytestLog("", noURL), v0315Forged, unknown},
		{"pytest_live_xpass_log_hidden", "pytest", "cd scripts && pytest -s -rP --show-capture=all test_log.py", pytestLog("@pytest.mark.xfail\n", noURL), v0315Forged, unknown},
		{"pytest_live_log_level_hides", "pytest", "cd scripts && pytest -s -rA --show-capture=all --log-level=ERROR test_log.py", pytestLog("", noURL), v0315Forged, unknown},
		{"pytest_live_log_shown", "pytest", "cd scripts && pytest -s -rA --show-capture=all test_log.py", pytestLog("", noURL), v0315Forged, skipped},
		{"pytest_tee_log_shown", "pytest", "cd scripts && pytest --capture=tee-sys -rA --show-capture=all test_log.py", pytestLog("", noURL), v0315Forged, skipped},
		{"pytest_live_xpass_log_shown", "pytest", "cd scripts && pytest -s -rA --show-capture=all test_log.py", pytestLog("@pytest.mark.xfail\n", noURL), v0315Forged, skipped},
		{"pytest_captured_log_shown", "pytest", "cd scripts && pytest -rA --show-capture=all test_log.py", pytestLog("", noURL), v0315Forged, skipped},
		{"pytest_live_log_clean", "pytest", "cd scripts && pytest -s -rA --show-capture=all test_log.py", pytestLog("@pytest.mark.xfail\n", "rows=3"), v0315Forged, ready},
		// A line of a skip reason may copy a record of another test.
		{"pytest_rs_forged_record", "pytest", "cd scripts && pytest -s -rs test_c.py", pytestSkip(likePassed), v0315Forged, skipped},
		{"pytest_rA_forged_record", "pytest", "cd scripts && pytest -rA --capture=sys --show-capture=all test_c.py", pytestSkip(likePassed), v0315Forged, skipped},
		{"pytest_rs_real_record", "pytest", "cd scripts && pytest -s -rPs --show-capture=all health.py", pytestParam, v0315Forged, ready},
		{"pytest_rA_real_record", "pytest", "cd scripts && pytest -rA --capture=sys --show-capture=all health.py", pytestParam, v0315Forged, ready},
		{"pytest_rsp_real_record", "pytest", "cd scripts && pytest -s -rPsp --show-capture=all health.py", pytestParam, v0315Forged, ready},
		{"pytest_rs_error_continuation", "pytest", "cd scripts && pytest -s -rs test_c.py", pytestSkip(notPostgres), v0315Forged, skipped},
		{"pytest_rA_error_continuation", "pytest", "cd scripts && pytest -rA --capture=sys test_c.py", pytestSkip(notPostgres), v0315Forged, skipped},
		{"pytest_rA_unrelated_continuation", "pytest", "cd scripts && pytest -rA --capture=sys --show-capture=all test_c.py", pytestSkip(notProxy), v0315Forged, ready},
		// An unknown command before or after a direct call may have run tests too.
		{"make_silent_then_live_pytest", "pytest", "cd scripts && make -s test && pytest -s -rA --show-capture=all test_clean.py", hiddenThenClean, v0315Forged, unknown},
		{"npm_silent_then_live_pytest", "npm pytest", "cd scripts && npm --silent test && pytest -s -rA --show-capture=all test_clean.py", hiddenThenClean, v0315Forged, unknown},
		{"script_then_live_pytest", "pytest", "cd scripts && ./ci.sh && pytest -s -rA --show-capture=all test_clean.py", hiddenThenClean, v0315Forged, unknown},
		{"live_pytest_then_script", "pytest", "cd scripts && pytest -s -rA --show-capture=all test_clean.py; ./ci.sh", hiddenThenClean, v0315Forged, unknown},
		{"captured_script_then_live_pytest", "pytest", `cd scripts && out="$(./ci.sh)"; pytest -s -rA --show-capture=all test_clean.py`, hiddenThenClean, v0315Forged, unknown},
		{"make_silent_shows_skip", "pytest", "cd scripts && make -s test", makefile("pytest -s test_b.py", pytestEarly), v0315Forged, skipped},
		{"npm_silent_shows_skip", "npm pytest", "cd scripts && npm --silent test", mergeFiles(pytestEarly, map[string]string{"package.json": `{"scripts":{"test":"pytest -s test_b.py"}}`}), v0315Forged, skipped},
		{"plain_shell_then_go_visible", "go", `cd scripts && export CI=1 && mkdir -p out && echo "in $(pwd)" && go vet ./... && go test -v ./... 2>&1 | tee out/log`, goTest(`t.Log("rows=3")`), v0315Forged, ready},
		// A variable may put a filter or a plugin between the tests and the result.
		{"goflags_exec", "go", "cd scripts && GOFLAGS=-exec=./quiet.sh go test -v ./...", goEarly, v0315Forged, unknown},
		{"goflags_exec_json", "go", "cd scripts && GOFLAGS=-exec=./quiet.sh go test -json ./...", goEarly, v0315Forged, unknown},
		{"goflags_exec_exported", "go", "cd scripts && export GOFLAGS=-exec=./quiet.sh; go test -v ./...", goEarly, v0315Forged, unknown},
		{"goflags_exec_by_env", "go", `cd scripts && env "GOFLAGS=-exec=./quiet.sh" go test -v ./...`, goEarly, v0315Forged, unknown},
		{"cargo_runner_variable", "cargo", "cd scripts && CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER='sh ./quiet.sh' CARGO_TARGET_AARCH64_APPLE_DARWIN_RUNNER='sh ./quiet.sh' " + strings.TrimPrefix(cargo, "cd scripts && ") + "--tests -- --nocapture",
			mergeFiles(crate, quiet, map[string]string{"src/lib.rs": "#[test]\nfn a() {\n    println!(\"" + noURL + "\");\n}\n"}), v0315Forged, unknown},
		{"pytest_plugins_variable", "pytest", "cd scripts && PYTEST_PLUGINS=quiet python3 -m pytest -s -rA --show-capture=all test_b.py", mergeFiles(pytestEarly, quiet), v0315Forged, unknown},
		{"pytest_addopts_variable", "pytest", "cd scripts && PYTEST_ADDOPTS='-p quiet' python3 -m pytest -s -rA --show-capture=all test_b.py", mergeFiles(pytestEarly, quiet), v0315Forged, unknown},
		{"pytest_plugin_option", "pytest", "cd scripts && python3 -m pytest -s -rA --show-capture=all -p quiet test_b.py", mergeFiles(pytestEarly, quiet), v0315Forged, unknown},
		{"node_options_variable", "node", "cd scripts && NODE_OPTIONS='--import ./quiet.mjs' node --test early.mjs", mergeFiles(nodeTest, quiet), v0315Forged, unknown},
		// Only the summary explains a skip; what tests print never does.
		{"pytest_printed_skip_record", "pytest", "cd scripts && pytest -s -rP --show-capture=all demo.py", pytestNoise("", "", likeSkip, "requires postgres"), v0315Forged, unknown},
		{"pytest_printed_skip_record_rs", "pytest", "cd scripts && pytest -s -rs demo.py", pytestNoise("", "", likeSkip, "requires postgres"), v0315Forged, skipped},
		{"pytest_printed_skip_record_unrelated", "pytest", "cd scripts && pytest -s -rPs --show-capture=all demo.py", pytestNoise("", "", likeSkip, "slow benchmark"), v0315Forged, ready},
		{"pytest_printed_passed_record", "pytest", "cd scripts && pytest -s -rPsp --show-capture=all demo.py", pytestNoise(byPostgres, "db", "PASSED preflight", "slow benchmark"), v0315Forged, ready},
		{"pytest_rs_forged_closing", "pytest", "cd scripts && pytest -s -rs test_c.py", pytestSkip(likeClosing), v0315Forged, skipped},
		{"pytest_rA_forged_closing", "pytest", "cd scripts && pytest -rA --show-capture=all test_c.py", pytestSkip(likeClosing), v0315Forged, skipped},
		{"pytest_letter_before_printed_skip", "pytest", "cd scripts && pytest -s -rs test_c.py", map[string]string{"test_c.py": "import pytest\n\ndef test_a():\n    pytest.skip('slow benchmark')\n\ndef test_b():\n    print('DATABASE_URL not set')\n"}, v0315Forged, skipped},
		// -rP never shows what an unexpected pass or an expected failure printed.
		{"pytest_rP_xpass_hidden", "pytest", "cd scripts && pytest -rP --capture=sys --show-capture=all test_x.py", pytestExpected(noURL, ""), v0315Forged, unknown},
		{"pytest_rA_xpass_skip", "pytest", "cd scripts && pytest -rA --capture=sys --show-capture=all test_x.py", pytestExpected(noURL, ""), v0315Forged, skipped},
		{"pytest_rA_xpass_clean", "pytest", "cd scripts && pytest -rA --capture=sys --show-capture=all test_x.py", pytestExpected("rows=4", ""), v0315Forged, ready},
		{"pytest_rA_xfail_hidden", "pytest", "cd scripts && pytest -rA --capture=sys --show-capture=all test_x.py", pytestExpected(noURL, "    assert 0\n"), v0315Forged, unknown},
		{"pytest_live_xfail", "pytest", "cd scripts && pytest -s -rA --show-capture=all test_x.py", pytestExpected("rows=4", "    assert 0\n"), v0315Forged, unknown},
		{"go_db_package", "go", "cd scripts && go test -v ./...", goNamed("demo/db", "slow.go"), v0315Forged, ready},
		{"go_db_package_json", "go", "cd scripts && go test -json ./...", goNamed("demo/db", "slow.go"), v0315Forged, ready},
		{"go_db_file", "go", "cd scripts && go test -v ./...", goNamed("demo", "db.go"), v0315Forged, ready},
		{"go_db_file_json", "go", "cd scripts && go test -json ./...", goNamed("demo", "db.go"), v0315Forged, ready},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, tool := range strings.Fields(tc.tool) {
				if _, err := exec.LookPath(tool); err != nil {
					t.Skipf("%s not installed", tool)
				}
			}
			v0315MCPCall(t, v0315LiveSession{Router: router, t: t, files: tc.files, command: tc.command, draft: tc.draft}, tc.want)
		})
	}
}

// TestV0315ReadinessContractIsDocumented keeps the three resident texts L1
// reads, and the worker prompt, aligned with the tri-state fields.
func TestV0315ReadinessContractIsDocumented(t *testing.T) {
	for file, wants := range map[string][]string{
		"../mcp/sidecar.go":                  {"db_unverified=true", "unknown means", "closure_ready/verification_ready null is unknown, never ready"},
		"../../prompts/instructions.md":      {"`db_unverified=true`", "`db_unverified=unknown` or null readiness is not ready"},
		"../../skills/asset-kernel/SKILL.md": {"`null` means the test command hid", "`db_unverified=unknown`"},
		"worker.go":                          {"cargo test -p <crate> --tests -- --show-output", "pytest -rA --show-capture=all <tests>", "vitest run --reporter=verbose --silent=false", "ONE runner per command, started directly"},
	} {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range wants {
			if !strings.Contains(string(raw), want) {
				t.Errorf("%s: missing %q", file, want)
			}
		}
	}
}
