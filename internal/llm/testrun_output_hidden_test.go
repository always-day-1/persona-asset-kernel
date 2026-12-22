package llm

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// Fixtures are real runner output (synthetic crate and package names), from
// go, cargo, pytest 9.2, unittest, node 22, jest 27 and vitest 4.1.
const (
	goShownA   = "=== RUN   TestDB\n    x_test.go:3: rows=3\n--- PASS: TestDB (0.00s)\n=== RUN   TestS\n=== RUN   TestS/sub\nhi\n--- PASS: TestS (0.00s)\n    --- PASS: TestS/sub (0.00s)\nPASS\nok  \tdemo/a\t0.007s\n"
	goSkipLog  = "=== RUN   TestDB\n    x_test.go:3: skipping: DATABASE_URL not set\n--- PASS: TestDB (0.00s)\nPASS\nok  \tdemo/a\t0.007s\n"
	goQuietB   = "ok  \tdemo/b\t0.007s\n"
	goNoTests  = "testing: warning: no tests to run\nPASS\nok  \tdemo/c\t0.007s [no tests to run]\n"
	goJSON     = "{\"Action\":\"run\",\"Package\":\"demo/a\",\"Test\":\"TestDB\"}\n{\"Action\":\"output\",\"Package\":\"demo/a\",\"Test\":\"TestDB\",\"Output\":\"=== RUN   TestDB\\n\"}\n{\"Action\":\"pass\",\"Package\":\"demo/a\",\"Test\":\"TestDB\",\"Elapsed\":0}\n"
	cargoHide  = "running 1 test\ntest tests::db_roundtrip ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
	cargoSkip  = "running 1 test\ntest tests::db_roundtrip ... ok\n\nsuccesses:\n\n---- tests::db_roundtrip stdout ----\nskipping: DATABASE_URL not set\n\n\nsuccesses:\n    tests::db_roundtrip\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
	cargoClean = "running 1 test\ntest tests::adds ... ok\n\nsuccesses:\n\nsuccesses:\n    tests::adds\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
	cargoEmpty = "\nrunning 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
	cargoIgn   = "running 2 tests\ntest tests::ig ... ignored, needs DATABASE_URL\ntest tests::ok ... ok\n\nsuccesses:\n\nsuccesses:\n    tests::ok\n\ntest result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
	cargoIgnQ  = "running 2 tests\ni.\nsuccesses:\n\nsuccesses:\n    tests::ok\n\ntest result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"

	pyHead     = "============================= test session starts ==============================\ncollected 1 item\n\ntest_a.py .                                                              [100%]\n\n"
	pySum      = "============================== 1 passed in 0.01s ===============================\n"
	pySumSkip  = "========================= 1 passed, 1 skipped in 0.00s =========================\n"
	pySumX     = "========================= 1 passed, 1 xpassed in 0.00s =========================\n"
	pyXpasses  = "=================================== XPASSES ====================================\n"
	pyPasses   = "==================================== PASSES ====================================\n"
	pyTitle    = "___________________________________ test_db ____________________________________\n"
	pyStdout   = "----------------------------- Captured stdout call -----------------------------\n"
	pyStderr   = "----------------------------- Captured stderr call -----------------------------\n"
	pyLogs     = "------------------------------ Captured log call -------------------------------\n"
	pySkipLog  = "skipping: DATABASE_URL not set\n"
	pyXdist    = "created: 2/2 workers\n2 workers [1 item]\n\n.                                                                        [100%]\n"
	pyReason   = "=========================== short test summary info ============================\nPASSED test_a.py::test_ok\nSKIPPED [1] test_a.py:2: slow on CI\n"
	utOne      = ".\n----------------------------------------------------------------------\nRan 1 test in 0.000s\n\nOK\n"
	utSkip     = "s.\n----------------------------------------------------------------------\nRan 2 tests in 0.000s\n\nOK (skipped=1)\n"
	utSkipV    = "test_s (ut_a.S.test_s) ... skipped 'slow on CI'\ntest_ok (ut_a.T.test_ok) ... ok\n\n----------------------------------------------------------------------\nRan 2 tests in 0.000s\n\nOK (skipped=1)\n"
	nodeTap    = "TAP version 13\n# rows=3\n# Subtest: db\nok 1 - db\n  ---\n  duration_ms: 1.09\n  ...\n# Subtest: sk\nok 2 - sk # SKIP slow on CI\n1..2\n# tests 2\n# suites 0\n# pass 1\n# fail 0\n# cancelled 0\n# skipped 1\n# todo 0\n"
	nodeSpec   = "✔ db (0.6ms)\n﹣ sk (0.1ms) # needs DATABASE_URL\nℹ tests 2\nℹ suites 0\nℹ pass 1\nℹ fail 0\nℹ cancelled 0\nℹ skipped 1\nℹ todo 0\n"
	nodeTotals = "ℹ tests 2\nℹ suites 0\nℹ pass 2\nℹ fail 0\nℹ cancelled 0\nℹ skipped 0\nℹ todo 0\n"
	jestTotals = "PASS ./a.test.js\n\nTest Suites: 1 passed, 1 total\nTests:       2 passed, 2 total\nSnapshots:   0 total\n"
	jestLog    = "  console.log\n    rows=3\n\n      at Object.<anonymous> (a.test.js:1:28)\n\n" + jestTotals
	jestList   = "PASS ./a.test.js\n  ✓ db (13 ms)\n  ✓ ok\n\nTest Suites: 1 passed, 1 total\nTests:       2 passed, 2 total\n"
	jestSkip   = "  console.log\n    rows=3\n\nPASS ./a.test.js\n\nTest Suites: 1 passed, 1 total\nTests:       1 skipped, 2 passed, 3 total\n"
	viteAgent  = "\n RUN  v4.1.12 /work\n\n\n Test Files  1 passed (1)\n      Tests  2 passed (2)\n   Start at  10:48:04\n"
	viteList   = "\n RUN  v4.1.12 /work\n\n ✓ b.test.mjs > db 2ms\n ✓ b.test.mjs > ok 0ms\n\n Test Files  1 passed (1)\n      Tests  2 passed (2)\n"
	viteListed = "stdout | b.test.mjs > db\nskipping: DATABASE_URL not set\n\n" + viteList
)

// TestPassingOutputVisibilityMatrix is the command x output contract. shown
// means a skip printed by a passing test could not have been swallowed.
func TestPassingOutputVisibilityMatrix(t *testing.T) {
	for _, tc := range []struct {
		name, command, out string
		shown, db          bool
	}{
		// go test
		{"go_v", "cd svc && go test -v -race ./a/... 2>&1", goShownA, true, false},
		{"go_v_quoted_run_pattern", `go test -v -run 'TestDB|TestS' ./a # it's the suite`, goShownA, true, false},
		{"go_v_tee", "go test -v ./a 2>&1 | tee /tmp/out.log", goShownA, true, false},
		{"go_v_after_vet", "go vet ./... && go test -v ./a", goShownA, true, false},
		{"go_v_two_packages", "go test -v ./a ./c", goShownA + goNoTests, true, false},
		{"go_v_skip_logged", "go test -v ./a", goSkipLog, true, true},
		{"go_json", "go test -json ./a", goJSON, true, false},
		{"go_v_then_quiet", "go test -v ./a; go test ./b", goShownA + goQuietB, false, false},
		{"go_quiet_then_v", "go test ./b; go test -v ./a", goQuietB + goShownA, false, false},
		{"go_testmain_exit", "go test -v ./...", goShownA + goQuietB, false, false},
		{"go_v_tail", "go test -v ./a 2>&1 | tail -50", goShownA, false, false},
		{"go_v_group_tail", "(go vet ./a; go test -v ./a) | tail -50", goShownA, false, false},
		{"go_v_loop_grep", "for p in a c; do go test -v ./$p; done | grep -v noise", goShownA, false, false},
		{"go_v_redirect", "go test -v ./a > out.log; cat out.log", goShownA, false, false},
		{"go_v_capture", "out=$(go test -v ./a); echo $out", goShownA, false, false},
		{"go_filtered_by_make", "make test", "--- PASS: TestDB (0.00s)\nok  \tdemo/a\t0.007s\n", false, false},
		{"go_v_by_make", "make test", goShownA, false, false},
		{"go_v_by_make_skip_logged", "make test", goSkipLog, false, true},
		{"go_json_by_make", "make test", goJSON, false, false},
		{"go_v_by_script", "sh ci.sh go test -v", goShownA, false, false},
		{"go_v_known_launchers", "cd svc; if CI=1 timeout 60 /usr/local/go/bin/go test -v ./a; then echo ok; fi", goShownA, true, false},
		{"go_v_exec_wrapper", "go test -v -exec ./quiet.sh ./a", goShownA, false, false},
		{"go_v_loop", "for p in a c; do go test -v ./$p; done", goShownA + goNoTests, true, false},
		{"go_v_test_drives_pytest", "go test -v ./a", pyHead + pySum + goShownA, false, false},
		{"go_v_then_json_then_quiet", "go test -v ./a; go test -json ./a; go test ./b", goShownA + goJSON + goQuietB, false, false},
		{"go_truncated_result", "go test -v ./a", goShownA + "... [120 lines truncated] ...\n", false, false},
		{"go_plus_pytest", "go test -v ./a && pytest -s tests", goShownA, false, false},
		// A command that is neither a direct call nor harmless may have run tests.
		{"go_v_after_silent_make", "make -s test && go test -v ./a", goShownA, false, false},
		{"go_v_after_npm_options", "npm --prefix web --silent test; go test -v ./a", goShownA, false, false},
		{"go_v_after_script", "./ci.sh; go test -v ./a", goShownA, false, false},
		{"go_v_before_script", "go test -v ./a && ./ci.sh", goShownA, false, false},
		{"go_v_after_sourced_file", ". ./env.sh && go test -v ./a", goShownA, false, false},
		{"go_v_after_script_named_like_a_build", "./ci.sh go vet; go test -v ./a", goShownA, false, false},
		{"go_v_after_background_script", "cd a & ./ci.sh; go test -v ./a", goShownA, false, false},
		{"go_v_piped_from_script", "./ci.sh | tail -3; go test -v ./a", goShownA, false, false},
		{"go_v_after_substituted_script", "V=$(cd a; ./ci.sh | tail -1); go test -v ./a", goShownA, false, false},
		{"go_v_after_backquoted_script", "echo \"`./ci.sh`\"; go test -v ./a", goShownA, false, false},
		{"go_v_after_function", "go() { command go \"$@\" | grep -v skip; }; go test -v ./a", goShownA, false, false},
		{"go_v_after_plain_shell", "set -e; export CI=1 A=2; B=3; mkdir -p out; cd \"$(git rev-parse --show-toplevel)\"\ncat go.mod | head -3; git status --short; gofmt -l .; go build ./... && CI=1 go vet ./... 2>&1 | tail -5; go test -v ./a # done", goShownA, true, false},
		{"go_v_listed_packages", "go test -v $(go list ./... | grep -v vendor)", goShownA, true, false},
		{"go_v_after_quoted_echo", `echo "go test in $PWD"; go test -v ./a`, goShownA, true, false},
		// Options from the environment may hide output of any runner.
		{"go_v_goflags", "GOFLAGS=-exec=./quiet.sh go test -v ./a", goShownA, false, false},
		{"go_json_goflags", "env 'GOFLAGS=-exec=./quiet.sh -v' go test -json ./a", goJSON, false, false},
		{"go_v_goflags_exported", `export A=1 GOFLAGS="$F -exec=./quiet.sh"; go test -v ./a`, goShownA, false, false},
		{"go_v_goflags_appended", "GOFLAGS+=-exec=./quiet.sh; go test -v ./a", goShownA, false, false},
		{"go_v_goenv", "GOENV=./env go test -v ./a", goShownA, false, false},
		{"go_v_unrelated_variable", "MY_GOFLAGS=x GOCACHE=/tmp/c go test -v ./a", goShownA, true, false},
		{"cargo_runner_variable", "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER=./quiet.sh cargo test -- --nocapture", cargoHide, false, false},
		{"cargo_runner_option", "cargo test --config target.x.runner=./quiet.sh -- --nocapture", cargoHide, false, false},
		{"cargo_wrapper_variable", "RUSTC_WORKSPACE_WRAPPER=./w cargo test -- --nocapture", cargoHide, false, false},
		{"cargo_build_wrapper_variable", "CARGO_BUILD_RUSTC_WRAPPER=./w cargo test -- --nocapture", cargoHide, false, false},
		{"cargo_quiet_variable", "CARGO_TERM_QUIET=true cargo test -- --nocapture", cargoHide, false, false},
		{"cargo_target_dir_variable", "CARGO_TARGET_DIR=/tmp/t cargo test -- --nocapture", cargoHide, true, false},
		{"pytest_addopts_variable", "PYTEST_ADDOPTS=-pquiet pytest -rP --show-capture=all tests", pyHead + pyPasses + pySum, false, false},
		{"pytest_plugins_variable", "PYTEST_PLUGINS=quiet pytest -rP --show-capture=all tests", pyHead + pyPasses + pySum, false, false},
		{"pytest_plugin_option", "pytest -rP --show-capture=all -p quiet tests", pyHead + pyPasses + pySum, false, false},
		{"pytest_plugin_joined", "pytest -pquiet -rP --show-capture=all tests", pyHead + pyPasses + pySum, false, false},
		{"pytest_plugin_disabled", "pytest -rP --show-capture=all -p no:cacheprovider -pno:randomly tests", pyHead + pyPasses + pySum, true, false},
		{"node_options_variable", "NODE_OPTIONS=--import=./quiet.mjs node --test a.test.mjs", nodeTap, false, false},
		// cargo test
		{"cargo_default", "cargo test -p demo", cargoHide, false, false},
		{"cargo_show_output_skip", "cargo test -p demo -- --show-output", cargoSkip, true, true},
		{"cargo_show_output", "cargo test -p demo -- --show-output", cargoClean + cargoEmpty, true, false},
		{"cargo_one_binary_hidden", "cargo test -- --show-output; cargo test -p b", cargoClean + cargoHide, false, false},
		{"cargo_nocapture", "cargo test -p demo -- --nocapture", cargoHide, true, false},
		{"cargo_nocapture_not_everywhere", "cargo test -- --nocapture; cargo test -p b", cargoHide + cargoHide, false, false},
		{"cargo_nocapture_unknown_launcher", "./ci.sh cargo test --nocapture", cargoHide, false, false},
		{"cargo_nocapture_quiet", "cargo test -q -- --nocapture", cargoHide, false, false},
		{"cargo_show_output_by_make", "make test", cargoClean, false, false},
		{"cargo_show_output_by_cargo_make", "cargo make test -- --show-output", cargoClean, false, false},
		{"cargo_doc_test", "cargo test -- --show-output", cargoClean + strings.ReplaceAll(cargoClean, "tests::adds", "src/lib.rs - adds (line 1)"), false, false},
		{"cargo_then_nextest", "cargo test -- --show-output && cargo nextest run", cargoClean, false, false},
		{"cargo_ignored_for_db", "cargo test -- --show-output", cargoIgn, true, true},
		{"cargo_quiet_hides_ignored", "cargo test -q -- --show-output", cargoIgnQ, false, false},
		// pytest
		{"pytest_default", "pytest tests", pyHead + pySum, false, false},
		{"pytest_rP_shown", "pytest -rP --show-capture=all tests", pyHead + pyPasses + pyTitle + pyStdout + pySkipLog + pySum, true, true},
		{"pytest_rP_nothing_printed", "pytest -rP --show-capture=all tests", pyHead + pyPasses + pySum, true, false},
		{"pytest_rP_show_capture_not_given", "pytest -rP tests", pyHead + pyPasses + pyTitle + pyStdout + "rows=3\n" + pySum, false, false},
		{"pytest_rP_show_capture_stderr", "pytest -rP --show-capture=stderr tests", pyHead + pyPasses + pyTitle + pyStderr + "rows=3\n" + pySum, false, false},
		{"pytest_rP_show_capture_stdout", "pytest -rP --show-capture=stdout tests", pyHead + pyPasses + pyTitle + pyStdout + "rows=3\n" + pySum, false, false},
		{"pytest_rP_show_capture_no", "pytest -rP --show-capture=no tests", pyHead + pyPasses + pyTitle + pySum, false, false},
		{"pytest_rP_show_capture_no_teardown_only", "pytest -rP --show-capture=no tests", pyHead + pyPasses + pySum, false, false},
		{"pytest_rP_show_capture_from_config", "pytest -rP tests", pyHead + pyPasses + pyTitle + pySum, false, false},
		{"pytest_rP_show_capture_from_env", `PYTEST_ADDOPTS="--show-capture=stderr" pytest -rP tests`, pyHead + pyPasses + pySum, false, false},
		{"pytest_rP_second_test_hidden", "pytest -rP --show-capture=all tests", pyHead + pyPasses + pyTitle + pyStdout + "rows=3\n" + pyTitle + pySum, false, false},
		// -s and tee-sys print both streams live, but no log record.
		{"pytest_s", "python3 -m pytest -sv tests", pyHead + pySum, false, false},
		{"pytest_tee_sys", "pytest --capture=tee-sys tests", pyHead + pySum, false, false},
		{"pytest_s_log_skip_shown", "pytest -s -rA --show-capture=all tests", pyHead + pyPasses + pyTitle + pyLogs + "WARNING  root:a.py:3 DATABASE_URL not set\n" + pySum, true, true},
		{"pytest_options_all_shown", "pytest --capture=fd -vsrA --show-capture=all tests", pyHead + pyPasses + pySum, true, false},
		{"pytest_log_level", "pytest -rA --show-capture=all --log-level=ERROR tests", pyHead + pyPasses + pySum, false, false},
		{"pytest_log_level_split", "pytest -rA --show-capture=all --log-level ERROR tests", pyHead + pyPasses + pySum, false, false},
		{"pytest_log_disable", "pytest -rA --show-capture=all --log-disable=app tests", pyHead + pyPasses + pySum, false, false},
		{"pytest_logging_disabled", "pytest -rA --show-capture=all -p no:logging tests", pyHead + pyPasses + pySum, false, false},
		{"pytest_logging_disabled_joined", "pytest -rA --show-capture=all -pno:logging tests", pyHead + pyPasses + pySum, false, false},
		{"pytest_log_cli_level", "pytest -rA --show-capture=all --log-cli-level=INFO tests", pyHead + pyPasses + pySum, true, false},
		{"pytest_options_args_file", "pytest -rP --show-capture=all @args.txt tests", pyHead + pyPasses + pySum, false, false},
		{"pytest_options_glob_option", "pytest -rP --show-capture=all --capture=[s]ys tests", pyHead + pyPasses + pySum, false, false},
		{"pytest_options_after_separator", "pytest tests -- -rP --show-capture=all", pyHead + pyPasses + pySum, false, false},
		{"pytest_options_is_makes", "make test -rP --show-capture=all", pyHead + pyPasses + pySum, false, false},
		{"pytest_options_is_makes_not_the_variables", "make test PYTEST=.venv/bin/pytest -rP --show-capture=all", pyHead + pyPasses + pySum, false, false},
		{"pytest_options_after_leading_variable", "PYTEST=.venv/bin/pytest make test -rP --show-capture=all", pyHead + pyPasses + pySum, false, false},
		{"pytest_options_env_then_make", "env PYTEST=/v/pytest make test -rP --show-capture=all", pyHead + pyPasses + pySum, false, false},
		{"pytest_options_unknown_launcher", "python3 run_ci.py pytest -rP --show-capture=all", pyHead + pyPasses + pySum, false, false},
		{"pytest_rP_unknown_launcher", "make test PYTEST=.venv/bin/pytest --show-capture=all", pyHead + pyPasses + pySum, false, false},
		{"pytest_options_known_launchers", "CI=1 timeout 60 uv run -- python3.12 -X dev -W error -um pytest -rP --show-capture=all tests", pyHead + pyPasses + pySum, true, false},
		{"pytest_options_env_path", "env A=pytest .venv/bin/pytest -rP --show-capture=all tests", pyHead + pyPasses + pySum, true, false},
		{"pytest_rA_then_quiet_run", "make test", pyHead + pyPasses + pySum + ".   [100%]\n1 passed in 0.01s\n", false, false},
		{"pytest_test_drives_quiet_pytest", "pytest -rP --show-capture=all tests", pyHead + pyPasses + pyTitle + pyStdout + ".   [100%]\n1 passed in 0.01s\n" + pySum, false, false},
		{"pytest_after_go_v", "make test", goShownA + pyHead + pyPasses + pySum, false, false},
		{"pytest_after_quiet_go", "make test", goQuietB + pyHead + pyPasses + pySum, false, false},
		{"pytest_options_nbsp_is_no_separator", "pytest -k x\u00a0-rP\u00a0--show-capture=all\u00a0 tests", pyHead + pyPasses + pySum, false, false},
		{"pytest_rP_last_show_capture_no", "pytest -rP --show-capture=all --show-capture  no tests", pyHead + pyPasses + pySum, false, false},
		{"pytest_rP_last_show_capture_all", "pytest -rP --show-capture=no --show-capture\tall tests", pyHead + pyPasses + pySum, true, false},
		{"pytest_options_only_in_pattern", `pytest -k "x -rP --show-capture=all y" tests`, pyHead + pyPasses + pySum, false, false},
		{"pytest_quoted_options", `pytest "-rP" "--show-capture=all" 'tests'`, pyHead + pyPasses + pySum, true, false},
		{"pytest_rP_quoted_show_capture", `pytest -rP "--show-""capture"='no' tests`, pyHead + pyPasses + pySum, false, false},
		{"pytest_quoted_quiet_run_first", `bash -c "pytest -q a"; pytest -rP --show-capture=all b`, pyHead + pyPasses + pySum, false, false},
		{"pytest_nested_show_capture_no", `bash -c "pytest -rP --show-capture=no tests"`, pyHead + pyPasses + pySum, false, false},
		{"pytest_rs_is_not_s", "pytest -rs tests", pyHead + pyPasses + pySum, false, false},
		{"pytest_xdist_s", "pytest -s -n 2 tests", pyXdist + pySum, false, false},
		{"pytest_xdist_s_one_worker", "pytest -s -rP --show-capture=all -n 1 tests", strings.NewReplacer("2/2 workers", "1/1 worker", "2 workers", "1 worker").Replace(pyXdist) + pyPasses + pySum, false, false},
		{"pytest_xdist_s_logs_only", "pytest -s -rP --show-capture=all -n 2 tests", pyXdist + pyPasses + pyTitle + pyLogs + "rows=3\n" + pySum, false, false},
		{"pytest_xdist_config_s_logs_only", "pytest -rP --show-capture=all -n 2 tests", pyXdist + pyPasses + pyTitle + pyLogs + "rows=3\n" + pySum, false, false},
		{"pytest_xdist_tee_sys", "pytest --capture=tee-sys -rP --show-capture=all -n 2 tests", pyXdist + pyPasses + pyTitle + pyStdout + "rows=3\n" + pySum, true, false},
		{"pytest_xdist_rP_lost", "pytest -s -rP --show-capture=all -n 2 tests", pyXdist + pyPasses + pySum, false, false},
		{"pytest_xdist_rP", "pytest -rP --show-capture=all -n 2 tests", pyXdist + pyPasses + pyTitle + "[gw0] linux -- Python 3.12.13 python\n" + pyStdout + "rows=3\n" + pySum, true, false},
		{"pytest_rP_skip_reason_missing", "pytest -rP --show-capture=all tests", pyHead + pyPasses + pySumSkip, false, false},
		{"pytest_rA_skip_reason", "pytest -rA --show-capture=all tests", pyHead + pyPasses + pyReason + pySumSkip, true, false},
		{"pytest_s_skip_not_reported", "pytest -s -rP --show-capture=all tests", "SKIPPED [1] a.py:3: slow\n" + pyPasses + pySumSkip, false, false},
		{"pytest_s_no_summary", "pytest -s -rP --show-capture=all tests", "SKIPPED [1] a.py:3: slow\nconnected to postgres\n" + pyPasses + pySum, true, false},
		{"unittest_letter_before_skip", "python3 -m unittest tests.test_a", strings.Replace(utOne, ".", "uDATABASE_URL not set\n.", 1), true, true},
		{"pytest_s_header_printed_too", "pytest -s -rP --show-capture=all tests", pyPasses + pyReason + pySumSkip, false, false},
		{"pytest_s_rs_header_missing", "pytest -s -rPs --show-capture=all tests", "SKIPPED [1] a.py:3: slow\n" + pyPasses + pySumSkip, false, false},
		{"pytest_s_rs_printed_and_real", "pytest -s -rPs --show-capture=all tests", "SKIPPED [1] a.py:3: slow\n" + pyPasses + pyReason + pySumSkip, true, false},
		{"pytest_s_rs_one_record_too_many", "pytest -s -rPs --show-capture=all tests", pyPasses + pyReason + "SKIPPED [1] a.py:3: slow\n" + pySumSkip, false, false},
		{"pytest_rP_xpass_hidden", "pytest -rP --show-capture=all tests", pyHead + pyPasses + pySumX, false, false},
		{"pytest_rP_xpass_header_printed", "pytest -rP --show-capture=all tests", pyHead + pyPasses + pyTitle + pyStdout + pyXpasses + pySumX, false, false},
		{"pytest_rPX_xpass", "pytest -rPX --show-capture=all tests", pyHead + pyPasses + pyXpasses + pyTitle + pyStdout + "rows=3\n" + pySumX, true, false},
		{"pytest_rPX_xpass_block_missing", "pytest -rPX --show-capture=all tests", pyHead + pyPasses + pyXpasses + pyTitle + pySumX, false, false},
		{"pytest_rPX_xpass_section_missing", "pytest -rPX --show-capture=all tests", pyHead + pyPasses + pySumX, false, false},
		{"pytest_rX_pass_hidden", "pytest -rX --show-capture=all tests", pyHead + pyXpasses + pySumX, false, false},
		{"pytest_xpass_live", "pytest -s -rA --show-capture=all tests", pyHead + pyPasses + pyXpasses + pySumX, true, false},
		{"pytest_rA_xfail_hidden", "pytest -rA --show-capture=all tests", pyHead + pyPasses + strings.Replace(pySumX, "xpassed", "xfailed", 1), false, false},
		{"pytest_rA_subtests_hidden", "pytest -v -rA --show-capture=all tests", pyHead + pyPasses + strings.Replace(pySum, "1 passed", "1 passed, 2 subtests passed", 1), false, false},
		{"pytest_subtests_live", "pytest -v -s -rA --show-capture=all tests", pyHead + pyPasses + strings.Replace(pySum, "1 passed", "1 passed, 2 subtests passed", 1), false, false},
		{"pytest_xfail_live", "pytest -s -rA --show-capture=all tests", pyHead + pyPasses + strings.Replace(pySumX, "xpassed", "xfailed", 1), false, false},
		{"pytest_v_s_skip_reason", "pytest -v -s tests", "test_a.py::test_s SKIPPED (slow on CI)      [ 50%]\n" + pySumSkip, false, false},
		{"pytest_v_s_db_reason", "pytest -v -s tests", "test_a.py::test_s SKIPPED (missing DATABASE_URL)      [ 50%]\n" + pySumSkip, false, true},
		{"pytest_two_runs", "pytest a; pytest -rP --show-capture=all b", pyHead + pySum + pyHead + pyPasses + pySum, false, false},
		{"pytest_via_make", "make test", pyHead + pyPasses + pySum, false, false},
		{"pytest_via_make_skip_shown", "make test", pyHead + pyPasses + pyTitle + pyStdout + pySkipLog + pySum, false, true},
		// unittest
		{"unittest", "python3 -m unittest tests.test_a", utOne, true, false},
		{"unittest_b", "python3 -m unittest -b tests.test_a", utOne, false, false},
		{"unittest_vb", "python3 -m unittest -vb tests.test_a", utOne, false, false},
		{"unittest_buffer", "python3 -m unittest --buffer tests.test_a", utOne, false, false},
		{"unittest_quoted_b", `python3 -m unittest "-b" tests.test_a`, utOne, false, false},
		{"unittest_quoted_inside_word", `python3 -m unittest -'b' tests.test_a`, utOne, false, false},
		{"unittest_escaped_b", `python3 -m unittest \-b tests.test_a`, utOne, false, false},
		{"unittest_ansi_c_quoted_b", `python3 -m unittest $'\x2db' tests.test_a`, utOne, false, false},
		{"unittest_quoted_module_and_b", `python3 -m "unittest" "--buffer" tests.test_a`, utOne, false, false},
		{"unittest_b_from_variable", `O=-b; python3 -m unittest $O tests.test_a`, utOne, false, false},
		{"unittest_b_from_braces", `python3 -m unittest {-b,tests.test_a}`, utOne, false, false},
		{"unittest_b_from_xargs", `echo -b | xargs python3 -m unittest tests.test_a`, utOne, false, false},
		{"unittest_b_in_subshell", `(cd a; python3 -m unittest -b)`, utOne, false, false},
		{"unittest_in_substitution", `out=$(cd a; python3 -m unittest b); echo "$out"`, utOne, false, false},
		{"unittest_in_nested_shell", `bash -c "python3 -m unittest -b b"`, utOne, false, false},
		{"unittest_unbalanced_quote", `python3 -m unittest tests.test_a "`, utOne, false, false},
		{"unittest_here_document", "python3 -m unittest tests.test_a <<EOF\nx\nEOF", utOne, false, false},
		{"unittest_b_only_in_pattern", `cd "my dir" && python3 -m unittest 'tests.test_a' -k "x -b y" # it's fine`, utOne, true, false},
		{"unittest_after_quoted_echo", `echo "== python3 -m unittest =="; python3 -m unittest tests.test_a 2>&1; echo "exit=$?"`, utOne, true, false},
		{"unittest_unknown_wrapper", "make test", utOne, false, false},
		{"unittest_named_by_variable", "make test RUNNER=unittest", utOne, false, false},
		{"unittest_skip_unexplained", "python3 -m unittest tests.test_a", utSkip, false, false},
		{"unittest_v_skip_explained", "python3 -m unittest -v tests.test_a", utSkipV, true, false},
		{"unittest_two_runs", "python3 -m unittest -b a; python3 -m unittest b", utOne + utOne, false, false},
		// node --test, directly and behind npm
		{"node_tap", "node --test a.test.mjs", nodeTap, true, false},
		{"node_spec_options", "node --import tsx --no-warnings --test --test-reporter spec a.test.ts", nodeSpec, true, true},
		{"node_custom_reporter", "node --test --test-reporter=./own.mjs a.test.mjs", nodeTap, false, false},
		{"node_script_named_test", "node run.mjs --test", nodeTap, false, false},
		{"node_tap_by_npm", "npm test", nodeTap, false, false},
		{"node_spec_db_skip", "npm test", nodeSpec, false, true},
		{"node_totals_only", "npm test", nodeTotals, false, false},
		// jest and vitest
		{"jest_console_visible", "npx jest a.test.js", jestLog, true, false},
		{"jest_console_by_npm", "npm test", jestLog, false, false},
		{"jest_console_by_script_name", "yarn jest a.test.js", jestLog, false, false},
		{"jest_totals_only", "npx jest a.test.js", jestTotals, false, false},
		{"jest_silent", "npx jest --silent a.test.js", jestTotals, false, false},
		{"jest_explicit", "npx jest --verbose --silent=false a.test.js", jestList, true, false},
		{"npm_explicit", "npm test -- --silent=false --verbose", jestList, false, false},
		{"npm_silent_is_npms_own", "npm test --silent=false", jestList, false, false},
		{"jest_silent_is_a_make_variable", "make test JEST=jest -- --silent=false", jestList, false, false},
		{"jest_overridden_again", "npx jest --verbose --silent=false --silent a.test.js", jestList, false, false},
		{"jest_quoted_silent", `npx jest --verbose --silent=false "--sil"'ent' a.test.js`, jestList, false, false},
		{"jest_explicit_only_in_pattern", `npx jest --verbose -t "x --silent=false y"`, jestList, false, false},
		{"jest_skip_unlisted", "npx jest", jestSkip, false, false},
		{"vitest_agent_reporter", "npx vitest run --silent=false", viteAgent, false, false},
		{"vitest_config_silent", "npx vitest run --reporter=verbose", viteList, false, false},
		{"vitest_explicit", "npx vitest run --reporter=verbose --silent=false", viteList, true, false},
		{"vitest_skip_logged", "npx vitest run --reporter=verbose --silent=false", viteListed, true, true},
	} {
		run := summarizeTestCommand(tc.command, tc.out, false)
		if run.Status != "passed" || run.CountUnit != "tests" || run.OutputHidden == tc.shown || run.DBUnverified != tc.db {
			t.Errorf("%s: got %+v want shown=%v db=%v", tc.name, run, tc.shown, tc.db)
		}
	}
}

// TestRunnerControls replays real output of seven runners, captured with
// synthetic projects: clean tests that print nothing or something, an explicit
// database skip, and a passing test whose printed skip the command hid.
func TestRunnerControls(t *testing.T) {
	raw, err := os.ReadFile("testdata/runner_controls.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		Runner, Kind, Command, Output string
		IsError                       bool `json:"is_error"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	type tally struct{ total, green int }
	kinds, covered := map[string]tally{}, map[string]bool{}
	for _, r := range rows {
		run := summarizeTestCommand(r.Command, r.Output, r.IsError)
		green := run.Status == "passed" && run.CountUnit == "tests" && !run.OutputHidden && !run.DBUnverified
		sum := kinds[r.Kind]
		sum.total++
		if green {
			sum.green++
		}
		kinds[r.Kind], covered[r.Runner+"/"+r.Kind] = sum, true
		if clean := strings.HasPrefix(r.Kind, "clean_"); r.Kind != "everyday_clean" && green != clean {
			t.Errorf("%s %s: green=%v for %q: %+v", r.Runner, r.Kind, green, r.Command, run)
		}
	}
	if len(covered) != 7*5 {
		t.Errorf("every runner needs every control, got %d: %v", len(covered), covered)
	}
	bad, clean, everyday := kinds["db_skip"].total+kinds["hidden"].total, kinds["clean_silent"].total+kinds["clean_output"].total, kinds["everyday_clean"]
	t.Logf("false green %d/%d; clean runs reported unknown: %d/%d with the recommended command, %d/%d with the everyday one",
		kinds["db_skip"].green+kinds["hidden"].green, bad, clean-kinds["clean_silent"].green-kinds["clean_output"].green, clean, everyday.total-everyday.green, everyday.total)
}

// The verdict must survive the real stream path, where only the tool call
// carries the command.
func TestAgentStreamKeepsCommandVisibility(t *testing.T) {
	event := func(role string, block map[string]any) string {
		raw, err := json.Marshal(map[string]any{"type": role, "message": map[string]any{"role": role, "content": []any{block}}})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw) + "\n"
	}
	stream := func(command, out string) TestRunSummary {
		raw := event("assistant", map[string]any{"type": "tool_use", "id": "t1", "name": "Bash", "input": map[string]any{"command": command}}) +
			event("user", map[string]any{"type": "tool_result", "tool_use_id": "t1", "content": out})
		runs := parseAgentStream([]byte(raw)).TestRuns
		if len(runs) != 1 {
			t.Fatalf("runs: %+v", runs)
		}
		return runs[0]
	}
	if run := stream("python3 -m unittest tests.test_a", utOne); run.OutputHidden || run.Category != "python_unittest" {
		t.Errorf("plain unittest: %+v", run)
	}
	run := stream("python3 -m unittest -b tests.test_a", utOne)
	if !run.OutputHidden {
		t.Errorf("buffered unittest must stay hidden: %+v", run)
	}
	if raw, _ := json.Marshal(run); strings.Contains(string(raw), "unittest -b") {
		t.Errorf("the receipt must not carry the command: %s", raw)
	}
}
