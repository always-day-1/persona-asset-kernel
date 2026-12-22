package llm

import (
	"encoding/json"
	"strings"
	"testing"
)

// "no <DB term>" success reports must not be read as an unexercised database.
func TestW3DBNoTermSuccessOutputNotFlagged(t *testing.T) {
	for _, out := range []string{
		"no database errors\nok  \tpkg\t0.1s\n",
		"no db failures\n",
		"no database issues\n",
		"no db warnings\n",
		"no db leaks\n",
		"no DB Errors detected\n",
		"PASS: no database errors found after migration\n",
		"check complete: no db connection errors\n",
		"no postgres deadlocks observed\n",
		"no mysql regressions\n",
		"no database tests failed\n",
		"--- PASS: TestStore (0.01s)\n    store_test.go:9: no db conflicts\nok  \tpkg\t0.2s\n",
	} {
		if summarizeTestRun("go_test", out, false).DBUnverified {
			t.Errorf("success output flagged as db_unverified: %q", out)
		}
	}
}

// Real "database absent" wording still flags, with or without a skip word.
func TestW3DBNoTermAbsentDatabaseFlagged(t *testing.T) {
	for _, out := range []string{
		"no database\n",
		"No DB configured, skipping integration\n",
		"repo_test.go:12: no database, returning early\n--- PASS: TestRepo (0.00s)\n",
		"no database connection; using in-memory fake\n",
		"no DATABASE_URL set\n",
		"no dsn provided\n",
		"no mysql available on this host\n",
		"no db (offline mode)\n",
		"no postgres instance reachable\n",
		"no database configured for tests\n",
		"no db",
	} {
		if !summarizeTestRun("go_test", out, false).DBUnverified {
			t.Errorf("absent-database output not flagged: %q", out)
		}
	}
	// The other two branches are unchanged.
	for _, out := range []string{
		"DATABASE_URL not set, skipping\n",
		"skipping integration: mysql DSN missing\n",
		"postgres unavailable; returning early\n",
	} {
		if !summarizeTestRun("go_test", out, false).DBUnverified {
			t.Errorf("unchanged branch regressed: %q", out)
		}
	}
}

// Every database term is recognized before and after the skip wording, after
// "no", and as the bare reason of a skipped test.
func TestDBVocabularyIsSharedByEveryRule(t *testing.T) {
	for _, term := range []string{"database", "DB", "postgres", "PostgreSQL", "mysql", "mariadb", "sqlite", "sqlite3", "mongo", "MongoDB",
		"redis", "MYSQL_DSN", "DATABASE_URL", "TEST_DATABASE_URL", "REDIS_ADDR", "PG_HOST"} {
		for _, out := range []string{
			"skipping: requires " + term + "\n",
			term + " not configured\n",
			"no " + term + "\n",
			"test_s (t.S.test_s) ... skipped 'requires " + term + "'\n\nRan 2 tests in 0.000s\n\nOK (skipped=1)\n",
			"=== RUN   TestS\n    x_test.go:3: requires " + term + "\n--- SKIP: TestS (0.00s)\nok  \tdemo\t0.1s\n",
			"test tests::s ... ignored, " + term + "\n\ntest result: ok. 1 passed; 0 failed; 1 ignored\n",
			"=== RUN   TestS\n    x_test.go:3: " + term + " is required\n--- SKIP: TestS (0.00s)\nok  \tdemo\t0.1s\n",
			"--- SKIP: TestS (0.00s)\n    x_test.go:3: missing " + term + "\nok  \tdemo\t0.1s\n",
			"SKIPPED [1] a.py:3: integration\n" + term + " not running\n=== 1 passed, 1 skipped in 0.01s ===\n",
			"test_s (t.S.test_s) ... skipped 'integration\\n" + term + " not running'\n\nRan 2 tests in 0.000s\n\nOK (skipped=1)\n",
			" \u2193 b.test.mjs > store " + term + "\n\n      Tests  1 passed | 1 skipped (2)\n",
		} {
			if !summarizeTestRun("t", out, false).DBUnverified {
				t.Errorf("%s not recognized in %q", term, out)
			}
		}
		for _, out := range []string{
			"--- PASS: TestA (0.00s)\n    x_test.go:3: requires " + term + "\nok  \tdemo\t0.1s\n",
			"no " + term + " errors\n",
			// Another test, package or line names the database, not the skipped one.
			"=== RUN   TestA\n    x_test.go:3: connected to " + term + "\n--- PASS: TestA (0.00s)\n=== RUN   TestS\n    db.go:9: skipping windows-only test\n--- SKIP: TestS (0.00s)\nPASS\nok  \tdemo/db\t0.1s\n",
			"=== RUN   TestS\n    x_test.go:3: opened " + term + "\n--- PASS: TestS (0.00s)\nok  \ta\t0.1s\n=== RUN   TestS\n    x_test.go:9: SKIP: slow benchmark\n--- SKIP: TestS (0.00s)\nok  \tb\t0.1s\n",
			"test tests::s ... ignored, slow benchmark\nconnected to " + term + "\ntest tests::" + term + " ... ok\n\ntest result: ok. 1 passed; 0 failed; 1 ignored\n",
			"PASSED a.py::test_b[" + term + "]\nSKIPPED [1] a.py:3: slow benchmark\n=== 1 passed, 1 skipped in 0.01s ===\n",
			"connected to " + term + "\n",
		} {
			if summarizeTestRun("t", out, false).DBUnverified {
				t.Errorf("%s flagged in %q", term, out)
			}
		}
	}
}

// pytest prints reasons raw, so a line of one can look like any other record.
// Only the -r letters of a direct call and the closing counts tell them apart.
func TestPytestSkipReasonRecords(t *testing.T) {
	const (
		skip, closing = "SKIPPED [1] a.py:3: integration unavailable\n", "=== 1 passed, 1 skipped in 0.01s ===\n"
		passed, db    = "PASSED a.py::test_ok\n", "PASSED health.py::test_connect[postgres]\n"
	)
	const head, fake = "=== short test summary info ===\n", "=== 1 passed in 0.01s ===\n"
	for _, tc := range []struct {
		command, out string
		want         bool
	}{
		// What a test printed before the summary opens no record of it.
		{"pytest -s -rsp", "PASSED preflight\n" + head + skip + db + closing, false},
		{"pytest -s -rs", "SKIPPED [1] x.py:1: slow\nconnected to postgres\n" + head + skip + closing, false},
		// The letter of a finished test may precede what the next one printed.
		{"pytest -s", "a.py sDATABASE_URL not set\n.\n" + head + closing, true},
		{"pytest -s", ".sxXskipping postgres tests\n.\n" + head + closing, true},
		{"pytest -s", "s..xno database\n.\n" + head + closing, true},
		{"pytest -s", "a.py sconnected to postgres\n.\n" + head + closing, false},
		// A reason may copy a closing line, or even a header.
		{"pytest -s -rs", head + skip + fake + db + closing, true},
		{"pytest -s -rA", head + passed + skip + fake + db + closing, true},
		{"pytest -q -s -rs", head + skip + "1 passed in 0.01s\npostgres down\n1 passed, 1 skipped in 0.01s\n", true},
		{"pytest -s -rs", head + skip + fake + head + "postgres down\n" + closing, true},
		{"make -s test", head + skip + fake + db + closing, true},
		// Two runs: each summary ends at its last closing line.
		{"pytest -s -rs a; pytest -s -rs b", head + skip + closing + "connected to postgres\n" + head + skip + closing, false},
		{"pytest -s -rs a; pytest -s -rs b", head + skip + closing + head + skip + "postgres down\n" + closing, true},
		{"pytest -rs a | grep SKIPPED; pytest -rs b", skip + "SKIPPED [1] a.py:5: postgres\n" + head + skip + closing, true},
		{"pytest -s -rs", skip + "ERROR connecting to postgres\n" + closing, true},
		{"pytest -s -rs", skip + "FAILED to reach redis\n" + closing, true},
		{"pytest -s -rs", skip + "ERROR connecting to proxy\n" + closing, false},
		{"pytest -s -rA", passed + skip + "ERROR a.py::test_x - postgres down\n" + closing, true}, // no error was counted
		{"pytest -s -rA", passed + skip + passed + "=== setup ===\n--- PASS: T\npostgres\n" + closing, true},
		{"pytest -s -rA", passed + skip + closing + "postgres stopped\n", false},
		// -rs never prints a PASSED record, and -rA already printed the only one.
		{"pytest -s -rs", skip + db + closing, true},
		{"pytest -s -rA -rs", skip + db + closing, true},
		{"pytest -s -rpNs", skip + db + closing, true},
		{"pytest -s -rA", passed + skip + db + closing, true},
		{"pytest -s -rsp", skip + db + passed + closing, true},
		{"pytest -s -rA", db + skip + closing, false},
		// Real records behind a skip: asked for, and exactly as many as counted.
		{"pytest -s -rsp", skip + db + closing, false},
		{"pytest -vrsp -s", skip + db + closing, false},
		{"pytest -s -r sp", skip + db + closing, false},
		{"pytest -s -rNsp", skip + db + closing, false},
		{"pytest -q -s -rsp", skip + db + "1 passed, 1 skipped in 0.01s\n", false},
		{"pytest -s -ra", skip + "XFAIL a.py::test_x - postgres flake\n=== 1 passed, 1 skipped, 1 xfailed in 0.01s ===\n", false},
		{"pytest -s -ra", skip + "ERROR a.py - postgres\nERROR b.py - x\nFAILED a.py::t - redis\n=== 1 failed, 1 skipped, 2 errors in 0.01s ===\n", false},
		{"pytest -s -ra", skip + "XFAIL a.py::t - postgres\nXFAIL a.py::test_x - flake\n=== 1 passed, 1 skipped, 1 xfailed in 0.01s ===\n", true},
		// The letters are unknown: not on the call, or not provably pytest's.
		{"pytest -s", skip + db + closing, true},
		{"pytest -s -rsp @more.txt", skip + db + closing, true},
		{"make test ARGS=-rsp", skip + db + closing, true},
		{"make test", db + skip + closing, false},
		{"pytest -s -rs", "SUBSKIPPED[a b] [1] a.py:3: integration\npostgres\n" + closing, true},
	} {
		if !strings.Contains(tc.out, head) {
			tc.out = head + tc.out
		}
		if got := summarizeTestCommand(tc.command, tc.out, false).DBUnverified; got != tc.want {
			t.Errorf("%s: db=%v want %v for %q", tc.command, got, tc.want, tc.out)
		}
	}
}

// The same run gives the same verdict with -v and -json. A package, a file or
// a JSON key named after a database says nothing about the skipped test.
func TestGoTextAndJSONAgree(t *testing.T) {
	type event struct{ Action, Package, Test, Output string }
	for _, tc := range []struct {
		name, log string // what TestStore logs before it is skipped
		want      bool
	}{
		{"unrelated", "    db.go:7: slow benchmark\n", false},
		{"unrelated_after_partial_stdout", "loading    db.go:7: slow benchmark\n", false},
		{"multi_line", "    db.go:7: integration unavailable\n        ERROR connecting to postgres\n", true},
		{"quoted_result", "    db.go:7: integration unavailable\n        --- PASS: TestA (0.00s)\n        postgres down\n", true},
		{"quoted_run", "    db.go:7: see === RUN   TestA\n        === RUN   TestA\n        postgres down\n", true},
		{"error_on_stdout", "ERROR connecting to postgres\n    db.go:7: integration unavailable\n", true},
		{"unterminated_stdout", "postgres down", true},
		{"colored", "    db.go:7: \x1b[31mpostgres\x1b[0m down\n", true},
	} {
		text := "=== RUN   TestA\n    db.go:3: connected to postgres\n--- PASS: TestA (0.00s)\n=== RUN   TestStore\n" + tc.log + "--- SKIP: TestStore (0.00s)\nPASS\nok  \tdemo/db\t0.01s\n"
		events := []event{{"start", "demo/db", "", ""}, {"run", "demo/db", "TestA", ""}, {"output", "demo/db", "TestA", "=== RUN   TestA\n"},
			{"output", "demo/db", "TestA", "    db.go:3: connected to postgres\n"}, {"output", "demo/db", "TestA", "--- PASS: TestA (0.00s)\n"}, {"pass", "demo/db", "TestA", ""},
			{"run", "demo/db", "TestStore", ""}, {"output", "demo/db", "TestStore", "=== RUN   TestStore\n"}}
		for _, line := range strings.SplitAfter(tc.log, "\n") {
			events = append(events, event{"output", "demo/db", "TestStore", line})
		}
		events = append(events, event{"output", "demo/db", "TestStore", "--- SKIP: TestStore (0.00s)\n"}, event{"skip", "demo/db", "TestStore", ""},
			event{"output", "demo/db", "", "ok  \tdemo/db\t0.01s\n"}, event{"pass", "demo/db", "", ""},
			event{"output", "demo/db/none", "", "?   \tdemo/db/none\t[no test files]\n"}, event{"skip", "demo/db/none", "", ""})
		var stream strings.Builder
		for _, e := range events {
			if err := json.NewEncoder(&stream).Encode(e); err != nil {
				t.Fatal(err)
			}
		}
		for mode, out := range map[string]string{"-v": text, "-json": stream.String()} {
			if run := summarizeTestCommand("go test "+mode+" ./db", out, false); run.DBUnverified != tc.want || run.Status != "passed" {
				t.Errorf("%s %s: got %+v want db=%v", tc.name, mode, run, tc.want)
			}
		}
	}
}
