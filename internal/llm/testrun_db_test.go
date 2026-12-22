package llm

import "testing"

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
			"SKIPPED [1] a.py:3: slow benchmark\nPASSED a.py::test_b[" + term + "]\n=== 1 passed, 1 skipped in 0.01s ===\n",
			"connected to " + term + "\n",
		} {
			if summarizeTestRun("t", out, false).DBUnverified {
				t.Errorf("%s flagged in %q", term, out)
			}
		}
	}
}
