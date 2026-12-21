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
