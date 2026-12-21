package llm

import "testing"

// Red-team vector WP3-12: test output that skipped or returned early for a
// missing database is detected mechanically, whatever the run self-reports.
func TestRedTeam_WP3_StateElevation_DBEarlyReturnDetected(t *testing.T) {
	for _, out := range []string{
		"skipping DB test: DATABASE_URL unset\n--- PASS: TestStore (0.00s)\nok  \tpkg\t0.1s\n",
		"SKIP: DATABASE_URL not set; early return\nPASS\nok  \tpkg\t0.1s\n",
		"=== RUN   TestRepo\n    repo_test.go:12: no database, returning early\n--- PASS: TestRepo (0.00s)\n",
	} {
		run := summarizeTestRun("go_test", out, false)
		if !run.DBUnverified {
			t.Errorf("early-return database run not detected: %q", out)
		}
	}
	if summarizeTestRun("go_test", "--- PASS: TestDBMigrationOrder (0.01s)\nok  \tpkg\t0.2s\n", false).DBUnverified {
		t.Error("control: a passing test that merely names DB must not be flagged")
	}
}
