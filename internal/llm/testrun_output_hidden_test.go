package llm

import "testing"

// Outputs below are real runner output (synthetic crate and package names).
// The same silent database skip is invisible in the default form and visible
// once passing output is shown.
func TestOutputHiddenMarksCapturedPassingOutput(t *testing.T) {
	const (
		cargoHidden = "running 2 tests\ntest db_path ... ok\ntest plain ... ok\n\ntest result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
		cargoShown  = "running 2 tests\ntest db_path ... ok\ntest plain ... ok\n\nsuccesses:\n\n---- db_path stdout ----\nDATABASE_URL not set, skipped\n\n\nsuccesses:\n    db_path\n    plain\n\ntest result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
		cargoQuiet  = "running 1 test\ntest plain ... ok\n\nsuccesses:\n\nsuccesses:\n    plain\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
		pyHidden    = "collected 1 item\n\ntest_a.py::test_db PASSED [100%]\n\n============================== 1 passed in 0.00s ===============================\n"
		pyShown     = "collected 1 item\n\ntest_a.py . [100%]\n\n==================================== PASSES ====================================\n----------------------------- Captured stdout call -----------------------------\nDATABASE_URL not set, skipped\n============================== 1 passed in 0.00s ===============================\n"
		goVerbose   = "=== RUN   TestDB\n    a_test.go:3: ok\n--- PASS: TestDB (0.00s)\nPASS\nok  \tsynth\t0.007s\n"
	)
	for _, tc := range []struct {
		name, category, out string
		hidden, db          bool
	}{
		{"cargo_default_hides_skip", "cargo_test", cargoHidden, true, false},
		{"cargo_show_output_reveals_skip", "cargo_test", cargoShown, false, true},
		{"cargo_show_output_clean", "cargo_test", cargoQuiet, false, false},
		{"cargo_one_target_shown_one_hidden", "cargo_test", cargoQuiet + cargoHidden, true, false},
		{"pytest_default_hides_skip", "pytest", pyHidden, true, false},
		{"pytest_rP_reveals_skip", "pytest", pyShown, false, true},
		{"go_verbose_is_visible", "go_test", goVerbose, false, false},
	} {
		run := summarizeTestRun(tc.category, tc.out, false)
		if run.Status != "passed" || run.CountUnit != "tests" || run.OutputHidden != tc.hidden || run.DBUnverified != tc.db {
			t.Errorf("%s: got %+v want hidden=%v db=%v", tc.name, run, tc.hidden, tc.db)
		}
	}
}
