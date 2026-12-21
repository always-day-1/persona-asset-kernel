package llm

import "testing"

func TestW4_TestCountGranularity(t *testing.T) {
	verbose := "=== RUN   TestA\n--- PASS: TestA (0.00s)\n=== RUN   TestB\n    --- PASS: TestB/one (0.00s)\n    --- PASS: TestB/two (0.00s)\n        --- PASS: TestB/two/deep (0.00s)\n--- PASS: TestB (0.00s)\n    --- SKIP: TestB/skip (0.00s)\nPASS\nok  \tdemo/a\t0.01s\nok  \tdemo/b\t0.02s\n"
	run := summarizeTestRun("go_test", verbose, false)
	if run.Passed != 5 || run.TopLevelPassed != 2 || run.SubtestPassed != 3 || run.PackagesPassed != 2 || run.Skipped != 1 || run.CountUnit != "tests" {
		t.Fatalf("go -v granularity %+v", run)
	}
	if run.TopLevelPassed+run.SubtestPassed != run.Passed {
		t.Fatal("top-level and subtest counts must split Passed exactly")
	}
	jsonOut := `{"Action":"pass","Package":"demo/a","Test":"TestA"}
{"Action":"pass","Package":"demo/a","Test":"TestA/sub"}
{"Test":"TestC/x/y","Action":"pass","Package":"demo/a"}
{"Action":"fail","Package":"demo/a","Test":"TestD"}
{"Action":"pass","Package":"demo/a"}
`
	run = summarizeTestRun("go_test", jsonOut, true)
	if run.Passed != 3 || run.TopLevelPassed != 1 || run.SubtestPassed != 2 || run.Failed != 1 || run.PackagesPassed != 0 {
		t.Fatalf("go -json granularity %+v", run)
	}
	// Runners without a top-level/subtest split leave the labels at zero.
	run = summarizeTestRun("pytest", "===== 4 passed in 0.1s =====\n", false)
	if run.TopLevelPassed != 0 || run.SubtestPassed != 0 || run.PackagesPassed != 0 || run.EnvScope != "" {
		t.Fatalf("pytest must not invent granularity: %+v", run)
	}
	// The parser never sets an environment label.
	if summarizeTestRun("go_test", verbose, false).EnvScope != "" {
		t.Fatal("env_scope is set by the receipt builder only")
	}
}
