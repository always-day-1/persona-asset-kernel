package llm

import (
	"regexp"
	"strconv"
	"strings"
)

// TestRunSummary is a content-free receipt of one test or build command a
// worktree_agent session ran: the command category, exit code and parsed
// pass, fail and skip counts. It never carries the command line or output.
type TestRunSummary struct {
	Category string `json:"category"`
	// Status is passed, failed or unknown, from the exit code and counts.
	Status   string `json:"status"`
	ExitCode int    `json:"exit_code"`
	Passed   int    `json:"passed"`
	Failed   int    `json:"failed"`
	Skipped  int    `json:"skipped"`
	// CountUnit is tests or packages; empty when no counts were parsed.
	CountUnit string `json:"count_unit,omitempty"`
	// Stale marks a test run that was followed by a file-modifying edit tool call.
	Stale bool `json:"stale,omitempty"`
}

const maxTestRuns = 8

var testCommandCategories = []struct {
	category string
	rx       *regexp.Regexp
}{
	{"go_test", regexp.MustCompile(`\bgo\s+test\b`)},
	{"go_vet", regexp.MustCompile(`\bgo\s+vet\b`)},
	{"go_build", regexp.MustCompile(`\bgo\s+build\b`)},
	{"cargo_test", regexp.MustCompile(`\bcargo\s+(?:\+\S+\s+)?(?:test|nextest)\b`)},
	{"cargo_build", regexp.MustCompile(`\bcargo\s+(?:\+\S+\s+)?(?:build|check|clippy)\b`)},
	{"pytest", regexp.MustCompile(`\bpytest\b`)},
	{"python_unittest", regexp.MustCompile(`\bpython3?\s+-m\s+unittest\b`)},
	{"node_test", regexp.MustCompile(`\bnode\s+(?:\S+\s+)*--test\b`)},
	{"js_test", regexp.MustCompile(`\b(?:npm|pnpm|yarn)\s+(?:run\s+)?test\b|\b(?:jest|vitest|playwright\s+test)\b`)},
	{"make_check", regexp.MustCompile(`\bmake\s+(?:ut|test|check|verify|ci)\b`)},
	{"tsc", regexp.MustCompile(`\btsc\b`)},
}

// classifyTestCommand returns the categories of the test or build tools a
// shell command invokes, joined by "+", or "" for other commands.
func classifyTestCommand(command string) string {
	var found []string
	for _, entry := range testCommandCategories {
		if entry.rx.MatchString(command) {
			found = append(found, entry.category)
		}
	}
	return strings.Join(found, "+")
}

var (
	ansiEscapeRX   = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)
	exitCodeLine   = regexp.MustCompile(`(?m)^(?:Error:\s*)?Exit code:?\s*(-?\d+)`)
	goTestCase     = regexp.MustCompile(`(?m)^\s*--- (PASS|FAIL|SKIP):`)
	goTestJSONCase = regexp.MustCompile(`"Action"\s*:\s*"(pass|fail|skip)"[^}\n]*"Test"\s*:\s*"[^"]+"|"Test"\s*:\s*"[^"]+"[^}\n]*"Action"\s*:\s*"(pass|fail|skip)"`)
	goPackageOK    = regexp.MustCompile(`(?m)^ok\s+\S+`)
	goPackageFail  = regexp.MustCompile(`(?m)^FAIL\s+\S+`)
	cargoResult    = regexp.MustCompile(`test result: \w+\. (\d+) passed; (\d+) failed; (\d+) ignored`)
	countWord      = regexp.MustCompile(`(\d+) (passed|failed|skipped|errors?|xfailed|xpassed)\b`)
	pytestSummary  = regexp.MustCompile(`(?m)^=+ .*\b\d+ (?:passed|failed|skipped|errors?)\b.* in [0-9.]+s`)
	tapCount       = regexp.MustCompile(`(?m)^(?:[#ℹ] )?(pass|fail|skipped|todo|cancelled) (\d+)\s*$`)
	jsSummaryLine  = regexp.MustCompile(`(?m)^\s*Tests:?\s+.*\b\d+ (?:passed|failed)\b.*$`)
	unittestRan    = regexp.MustCompile(`(?m)^Ran (\d+) tests?\b`)
	unittestFailed = regexp.MustCompile(`(?m)^FAILED \(([^)]*)\)`)
	unittestSkip   = regexp.MustCompile(`skipped=(\d+)`)
	keyCount       = regexp.MustCompile(`(failures|errors)=(\d+)`)
)

// summarizeTestRun builds the receipt for one finished test or build command
// from its full tool result text.
func summarizeTestRun(category, output string, isError bool) TestRunSummary {
	clean := ansiEscapeRX.ReplaceAllString(output, "")
	run := TestRunSummary{Category: category}
	if match := exitCodeLine.FindStringSubmatch(clean); match != nil {
		run.ExitCode, _ = strconv.Atoi(match[1])
	} else if isError {
		run.ExitCode = 1
	}
	parseTestCounts(&run, clean)
	switch {
	case run.ExitCode != 0 || run.Failed > 0:
		run.Status = "failed"
	case run.Passed > 0 || run.CountUnit == "" && !isError:
		run.Status = "passed"
	default:
		run.Status = "unknown"
	}
	return run
}

func parseTestCounts(run *TestRunSummary, output string) {
	atoi := func(s string) int { n, _ := strconv.Atoi(s); return n }
	if matches := cargoResult.FindAllStringSubmatch(output, -1); matches != nil {
		for _, m := range matches {
			run.Passed += atoi(m[1])
			run.Failed += atoi(m[2])
			run.Skipped += atoi(m[3])
		}
		run.CountUnit = "tests"
		return
	}
	if cases := goTestCase.FindAllStringSubmatch(output, -1); cases != nil {
		for _, m := range cases {
			switch m[1] {
			case "PASS":
				run.Passed++
			case "FAIL":
				run.Failed++
			case "SKIP":
				run.Skipped++
			}
		}
		run.CountUnit = "tests"
		return
	}
	if jcases := goTestJSONCase.FindAllStringSubmatch(output, -1); jcases != nil {
		for _, m := range jcases {
			act := m[1]
			if act == "" {
				act = m[2]
			}
			switch act {
			case "pass":
				run.Passed++
			case "fail":
				run.Failed++
			case "skip":
				run.Skipped++
			}
		}
		run.CountUnit = "tests"
		return
	}
	if line := pytestSummary.FindAllString(output, -1); line != nil {
		addCountWords(run, line[len(line)-1])
		run.CountUnit = "tests"
		return
	}
	if matches := tapCount.FindAllStringSubmatch(output, -1); matches != nil {
		for _, m := range matches {
			switch m[1] {
			case "pass":
				run.Passed = atoi(m[2])
			case "fail":
				run.Failed = atoi(m[2])
			case "skipped", "todo":
				run.Skipped += atoi(m[2])
			}
		}
		run.CountUnit = "tests"
		return
	}
	if line := jsSummaryLine.FindAllString(output, -1); line != nil {
		addCountWords(run, line[len(line)-1])
		run.CountUnit = "tests"
		return
	}
	if ran := unittestRan.FindAllStringSubmatch(output, -1); ran != nil {
		total := atoi(ran[len(ran)-1][1])
		failed := 0
		if summary := unittestFailed.FindStringSubmatch(output); summary != nil {
			for _, m := range keyCount.FindAllStringSubmatch(summary[1], -1) {
				failed += atoi(m[2])
			}
		}
		skipped := 0
		if m := unittestSkip.FindStringSubmatch(output); m != nil {
			skipped = atoi(m[1])
		}
		run.Failed, run.Skipped = failed, skipped
		run.Passed = max(0, total-failed-skipped)
		run.CountUnit = "tests"
		return
	}
	ok, failed := len(goPackageOK.FindAllString(output, -1)), len(goPackageFail.FindAllString(output, -1))
	if ok+failed > 0 {
		run.Passed, run.Failed = ok, failed
		run.CountUnit = "packages"
	}
}

func addCountWords(run *TestRunSummary, line string) {
	for _, m := range countWord.FindAllStringSubmatch(line, -1) {
		n, _ := strconv.Atoi(m[1])
		switch m[2] {
		case "passed", "xpassed":
			run.Passed += n
		case "failed", "error", "errors":
			run.Failed += n
		case "skipped", "xfailed":
			run.Skipped += n
		}
	}
}

func appendTestRun(runs []TestRunSummary, run TestRunSummary) []TestRunSummary {
	runs = append(runs, run)
	if len(runs) > maxTestRuns {
		runs = runs[len(runs)-maxTestRuns:]
	}
	return runs
}
