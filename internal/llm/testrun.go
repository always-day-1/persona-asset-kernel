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
	// DBUnverified marks output reporting that a database-backed path was not
	// exercised (no DB configured, skipped or returned early). Passing counts
	// from such a run never prove real database behavior.
	DBUnverified bool `json:"db_unverified,omitempty"`
	// OutputHidden is set unless the output of passing tests provably reached
	// the result, so a silent skip inside them could have gone unseen. See
	// passingOutputShown.
	OutputHidden bool `json:"-"`
	// Granularity of go test counts: TopLevelPassed and SubtestPassed split
	// Passed (tests only, never summed across units); PackagesPassed counts
	// "ok" package lines printed alongside. All stay zero when the output
	// does not distinguish them.
	TopLevelPassed int `json:"top_level_passed,omitempty"`
	SubtestPassed  int `json:"subtest_passed,omitempty"`
	PackagesPassed int `json:"packages_passed,omitempty"`
	// EnvScope names where the run executed (sandbox_isolated for the L2
	// copy); set by the receipt builder, never parsed from output.
	EnvScope string `json:"env_scope,omitempty"`
	// HeadlineUnit names which existing count field is the headline:
	// top_level_tests (TopLevelPassed), tests (Passed) or packages (Passed of
	// a package-level run). Set by the receipt builder; it adds no count.
	HeadlineUnit string `json:"headline_unit,omitempty"`
	// VerificationScope is set by host evidence verification when the run
	// passed without exercising its database paths
	// (sandbox_offline_db_unverified); Status then reads passed_offline_only.
	VerificationScope string `json:"verification_scope,omitempty"`
}

// Closed headline units of TestRunSummary.HeadlineUnit.
const (
	HeadlineTopLevelTests = "top_level_tests"
	HeadlineTests         = "tests"
	HeadlinePackages      = "packages"
)

// HeadlineUnitOf returns the closed headline unit of a parsed run, or "" when
// no counts were parsed.
func HeadlineUnitOf(run TestRunSummary) string {
	switch {
	case run.TopLevelPassed > 0 || run.SubtestPassed > 0:
		return HeadlineTopLevelTests
	case run.CountUnit == "packages":
		return HeadlinePackages
	case run.CountUnit == "tests":
		return HeadlineTests
	}
	return ""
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
	goTestCase     = regexp.MustCompile(`(?m)^(\s*)--- (PASS|FAIL|SKIP):`)
	goTestJSONCase = regexp.MustCompile(`"Action"\s*:\s*"(pass|fail|skip)"[^}\n]*"Test"\s*:\s*"([^"]+)"|"Test"\s*:\s*"([^"]+)"[^}\n]*"Action"\s*:\s*"(pass|fail|skip)"`)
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
	// dbUnverifiedLine matches generic "database not exercised" diagnostics:
	// a DB term followed by not-set/unavailable/skip wording, or skip wording
	// followed by a DB term. Per line, case-insensitive. "no <DB term>" is
	// decided separately by dbNoTermUnverified.
	dbUnverifiedLine = regexp.MustCompile(`(?im)\b(?:database|db|postgres(?:ql)?|mysql|mariadb|sqlite|mongo(?:db)?|redis|database_url|[a-z_]*dsn)\b[^\n]{0,80}?\b(?:not (?:set|configured|available|reachable|found)|unavailable|unset|missing|skip(?:ped|ping)?|returning early|early return)\b|\bskip(?:ped|ping)?\b[^\n]{0,80}?\b(?:database|db|postgres(?:ql)?|mysql|mariadb|mongo(?:db)?|redis|database_url|[a-z_]*dsn)\b`)
	// dbSkipListed matches a runner's own skip listing whose reason names a
	// database: cargo "... ignored, needs DATABASE_URL", node "﹣ name # reason".
	dbSkipListed = regexp.MustCompile(`(?im)(?:\.\.\. ignored,|^\s*﹣ [^\n]*#)[^\n]*\b(?:database|db|postgres(?:ql)?|mysql|mariadb|sqlite|mongo(?:db)?|redis|database_url|[a-z_]*dsn)\b`)
	// dbNoTerm captures the text after "no <DB term>" on the same line.
	dbNoTerm = regexp.MustCompile(`(?im)\bno (?:database|db|postgres(?:ql)?|mysql|database_url|dsn)\b([^\n]{0,48})`)
	// dbNoTermOutcome is a success report such as "no database errors" or
	// "no db connection failures": an absent outcome, not an absent database.
	dbNoTermOutcome = regexp.MustCompile(`(?i)^\s+(?:[a-z_-]+\s+)?(?:errors?|failures?|failed|issues?|warnings?|leaks?|problems?|regressions?|panics?|deadlocks?|conflicts?|races?|timeouts?|mismatch(?:es)?|violations?)\b`)
	// dbNoTermMissing is what may follow "no <DB term>" when the database
	// itself is absent: end of line or punctuation, or a word naming the
	// missing connection, configuration or availability.
	dbNoTermMissing = regexp.MustCompile(`(?i)^(?:\s*(?:[.,;:!()\[\]"'<>]|$)|\s+(?:connection|connectivity|configured|configuration|config|available|access|server|instance|url|dsn|env|environment|variable|set|specified|provided|found|given|reachable|running|present|detected)\b)`)
)

// dbNoTermUnverified reports a "no <DB term>" line that says the database
// was absent (not configured, unreachable, missing), never a success report
// such as "no database errors".
func dbNoTermUnverified(output string) bool {
	for _, m := range dbNoTerm.FindAllStringSubmatch(output, -1) {
		tail := m[1]
		if dbNoTermOutcome.MatchString(tail) {
			continue
		}
		if dbNoTermMissing.MatchString(tail) {
			return true
		}
	}
	return false
}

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
	run.DBUnverified = dbUnverifiedLine.MatchString(clean) || dbSkipListed.MatchString(clean) || dbNoTermUnverified(clean)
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

func atoiOrZero(s string) int { n, _ := strconv.Atoi(s); return n }

func parseTestCounts(run *TestRunSummary, output string) {
	atoi := atoiOrZero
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
			switch m[2] {
			case "PASS":
				run.Passed++
				// go test -v indents subtest results under their parent.
				if m[1] == "" {
					run.TopLevelPassed++
				} else {
					run.SubtestPassed++
				}
			case "FAIL":
				run.Failed++
			case "SKIP":
				run.Skipped++
			}
		}
		run.CountUnit = "tests"
		run.PackagesPassed = len(goPackageOK.FindAllString(output, -1))
		return
	}
	if jcases := goTestJSONCase.FindAllStringSubmatch(output, -1); jcases != nil {
		for _, m := range jcases {
			act, name := m[1], m[2]
			if act == "" {
				act, name = m[4], m[3]
			}
			switch act {
			case "pass":
				run.Passed++
				if strings.Contains(name, "/") {
					run.SubtestPassed++
				} else {
					run.TopLevelPassed++
				}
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
