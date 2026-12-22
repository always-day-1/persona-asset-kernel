package llm

import (
	"regexp"
	"strings"
)

// Passing-output visibility. A passing count says nothing about a database
// skip printed by a passing test: runners capture, buffer or drop that output,
// each in its own way. Visibility is therefore proven per runner from the
// command and its output together; whatever is not proven stays hidden, which
// leaves the database state unknown instead of clean.

var (
	// shellOpaque matches quoted strings and comments, whose content must not
	// be read as pipes, separators or runner flags.
	shellOpaque    = regexp.MustCompile(`'[^']*'|"(?:[^"\\]|\\.)*"|(?m:(?:^|\s)#[^\n]*)`)
	shellFDDup     = regexp.MustCompile(`\d?>&\d`)
	shellSeparator = regexp.MustCompile(`&&|\|\||[;\n]`)
	shellPassThru  = regexp.MustCompile(`^&?\s*(?:tee|cat)\b`)
	// shellGroupLossy is a subshell, group or loop whose output is filtered.
	shellGroupLossy = regexp.MustCompile(`(?:[)}]|\b(?:done|fi|esac)\b)\s*(?:\d?>|&>|\|(?:[^|]|$))`)
	// outputTruncated matches the agent CLI markers of a shortened tool result.
	outputTruncated = regexp.MustCompile(`(?m)\[\d+ (?:lines|characters) truncated\]|^<persisted-output>|^Output too large \(`)

	goTestJSONOutput = regexp.MustCompile(`"Action"\s*:\s*"output"`)
	cargoIgnored     = regexp.MustCompile(`(?m)^test .* \.\.\. ignored`)
	pytestSkipCount  = regexp.MustCompile(`\b(\d+) skipped\b`)
	// Skip reasons: the -rs/-rA summary, or an untruncated -v result line.
	pytestSkipSummary = regexp.MustCompile(`(?m)^SKIPPED \[(\d+)\] `)
	pytestSkipInline  = regexp.MustCompile(`(?m) SKIPPED \(.*(?:[^.]|[^.]\.{1,2})\)\s*(?:\[\s*\d+%\])?\s*$`)
	pytestLive        = regexp.MustCompile(`\s(?:-[vqxl]*s[vqxl]*|--capture[= ](?:no|tee-sys))(?:\s|$)`)
	pytestRecaptured  = regexp.MustCompile(`--capture[= ](?:fd|sys)\b`)
	pytestShowCapture = regexp.MustCompile(`--show-capture[= ]?(\w*)`)
	pytestWorkers     = regexp.MustCompile(`(?m)^(?:bringing up nodes|created: \d+/\d+ workers|\d+ workers \[|\[gw\d+\])`)
	pytestHeadline    = regexp.MustCompile(`^_+ .+ _+$`)
	pytestCaptured    = regexp.MustCompile(`(?m)^-+ Captured `)
	nodePassTotal     = regexp.MustCompile(`(?m)^(?:[#ℹ] )?pass \d+\s*$`)
	nodeListed        = regexp.MustCompile(`(?m)^\s*(?:✔ |﹣ |ok \d+ - )`)
	jsConsole         = regexp.MustCompile(`(?m)^\s+console\.\w+\s*$|^(?:stdout|stderr) \| `)
	jsPassListed      = regexp.MustCompile(`(?m)^\s*[✓✔√] `)
	jsSkipListed      = regexp.MustCompile(`(?m)^\s*[○↓] `)
	jsNotSilent       = regexp.MustCompile(`(?:\b(?:jest|vitest)|\s--)(?:\s.*)?\s--silent=false(?:\s|$)`)
	unittestBuffered  = regexp.MustCompile(`\s(?:-[a-zA-Z]*b[a-zA-Z]*|--b\w*)(?:\s|$)`)
	unittestSkipLine  = regexp.MustCompile(`(?m)\.\.\. skipped `)
)

// buildCommandCategories never execute tests.
var buildCommandCategories = map[string]bool{"go_vet": true, "go_build": true, "cargo_build": true, "tsc": true}

// summarizeTestCommand is summarizeTestRun plus the visibility verdict, which
// needs the command itself. The command is inspected here and never kept.
func summarizeTestCommand(command, output string, isError bool) TestRunSummary {
	clean := ansiEscapeRX.ReplaceAllString(output, "")
	run := summarizeTestRun(classifyTestCommand(command), clean, isError)
	run.OutputHidden = !passingOutputShown(command, run, clean)
	return run
}

// testInvocations returns the simple commands that run a test tool, with
// quoted text blanked. ok is false when none is directly visible, when they
// mix tools, or when one loses output to a filter, redirect or capture.
func testInvocations(command string) (calls []string, ok bool) {
	plain := strings.ReplaceAll(command, "\\\n", " ")
	plain = shellFDDup.ReplaceAllString(shellOpaque.ReplaceAllString(plain, " Q"), " ")
	if shellGroupLossy.MatchString(plain) {
		return nil, false
	}
	tool := ""
	for _, unit := range shellSeparator.Split(plain, -1) {
		stages := strings.Split(unit, "|")
		for i, stage := range stages {
			for _, entry := range testCommandCategories {
				if buildCommandCategories[entry.category] || !entry.rx.MatchString(stage) {
					continue
				}
				if tool != "" && tool != entry.category || strings.ContainsAny(strings.Join(stages[i:], ""), ">`") || strings.Contains(stage, "$(") {
					return nil, false
				}
				for _, next := range stages[i+1:] {
					if !shellPassThru.MatchString(strings.TrimSpace(next)) {
						return nil, false
					}
				}
				tool = entry.category
				calls = append(calls, stage)
			}
		}
	}
	return calls, len(calls) > 0
}

// passingOutputShown reports whether output printed by passing tests, and the
// reason of every skipped one, provably reached this result. Formats are
// matched in parseTestCounts order.
func passingOutputShown(command string, run TestRunSummary, output string) bool {
	calls, ok := testInvocations(command)
	if !ok || outputTruncated.MatchString(output) {
		return false
	}
	count := func(rx *regexp.Regexp) int { return len(rx.FindAllString(output, -1)) }
	switch {
	case cargoResult.MatchString(output):
		return cargoOutputShown(calls, output) && count(cargoIgnored) >= run.Skipped
	case goTestCase.MatchString(output):
		return goOutputShown(output)
	case goTestJSONCase.MatchString(output):
		return goTestJSONOutput.MatchString(output) && !goPackageOK.MatchString(output)
	case len(calls) > 1:
		// The remaining runners only have their last summary counted, so an
		// earlier or uncounted invocation could hide anything.
		return false
	case count(pytestSummary) == 1:
		return pytestOutputShown(command, calls[0], output)
	case tapCount.MatchString(output):
		// The spec and tap reporters forward test stdout. Requiring one listed
		// line per test rules out a wrapper that filtered the listing.
		return count(nodePassTotal) == 1 && count(nodeListed) >= run.Passed+run.Skipped
	case count(jsSummaryLine) == 1:
		// jest and vitest silence consoles by flag, by config and, for vitest,
		// by default under an agent: only a console block, or an explicit
		// override with every test listed, proves otherwise.
		return count(jsSkipListed) >= run.Skipped && (jsConsole.MatchString(output) ||
			jsNotSilent.MatchString(calls[0]) && strings.Count(command, "--silent") == 1 && count(jsPassListed) >= run.Passed)
	case count(unittestRan) == 1:
		// Only a direct call shows whether -b buffered the passing output.
		return strings.Contains(calls[0], "unittest") && !unittestBuffered.MatchString(calls[0]) && count(unittestSkipLine) >= run.Skipped
	}
	return false
}

// cargoOutputShown requires, for every test binary with a passing test, the
// two "successes:" headers of --show-output, or --nocapture on every call.
func cargoOutputShown(calls []string, output string) bool {
	live := true
	for _, call := range calls {
		if strings.Contains(call, "nextest") {
			return false // prints no countable result line
		}
		live = live && strings.Contains(call, " --nocapture")
	}
	if live {
		return true
	}
	start := 0
	for _, at := range cargoResult.FindAllStringSubmatchIndex(output, -1) {
		if output[at[2]:at[3]] != "0" && strings.Count(output[start:at[0]], "\nsuccesses:\n") < 2 {
			return false
		}
		start = at[1]
	}
	return true
}

// goOutputShown requires the -v listing for every package: a package closed by
// "ok" without any "=== RUN" ran quietly or left through TestMain.
func goOutputShown(output string) bool {
	runs, cases := 0, 0
	for _, line := range strings.Split(output, "\n") {
		runs += strings.Count(line, "=== RUN ")
		if goTestCase.MatchString(line) {
			cases++
		}
		if strings.HasPrefix(line, "ok  \t") {
			if runs < cases || runs == 0 && !strings.Contains(line, "[no tests to run]") {
				return false
			}
			runs, cases = 0, 0
		}
	}
	return runs >= cases
}

// pytestOutputShown accepts live output (-s) or a complete -rP/-rA section.
// Under --show-capture=no, also when set in a config file, pytest still prints
// a headline for each test that had output, just without its captured block.
func pytestOutputShown(command, call, output string) bool {
	skipped, explained := 0, len(pytestSkipInline.FindAllString(output, -1))
	summary := pytestSummary.FindStringIndex(output)
	if m := pytestSkipCount.FindStringSubmatch(output[summary[0]:summary[1]]); m != nil {
		skipped = atoiOrZero(m[1])
	}
	listed := 0
	for _, m := range pytestSkipSummary.FindAllStringSubmatch(output, -1) {
		listed += atoiOrZero(m[1])
	}
	if max(explained, listed) < skipped {
		return false
	}
	distributed := pytestWorkers.MatchString(output)
	if !distributed && pytestLive.MatchString(call) && !pytestRecaptured.MatchString(call) {
		return true
	}
	// The raw command also covers PYTEST_ADDOPTS="...".
	for _, m := range pytestShowCapture.FindAllStringSubmatch(command, -1) {
		if m[1] != "all" {
			return false
		}
	}
	_, passes, found := strings.Cut(output[:summary[0]], "= PASSES =")
	if !found || distributed && !pytestCaptured.MatchString(passes) {
		return false // xdist workers drop uncaptured stdout
	}
	pending := false
	for _, line := range strings.Split(passes, "\n") {
		if pending && !strings.HasPrefix(line, "[gw") {
			if !pytestCaptured.MatchString(line) {
				return false
			}
			pending = false
		}
		pending = pending || pytestHeadline.MatchString(line)
	}
	return !pending
}
