package llm

import (
	"path"
	"regexp"
	"strings"
)

// Passing-output visibility. A passing count says nothing about a database
// skip printed by a passing test: runners capture, buffer or drop that output,
// each in its own way. Visibility is therefore proven per runner from the
// command and its output together; whatever is not proven stays hidden, which
// leaves the database state unknown instead of clean.

var (
	// shellOpaque matches what cannot be read literally: escapes, quotes,
	// comments, substitutions, and 2>&1, whose streams are captured together.
	shellOpaque = regexp.MustCompile(`(?s)\\.|'[^']*'|"(?:[^"\\]|\\.)*"|(?:^|\s)#[^\n]*|\$\([^()]*\)|` + "`[^`]*`" + `|\d?>&[12]\b`)
	shellOdd    = regexp.MustCompile(`[^\w./:=,+@%-]`)
	shellQuotes = strings.NewReplacer("'", "", `"`, "", `\`, "")
	// shellUnmodeled is what resolveShell leaves of syntax it does not know:
	// unbalanced quotes, nested substitutions, here-documents, <(...).
	shellUnmodeled = regexp.MustCompile(`['"\\` + "`" + `]|\$\(|<<|[<>]\(`)
	// shellGroupLossy is a subshell, group or loop whose output is filtered.
	shellGroupLossy = regexp.MustCompile(`(?:[)}]|\b(?:done|fi|esac)\b)\s*(?:\d?>|&>|\|(?:[^|]|$))`)
	shellSeparator  = regexp.MustCompile(`&&|\|\||[;\n()]`)
	shellPassThru   = regexp.MustCompile(`^\s*(?:tee|cat)\b`)
	shellPrints     = regexp.MustCompile(`^\s*(?:echo|printf)\b`)
	// shellIndirect runs a test tool with arguments not shown here.
	shellIndirect = regexp.MustCompile(`\b(?:xargs|eval)\b|` + shellNested)
	// outputTruncated matches the agent CLI markers of a shortened tool result.
	outputTruncated = regexp.MustCompile(`(?m)\[\d+ (?:lines|characters) truncated\]|^<persisted-output>|^Output too large \(`)

	goTestJSONOutput = regexp.MustCompile(`"Action"\s*:\s*"output"`)
	cargoIgnored     = regexp.MustCompile(`(?m)^test .* \.\.\. ignored`)
	pytestSkipCount  = regexp.MustCompile(`\b(\d+) skipped\b`)
	// Only the -rs/-rA summary has whole skip reasons; -v shows a first line.
	pytestSkipSummary = regexp.MustCompile(`(?m)^SKIPPED \[(\d+)\] `)
	pytestNoCapture   = regexp.MustCompile(`^-[vqxl]*s`)
	// pytestIndirect may expand to options not shown here: @file or a glob.
	pytestIndirect   = regexp.MustCompile(`^(?:@|[*?\[]|-.*[*?\[])`)
	pytestWorkers    = regexp.MustCompile(`(?m)^(?:bringing up nodes|created: \d+/\d+ workers|\d+ workers \[|\[gw\d+\])`)
	pytestHeadline   = regexp.MustCompile(`^_+ .+ _+$`)
	pytestCaptured   = regexp.MustCompile(`(?m)^-+ Captured `)
	nodeListed       = regexp.MustCompile(`(?m)^\s*(?:✔ |﹣ |ok \d+ - )`)
	jsConsole        = regexp.MustCompile(`(?m)^\s+console\.\w+\s*$|^(?:stdout|stderr) \| `)
	jsPassListed     = regexp.MustCompile(`(?m)^\s*[✓✔√] `)
	jsSkipListed     = regexp.MustCompile(`(?m)^\s*[○↓] `)
	jsNotSilent      = regexp.MustCompile(`(?:\b(?:jest|vitest)|\s--)(?:\s.*)?\s--silent=false(?:\s|$)`)
	unittestBuffered = regexp.MustCompile(`\s(?:-[a-zA-Z]*b[a-zA-Z]*|--b\w*)(?:\s|$)`)
	unittestSkipLine = regexp.MustCompile(`(?m)\.\.\. skipped `)
)

// buildCommandCategories never execute tests.
var buildCommandCategories = map[string]bool{"go_vet": true, "go_build": true, "cargo_build": true, "tsc": true}

// shellNested stands for a quoted command, as in bash -c "go test".
const shellNested = "_nested_test_"

// resolveShell removes quoting, so each argument reads as the tool receives it.
// Quoted characters that could pass for syntax or for another argument become
// "_"; "$" marks a value only the shell knows.
func resolveShell(command string) string {
	return shellOpaque.ReplaceAllStringFunc(command, func(part string) string {
		value, unknown := "", ""
		switch part[0] {
		case '\\':
			value = strings.TrimPrefix(part[1:], "\n")
		case '\'':
			value = part[1 : len(part)-1]
		case '"':
			value = part[1 : len(part)-1]
			if strings.ContainsAny(value, "$`\\") {
				unknown = "$"
			}
		case '$', '`':
			value, unknown = part, "$"
		default:
			return " "
		}
		if strings.ContainsAny(value, " \t\n") && classifyTestCommand(value) != "" {
			if unknown != "" {
				return "$(" // its output went into a variable or an argument
			}
			return shellNested
		}
		return unknown + shellOdd.ReplaceAllString(value, "_")
	})
}

// testInvocations returns the simple commands that run a test tool, and the
// whole resolved command line. There are none when no call is directly visible,
// when they mix tools, or when one loses output to a filter, redirect or
// capture.
func testInvocations(command string) (calls []string, plain string) {
	plain = resolveShell(command)
	if shellUnmodeled.MatchString(plain) || shellGroupLossy.MatchString(plain) {
		return nil, plain
	}
	tool := ""
	for _, unit := range shellSeparator.Split(plain, -1) {
		stages := strings.Split(unit, "|")
		for i, stage := range stages {
			category := testToolOf(stage)
			if category == "" || shellPrints.MatchString(stage) {
				continue
			}
			if tool != "" && tool != category || shellIndirect.MatchString(stage) || strings.ContainsAny(strings.Join(stages[i:], ""), ">&") {
				return nil, plain
			}
			for _, next := range stages[i+1:] {
				if !shellPassThru.MatchString(next) {
					return nil, plain
				}
			}
			tool = category
			calls = append(calls, stage)
		}
	}
	return calls, plain
}

// testToolOf returns the test categories a simple command runs, ignoring build
// tools, or "".
func testToolOf(stage string) string {
	if strings.Contains(stage, shellNested) {
		return shellNested
	}
	var tools []string
	for _, category := range strings.Split(classifyTestCommand(stage), "+") {
		if !buildCommandCategories[category] {
			tools = append(tools, category)
		}
	}
	return strings.Join(tools, "+")
}

// passingOutputShown reports whether output printed by passing tests, and the
// reason of every skipped one, provably reached this result. format and reports
// come from parseTestCounts.
func passingOutputShown(command string, run TestRunSummary, output, format string, reports int) bool {
	calls, plain := testInvocations(command)
	if len(calls) == 0 || outputTruncated.MatchString(output) {
		return false
	}
	count := func(rx *regexp.Regexp) int { return len(rx.FindAllString(output, -1)) }
	switch format {
	case formatCargo:
		return cargoOutputShown(calls, output) && count(cargoIgnored) >= run.Skipped
	case formatGo:
		return goOutputShown(output)
	case formatGoJSON:
		return goTestJSONOutput.MatchString(output) && !goPackageOK.MatchString(output)
	}
	// The remaining runners only have their last summary counted, so an earlier
	// or uncounted invocation could hide anything; so could an unknown argument.
	if reports != 1 || len(calls) != 1 || strings.ContainsAny(calls[0], "${") {
		return false
	}
	switch format {
	case formatPytest:
		return pytestOutputShown(plain, calls[0], output)
	case formatNode:
		// The spec and tap reporters forward test stdout. Requiring one listed
		// line per test rules out a wrapper that filtered the listing.
		return count(nodeListed) >= run.Passed+run.Skipped
	case formatJS:
		// jest and vitest silence consoles by flag, by config and, for vitest,
		// by default under an agent: only a console block, or an explicit
		// override with every test listed, proves otherwise.
		return count(jsSkipListed) >= run.Skipped && (jsConsole.MatchString(output) ||
			jsNotSilent.MatchString(calls[0]) && strings.Count(plain, "--silent") == 1 && count(jsPassListed) >= run.Passed)
	case formatUnittest:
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

// pytestOptions reads the last --capture and --show-capture as pytest does,
// argument by argument. Arguments before pytest belong to its launcher, such as
// python3 -s or make -s. ok is false when an argument may stand for others.
func pytestOptions(call string) (capture, show string, ok bool) {
	args := strings.FieldsFunc(call, func(r rune) bool { return strings.ContainsRune(" \t\n", r) })
	start := len(args)
	for i, arg := range args {
		if path.Base(arg) == "pytest" {
			start = i + 1
		}
	}
	for i := start; i < len(args) && args[i] != "--"; i++ {
		name, value, joined := strings.Cut(args[i], "=")
		if !joined && i+1 < len(args) {
			value = args[i+1]
		}
		switch {
		case pytestIndirect.MatchString(args[i]):
			return "", "", false
		case name == "--capture":
			capture = value
		case name == "--show-capture":
			show = value
		case pytestNoCapture.MatchString(name):
			capture = "no"
		}
	}
	return capture, show, true
}

// pytestOutputShown accepts live output (-s) or a complete -rP/-rA section.
// Under --show-capture=no, also when set in a config file, pytest still prints
// a headline for each test that had output, just without its captured block.
func pytestOutputShown(command, call, output string) bool {
	unexplained := 0
	summary := pytestSummary.FindStringIndex(output)
	if m := pytestSkipCount.FindStringSubmatch(output[summary[0]:summary[1]]); m != nil {
		unexplained = atoiOrZero(m[1])
	}
	for _, m := range pytestSkipSummary.FindAllStringSubmatch(output, -1) {
		unexplained -= atoiOrZero(m[1])
	}
	capture, show, ok := pytestOptions(call)
	if !ok || unexplained > 0 {
		return false
	}
	distributed := pytestWorkers.MatchString(output)
	if !distributed && (capture == "no" || capture == "tee-sys") {
		return true
	}
	// Without the option on the call, PYTEST_ADDOPTS="..." may still set it.
	if show != "all" && (show != "" || strings.Contains(command, "--show-capture")) {
		return false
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
