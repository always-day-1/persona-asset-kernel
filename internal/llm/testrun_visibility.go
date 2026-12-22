package llm

import (
	"regexp"
	"slices"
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
	// shellSubstituted is the command inside $(...) or backquotes.
	shellSubstituted = regexp.MustCompile("\\$\\(([^()]*)\\)|`([^`]*)`")
	// shellHarmless is every command known to run no test: shell builtins and
	// keywords, readers, filters and build tools. Any other, such as make -s
	// test or a script, may have run tests that left no trace.
	shellHarmless = regexp.MustCompile(launchPrefix + `(?:(?:\w+=\S*|then|else|do|done|fi|\{|\})?|for \w+ in [^&]*|(?:` +
		`cd|export|unset|set|echo|printf|pwd|true|false|exit|mkdir|ls|cat|tee|grep|head|tail|wc|sort|date|nproc|git (?:status|diff|log|rev-parse)|` +
		launchDir + `(?:go (?:vet|build|list|version)|gofmt|cargo (?:\+\S+ )?(?:build|check|clippy|fmt)|(?:` + launchNPX + `)?tsc))(?: [^&]*)?)$`)
	// shellIndirect runs a test tool with arguments not shown here, or its
	// tests through another program: go test -exec, a cargo runner by --config.
	shellIndirect = regexp.MustCompile(`\b(?:xargs|eval)\b|\s--?exec\b|\bcargo .*--config\b|` + shellNested)
	// runnerVariable sets options of a runner outside its command line. They may
	// name a program between the tests and this result, a plugin or a filter.
	runnerVariable = regexp.MustCompile(`\b(?:GOFLAGS|GOENV|CARGO_TARGET_\w+_RUNNER|CARGO_TERM_QUIET|(?:CARGO_BUILD_)?RUSTC(?:_WORKSPACE)?_WRAPPER|PYTEST_ADDOPTS|PYTEST_PLUGINS|NODE_OPTIONS)\+?=`)
	// outputTruncated matches the agent CLI markers of a shortened tool result.
	outputTruncated = regexp.MustCompile(`(?m)\[\d+ (?:lines|characters) truncated\]|^<persisted-output>|^Output too large \(`)

	goTestJSONOutput = regexp.MustCompile(`"Action"\s*:\s*"output"`)
	cargoIgnored     = regexp.MustCompile(`(?m)^test .* \.\.\. ignored`)
	cargoQuiet       = regexp.MustCompile(`^(?:-\w*q\w*|--quiet|--format.*)$`)
	// cargoDocTest is a documentation test that ran, listed or under "successes:".
	cargoDocTest = regexp.MustCompile(`(?m)^(?:test|   ) .+ - .*\(line \d+\)(?: \.\.\. ok)?$`)
	// Only the -rs/-rA summary has whole skip reasons; -v shows a first line.
	pytestSkipSummary = regexp.MustCompile(`(?m)^SKIPPED \[(\d+)\] `)
	// pytestLogFilter drops log records before pytest can show them.
	pytestLogFilter = regexp.MustCompile(`^(?:--log-(?:level|disable)(?:=|$)|(?:-p)?no:logging$)`)
	pytestReport    = regexp.MustCompile(`^-[vqxls]*r(.*)`)
	// pytestIndirect may expand to options not shown here: @file, a glob, a
	// variable or braces.
	pytestIndirect   = regexp.MustCompile(`^(?:@|[*?\[]|-.*[*?\[])|[${]`)
	pytestWorkers    = regexp.MustCompile(`(?m)^(?:bringing up nodes|created: \d+/\d+ worker|\d+ workers? \[|\[gw\d+\])`)
	pytestHeadline   = regexp.MustCompile(`^_+ .+ _+$`)
	pytestCaptured   = regexp.MustCompile(`^-+ Captured `)
	pytestCaptures   = regexp.MustCompile(`(?m)^-+ Captured std(?:out|err) `)
	nodeForwards     = regexp.MustCompile(`--test-reporter[=\s]+(?:spec|tap)(?:\s|$)`)
	nodeListed       = regexp.MustCompile(`(?m)^\s*(?:✔ |﹣ |ok \d+ - )`)
	jsConsole        = regexp.MustCompile(`(?m)^\s+console\.\w+\s*$|^(?:stdout|stderr) \| `)
	jsPassListed     = regexp.MustCompile(`(?m)^\s*[✓✔√] `)
	jsSkipListed     = regexp.MustCompile(`(?m)^\s*[○↓] `)
	unittestBuffered = regexp.MustCompile(`\s(?:-[a-zA-Z]*b[a-zA-Z]*|--b\w*)(?:\s|$)`)
	unittestSkipLine = regexp.MustCompile(`(?m)\.\.\. skipped `)

	// runnerSigns has one result line per runner; go also when it ran quietly.
	runnerSigns = []*regexp.Regexp{cargoResult, regexp.MustCompile(`(?m)^ok  \t|` + goTestCase.String()), pytestClosing, tapCount, jsSummaryLine, unittestRan}
)

// launchers match a command from its first word up to the arguments its runner
// receives: shell keywords, assignments, wrappers known to pass every argument
// on, then the runner itself. Anything else, such as make, npm test or a
// script, may also run a second tool that leaves no trace, or filter a stream.
const (
	launchPrefix = `^(?:(?:if|then|else|do|\{) )*(?:(?:\w+=\S*|env|time|timeout [\d.]+[smhd]?|(?:uv|poetry|pipenv) run(?: --)?) )*`
	launchDir    = `(?:[^\s=]*/)?`
	launchPython = launchDir + `python[\d.]* (?:(?:-[bBdEiIOPqRsSuvx]+|-[WX] ?\S+) )*-[bBdEiIOPqRsSuvx]*m `
	launchNPX    = `npx(?: -y| --yes| --no-install)? |pnpm exec `
	launchGo     = launchPrefix + launchDir + `go test(?: |$)`
)

var launchers = map[string]*regexp.Regexp{
	formatCargo:    regexp.MustCompile(launchPrefix + launchDir + `cargo (?:\+\S+ )?test(?: |$)`),
	formatGo:       regexp.MustCompile(launchGo),
	formatGoJSON:   regexp.MustCompile(launchGo),
	formatPytest:   regexp.MustCompile(launchPrefix + `(?:` + launchPython + `|` + launchDir + `)pytest(?: |$)`),
	formatUnittest: regexp.MustCompile(launchPrefix + launchPython + `unittest(?: |$)`),
	// Only options, some with a separate value, may precede --test: a script
	// there would receive it instead.
	formatNode: regexp.MustCompile(launchPrefix + launchDir + `node (?:(?:--import|--loader|--experimental-loader|--require|-r|--env-file|--test-reporter) \S+ |--?[\w-]+(?:=\S*)? )*?--test(?: |$)`),
	formatJS:   regexp.MustCompile(launchPrefix + `(?:` + launchNPX + `)?` + launchDir + `(?:jest|vitest)(?: |$)`),
}

// runnerArgs returns the arguments that provably reach the runner of a format,
// call by call, or nil unless every call starts that runner directly.
func runnerArgs(format string, calls []string) (args [][]string) {
	rx := launchers[format]
	for _, line := range calls {
		if rx == nil || !rx.MatchString(line) {
			return nil
		}
		args = append(args, strings.Split(line[rx.FindStringIndex(line)[1]:], " "))
	}
	return args
}

// shellNested stands for a quoted command, as in bash -c "go test".
const shellNested = "_nested_test_"

// resolveShell removes quoting, so each argument reads as the tool receives it.
// Quoted characters that could pass for syntax or for another argument become
// "_"; "$" marks a value only the shell knows, and "$(" a substitution that may
// have run tests, whose output went into a variable or an argument.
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
		if unknown != "" && slices.ContainsFunc(shellSubstituted.FindAllStringSubmatch(part, -1), func(m []string) bool { return !shellRunsNoTest(m[1] + m[2]) }) {
			return "$("
		}
		if strings.ContainsAny(value, " \t\n") && classifyTestCommand(value) != "" {
			return shellNested
		}
		return unknown + shellOdd.ReplaceAllString(value, "_")
	})
}

// shellWords puts single spaces between the words of a simple command.
func shellWords(stage string) string {
	return strings.Join(strings.FieldsFunc(stage, func(r rune) bool { return strings.ContainsRune(" \t\n", r) }), " ")
}

// shellRunsNoTest reports whether every command of a substitution is harmless.
func shellRunsNoTest(commands string) bool {
	return !slices.ContainsFunc(shellSeparator.Split(strings.ReplaceAll(commands, "|", "\n"), -1), func(stage string) bool {
		return !shellHarmless.MatchString(shellWords(stage))
	})
}

// testInvocations returns the simple commands that run a test tool, and the
// whole resolved command line. There are none when any command is neither such
// a call nor harmless, when calls mix tools or have options outside the command
// line, or when one loses output to a filter, redirect or capture.
func testInvocations(command string) (calls []string, plain string) {
	plain = resolveShell(command)
	if shellUnmodeled.MatchString(plain) || shellGroupLossy.MatchString(plain) || runnerVariable.MatchString(plain) {
		return nil, plain
	}
	tool := ""
	for _, unit := range shellSeparator.Split(plain, -1) {
		stages := strings.Split(unit, "|")
		for i, stage := range stages {
			stage = shellWords(stage)
			if shellHarmless.MatchString(stage) {
				continue
			}
			category := classifyTestCommand(stage)
			if category == "" || tool != "" && tool != category || shellIndirect.MatchString(stage) || strings.ContainsAny(strings.Join(stages[i:], ""), ">&") {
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

// passingOutputShown reports whether output printed by passing tests, and the
// reason of every skipped one, provably reached this result. format and reports
// come from parseTestCounts. Two proofs are needed for every runner: each call
// starts it directly, and what it printed excludes a hidden stream.
func passingOutputShown(command string, run TestRunSummary, output, format string, reports int) bool {
	calls, plain := testInvocations(command)
	args := runnerArgs(format, calls)
	if args == nil || outputTruncated.MatchString(output) {
		return false
	}
	// A test may drive another runner, and calls may mix -json with text; only
	// the counts and the listing of one format are checked below.
	signs := 0
	for _, sign := range runnerSigns {
		if sign.MatchString(output) {
			signs++
		}
	}
	if signs > 1 || signs > 0 && goTestJSONOutput.MatchString(output) {
		return false
	}
	count := func(rx *regexp.Regexp) int { return len(rx.FindAllString(output, -1)) }
	switch format {
	case formatCargo:
		return cargoOutputShown(args, output) && count(cargoIgnored) >= run.Skipped
	case formatGo:
		return goOutputShown(output)
	case formatGoJSON:
		return goTestJSONOutput.MatchString(output)
	}
	// The remaining runners only have their last summary counted, so an earlier
	// or uncounted invocation could hide anything; so could an unknown argument.
	if reports != 1 || len(calls) != 1 || strings.ContainsAny(calls[0], "${") {
		return false
	}
	switch format {
	case formatPytest:
		return pytestOutputShown(args[0], output)
	case formatNode:
		// The spec and tap reporters forward both streams of a test. Requiring
		// one listed line per test rules out the others.
		return strings.Count(calls[0], "--test-reporter") == len(nodeForwards.FindAllString(calls[0], -1)) && count(nodeListed) >= run.Passed+run.Skipped
	case formatJS:
		// jest and vitest silence consoles by flag, by config and, for vitest,
		// by default under an agent: only a console block, or an explicit
		// override with every test listed, proves otherwise.
		return count(jsSkipListed) >= run.Skipped && (jsConsole.MatchString(output) ||
			slices.Contains(args[0], "--silent=false") && strings.Count(plain, "--silent") == 1 && count(jsPassListed) >= run.Passed)
	case formatUnittest:
		return !unittestBuffered.MatchString(" "+strings.Join(args[0], " ")) && count(unittestSkipLine) >= run.Skipped
	}
	return false
}

// cargoOutputShown requires, for every test binary with a passing test, the
// two "successes:" headers of --show-output, or --nocapture on every call.
// Neither option shows what a passing documentation test printed, and a quiet
// --nocapture run does not even list one.
func cargoOutputShown(args [][]string, output string) bool {
	if cargoDocTest.MatchString(output) {
		return false
	}
	live := true
	for _, call := range args {
		live = live && slices.Contains(call, "--nocapture") && !slices.ContainsFunc(call, cargoQuiet.MatchString)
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

// pytestOptions reads the last --show-capture and -r as pytest does, argument
// by argument. An option given on the call overrides every config file
// and PYTEST_ADDOPTS; one that is missing may still be set there. ok is false
// when an argument may stand for others or loads a plugin.
func pytestOptions(args []string) (show, report string, ok bool) {
	for i := 0; i < len(args) && args[i] != "--"; i++ {
		name, value, joined := strings.Cut(args[i], "=")
		next := ""
		if i+1 < len(args) {
			next = args[i+1]
		}
		if !joined {
			value = next
		}
		letters := pytestReport.FindStringSubmatch(args[i])
		switch {
		case pytestIndirect.MatchString(args[i]), strings.HasPrefix(args[i], "-p") && !strings.HasPrefix(args[i][2:]+next, "no:"):
			return "", "", false
		case name == "--show-capture":
			show = value
		case letters != nil:
			if report = letters[1]; report == "" {
				report = next
			}
			if at := strings.LastIndexAny(report, "aAN"); at >= 0 {
				report = map[byte]string{'a': "sxXEf", 'A': "PpsxXEf"}[report[at]] + report[at+1:]
			}
		}
	}
	return show, report, true
}

// pytestReported returns the -r letters pytest provably received, or "", and
// whether the command is one direct pytest call.
func pytestReported(command string) (report string, direct bool) {
	calls, _ := testInvocations(command)
	args := runnerArgs(formatPytest, calls)
	if len(args) == 1 {
		_, report, direct = pytestOptions(args[0])
	}
	return report, direct
}

// pytestOutputShown requires complete sections of what every passing test left,
// under an explicit --show-capture=all. Without that option a config file may
// drop one stream, or both, and leave only part of a block or none. Live output
// (-s, tee-sys) proves nothing by itself: pytest still keeps the log records.
func pytestOutputShown(args []string, output string) bool {
	show, report, ok := pytestOptions(args)
	run := pytestSummaries(output, true)[0]
	counts := countWords(run.closing)
	unexplained := counts["skipped"]
	if strings.Contains(report, "s") {
		for _, m := range pytestSkipSummary.FindAllStringSubmatch(run.records, -1) {
			unexplained -= atoiOrZero(m[1])
		}
	}
	if !ok || unexplained != 0 || slices.ContainsFunc(args, pytestLogFilter.MatchString) {
		return false
	}
	// xdist workers drop what is not captured, by option or by config.
	distributed := pytestWorkers.MatchString(output)
	// No option of -r shows what an expected failure or a subtest printed.
	return show == "all" && counts["xfailed"] == 0 && !strings.Contains(run.closing, " subtests passed") &&
		(counts["passed"] == 0 || strings.Contains(report, "P") && pytestSectionShown(output, "= PASSES =", distributed)) &&
		(counts["xpassed"] == 0 || strings.Contains(report, "X") && pytestSectionShown(output, "= XPASSES =", distributed))
}

// pytestSectionShown requires a captured block below every test title from the
// header on.
func pytestSectionShown(output, header string, distributed bool) bool {
	_, section, found := strings.Cut(output, header)
	if !found || distributed && !pytestCaptures.MatchString(section) {
		return false
	}
	pending := false
	for _, line := range strings.Split(section, "\n") {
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
