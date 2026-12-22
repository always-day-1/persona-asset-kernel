package llm

import (
	"encoding/json"
	"regexp"
	"strings"
)

// The log of each framework is read by its own rules, because a line that
// opens a record in one is plain text in another: go test as events, whether
// printed with -v or -json, and pytest by the records of its summary.

// goEvent is one step of a go test run, as go test -json reports it.
type goEvent struct {
	Action, Package, ImportPath, Test, Output string
	decoded                                   bool // read from -json, not derived from -v
}

// goLogContinued indents every line of a log message after its first.
const goLogContinued = "        "

var (
	goActions = regexp.MustCompile(`^(?:start|run|pause|cont|pass|bench|fail|output|skip|attr|artifacts|build-output|build-fail)$`)
	// goMark is a marker of go test -v, which always ends its line.
	goMark = regexp.MustCompile(`(?:=== (RUN|PAUSE|CONT|NAME) +(\S+)|--- (PASS|FAIL|SKIP): (\S+) \(\d+\.\d+s\))\s*$`)
	// goLogLocation is the source position before a log message.
	goLogLocation = regexp.MustCompile(`( {4})\S+\.go:\d+: `)

	// pytestSkipRecord opens a skip of the summary, folded or by test.
	pytestSkipRecord  = regexp.MustCompile(`(?m)^(?:SUBSKIPPED.*|SKIPPED) (?:\[\d+\] |\S+::)`)
	pytestQuiet       = regexp.MustCompile(`(?m)^\d+ (?:passed|failed|skipped|errors?|xfailed|xpassed|deselected)\b.* in [0-9.]+s`)
	pytestClosing     = regexp.MustCompile(pytestSummary.String() + "|" + pytestQuiet.String())
	pytestSummaryHead = regexp.MustCompile(`(?m)^=+ short test summary info =+$`)
	// pytestRecords has the -r letter that prints each other summary record, by
	// its first word, and the name of that outcome in the closing line.
	pytestRecords = map[string][2]string{"PASSED": {"p", "passed"}, "FAILED": {"f", "failed"}, "ERROR": {"E", "error"}, "XFAIL": {"x", "xfailed"}, "XPASS": {"X", "xpassed"}}
)

// goEvents decodes the events of go test -json. Every other line is read as
// go test -v, whose markers name the test that the following output belongs to.
func goEvents(output string) (events []goEvent) {
	test, ended, logging := "", false, false
	for _, line := range strings.SplitAfter(output, "\n") {
		var event goEvent
		if strings.HasPrefix(line, "{") && json.Unmarshal([]byte(line), &event) == nil && goActions.MatchString(event.Action) && event.Package+event.ImportPath != "" {
			event.Output, event.decoded = ansiEscapeRX.ReplaceAllString(event.Output, ""), true
			events = append(events, event)
			continue
		}
		m := goMark.FindStringSubmatch(line)
		before := line // the output, possibly unterminated, that precedes a marker
		if m != nil {
			before = line[:len(line)-len(m[0])]
			// A log message may quote a marker, on its first line or on a
			// continuation line, indented deeper than the result of that test.
			quoted := logging && strings.HasPrefix(before, goLogContinued) && (m[1] != "" || len(before) > 4*strings.Count(m[4], "/"))
			if quoted || goLogLocation.MatchString(before) {
				before, m = line, nil
			}
		}
		event = goEvent{Action: "output", Test: test, Output: before}
		if ended && !strings.HasPrefix(line, " ") { // go before 1.14 logs below the result
			event.Test = ""
		}
		events = append(events, event)
		if m != nil {
			test, ended = m[2]+m[4], m[3] != ""
			events = append(events, goEvent{Action: strings.ToLower(m[1] + m[3]), Test: test, Output: m[0]})
		}
		logging = goLogLocation.MatchString(before) || logging && m == nil && strings.HasPrefix(line, goLogContinued)
	}
	return events
}

// goLog returns what a run printed, package by package and without source
// positions, and whether the name or the log of a skipped test names a database,
// in any wording. JSON keys, package and file names are never part of it.
func goLog(events []goEvent) (text string, skipNamesDB bool) {
	type key struct{ pkg, test string }
	var packages []string
	printed, logs, skipped := map[string]*strings.Builder{}, map[key]*strings.Builder{}, map[key]bool{}
	settle := func(k key) {
		if skipped[k] {
			skipNamesDB = skipNamesDB || dbNamed.MatchString(k.test) || logs[k] != nil && dbNamed.MatchString(goLogLocation.ReplaceAllString(logs[k].String(), "$1"))
		}
		delete(logs, k)
		delete(skipped, k)
	}
	for _, event := range events {
		k := key{event.Package + event.ImportPath, event.Test}
		if printed[k.pkg] == nil {
			printed[k.pkg] = &strings.Builder{}
			packages = append(packages, k.pkg)
		}
		printed[k.pkg].WriteString(event.Output)
		if k.test == "" {
			continue
		}
		switch event.Action {
		case "run": // the same name in another package or -count round
			settle(k)
		case "skip":
			skipped[k] = true
		case "output":
			if logs[k] == nil {
				logs[k] = &strings.Builder{}
			}
			logs[k].WriteString(event.Output)
		}
	}
	for k := range skipped {
		settle(k)
	}
	for _, pkg := range packages {
		text += printed[pkg].String() + "\n"
	}
	return goLogLocation.ReplaceAllString(text, "$1"), skipNamesDB
}

// pytestRun is the end of one pytest run: the records of its summary, with
// their header if it was printed, and the closing line that counts them.
type pytestRun struct{ records, closing string }

// pytestSummaries returns the runs in an output. What tests print comes before
// the header, and a skip reason may copy a header or a closing line. So a
// single direct call has one summary, from its first header to the last closing
// line, and no records without one; otherwise every header may start another run.
func pytestSummaries(output string, direct bool) (runs []pytestRun) {
	starts := []int{0}
	for _, at := range pytestSummaryHead.FindAllStringIndex(output, -1) {
		starts = append(starts, at[0])
	}
	headless := len(starts) == 1
	if direct && !headless {
		starts = starts[1:2]
	}
	for i, start := range starts {
		part := output[start:]
		if i+1 < len(starts) {
			part = output[start:starts[i+1]]
		}
		run := pytestRun{records: part}
		if closings := pytestClosing.FindAllStringIndex(part, -1); closings != nil {
			last := closings[len(closings)-1]
			run = pytestRun{part[:last[0]], part[last[0]:last[1]]}
		}
		if direct && headless {
			run.records = ""
		}
		runs = append(runs, run)
	}
	return runs
}

// countWords returns the count of each outcome in a closing line.
func countWords(closing string) map[string]int {
	counts := map[string]int{}
	for _, m := range countWord.FindAllStringSubmatch(closing, -1) {
		counts[strings.TrimSuffix(m[2], "s")] += atoiOrZero(m[1])
	}
	return counts
}

// pytestSkipNamesDB reports whether a skip reason in a pytest summary names a
// database. Reasons are printed raw, so any line after the first skip may
// continue one, however much it looks like another record. pytest prints one
// record for each counted outcome that -r asks for, in the order of its letters:
// lines are records only when reported has their letter and there are exactly as
// many as the closing line counted. One more, and any of them may be forged.
func pytestSkipNamesDB(output, reported string, direct bool) bool {
	firstWord := func(line string) string { word, _, _ := strings.Cut(line, " "); return word }
	for _, run := range pytestSummaries(output, direct) {
		first := pytestSkipRecord.FindStringIndex(run.records)
		if first == nil {
			continue
		}
		opened := map[string]int{} // lines opening like a record, by outcome
		for _, line := range strings.Split(run.records, "\n") {
			opened[pytestRecords[firstWord(line)][1]]++
		}
		counts := countWords(run.closing)
		for _, line := range strings.Split(run.records[first[0]:], "\n") {
			record, known := pytestRecords[firstWord(line)]
			real := known && strings.Contains(reported, record[0]) && opened[record[1]] == counts[record[1]]
			if !real && dbNamed.MatchString(line) {
				return true
			}
		}
	}
	return false
}
