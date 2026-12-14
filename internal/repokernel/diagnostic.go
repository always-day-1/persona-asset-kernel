package repokernel

import (
	"bytes"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
)

var (
	goDiagnostic   = regexp.MustCompile(`^(vet: )?(?:\./)?([A-Za-z0-9_][A-Za-z0-9_./-]*\.go):([1-9][0-9]{0,6}):(?:[1-9][0-9]{0,5}:)? (.*)$`)
	goUndefined    = regexp.MustCompile(`^undefined: ([A-Za-z_][A-Za-z0-9_]{0,63})$`)
	makeDiagnostic = regexp.MustCompile(`^make: \*\*\* \[(Makefile|makefile|GNUmakefile):([1-9][0-9]{0,6}): ([a-zA-Z0-9_-]+)\] Error [1-9][0-9]{0,2}$`)
	goTestFailure  = regexp.MustCompile(`(?m)^--- FAIL: `)
	pytestFailures = regexp.MustCompile(`(?m)^(?:=+ )?(?:.*\D)?([0-9]{1,6}) failed\b`)
	rustError      = regexp.MustCompile(`^error\[(E[0-9]{4})\]:`)
	rustLocation   = regexp.MustCompile(`^\s*--> (.+\.rs):([1-9][0-9]{0,6}):[0-9]+$`)
	rustFailures   = regexp.MustCompile(`^test result: FAILED\. [0-9]+ passed; ([0-9]{1,6}) failed;`)
	rustPanic      = regexp.MustCompile(`^thread .+ panicked at (.+\.rs):([1-9][0-9]{0,6}):[0-9]+:`)
	pythonFrame    = regexp.MustCompile(`^\s*File "([^"]+\.py)", line ([1-9][0-9]{0,6})`)
	pytestFrame    = regexp.MustCompile(`^([^\s:]+\.py):([1-9][0-9]{0,6}):`)
	unitFailures   = regexp.MustCompile(`(?m)^(?:FAIL|ERROR): `)
	nodeFrame      = regexp.MustCompile(`^\s*location: ['"]?(?:file://)?(.+\.[cm]?js):([1-9][0-9]{0,6}):[0-9]+['"]?$`)
	nodeFailures   = regexp.MustCompile(`^# fail ([1-9][0-9]{0,5})$`)
	tsError        = regexp.MustCompile(`^(.+\.tsx?)\(([1-9][0-9]{0,6}),[0-9]+\): error (TS[0-9]{4,5}):`)
	goRuleByPrefix = []struct{ prefix, code string }{
		{"missing return", "GO_MISSING_RETURN"},
		{"too many return values", "GO_TOO_MANY_RETURN_VALUES"},
		{"not enough return values", "GO_NOT_ENOUGH_RETURN_VALUES"},
		{"unreachable code", "GO_UNREACHABLE_CODE"},
		{"missing function body", "GO_MISSING_FUNCTION_BODY"},
		{"undefined: ", "GO_UNDEFINED"},
		{"syntax error", "GO_SYNTAX_ERROR"},
		{"cannot use", "GO_TYPE_MISMATCH"},
	}
	buildFiles = []string{"Makefile", "makefile", "GNUmakefile", "go.mod", "go.sum", "package.json", "pyproject.toml", "setup.py", "Cargo.toml", "Cargo.lock", "tsconfig.json"}
)

// gateDiagnostic reduces gate output to an abstract receipt.GateDiagnostic:
// category, preset, rule code, failed-test count and a location that exists
// in the judged snapshot. Message text and source lines stay in-domain.
func gateDiagnostic(gate string, argv []string, workdir string, snap *wtSnapshot, stdout, stderr string) *receipt.GateDiagnostic {
	d := &receipt.GateDiagnostic{Category: "EXIT", Gate: gate, RuleCode: "GATE_EXIT_NONZERO"}
	var fallback *receipt.GateDiagnostic
	locate := func(d *receipt.GateDiagnostic, rel, line string) bool {
		if strings.HasPrefix(rel, "/work/") {
			rel = strings.TrimPrefix(rel, "/work/")
		} else if path.IsAbs(rel) {
			return false
		} else {
			rel = path.Join(workdir, rel)
		}
		number, _ := strconv.Atoi(line)
		entry, ok := snap.files[rel]
		if !ok || !entry.exists || number <= 0 || number > bytes.Count(entry.data, []byte("\n"))+1 {
			return false
		}
		d.Path, d.Line, d.LocationClass = rel, number, locationClass(rel)
		return true
	}
	if argv[0] == "python3" && len(argv) >= 3 && argv[2] == "pytest" {
		argv = argv[2:]
	}
	pendingRust := ""
	for _, line := range strings.Split(stderr+"\n"+stdout, "\n") {
		if len(line) == 0 || len(line) > 4096 {
			continue
		}
		switch argv[0] {
		case "cargo":
			if match := rustPanic.FindStringSubmatch(line); match != nil && d.Line == 0 {
				locate(d, match[1], match[2])
			}
			switch {
			case strings.HasPrefix(line, "error[") || strings.HasPrefix(line, "error: "):
				pendingRust = "RUST_COMPILE_ERROR"
				if match := rustError.FindStringSubmatch(line); match != nil {
					pendingRust = "RUST_" + match[1]
					d.ErrorCount++
					if d.ErrorCount == 1 && d.Line == 0 {
						d.Category, d.RuleCode = "COMPILE", pendingRust
					}
				} else if d.Category == "EXIT" {
					d.Category, d.RuleCode = "BUILD", "CARGO_BUILD_FAILED"
					if strings.Contains(line, "no matching package") || strings.Contains(line, "failed to download") {
						d.RuleCode = "CARGO_OFFLINE_DEPENDENCY"
					}
				}
			case pendingRust != "" && d.Line == 0:
				if match := rustLocation.FindStringSubmatch(line); match != nil && locate(d, match[1], match[2]) {
					d.Category, d.RuleCode = "COMPILE", pendingRust
				}
			}
			if match := rustFailures.FindStringSubmatch(line); match != nil && d.Category != "COMPILE" {
				d.Category, d.RuleCode = "TEST", "RUST_TEST_FAILED"
				d.FailedTests, _ = strconv.Atoi(match[1])
			}
		case "node":
			if match := nodeFrame.FindStringSubmatch(line); match != nil && d.Line == 0 {
				locate(d, match[1], match[2])
			}
			if match := nodeFailures.FindStringSubmatch(line); match != nil {
				d.Category, d.RuleCode = "TEST", "NODE_TEST_FAILED"
				d.FailedTests, _ = strconv.Atoi(match[1])
			}
		case "tsc":
			if match := tsError.FindStringSubmatch(line); match != nil {
				d.ErrorCount++
				if d.Line == 0 {
					d.Category, d.RuleCode = "COMPILE", match[3]
					locate(d, match[1], match[2])
				}
			}
		case "go":
			match := goDiagnostic.FindStringSubmatch(line)
			if match == nil {
				continue
			}
			d.ErrorCount++
			if d.Line != 0 {
				continue
			}
			next := *d
			next.Category, next.RuleCode = "COMPILE", "GO_COMPILE_ERROR"
			if match[1] != "" || len(argv) > 1 && argv[1] == "vet" {
				next.Category, next.RuleCode = "VET", "GO_VET_FINDING"
			}
			for _, rule := range goRuleByPrefix {
				if strings.HasPrefix(match[4], rule.prefix) {
					next.RuleCode = rule.code
				}
			}
			// Prefer a finding located in the judged tree; otherwise keep
			// the first finding without a location.
			if located := locate(&next, match[2], match[3]); located {
				if symbol := goUndefined.FindStringSubmatch(match[4]); symbol != nil && bytes.Contains(snap.files[next.Path].data, []byte(symbol[1])) {
					next.Symbol = symbol[1]
				}
				d = &next
				continue
			}
			if fallback == nil {
				fallback = &next
			}
		case "make":
			match := makeDiagnostic.FindStringSubmatch(line)
			if match == nil || len(argv) < 2 || match[3] != argv[1] {
				continue
			}
			d.Category, d.RuleCode = "BUILD", "MAKE_TARGET_FAILED"
			locate(d, match[1], match[2])
			return d
		case "npm":
			script := "test"
			if len(argv) > 2 && argv[1] == "run" {
				script = argv[2]
			}
			if line == `npm error Missing script: "`+script+`"` || line == `npm ERR! Missing script: "`+script+`"` {
				d.Category, d.RuleCode = "SCRIPT_MISSING", "NPM_SCRIPT_MISSING"
				return d
			}
		case "pytest", "python3":
			if match := pythonFrame.FindStringSubmatch(line); match != nil {
				locate(d, match[1], match[2])
			} else if match := pytestFrame.FindStringSubmatch(line); match != nil && d.Line == 0 {
				locate(d, match[1], match[2])
			}
			target, ok := strings.CutPrefix(line, "ERROR: file or directory not found: ")
			if ok && slices.Contains(argv[1:], target) && !strings.HasPrefix(target, "-") {
				d.Category, d.RuleCode = "TARGET_MISSING", "PYTEST_TARGET_MISSING"
				return d
			}
		}
	}
	if d.Line == 0 && fallback != nil {
		fallback.ErrorCount = d.ErrorCount
		return fallback
	}
	switch argv[0] {
	case "go":
		if n := len(goTestFailure.FindAllStringIndex(stdout, -1)); n > 0 && d.ErrorCount == 0 {
			d.Category, d.RuleCode, d.FailedTests = "TEST", "GO_TEST_FAILED", n
		}
	case "pytest":
		if match := pytestFailures.FindStringSubmatch(stdout); match != nil {
			d.FailedTests, _ = strconv.Atoi(match[1])
			d.Category, d.RuleCode = "TEST", "PYTEST_FAILED"
		} else if d.Line > 0 {
			d.Category, d.RuleCode = "BUILD", "PYTEST_COLLECTION_ERROR"
		}
	case "python3":
		d.Category, d.RuleCode = "TEST", "UNITTEST_FAILED"
		d.FailedTests = len(unitFailures.FindAllStringIndex(stderr, -1))
	}
	return d
}

func locationClass(rel string) string {
	base := path.Base(rel)
	switch {
	case slices.Contains(buildFiles, base):
		return "BUILD_FILE"
	case strings.HasSuffix(base, "_test.go") || strings.HasPrefix(base, "test_") || strings.HasSuffix(base, "_test.py") ||
		strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") || strings.HasPrefix(rel, "tests/") || strings.Contains(rel, "/tests/"):
		return "TEST"
	}
	return "SOURCE"
}
