package repokernel

import (
	"bytes"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
)

var (
	goDiagnostic   = regexp.MustCompile(`^(?:vet: )?(?:\./)?([A-Za-z0-9_./-]+\.go):([1-9][0-9]{0,6}):([1-9][0-9]{0,5}): (?:missing return|too many return values|not enough return values|unreachable code|missing function body|undefined: ([a-zA-Z_][a-zA-Z_0-9]{0,63}))$`)
	makeDiagnostic = regexp.MustCompile(`^make: \*\*\* \[(Makefile|makefile|GNUmakefile):([1-9][0-9]{0,6}): ([a-zA-Z0-9_-]+)\] Error [1-9][0-9]{0,2}$`)
)

func gateDiagnostic(argv []string, snap *wtSnapshot, stderr, status string) string {
	for _, line := range strings.Split(stderr, "\n") {
		if len(line) == 0 || len(line) > receipt.MaxDiagnosticBytes {
			continue
		}
		switch argv[0] {
		case "go":
			match := goDiagnostic.FindStringSubmatch(line)
			if match == nil {
				continue
			}
			text := snap.sourceLine(match[1], match[2])
			column, _ := strconv.Atoi(match[3])
			if column > len(text)+1 || text == nil || match[4] != "" && !bytes.HasPrefix(text[column-1:], []byte(match[4])) {
				continue
			}
		case "make":
			match := makeDiagnostic.FindStringSubmatch(line)
			if match == nil || match[3] != argv[1] || snap.sourceLine(match[1], match[2]) == nil {
				continue
			}
		case "npm":
			script := "test"
			if argv[1] == "run" {
				script = argv[2]
			}
			if line != `npm error Missing script: "`+script+`"` && line != `npm ERR! Missing script: "`+script+`"` {
				continue
			}
		case "pytest":
			target, ok := strings.CutPrefix(line, "ERROR: file or directory not found: ")
			if !ok || !slices.Contains(argv[1:], target) || strings.HasPrefix(target, "-") {
				continue
			}
		default:
			continue
		}
		return receipt.CleanDiagnostic(line)
	}
	return receipt.CleanDiagnostic(status)
}

func (snap *wtSnapshot) sourceLine(path, number string) []byte {
	text := snap.files[path].data
	line, _ := strconv.Atoi(number)
	for ; line > 1; line-- {
		index := bytes.IndexByte(text, '\n')
		if index < 0 {
			return nil
		}
		text = text[index+1:]
	}
	if index := bytes.IndexByte(text, '\n'); index >= 0 {
		return text[:index]
	}
	return text
}
