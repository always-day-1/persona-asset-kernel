package receipt

import (
	"math"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const MaxReviewFacts = 16

// ReviewRules is the closed rule_code vocabulary of review findings that may
// cross to L1. Any other code a reviewer emits is reported as OTHER.
const ReviewRules = "MISSING_VALIDATION|MISSING_AUTHORIZATION|NIL_DEREFERENCE|UNCHECKED_ERROR|WRONG_CONDITION|WRONG_RESULT|" +
	"STATE_INCONSISTENT|RACE_CONDITION|RESOURCE_LEAK|BOUNDARY_ERROR|INCOMPATIBLE_CHANGE|MISSING_TEST|DEAD_CODE|" +
	"PERFORMANCE_REGRESSION|INVARIANT_BROKEN|OTHER"

// ReviewRule maps a reviewer rule code onto ReviewRules.
func ReviewRule(code string) string {
	code = strings.ToUpper(strings.TrimSpace(code))
	if slices.Contains(strings.Split(ReviewRules, "|"), code) {
		return code
	}
	return "OTHER"
}

type ReviewFact struct {
	Path   string `json:"path"`
	Line   int    `json:"line"`
	Symbol string `json:"symbol,omitempty"`
	Fact   string `json:"fact"`
}

var (
	factText   = regexp.MustCompile(`^[\x{3400}-\x{9fff}A-Za-z0-9 _，、,。；：！？（）():.%+!?-]+$`)
	factWord   = regexp.MustCompile(`[\x{3400}-\x{9fff}]|[A-Za-z]{2,} +[A-Za-z0-9]`)
	factCode   = regexp.MustCompile(`(?i)\b(?:return|import|from|func|def|const|var|let|class|package|export|throw|yield|select|eval|exec|echo|sudo|curl|wget|chmod)\b|[a-z0-9_]\.[a-z]|[a-z]\.[0-9]|[0-9]+\.[0-9]+\.[0-9]+|[a-z_][a-z0-9_]*\(`)
	factSecret = regexp.MustCompile(`(?i)gh[pousr]_|github_pat_|(?:AKIA|ASIA)[A-Z0-9]{16}|(?:sk|xox[baprs]|[tu])-[a-z0-9_-]{8,}|eyJ[A-Za-z0-9_-]{6,}|bearer|(?:api|private)[_-]?key|(?:access|auth)[_-]?token|password|secret|[a-f0-9]{16,}|[0-9]{12,}|[a-z0-9_]{48,}`)
	factPath   = regexp.MustCompile(`^\.?[A-Za-z0-9_][A-Za-z0-9_+.-]*(?:/\.?[A-Za-z0-9_][A-Za-z0-9_+.-]*)*$`)
	factHost   = regexp.MustCompile(`(?i)[a-z0-9-]\.(?:com|net|org|io|cn|dev|corp|internal|local|cloud|lan)(?:/|$)|[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+`)
	// factFile is a file or dot-directory name an engineering fact may cite;
	// it is removed before the source-code check so handler.go or .pb.go read
	// as names, not member access.
	factFile = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_.-])(?:\.?[A-Za-z0-9_-]+)*\.(?:go|py|ts|tsx|js|mjs|rs|md|json|yaml|yml|proto|toml)\b`)
)

// ValidSymbolName reports whether name is one bare identifier.
func ValidSymbolName(name string) bool {
	return len(name) <= 64 && diagSymbol.MatchString(name) && !factSecret.MatchString(name)
}

func (item ReviewFact) Valid() bool {
	if item.Line <= 0 || item.Line >= 10_000_000 || len(item.Path) > 512 || !factPath.MatchString(item.Path) ||
		factHost.MatchString(item.Path) || factSecret.MatchString(item.Path) {
		return false
	}
	if item.Symbol != "" && (len(item.Symbol) > 96 || factSecret.MatchString(item.Symbol) || !diagSymbol.MatchString(item.Symbol)) {
		return false
	}
	text := item.Fact
	return utf8.RuneCountInString(text) <= 160 && text == strings.TrimSpace(text) &&
		factText.MatchString(text) && factWord.MatchString(text) && !factCode.MatchString(factFile.ReplaceAllString(text, " ")) &&
		!factHost.MatchString(text) && !factSecret.MatchString(text) && !containsLeakPattern(text) && !denseASCII(text)
}

// denseASCII flags separator-chopped high-entropy ASCII, the shape of source
// or encoded data split by commas to slip past phrase checks.
func denseASCII(text string) bool {
	var letters []rune
	tokens, separators, inToken := 0, 0, false
	for _, r := range text {
		ascii := r < utf8.RuneSelf && (unicode.IsLetter(r) || unicode.IsDigit(r))
		if ascii {
			letters = append(letters, unicode.ToLower(r))
			if !inToken {
				tokens++
			}
		} else if strings.ContainsRune(",，、;；:：|/", r) {
			separators++
		}
		inToken = ascii
	}
	if len(letters) < 24 || separators < 3 || tokens < 4 {
		return false
	}
	counts := map[rune]int{}
	for _, r := range letters {
		counts[r]++
	}
	entropy := 0.0
	for _, n := range counts {
		p := float64(n) / float64(len(letters))
		entropy -= p * math.Log2(p)
	}
	return entropy >= 3.9
}
