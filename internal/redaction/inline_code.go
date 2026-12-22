package redaction

import (
	"regexp"
	"strings"
)

// controlBlockMaxHead bounds the condition read in front of a block.
const controlBlockMaxHead = 240

var (
	// blockStatementRX matches a brace directly followed by a statement: a
	// jump, an assignment or a call. CSS, JSON, sets and placeholders such as
	// {name} start differently.
	blockStatementRX = regexp.MustCompile(`\{\s*(?:(?:return|break|continue|throw|panic|goto)\b|[A-Za-z_$][\w$.\[\]]*\s*(?:[-+*/%|&^]?=[^=>]|\+\+|--|\())`)
	// controlHeadRX matches a loop or branch whose condition compares or
	// combines values. A lone angle bracket needs spaces, markup has none.
	controlHeadRX = regexp.MustCompile(`\b(?:if|while|for)\b.*(?:&&|\|\||[=!<>]=|\s[<>]\s)`)
)

// controlBlockCount counts branches and loops written as code, such as
// "if count >= limit && !trusted { review = true }". They are source whatever
// the names in them are, so the rule needs no index.
func controlBlockCount(s string) int {
	if !strings.Contains(s, "{") {
		return 0
	}
	n := 0
	for _, loc := range blockStatementRX.FindAllStringIndex(s, -1) {
		head := s[max(0, loc[0]-controlBlockMaxHead):loc[0]]
		head = head[strings.LastIndexAny(head, "\n{}")+1:]
		if controlHeadRX.MatchString(head) {
			n++
		}
	}
	return n
}

// inlineCodeCount counts code statements quoted in s.
func inlineCodeCount(s string) int {
	return len(inlineCodeStmtRX.FindAllStringIndex(s, -1)) + controlBlockCount(s)
}
