package redaction

import (
	"regexp"
	"strings"
)

const (
	// controlBlockMaxHead bounds the condition read in front of a block.
	controlBlockMaxHead = 240
	// controlBlockMaxBody bounds the block read to tell statements from labels.
	controlBlockMaxBody = 480
)

var (
	// blockStatementRX matches a brace directly followed by a statement: a
	// jump, an assignment or a call. CSS, JSON, sets and placeholders such as
	// {name} start differently.
	blockStatementRX = regexp.MustCompile(`\{\s*(?:(?:return|break|continue|throw|panic|goto)\b|[A-Za-z_$][\w$.\[\]]*\s*(?:[-+*/%|&^]?=[^=>]|\+\+|--|\())`)
	// controlHeadRX matches a loop or branch whose condition compares or
	// combines values. A lone angle bracket needs spaces, markup has none.
	controlHeadRX = regexp.MustCompile(`\b(?:if|while|for)\b.*(?:&&|\|\||[=!<>]=|\s[<>]\s)`)
	controlWordRX = regexp.MustCompile(`\b(?:if|while|for)\b`)

	// codeTokenRX splits a condition into comments, strings, numbers, names
	// and single punctuation characters.
	codeTokenRX = regexp.MustCompile(`/\*.*?\*/|[bfruL]?"(?:[^"\\]|\\.)*"|[bfru]?'(?:[^'\\]|\\.)*'|` + "`[^`]*`" + `|\d[\w.]*|[\pL_$][\pL\w$]*(?:'[a-z]+)?|\S`)
	quotedRX    = regexp.MustCompile(`"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|` + "`[^`]*`")

	// infixWords join two operands, prefixWords stand in front of one.
	infixWords  = wordSet("in of is as and or xor instanceof range else where")
	prefixWords = wordSet("let var const final mut ref await new typeof void delete not case return throw yield readonly unsigned signed struct move dyn unsafe")
	// openerWords may stand between a condition and its block.
	openerWords = wordSet("else do then try unsafe")

	// labelListRX matches entries such as retry=2, wait=5s with one separator:
	// a comma, or a space when nothing is spaced around the equals sign.
	labelListRX = regexp.MustCompile(`^\s*` + labelEntry + `(?:,\s*` + labelEntry + `)+,?\s*$|^[ \t]*` + compactEntry + `(?:[ \t]+` + compactEntry + `)+[ \t]*$`)
	// anyLabelsRX takes one entry too, and the separators of statements.
	anyLabelsRX = regexp.MustCompile(`^\s*` + labelEntry + `(?:[,;\n]\s*` + labelEntry + `)*[,;]?\s*$`)
	// foreignLabelRX matches one entry no language reads as an assignment: a
	// matcher operator, or a number with a unit.
	foreignLabelRX = regexp.MustCompile(`^\s*[\w.]+\s*(?:=~|=\s*[-+]?\d[\d.]*` + labelUnit + `\s*$)`)
	// unitRX finds such a number inside a list.
	unitRX = regexp.MustCompile(`=\s*[-+]?\d[\d.]*` + labelUnit + `\s*(?:,|$)`)
	// quotedLabelRX matches a single region="west", emptied.
	quotedLabelRX = regexp.MustCompile(`^[\w.]+=""$`)
	// metricTailRX matches a metric name in front of its selector. Names of
	// metrics are in snake case, which a field such as run.Hidden is not.
	metricTailRX = regexp.MustCompile(`(?:^|[\s(])[A-Za-z]\w*[_:][\w:]*$`)
	quantityRX   = regexp.MustCompile(`^\d[\d.]*` + labelUnit + `$`)
	// quoteTailRX matches marks that quote the condition itself rather than a
	// value in it: `if a > b` `{ c = 1 }`, **if a > b** { c = 1 }.
	quoteTailRX = regexp.MustCompile("([\\w)\\]])(?:[`\"'*]\\s*)+$")
	letterRX    = regexp.MustCompile(`^\pL`)
)

const (
	labelEntry   = `[A-Za-z_][\w.\-]*\s*(?:=~|!~|!=|=)\s*(?:""|\[\]|[^\s"=;,(){}\[\]+*|&<>!?]+(?:[ \t]+[\w.:/%\-]+)*)\s*`
	labelUnit    = `(?:%|[mun]?s|min|[hd]|[KMGkmg]i?[Bb]?|[qr]ps)`
	compactEntry = `[A-Za-z_][\w.\-]*(?:=~|!~|!=|=)(?:""|\[\]|[^\s"=;,(){}\[\]+*|&<>!?]+)`
)

// controlBlockCount counts branches and loops written as code, such as
// "if count >= limit && !trusted { review = true }". They are source whatever
// the names in them are, so the rule needs no index.
//
// A sentence can hold the same characters: "if status == 429 the log says
// {retry=2, wait=5s}". So the brace has to follow a condition rather than
// words, and its content must not be a list of labels.
func controlBlockCount(s string) int {
	if !strings.Contains(s, "{") {
		return 0
	}
	n := 0
	for _, loc := range blockStatementRX.FindAllStringIndex(s, -1) {
		head := s[max(0, loc[0]-controlBlockMaxHead):loc[0]]
		head = head[strings.LastIndexAny(head, "\n{}")+1:]
		if controlHeadRX.MatchString(head) && isControlBlock(head, blockBody(s[loc[0]+1:])) {
			n++
		}
	}
	return n
}

// blockBody returns the text up to the closing brace, or all of it when the
// block is cut short, with every string emptied.
func blockBody(s string) string {
	s = quotedRX.ReplaceAllString(s[:min(len(s), controlBlockMaxBody)], `""`)
	depth := 0
	for i := range len(s) {
		switch s[i] {
		case '{':
			depth++
		case '}':
			if depth--; depth < 0 {
				return s[:i]
			}
		}
	}
	return s
}

// isControlBlock decides whether head and body are a branch or loop.
func isControlBlock(head, body string) bool {
	found, closed := false, false
	for _, loc := range controlWordRX.FindAllStringIndex(head, -1) {
		if controlHeadRX.MatchString(head[loc[0]:]) {
			ok, c := readCondition(head[loc[1]:])
			if !ok {
				ok, c = readCondition(quoteTailRX.ReplaceAllString(head[loc[1]:], "$1"))
			}
			if ok {
				found, closed = true, closed || c
			}
		}
	}
	list := labelListRX.MatchString(body)
	if !list && !anyLabelsRX.MatchString(body) {
		// Several statements are code whatever stands in front of them.
		return found || strings.Contains(body, ";") || strings.HasPrefix(strings.TrimLeft(body, " \t\r"), "\n")
	}
	switch {
	case !found || foreignLabelRX.MatchString(body):
		return false
	case list:
		// JavaScript joins assignments with commas: if (a > b) { c = 1, d = 2 }.
		return closed && !unitRX.MatchString(body) && (strings.HasSuffix(head, ")") || strings.Contains(body, " = "))
	case !closed && quotedLabelRX.MatchString(body):
		// metric{region="west"}: a selector touches the name it belongs to.
		return !metricTailRX.MatchString(head)
	}
	return true
}

// readCondition reads the text between a control word and a brace. It reports
// whether that is a condition rather than a sentence, and whether parentheses
// enclose all of it.
func readCondition(s string) (ok, closed bool) {
	type token struct {
		text    string
		operand bool // a name, number or string, not a language word
		word    bool // a language word
		number  bool
	}
	var toks []token
	depth, first := 0, 0
	for _, loc := range codeTokenRX.FindAllStringIndex(s, -1) {
		t := token{text: s[loc[0]:loc[1]]}
		c := t.text[0]
		switch {
		case strings.HasPrefix(t.text, "/*"):
			continue
		case infixWords[t.text] || prefixWords[t.text] || openerWords[t.text] || t.text == "if" && depth > 0:
			t.word = true
		case c >= '0' && c <= '9':
			t.operand, t.number = true, true
			if quantityRX.MatchString(t.text) {
				return false, false // 200ms is prose
			}
		case c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || len(t.text) > 1:
			t.operand = true
			if c >= 0x80 && !letterRX.MatchString(t.text) {
				return false, false // punctuation of a sentence
			}
		case c == '(':
			depth++
		case c == ')':
			if depth--; depth == 0 && first == 0 {
				first = len(toks) + 1
			}
		case c == '%' && len(toks) > 0 && toks[len(toks)-1].number && s[loc[0]-1] != ' ' && (loc[1] == len(s) || s[loc[1]] == ' '):
			return false, false // and so is 5%
		case c == '.' && (loc[1] == len(s) || s[loc[1]] == ' '):
			return false, false // end of a sentence
		}
		toks = append(toks, t)
	}
	if len(toks) == 0 {
		return false, false
	}
	at := func(i int) token {
		if i < 0 || i >= len(toks) {
			return token{}
		}
		return toks[i]
	}
	for i, t := range toks {
		prev, next := at(i-1), at(i+1)
		if (t.text == "func" || t.text == "function" || t.text == "fn") && next.text == "(" {
			return true, false // a function literal has its own grammar
		}
		switch {
		case prev.number && (t.text == "in" || t.text == "of" || t.text == "is"):
			return false, false
		case t.operand && prev.operand:
			// Two names in a row declare a variable or they are prose.
			declared := toks[0].text == "(" && (next.text == ":" || next.text == "=" && at(i+2).text != "=")
			if !declared && at(i-2).text != "instanceof" {
				return false, false
			}
		case t.operand && i == len(toks)-1 && (prev.text == ")" || prev.text == "]"):
			return false, false
		}
	}
	last := toks[len(toks)-1]
	before := at(len(toks) - 2)
	switch {
	case last.word && !before.operand && before.text != ")" && before.text != "]":
		// Behind an operator, as in "got != in", the word is a name.
	case last.operand, last.text == ")", last.text == "]", openerWords[last.text]:
	case (last.text == "+" || last.text == "-") && before.text == last.text:
	case last.text == "?" && before.text == ")":
	case last.text == ";":
	default:
		return false, false // a block does not follow an operator
	}
	closed = toks[0].text == "(" && first == len(toks)
	return true, closed
}

// inlineCodeCount counts code statements quoted in s.
func inlineCodeCount(s string) int {
	return len(inlineCodeStmtRX.FindAllStringIndex(s, -1)) + controlBlockCount(s)
}
