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
	// assignmentsRX matches entries that all read as assignments, however they
	// are spaced: busy=true, left-=1. A unit, a version, a time or two words
	// in a row are values of a log line only.
	assignmentsRX = regexp.MustCompile(`^\s*` + assignEntry + `(?:(?:\s*[,;]\s*|\s+)` + assignEntry + `)*\s*[,;]?\s*$`)
	// foreignLabelRX matches what no language reads as an assignment: a
	// matcher in front of a string, or one number with a unit.
	foreignLabelRX = regexp.MustCompile(`^\s*[\w.]+\s*(?:=~\s*""|=\s*[-+]?\d[\d.]*` + labelUnit + `\s*$)`)
	// quotedLabelRX matches a single region = "west", emptied.
	quotedLabelRX = regexp.MustCompile(`^\s*[\w.]+\s*=\s*""\s*,?\s*$`)
	// metricTailRX matches a metric name in front of its selector. Names of
	// metrics are in snake case, which a field such as run.Hidden is not. The
	// one short name every Prometheus server has is up.
	metricTailRX = regexp.MustCompile(`(?:^|[\s(])(?:[A-Za-z]\w*[_:][\w:]*|up)$`)
	nameTailRX   = regexp.MustCompile(`(?:^|[^\w.$:!])[A-Za-z_:][\w:]*[ \t]*$`)
	// selectorRX matches a whole selector on its name: up{job="api"}[5m].
	selectorRX = regexp.MustCompile(`([A-Za-z_:][\w:]*)[ \t]*\{\s*` + matcherEntry + `(?:,\s*` + matcherEntry + `)*,?\s*\}(?:\[[\w:]+\])?`)
	// comparedRX matches a comparison behind a selector: {job="api"} == 0, or
	// {code="500"}[5m]) > 1. No language compares a block. A name on the right
	// needs a space, and a line starting with > is a quotation.
	comparedRX = regexp.MustCompile(`^(?:\[[\w:]+\])?[ \t)]*(?:[=!]=|[<>]=?)(?:[ \t]*[-+]?\.?\d|[ \t]+[A-Za-z_])`)
	// callEndRX matches the end of a call around a selector.
	callEndRX  = regexp.MustCompile(`^(?:\[[\w:]+\])?[ \t]*\)`)
	quantityRX = regexp.MustCompile(`^\d[\d.]*` + labelUnit + `$`)
	// quoteTailRX matches marks that quote the condition itself rather than a
	// value in it: `if a > b` `{ c = 1 }`, **if a > b** { c = 1 }.
	quoteTailRX = regexp.MustCompile("([\\w)\\]])(?:[`\"'*]\\s*)+$")
	letterRX    = regexp.MustCompile(`^\pL`)
)

const (
	labelEntry   = `[A-Za-z_][\w.\-]*\s*(?:=~|!~|!=|=)\s*(?:""|\[\]|[^\s"=;,(){}\[\]+*|&<>!?]+(?:[ \t]+[\w.:/%\-]+)*)\s*`
	labelUnit    = `(?:%|[mun]?s|min|[hd]|[KMGkmg]i?[Bb]?|[qr]ps)`
	compactEntry = `[A-Za-z_][\w.\-]*(?:=~|!~|!=|=)(?:""|\[\]|[^\s"=;,(){}\[\]+*|&<>!?]+)`

	matcherEntry = `[\w.]+\s*(?:=~|!~|!=|=)\s*(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')\s*`

	assignNumber  = `(?:0[xXbBoO][\da-fA-F_]+n?|(?:\d[\d_]*\.?\d*|\.\d+)(?:[eE]-?\d+)?[nfFuUlL]*)`
	assignName    = `[\pL_$][\pL\w$]*(?:\s*(?:\.|::|->)\s*#?[\pL_$][\pL\w$]*)*`
	assignOperand = `(?:""|\[\]|/(?:[^/\\\n]|\\.)+/[dgimsuvy]*|(?:[-~]\s*)*(?:` + assignNumber + `|` + assignName + `)(?:--)?)`
	assignValue   = `(?:(?:new|await|typeof|void|delete|yield)\s+)*` + assignOperand + `(?:(?:\s*[-/%^]\s*|\s+(?:as|in|instanceof|satisfies)\s+)` + assignOperand + `)*(?:[ \t]+//[^\n]*)?`
	assignEntry   = `[A-Za-z_][\w.]*\s*-?=\s*` + assignValue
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
		head = lastClause(joinSelectors(head))
		if controlHeadRX.MatchString(head) && isControlBlock(head, s[loc[0]+1:]) {
			n++
		}
	}
	return n
}

// lastClause returns the part of head no brace or line break separates from its
// end.
func lastClause(head string) string {
	return head[strings.LastIndexAny(head, "\n{}")+1:]
}

// joinSelectors drops the labels of selectors inside a condition, or their
// braces would hide it from the block: if n > 2 && up{job="api"} == 0 { c = 1 }.
func joinSelectors(head string) string {
	if !strings.Contains(head, "}") {
		return head
	}
	joined, last, inside := "", 0, false
	for _, loc := range selectorRX.FindAllStringSubmatchIndex(head, -1) {
		between := head[last:loc[3]]
		joined += between
		inside = inside && !strings.ContainsAny(between, "\n{}") || controlHeadRX.MatchString(lastClause(joined))
		if inside {
			joined += " "
		} else {
			joined += head[loc[3]:loc[1]]
		}
		last = loc[1]
	}
	return joined + head[last:]
}

// blockBody returns the text up to the closing brace, or all of it when the
// block is cut short, and the text behind the brace, with every string emptied.
func blockBody(s string) (body, rest string) {
	s = quotedRX.ReplaceAllString(s[:min(len(s), controlBlockMaxBody)], `""`)
	depth := 0
	for i := range len(s) {
		switch s[i] {
		case '{':
			depth++
		case '}':
			if depth--; depth < 0 {
				return s[:i], s[i+1:]
			}
		}
	}
	return s, ""
}

// isSelector reports whether body, a single label, selects series of the
// metric head ends with. The label alone could be an assignment, so either the
// name or the text behind the brace has to tell. In call, head ends inside
// parentheses, as in absent(up{job="api"}).
func isSelector(head, body, rest string, call bool) bool {
	switch {
	case !quotedLabelRX.MatchString(body) || !nameTailRX.MatchString(head):
		return false
	case metricTailRX.MatchString(head) || comparedRX.MatchString(rest):
		return true
	}
	return call && !strings.HasSuffix(head, " ") && callEndRX.MatchString(rest)
}

// isControlBlock decides whether head and the text behind its brace are a
// branch or loop.
func isControlBlock(head, block string) bool {
	body, rest := blockBody(block)
	list := labelListRX.MatchString(body)
	found, closed, call := false, false, false
	words := controlWordRX.FindAllStringIndex(head, -1)
	// The nearest word mostly decides. Only a list asks for parentheses too.
	for i := len(words) - 1; i >= 0 && (!found || list && !closed); i-- {
		if !controlHeadRX.MatchString(head[words[i][0]:]) {
			continue
		}
		cond := head[words[i][1]:]
		ok, c := readCondition(cond)
		if bare := quoteTailRX.ReplaceAllString(cond, "$1"); !ok && bare != cond {
			ok, c = readCondition(bare)
		}
		if ok {
			found, closed = true, closed || c
			call = call || strings.Count(cond, "(") > strings.Count(cond, ")")
		}
	}
	if !list && !anyLabelsRX.MatchString(body) {
		// Several statements are code whatever stands in front of them.
		return found || strings.Contains(body, ";") || strings.HasPrefix(strings.TrimLeft(body, " \t\r"), "\n")
	}
	assigns := assignmentsRX.MatchString(body)
	switch {
	case foreignLabelRX.MatchString(body):
		return false
	case !list && (strings.Contains(body, ";") || strings.Count(body, "=") > 1):
		// So are several assignments, unless a value among them is no code.
		return found || assigns
	case !found:
		return false
	case list:
		// JavaScript joins assignments with commas: if (a > b) { c = 1, d = 2 }.
		return closed && assigns
	}
	return !isSelector(head, body, rest, call)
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
	depth, start, first := 0, 0, 0
	for _, loc := range codeTokenRX.FindAllStringIndex(s, -1) {
		t := token{text: s[loc[0]:loc[1]]}
		c := t.text[0]
		switch {
		case strings.HasPrefix(t.text, "/*"):
			continue
		case depth == 0 && first > 0 && first == len(toks) && (t.text == "for" || t.text == "while" || t.text == "if"):
			// if (a > b) for (x of y): the parentheses to enclose start anew.
			t.operand, start, first = true, len(toks)+1, 0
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
	closed = at(start).text == "(" && first == len(toks)
	return true, closed
}

// inlineCodeCount counts code statements quoted in s.
func inlineCodeCount(s string) int {
	return len(inlineCodeStmtRX.FindAllStringIndex(s, -1)) + controlBlockCount(s)
}
