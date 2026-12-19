package dockernel

import (
	"regexp"
	"sort"
	"strings"
)

// markdownImageMarkup counts Markdown images inside an HTML card container.
var markdownImageMarkup = regexp.MustCompile(`!\[[^\]]*\]\([^)]+\)`)

var voidMarkupTags = map[string]bool{
	"area": true, "base": true, "br": true, "col": true, "embed": true,
	"hr": true, "img": true, "input": true, "link": true, "meta": true,
	"param": true, "source": true, "track": true, "wbr": true,
}

// markupElement is the small HTML element tree needed to distinguish a card
// wrapper from its title/subtitle decorations. It deliberately ignores the
// full HTML5 parsing rules; generated document cards are well-formed enough
// for matching same-tag closing tokens, and malformed markup simply falls
// back to the legacy regex counting path for whatever was not selected.
type markupElement struct {
	name            string
	start, openEnd  int
	closeStart, end int
	selfClosing     bool
	children        []*markupElement
}

type markupSpan struct {
	start, end int
}

func parseMarkupElements(src string) []*markupElement {
	root := &markupElement{name: "#root", closeStart: -1, end: len(src)}
	stack := []*markupElement{root}
	for pos := 0; pos < len(src); {
		rel := strings.IndexByte(src[pos:], '<')
		if rel < 0 {
			break
		}
		start := pos + rel
		if strings.HasPrefix(src[start:], "<!--") {
			if end := strings.Index(src[start+4:], "-->"); end >= 0 {
				pos = start + 4 + end + 3
			} else {
				break
			}
			continue
		}
		if strings.HasPrefix(src[start:], "<![CDATA[") {
			if end := strings.Index(src[start+9:], "]]>"); end >= 0 {
				pos = start + 9 + end + 3
			} else {
				break
			}
			continue
		}
		if strings.HasPrefix(src[start:], "<!") || strings.HasPrefix(src[start:], "<?") {
			if end := strings.IndexByte(src[start:], '>'); end >= 0 {
				pos = start + end + 1
			} else {
				break
			}
			continue
		}
		openEnd := markupTagEnd(src, start)
		if openEnd < 0 {
			break
		}
		name, closing, selfClosing, ok := parseMarkupTag(src[start:openEnd])
		if !ok {
			pos = openEnd
			continue
		}
		if closing {
			match := -1
			for i := len(stack) - 1; i > 0; i-- {
				if stack[i].name == name {
					match = i
					break
				}
			}
			if match >= 0 {
				for i := match; i < len(stack); i++ {
					el := stack[i]
					if el.closeStart < 0 {
						el.closeStart = start
						el.end = start
					}
				}
				el := stack[match]
				el.closeStart = start
				el.end = openEnd
				stack = stack[:match]
			}
			pos = openEnd
			continue
		}

		el := &markupElement{
			name: name, start: start, openEnd: openEnd,
			closeStart: -1, end: len(src), selfClosing: selfClosing || voidMarkupTags[name],
		}
		parent := stack[len(stack)-1]
		parent.children = append(parent.children, el)
		if el.selfClosing {
			el.end = openEnd
		} else {
			stack = append(stack, el)
		}
		pos = openEnd
	}
	return root.children
}

func markupTagEnd(src string, start int) int {
	var quote byte
	for i := start + 1; i < len(src); i++ {
		switch c := src[i]; {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '>':
			return i + 1
		}
	}
	return -1
}

func parseMarkupTag(raw string) (name string, closing, selfClosing, ok bool) {
	if len(raw) < 3 || raw[0] != '<' || raw[len(raw)-1] != '>' {
		return "", false, false, false
	}
	body := strings.TrimSpace(raw[1 : len(raw)-1])
	if strings.HasPrefix(body, "/") {
		closing = true
		body = strings.TrimSpace(body[1:])
	}
	if body == "" {
		return "", false, false, false
	}
	if slash := strings.LastIndexByte(body, '/'); slash >= 0 && strings.TrimSpace(body[slash+1:]) == "" {
		selfClosing = true
		body = strings.TrimSpace(body[:slash])
	}
	end := 0
	for end < len(body) && !isMarkupNameSpace(body[end]) {
		end++
	}
	if end == 0 {
		return "", false, false, false
	}
	return strings.ToLower(body[:end]), closing, selfClosing, true
}

func isMarkupNameSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '/'
}

// visualUnitCount returns the number of atomic visual units in an element.
// html and svg are atomic even when they nest further markup; img and Markdown
// images count as one each. Text outside child elements is scanned separately
// so a nested Markdown image is not counted once per ancestor.
func visualUnitCount(el *markupElement, src string, memo map[*markupElement]int) int {
	if n, ok := memo[el]; ok {
		return n
	}
	switch el.name {
	case "html", "svg", "img":
		memo[el] = 1
		return 1
	}
	count := 0
	pos := el.openEnd
	closeAt := el.closeStart
	if closeAt < 0 || closeAt > len(src) {
		closeAt = len(src)
	}
	for _, child := range el.children {
		if child.start < pos || child.start > closeAt {
			continue
		}
		if child.start > pos {
			count += len(markdownImageMarkup.FindAllStringIndex(src[pos:child.start], -1))
		}
		count += visualUnitCount(child, src, memo)
		if child.end > pos {
			pos = child.end
		}
	}
	if closeAt > pos {
		count += len(markdownImageMarkup.FindAllStringIndex(src[pos:closeAt], -1))
	}
	memo[el] = count
	return count
}

// collectVisualCardSpans selects outermost single-visual wrappers and returns
// their full source spans for removal. A figure is one card. A div wrapping
// exactly one visual unit is likewise one card, regardless of nested title
// divs. A multi-visual div is only a layout grid: its own tags are suppressed
// and each inner card is selected independently. Non-visual divs are left for
// the legacy styled-div counting path.
func collectVisualCardSpans(elements []*markupElement, src string) (int, []markupSpan) {
	var spans []markupSpan
	memo := make(map[*markupElement]int)
	count := 0
	var walk func([]*markupElement)
	walk = func(els []*markupElement) {
		for _, el := range els {
			switch el.name {
			case "html", "svg":
				count++
				spans = append(spans, markupSpan{el.start, el.end})
			case "figure":
				if visualUnitCount(el, src, memo) > 0 {
					count++
					spans = append(spans, markupSpan{el.start, el.end})
				}
			case "div":
				units := visualUnitCount(el, src, memo)
				switch {
				case units == 1:
					count++
					spans = append(spans, markupSpan{el.start, el.end})
				case units > 1:
					spans = append(spans, markupSpan{el.start, el.openEnd})
					if el.closeStart >= 0 {
						spans = append(spans, markupSpan{el.closeStart, el.end})
					}
					walk(el.children)
				}
			default:
				walk(el.children)
			}
		}
	}
	walk(elements)
	return count, spans
}

func removeMarkupSpans(src string, spans []markupSpan) string {
	if len(spans) == 0 {
		return src
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start == spans[j].start {
			return spans[i].end > spans[j].end
		}
		return spans[i].start < spans[j].start
	})
	var b strings.Builder
	pos := 0
	for _, sp := range spans {
		start, end := sp.start, sp.end
		if start < pos {
			if end <= pos {
				continue
			}
			start = pos
		}
		if start > len(src) || end <= start {
			continue
		}
		if end > len(src) {
			end = len(src)
		}
		b.WriteString(src[pos:start])
		pos = end
	}
	b.WriteString(src[pos:])
	return b.String()
}

func countUnfencedCards(src string) int {
	visualCards, spans := collectVisualCardSpans(parseMarkupElements(src), src)
	remainder := removeMarkupSpans(src, spans)

	blockMatches := cardBlockMarkup.FindAllStringIndex(remainder, -1)
	cards := visualCards + len(blockMatches)
	remainder = cardBlockMarkup.ReplaceAllString(remainder, "")
	cards += len(inlineCardMarkup.FindAllStringIndex(remainder, -1))
	return cards
}
