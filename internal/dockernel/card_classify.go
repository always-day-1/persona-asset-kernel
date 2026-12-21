package dockernel

import (
	"strings"
)

// VisualCardClassification separates the markup that the legacy card counter
// folds into one number. Only CompleteCards is a count of self-contained
// visual cards; the other fields are element counts with their own meaning and
// must never be reported as cards. All fields are plain integers.
type VisualCardClassification struct {
	// CompleteCards counts outermost single-visual units: a standalone svg or
	// html block, a figure holding a visual, or a div wrapping exactly one
	// visual unit. A multi-visual layout div contributes its inner cards only.
	CompleteCards int `json:"complete_cards"`
	// SVGElements counts outermost svg elements wherever they appear.
	SVGElements int `json:"svg_elements"`
	// HTMLContainers counts outermost html elements wherever they appear.
	HTMLContainers int `json:"html_containers"`
	// FigureElements counts outermost figure containers outside svg/html.
	FigureElements int `json:"figure_elements"`
	// Images counts img elements and Markdown images.
	Images int `json:"images"`
	// StyledNodes counts elements with a style attribute that hold no visual
	// unit: decoration, layout or text boxes, not cards.
	StyledNodes int `json:"styled_nodes"`
	// VisualFigureCards counts figure card wrappers: a figure whose class
	// list holds the visual-card token and that carries a non-empty
	// data-card or data-card-type attribute. A plain figure (with or without
	// figcaption) is no figure card.
	VisualFigureCards int `json:"visual_figure_cards"`
	// StandaloneSVGCards counts explicitly closed outermost svg elements that
	// are not inside a figure card wrapper.
	StandaloneSVGCards int `json:"standalone_svg_cards"`
}

// Add accumulates another section's classification.
func (c VisualCardClassification) Add(o VisualCardClassification) VisualCardClassification {
	c.CompleteCards += o.CompleteCards
	c.SVGElements += o.SVGElements
	c.HTMLContainers += o.HTMLContainers
	c.FigureElements += o.FigureElements
	c.Images += o.Images
	c.StyledNodes += o.StyledNodes
	c.VisualFigureCards += o.VisualFigureCards
	c.StandaloneSVGCards += o.StandaloneSVGCards
	return c
}

// ClassifyVisualCards classifies the unfenced, visible markup of one section
// body. It reuses the card markup tree so CompleteCards agrees with the
// structural selector, while the legacy styled-div regex path is reported
// separately as StyledNodes instead of being counted as cards. Commented-out
// and hidden markup is removed first and counts as nothing.
func ClassifyVisualCards(body string) VisualCardClassification {
	src := visibleMarkup(stripFencedBlocks(body))
	elements := parseMarkupElements(src)
	complete, _ := collectVisualCardSpans(elements, src)
	out := VisualCardClassification{CompleteCards: complete}
	memo := make(map[*markupElement]int)
	var walk func([]*markupElement, bool)
	walk = func(els []*markupElement, insideAtomic bool) {
		for _, el := range els {
			switch el.name {
			case "svg":
				if !insideAtomic {
					out.SVGElements++
				}
				walk(el.children, true)
				continue
			case "html":
				if !insideAtomic {
					out.HTMLContainers++
				}
				walk(el.children, true)
				continue
			case "img":
				out.Images++
			}
			if !insideAtomic && el.name != "img" && hasStyleAttribute(src[el.start:el.openEnd]) && visualUnitCount(el, src, memo) == 0 {
				out.StyledNodes++
			}
			walk(el.children, insideAtomic)
		}
	}
	walk(elements, false)
	out.Images += len(markdownImageMarkup.FindAllStringIndex(src, -1))
	out.FigureElements = countOutermostFigures(elements)
	out.VisualFigureCards, out.StandaloneSVGCards = countFigureAndSVGCards(elements, src)
	return out
}

// countFigureAndSVGCards splits cards the way a structural reviewer does:
// every figure card wrapper counts once, and a closed svg counts as a
// standalone card only outside such a wrapper. Nested svg elements belong to
// their outermost svg.
func countFigureAndSVGCards(els []*markupElement, src string) (figures, svgs int) {
	var walk func([]*markupElement, bool, bool)
	walk = func(els []*markupElement, inFigureCard, inSVG bool) {
		for _, el := range els {
			switch el.name {
			case "figure":
				if isFigureCard(src[el.start:el.openEnd]) && (el.selfClosing || explicitlyClosed(el, src)) {
					figures++
					walk(el.children, true, inSVG)
					continue
				}
			case "svg":
				if !inFigureCard && !inSVG && !el.selfClosing && explicitlyClosed(el, src) {
					svgs++
				}
				walk(el.children, inFigureCard, true)
				continue
			}
			walk(el.children, inFigureCard, inSVG)
		}
	}
	walk(els, false, false)
	return figures, svgs
}

// isFigureCard reports a figure open tag with the visual-card class token and
// a non-empty data-card or data-card-type attribute.
func isFigureCard(openTag string) bool {
	attrs := markupAttributes(openTag)
	if attrs["data-card"] == "" && attrs["data-card-type"] == "" {
		return false
	}
	for _, token := range strings.Fields(attrs["class"]) {
		if token == "visual-card" {
			return true
		}
	}
	return false
}

// explicitlyClosed reports an element ended by its own closing tag rather
// than implicitly by an ancestor's close or the end of input.
func explicitlyClosed(el *markupElement, src string) bool {
	if el.closeStart < 0 || el.closeStart >= len(src) {
		return false
	}
	end := min(len(src), el.closeStart+2+len(el.name))
	return strings.EqualFold(src[el.closeStart:end], "</"+el.name)
}

// countOutermostFigures counts figure elements that are neither nested in
// another figure nor inside an atomic svg or html element.
func countOutermostFigures(els []*markupElement) int {
	n := 0
	for _, el := range els {
		switch el.name {
		case "figure":
			n++
		case "svg", "html":
		default:
			n += countOutermostFigures(el.children)
		}
	}
	return n
}

func hasStyleAttribute(openTag string) bool {
	lower := strings.ToLower(openTag)
	for i := strings.Index(lower, "style"); i >= 0; {
		before := byte(' ')
		if i > 0 {
			before = lower[i-1]
		}
		rest := strings.TrimLeft(lower[i+len("style"):], " \t\r\n")
		if (before == ' ' || before == '\t' || before == '\n' || before == '\r') && strings.HasPrefix(rest, "=") {
			return true
		}
		next := strings.Index(lower[i+1:], "style")
		if next < 0 {
			break
		}
		i += 1 + next
	}
	return false
}

// stripFencedBlocks drops ``` and ~~~ fenced blocks so example markup inside
// code fences is never classified.
func stripFencedBlocks(body string) string {
	lines := strings.Split(body, "\n")
	kept := lines[:0]
	fence := ""
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if fence != "" {
			if strings.HasPrefix(trimmed, fence) {
				fence = ""
			}
			continue
		}
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			fence = trimmed[:3]
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

// visibleMarkup drops what a reader never sees before anything is counted:
// HTML comments (an unterminated comment hides the rest, as in a browser) and
// whole elements that are hidden, display:none, visibility:hidden/collapse or
// inert template content.
func visibleMarkup(src string) string {
	src = stripHTMLComments(src)
	var spans []markupSpan
	var walk func([]*markupElement)
	walk = func(els []*markupElement) {
		for _, el := range els {
			if el.name == "template" || markupHidden(src[el.start:el.openEnd]) {
				spans = append(spans, markupSpan{el.start, el.end})
				continue
			}
			walk(el.children)
		}
	}
	walk(parseMarkupElements(src))
	return removeMarkupSpans(src, spans)
}

func stripHTMLComments(src string) string {
	var b strings.Builder
	for {
		i := strings.Index(src, "<!--")
		if i < 0 {
			b.WriteString(src)
			return b.String()
		}
		b.WriteString(src[:i])
		end := strings.Index(src[i+4:], "-->")
		if end < 0 {
			return b.String()
		}
		src = src[i+4+end+3:]
	}
}

// markupHidden reports whether an open tag hides its element: a hidden
// attribute, or an inline style with display:none or visibility:hidden or
// visibility:collapse (case and whitespace insensitive).
func markupHidden(openTag string) bool {
	attrs := markupAttributes(openTag)
	if _, ok := attrs["hidden"]; ok {
		return true
	}
	style := strings.Join(strings.Fields(strings.ToLower(attrs["style"])), "")
	return strings.Contains(style, "display:none") || strings.Contains(style, "visibility:hidden") || strings.Contains(style, "visibility:collapse")
}

// markupAttributes parses the attributes of one open tag: lower-cased names,
// double-quoted, single-quoted, unquoted or empty values; the first
// occurrence of a name wins.
func markupAttributes(openTag string) map[string]string {
	s := strings.TrimSuffix(strings.TrimPrefix(openTag, "<"), ">")
	i := 0
	for i < len(s) && !isMarkupNameSpace(s[i]) {
		i++
	}
	attrs := map[string]string{}
	for i < len(s) {
		if isMarkupNameSpace(s[i]) || s[i] == '=' {
			i++
			continue
		}
		start := i
		for i < len(s) && !isMarkupNameSpace(s[i]) && s[i] != '=' {
			i++
		}
		name := strings.ToLower(s[start:i])
		j := i
		for j < len(s) && isMarkupSpace(s[j]) {
			j++
		}
		value := ""
		if j < len(s) && s[j] == '=' {
			j++
			for j < len(s) && isMarkupSpace(s[j]) {
				j++
			}
			if j < len(s) && (s[j] == '"' || s[j] == '\'') {
				quote := s[j]
				j++
				end := strings.IndexByte(s[j:], quote)
				if end < 0 {
					end = len(s) - j
				}
				value = s[j : j+end]
				j = min(len(s), j+end+1)
			} else {
				vs := j
				for j < len(s) && !isMarkupSpace(s[j]) {
					j++
				}
				value = s[vs:j]
			}
			i = j
		}
		if _, seen := attrs[name]; !seen {
			attrs[name] = value
		}
	}
	return attrs
}

func isMarkupSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n'
}
