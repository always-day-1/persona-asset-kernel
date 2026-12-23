package redaction

import (
	"slices"
	"time"
)

// windowPlan collects the token windows one file contributes to the n-gram
// indexes. Single lines, adjacent pairs, 3-line windows and short-line blocks
// overlap almost entirely, and every one of them covers a stretch of the same
// token stream: the tokens of the file's non-blank lines in order. Each pass
// therefore only registers its stretch, and every window is hashed once, no
// matter how many passes cover it.
type windowPlan struct {
	toks []string
	// weight[i] and size[i] are the code weight and byte length of toks[:i].
	weight []int32
	size   []int32
	// lineTok[k] is the first token of the k-th non-blank line.
	lineTok []int32

	line, code, text passReach
}

// passReach holds, per start token, the furthest end of a stretch that begins
// there. A window [s, e) lies inside some stretch exactly when the furthest
// end among stretches starting at or before s reaches e.
type passReach []int32

func (r passReach) cover(from, to int32) {
	if from < to && r[from] < to {
		r[from] = to
	}
}

// begin tokenizes the non-blank lines and forgets all registered stretches.
func (p *windowPlan) begin(lines []indexedLine) {
	p.toks = p.toks[:0]
	p.weight = append(p.weight[:0], 0)
	p.size = append(p.size[:0], 0)
	p.lineTok = p.lineTok[:0]
	var weight, size int32
	emit := func(tok string) {
		p.toks = append(p.toks, tok)
		weight += int32(tokenCodeWeight(tok))
		size += int32(len(tok))
		p.weight = append(p.weight, weight)
		p.size = append(p.size, size)
	}
	for i := range lines {
		if lines[i].raw == "" {
			continue
		}
		p.lineTok = append(p.lineTok, int32(len(p.toks)))
		tokenizeLowerAlnumCJKStream(lines[i].norm, emit)
	}
	p.lineTok = append(p.lineTok, int32(len(p.toks)))
	for _, r := range []*passReach{&p.line, &p.code, &p.text} {
		*r = slices.Grow((*r)[:0], len(p.toks)+1)[:len(p.toks)+1]
		clear(*r)
	}
}

// coverLines registers the stretch made of non-blank lines [from, to).
func (p *windowPlan) coverLines(r passReach, from, to int) {
	r.cover(p.lineTok[from], p.lineTok[to])
}

// tokens is the token count of the k-th non-blank line.
func (p *windowPlan) tokens(k int) int { return int(p.lineTok[k+1] - p.lineTok[k]) }

// Joined weights a code window needs: a lone line is held to a slightly lower
// bar than lines joined together. textMinJoined is the bar of prose windows.
const (
	lineMinJoined = 30
	joinMinJoined = 32
	textMinJoined = 20
)

// hash adds every covered window to its set: width tokens for the code or data
// window, CodeAnchorTokenWindow for the anchors (nil disables them) and
// textWidth for prose. The code and anchor windows starting at one token share
// their leading bytes, so the longer hash continues the shorter one.
func (p *windowPlan) hash(width, textWidth int, code, anchors, text *hashSet) {
	var lineEnd, codeEnd, textEnd int32
	for s := range p.toks {
		lineEnd = max(lineEnd, p.line[s])
		codeEnd = max(codeEnd, p.code[s])
		textEnd = max(textEnd, p.text[s])

		short, long := 0, 0
		if e := s + CodeAnchorTokenWindow; anchors != nil && e <= int(max(lineEnd, codeEnd)) &&
			p.weight[e]-p.weight[s] >= codeAnchorMinWeight {
			short = CodeAnchorTokenWindow
		}
		if e := s + width; width > 0 {
			if e <= int(lineEnd) && p.weight[e]-p.weight[s] >= lineMinJoined ||
				e <= int(codeEnd) && p.weight[e]-p.weight[s] >= joinMinJoined {
				long = width
			}
		}
		switch {
		case short > 0 && long >= short:
			h := ngramHash(p.toks[s : s+short])
			anchors.add(h)
			code.add(ngramHashFrom(h, p.toks[s+short:s+long]))
		default:
			if short > 0 {
				anchors.add(ngramHash(p.toks[s : s+short]))
			}
			if long > 0 {
				code.add(ngramHash(p.toks[s : s+long]))
			}
		}
		if e := s + textWidth; text != nil && textWidth > 0 && e <= int(textEnd) &&
			p.size[e]-p.size[s] >= textMinJoined {
			text.add(ngramHash(p.toks[s:e]))
		}
	}
	clear(p.toks) // do not pin the file's text until the next file
}

// timed adds the time since start to the tokenize/hash total.
func (x *textIndexer) timed(start time.Time) {
	x.tokenizeNs += time.Since(start).Nanoseconds()
}
