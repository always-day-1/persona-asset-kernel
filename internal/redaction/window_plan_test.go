package redaction

import (
	"fmt"
	"math/rand"
	"slices"
	"sort"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// passIndexer is the reference for windowPlan: it re-tokenizes and re-hashes
// the lines in every pass (single lines, pairs, 3-line windows, short-line
// blocks), which is what the index is defined to contain.
type passIndexer struct {
	textIndexer
	codeHasher codeDualChunkHasher
	runChunks  []string
}

// indexContents is everything one file added to the index.
func indexContents(ix *textIndexer) string {
	var out strings.Builder
	for _, set := range []*hashSet{ix.codeNgrams, ix.dataNgrams, ix.docNgrams, ix.proseNgrams, ix.anchorNgrams} {
		set.freeze()
		fmt.Fprintln(&out, set.values)
	}
	for _, sub := range []*substringIndex{ix.sourceSubstrings, ix.dataSubstrings} {
		sub.freeze()
		var all []string
		for _, bucket := range sub.byAnchor {
			all = append(all, bucket...)
		}
		sort.Strings(all)
		fmt.Fprintf(&out, "%q\n", all)
	}
	return out.String()
}

func emptyIndexer(width int) textIndexer {
	return textIndexer{
		codeWindow: width, docWindow: 18,
		codeNgrams: &hashSet{}, dataNgrams: &hashSet{}, docNgrams: &hashSet{},
		proseNgrams: &hashSet{}, anchorNgrams: &hashSet{},
		sourceSubstrings: &substringIndex{}, dataSubstrings: &substringIndex{},
	}
}

func TestWindowPlanMatchesSeparatePasses(t *testing.T) {
	frags := []string{
		"", "", "}", "{", "\t", "// 说明 the retry budget is shared", "# heading with words", "* note",
		"import foo", "package pay", "a = 1", "limitA: 13,", "限额 = 上限金额；", "x", "return nil",
		"func handleOrder(ctx context.Context) error {", "if err := run(ctx); err != nil { return err }",
		"plain prose line without any punctuation at all but long enough to count",
		"金额需要按照渠道重新核对之后才能进入下一个阶段继续处理", "\"k\": \"v\",", "αβ γ == δ", "K\u212a\xff = _y9",
	}
	rng := rand.New(rand.NewSource(7))
	sets := make([]int, 5)
	for round := 0; round < 1000; round++ {
		lines := make([]string, rng.Intn(30))
		if round%200 == 0 {
			lines = make([]string, 4*maxVerbatimLineWindows)
		}
		for i := range lines {
			words := make([]string, 1+rng.Intn(3))
			for j := range words {
				words[j] = frags[rng.Intn(len(frags))]
			}
			lines[i] = strings.Join(words, " ")
			if rng.Intn(3) == 0 {
				lines[i] += fmt.Sprint(" id_", rng.Intn(1000))
			}
		}
		content := strings.Join(lines, "\n")
		// Wider and narrower than the anchor window, and the default.
		width := []int{8, 8, 3, 6, 12}[round%5]
		label := []string{"a.go", "a.md"}[round/5%2]
		want, got := passIndexer{textIndexer: emptyIndexer(width)}, emptyIndexer(width)
		want.indexSource(label, content)
		got.indexSource(label, content)
		want.indexData(content)
		got.indexData(content)
		if w, g := indexContents(&want.textIndexer), indexContents(&got); w != g {
			t.Fatalf("width %d, %s: index differs for\n%s\nwant %s\ngot  %s", width, label, content, w, g)
		}
		for i, set := range []*hashSet{got.codeNgrams, got.dataNgrams, got.docNgrams, got.proseNgrams, got.anchorNgrams} {
			sets[i] += len(set.values)
		}
	}
	if slices.Contains(sets, 0) {
		t.Fatalf("an index stayed empty, nothing compared: %v", sets)
	}
}

type codeDualChunkHasher struct {
	primary ngramWindowHasher
	anchor  ngramWindowHasher
}

// scan consumes already-lowercase chunks and updates the configurable code
// window and the independent 6-token anchor window from one token scan. The
// two sets and thresholds remain separate. A nil anchor disables the second
// window (data files).
func (h *codeDualChunkHasher) scan(chunks []string, width, minJoined int, primary *hashSet, anchor *hashSet) {
	h.primary.begin(width, minJoined, primary)
	if anchor != nil {
		h.anchor.begin(CodeAnchorTokenWindow, codeAnchorMinWeight, anchor)
	}
	for _, chunk := range chunks {
		tokenizeLowerAlnumCJKStream(chunk, func(tok string) {
			weight := tokenCodeWeight(tok)
			h.primary.emitCode(tok, weight)
			if anchor != nil {
				h.anchor.emitCode(tok, weight)
			}
		})
	}
}

func (h *ngramWindowHasher) emitCode(tok string, weight int) {
	oldestWeight := 0
	if h.filled >= h.width && h.width > 0 {
		oldestWeight = tokenCodeWeight(h.ring[h.head])
	}
	h.emitWeight(tok, weight, oldestWeight)
}

func (x *passIndexer) hashCode(chunks []string, width, minJoined int, set, anchor *hashSet) {
	x.codeHasher.scan(chunks, width, minJoined, set, anchor)
}

func (x *passIndexer) indexSource(label string, content string) {
	isMarkdown := strings.HasSuffix(strings.ToLower(strings.TrimSpace(label)), ".md")
	lines := buildIndexedLines(content)
	x.indexSourceProseFingerprints(lines)
	for i := range lines {
		ln := &lines[i]
		if ln.raw == "" || ln.ignorable {
			continue
		}
		if len(ln.norm) >= 42 && ln.codePunct {
			x.sourceSubstrings.addWithArena(ln.norm, &x.arena)
			chunks := [1]string{ln.norm}
			x.hashCode(chunks[:], x.codeWindow, 30, x.codeNgrams, x.anchorNgrams)
		} else if isMarkdown && len(ln.norm) >= 42 {
			chunks := [1]string{ln.norm}
			x.hashText(chunks[:], x.docWindow, 20, x.docNgrams, true)
		}
	}
	for i := 0; i+1 < len(lines); i++ {
		l1, l2 := &lines[i], &lines[i+1]
		if l1.raw == "" || l2.raw == "" || (l1.ignorable && l2.ignorable) {
			continue
		}
		// A space-separated join cannot create punctuation across the two
		// lines, so the OR of raw line flags equals hasCodePunct(chunk).
		if !(l1.codePunct || l2.codePunct) {
			continue
		}
		chunks := [2]string{l1.norm, l2.norm}
		x.hashCode(chunks[:], x.codeWindow, 32, x.codeNgrams, x.anchorNgrams)
	}
	x.indexShortLineRuns(lines, x.codeNgrams, x.anchorNgrams, x.sourceSubstrings, true)
	// Also index 3-line windows for multi-line fingerprint coverage.
	// Windows with code punctuation stay on the tight 8-token code window;
	// pure prose windows (especially in .md docs) use the 18-token doc window.
	added3 := 0
	for i := 0; i+2 < len(lines); i++ {
		var selected [3]*indexedLine
		n := 0
		allIgnorable := true
		hasPunct := false
		normLen := 0
		for j := range lines[i : i+3] {
			ln := &lines[i+j]
			if ln.raw == "" {
				continue
			}
			selected[n] = ln
			n++
			allIgnorable = allIgnorable && ln.ignorable
			hasPunct = hasPunct || ln.codePunct
			normLen += len(ln.norm)
		}
		if n == 0 || allIgnorable {
			continue
		}
		// Join inserts exactly one ASCII space between non-empty lines.
		normLen += n - 1
		if normLen < 50 {
			continue
		}
		// The first maxVerbatimLineWindows windows of a file are also kept
		// verbatim. Later ones need no copy: indexLine/pair hashing and
		// indexShortLineRuns fingerprint every later code window, so only
		// prose windows still have to be hashed here.
		added3++
		if hasPunct && added3 > maxVerbatimLineWindows {
			continue
		}
		var chunks [3]string
		for j := 0; j < n; j++ {
			chunks[j] = selected[j].norm
		}
		switch {
		case !isMarkdown && hasPunct:
			joined := x.joinNormalized(chunks[:n])
			x.sourceSubstrings.addWithArena(joined, &x.arena)
			x.hashCode(chunks[:n], x.codeWindow, 32, x.codeNgrams, x.anchorNgrams)
		case isMarkdown && hasPunct:
			x.hashCode(chunks[:n], x.codeWindow, 32, x.codeNgrams, x.anchorNgrams)
		default:
			x.hashText(chunks[:n], x.docWindow, 20, x.docNgrams, true)
		}
	}
}

// indexShortLineRuns fingerprints blocks of short lines, such as thresholds in
// a config file or a const group. Two adjacent lines there hold fewer than one
// window of tokens, so each start line is extended over the following
// non-blank lines until every window beginning in it is complete. Three-line
// excerpts too short for any window are kept verbatim instead.
func (x *passIndexer) indexShortLineRuns(lines []indexedLine, ngrams, anchors *hashSet, substrings *substringIndex, codeOnly bool) {
	width := x.codeWindow
	x.runLines = x.runLines[:0]
	for i := range lines {
		if ln := &lines[i]; ln.raw != "" {
			x.runLines = append(x.runLines, runLine{line: ln, index: i, tokens: countTokens(ln.norm, width)})
		}
	}
	runs := x.runLines
	// Neighbouring start lines overlap almost entirely, so they are merged
	// into one region [first, last) and hashed in a single pass.
	first, last := -1, 0
	flush := func() {
		if first < 0 {
			return
		}
		x.runChunks = append(x.runChunks[:0], tokenSuffix(runs[first].line.norm, width-1))
		for _, r := range runs[first+1 : last-1] {
			x.runChunks = append(x.runChunks, r.line.norm)
		}
		x.runChunks = append(x.runChunks, tokenPrefix(runs[last-1].line.norm, width-1))
		x.codeHasher.scan(x.runChunks, width, 32, ngrams, anchors)
		first = -1
	}
	win := runWindow{runs: runs, need: width - 1}
	for i := 0; i+1 < len(runs); i++ {
		end, punct, ignorable := win.at(i)
		if codeOnly && (!punct || ignorable) {
			flush()
			continue
		}
		if end == i+2 && runs[i+1].index == runs[i].index+1 {
			// One adjacent line completes the windows: the pair pass has
			// hashed them already.
			flush()
		} else {
			if first < 0 {
				first = i
			}
			last = end
		}
		if i+2 < len(runs) && runs[i].tokens > 0 && runs[i].tokens+runs[i+1].tokens+runs[i+2].tokens < width {
			a, b, c := runs[i].line, runs[i+1].line, runs[i+2].line
			if len(a.norm)+len(b.norm)+len(c.norm)+2 >= shortRunMinVerbatim &&
				(!codeOnly || (a.codePunct || b.codePunct || c.codePunct) && !(a.ignorable && b.ignorable && c.ignorable)) {
				chunks := [3]string{a.norm, b.norm, c.norm}
				substrings.addWithArena(x.joinNormalized(chunks[:]), &x.arena)
			}
		}
	}
	flush()
}

// indexData indexes structured data and trace records. Records rarely look
// like code, so every line counts, and adjacent lines are joined so a
// pretty-printed JSON object is fingerprinted across its short lines. A
// numeric setting on a line of its own is also kept as a configuration fact.
func (x *passIndexer) indexData(content string) {
	lines := buildIndexedLines(content)
	for i := range lines {
		ln := &lines[i]
		if ln.raw == "" {
			continue
		}
		if len(ln.norm) >= 42 {
			x.dataSubstrings.addWithArena(ln.norm, &x.arena)
		}
		if h, ok := configFactLine(ln.raw); ok {
			x.dataNgrams.add(h)
		}
		chunks := [1]string{ln.norm}
		x.hashCode(chunks[:], x.codeWindow, 30, x.dataNgrams, nil)
		if i+1 < len(lines) && lines[i+1].raw != "" {
			pair := [2]string{ln.norm, lines[i+1].norm}
			x.hashCode(pair[:], x.codeWindow, 32, x.dataNgrams, nil)
		}
	}
	x.indexShortLineRuns(lines, x.dataNgrams, nil, x.dataSubstrings, false)
}

// countTokens counts the tokens of a normalized line, stopping at limit.
func countTokens(s string, limit int) int {
	n, inWord := 0, false
	for i := 0; i < len(s) && n < limit; {
		if s[i] < utf8.RuneSelf {
			word := asciiWord[s[i]]
			if word && !inWord {
				n++
			}
			inWord = word
			i++
			continue
		}
		_, han, size := tokenByteClass(s, i)
		if han {
			n++
		}
		inWord = false
		i += size
	}
	return n
}

// tokenPrefix returns the part of s holding exactly its first n tokens.
func tokenPrefix(s string, n int) string {
	seen, inWord := 0, false
	for i := 0; i < len(s); {
		word, han, size := tokenByteClass(s, i)
		if seen == n && !(word && inWord) {
			return s[:i]
		}
		if word && !inWord || han {
			seen++
		}
		inWord = word
		i += size
	}
	return s
}

// tokenSuffix returns the part of s holding exactly its last n tokens.
func tokenSuffix(s string, n int) string {
	seen, inWord := 0, false
	for i := len(s); i > 0; {
		_, size := utf8.DecodeLastRuneInString(s[:i])
		word, han, _ := tokenByteClass(s, i-size)
		if seen == n && !(word && inWord) {
			return s[i:]
		}
		if word && !inWord || han {
			seen++
		}
		inWord = word
		i -= size
	}
	return s
}

// tokenByteClass classifies the rune of a normalized line at i the way
// tokenizeLowerAlnumCJKStream does: part of a word, a token of its own (Han)
// or a separator.
func tokenByteClass(s string, i int) (word, han bool, size int) {
	if s[i] < utf8.RuneSelf {
		return asciiWord[s[i]], false, 1
	}
	r, size := utf8.DecodeRuneInString(s[i:])
	return false, unicode.Is(unicode.Han, r), size
}
