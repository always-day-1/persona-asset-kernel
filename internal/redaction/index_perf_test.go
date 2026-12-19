package redaction

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
)

var wp2WSReference = regexp.MustCompile(`[\t\n\f\r ]+`)

func wp2ReferenceNorm(s string) string {
	// This is the RC2 implementation verbatim. The regexp variant is only
	// equivalent for valid UTF-8; strings.ToLower replaces invalid bytes with
	// U+FFFD after the ASCII whitespace fold.
	var b strings.Builder
	b.Grow(len(s))
	pending := false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case ' ', '\t', '\n', '\f', '\r':
			pending = b.Len() > 0
		default:
			if pending {
				b.WriteByte(' ')
				pending = false
			}
			b.WriteByte(c)
		}
	}
	return strings.ToLower(b.String())
}

func TestWP2NormalizeLowerWSAppendMatchesValidUTF8RE2(t *testing.T) {
	for _, s := range []string{
		"  Mixed CASE_and_42\t中文 配置 Ωmega\n",
		"trailing\vvertical\vtab and\u00a0nbsp",
		"\u0130\u0131\u1e9e\u00df:",
	} {
		want := strings.ToLower(strings.TrimSpace(wp2WSReference.ReplaceAllString(s, " ")))
		if got := normalizeLowerWS(s); got != want {
			t.Fatalf("valid UTF-8 normalizeLowerWS(%q)=%q want %q", s, got, want)
		}
	}
}

// TestWP2NormalizeLowerWSAppendMatchesReference covers ASCII, Unicode case
// mappings, invalid UTF-8 and the exact RE2 \s set (not Unicode whitespace).
func TestWP2NormalizeLowerWSAppendMatchesReference(t *testing.T) {
	inputs := []string{
		"", "   ", "\t\n\f\r ", "  Mixed CASE_and_42  ",
		"中文 混排 Ünïcode Ωmega Μixed Σ 汉字",
		"trailing\vvertical\vtab and\u00a0nbsp",
		"leading\u00a0nbsp and\u2003em-space",
		"\u0130\u0131\u1e9e\u00df:",
	}
	rng := rand.New(rand.NewSource(20261218))
	alphabet := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_ \t\n\f\r\v/=.();,中文汉字词汇ΩΣÜé"
	for i := 0; i < 1500; i++ {
		n := rng.Intn(240)
		b := make([]byte, n)
		for j := range b {
			b[j] = alphabet[rng.Intn(len(alphabet))]
		}
		inputs = append(inputs, string(b))
	}
	buf := make([]byte, 0, 128)
	for _, in := range inputs {
		want := wp2ReferenceNorm(in)
		buf = normalizeLowerWSAppend(buf[:0], in)
		got := string(buf)
		if got != want {
			t.Fatalf("normalizeLowerWSAppend(%q) = %q, want %q", in, got, want)
		}
		if got2 := normalizeLowerWS(in); got2 != want {
			t.Fatalf("normalizeLowerWS(%q) = %q, want %q", in, got2, want)
		}
	}
}

// TestWP2IndexedLinesPreserveJoinSemantics proves that per-line normalization
// and raw punctuation flags reproduce the old pair/triple joined inputs. A
// single ASCII space is always inserted between non-empty chunks, so tokens
// must never merge across a line boundary.
func TestWP2IndexedLinesPreserveJoinSemantics(t *testing.T) {
	raws := []string{
		"", "   ", "package sample", "func Compute(upper int) int {",
		"\treturn upper + 1 // keep", "}", "// comment with words",
		"中文 配置 密钥", "obj.Method_Name(", "nextToken := retry_limit_42",
		"foo.", "bar()", "end", "\v", "\u00a0", "ÉCOLE ΩMEGA",
	}
	var content strings.Builder
	for i, line := range raws {
		if i > 0 {
			content.WriteByte('\n')
		}
		content.WriteString(line)
	}
	content.WriteByte('\n') // strings.Split retains the trailing empty line.

	lines := buildIndexedLines(content.String())
	split := strings.Split(content.String(), "\n")
	if len(lines) != len(split) {
		t.Fatalf("line count=%d want %d", len(lines), len(split))
	}
	for i, raw := range split {
		s := strings.TrimSpace(raw)
		if lines[i].raw != s {
			t.Fatalf("line %d raw=%q want %q", i, lines[i].raw, s)
		}
		if lines[i].norm != wp2ReferenceNorm(s) {
			t.Fatalf("line %d norm=%q want %q", i, lines[i].norm, wp2ReferenceNorm(s))
		}
		if lines[i].codePunct != hasCodePunct(s) || lines[i].ignorable != isIgnorableCodeLine(s) {
			t.Fatalf("line %d flags mismatch: %+v", i, lines[i])
		}
	}
	for i := 0; i+1 < len(lines); i++ {
		got := lines[i].codePunct || lines[i+1].codePunct
		want := hasCodePunct(lines[i].raw + " " + lines[i+1].raw)
		if got != want {
			t.Fatalf("pair punct %d (%q,%q): got %v want %v", i, lines[i].raw, lines[i+1].raw, got, want)
		}
	}
	for i := 0; i+2 < len(lines); i++ {
		var included []indexedLine
		var rawJoined []string
		var normJoined []string
		punct := false
		allIgn := true
		for _, ln := range lines[i : i+3] {
			if ln.raw == "" {
				continue
			}
			included = append(included, ln)
			rawJoined = append(rawJoined, ln.raw)
			normJoined = append(normJoined, ln.norm)
			punct = punct || ln.codePunct
			allIgn = allIgn && ln.ignorable
		}
		if len(included) == 0 {
			continue
		}
		if punct != hasCodePunct(strings.Join(rawJoined, " ")) {
			t.Fatalf("triple %d punctuation OR mismatch", i)
		}
		if allIgn != allIgnorable(rawJoined) {
			t.Fatalf("triple %d ignorable OR mismatch", i)
		}
		wantNorm := wp2ReferenceNorm(strings.Join(rawJoined, " "))
		gotNorm := strings.Join(normJoined, " ")
		if gotNorm != wantNorm {
			t.Fatalf("triple %d normalized join=%q want %q", i, gotNorm, wantNorm)
		}
		if len(gotNorm) != joinedIndexedNormLen(included) {
			t.Fatalf("triple %d norm length=%d want %d", i, joinedIndexedNormLen(included), len(gotNorm))
		}
	}
}

func joinedIndexedNormLen(lines []indexedLine) int {
	n := max(len(lines)-1, 0)
	for _, ln := range lines {
		n += len(ln.norm)
	}
	return n
}

// TestWP2MultiChunkDualNgramsMatchReference compares both target sets against
// the unchanged reference tokenizer/window implementation over randomized
// Unicode chunks and boundaries that would merge if the single space were lost.
func TestWP2MultiChunkDualNgramsMatchReference(t *testing.T) {
	rng := rand.New(rand.NewSource(7777))
	words := []string{"alpha", "beta", "gamma", "delta", "retry", "window", "secret", "配置", "函数", "Ωmega", "ÉCOLE"}
	makeChunks := func() []string {
		n := 1 + rng.Intn(3)
		chunks := make([]string, n)
		for i := range chunks {
			var b strings.Builder
			for j := 0; j < rng.Intn(24); j++ {
				b.WriteString(words[rng.Intn(len(words))])
				switch rng.Intn(5) {
				case 0:
					b.WriteByte(' ')
				case 1:
					b.WriteByte('_')
				case 2:
					b.WriteByte('.')
				case 3:
					b.WriteByte('\t')
				default:
					b.WriteByte('/')
				}
			}
			chunks[i] = b.String()
		}
		return chunks
	}
	// Explicit boundary regressions: concatenating instead of separating chunks
	// changes "abc"+"def" into one token.
	fixed := [][]string{{"abc", "def"}, {"pkg.Func", "_2("}, {"中文", "汉字"}, {"", "alpha beta"}}
	for iter := 0; iter < 400; iter++ {
		chunks := makeChunks()
		if iter < len(fixed) {
			chunks = fixed[iter]
		}
		rawJoined := strings.Join(chunks, " ")
		toks := tokenizeAlnumCJK(rawJoined)
		normChunks := make([]string, len(chunks))
		for i, c := range chunks {
			normChunks[i] = wp2ReferenceNorm(c)
		}
		for _, width := range []int{8, 6, 18} {
			primary := &hashSet{}
			anchor := &hashSet{}
			wantPrimary := &hashSet{}
			wantAnchor := &hashSet{}
			addCodeNgrams(toks, width, 32, wantPrimary)
			addCodeNgrams(toks, CodeAnchorTokenWindow, codeAnchorMinWeight, wantAnchor)
			addCodeNgramsDualChunks(normChunks, width, 32, primary, anchor)
			primary.freeze()
			anchor.freeze()
			wantPrimary.freeze()
			wantAnchor.freeze()
			if !slices.Equal(primary.values, wantPrimary.values) {
				t.Fatalf("primary mismatch iter=%d width=%d chunks=%q", iter, width, chunks)
			}
			if !slices.Equal(anchor.values, wantAnchor.values) {
				t.Fatalf("anchor mismatch iter=%d width=%d chunks=%q", iter, width, chunks)
			}
		}
	}
}

func TestWP2HashRunMergeAndOverlayCOW(t *testing.T) {
	rng := rand.New(rand.NewSource(991))
	s := &hashSet{}
	want := make([]uint64, 0, 40000)
	for i := 0; i < 40000; i++ {
		h := uint64(rng.Intn(12000))
		s.add(h)
		want = append(want, h)
		if i%3000 == 2999 {
			s.flushPending()
		}
	}
	s.freeze()
	wantSet := &hashSet{}
	for _, h := range want {
		wantSet.add(h)
	}
	wantSet.freeze()
	if !slices.Equal(s.values, wantSet.values) {
		t.Fatal("run merge differs from direct sort/compact")
	}
	if cap(s.values) != len(s.values) {
		t.Fatalf("merged cap=%d len=%d", cap(s.values), len(s.values))
	}

	original := s.values
	clone := *s
	clone.add(123456789)
	if !slices.Equal(s.values, original) {
		t.Fatal("private append mutated shared frozen values")
	}
	if s.has(123456789) {
		t.Fatal("overlay hash leaked into shared snapshot")
	}
	clone.freeze()
	if !clone.has(123456789) {
		t.Fatal("overlay hash missing after freeze")
	}
	if !s.has(original[0]) || len(s.values) != len(original) {
		t.Fatal("shared snapshot changed after overlay freeze")
	}
}

func TestWP2SubstringArenaAndCloneCOW(t *testing.T) {
	x := &substringIndex{}
	x.beginBuild()
	var arena substringArena
	shared := "shared_arena_substring_marker_alpha"
	x.addWithArena(shared, &arena)
	x.addWithArena(shared, &arena)
	x.freeze()
	if x.seen != nil {
		t.Fatal("seen table must be released at freeze")
	}
	if !x.foundIn("prefix " + shared + " suffix") {
		t.Fatal("arena-backed substring not found")
	}

	clone := cloneSubstringIndex(*x)
	clone.beginBuild()
	private := "private_overlay_substring_marker_beta"
	clone.addWithArena(private, &arena)
	clone.freeze()
	if !clone.foundIn(private) {
		t.Fatal("private overlay substring missing")
	}
	if x.foundIn(private) {
		t.Fatal("private overlay leaked into shared index")
	}
	if len(x.byAnchor[fnvString(fnvOffset, shared[:anchorLen])]) != 1 {
		t.Fatal("shared bucket was mutated by overlay")
	}
}

func TestWP2ParallelTokenizeMsSubsetBuildMs(t *testing.T) {
	dir := t.TempDir()
	body := strings.Repeat("func ComputeBudget(window_size int, retry_limit int) int { return window_size + retry_limit }\n", 400)
	var paths []string
	for i := 0; i < 24; i++ {
		p := filepath.Join(dir, fmt.Sprintf("svc_%02d.go", i))
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	g := New(Config{SourceFiles: paths})
	st := g.IndexStats()
	if st.SourceFiles != len(paths) {
		t.Fatalf("source_files=%d want %d", st.SourceFiles, len(paths))
	}
	if st.TokenizeMs > st.BuildMs {
		t.Fatalf("tokenize_ms=%d exceeds wall build_ms=%d", st.TokenizeMs, st.BuildMs)
	}
}

func TestWP2IndexWorkerCountAndGlobalSlots(t *testing.T) {
	if cap(globalIndexFileSlots) != maxIndexFileWorkers {
		t.Fatalf("global slots=%d want %d", cap(globalIndexFileSlots), maxIndexFileWorkers)
	}
	old := runtime.GOMAXPROCS(2)
	defer runtime.GOMAXPROCS(old)
	if got := indexFileWorkerCount(); got != 2 {
		t.Fatalf("workers with GOMAXPROCS=2: %d want 2", got)
	}
}

func BenchmarkNormalizeLowerWS(b *testing.B) {
	s := strings.Repeat("  Mixed CASE_and_42\t中文 配置 Ωmega\nfunc Compute(window int) { return window + 1 }\r\n", 128)
	b.SetBytes(int64(len(s)))
	b.ReportAllocs()
	b.Run("strings_builder", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			if len(normalizeLowerWS(s)) == 0 {
				b.Fatal("empty")
			}
		}
	})
	b.Run("reusable_append", func(b *testing.B) {
		buf := make([]byte, 0, len(s))
		for i := 0; i < b.N; i++ {
			buf = normalizeLowerWSAppend(buf[:0], s)
			if len(buf) == 0 {
				b.Fatal("empty")
			}
		}
	})
}

func BenchmarkDualWidthNgram(b *testing.B) {
	var sb strings.Builder
	for i := 0; i < 800; i++ {
		fmt.Fprintf(&sb, "func Compute%d(window_size int, retry_limit int) int { return window_size + retry_limit_%d }\n", i, i%17)
	}
	s := sb.String()
	norm := normalizeLowerWS(s)
	chunks := []string{norm}
	b.SetBytes(int64(len(s)))
	b.ReportAllocs()
	b.Run("separate", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			primary, anchor := &hashSet{}, &hashSet{}
			addCodeNgramsChunks(chunks, 8, 32, primary)
			addCodeNgramsChunks(chunks, 6, codeAnchorMinWeight, anchor)
			if len(primary.values)+len(anchor.values) == 0 {
				b.Fatal("no hashes")
			}
		}
	})
	b.Run("dual", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			primary, anchor := &hashSet{}, &hashSet{}
			addCodeNgramsDualChunks(chunks, 8, 32, primary, anchor)
			if len(primary.values)+len(anchor.values) == 0 {
				b.Fatal("no hashes")
			}
		}
	})
}

func BenchmarkHashRunMerge(b *testing.B) {
	rng := rand.New(rand.NewSource(5))
	runs := make([][]uint64, 8)
	for r := range runs {
		values := make([]uint64, 30000)
		for i := range values {
			values[i] = uint64(rng.Intn(500000))
		}
		slices.Sort(values)
		runs[r] = slices.Compact(values)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		work := append([][]uint64(nil), runs...)
		got := mergeUint64Runs(work)
		if len(got) == 0 {
			b.Fatal("empty merge")
		}
	}
}

func BenchmarkSubstringAdd(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		x := &substringIndex{}
		x.beginBuild()
		var arena substringArena
		for j := 0; j < 1000; j++ {
			x.addWithArena(fmt.Sprintf("unique_substring_marker_%04d_alpha_beta_gamma", j), &arena)
		}
		x.freeze()
	}
}

// TestWP2CandidateSetDigest is an opt-in real-corpus equivalence harness. It
// consumes candidates dumped by the sidecar WP4 bench and hashes the exact
// frozen sets, allowing RC2 and optimized builds to prove hash/substring set
// equality rather than relying only on aggregate file stats.
func TestWP2CandidateSetDigest(t *testing.T) {
	path := os.Getenv("WP2_CANDIDATES_JSON")
	if path == "" {
		t.Skip("WP2_CANDIDATES_JSON unset")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Candidates   []IndexCandidate `json:"candidates"`
		WalkFailures int              `json:"walk_failures"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	ri := BuildRepoIndex(Config{Candidates: fixture.Candidates, WalkFailures: fixture.WalkFailures})

	setDigest := func(name string, s hashSet) map[string]any {
		h := sha256.New()
		var buf [8]byte
		for _, v := range s.values {
			binary.LittleEndian.PutUint64(buf[:], v)
			_, _ = h.Write(buf[:])
		}
		return map[string]any{"name": name, "entries": len(s.values), "sha256": fmt.Sprintf("%x", h.Sum(nil))}
	}
	subDigest := func(name string, x substringIndex) map[string]any {
		var all []string
		for _, bucket := range x.byAnchor {
			all = append(all, bucket...)
		}
		slices.Sort(all)
		h := sha256.New()
		var buf [8]byte
		for _, s := range all {
			binary.LittleEndian.PutUint64(buf[:], uint64(len(s)))
			_, _ = h.Write(buf[:])
			_, _ = h.Write([]byte(s))
		}
		return map[string]any{"name": name, "entries": len(all), "sha256": fmt.Sprintf("%x", h.Sum(nil))}
	}
	out := map[string]any{
		"sets": []map[string]any{
			setDigest("code", ri.codeNgrams),
			setDigest("data", ri.dataNgrams),
			setDigest("doc", ri.docNgrams),
			setDigest("prose", ri.sourceProseNgrams),
			setDigest("anchor", ri.codeAnchorNgrams),
		},
		"substrings": []map[string]any{
			subDigest("source", ri.sourceSubstrings),
			subDigest("data", ri.dataSubstrings),
		},
		"stats": ri.stats,
	}
	encoded, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("WP2_DIGEST %s", encoded)
	if p := os.Getenv("WP2_DIGEST_OUT"); p != "" {
		if err := os.WriteFile(p, encoded, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
