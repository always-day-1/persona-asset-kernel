package redaction

import (
	"bytes"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
	"unsafe"
)

const (
	// DefaultMaxIndexFileBytes bounds the prefix read from one indexed file.
	DefaultMaxIndexFileBytes int64 = 4 << 20
	// DefaultMaxIndexTotalBytes bounds the bytes read across all indexed files
	// of one gate. Every file is indexed until it is spent; there is no file
	// count limit.
	DefaultMaxIndexTotalBytes int64 = 256 << 20

	binarySniffBytes = 8000
	anchorLen        = 12
)

// IndexStats is the content-free summary of what one gate indexed. It is
// safe to return to L1 as verification evidence.
type IndexStats struct {
	SourceFiles     int   `json:"source_files"`
	DataFiles       int   `json:"data_files"`
	BytesIndexed    int64 `json:"bytes_indexed"`
	SkippedBinary   int   `json:"skipped_binary,omitempty"`
	TruncatedFiles  int   `json:"truncated_files,omitempty"`
	ReadFailures    int   `json:"read_failures,omitempty"`
	WalkFailures    int   `json:"walk_failures,omitempty"`
	BudgetExhausted bool  `json:"budget_exhausted,omitempty"`
	// CoverageComplete is true only when every requested text file was read
	// fully within budget (no truncation, exhaustion, walk/read failure or
	// unindexed/partial allocation). Its semantics are intentionally unchanged
	// and never relaxed by sampling or the new budget accounting.
	CoverageComplete bool `json:"coverage_complete"`
	// FullFiles counts text files read in their entirety.
	FullFiles int `json:"full_files,omitempty"`
	// SampledFiles counts oversized files for which the full per-file cap was
	// read as a bounded prefix sample (still truncated, so coverage_complete
	// stays false).
	SampledFiles int `json:"sampled_files,omitempty"`
	// PartialFiles counts files that received 0 < alloc < cap bytes.
	PartialFiles int `json:"partial_files,omitempty"`
	// UnindexedFiles counts candidates that received zero allocation.
	UnindexedFiles int `json:"unindexed_files,omitempty"`
	// UnindexedCategories lists stable class identifiers (e.g. "source",
	// "data.trace") that contain at least one unindexed candidate.
	UnindexedCategories []string `json:"unindexed_categories,omitempty"`
	// BuildMs is the wall time of the index construction inside redaction.New
	// (file reads, tokenization, ngrams and freeze), i.e. index_build_ms.
	BuildMs int64 `json:"build_ms,omitempty"`
	// TokenizeMs is the cumulative time spent in streaming tokenize+window hashing during
	// build;
	// it is a subset of BuildMs and must not be added to it.
	TokenizeMs int64 `json:"tokenize_ms,omitempty"`
}

// hashSet stores 64-bit fingerprints. During construction values holds the
// unsorted pending slice and runs holds sorted, deduplicated, exactly-sized
// arrays flushed by bounded-memory workers. A frozen set has one globally
// sorted, deduplicated, exactly-capacity values slice.
type hashSet struct {
	values []uint64
	runs   [][]uint64
	frozen bool
}

func (s *hashSet) add(h uint64) {
	if s.frozen {
		// A shallow-copied frozen snapshot shares values. Move that slice into
		// the local run list before appending so the private overlay can never
		// write into the shared backing array (cap == len already guarantees
		// allocation, but keeping it as a run also avoids re-sorting it).
		if len(s.values) > 0 {
			s.runs = append(s.runs, s.values)
		}
		s.values = nil
		s.frozen = false
	}
	s.values = append(s.values, h)
}

// flushPending sorts and deduplicates the pending values, then releases the
// oversized growth array by copying the kept entries into an exact-cap run.
func (s *hashSet) flushPending() {
	if len(s.values) == 0 {
		return
	}
	slices.Sort(s.values)
	kept := slices.Compact(s.values)
	var run []uint64
	if cap(kept) == len(kept) {
		run = kept
	} else {
		run = make([]uint64, len(kept))
		copy(run, kept)
	}
	s.runs = append(s.runs, run)
	s.values = nil
	s.frozen = false
}

func (s *hashSet) freeze() {
	if s.frozen {
		return
	}
	s.flushPending()
	switch len(s.runs) {
	case 0:
		s.values = nil
	case 1:
		// flushPending already produced an exact-cap, sorted, deduped run.
		s.values = s.runs[0]
		s.runs = nil
	default:
		s.values = mergeUint64Runs(s.runs)
		s.runs = nil
	}
	s.frozen = true
}

func (s *hashSet) empty() bool { return len(s.values) == 0 && len(s.runs) == 0 }

func (s *hashSet) has(h uint64) bool {
	_, found := slices.BinarySearch(s.values, h)
	return found
}

// hashRunHeapItem is the current minimum of one sorted run.
type hashRunHeapItem struct {
	value uint64
	run   int
	pos   int
}

type hashRunHeap []hashRunHeapItem

func (h hashRunHeap) less(i, j int) bool {
	if h[i].value != h[j].value {
		return h[i].value < h[j].value
	}
	return h[i].run < h[j].run
}

func (h hashRunHeap) swap(i, j int) { h[i], h[j] = h[j], h[i] }

func (h hashRunHeap) init() {
	for i := len(h)/2 - 1; i >= 0; i-- {
		h.down(i)
	}
}

func (h hashRunHeap) down(i int) {
	n := len(h)
	for {
		left := 2*i + 1
		if left >= n {
			return
		}
		child := left
		if right := left + 1; right < n && h.less(right, left) {
			child = right
		}
		if !h.less(child, i) {
			return
		}
		h.swap(i, child)
		i = child
	}
}

func (h *hashRunHeap) push(item hashRunHeapItem) {
	*h = append(*h, item)
	items := *h
	i := len(items) - 1
	for i > 0 {
		parent := (i - 1) / 2
		if !items.less(i, parent) {
			break
		}
		items.swap(i, parent)
		i = parent
	}
}

func (h *hashRunHeap) popMin() hashRunHeapItem {
	items := *h
	root := items[0]
	last := len(items) - 1
	items[0] = items[last]
	*h = items[:last]
	items = *h
	items.down(0)
	return root
}

// mergeUint64Runs k-way merges sorted runs and removes cross-run duplicates.
// The returned slice has exact capacity. Runs consumed by the heap are nilled
// so their arrays can become garbage before the final compact copy.
func mergeUint64Runs(runs [][]uint64) []uint64 {
	total := 0
	h := make(hashRunHeap, 0, len(runs))
	for i, run := range runs {
		total += len(run)
		if len(run) > 0 {
			h = append(h, hashRunHeapItem{value: run[0], run: i})
		}
	}
	if total == 0 {
		return nil
	}
	h.init()
	out := make([]uint64, 0, total)
	var last uint64
	haveLast := false
	for len(h) > 0 {
		item := h.popMin()
		if !haveLast || item.value != last {
			out = append(out, item.value)
			last = item.value
			haveLast = true
		}
		item.pos++
		if item.pos < len(runs[item.run]) {
			item.value = runs[item.run][item.pos]
			h.push(item)
		} else {
			runs[item.run] = nil
		}
	}
	if cap(out) != len(out) {
		compact := make([]uint64, len(out))
		copy(compact, out)
		out = compact
	}
	return out
}

const (
	fnvOffset = 14695981039346656037
	fnvPrime  = 1099511628211
)

func fnvString(h uint64, s string) uint64 {
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= fnvPrime
	}
	return h
}

// bytesToString reuses an immutable byte slice as a string. The caller must
// never modify or reuse the backing array afterwards.
func bytesToString(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return unsafe.String(&b[0], len(b))
}

// ngramHash hashes a token window with a separator so that ["ab","c"] and
// ["a","bc"] differ.
func ngramHash(window []string) uint64 { return ngramHashFrom(fnvOffset, window) }

// ngramHashFrom continues the hash h of a window with the tokens after it.
func ngramHashFrom(h uint64, window []string) uint64 {
	for _, t := range window {
		h = fnvString(h, t)
		h ^= 0x1f
		h *= fnvPrime
	}
	return h
}

// substringIndex finds whether a text contains any indexed substring by
// probing a hash of every 12-byte window, instead of scanning every entry.
//
// During a parallel build seen is a sharded exact-string dedup table shared by
// all file workers. Unique strings are copied into each worker's arena; map
// keys and bucket values are string headers pointing into those immutable
// chunks. freeze builds byAnchor only after all hash work and file reads have
// finished, so the two large maps never coexist throughout the hot build.
type substringIndex struct {
	byAnchor map[uint64][]string
	seen     *substringSeen
}

const substringSeenShards = 32

type substringSeenShard struct {
	mu     sync.Mutex
	values map[string]struct{}
}

type substringSeen struct {
	shards [substringSeenShards]substringSeenShard
}

// substringArena hands out string bytes from fixed-size chunks. A worker owns
// one arena and only its goroutine writes to it. Chunks are never reused after
// a string points into them; the GC keeps each chunk alive through the string
// headers stored in seen/byAnchor.
type substringArena struct {
	chunk []byte
	off   int
}

const substringArenaChunkBytes = 1 << 20

func (a *substringArena) intern(s string) string {
	n := len(s)
	if a.chunk == nil || len(a.chunk)-a.off < n {
		size := substringArenaChunkBytes
		if n > size {
			size = n
		}
		a.chunk = make([]byte, size)
		a.off = 0
	}
	start := a.off
	a.off += copy(a.chunk[start:start+n], s)
	return unsafe.String(&a.chunk[start], n)
}

func (x *substringIndex) beginBuild() {
	if x.seen == nil {
		x.seen = &substringSeen{}
	}
}

func (x *substringIndex) add(s string) {
	x.addWithArena(s, nil)
}

// addWithArena inserts s unless it is already present. When arena is nil the
// key gets its own exact allocation; parallel file builds pass their worker
// arena to avoid one malloc and size-class rounding per unique substring.
// Callers must have cloned a frozen shared index before adding an overlay.
func (x *substringIndex) addWithArena(s string, arena *substringArena) {
	if len(s) < anchorLen {
		return
	}
	x.beginBuild()
	key := fnvString(fnvOffset, s[:anchorLen])
	shard := &x.seen.shards[key&(substringSeenShards-1)]
	shard.mu.Lock()
	defer shard.mu.Unlock()
	if _, ok := shard.values[s]; ok {
		return
	}
	if arena != nil {
		s = arena.intern(s)
	} else {
		s = strings.Clone(s)
	}
	if shard.values == nil {
		shard.values = make(map[string]struct{})
	}
	shard.values[s] = struct{}{}
}

// freeze releases the build-time dedup tables after generating the immutable
// anchor buckets. For a cloned overlay, byAnchor already contains the shared
// buckets (copied by cloneSubstringIndex) and only newly seen strings append.
func (x *substringIndex) freeze() {
	seen := x.seen
	if seen == nil {
		return
	}
	if x.byAnchor == nil {
		x.byAnchor = map[uint64][]string{}
	}
	for i := range seen.shards {
		shard := &seen.shards[i]
		for s := range shard.values {
			key := fnvString(fnvOffset, s[:anchorLen])
			x.byAnchor[key] = append(x.byAnchor[key], s)
		}
		shard.values = nil
	}
	x.seen = nil
}

func (x *substringIndex) foundIn(text string) bool {
	if len(x.byAnchor) == 0 {
		return false
	}
	for i := 0; i+anchorLen <= len(text); i++ {
		for _, sub := range x.byAnchor[fnvString(fnvOffset, text[i:i+anchorLen])] {
			if strings.HasPrefix(text[i:], sub) {
				return true
			}
		}
	}
	return false
}

// tokenizeAlnumCJK lowercases s and returns its ASCII [a-z0-9_] runs and
// single Han ideographs, in order.
func tokenizeAlnumCJK(s string) []string {
	spans := tokenizeAlnumCJKSpans(s)
	out := make([]string, len(spans))
	for i, t := range spans {
		out[i] = t.text
	}
	return out
}

// tokenizeAlnumCJKStream emits exactly the tokens tokenizeAlnumCJK returns, but
// without allocating the result []string. Every emitted token is a substring
// of the single lowercased buffer and is only valid for the duration of emit.
// The reference slice implementation stays unchanged so the tokenizer
// differential test can compare the two token-for-token.
func tokenizeAlnumCJKStream(s string, emit func(string)) {
	tokenizeLowerAlnumCJKStream(strings.ToLower(s), emit)
}

// tokenizeLowerAlnumCJKStream scans an already-lowercased string. The line
// metadata path normalizes/lowercases once and then feeds the same bytes to
// both code windows, avoiding a second whole-string ToLower per ngram call.
func tokenizeLowerAlnumCJKStream(lower string, emit func(string)) {
	start := -1
	for i := 0; i < len(lower); {
		c := lower[i]
		if c < utf8.RuneSelf {
			if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' {
				if start < 0 {
					start = i
				}
			} else if start >= 0 {
				emit(lower[start:i])
				start = -1
			}
			i++
			continue
		}
		if start >= 0 {
			emit(lower[start:i])
			start = -1
		}
		r, size := utf8.DecodeRuneInString(lower[i:])
		if unicode.Is(unicode.Han, r) {
			emit(lower[i : i+size])
		}
		i += size
	}
	if start >= 0 {
		emit(lower[start:])
	}
}

// tokenCodeWeight returns byte length for ASCII tokens and rune count (1) for
// CJK Han tokens so 8-token code/trace windows do not inflate short Chinese
// phrases by 3x UTF-8 byte expansion while keeping ASCII thresholds identical.
func tokenCodeWeight(t string) int {
	if len(t) == 0 {
		return 0
	}
	if t[0] < utf8.RuneSelf {
		return len(t)
	}
	return utf8.RuneCountInString(t)
}

// maxInlineNgramWindow bounds the stack-allocated ring for streaming window
// hashing. Production windows are 8 (code) and 18 (doc/prose); wider custom
// windows fall back to a heap ring.
const maxInlineNgramWindow = 24

// ngramHashRing hashes width tokens in cyclic ring order starting at head. It
// yields byte-identical FNV input to ngramHash of the same ordered window.
func ngramHashRing(ring []string, head, width int) uint64 {
	h := uint64(fnvOffset)
	idx := head
	for k := 0; k < width; k++ {
		h = fnvString(h, ring[idx])
		h ^= 0x1f
		h *= fnvPrime
		idx++
		if idx == width {
			idx = 0
		}
	}
	return h
}

// addNgramsStream is the allocation-light equivalent of
// addNgramsWeighted(tokenizeAlnumCJK(s), width, ...): it emits the same window
// hashes and applies the same rolling joined-weight threshold, while keeping
// only a width-sized ring instead of accumulating the whole token slice.
func addNgramsStream(s string, width, minJoined int, set *hashSet, weight func(string) int) {
	if width <= 0 {
		return
	}
	var inline [maxInlineNgramWindow]string
	var ring []string
	if width <= len(inline) {
		ring = inline[:width]
	} else {
		ring = make([]string, width)
	}
	head := 0
	filled := 0
	total := 0
	tokenizeAlnumCJKStream(s, func(tok string) {
		if filled < width {
			ring[filled] = tok
			total += weight(tok)
			filled++
			if filled == width && total >= minJoined {
				set.add(ngramHashRing(ring, 0, width))
			}
			return
		}
		oldest := ring[head]
		total += weight(tok) - weight(oldest)
		ring[head] = tok
		head++
		if head == width {
			head = 0
		}
		if total >= minJoined {
			set.add(ngramHashRing(ring, head, width))
		}
	})
}

func addNgramsStreamText(s string, width, minJoined int, set *hashSet) {
	addNgramsStream(s, width, minJoined, set, func(t string) int { return len(t) })
}

// ngramWindowHasher is the reusable ring state for one target set. Unlike
// addNgramsStream it can consume several chunks as one logical space-separated
// input: each chunk ends its current token, while the window state survives
// across the boundary. This reproduces l1+" "+l2 without allocating the join.
type ngramWindowHasher struct {
	width     int
	minJoined int
	head      int
	filled    int
	total     int
	ring      []string
	inline    [maxInlineNgramWindow]string
	set       *hashSet
}

func (h *ngramWindowHasher) begin(width, minJoined int, set *hashSet) {
	if h.filled > 0 && len(h.ring) > 0 {
		clear(h.ring[:min(h.filled, len(h.ring))])
	}
	h.head, h.filled, h.total = 0, 0, 0
	h.minJoined = minJoined
	h.set = set
	if width <= 0 {
		h.width = 0
		return
	}
	if width != h.width || h.ring == nil {
		h.width = width
		if width <= len(h.inline) {
			h.ring = h.inline[:width]
		} else {
			h.ring = make([]string, width)
		}
	}
}

func (h *ngramWindowHasher) emitWeight(tok string, weight, oldestWeight int) {
	if h.width <= 0 || h.set == nil {
		return
	}
	if h.filled < h.width {
		h.ring[h.filled] = tok
		h.total += weight
		h.filled++
		if h.filled == h.width && h.total >= h.minJoined {
			h.set.add(ngramHashRing(h.ring, 0, h.width))
		}
		return
	}
	h.total += weight - oldestWeight
	h.ring[h.head] = tok
	h.head++
	if h.head == h.width {
		h.head = 0
	}
	if h.total >= h.minJoined {
		h.set.add(ngramHashRing(h.ring, h.head, h.width))
	}
}

func (h *ngramWindowHasher) emitText(tok string) {
	oldestWeight := 0
	if h.filled >= h.width && h.width > 0 {
		oldestWeight = len(h.ring[h.head])
	}
	h.emitWeight(tok, len(tok), oldestWeight)
}

type textChunkHasher struct {
	window ngramWindowHasher
}

func (h *textChunkHasher) scan(chunks []string, width, minJoined int, set *hashSet, lower bool) {
	h.window.begin(width, minJoined, set)
	for _, chunk := range chunks {
		if lower {
			tokenizeLowerAlnumCJKStream(chunk, h.window.emitText)
		} else {
			tokenizeAlnumCJKStream(chunk, h.window.emitText)
		}
	}
}

// relPathIndex stores real repository-relative file paths (and their multi-segment
// directory prefixes) belonging to the indexed repo. It allows token-smuggling
// checks to collapse genuine relative paths into a single neutral token without
// ever exempting arbitrary slash-delimited code smuggling or absolute paths.
type relPathIndex struct {
	byPrefix map[string][]string
	exact    map[string]bool
	// dirs holds every run of up to maxDirRunSegments whole directory names
	// inside a registered path ("modules/mail" of "app/modules/mail/smtp.go").
	// With a run it also holds every shorter run inside it.
	dirs map[string]bool
}

// maxDirRunSegments bounds the runs kept per directory, so one absurdly deep
// path cannot make the index grow with the square of its depth.
const maxDirRunSegments = 16

func normalizeKnownRelPath(p string) string {
	p = strings.TrimSpace(p)
	p = strings.ReplaceAll(p, "\\", "/")
	for strings.HasPrefix(p, "./") {
		p = strings.TrimPrefix(p, "./")
	}
	p = strings.TrimSuffix(p, "/")
	if len(p) < 4 || strings.HasPrefix(p, "/") || !strings.Contains(p, "/") {
		return ""
	}
	if strings.Contains(p, "..") || strings.ContainsAny(p, " \t\r\n") {
		return ""
	}
	return strings.ToLower(p)
}

func (x *relPathIndex) add(rel string) {
	norm := normalizeKnownRelPath(rel)
	if norm == "" {
		return
	}
	if x.exact == nil {
		x.exact = map[string]bool{}
		x.byPrefix = map[string][]string{}
		x.dirs = map[string]bool{}
	}
	x.addDirRuns(norm)
	// Register the file path and every multi-segment directory prefix (must
	// still hold '/'). A registered path has all of its prefixes registered.
	cur := norm
	for !x.exact[cur] {
		x.exact[cur] = true
		slash := strings.IndexByte(cur, '/')
		if slash > 0 {
			key := cur[:slash+1]
			x.byPrefix[key] = append(x.byPrefix[key], cur)
		}
		last := strings.LastIndexByte(cur, '/')
		if last <= 0 {
			break
		}
		parent := cur[:last]
		if !strings.Contains(parent, "/") {
			break
		}
		cur = parent
	}
}

// addDirRuns registers the directory runs of one normalized path. Files of a
// known directory cost one lookup: its runs, and those of its parents, are
// already present.
func (x *relPathIndex) addDirRuns(norm string) {
	for end := strings.LastIndexByte(norm, '/'); end > 0; end = strings.LastIndexByte(norm[:end], '/') {
		dir := norm[:end]
		if x.dirs[dir] {
			return
		}
		run, segments := len(dir), 0
		for run > 0 && segments < maxDirRunSegments {
			run = strings.LastIndexByte(dir[:run], '/')
			segments++
		}
		run++ // start of the longest run ending here
		for run < len(dir) && !x.dirs[dir[run:]] {
			next := strings.IndexByte(dir[run:], '/')
			if next < 0 {
				break // a single name is never looked up
			}
			x.dirs[dir[run:]] = true
			run += next + 1
		}
	}
}

func (x *relPathIndex) freeze() {
	for k, list := range x.byPrefix {
		slices.SortFunc(list, func(a, b string) int {
			if len(a) != len(b) {
				return len(b) - len(a) // longest first
			}
			return strings.Compare(a, b)
		})
		x.byPrefix[k] = list
	}
}

func (x *relPathIndex) isExact(s string) bool {
	if len(x.exact) == 0 {
		return false
	}
	norm := normalizeKnownRelPath(s)
	return norm != "" && x.exact[norm]
}

func isRelPathLeftBoundary(b byte) bool {
	return !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' ||
		b == '_' || b == '.' || b == '-' || b == '~' || b == '/')
}

func isRelPathWordByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' ||
		b == '_' || b == '-'
}

func isRelPathRightBoundary(s string, end int) bool {
	if end >= len(s) {
		return true
	}
	b := s[end]
	if isRelPathWordByte(b) || b == '/' {
		return false
	}
	if b == '.' && end+1 < len(s) && isRelPathWordByte(s[end+1]) {
		return false
	}
	return true
}

// maskText replaces exact occurrences of known repository-relative paths in s
// with a single neutral ASCII token ("repopath") so deep paths with 8+
// slash/hyphen segments do not falsely trip token-smuggling n-gram gates.
func (x *relPathIndex) maskText(s string) string {
	if len(x.byPrefix) == 0 || !strings.Contains(s, "/") {
		return s
	}
	var b strings.Builder
	lastCopied := 0
	for i := 0; i < len(s); {
		if i > 0 && !isRelPathLeftBoundary(s[i-1]) {
			i++
			continue
		}
		c := s[i]
		if !isRelPathWordByte(c) && c != '.' {
			i++
			continue
		}
		// Scan forward to the first '/' within one path segment.
		slashPos := -1
		limit := min(len(s), i+64)
		for j := i; j < limit; j++ {
			ch := s[j]
			if ch == '/' {
				slashPos = j
				break
			}
			if !isRelPathWordByte(ch) && ch != '.' && ch != '@' && ch != '+' {
				break
			}
		}
		if slashPos <= i {
			i++
			continue
		}
		prefix := strings.ToLower(s[i : slashPos+1])
		cands := x.byPrefix[prefix]
		if len(cands) == 0 {
			i++
			continue
		}
		matchedLen := 0
		for _, cand := range cands {
			end := i + len(cand)
			if end <= len(s) && strings.EqualFold(s[i:end], cand) && isRelPathRightBoundary(s, end) {
				matchedLen = len(cand)
				break
			}
		}
		if matchedLen > 0 {
			if lastCopied == 0 {
				b.Grow(len(s))
			}
			b.WriteString(s[lastCopied:i])
			b.WriteString("repopath")
			i += matchedLen
			lastCopied = i
			continue
		}
		i++
	}
	if lastCopied == 0 {
		return s
	}
	b.WriteString(s[lastCopied:])
	return b.String()
}

// anyNgramIndex reports whether at least one fingerprint set is populated.
// When all are empty, tokenization can be skipped because no n-gram rule can
// match (avoids million-token allocation on large index-free payloads).
func (g *Gate) anyNgramIndex() bool {
	return !g.codeNgrams.empty() || !g.dataNgrams.empty() || !g.docNgrams.empty() ||
		!g.sourceProseNgrams.empty() || !g.codeAnchorNgrams.empty()
}

// readIndexPrefix reads at most limit bytes of path. It reports binary files
// (a NUL byte in the first 8000 bytes) and whether the file was cut short.
func readIndexPrefix(path string, limit int64) (data []byte, binary, truncated bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, false, err
	}
	defer f.Close()
	data, err = io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, false, false, err
	}
	if int64(len(data)) > limit {
		data, truncated = data[:limit], true
	}
	if bytes.IndexByte(data[:min(len(data), binarySniffBytes)], 0) >= 0 {
		return nil, true, false, nil
	}
	return data, false, truncated, nil
}
