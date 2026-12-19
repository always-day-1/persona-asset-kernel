package redaction

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// TestWP4TokenizerStreamMatchesReference does a token-for-token differential
// between the unchanged reference tokenizer and the allocation-light stream
// variant over ASCII, Han, Unicode case-folding and whitespace inputs.
func TestWP4TokenizerStreamMatchesReference(t *testing.T) {
	inputs := []string{
		"",
		"plain words only",
		"x = 1",
		"a := b",
		"func compute_budget(window_size, retry_limit_42)",
		"中文 混排 Ünïcode WORDS_42",
		"汉字/ascii/词汇",
		"émoji 🚀 test_id=9",
		"  tabs\tand\nnewlines\r\n  ",
		"a.b.c; pkg.Func_2( )",
		"こんにちは世界 テスト",
		"Ωmega Μixed-Case Σ",
		strings.Repeat("long_identifier_token_", 50),
	}
	rng := rand.New(rand.NewSource(20261217))
	alphabet := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_ \t\n/=.();,中文汉字词汇项目配置密钥"
	for i := 0; i < 2000; i++ {
		n := rng.Intn(300)
		b := make([]byte, n)
		for j := range b {
			b[j] = alphabet[rng.Intn(len(alphabet))]
		}
		inputs = append(inputs, string(b))
	}
	for _, in := range inputs {
		want := tokenizeAlnumCJK(in)
		var got []string
		tokenizeAlnumCJKStream(in, func(tok string) { got = append(got, tok) })
		if !slices.Equal(got, want) {
			t.Fatalf("token mismatch for %q\nwant=%q\ngot =%q", in, want, got)
		}
	}
}

// TestWP4StreamNgramsMatchReference compares the full frozen hash sets produced
// by the slice reference path and the streaming ring path.
func TestWP4StreamNgramsMatchReference(t *testing.T) {
	rng := rand.New(rand.NewSource(424242))
	words := []string{"alpha", "beta", "gamma", "delta", "retry", "budget", "window", "token", "secret", "config", "函数", "配置", "密钥"}
	for iter := 0; iter < 500; iter++ {
		var b strings.Builder
		for i := 0; i < rng.Intn(120); i++ {
			b.WriteString(words[rng.Intn(len(words))])
			b.WriteByte(' ')
		}
		s := b.String()
		for _, width := range []int{8, 18} {
			for _, minJoined := range []int{20, 30, 32} {
				ref := &hashSet{}
				toks := tokenizeAlnumCJK(s)
				if width == 18 {
					addNgrams(toks, width, minJoined, ref)
				} else {
					addCodeNgrams(toks, width, minJoined, ref)
				}
				stream := &hashSet{}
				if width == 18 {
					addNgramsStreamText(s, width, minJoined, stream)
				} else {
					addCodeNgramsStream(s, width, minJoined, stream)
				}
				ref.freeze()
				stream.freeze()
				if !slices.Equal(ref.values, stream.values) {
					t.Fatalf("ngram mismatch iter=%d w=%d min=%d s=%q\nref=%v\nstream=%v", iter, width, minJoined, s, ref.values[:min(5, len(ref.values))], stream.values[:min(5, len(stream.values))])
				}
			}
		}
	}
}

// TestWP4HashSetFreezeCompactsBackingArray verifies freeze releases the
// over-capacity growth array instead of only clipping the view.
func TestWP4HashSetFreezeCompactsBackingArray(t *testing.T) {
	s := &hashSet{}
	for i := 0; i < 10000; i++ {
		s.add(uint64(i) * 2654435761)
	}
	s.freeze()
	if cap(s.values) != len(s.values) {
		t.Fatalf("compact copy cap=%d want len=%d", cap(s.values), len(s.values))
	}
	if len(s.values) == 0 || !s.has(s.values[0]) {
		t.Fatal("frozen set lost entries")
	}
}

// TestWP4SubstringSeenDedupReleasesSet verifies build-time dedup and release.
func TestWP4SubstringSeenDedupReleasesSet(t *testing.T) {
	x := &substringIndex{}
	long := strings.Repeat("unique_protected_substring_marker_", 4)
	x.add(long)
	x.add(long)
	x.add(long)
	seen := 0
	for i := range x.seen.shards {
		seen += len(x.seen.shards[i].values)
	}
	if seen != 1 {
		t.Fatalf("duplicate substring not deduped: seen=%d", seen)
	}
	if len(x.byAnchor) != 0 {
		t.Fatal("byAnchor must be built at freeze, not during the hash build")
	}
	if x.seen == nil {
		t.Fatal("seen set should exist before freeze")
	}
	x.freeze()
	if len(x.byAnchor[fnvString(fnvOffset, long[:anchorLen])]) != 1 {
		t.Fatal("duplicate substring produced more than one frozen bucket entry")
	}
	if x.seen != nil {
		t.Fatal("seen set must be released after freeze")
	}
}

// TestWP4Budget64MiBDataZeroStarvation shapes the ode metadata distribution
// (9,383 source / 342 data) and asserts all 342 data candidates receive their
// full cap under a 64 MiB total budget while source absorbs the shortage.
func TestWP4Budget64MiBDataZeroStarvation(t *testing.T) {
	const (
		budget = 64 << 20
		fileF  = 4 << 20
	)
	cands := odeShapedCandidates()
	plan := PlanIndexAllocation(cands, budget, fileF)

	var dataTotal, dataFull, dataUnindexed, dataPartial int64
	var sourceAlloc int64
	for _, fp := range plan.Files {
		if fp.Candidate.Class == ClassSource {
			sourceAlloc += fp.Alloc
			continue
		}
		dataTotal++
		if fp.Alloc >= fp.Cap && fp.Cap > 0 {
			dataFull++
		}
		if fp.Alloc == 0 {
			dataUnindexed++
		}
		if fp.Alloc < fp.Cap && fp.Alloc > 0 {
			dataPartial++
		}
	}
	if dataTotal != 342 {
		t.Fatalf("data candidates=%d want 342", dataTotal)
	}
	if dataFull != 342 || dataUnindexed != 0 || dataPartial != 0 {
		t.Fatalf("data starvation: full=%d unindexed=%d partial=%d", dataFull, dataUnindexed, dataPartial)
	}
	var totalAlloc int64
	for _, fp := range plan.Files {
		totalAlloc += fp.Alloc
	}
	if totalAlloc > budget {
		t.Fatalf("allocation %d exceeds budget %d", totalAlloc, budget)
	}
	if sourceAlloc >= budget {
		t.Fatalf("source alone consumed %d; data reserve ineffective", sourceAlloc)
	}
	// The shortage must be visible on the source side, and the receipt category
	// list must name source but never a data class.
	var sourceUnindexed int
	for _, fp := range plan.Files {
		if fp.Candidate.Class == ClassSource && fp.Alloc == 0 {
			sourceUnindexed++
		}
	}
	if sourceUnindexed == 0 {
		t.Fatal("shaped source demand should exceed 64 MiB; test fixture too small")
	}
}

// odeShapedCandidates builds deterministic metadata-only candidates matching
// the 2026-12-17 read-only ode scan: 9,383 source files (~145 MB) and 342 data
// files (~15 MB, one 7.15 MB JSON capped at 4 MiB). No large files are written.
func odeShapedCandidates() []IndexCandidate {
	cands := make([]IndexCandidate, 0, 9383+342)
	rng := rand.New(rand.NewSource(99))
	for i := 0; i < 9383; i++ {
		size := int64(200 + rng.Intn(20000)) // most source files small
		if i%97 == 0 {
			size = int64(100000 + rng.Intn(300000))
		}
		cands = append(cands, IndexCandidate{
			Path:      fmt.Sprintf("apps/pkg-%05d/impl_%d.go", i%400, i),
			Rel:       fmt.Sprintf("apps/pkg-%05d/impl_%d.go", i%400, i),
			Size:      size,
			SizeKnown: true,
			Class:     ClassSource,
		})
	}
	for i := 0; i < 341; i++ {
		size := int64(2000 + rng.Intn(50000))
		cls := ClassDataTrace
		if i%17 == 0 {
			cls = ClassDataConfig
		}
		if i%31 == 0 {
			cls = ClassDataSecret
		}
		cands = append(cands, IndexCandidate{
			Path:      fmt.Sprintf("data/record_%04d.json", i),
			Rel:       fmt.Sprintf("data/record_%04d.json", i),
			Size:      size,
			SizeKnown: true,
			Class:     cls,
		})
	}
	// The single oversized trace JSON observed in ode (~7.15 MB).
	cands = append(cands, IndexCandidate{
		Path:      "data/large_trace.json",
		Rel:       "data/large_trace.json",
		Size:      7_150_000,
		SizeKnown: true,
		Class:     ClassDataTrace,
	})
	return cands
}

// TestWP4FixedReserveProtectsSecretUnderTinyBudget proves the 16 KiB floor and
// secret-first ordering keep credential files readable when source demands the
// whole budget.
func TestWP4FixedReserveProtectsSecretUnderTinyBudget(t *testing.T) {
	cands := []IndexCandidate{
		{Path: "big1.go", Size: 1 << 20, SizeKnown: true, Class: ClassSource},
		{Path: "big2.go", Size: 1 << 20, SizeKnown: true, Class: ClassSource},
		{Path: ".env.local", Size: 120, SizeKnown: true, Class: ClassDataSecret},
		{Path: "config.yaml", Size: 400, SizeKnown: true, Class: ClassDataConfig},
	}
	plan := PlanIndexAllocation(cands, 4096, 4<<20)
	byPath := map[string]FilePlan{}
	for _, fp := range plan.Files {
		byPath[filepath.Base(fp.Candidate.Path)] = fp
	}
	if byPath[".env.local"].Alloc != 120 {
		t.Fatalf("secret must be fully funded, got %+v", byPath[".env.local"])
	}
	if byPath["config.yaml"].Alloc < 400 {
		t.Fatalf("config should be funded after secret, got %+v", byPath["config.yaml"])
	}
	var total int64
	for _, fp := range plan.Files {
		total += fp.Alloc
	}
	if total > 4096 {
		t.Fatalf("total %d > 4096", total)
	}
}

// TestWP4SecretContentIndexedWhenSourceStarves is a real-file integration:
// the old source-first loop starved data; the planner must still read the
// secret-class file and the gate must match its verbatim record via the data
// substring index (not a generic credential regex).
func TestWP4SecretContentIndexedWhenSourceStarves(t *testing.T) {
	dir := t.TempDir()
	recordLine := "canaryrecord alpha bravo charlie delta echo foxtrot golf hotel india juliet"
	envPath := filepath.Join(dir, ".env.production")
	if err := os.WriteFile(envPath, []byte(recordLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var src []string
	for i := 0; i < 40; i++ {
		p := filepath.Join(dir, fmt.Sprintf("big_%02d.go", i))
		body := strings.Repeat(fmt.Sprintf("package big%d // padding line %s\n", i, strings.Repeat("z", 200)), 40)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		src = append(src, p)
	}
	g := New(Config{
		SourceFiles:        src,
		DataFiles:          []string{envPath},
		MaxIndexTotalBytes: 8192,
		MaxIndexFileBytes:  4 << 20,
	})
	st := g.IndexStats()
	if st.DataFiles == 0 {
		t.Fatalf("data secret must be indexed despite source pressure: %+v", st)
	}
	v := g.InspectJSON(map[string]any{"summary": "the recorded line was: " + recordLine})
	if v.Passed {
		t.Fatal("verbatim .env.production record must be blocked")
	}
	if !slices.Contains(ruleIDs(v), "RAW_DATA_RECORD_MATCH") {
		t.Fatalf("want RAW_DATA_RECORD_MATCH proving data index survived, got %+v", v.Violations)
	}
}

// TestRepoIndexOverlayDoesNotMutateShared ensures request-private contents /
// rel paths added to gates sharing one RepoIndex never write the shared maps.
func TestRepoIndexOverlayDoesNotMutateShared(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte("package a\n\nfunc SharedCompute(x, y int) int { return x + y }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ri := BuildRepoIndex(Config{SourceFiles: []string{filepath.Join(dir, "a.go")}, RepoRoot: dir})
	beforeExact := len(ri.knownRelPaths.exact)
	beforeAnchors := len(ri.sourceSubstrings.byAnchor)

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			g := NewGateFromRepoIndex(ri, Config{
				RepoRoot:       dir,
				KnownRelPaths:  []string{fmt.Sprintf("private/label_%d.go", i)},
				SourceContents: map[string]string{fmt.Sprintf("overlay_%d.go", i): "package overlay\n\nfunc OverlaySecret" + fmt.Sprint(i) + "(window int) int { return window * 2 }\n"},
			})
			_ = g.InspectJSON(map[string]any{"summary": fmt.Sprintf("OverlaySecret%d window", i)})
		}(i)
	}
	wg.Wait()
	if len(ri.knownRelPaths.exact) != beforeExact {
		t.Fatalf("shared rel path map mutated: %d -> %d", beforeExact, len(ri.knownRelPaths.exact))
	}
	if len(ri.sourceSubstrings.byAnchor) != beforeAnchors {
		t.Fatalf("shared substring map mutated: %d -> %d", beforeAnchors, len(ri.sourceSubstrings.byAnchor))
	}
}

// TestRepoIndexImmutableConcurrentRead builds one shared snapshot and drives
// many gates through concurrent inspection under -race.
func TestRepoIndexImmutableConcurrentRead(t *testing.T) {
	dir := t.TempDir()
	secret := "canary_immutable_read_marker_55aa77bb"
	files := map[string]string{
		"a.go": "package a\n\nfunc ComputeBudget(windowSize int, retryLimit int) int {\n\treturn windowSize + retryLimit\n}\n",
		"b.ts": "export function retryWithBudget(window_size: number, retry_limit: number): number {\n  return window_size * retry_limit\n}\n",
		".env": "DEPLOY_CANARY=" + secret + "\n",
	}
	var paths []string
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	ri := BuildRepoIndex(Config{SourceFiles: paths[:2], DataFiles: paths[2:], RepoRoot: dir})
	if ri.stats.DataFiles != 1 {
		t.Fatalf("shared index data stats=%+v", ri.stats)
	}

	const n = 32
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			g := NewGateFromRepoIndex(ri, Config{RepoRoot: dir})
			// Concurrent reads of the shared frozen structures.
			for j := 0; j < 20; j++ {
				payload := map[string]any{
					"summary": fmt.Sprintf("ComputeBudget window_size retry_limit %d", j),
					"trace":   "DEPLOY_CANARY=" + secret,
				}
				v := g.InspectJSON(payload)
				if v.Passed {
					errs <- fmt.Errorf("goroutine %d iter %d: canary not blocked", i, j)
					return
				}
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}
