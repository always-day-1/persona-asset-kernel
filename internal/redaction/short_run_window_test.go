package redaction

import (
	"math/rand"
	"strings"
	"testing"
	"time"
)

// TestRunWindowMatchesDefinition compares the sliding window with the literal
// definition, which rescans the following lines for every start line.
func TestRunWindowMatchesDefinition(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for round := 0; round < 20000; round++ {
		need := 1 + rng.Intn(9)
		runs := make([]runLine, 1+rng.Intn(24))
		zeros := rng.Intn(4) // 0: no empty stretch, 3: mostly lines without tokens
		for i := range runs {
			tokens := rng.Intn(need + 2)
			if rng.Intn(4) < zeros {
				tokens = 0
			}
			runs[i] = runLine{index: i, tokens: tokens, line: &indexedLine{codePunct: rng.Intn(4) == 0, ignorable: rng.Intn(3) > 0}}
		}
		win := runWindow{runs: runs, need: need}
		for i := 0; i+1 < len(runs); i++ {
			punct, ignorable, after, end := runs[i].line.codePunct, runs[i].line.ignorable, 0, i+1
			for end < len(runs) && after < need {
				punct = punct || runs[end].line.codePunct
				ignorable = ignorable && runs[end].line.ignorable
				after += runs[end].tokens
				end++
			}
			if gotEnd, gotPunct, gotIgnorable := win.at(i); gotEnd != end || gotPunct != punct || gotIgnorable != ignorable {
				t.Fatalf("round %d start %d of %d (need %d): got (%d, %v, %v), want (%d, %v, %v)",
					round, i, len(runs), need, gotEnd, gotPunct, gotIgnorable, end, punct, ignorable)
			}
		}
	}
}

// A long stretch of lines without a single token must stay linear to index.
// Rescanning it from every start line took over ten seconds at this size.
func TestTokenlessLinesIndexInLinearTime(t *testing.T) {
	content := "package p\n" + strings.Repeat("}\n", 200_000) + "const retryFloorMillis = 1500\n"
	started := time.Now()
	New(Config{SourceContents: map[string]string{"internal/p/braces.go": content}})
	if d := time.Since(started); d > 8*time.Second {
		t.Fatalf("indexing took %v", d)
	}
}
