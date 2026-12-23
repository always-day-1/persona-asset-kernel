package redaction

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

// scanHoldsDirectory is the definition holdsDirectory must agree with: dir
// occurs as a run of whole directory names in a registered path.
func scanHoldsDirectory(x *relPathIndex, dir string) bool {
	for rel := range x.exact {
		if strings.HasPrefix(rel, dir+"/") || strings.Contains(rel, "/"+dir+"/") {
			return true
		}
	}
	return false
}

func TestDirectoryIndexMatchesScan(t *testing.T) {
	rng := rand.New(rand.NewSource(6))
	// Few names, so that runs repeat across and inside paths. "" yields "//",
	// upper case is folded on registration but not on lookup.
	names := []string{"ab", "cd", "ef", "gh", "Kl", "mn-1", "x.y", ".", ""}
	path := func(depth int) string {
		parts := make([]string, depth)
		for i := range parts {
			n := len(names)
			if rng.Intn(4) > 0 {
				n = 5
			}
			parts[i] = names[rng.Intn(n)]
		}
		return strings.Join(parts, "/")
	}
	held, checked := 0, 0
	for round := 0; round < 400; round++ {
		var x relPathIndex
		if round%3 == 0 {
			x = cloneRelPathIndex(x) // an empty snapshot takes additions too
		}
		var added []string
		for i := 0; i < 1+rng.Intn(6); i++ {
			depth := 2 + rng.Intn(7)
			if rng.Intn(8) == 0 {
				depth = maxDirRunSegments + rng.Intn(6)
			}
			p := path(depth)
			if len(added) > 0 && rng.Intn(3) == 0 {
				p = added[rng.Intn(len(added))] + "/" + p // a known path turns out to be a directory
			}
			x.add(p)
			added = append(added, p)
			if rng.Intn(4) == 0 {
				x = cloneRelPathIndex(x)
			}
		}
		for i := 0; i < 200; i++ {
			dir := path(2 + rng.Intn(4))
			if i%2 == 0 {
				parts := strings.Split(strings.ToLower(added[rng.Intn(len(added))]), "/")
				from := rng.Intn(len(parts))
				dir = strings.Join(parts[from:from+1+rng.Intn(len(parts)-from)], "/")
			}
			got := x.holdsDirectory(dir)
			// The name checks in front of the lookup are not under test.
			if !got && (!strings.Contains(dir, "/") || strings.Contains("/"+dir+"/", "//") || strings.Contains("/"+dir+"/", "/./")) {
				continue
			}
			checked++
			if got {
				held++
			}
			if want := scanHoldsDirectory(&x, dir); got != want {
				t.Fatalf("holdsDirectory(%q) = %v, scan says %v; paths %q", dir, got, want, added)
			}
		}
	}
	if held < 1000 || checked-held < 1000 {
		t.Fatalf("weak sample: %d held of %d", held, checked)
	}
}

// One path of extreme depth must not blow the index up.
func TestDirectoryIndexIsBoundedForDeepPaths(t *testing.T) {
	parts := make([]string, 900)
	for i := range parts {
		parts[i] = fmt.Sprintf("d%d", i)
	}
	var x relPathIndex
	x.add(strings.Join(parts, "/"))
	if limit := len(parts) * maxDirRunSegments; len(x.dirs) > limit {
		t.Fatalf("%d directory runs, want at most %d", len(x.dirs), limit)
	}
	for _, dir := range []string{strings.Join(parts[500:503], "/"), strings.Join(parts[100:140], "/")} {
		if !x.holdsDirectory(dir) {
			t.Errorf("holdsDirectory(%q) = false", dir)
		}
	}
}

func benchmarkPaths(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("art/tiles/set%d/palette.go", i)
	}
	return out
}

func BenchmarkHoldsDirectoryMiss(b *testing.B) {
	for _, n := range []int{1000, 10000, 50000} {
		var x relPathIndex
		for _, p := range benchmarkPaths(n) {
			x.add(p)
		}
		x.freeze()
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				x.holdsDirectory("art/charts")
			}
		})
	}
}

func BenchmarkRelPathIndexBuild(b *testing.B) {
	paths := benchmarkPaths(50000)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var x relPathIndex
		for _, p := range paths {
			x.add(p)
		}
		x.freeze()
	}
}
