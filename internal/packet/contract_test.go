package packet

import "testing"

func TestMatchGlob(t *testing.T) {
	cases := []struct {
		glob, path string
		want       bool
	}{
		{"__pycache__", "pkg/__pycache__/m.cpython-311.pyc", true},
		{"*.pyc", "a/b/c.pyc", true},
		{"*.pyc", "a/b/c.py", false},
		{"coverage.out", "coverage.out", true},
		{"docs/*.md", "docs/a.md", true},
		{"docs/*.md", "docs/sub/a.md", false},
		{"docs/**", "docs/sub/a.md", true},
		{"docs/**/x.md", "docs/x.md", true},
		{"build", "build/out/bin", true},
		{"src/gen", "src/gen/a.go", true},
		{"src/gen", "src/general.go", false},
	}
	for _, c := range cases {
		if got := MatchGlob(c.glob, c.path); got != c.want {
			t.Errorf("MatchGlob(%q,%q)=%v want %v", c.glob, c.path, got, c.want)
		}
	}
}

func TestAddedLinesIsMultisetDelta(t *testing.T) {
	before := "a\nb\nsecret\n"
	after := "secret\na\nc\n"
	added := AddedLines(before, after)
	if len(added) != 1 || added[0] != "c" {
		t.Fatalf("moved lines must not count as added: %v", added)
	}
	if LineDelta(before, after) != 2 {
		t.Fatalf("expected 1 added + 1 removed")
	}
}

func TestCompileRejectsInvalidContracts(t *testing.T) {
	bad := []Contract{
		{MustChange: []MustChange{{ID: "bad id", Path: "a"}}},
		{MustChange: []MustChange{{ID: "a", Path: ""}}},
		{MustNot: []MustNot{{ID: "a"}}},
		{MustNot: []MustNot{{ID: "a", Pattern: "("}}},
		{Invariants: []Invariant{{ID: "a", Paths: []string{"x"}, Literal: "1", Pattern: "1"}}},
		{Invariants: []Invariant{{ID: "a", Paths: []string{"../x"}, Literal: "1"}}},
		{Invariants: []Invariant{{ID: "a", Paths: []string{"x"}, Literal: "1", Mode: "approx"}}},
		{ExecutableGates: []ExecutableGate{{ID: "g"}}},
		{MustChange: []MustChange{{ID: "dup", Path: "a"}}, MustNot: []MustNot{{ID: "DUP", Pattern: "x"}}},
	}
	for i, c := range bad {
		if _, err := c.Compile(); err == nil {
			t.Errorf("case %d: expected compile error", i)
		}
	}
	if _, err := (JointContract{BundleID: "b1"}).Validate(); err == nil {
		t.Errorf("joint contract without required packets must fail")
	}
}

type mapSnap struct{ before, after map[string]string }

func (m mapSnap) Units() []string {
	var out []string
	for k := range m.before {
		out = append(out, k)
	}
	return out
}
func (m mapSnap) Before(u string) string { return m.before[u] }
func (m mapSnap) After(u string) string  { return m.after[u] }

func TestChecks(t *testing.T) {
	c, err := Contract{
		MustChange: []MustChange{{ID: "m1", Path: "a.md", Pattern: "new"}},
		MustNot:    []MustNot{{ID: "n1", Pattern: "secret"}, {ID: "n2", PathGlob: "locked/*"}},
		Invariants: []Invariant{
			{ID: "i1", Paths: []string{"*.md"}, Literal: "72"},
			{ID: "i2", Paths: []string{"*.md"}, Pattern: `https://`, Mode: InvariantNonDecreasing},
			{ID: "i3", Paths: []string{"a.md"}, Literal: "new", Mode: InvariantExact, Expected: 1},
		},
	}.Compile()
	if err != nil {
		t.Fatal(err)
	}
	ok := []Change{{Path: "a.md", Before: "72 old https://x\n", After: "72 new https://x https://y\n", BeforeExists: true, AfterExists: true}}
	if v := c.CheckMustNot(ok); len(v) != 0 {
		t.Fatalf("unexpected must_not: %v", v)
	}
	if v := c.CheckMustChange(ok); len(v) != 0 {
		t.Fatalf("unexpected must_change: %v", v)
	}
	snap := mapSnap{before: map[string]string{"a.md": ok[0].Before}, after: map[string]string{"a.md": ok[0].After}}
	if v := c.CheckInvariants(snap); len(v) != 0 {
		t.Fatalf("unexpected invariants: %v", v)
	}

	bad := []Change{
		{Path: "a.md", Before: "72 old\n", After: "old secret\n", BeforeExists: true, AfterExists: true},
		{Path: "locked/x", Before: "", After: "y", AfterExists: true},
	}
	if v := c.CheckMustNot(bad); len(v) != 2 || v[0].ErrorCode() != "MUST_NOT_HIT:N1" {
		t.Fatalf("expected 2 must_not hits, got %v", v)
	}
	if v := c.CheckMustChange(bad); len(v) != 1 || v[0].ErrorCode() != "MUST_CHANGE_UNMET:M1" {
		t.Fatalf("expected must_change unmet, got %v", v)
	}
	snap = mapSnap{before: map[string]string{"a.md": "72 https://a\n"}, after: map[string]string{"a.md": "73\n"}}
	if v := c.CheckInvariants(snap); len(v) != 3 {
		t.Fatalf("expected 3 broken invariants, got %v", v)
	}
}
