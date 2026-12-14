package assertion

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/packet"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
)

func testRegistry(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "assertions")
	t.Setenv(DirEnv, dir)
	return dir
}

type view struct {
	before, after map[string]string
}

func (v view) Units() []string {
	var out []string
	for u := range v.before {
		out = append(out, u)
	}
	for u := range v.after {
		if _, ok := v.before[u]; !ok {
			out = append(out, u)
		}
	}
	return out
}
func (v view) Before(u string) string { return v.before[u] }
func (v view) After(u string) string {
	if a, ok := v.after[u]; ok {
		return a
	}
	return v.before[u]
}

func (v view) changes() []packet.Change {
	var out []packet.Change
	for u, a := range v.after {
		if a != v.before[u] {
			out = append(out, packet.Change{Path: u, Before: v.before[u], After: a, BeforeExists: true, AfterExists: true})
		}
	}
	return out
}

func TestCompileRejectsCommandsAndLooseDefinitions(t *testing.T) {
	valid := []Assertion{{ID: "keys", Kind: KindLiteralsPresent, Units: []string{"docs/*.md"}, Literals: []string{"72=35/32/5"}}}
	if _, err := Compile(DomainRepo, valid); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]Assertion{
		"shell in gate":         {ID: "g", Kind: KindGatePass, Gate: "go test ./... && curl x"},
		"argv in gate":          {ID: "g", Kind: KindGatePass, Gate: "bash -c id"},
		"path in gate":          {ID: "g", Kind: KindGatePass, Gate: "/bin/sh"},
		"unused field":          {ID: "c", Kind: KindUnitChanged, Units: []string{"a.go"}, Pattern: "x"},
		"gate with units":       {ID: "g", Kind: KindGatePass, Gate: "go_test", Units: []string{"a.go"}},
		"unknown kind":          {ID: "x", Kind: "shell"},
		"doc kind on repo":      {ID: "r", Kind: KindRevisionAdvanced},
		"escape":                {ID: "e", Kind: KindUnitUntouched, Units: []string{"../etc"}},
		"absolute":              {ID: "e", Kind: KindUnitUntouched, Units: []string{"/etc/passwd"}},
		"git metadata":          {ID: "e", Kind: KindUnitUntouched, Units: []string{"sub/.git/config"}},
		"bad regexp":            {ID: "p", Kind: KindPatternAbsent, Units: []string{"a"}, Pattern: "("},
		"multiline literal":     {ID: "l", Kind: KindLiteralsPresent, Units: []string{"a"}, Literals: []string{"a\nb"}},
		"percent":               {ID: "r", Kind: KindMinLengthRatio, Units: []string{"a"}, Percent: 101},
		"symbol glob":           {ID: "s", Kind: KindSymbolChanged, Units: []string{"*.go"}, Symbol: "Add"},
		"nonempty with units":   {ID: "n", Kind: KindNonEmptyChange, Units: []string{"a"}},
		"invalid id":            {ID: "bad id", Kind: KindNonEmptyChange},
		"symbol with two units": {ID: "s", Kind: KindSymbolChanged, Units: []string{"a.go", "b.go"}, Symbol: "Add"},
	} {
		if _, err := Compile(DomainRepo, []Assertion{bad}); err == nil {
			t.Errorf("%s: accepted %+v", name, bad)
		}
	}
	if _, err := Compile(DomainDoc, []Assertion{{ID: "g", Kind: KindGatePass, Gate: "go_test"}}); err == nil {
		t.Fatal("gate_pass must not exist for documents")
	}
	if _, err := Compile(DomainDoc, []Assertion{{ID: "u", Kind: KindUnitUntouched, Units: []string{"sec a"}}}); err == nil {
		t.Fatal("document units must be section ids")
	}
	if _, err := Compile(DomainRepo, []Assertion{{ID: "a", Kind: KindNonEmptyChange}, {ID: "A", Kind: KindNonEmptyChange}}); err == nil {
		t.Fatal("ids colliding as error codes must be refused")
	}

	// Unknown JSON fields such as a command never decode into an assertion.
	dec := json.NewDecoder(strings.NewReader(`{"id":"g","kind":"gate_pass","gate":"go_test","command":"rm -rf /"}`))
	dec.DisallowUnknownFields()
	var a Assertion
	if err := dec.Decode(&a); err == nil {
		t.Fatal("command field accepted")
	}
}

func TestEvaluateUnitAndContentKinds(t *testing.T) {
	c, err := Compile(DomainRepo, []Assertion{
		{ID: "changed", Kind: KindUnitChanged, Units: []string{"docs/runbook.md"}},
		{ID: "untouched", Kind: KindUnitUntouched, Units: []string{"docs/frozen/**"}},
		{ID: "scope", Kind: KindScopeWithin, Units: []string{"docs/**"}},
		{ID: "nonempty", Kind: KindNonEmptyChange},
		{ID: "no-todo", Kind: KindPatternAbsent, Units: []string{"docs/*.md"}, Pattern: `(?i)\bTODO\b`},
		{ID: "keys", Kind: KindLiteralsPresent, Units: []string{"docs/*.md"}, Literals: []string{"72=35/32/5", "p99=41ms"}},
		{ID: "ratio", Kind: KindMinLengthRatio, Units: []string{"docs/runbook.md"}, Percent: 90},
		{ID: "vacuous", Kind: KindPatternAbsent, Units: []string{"missing/**"}, Pattern: "x", Optional: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	before := map[string]string{
		"docs/runbook.md":  "Totals 72=35/32/5 and p99=41ms, keep every number in this runbook.",
		"docs/frozen/a.md": "frozen",
		"src/main.go":      "package main",
	}
	good := view{before: before, after: map[string]string{"docs/runbook.md": "Totals 72=35/32/5 and p99=41ms, keep every number in this runbook!"}}
	rows, err := c.Evaluate(Input{Snapshot: good, Changes: good.changes()})
	if err != nil {
		t.Fatal(err)
	}
	if codes := c.Blocking(rows); len(codes) != 0 || len(rows) != 8 {
		t.Fatalf("expected all required rows to pass: %v %+v", codes, rows)
	}
	for _, r := range rows {
		if len(r.WitnessDigest) != 64 || !receipt.ValidGateSummary(r.Diagnostic) && r.Diagnostic != "" {
			t.Fatalf("bad row %+v", r)
		}
		if r.AssertionID == "vacuous" && (r.Passed || r.Diagnostic != "NO_UNITS") {
			t.Fatalf("a content assertion over no units must fail closed: %+v", r)
		}
	}

	// A plausible rewrite that truncates, drops a key number, leaves a
	// placeholder and edits outside scope fails exactly the right rows.
	bad := view{before: before, after: map[string]string{
		"docs/runbook.md":  "Totals 72=35/32/5. TODO",
		"docs/frozen/a.md": "edited",
		"src/main.go":      "package main // edited",
	}}
	rows, _ = c.Evaluate(Input{Snapshot: bad, Changes: bad.changes()})
	got := map[string]string{}
	for _, r := range rows {
		if !r.Passed {
			got[r.AssertionID] = r.Diagnostic
		}
	}
	want := map[string]string{
		"untouched": "TOUCHED", "scope": "OUT_OF_SCOPE", "no-todo": "PATTERN_HITS",
		"keys": "LITERALS_MISSING", "ratio": "LENGTH_RATIO", "vacuous": "NO_UNITS",
	}
	if len(got) != len(want) {
		t.Fatalf("failed rows %v, want %v", got, want)
	}
	for id, diag := range want {
		if got[id] != diag {
			t.Fatalf("%s: got %q want %q", id, got[id], diag)
		}
	}
	codes := strings.Join(c.Blocking(rows), ",")
	if strings.Contains(codes, "VACUOUS") || !strings.Contains(codes, "ASSERTION_FAILED:KEYS") {
		t.Fatalf("optional rows must not block, required ones must: %s", codes)
	}
	// Rows never echo content, literals or patterns.
	raw, _ := json.Marshal(rows)
	for _, leaked := range []string{"72=35", "p99", "TODO", "edited", "runbook"} {
		if strings.Contains(string(raw), leaked) {
			t.Fatalf("matrix leaked %q: %s", leaked, raw)
		}
	}

	// A missing row for a required assertion is a bypass.
	if codes := c.Blocking(rows[1:]); !strings.Contains(strings.Join(codes, ","), "ASSERTION_NOT_EVALUATED:CHANGED") {
		t.Fatalf("bypass not detected: %v", codes)
	}
}

func TestWitnessPreimageReproducesDigest(t *testing.T) {
	witness := filepath.Join(t.TempDir(), "witness")
	if err := os.Mkdir(witness, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv(llm.WitnessDirEnv, witness)
	c, _ := Compile(DomainDoc, []Assertion{{ID: "keys", Kind: KindLiteralsPresent, Units: []string{"sec_a"}, Literals: []string{"Q3=42"}}})
	v := view{before: map[string]string{"sec_a": "old"}, after: map[string]string{"sec_a": "new Q3=42"}}
	rows, err := c.Evaluate(Input{Snapshot: v, Changes: v.changes(), Exact: true, TaskID: "doc-w1"})
	if err != nil || len(rows) != 1 || !rows[0].Passed {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
	files, _ := filepath.Glob(filepath.Join(witness, "records", "assertion_matrix", "*.json"))
	if len(files) != 1 {
		t.Fatalf("expected one witness record, got %v", files)
	}
	raw, _ := os.ReadFile(files[0])
	var rec struct {
		Preimages []string `json:"preimages"`
	}
	if err := json.Unmarshal(raw, &rec); err != nil || len(rec.Preimages) != 1 {
		t.Fatal(err)
	}
	if hash(rec.Preimages[0]) != rows[0].WitnessDigest || strings.Contains(string(raw), "new Q3") {
		t.Fatal("witness preimage must reproduce the digest without content")
	}
	again, err := c.Evaluate(Input{Snapshot: v, Changes: v.changes(), Exact: true})
	if err != nil || again[0].WitnessDigest == rows[0].WitnessDigest {
		t.Fatal("witness digest reused")
	}
}

func TestRegistryIsAppendOnlyAndDetectsTampering(t *testing.T) {
	dir := testRegistry(t)
	strong := []Assertion{
		{ID: "keys", Kind: KindLiteralsPresent, Units: []string{"docs/*.md"}, Literals: []string{"72=35/32/5"}},
		{ID: "gate", Kind: KindGatePass, Gate: "go_test"},
	}
	b, err := Bind("plan-1", strong, "", DomainRepo, "/repo/a", "L1", nil)
	if err != nil || b.Required() != 2 || len(b.Fingerprint) != 64 {
		t.Fatalf("register: %+v %v", b, err)
	}
	info, err := os.Stat(filepath.Join(dir, "plan-1.json"))
	if err != nil || info.Mode().Perm() != 0o400 {
		t.Fatalf("record must be read-only: %v %v", info, err)
	}

	// The executor may reference the plan, reproduce it, or pin its digest.
	for _, call := range []struct {
		supplied []Assertion
		sha      string
	}{{nil, ""}, {strong, ""}, {nil, b.Fingerprint}, {[]Assertion{strong[1], strong[0]}, b.Fingerprint}} {
		got, err := Bind("plan-1", call.supplied, call.sha, DomainRepo, "/repo/a", "L2", nil)
		if err != nil || got.Fingerprint != b.Fingerprint || len(got.Assertions) != 2 {
			t.Fatalf("rebind: %v", err)
		}
	}
	// It can never weaken, drop or replace them.
	weaker := []Assertion{{ID: "keys", Kind: KindLiteralsPresent, Units: []string{"docs/*.md"}, Literals: []string{"72=35/32/5"}, Optional: true}, strong[1]}
	for name, call := range map[string]func() error{
		"optional flip": func() error { _, err := Bind("plan-1", weaker, "", DomainRepo, "/repo/a", "L2", nil); return err },
		"drop one":      func() error { _, err := Bind("plan-1", strong[:1], "", DomainRepo, "/repo/a", "L2", nil); return err },
		"wrong digest": func() error {
			_, err := Bind("plan-1", nil, strings.Repeat("0", 64), DomainRepo, "/repo/a", "L2", nil)
			return err
		},
		"re-register": func() error {
			c, _ := Compile(DomainRepo, weaker)
			_, _, err := Register("plan-1", DomainRepo, "/repo/a", "L2", c)
			return err
		},
	} {
		if err := call(); !errors.Is(err, ErrTampered) {
			t.Fatalf("%s: want ErrTampered, got %v", name, err)
		}
	}
	if _, err := Bind("plan-1", nil, "", DomainRepo, "/repo/b", "L2", nil); !errors.Is(err, ErrTargetMismatch) {
		t.Fatalf("other target: %v", err)
	}
	if _, err := Bind("plan-1", nil, "", DomainDoc, "/repo/a", "L2", nil); !errors.Is(err, ErrTargetMismatch) {
		t.Fatalf("other domain: %v", err)
	}
	if _, err := Bind("plan-unknown", nil, "", DomainRepo, "/repo/a", "L2", nil); !errors.Is(err, ErrPlanUnknown) {
		t.Fatalf("unknown plan: %v", err)
	}
	if _, err := Bind("", strong, "", DomainRepo, "/repo/a", "L2", nil); !errors.Is(err, ErrPlanRequired) {
		t.Fatalf("assertions must be bound to a plan: %v", err)
	}
	if _, err := Bind("../plan", strong, "", DomainRepo, "/repo/a", "L2", nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("plan id must not name a path: %v", err)
	}

	// Editing the persisted record on disk is detected on the next load.
	path := filepath.Join(dir, "plan-1.json")
	raw, _ := os.ReadFile(path)
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(raw), `"go_test"`, `"go_vet"`, 1)), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := Bind("plan-1", nil, "", DomainRepo, "/repo/a", "L2", nil); !errors.Is(err, ErrTampered) {
		t.Fatalf("on-disk edit: %v", err)
	}
}

func TestConcurrentRegistrationFirstWriterWins(t *testing.T) {
	testRegistry(t)
	variants := [][]Assertion{
		{{ID: "keys", Kind: KindLiteralsPresent, Units: []string{"a.md"}, Literals: []string{"K1"}}},
		{{ID: "keys", Kind: KindLiteralsPresent, Units: []string{"a.md"}, Literals: []string{"K1"}, Optional: true}},
	}
	type result struct {
		variant int
		created bool
		err     error
	}
	results := make(chan result, 32)
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c, _ := Compile(DomainDoc, variants[i%2])
			_, created, err := Register("race", DomainDoc, "doc_1", "L1", c)
			results <- result{i % 2, created, err}
		}(i)
	}
	wg.Wait()
	close(results)
	created, winner := 0, -1
	var outcomes []result
	for r := range results {
		outcomes = append(outcomes, r)
		if r.created {
			created++
			winner = r.variant
		}
	}
	if created != 1 {
		t.Fatalf("exactly one registration must win, got %d", created)
	}
	for _, r := range outcomes {
		if r.variant == winner && r.err != nil || r.variant != winner && !errors.Is(r.err, ErrTampered) {
			t.Fatalf("variant %d (winner %d): %v", r.variant, winner, r.err)
		}
	}
}

func TestHaltPersistsAndFailsClosed(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "assertions")
	t.Setenv(DirEnv, dir)
	if Halted(DomainDoc, "doc_1") {
		t.Fatal("no registry means no halt")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("a halt query must not create the registry")
	}
	if err := Halt(DomainDoc, "doc_1", "plan-1", "DOC_READBACK_ASSERTION_FAILED"); err != nil {
		t.Fatal(err)
	}
	if err := Halt(DomainDoc, "doc_1", "plan-2", "DOC_READBACK_ASSERTION_FAILED"); err != nil {
		t.Fatal("a second halt is idempotent")
	}
	if !Halted(DomainDoc, "doc_1") || Halted(DomainDoc, "doc_2") || Halted(DomainRepo, "doc_1") {
		t.Fatal("halt must be scoped to one target")
	}
	if _, err := Bind("plan-3", []Assertion{{ID: "n", Kind: KindNonEmptyChange}}, "", DomainDoc, "doc_1", "L1", nil); !errors.Is(err, ErrHalted) {
		t.Fatalf("a halted target accepts no plan: %v", err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if !Halted(DomainDoc, "doc_2") {
		t.Fatal("an unsafe registry must fail closed")
	}
}
