package redaction

import (
	"encoding/json"
	"fmt"
	"testing"
)

func seamGate() *Gate {
	return New(Config{KnownRelPaths: []string{"src/parcel/loader.rs", "lib/parcel/retry.go", "lib/parcel/offset.go", "pkg/store/main.go"}})
}

func finding(claim, path, symbol string) map[string]any {
	return map[string]any{"claim": claim, "path": path, "symbol": symbol, "verified": true}
}

func bothLayers(t *testing.T, g *Gate, payload map[string]any) map[string]Verdict {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]Verdict{"gate": g.InspectJSON(payload), "structural": InspectStructuralJSONWithRelPaths(raw, g.RelPathSet())}
}

// Complete fields that merely touch in a reconstruction are not a leak: the
// path is a locked anchor, so refusing them leaves no rewrite that can pass.
func TestReconSeamsKeepCompleteNeighbours(t *testing.T) {
	g := seamGate()
	for name, payload := range map[string]map[string]any{
		"path then key symbol": {"findings": []any{
			finding("标签由批次号和序号拼成。", "src/parcel/loader.rs", "shard_key"),
			finding("装载前先核对数量。", "src/parcel/loader.rs", "secret_label"),
		}},
		"path then key symbol after prose": {"findings": []any{
			finding("The retry keeps its original identity.", "lib/parcel/retry.go", "parcel_key"),
		}},
		"intent word then path then symbol": {"findings": []any{
			finding("Offsets move after the last check", "lib/parcel/offset.go", "advance"),
		}},
		"sentence about a package then path": {"findings": []any{
			finding("It is only called by the same package.", "scripts/style/run.go", "Collect"),
		}},
		"sentence about a package then symbol": {"items": []any{
			"The caller reads this from the package result.", "l2_worker_run",
		}},
		"masked list under a credential name": {"credentials": []any{"[redacted]", "[redacted]"}},
	} {
		for layer, v := range bothLayers(t, g, payload) {
			if !v.Passed {
				t.Errorf("%s: %s refused: %+v", name, layer, v.Violations)
			}
		}
	}
}

// Every value below stays refused however it is cut into fields, also next to
// a complete path or sentence that looks like a natural seam.
func TestReconSeamsRefuseSplitValues(t *testing.T) {
	g := seamGate()
	values := []string{
		"/home/alice/app/run.log", "home/alice/app/run.log", "/data00/home/alice/x.go", "/custom/dir/file.txt",
		"C:/Users/alice/x.txt", "~/.ssh/id_rsa", "conf/id_rsa", "conf/a.credentials", "keys/private_key.pem",
		"app/x.hidden_key.pem", "deploy/k.crt.key", "检查 custom/x.html/sub/dir", "ops/x.go/home/alice/run",
		"func Load(ctx context.Context) error {", "return svc.Load(ctx)",
		"the code says return svc.Load(ctx) here", "this file starts with package com.acme.billing;",
	}
	for _, value := range values {
		if g.InspectJSON(map[string]any{"items": []any{value}}).Passed {
			t.Fatalf("fixture %q is not refused whole", value)
		}
		r := []rune(value)
		for i := 1; i < len(r); i++ {
			a, b := string(r[:i]), string(r[i:])
			for shape, payload := range map[string]map[string]any{
				"list":          {"items": []any{a, b}},
				"siblings":      {"a": a, "b": b},
				"findings":      {"findings": []any{map[string]any{"claim": a}, map[string]any{"claim": b}}},
				"behind a path": {"items": []any{"pkg/store/main.go", a, b}},
				"behind prose":  {"items": []any{"The worker writes its result there.", a, b}},
				"invisible cut": {"items": []any{a + "\u200b", b}},
				"before emoji":  {"items": []any{a, b, "⚠️ 注意"}},
			} {
				if gluedDecoy[shape] && !decoyProof[value] {
					continue
				}
				if g.InspectJSON(payload).Passed {
					t.Errorf("%s: %q | %q passed", shape, a, b)
				}
			}
		}
	}
}

var gluedDecoy = map[string]bool{"behind a path": true, "behind prose": true}

// decoyProof lists the values whose match does not depend on what stands in
// front of them. The others lose their left boundary to a glued decoy, which
// is a limit of the plain join and not of the seams.
var decoyProof = map[string]bool{
	"~/.ssh/id_rsa": true, "conf/id_rsa": true, "keys/private_key.pem": true, "app/x.hidden_key.pem": true,
	"deploy/k.crt.key": true, "conf/a.credentials": true, "ops/x.go/home/alice/run": true,
	"the code says return svc.Load(ctx) here": true, "this file starts with package com.acme.billing;": true,
}

func TestNaturalSeams(t *testing.T) {
	for _, tc := range []struct {
		left, next, rest string
		path, code       bool
	}{
		{"src/parcel/loader.rs", "shard_key", "shard_key", true, false},
		{"src/parcel/loader.rs", "ecret_ref", "ecret_ref", false, false},
		{"src/parcel/a.c", "redentials", "redentialsshard_key", false, false},
		{"src/x.h", "idden_key.pem", "idden_key.pem", false, false},
		{"src/parcel/loader.rs", "_key", "_key", false, false},
		{"src/parcel/", "loader.rs", "loader.rs", false, false},
		{"src/x.h", "tml/sub/dir", "tml/sub/dir", false, false},
		{"/src/parcel/loader.rs", "shard_key", "shard_key", false, false},
		{"h", "ome/alice/x.go", "ome/alice/x.go", false, false},
		{"last check", "lib/offset.go", "lib/offset.goadvance", true, false},
		{"called by the same package.", "scripts/run.go", "scripts/run.go", true, true},
		{"sits in the package com.", "acme", "acme", false, false},
		{"sits in the package acme.", "billing here", "billing here", false, false},
		{"the code says return svc.", "Load(ctx)", "Load(ctx)", false, false},
		{"package acme.", "Billing_core", "Billing_core", false, false},
	} {
		s := seam{left: tc.left, next: tc.next, rest: tc.rest}
		t.Run(fmt.Sprintf("%s|%s", tc.left, tc.next), func(t *testing.T) {
			if got := s.naturalForPaths(nil); got != tc.path {
				t.Errorf("naturalForPaths = %v, want %v", got, tc.path)
			}
			if got := s.naturalForCode(); got != tc.code {
				t.Errorf("naturalForCode = %v, want %v", got, tc.code)
			}
		})
	}
}

// A dropped seam match must not hide a real one that a sliding window finds
// later under the same rule and field.
func TestReconSeamDropKeepsLaterMatch(t *testing.T) {
	items := []any{"src/parcel/loader.rs", "shard_key"}
	for i := 0; i < 80; i++ {
		items = append(items, fmt.Sprintf("第%d条说明。", i))
	}
	items = append(items, "/ho", "me/alice/app/run.log")
	if v := seamGate().InspectJSON(map[string]any{"items": items}); v.Passed {
		t.Fatal("a split host path behind a natural seam passed")
	}
}

// A directory of the repository behind a locating word is refused although it
// is relative already; the repair spells it without slashes. A directory the
// repository does not hold stays refused.
func TestRelativizeSpellsRepositoryDirectory(t *testing.T) {
	g := New(Config{KnownRelPaths: []string{"server/internal/modules/mail/send.go", "server/home/app/x.go"}})
	for in, want := range map[string]string{
		"只读规则位于 modules/mail 实现，本次未读取。": "只读规则位于 modules > mail 实现，本次未读取。",
		"检查 internal/modules/mail 的内容。": "检查 internal > modules > mail 的内容。",
		"检查 custom/dir/file 的内容。":       "",
		"检查 modules/mai 的内容。":           "",
		"检查 home/app 的内容。":              "",
		"检查 /modules/mail 的内容。":         "",
	} {
		if g.InspectJSON(map[string]any{"gaps": []any{in}}).Passed {
			t.Errorf("%q is not refused", in)
		}
		got, changed := g.RelativizeHostPaths(in, "")
		if want == "" {
			if changed {
				t.Errorf("%q became %q", in, got)
			}
			continue
		}
		if got != want || !g.InspectJSON(map[string]any{"gaps": []any{got}}).Passed {
			t.Errorf("%q became %q, want %q to pass", in, got, want)
		}
	}
}
