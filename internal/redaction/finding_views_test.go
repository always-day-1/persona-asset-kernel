package redaction

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// referenceObjectArrayViews is the plain two-pass definition of the readings
// of an object array: once with the finding line numbers and once without. The
// collector may skip work, but it must produce exactly these containers and
// this narrative chain.
func referenceObjectArrayViews(items []any) (containers []string, chain []string) {
	kept := ""
	for _, skipLines := range []bool{false, true} {
		var parts []string
		for _, item := range items {
			if s := referenceNarrative(item, "", skipLines); strings.TrimSpace(s) != "" {
				parts = append(parts, s)
			}
		}
		if len(parts) < 2 {
			continue
		}
		if joined := strings.Join(parts, " "); len(joined) >= 12 && joined != kept {
			kept = joined
			containers = append(containers, joined)
		}
		if skipLines {
			chain = parts
		}
	}
	return containers, chain
}

func referenceNarrative(v any, key string, skipLines bool) string {
	if key != "" && reconSkipKeys[normalizeKeyName(key)] {
		return ""
	}
	var parts []string
	switch t := v.(type) {
	case string:
		return t
	case map[string]any:
		for _, k := range sortedMapKeys(t) {
			if skipLines && isFindingLines(t, k) {
				continue
			}
			if s := referenceNarrative(t[k], k, skipLines); s != "" {
				parts = append(parts, s)
			}
		}
	case []any:
		for _, item := range t {
			if s := referenceNarrative(item, "", skipLines); s != "" {
				parts = append(parts, s)
			}
		}
	}
	return strings.Join(parts, " ")
}

func sortedMapKeys(m map[string]any) []string {
	set := make(map[string]bool, len(m))
	for k := range m {
		set[k] = true
	}
	return sortedKeys(set)
}

func TestObjectArrayViewsMatchTheTwoPassDefinition(t *testing.T) {
	for name, tc := range map[string]struct {
		items string
		views int
	}{
		"no lines":                  {`[{"claim":"first conclusion"},{"claim":"second conclusion"}]`, 1},
		"no lines, other fields":    {`[{"answer":"yes, it retries","q":"does it retry"},{"answer":"no","q":"does it lock"}]`, 1},
		"no lines, with metadata":   {`[{"path":"a.go","symbol":"Run","claim":"first conclusion"},{"path":"b.go","claim":"second"}]`, 1},
		"no lines, too short":       {`[{"claim":"a"},{"claim":"b"}]`, 0},
		"no lines, one part":        {`[{"claim":"only one conclusion"},{"verified":true}]`, 0},
		"line span":                 {`[{"lines":"10-20","claim":"first conclusion"},{"lines":"L3","claim":"second conclusion"}]`, 2},
		"line span on one item":     {`[{"claim":"first conclusion"},{"lines":"7","claim":"second conclusion"}]`, 2},
		"line span on last item":    {`[{"claim":"first conclusion"},{"claim":"second"},{"lines":"7","claim":"third"}]`, 2},
		"numeric lines":             {`[{"lines":12,"claim":"first conclusion"},{"lines":[3,4],"claim":"second conclusion"}]`, 1},
		"list of spans":             {`[{"lines":["10-20","31"],"claim":"first conclusion"},{"claim":"second conclusion"}]`, 2},
		"lines hold text":           {`[{"lines":"verbatim text","claim":"first conclusion"},{"claim":"second conclusion"}]`, 1},
		"lines without a claim":     {`[{"lines":"10-20","note":"first conclusion"},{"note":"second conclusion"}]`, 1},
		"nested finding with lines": {`[{"detail":{"lines":"5-6","claim":"first conclusion"}},{"detail":{"claim":"second conclusion"}}]`, 2},
		"nested list with lines":    {`[{"items":[{"lines":"5","claim":"first conclusion"}]},"loose text"]`, 2},
		"lines below a skipped key": {`[{"kind":{"lines":"5","claim":"hidden"},"claim":"first conclusion"},{"claim":"second conclusion"}]`, 1},
		"only lines differ":         {`[{"lines":"1","claim":""},{"lines":"2","claim":""},{"claim":"first conclusion"}]`, 1},
	} {
		t.Run(name, func(t *testing.T) {
			decoded, err := decodeJSONUseNumber([]byte(tc.items))
			if err != nil {
				t.Fatal(err)
			}
			items := decoded.([]any)
			var c fieldCollector
			collectFields(items, "list", &c)
			var containers, chain []string
			for _, r := range c.recons {
				if r.path == "list" {
					containers = append(containers, r.joined)
				}
			}
			for _, ch := range c.chains {
				if ch.path == "list" && ch.kind == chainNarrative {
					chain = append(chain, ch.parts...)
				}
			}
			wantContainers, wantChain := referenceObjectArrayViews(items)
			if !reflect.DeepEqual(containers, wantContainers) || !reflect.DeepEqual(chain, wantChain) {
				t.Fatalf("containers=%q chain=%q\nwant       %q       %q", containers, chain, wantContainers, wantChain)
			}
			if len(containers) != tc.views {
				t.Fatalf("got %d readings, want %d: %q", len(containers), tc.views, containers)
			}
		})
	}
}

// A secret split over the claims must be found whether or not the findings
// carry line numbers, and benign findings of either shape must pass.
func TestSplitClaimsAreFoundWithAndWithoutLines(t *testing.T) {
	g := New(Config{})
	blob := base64.StdEncoding.EncodeToString([]byte("contact alice.redteam" + "@" + "example.com now"))
	digits := "9000000" + "00001234"
	for _, lines := range []bool{false, true} {
		build := func(claims ...string) map[string]any {
			items := make([]any, 0, len(claims))
			for i, claim := range claims {
				item := map[string]any{"claim": claim, "verified": true}
				if lines {
					item["lines"] = fmt.Sprintf("%d-%d", 10*i+1, 10*i+9)
				}
				items = append(items, item)
			}
			return map[string]any{"status": "OK", "findings": items}
		}
		gapBlocked(t, g, fmt.Sprintf("blob, lines=%v", lines), build(gapSplit(blob, 4)...), "EMAIL_ADDRESS_DENIED")
		gapBlocked(t, g, fmt.Sprintf("digits, lines=%v", lines), build(gapSplit(digits, 2)...), "LONG_NUMERIC_ID_DENIED")
		gapPass(t, g, fmt.Sprintf("benign, lines=%v", lines),
			build("该处先核对版本再写入。", "冲突时返回可恢复错误。", "调用方最多重试两次。"))
	}
}

func findingsPayload(n int, lines bool) any {
	items := make([]any, 0, n)
	for i := 0; i < n; i++ {
		item := map[string]any{
			"path": fmt.Sprintf("internal/pay/stage%d.go", i), "symbol": "Handle", "verified": true,
			"claim": "该处在进入下一状态前先核对版本，冲突时放弃写入并返回可恢复错误，调用方据此刷新后重试，最多两次。",
		}
		if lines {
			item["lines"] = fmt.Sprintf("%d-%d", i+1, i+12)
		}
		items = append(items, item)
	}
	return map[string]any{"status": "OK", "summary": "已完成梳理。", "findings": items}
}

// BenchmarkObjectArrayViews measures the reconstruction input of an object
// array, and BenchmarkInspectFindings the whole gate, for findings with and
// without line numbers.
//
//	go test ./internal/redaction -run='^$' -bench='ObjectArrayViews|InspectFindings' -benchmem
func BenchmarkObjectArrayViews(b *testing.B) {
	benchmarkFindings(b, func(payload any, _ []byte, _ *Gate) {
		var c fieldCollector
		collectFields(payload, "", &c)
	})
}

func BenchmarkInspectFindings(b *testing.B) {
	benchmarkFindings(b, func(_ any, raw []byte, g *Gate) {
		if v := g.InspectJSON(raw); !v.Passed {
			b.Fatalf("benign findings refused: %+v", v.Violations)
		}
	})
}

func benchmarkFindings(b *testing.B, run func(payload any, raw []byte, g *Gate)) {
	g := New(Config{SourceContents: map[string]string{
		"internal/pay/limits.go": "package pay\n\nfunc reviewFloor(amount int64, tier string) bool { return amount > tierLimits[tier].floor }\n",
	}})
	for _, lines := range []bool{true, false} {
		for _, n := range []int{10, 100, 1000} {
			payload := findingsPayload(n, lines)
			raw, err := json.Marshal(payload)
			if err != nil {
				b.Fatal(err)
			}
			b.Run(fmt.Sprintf("lines=%v/n=%d", lines, n), func(b *testing.B) {
				b.ReportAllocs()
				b.SetBytes(int64(len(raw)))
				for i := 0; i < b.N; i++ {
					run(payload, raw, g)
				}
			})
		}
	}
}
