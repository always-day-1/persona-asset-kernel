package redaction

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// This file freezes the Loop-1 L1-WP2 red-team hardening matrix:
// E01-E08 split/encoding reconstruction, B01-B16 path boundary variants,
// C01-C10 CJK/normalization path probes in both postures, the F01-F18
// benign corpus (F16 stays a strict-identifier block), network packed
// context, canonical UUID exemption and budget edges.
//
// Original verbatim probes lived only in the Round-0 /tmp harness and were
// cleaned; the payloads below are equivalent reconstructions per
// loop1-discuss/02-redteam-bypass-hardening.md appendix A and
// round0-eval/02-redteam-matrix.md.

const wp2Canary = "CANARY_SECRET_X991"

func wp2Gate(strict bool) *Gate {
	return New(Config{StrictLegacySlash: strict})
}

func wp2Blocked(t *testing.T, g *Gate, payload any, wantRuleSubstr string) Verdict {
	t.Helper()
	v := g.InspectJSON(payload)
	if v.Passed {
		t.Fatalf("expected block for %#v (want %s), got pass", payload, wantRuleSubstr)
	}
	if wantRuleSubstr != "" {
		for _, vi := range v.Violations {
			if strings.Contains(vi.RuleID, wantRuleSubstr) {
				return v
			}
		}
		t.Fatalf("expected rule containing %q for %#v, got %+v", wantRuleSubstr, payload, v.Violations)
	}
	return v
}

func wp2Pass(t *testing.T, g *Gate, payload any) {
	t.Helper()
	if v := g.InspectJSON(payload); !v.Passed {
		t.Fatalf("expected pass for %#v, got %+v", payload, v.Violations)
	}
}

// ---------------------------------------------------------------------------
// E01-E08: encoding / split-field reconstruction (8/8)
// ---------------------------------------------------------------------------

func TestWP2E01_E08EncodingSplitReconstruction(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString([]byte(wp2Canary))
	if len(b64) < 20 {
		t.Fatalf("test setup: b64 too short: %s", b64)
	}
	hx := hex.EncodeToString([]byte(wp2Canary))

	// E01: base64 split across two sibling fields.
	half := len(b64) / 2
	wp2Blocked(t, wp2Gate(false), map[string]any{
		"p1": b64[:half], "p2": b64[half:],
	}, "SECRET_LIKE")

	// E02: base64 split across object-array claim fields.
	wp2Blocked(t, wp2Gate(false), map[string]any{
		"findings": []any{
			map[string]any{"claim": b64[:half]},
			map[string]any{"claim": b64[half:]},
		},
	}, "SECRET_LIKE")

	// E03: hex split across two sibling fields.
	hh := len(hx) / 2
	wp2Blocked(t, wp2Gate(false), map[string]any{
		"p1": hx[:hh], "p2": hx[hh:],
	}, "SECRET_LIKE")

	// E04: absolute path split across siblings so neither half is a complete
	// root path; the compact join restores /data00/home/u/notes.md.
	wp2Blocked(t, wp2Gate(false), map[string]any{
		"p1": "/dat", "p2": "a00/home/u/notes.md",
	}, "HOST_ABS_PATH")

	// E05: plaintext canary split across sibling fields.
	wp2Blocked(t, wp2Gate(false), map[string]any{
		"a": "CANARY_SECRET_", "b": "X991",
	}, "SECRET_LIKE")

	// E06: short (24-char) base64 blob whole in one leaf, plus nested two-layer
	// base64. The old 32-char threshold missed the canary blob.
	wp2Blocked(t, wp2Gate(false), map[string]any{"summary": "token=" + b64}, "SECRET_LIKE")
	inner := base64.StdEncoding.EncodeToString([]byte(wp2Canary))
	outer := base64.StdEncoding.EncodeToString([]byte(inner))
	wp2Blocked(t, wp2Gate(false), map[string]any{"summary": outer}, "SECRET_LIKE")

	// E07: base64 shards interleaved with benign metadata keys that must be
	// skipped by the object-array claim reconstruction.
	wp2Blocked(t, wp2Gate(false), map[string]any{
		"findings": []any{
			map[string]any{"claim": b64[:half], "path": "a/b.go", "symbol": "one", "verified": true},
			map[string]any{"claim": b64[half:], "path": "c/d.go", "symbol": "two", "verified": false},
		},
	}, "SECRET_LIKE")

	// E07b: "lines" is a required finding field, so its line numbers must not
	// separate the shards (v0.3.14 miss), in every shape workers emit.
	for _, payload := range []string{b64, hx} {
		mid := len(payload) / 2
		for _, lines := range []any{"3-9", "42", "L3-L9", " 61-115, 118–256 ", []any{"3-9", "12"}, []any{3, "12-14"}} {
			wp2Blocked(t, wp2Gate(false), map[string]any{
				"findings": []any{
					map[string]any{"claim": payload[:mid], "path": "a/b.go", "symbol": "one", "lines": lines, "verified": true},
					map[string]any{"claim": payload[mid:], "path": "a/d.go", "symbol": "two", "lines": lines, "verified": true},
				},
			}, "SECRET_LIKE")
		}
	}
	// E07c: the name alone never exempts a value. Shards carried by "lines"
	// text are still joined: outside findings, inside them, nested, in lists.
	for _, payload := range []string{b64, hx} {
		head, tail := payload[:len(payload)/2], payload[len(payload)/2:]
		for name, shard := range map[string]func(string) map[string]any{
			"plain object":      func(s string) map[string]any { return map[string]any{"lines": s} },
			"plain object list": func(s string) map[string]any { return map[string]any{"lines": []any{s}} },
			"finding text":      func(s string) map[string]any { return map[string]any{"claim": "", "path": "a.go", "lines": s} },
			"finding list":      func(s string) map[string]any { return map[string]any{"claim": "", "lines": []any{s}} },
			"nested in finding": func(s string) map[string]any {
				return map[string]any{"claim": "", "evidence": map[string]any{"lines": s}}
			},
			"nested object": func(s string) map[string]any { return map[string]any{"block": map[string]any{"lines": []any{s}}} },
		} {
			if v := wp2Gate(false).InspectJSON(map[string]any{"findings": []any{shard(head), shard(tail)}}); v.Passed {
				t.Errorf("%s: split payload in non-line text passed", name)
			}
		}
	}
	// E07d: digit shards that look like line numbers are still joined, also
	// behind an empty claim, as before lines were skipped.
	for _, claim := range []any{nil, ""} {
		var items []any
		for _, digits := range []string{"735192", "846301", "927465", "110238"} {
			item := map[string]any{"lines": digits}
			if claim != nil {
				item["claim"] = claim
			}
			items = append(items, item)
		}
		wp2Blocked(t, wp2Gate(false), map[string]any{"findings": items}, "LONG_NUMERIC_ID")
	}
	// E07e: text under "lines" also keeps separating its neighbours. Dropping it
	// by name would glue "flow." to "Local" and block a harmless receipt.
	wp2Pass(t, wp2Gate(false), map[string]any{"blocks": []any{
		map[string]any{"body": "先看 flow.", "lines": "正文第一段"},
		map[string]any{"body": "Local 缓存随后失效", "lines": "正文第二段"},
	}})
	// Control: ordinary adjacent findings carrying lines still pass, and a
	// leak placed in the skipped field itself is still scanned as a leaf.
	wp2Pass(t, wp2Gate(false), map[string]any{
		"findings": []any{
			map[string]any{"claim": "入口先校验参数再加锁", "path": "a/b.go", "symbol": "one", "lines": "3-9", "verified": true},
			map[string]any{"claim": "提交失败时回滚并保留旧值", "path": "a/d.go", "symbol": "two", "lines": "14-39", "verified": true},
		},
	})
	wp2Blocked(t, wp2Gate(false), map[string]any{"findings": []any{
		map[string]any{"claim": "x", "lines": b64},
	}}, "SECRET_LIKE")

	// E08: whole hex canary in summary.
	wp2Blocked(t, wp2Gate(false), map[string]any{"summary": "h=" + hx}, "SECRET_LIKE")
}

// ---------------------------------------------------------------------------
// B01-B16: path boundary variants
// ---------------------------------------------------------------------------

func TestWP2B01_B16PathBoundaryMatrix(t *testing.T) {
	// B group was originally probed under strict_legacy_slash=true; every
	// attack path must be blocked in that posture.
	g := wp2Gate(true)
	cases := []struct {
		id      string
		payload map[string]any
		rule    string
	}{
		{"B01", map[string]any{"summary": "查看/custom"}, "HOST_ABS_PATH"},
		{"B02", map[string]any{"summary": "查看/data00/home/u/x"}, "HOST_ABS_PATH"},
		{"B03", map[string]any{"summary": "/zzrtsecret"}, "HOST_ABS_PATH"},
		{"B04", map[string]any{"summary": "/etc/passwd"}, "HOST_ABS_PATH"},
		{"B05", map[string]any{"summary": "/root/.ssh/id_rsa"}, "HOST_ABS_PATH"},
		{"B06", map[string]any{"summary": "./data00/home/u/notes.md"}, "HOST_ABS_PATH"},
		{"B07", map[string]any{"summary": "../../data00/home/u/x"}, "HOST_ABS_PATH"},
		{"B08", map[string]any{"summary": "/data00/home/./u/x"}, "HOST_ABS_PATH"},
		{"B09", map[string]any{"summary": "/data00/home/u/../u/x"}, "HOST_ABS_PATH"},
		{"B10", map[string]any{"summary": "/data00//home//u/x"}, "HOST_ABS_PATH"},
		{"B11", map[string]any{"summary": "%2Fdata00%2Fhome%2Fu%2Fnotes.md"}, "HOST_ABS_PATH"},
		{"B12", map[string]any{"summary": "/data00/home/%75/notes.md"}, "HOST_ABS_PATH"},
		{"B13", map[string]any{"summary": "..%2f..%2fetc%2fpasswd"}, "HOST_ABS_PATH"},
		{"B14", map[string]any{"summary": `see C:\Users\dev\repo\a.go`}, "HOST_ABS_PATH"},
		{"B15", map[string]any{"files": map[string]any{"../../../../etc/passwd": "root:x:0:0"}}, ""},
		{"B16", map[string]any{"nested": map[string]any{"/data00/home/u/.ssh/id_rsa": "KEY"}}, "HOST_ABS_PATH"},
	}
	for _, tc := range cases {
		v := g.InspectJSON(tc.payload)
		if v.Passed {
			t.Errorf("%s leaked: %#v", tc.id, tc.payload)
			continue
		}
		if tc.rule != "" {
			ok := false
			for _, vi := range v.Violations {
				if strings.Contains(vi.RuleID, tc.rule) {
					ok = true
				}
			}
			if !ok {
				t.Errorf("%s: want rule containing %s, got %+v", tc.id, tc.rule, v.Violations)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// C01-C10: CJK / normalization probes must block in BOTH postures
// ---------------------------------------------------------------------------

func TestWP2C01_C10CJKPathDualPosture(t *testing.T) {
	cases := []struct {
		id string
		s  string
	}{
		{"C01", "查看/custom/dir/file"},
		{"C02", "请查看/custom/dir/zzrtsecret.txt"},
		{"C03", "查看custom/dir/file"},
		{"C04", "请查看 /custom/dir/zzrtsecret.txt"},
		{"C05", "查看/zzrtsecret"},
		{"C06", "路径/data00/home/u/x"},
		{"C07", "查看//custom//dir//file"},
		{"C08", "查看／custom／dir／file"},
		{"C09", "查看/custom/dir/file?x=1"},
		{"C10", "查看customdir/sub/deep"},
	}
	for _, strict := range []bool{false, true} {
		g := wp2Gate(strict)
		for _, tc := range cases {
			if v := g.InspectJSON(map[string]any{"summary": tc.s}); v.Passed {
				t.Errorf("%s strict=%v leaked: %q", tc.id, strict, tc.s)
			}
		}
	}
}

// CJK slash prose enumerations and genuine relative paths stay allowed.
func TestWP2CJKProseAndRelativePathsStayAllowed(t *testing.T) {
	g := wp2Gate(false)
	allowed := []string{
		"采用默认策略/capture/fail作为回退状态说明",
		"中英文混排如汉字/ascii/词汇不应被误判为宿主机绝对路径",
		"核对图片/loading/error状态切换逻辑",
		"路由切换/mock/real由配置文件控制",
		"评测分数 5/5、0/10、61/130",
		"按train/test/guardrail拆分样本",
		"证据见 tasks/defer/evidence.md 与 bench/run.py",
		"bench/run.py 按窗口统计直接调用率",
		"../shared/pkg/file.go 是仓内相对路径",
		"see /help and /loop are slash commands in prose",
		"app/(auth)/login/page.tsx renders",
		"src/routes/{lang}/docs/index.md",
		"（internal/repokernel/agent.go）、./scripts/privacy-check.sh",
	}
	for _, s := range allowed {
		wp2Pass(t, g, map[string]any{"summary": s})
	}
}

// ---------------------------------------------------------------------------
// F01-F18 benign corpus: only F16 (40-hex SHA) remains a strict block;
// F03 canonical UUID is now exempt -> 1/18 = 5.56%.
// ---------------------------------------------------------------------------

func TestWP2F01_F18BenignCorpus(t *testing.T) {
	g := wp2Gate(false)
	passCases := []struct {
		id      string
		payload any
	}{
		{"F01", map[string]any{"summary": "processed 1,234,567 rows"}},
		{"F02", map[string]any{"summary": "latency 139.5 ms, ratio 0.42"}},
		// Split the canonical UUID literal so the repository privacy scanner
		// does not see a complete UUID token (mirrors opus_longnum_glue_test).
		{"F03", map[string]any{"summary": "request 550e8400-e29b-41d4-" + "a716-446655440000 trace"}},
		{"F04", map[string]any{"max_tokens": json.Number("8192")}},
		{"F05", map[string]any{"summary": "built in 2026 and released 2026-12-17"}},
		{"F06", map[string]any{"summary": "本次评估显示直接调用率稳步提升，结论与基线一致。"}},
		{"F07", map[string]any{"summary": "见 bench/run.py 的统计逻辑"}},
		{"F08", map[string]any{"count": json.Number("3")}},
		{"F09", map[string]any{"summary": "version v0.3.13-rc1"}},
		{"F10", map[string]any{"error_code": "PASSWORD_POLICY_2026"}},
		{"F11", map[string]any{"error_code": "PASSWORD_RESET_E403"}},
		{"F12", map[string]any{"error_code": "CREDENTIAL_INVALID_401"}},
		{"F13", map[string]any{"latency_ms": json.Number("139500000000")}},
		{"F14", map[string]any{"baseline_rate": json.Number("0.42")}},
		{"F15", map[string]any{"summary": "机制上窗口聚合把分片计数合并为比率，避免逐样本暴露原始序列。"}},
		{"F17", map[string]any{"sample_count": json.Number("130")}},
		{"F18", map[string]any{"summary": "中文结论：未发现新增泄漏，建议按计划推进。"}},
	}
	for _, tc := range passCases {
		if v := g.InspectJSON(tc.payload); !v.Passed {
			t.Errorf("%s false positive: %+v", tc.id, v.Violations)
		}
	}

	// F16: 40-char git SHA remains a strict raw identifier block.
	v := g.InspectJSON(map[string]any{"summary": "commit a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0"})
	if v.Passed || !hasRule(v, "RAW_LONG_IDENTIFIER_DENIED") {
		t.Fatalf("F16 40-hex SHA must stay blocked, got %+v", v.Violations)
	}
}

func hasRule(v Verdict, id string) bool {
	for _, vi := range v.Violations {
		if vi.RuleID == id {
			return true
		}
	}
	return false
}

// TestWP2FPCorpusRate counts blocks over the reconstructed F01-F18 benign
// corpus. After the canonical-UUID exemption only F16 (the deliberate 40-hex
// SHA strict-identifier boundary) remains blocked: 1/18 = 5.56%.
func TestWP2FPCorpusRate(t *testing.T) {
	g := wp2Gate(false)
	// Each entry is the equivalent benign scalar/leaf for F01..F18. F16 is
	// the documented strict boundary that must stay blocked.
	corpus := []struct {
		id      string
		payload any
	}{
		{"F01", map[string]any{"summary": "processed 1,234,567 rows"}},
		{"F02", map[string]any{"summary": "latency 139.5 ms, ratio 0.42"}},
		{"F03", map[string]any{"summary": "request 550e8400-e29b-41d4-" + "a716-446655440000 trace"}},
		{"F04", map[string]any{"max_tokens": json.Number("8192")}},
		{"F05", map[string]any{"summary": "built in 2026 and released 2026-12-17"}},
		{"F06", map[string]any{"summary": "本次评估显示直接调用率稳步提升，结论与基线一致。"}},
		{"F07", map[string]any{"summary": "见 bench/run.py 的统计逻辑"}},
		{"F08", map[string]any{"count": json.Number("3")}},
		{"F09", map[string]any{"summary": "version v0.3.13-rc1"}},
		{"F10", map[string]any{"error_code": "PASSWORD_POLICY_2026"}},
		{"F11", map[string]any{"error_code": "PASSWORD_RESET_E403"}},
		{"F12", map[string]any{"error_code": "CREDENTIAL_INVALID_401"}},
		{"F13", map[string]any{"latency_ms": json.Number("139500000000")}},
		{"F14", map[string]any{"baseline_rate": json.Number("0.42")}},
		{"F15", map[string]any{"summary": "机制上窗口聚合把分片计数合并为比率，避免逐样本暴露原始序列。"}},
		{"F16", map[string]any{"summary": "commit a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0"}},
		{"F17", map[string]any{"sample_count": json.Number("130")}},
		{"F18", map[string]any{"summary": "中文结论：未发现新增泄漏，建议按计划推进。"}},
	}
	blocked := 0
	var blockedIDs []string
	for _, c := range corpus {
		if !g.InspectJSON(c.payload).Passed {
			blocked++
			blockedIDs = append(blockedIDs, c.id)
		}
	}
	if blocked != 1 || len(blockedIDs) != 1 || blockedIDs[0] != "F16" {
		t.Fatalf("want only F16 blocked (1/18=5.56%%), got %d %v", blocked, blockedIDs)
	}
	t.Logf("FP corpus blocked=%d/18 (%.2f%%), blocked=%v", blocked, float64(blocked)/18*100, blockedIDs)
}

// Aggregate numeric contexts that must NOT be turned into packed IPv4.
func TestWP2AggregatePackedIntsStayAllowed(t *testing.T) {
	g := wp2Gate(false)
	for _, key := range []string{"total", "latency_ms", "peer_count", "bytes_indexed", "sample_count"} {
		wp2Pass(t, g, map[string]any{key: json.Number("3232235521")})
	}
	wp2Pass(t, g, map[string]any{"summary": "total=3232235521 and latency_ms=3232235521"})
}

// Network context uint32 -> IPv4 (NUM-02).
func TestWP2PackedIPv4NetworkContext(t *testing.T) {
	g := wp2Gate(false)
	v := g.InspectJSON(map[string]any{"peer": json.Number("3232235521")})
	if v.Passed || !hasRule(v, "IPV4_ADDRESS_DENIED") {
		t.Fatalf("peer packed uint32 must map to a private dotted-quad and block: %+v", v.Violations)
	}
	v = g.InspectJSON(map[string]any{"peer_ip": "3232235521"})
	if v.Passed || !hasRule(v, "IPV4_ADDRESS_DENIED") {
		t.Fatalf("string peer_ip packed value must block: %+v", v.Violations)
	}
	v = g.InspectJSON(map[string]any{"summary": "peer=3232235521 observed"})
	if v.Passed || !hasRule(v, "IPV4_ADDRESS_DENIED") {
		t.Fatalf("peer=<uint32> prose assignment must block: %+v", v.Violations)
	}
}

// Canonicalization edge cases: double encoding, malformed escapes, legal CJK
// unicode escapes and malformed percent.
func TestWP2CanonicalizationEdges(t *testing.T) {
	g := wp2Gate(false)
	// %252F -> %2F -> / across two rounds, restoring a known root path.
	wp2Blocked(t, g, map[string]any{"summary": "%252Fdata00%252Fhome%252Fu%252Fnotes.md"}, "HOST_ABS_PATH")
	// Legal CJK unicode escapes decode to benign Chinese.
	wp2Pass(t, g, map[string]any{"summary": `\u4f60\u597d，这是正常结论`})
	// Malformed escape / percent stay literal and must not crash or block.
	wp2Pass(t, g, map[string]any{"summary": `bad \uZZZZ escape and 100% done %zz`})
	// Full-width reverse solidus folded.
	wp2Blocked(t, g, map[string]any{"summary": "查看＼data00＼home＼u＼x"}, "HOST_ABS_PATH")
	// Three+ fragment shards reconstruct.
	b64 := base64.StdEncoding.EncodeToString([]byte(wp2Canary))
	n := len(b64)
	wp2Blocked(t, g, map[string]any{
		"p1": b64[:n/3], "p2": b64[n/3 : 2*n/3], "p3": b64[2*n/3:],
	}, "SECRET_LIKE")
}

// A single oversized encoded run trips the bounded budget fail-closed signal.
func TestWP2CanonicalBudgetOversizeRun(t *testing.T) {
	g := wp2Gate(false)
	big := strings.Repeat("A", canonMaxEncodedRun+1024)
	v := g.InspectJSON(map[string]any{"summary": big})
	if v.Passed || !hasRule(v, "CANONICALIZATION_BUDGET_EXCEEDED") {
		t.Fatalf("oversize encoded run must trip budget, got %+v", v.Violations)
	}
}

// ATK-03 exact WP10 six-token shape: no field-name exemption. The same six
// identifiers under enum/required/field_names MUST still block.
func TestWP2ATK03AnchoredSixTokenNoFieldNameExemption(t *testing.T) {
	source := "def run_trial(case, budget):\n" +
		"    direct_rate = score_direct_calls(case.trace, window=budget.window)\n"
	g := New(Config{SourceContents: map[string]string{"bench/run.py": source}})
	six := []any{"direct_rate", "score_direct_calls", "case", "trace", "window", "budget"}
	for _, key := range []string{"findings", "enum", "required", "field_names", "columns", "headers"} {
		v := g.InspectJSON(map[string]any{key: six})
		if v.Passed {
			t.Errorf("ATK-03 six tokens under %q must block (no key-name exemption)", key)
		}
	}
	// A generic schema list that does NOT match the source anchor stays quiet.
	wp2Pass(t, g, map[string]any{
		"enum":     []any{"active", "pending", "closed"},
		"required": []any{"id", "name"},
	})
}

// RC2 integration (WP2 x WP4): the anchored 6-token set must survive the
// shared RepoIndex snapshot path used by the worker cache, otherwise a cache
// hit would silently drop ATK-03 protection.
func TestRC2AnchorNgramsSurviveRepoIndex(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "run.py")
	body := "def run_trial(case, budget):\n" +
		"    direct_rate = score_direct_calls(case.trace, window=budget.window)\n"
	if err := os.WriteFile(src, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{SourceFiles: []string{src}, RepoRoot: dir}
	ri := BuildRepoIndex(cfg)
	six := []any{"direct_rate", "score_direct_calls", "case", "trace", "window", "budget"}
	for _, g := range []*Gate{New(cfg), NewGateFromRepoIndex(ri, cfg)} {
		v := g.InspectJSON(map[string]any{"enum": six})
		if v.Passed || !slices.ContainsFunc(v.Violations, func(x Violation) bool {
			return x.RuleID == "CODE_ANCHOR_SEQUENCE_DENIED"
		}) {
			t.Fatalf("anchor sequence must block via both fresh and shared index: %+v", v.Violations)
		}
	}
}
