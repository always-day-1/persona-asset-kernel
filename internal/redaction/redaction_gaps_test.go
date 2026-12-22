package redaction

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every secret below is synthetic and assembled at run time, so neither this
// file nor the repository audit ever sees a complete token.
var gapSecrets = map[string]string{
	"email":      "alice.redteam" + "@" + "example.com",
	"github":     "gh" + "p_" + "SYNTHETICSYNTHETIC0123456789",
	"aws":        "AK" + "IA" + "SYNTHETIC0EXAMPL",
	"slack":      "xo" + "xb-" + "000000000000-SyntheticSyntheticAb",
	"google":     "AI" + "za" + "SyntheticSyntheticSynthetic01234567",
	"base64mail": base64.StdEncoding.EncodeToString([]byte("contact alice.redteam" + "@" + "example.com now")),
	"hexmail":    hex.EncodeToString([]byte("contact alice.redteam" + "@" + "example.com")),
	"idcard":     "110105194912310" + "02X",
}

func gapSplit(s string, n int) []string {
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, s[i*len(s)/n:(i+1)*len(s)/n])
	}
	return out
}

func gapFindings(key string, values []string) map[string]any {
	items := make([]any, 0, len(values))
	for i, v := range values {
		item := map[string]any{
			"path": "pricing/risk.go", "lines": fmt.Sprint(i + 1), "symbol": "riskTierFor",
			"claim": "该处负责分级判断。", "verified": true,
		}
		item[key] = v
		items = append(items, item)
	}
	return map[string]any{"status": "OK", "summary": "已完成梳理。", "findings": items}
}

func gapArray(key string, values []string) map[string]any {
	items := make([]any, 0, len(values))
	for _, v := range values {
		items = append(items, v)
	}
	return map[string]any{"status": "OK", key: items}
}

func gapObject(values []string) map[string]any {
	obj := map[string]any{}
	for i, v := range values {
		obj[fmt.Sprintf("k%03d", i)] = v
	}
	return map[string]any{"status": "OK", "metrics": obj}
}

// gapVerdicts inspects payload with the outbound gate and the L1 backstop.
func gapVerdicts(t *testing.T, g *Gate, payload any) map[string]Verdict {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]Verdict{"gate": g.InspectJSON(raw), "backstop": InspectStructuralJSON(raw)}
}

func gapBlocked(t *testing.T, g *Gate, name string, payload any, rule string) {
	t.Helper()
	for where, v := range gapVerdicts(t, g, payload) {
		if v.Passed {
			t.Errorf("%s: %s let the payload through", name, where)
		} else if rule != "" && !hasRule(v, rule) {
			t.Errorf("%s: %s blocked without %s: %+v", name, where, rule, v.Violations)
		}
	}
}

func gapPass(t *testing.T, g *Gate, name string, payload any) {
	t.Helper()
	for where, v := range gapVerdicts(t, g, payload) {
		if !v.Passed {
			t.Errorf("%s: %s refused benign content: %+v", name, where, v.Violations)
		}
	}
}

func TestSplitSecretsBehindDecoysAreBlocked(t *testing.T) {
	g := New(Config{})
	decoys := map[string]func(int) string{
		"prose": func(i int) string { return fmt.Sprintf("第 %d 处先核对版本再写入。", i) },
		"ident": func(i int) string { return fmt.Sprintf("applyCouponStack%d", i) },
	}
	shapes := map[string]func([]string) map[string]any{
		"array":  func(v []string) map[string]any { return gapArray("gaps", v) },
		"object": gapObject,
		"claim":  func(v []string) map[string]any { return gapFindings("claim", v) },
		"symbol": func(v []string) map[string]any { return gapFindings("symbol", v) },
		"path":   func(v []string) map[string]any { return gapFindings("path", v) },
		"kind":   func(v []string) map[string]any { return gapFindings("kind", v) },
	}
	// Decoy kind and shard count rotate over the cases: the full cross product
	// takes minutes under the race detector.
	decoyNames, widths := []string{"prose", "ident"}, []int{2, 5, 16}
	cases := 0
	for secretName, secret := range gapSecrets {
		for shapeName, shape := range shapes {
			for _, before := range []int{0, 8, 64} {
				for _, after := range []int{0, 2} {
					decoyName, pieces := decoyNames[cases/3%2], widths[(cases+cases/6)%3]
					decoy := decoys[decoyName]
					cases++
					var parts []string
					for i := 0; i < before; i++ {
						parts = append(parts, decoy(i))
					}
					parts = append(parts, gapSplit(secret, pieces)...)
					for i := 0; i < after; i++ {
						parts = append(parts, decoy(900+i))
					}
					name := fmt.Sprintf("%s/%s/%s/before=%d/pieces=%d/after=%d", secretName, decoyName, shapeName, before, pieces, after)
					gapBlocked(t, g, name, shape(parts), "")
				}
			}
		}
	}
}

func TestSymbolAndPathSplitsOfEveryWidthAreBlocked(t *testing.T) {
	g := New(Config{})
	rules := map[string]string{
		"email": "EMAIL_ADDRESS_DENIED", "github": "CRED_GITHUB_PAT", "aws": "CRED_AWS_KEY",
		"slack": "CRED_SLACK_TOKEN", "google": "CRED_GOOGLE_API_KEY",
	}
	for secretName, rule := range rules {
		for _, key := range []string{"symbol", "path"} {
			for pieces := 2; pieces <= 16; pieces++ {
				name := fmt.Sprintf("%s/%s/%d", secretName, key, pieces)
				gapBlocked(t, g, name, gapFindings(key, gapSplit(gapSecrets[secretName], pieces)), rule)
			}
		}
	}
}

func TestEncodedBlobBehindDecoysIsBlocked(t *testing.T) {
	g := New(Config{})
	secret := gapSecrets["base64mail"]
	identifiers := func(n int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "reconcileCouponStackDepth%d ", i)
		}
		return b.String()
	}
	readable := func(n int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			b.WriteString(base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("harmless words %d", i))) + " ")
		}
		return b.String()
	}
	for _, n := range []int{0, 7, 8, 9, 31, 64} {
		gapBlocked(t, g, fmt.Sprintf("identifiers=%d", n), map[string]any{"summary": identifiers(n) + secret}, "EMAIL_ADDRESS_DENIED")
		gapBlocked(t, g, fmt.Sprintf("readable=%d", n), map[string]any{"summary": readable(n) + secret}, "EMAIL_ADDRESS_DENIED")
	}
	gapPass(t, g, "identifiers only", map[string]any{"summary": identifiers(64)})
	gapPass(t, g, "readable blobs only", map[string]any{"summary": readable(64)})
}

func TestReconstructionLimitsFailClosed(t *testing.T) {
	g := New(Config{})
	var blobs strings.Builder
	for i := 0; i <= canonMaxPayloadBlobs; i++ {
		blobs.WriteString(base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("harmless words %d", i))) + " ")
	}
	gapBlocked(t, g, "too many blobs", map[string]any{"summary": blobs.String()}, "CANONICALIZATION_BUDGET_EXCEEDED")

	budget := &canonBudget{windowBytes: reconWindowMaxText}
	scanChain(fragmentChain{kind: chainArray, parts: []string{"alpha", "beta"}}, chainRules{}, budget, func(chainHit) {}, func(string) {})
	if !budget.exceeded {
		t.Fatal("an exhausted window budget must be reported")
	}
	c := &fieldCollector{joinedBytes: reconWindowMaxText}
	if c.container("$.gaps", []string{"alpha", "beta"}); !c.exceeded {
		t.Fatal("an exhausted container budget must be reported")
	}
}

func TestBenignLongListsStayAllowed(t *testing.T) {
	g := New(Config{})
	list := func(n int, f func(int) string) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = f(i)
		}
		return out
	}
	pick := func(values ...string) func(int) string {
		return func(i int) string { return values[i%len(values)] }
	}
	lists := map[string][]string{
		"prose":      list(120, func(i int) string { return fmt.Sprintf("第 %d 处先核对版本再写入。", i) }),
		"symbols":    list(120, pick("load_order_ref", "step2_run", "Apply", "retryBudget", "tokenBucket", "parseKeyValue", "deadline")),
		"files":      list(120, pick("cmd/main.go", "internal/pay/risk.go", "docs/README.md", "Makefile", "go.mod")),
		"assets":     list(120, pick("mac-16"+"@2x.png", "mac-128"+"@2x.png", "icon"+"@3x.webp", "index.css")),
		"modules":    list(120, pick("example.com/x/net"+"@v0.38.0", "example.com/y/sync"+"@v1.2.3", "react"+"@18.3.1")),
		"decorators": list(120, pick("app", "@app.route", "handler", "@pytest.fixture", "@Override", "com.example.Risk")),
		"versions":   list(120, func(i int) string { return fmt.Sprintf("%d.%d.%d", i%3, i%27, i%11) }),
		"durations":  list(120, func(i int) string { return fmt.Sprintf("%dns", 13000000000+i*7919) }),
		"dates":      list(120, func(i int) string { return fmt.Sprintf("2026-%02d-%02d", i%12+1, i%28+1) }),
		"base64ish":  list(120, pick("reconcileCouponStackDepth", "applyFeedbackSpanRedactions", "inspectStructuralPayload")),
	}
	for name, values := range lists {
		// The leading eight fragments are also judged as one glued text, which
		// refuses '@' entries there; the sliding windows behind them must not.
		values = append(list(canonMaxReconParts, func(i int) string { return fmt.Sprintf("Handle%d", i) }), values...)
		gapPass(t, g, name+"/array", gapArray("gaps", values))
		if name != "decorators" { // an address-shaped symbol next to its path field
			gapPass(t, g, name+"/symbol", gapFindings("symbol", values))
		}
	}
	gapPass(t, g, "secret-named symbols", gapArray("gaps", list(120, pick("load_secret_ref", "step2_run", "password_policy", "Apply"))))
	// Abbreviated hashes per finding are ordinary evidence.
	gapPass(t, g, "short hashes", gapFindings("symbol", list(60, func(i int) string { return fmt.Sprintf("%07x", 0xa1b2c3+i*7919) })))
}

func TestBuiltInCredentialFamilies(t *testing.T) {
	g := New(Config{})
	fill := func(n int) string { return strings.Repeat("Synth3tic", n/9+1)[:n] }
	samples := map[string][]string{
		"CRED_GITHUB_PAT": {"gh" + "p_" + fill(24), "gh" + "o_" + fill(24), "gh" + "u_" + fill(24), "gh" + "s_" + fill(24), "gh" + "r_" + fill(24), "github" + "_pat_" + fill(24)},
		"CRED_AWS_KEY":    {"AK" + "IA" + "SYNTHETIC0EXAMPL", "AS" + "IA" + "SYNTHETIC0EXAMPL"},
		"CRED_SK_KEY":     {"s" + "k-" + fill(24), "s" + "k-proj-" + fill(24)},
		"CRED_SLACK_TOKEN": {"xo" + "xa-" + fill(24), "xo" + "xb-" + fill(24), "xo" + "xp-" + fill(24), "xo" + "xr-" + fill(24),
			"xo" + "xs-" + fill(24), "xa" + "pp-1-" + fill(24)},
		"CRED_GOOGLE_API_KEY": {"AI" + "za" + fill(35), "ya" + "29." + fill(24), "GOC" + "SPX-" + fill(24)},
		"CRED_JWT":            {"ey" + "J" + fill(12) + ".ey" + "J" + fill(12) + "." + fill(12)},
		"CRED_VENDOR_TOKEN": {"gl" + "pat-" + fill(20), "sk" + "_live_" + fill(24), "rk" + "_live_" + fill(24), "sk" + "_test_" + fill(24), "npm" + "_" + fill(36),
			"hf" + "_" + fill(32), "py" + "pi-" + fill(44), "S" + "G." + fill(20) + "." + fill(20), "LT" + "AI" + fill(20), "AK" + "LT" + fill(24)},
	}
	for rule, values := range samples {
		for _, v := range values {
			payload := map[string]any{"findings": []any{map[string]any{"claim": "夹具里出现 " + v + " 建议替换。"}}}
			for where, verdict := range gapVerdicts(t, g, payload) {
				found := false
				for _, x := range verdict.Violations {
					found = found || x.RuleID == rule && x.Category == "credential"
				}
				if !found {
					t.Errorf("%s: %s sample %q… not reported as a credential: %+v", rule, where, v[:6], verdict.Violations)
				}
			}
		}
	}
}

func TestCredentialSentences(t *testing.T) {
	g := New(Config{})
	value := "Zx9" + "kQ2vLm7Pt"
	for _, text := range []string{
		"The admin password is " + value + ", rotate it.",
		"the token for staging was reset to " + value,
		"passphrase was `" + value + "`",
		"数据库口令为 " + value + "，请尽快更换。",
		"当前密码是" + value,
		"密钥已改为「" + value + "」",
		"口令：" + value,
	} {
		gapBlocked(t, g, text, map[string]any{"claim": text}, "CREDENTIAL_PROSE_DENIED")
	}
	for _, text := range []string{
		"password is required before login",
		"The password is hashed with bcrypt before storage.",
		"token is sha256-hashed and compared in constant time",
		"token is validated by validateSessionToken2",
		"密码为空时直接返回错误",
		"口令为必填项，缺失时拒绝请求。",
		"密钥是从 secret_loader.go 读取的",
		"token 为 [REDACTED]",
		"password: $0.password",
		"the key is orderId2 and the value is the tier",
		"令牌是在 2026-12-01 引入的",
	} {
		gapPass(t, g, text, map[string]any{"claim": text})
	}
}

func TestInvisibleAndFullWidthObfuscation(t *testing.T) {
	g := New(Config{})
	for _, hidden := range []string{"\u00ad", "\u200b", "\u2060", "\u180e", "\u034f", "\ufe0f", "\u202e"} {
		for _, name := range []string{"email", "slack", "google"} {
			secret := gapSecrets[name]
			gapBlocked(t, g, fmt.Sprintf("%s with %U", name, []rune(hidden)[0]),
				map[string]any{"claim": "联系 " + secret[:9] + hidden + secret[9:]}, "")
		}
	}
	wide := func(s string) string {
		return strings.Map(func(r rune) rune {
			if r > 0x20 && r < 0x7F {
				return r + 0xFEE0
			}
			return r
		}, s)
	}
	gapBlocked(t, g, "full-width at", map[string]any{"claim": strings.Replace(gapSecrets["email"], "@", "＠", 1)}, "EMAIL_ADDRESS_DENIED")
	gapBlocked(t, g, "full-width address", map[string]any{"claim": wide(gapSecrets["email"])}, "EMAIL_ADDRESS_DENIED")
	gapBlocked(t, g, "full-width key", map[string]any{"claim": wide(gapSecrets["aws"])}, "CRED_AWS_KEY")
	gapPass(t, g, "full-width punctuation", map[string]any{"claim": "先核对版本：若过期（见上文），则重试；否则返回。"})
}

func TestStrongPII(t *testing.T) {
	g := New(Config{})
	phone, id, card := "138"+"00138000", gapSecrets["idcard"], "4111"+" 1111 1111 "+"1111"
	for text, rule := range map[string]string{
		"联系人手机 " + phone:                                  "PHONE_NUMBER_DENIED",
		"回调里写死了 " + phone + "。":                           "PHONE_NUMBER_DENIED",
		"call +86 " + phone + " first":                    "PHONE_NUMBER_DENIED",
		"电话 138" + "-0013-" + "8000":                      "PHONE_NUMBER_DENIED",
		"电话 138" + " 0013 " + "8000":                      "PHONE_NUMBER_DENIED",
		"身份证 " + id + " 已写入夹具":                            "ID_CARD_NUMBER_DENIED",
		"证件 " + id[:6] + " " + id[6:14] + " " + id[14:]:   "ID_CARD_NUMBER_DENIED",
		"证件 " + id[:6] + "-" + id[6:14] + "-" + id[14:]:   "ID_CARD_NUMBER_DENIED",
		"测试卡 " + card:                                     "BANK_CARD_NUMBER_DENIED",
		"测试卡 " + strings.ReplaceAll(card, " ", "-") + "。": "BANK_CARD_NUMBER_DENIED",
	} {
		gapBlocked(t, g, text, map[string]any{"claim": text}, rule)
	}
	gapBlocked(t, g, "phone key", map[string]any{"contact": map[string]any{"mobile": phone}}, "PHONE_NUMBER_DENIED")
	gapBlocked(t, g, "numeric phone key", map[string]any{"contact": map[string]any{"mobile": json.Number(phone)}}, "")
}

func TestNumbersInEngineeringTextStayAllowed(t *testing.T) {
	g := New(Config{})
	for _, text := range []string{
		"超时上限为 15000000000 ns，约 15 秒。",
		"耗时 13812345678 ns",
		"took 13812345678ns to finish",
		"timeout: 15000000000",
		"堆内存峰值 17179869184 字" + "节",
		"size=13958643712 bytes",
		"共处理 13812345678 条记录",
		"elapsed_ns: 13812345678",
		"时间戳 1766361600 对应当天零点",
		"2026-12-22 10:30:45 开始出现超时",
		"重试间隔依次为 1000 2000 4000 8000 毫秒",
		"缓冲区分档 4096 5120 6144 7168",
		"错误码 40001-40010 由网关返回",
		"查询耗时从 1250 ms 降到 90 ms，P99 为 180 ms。",
		"先查 retryBudget 是否为 0，再看 errCouponStackExceeded 的调用方。",
		"if the lock is held longer than 30s, the worker returns ErrTimeout",
		"goroutine 泄漏来自未关闭的 ticker，见 worker.go 第 120-138 行。",
	} {
		gapPass(t, g, text, map[string]any{"status": "OK", "findings": []any{map[string]any{"claim": text}}})
	}
	// A four-part version has the shape of an IPv4 address and stays subject to
	// that long-standing rule; none of the number rules added here may fire.
	for _, text := range []string{"构建号 5.15" + ".120.3 在测试机上可用", "升级到 1.24" + ".4.2 后恢复", "版本 1380" + ".0138.0000.1"} {
		for where, v := range gapVerdicts(t, g, map[string]any{"claim": text}) {
			for _, x := range v.Violations {
				if x.RuleID != "IPV4_ADDRESS_DENIED" {
					t.Errorf("%s: %s reported %s", text, where, x.RuleID)
				}
			}
		}
	}
	gapPass(t, g, "metric keys", map[string]any{"metrics": map[string]any{
		"duration_ns": json.Number("13812345678"), "total_bytes": json.Number("17179869184"), "count": json.Number("15000000000"),
	}})
}

func TestShortConfigLinesAreIndexed(t *testing.T) {
	file := filepath.Join(t.TempDir(), "risk.yaml")
	yaml := "risk:\n  review_amount: 7300\n  refund_limit: 183\n\n  min_age: 27\n  cool_days: 45\n  reject_score: 71\n  velocity_weight: 42\n"
	if err := os.WriteFile(file, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	consts := "package pay\n\nconst (\n\treviewFloor = 11\n\trefundFloor = 29\n\n\tvelocityCeil = 47\n\tcooldownDays = 83\n)\n"
	g := New(Config{DataFiles: []string{file}, SourceContents: map[string]string{"pay/limits.go": consts}})
	for name, text := range map[string]string{
		"yaml block":            "review_amount: 7300\n  refund_limit: 183\n\n  min_age: 27\n  cool_days: 45",
		"yaml on one line":      "配置为 review_amount: 7300 refund_limit: 183 min_age: 27 cool_days: 45",
		"yaml from the tail":    "min_age: 27, cool_days: 45, reject_score: 71, velocity_weight: 42",
		"yaml three-line quote": "cool_days: 45 reject_score: 71 velocity_weight: 42",
		"const block":           "reviewFloor = 11\nrefundFloor = 29\nvelocityCeil = 47\ncooldownDays = 83",
	} {
		if g.InspectJSON(map[string]any{"claim": text}).Passed {
			t.Errorf("%s: verbatim configuration lines passed", name)
		}
	}
	for _, text := range []string{
		"风控分三档，另有冷却与最低年龄两个参数。",
		"review_amount 与 refund_limit 两个阈值差距过大，建议补充中间档。",
		"min_age 与 cool_days 未做下限校验。",
	} {
		if v := g.InspectJSON(map[string]any{"claim": text}); !v.Passed {
			t.Errorf("conclusion refused: %+v", v.Violations)
		}
	}
}

func TestShortLinesBeyondVerbatimCapAreIndexed(t *testing.T) {
	var src strings.Builder
	src.WriteString("package pay\n\n")
	for i := 0; i < 3*maxVerbatimLineWindows; i++ {
		fmt.Fprintf(&src, "func handleOrderStage%d(ctx context.Context) error { return runStage%d(ctx) }\n", i, i)
	}
	src.WriteString("\nconst (\n\tlateFloorA = 13\n\tlateFloorB = 31\n\tlateFloorC = 59\n\tlateCeilD = 71\n)\n")
	g := New(Config{SourceContents: map[string]string{"pay/late.go": src.String()}})
	if g.InspectJSON(map[string]any{"claim": "lateFloorA = 13\nlateFloorB = 31\nlateFloorC = 59\nlateCeilD = 71"}).Passed {
		t.Fatal("constants behind the verbatim window cap passed")
	}
}

func TestTokenEdgesMatchTheTokenizer(t *testing.T) {
	for _, s := range []string{"", "a", "tier_a: 120, 中文b c", "，x=1", "αβ go_1 限额 9", "one two three four five"} {
		all := tokenizeAlnumCJK(s)
		if n := countTokens(s, 100); n != len(all) {
			t.Fatalf("countTokens(%q)=%d, tokenizer found %d", s, n, len(all))
		}
		for n := 0; n <= len(all)+1; n++ {
			k := min(n, len(all))
			if got := tokenizeAlnumCJK(tokenPrefix(s, n)); strings.Join(got, "|") != strings.Join(all[:k], "|") {
				t.Fatalf("tokenPrefix(%q,%d) holds %q", s, n, got)
			}
			if got := tokenizeAlnumCJK(tokenSuffix(s, n)); strings.Join(got, "|") != strings.Join(all[len(all)-k:], "|") {
				t.Fatalf("tokenSuffix(%q,%d) holds %q", s, n, got)
			}
		}
	}
}

func TestOriginalSpansPointAtStoredText(t *testing.T) {
	for _, tc := range []struct{ raw, find, want string }{
		{"前置\u200b\u200b说明 target 结束", "target", "target"},
		{"前置 tar\u200bg\u00adet 结束", "target", "tar\u200bg\u00adet"},
		{`前置 \u0074arget 结束`, "target", `\u0074arget`},
		{"前置 %74arget 结束", "target", "%74arget"},
		{"前置 %2574arget 结束", "target", "%2574arget"},
		{"plain target text", "target", "target"},
	} {
		canonical := canonicalLexical(tc.raw)
		at := strings.Index(canonical, tc.find)
		if at < 0 {
			t.Fatalf("%q does not normalize to contain %q", tc.raw, tc.find)
		}
		start := len([]rune(canonical[:at]))
		spans := originalSpans(tc.raw, canonical, []FeedbackSpan{{StartRune: start, EndRune: start + len([]rune(tc.find)), Line: 1}})
		if len(spans) != 1 {
			t.Fatalf("%q: spans=%v", tc.raw, spans)
		}
		if got := string([]rune(tc.raw)[spans[0].StartRune:spans[0].EndRune]); got != tc.want {
			t.Errorf("%q: span covers %q, want %q", tc.raw, got, tc.want)
		}
	}
	if got := originalSpans("a\u200bb", "ab", []FeedbackSpan{{StartRune: 1, EndRune: 99}}); got != nil {
		t.Fatalf("out-of-range spans must be dropped, got %v", got)
	}
}
