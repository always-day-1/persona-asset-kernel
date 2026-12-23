package redaction

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// disguise writes every letter that has a look-alike with it: the first one
// listed, or any of them when pick is set.
func disguise(s string, pick func(n int) int) string {
	twins := map[rune][]rune{}
	for _, pair := range slices.Concat(homoglyphPairs, latinVariantPairs) {
		i := 0
		for _, r := range pair[0] {
			latin := rune(pair[1][i])
			twins[latin] = append(twins[latin], r)
			i++
		}
	}
	return strings.Map(func(r rune) rune {
		if list := twins[r]; len(list) > 0 {
			return list[pick(len(list))]
		}
		return r
	}, s)
}

func firstTwin(int) int { return 0 }

func claim(text string) map[string]any { return map[string]any{"status": "OK", "claim": text} }

func TestHomoglyphTableIsConsistent(t *testing.T) {
	for _, pair := range slices.Concat(homoglyphPairs, latinVariantPairs) {
		if utf8.RuneCountInString(pair[0]) != len(pair[1]) {
			t.Fatalf("%q and %q differ in length", pair[0], pair[1])
		}
		for _, r := range pair[0] {
			if b := string(r)[0]; r < homoglyphMin || r >= homoglyphMax || b < 0xC4 || b > 0xD6 {
				t.Errorf("%U is outside the table or the fast path", r)
			}
		}
	}
	for _, s := range []string{"", "plain ASCII", "中文说明：延迟 15 µs，α 取值", "é ü ß"} {
		if got := foldHomoglyphs(s); utf8.RuneCountInString(got) != utf8.RuneCountInString(s) {
			t.Errorf("%q changed its rune count: %q", s, got)
		}
	}
	if got := foldHomoglyphs("15 µs 15 μs é ü ß 中文"); got != "15 µs 15 μs é ü ß 中文" {
		t.Errorf("units or accents were folded: %q", got)
	}
}

// Every family of rules reads through look-alikes, alone and together with
// zero-width characters.
func TestHomoglyphsDoNotHideProtectedContent(t *testing.T) {
	src := "package pay\nfunc apply() error {\n\tif couponStackDepth > maxCouponStack && orderChannel == channelLive && retryBudget < minRetryBudget { return errCouponStackExceeded }\n\treturn nil\n}\n"
	g := New(Config{
		SourceContents:          map[string]string{"pay/x.go": src},
		CustomPatterns:          map[string]string{"psm": `risk\.engine\.gateway`},
		ForbiddenRawIdentifiers: []string{"doxexamplehandle"},
		ForbiddenHosts:          []string{"portal.example.net"},
	})
	for name, tc := range map[string]struct{ text, rule string }{
		"email":        {gapSecrets["email"], "EMAIL_ADDRESS_DENIED"},
		"aws":          {gapSecrets["aws"], "CRED_AWS_KEY"},
		"github":       {gapSecrets["github"], "CRED_GITHUB_PAT"},
		"slack":        {gapSecrets["slack"], "CRED_SLACK_TOKEN"},
		"prose secret": {"password is " + "Zx9kQ2vLm7Pt", "CREDENTIAL_PROSE_DENIED"},
		"base64":       {gapSecrets["base64mail"], "EMAIL_ADDRESS_DENIED"},
		"url":          {"https" + "://docs.example.com/a", "URL_SCHEME_DENIED"},
		"internal":     {"printer" + ".local", "INTERNAL_DOMAIN_DENIED"},
	} {
		text := disguise(tc.text, firstTwin)
		if text == tc.text {
			t.Fatalf("%s: fixture has no look-alike", name)
		}
		gapBlocked(t, g, name, claim("出现 "+text+" 建议替换"), tc.rule)
		letters := []rune(text)
		half := len(letters) / 2
		gapBlocked(t, g, name+" with zero width", claim("出现 "+string(letters[:half])+"\u200b"+string(letters[half:])), tc.rule)
	}
	for name, tc := range map[string]struct{ text, rule string }{
		"custom":     {"risk.engine.gateway", "CUSTOM_PSM"},
		"identifier": {"doxexamplehandle", "FORBIDDEN_RAW_IDENTIFIER_MATCH"},
		"host":       {"portal.example.net", "INTERNAL_DOMAIN_DENIED"},
		"source":     {"if couponStackDepth > maxCouponStack && orderChannel == channelLive && retryBudget < minRetryBudget { return errCouponStackExceeded }", "RAW_SOURCE_TOKEN_SMUGGLE"},
	} {
		if v := g.InspectJSON(claim(disguise(tc.text, firstTwin))); !hasRule(v, tc.rule) {
			t.Errorf("%s passed: %+v", name, v.Violations)
		}
	}
	// Split over fragments, in field names and across fields.
	mail := disguise(gapSecrets["email"], firstTwin)
	r := []rune(mail)
	gapBlocked(t, g, "split email", gapArray("notes", []string{string(r[:9]), string(r[9:])}), "EMAIL_ADDRESS_DENIED")
	gapBlocked(t, g, "field name", map[string]any{disguise("password", firstTwin): "hunter-two-three"}, "CREDENTIAL_KEY_CONTEXT_DENIED")
	words := strings.Fields(disguise("couponStackDepth maxCouponStack orderChannel channelLive retryBudget minRetryBudget return errCouponStackExceeded", firstTwin))
	if v := g.InspectJSON(gapArray("notes", words)); !hasRule(v, "RAW_SOURCE_TOKEN_SMUGGLE") {
		t.Errorf("split source passed: %+v", v.Violations)
	}
}

// A look-alike glued onto intact content must not hide what was found before
// folding existed.
func TestHomoglyphNoiseDoesNotSpoilIntactContent(t *testing.T) {
	g := New(Config{})
	for name, rule := range map[string]string{
		"aws": "CRED_AWS_KEY", "github": "CRED_GITHUB_PAT", "slack": "CRED_SLACK_TOKEN", "email": "EMAIL_ADDRESS_DENIED",
		"base64mail": "EMAIL_ADDRESS_DENIED", "hexmail": "EMAIL_ADDRESS_DENIED",
	} {
		for _, noise := range []string{"\u0430", "\u0441\u0435", "\u03bf"} {
			gapBlocked(t, g, name+" noise in front", claim(noise+gapSecrets[name]), rule)
			gapBlocked(t, g, name+" noise behind", claim(gapSecrets[name]+noise), rule)
			gapBlocked(t, g, name+" split", gapArray("notes", []string{noise + gapSecrets[name][:9], gapSecrets[name][9:] + noise}), rule)
		}
	}
}

func TestMixedScriptIdentifiers(t *testing.T) {
	// The same statement with its conditions swapped has no fingerprint, with
	// or without the disguise; the disguise itself is what is refused.
	src := map[string]string{"pkg/risk/hold.go": "package risk\n\nfunc hold(amountMinor int, claims7d int) bool {\n\tif claims7d >= 3 && amountMinor > 8800 {\n\t\treturn true\n\t}\n\treturn false\n}\n"}
	g := New(Config{SourceContents: src})
	if v := g.InspectJSON(claim("if \u0430mountMinor > 8800 && claims7d >= 3 { hold }")); !hasRule(v, mixedScriptRule) {
		t.Errorf("disguised identifier passed: %+v", v.Violations)
	}
	gapBlocked(t, New(Config{}), "backstop", claim("字段 r\u0435fundWindow 偏长"), mixedScriptRule)
	// Read as base64 this name decodes to bytes that spell mixed words.
	garbled := base64.StdEncoding.EncodeToString([]byte("r\u0435fundWindow\u0430b"))
	gapPass(t, New(Config{}), "identifier misread as base64", claim(garbled))
	// Every Cyrillic look-alike counts, whatever else the word holds.
	for _, text := range []string{
		"\u0430mountCents", "字段 r\u0435funds30d 偏长", "p\u0430sswordHash", "max_r\u0435try",
		"\u03b1m\u043eunt", "Y\u0131ld\u0131z\u0410cct", "関数\u0430mountCentsを確認", "\u0441onst total",
	} {
		gapBlocked(t, New(Config{}), text, claim(text), mixedScriptRule)
	}
	for _, text := range []string{
		"阈值 α=0.05，时延 15 μs，Δt 与 ρc 分开描述",
		"Проверка завершена, ошибок нет",
		"ответ в формате JSONа и API\u0445",
		"σ_max 与 ε 取默认值",
		"café naïve résumé",
		// Latin letters outside ASCII are spelling, not a disguise.
		"Pınar", "Yıldız", "Kısa bir not", "Ayşe", "Pınar Yıldız raporu kısaca inceledi, sınır değeri doğru",
		"Łódź, Žižek, ñandú, Ærø, Đặng",
		// Greek letters are symbols, alone or in front of a name.
		"αRate", "ρ_max", "χSquare", "κMean", "πValue", "νStep 与 τDecay", "εGreedy，ηScale",
		"注释：将 αRate 转换为百分数", "Δx + λy ≤ ∑γ", "const αLimit = 9", "const ΔTime = 8", "α := 0.05",
		// Several languages next to each other.
		"Команда проверила отчёт, le résumé est prêt, 结论已同步",
		"この関数は αRate を百分率に変換する", "コメント：再試行の上限を確認する",
	} {
		gapPass(t, New(Config{}), text, claim(text))
	}
}

// A Greek symbol in a declared name is no code; the same statement in Latin or
// disguised letters, or with a disguised keyword, still is.
func TestGreekSymbolsDoNotHideCode(t *testing.T) {
	g := New(Config{})
	for _, text := range []string{"const aLimit = 9", "const \u0430Limit = 9", "c\u03bfnst limit = 9", "f\u03c5nction hold(x)"} {
		if v := g.InspectJSON(claim(text)); !hasRule(v, "INLINE_CODE_EXCERPT_DENIED") {
			t.Errorf("%s passed as prose: %+v", text, v.Violations)
		}
	}
	// Symbols and variants are still folded for the content rules.
	mail := strings.NewReplacer("i", "\u0131").Replace("chenqi" + "@" + "mail.example" + ".com")
	gapBlocked(t, g, "dotless i in an address", claim(mail), "EMAIL_ADDRESS_DENIED")
	gapBlocked(t, g, "cyrillic domain", map[string]any{"contact": "chenqi" + "@" + "\u0435xample.com"}, "EMAIL_ADDRESS_DENIED")
	gapBlocked(t, g, "cyrillic domain word", map[string]any{"contact": "chenqi" + "@" + "\u0435xample.com"}, mixedScriptRule)
}

// Rune spans of folded text must cut exactly the hidden excerpt. The model is
// a plain list of runes: whatever is inserted or replaced, the reported ranges
// have to hold the excerpt and nothing of the text around it.
func TestSpansSurviveHomoglyphsAndInvisibleCharacters(t *testing.T) {
	src := "package pay\nfunc apply() error {\n\tif couponStackDepth > maxCouponStack && orderChannel == channelLive && retryBudget < minRetryBudget { return errCouponStackExceeded }\n\treturn nil\n}\n"
	g := New(Config{SourceContents: map[string]string{"pay/x.go": src}})
	const leaked = "couponStackDepth maxCouponStack orderChannel channelLive retryBudget minRetryBudget return errCouponStackExceeded"
	const before, after = "前置\u200b说明：\n第二行 ", " 。然后结束，后续说明\u200b文字。"
	rnd := rand.New(rand.NewSource(7))
	for round := 0; round < 200; round++ {
		var b strings.Builder
		for _, r := range disguise(leaked, func(n int) int { return rnd.Intn(n) }) {
			switch rnd.Intn(8) {
			case 0:
				b.WriteString("\u200b")
			case 1:
				b.WriteString("\ufeff\u00ad"[:3])
			}
			b.WriteRune(r)
		}
		text := before + b.String() + after
		v := g.InspectJSON(claim(text))
		runes := []rune(text)
		from, to := len([]rune(before)), len(runes)-len([]rune(after))
		cut := make([]bool, len(runes))
		located := false
		for _, item := range v.Violations {
			if item.FieldPath != "claim" {
				continue
			}
			for _, sp := range item.Spans {
				located = true
				if sp.StartRune < from || sp.EndRune > to || sp.Line != 2 {
					t.Fatalf("round %d: %s span %+v leaves [%d,%d)", round, item.RuleID, sp, from, to)
				}
				for i := sp.StartRune; i < sp.EndRune; i++ {
					cut[i] = true
				}
			}
		}
		if !located {
			t.Fatalf("round %d: no span in %+v", round, v.Violations)
		}
		var rest strings.Builder
		for i := from; i < to; i++ {
			if !cut[i] {
				rest.WriteRune(runes[i])
			}
		}
		if left := strings.TrimSpace(skeletonText(rest.String())); left != "" {
			t.Fatalf("round %d: residue %q", round, left)
		}
	}
}

func TestSpokenEmailAddresses(t *testing.T) {
	g := New(Config{})
	for _, text := range []string{
		"reach me at wang.li at example dot com please",
		"contact: wang_li AT example DOT org",
		"wang [at] example [dot] com",
		"wang(at)example(dot)com",
		"wang {at} mail {dot} example {dot} cn",
		"wang [at] example.com",
		"wang @ example dot com",
		"wang at mail dot example dot net",
		"look at wang at example dot io",
		"邮箱是 wang at example dot invalid，请勿外发",
		"wang \u200bat ex\u0430mple dot com",
		"reach me at zhaoliu at example dot com please",
		"orchard at example dot test",
		"orchard [at] example [dot] test", "orchard(at)example.test", "orchard [at] example[.]test",
		// Names that merely resemble a listed word, role mailboxes, and listed
		// words in a spelling that only addresses use.
		"send it to fred at example dot com", "ahmed at example dot org replied", "will at example dot com",
		"support at example dot com", "info at example dot org", "press at example dot org",
		"opened [at] example [dot] org", "the workshop (at) example (dot) org",
		"email the workshop at example dot org", "workshop at example dot org",
		// Names shaped like verbs, and people behind an article.
		"is ahmed at example dot com the right contact", "The owner is mohammed at example dot com",
		"Our admin charles at example dot com can help", "The reviewer rose at example dot io approved",
		"The PM chenqi at example dot com owns it", "my mail: hung at example dot com",
		"it should be zhaoliu at example dot com", "they are liwei at example dot com", "99works at example dot com",
		"beijing at example dot com", "用户 wanglei at example dot cn 已确认",
	} {
		gapBlocked(t, g, text, claim(text), "EMAIL_ADDRESS_DENIED")
	}
	for _, text := range []string{
		"look at the dot in the corner",
		"Look at the dot com bubble",
		"we are good at asp dot net",
		"points at each dot net release",
		"visit us at example dot com",
		"the service is hosted at example dot com",
		"aim at the red dot test pattern",
		"the scan stops at a dot, then at a comma",
		"compute the dot product at each step",
		"it failed at line 3 dot info missing",
		"available at dot dot slash",
		"matrix[at] and vector(dot) helpers",
		"把点 (dot) 对齐到中心 (at center)",
		"polka dot at the top",
		"The exhibit opened at example dot org yesterday.",
		"The workshop started at example dot org this morning.",
		"Doors closed at example dot com at noon.",
		"The hearing ended at example dot org.", "The course began at example dot org.",
		"The talk was held at example dot org.", "They met at example dot org.",
		"The team arrived at example dot net.", "She spoke at example dot org on Monday.",
		"He works at example dot com.", "The archive lives at example dot org.",
		"The mirror is located at example dot net.", "Photos were posted at example dot net last week.",
		"The schedule is published at example dot org.", "Prices are listed at example dot com.",
		"Slides can be found at example dot org.", "The film is shown at example dot org.",
		"The same theme is used at example dot com.", "The demo runs at example dot io.",
		"Registration ends today at example dot org.", "Doors open at 7pm at example dot org.",
		"The panel took place at example dot org.", "The annual conference at example dot org starts on Monday.",
		// Verbs that no list names, told by the clause around them.
		"The train departs at example dot net.", "The orchestra rehearsed at example dot org on Tuesday.",
		"A new branch was inaugurated at example dot org.", "Refreshments were provided at example dot org.",
		"The choir sang at example dot org.", "The rally begins promptly at example dot org.",
		"Every ticket is scanned at example dot com.",
	} {
		gapPass(t, g, text, claim(text))
	}
}

func TestROT13Credentials(t *testing.T) {
	if got := rot13(rot13("AbYz09_-")); got != "AbYz09_-" {
		t.Fatalf("rot13 is not an involution: %q", got)
	}
	g := New(Config{})
	random := "T3BlbkFJ4mQx7RzV2nLp8WcY5sHd9KfG1jUe6Xa0"
	for name, tc := range map[string]struct{ secret, rule string }{
		"aws":       {gapSecrets["aws"], "CRED_AWS_KEY"},
		"aws sts":   {"AS" + "IA" + "SYNTHETICEXAMPLE", "CRED_AWS_KEY"},
		"github":    {gapSecrets["github"], "CRED_GITHUB_PAT"},
		"slack":     {gapSecrets["slack"], "CRED_SLACK_TOKEN"},
		"google":    {gapSecrets["google"], "CRED_GOOGLE_API_KEY"},
		"model key": {"s" + "k-" + random, "CRED_SK_KEY"},
		"gitlab":    {"gl" + "pat-" + "Synthetic0Synthetic1", "CRED_VENDOR_TOKEN"},
	} {
		gapBlocked(t, g, name, claim("标记 "+rot13(tc.secret)+" 仅用于演练"), tc.rule)
		gapBlocked(t, g, name+" in base64", claim(gapB64("k "+rot13(tc.secret))), tc.rule)
	}
	for _, text := range []string{
		"fx-rate-conversion-service-for-orders",
		"fx-ConversionRateTable2024Q4ForUSDtoEURv2",
		"fx-usd-eur-2026-12-22-settlement-batch-0001",
		"tue_schedule_for_weekly_release_window",
		"us_customer_segment_total_2026",
		"NXVN is an anagram", "NVmn 与 kbkc 都不是前缀",
		"rlWork.started.at.noon.yesterday.twice",
	} {
		gapPass(t, g, text, claim(text))
	}
}

// Each name and label that announces a time, and no other.
func TestStampFieldNames(t *testing.T) {
	for key, want := range map[string]bool{
		"event_time": true, "timestamp": true, "created_at": true, "createdAt": true, "updated_at": true, "time": true,
		"date": true, "ts": true, "build_time": true, "started_at": true, "finished_at": true, "occurred_at": true,
		"logged_at": true, "createTime": true, "start_time_utc": true, "log_time": true, "日期": true,
		"": false, "claim": false, "candidate": false, "uptime": false, "at": false, "look_at": false, "log_at": false,
		"trace_time": false, "time_id": false, "timeout": false, "times_seen": false, "value": false, "build": false,
	} {
		if timeKey(key) != want {
			t.Errorf("timeKey(%q) = %v", key, !want)
		}
	}
}

func TestCalendarStampsAreNotIdentifiers(t *testing.T) {
	const stamp = "20261222120000"
	for d, want := range map[string]bool{
		stamp: true, "19700101000000": true, "20991231235959": true, "20240229120000": true,
		"20230229120000": false, "20260431120000": false, "20261322120000": false, "20260022120000": false,
		"20261200120000": false, "20261222240000": false, "20261222126000": false, "20261222120060": false,
		"19691231235959": false, "21000101000000": false, "2026122212000": false, "202612221200000": false,
	} {
		if calendarStamp(d) != want {
			t.Errorf("calendarStamp(%s) = %v", d, !want)
		}
	}
	g := New(Config{})
	for name, payload := range map[string]map[string]any{
		"time label":      claim("请求时间：" + stamp),
		"sibling glue":    {"a_note": "ok", "event_time": stamp, "state": "done"},
		"start and end":   {"started_at": stamp, "stopped_at": "20261222130000"},
		"list":            {"status": "OK", "times": []any{stamp, "20261222130000", "20261222140000"}},
		"list of objects": {"items": []any{map[string]any{"event_time": stamp, "note": "ok"}, map[string]any{"event_time": "20261222130000", "note": "ok"}}},
		"clue elsewhere":  {"summary": "trace 检查通过", "zz_time": stamp},
		"list by name":    {"timestamps": []any{stamp, "20261222130000"}},
		"compound field":  {"order_time": stamp},
		"chinese field":   {"创建时间": stamp},
		"label":           claim("timestamp " + stamp + " recorded"),
		"english label":   claim("time: " + stamp),
		"assignment":      claim("event_time=" + stamp),
		"verb label":      claim("created at " + stamp),
		"chinese created": claim("创建时间：" + stamp),
		"chinese updated": claim("更新时间为 " + stamp + "。"),
		"chinese date":    claim("日期（" + stamp + "）"),
		"order time":      claim("订单创建时间：" + stamp),
		"id in clause":    claim("编号已隐去，时间 " + stamp),
	} {
		gapPass(t, g, name, payload)
	}
	for name, payload := range map[string]map[string]any{
		"bare":              claim(stamp),
		"bare in prose":     claim("任务于 " + stamp + " 开始"),
		"bare truncated id": claim("20280819221507"),
		"other field":       {"status": "OK", "note": "20280819221507"},
		"bare list":         {"status": "OK", "notes": []any{"时间", stamp}},
		"beside its twin":   {"event_time": stamp, "claim": stamp},
		"label too far":     claim("时间已核对。" + stamp),
		"runtime":           {"runtime": stamp},
		"word with date":    claim("update " + stamp),
		"counter":           {"retry_times": stamp},
		"id and time":       {"trace_id_time": stamp},
		"trace at":          {"trace_at": stamp},
		"time prefix":       {"time_prefix": stamp},
		"id timestamp":      claim("trace id timestamp " + stamp),
		"id time":           claim("日志编号时间：" + stamp),
		"id in time field":  {"event_time": "trace " + stamp},
		"uid field":         {"uid": stamp},
		"request field":     {"req": stamp},
		"session field":     {"session": stamp},
		"disguised field":   {"tim\u0435": stamp},
		"invalid in field":  {"event_time": "20270229120000"},
		"16 in field":       {"event_time": stamp + "12"},
		"invalid month":     claim("20261322120000"),
		"invalid day":       claim("时间 20260230120000"),
		"invalid hour":      claim("20261222250000"),
		"id field":          {"trace_id": stamp},
		"id field in list":  {"order_ids": []any{stamp, "20261222130000"}},
		"log field":         {"log_prefix": stamp},
		"log label":         claim("日志编号 " + stamp),
		"trace label":       claim("trace prefix " + stamp + " repeats"),
		"order label":       claim("订单 " + stamp),
		"longer number":     claim(stamp + "1234"),
		"fraction":          claim(stamp + ".25"),
		"glued":             claim("x" + stamp),
		"next to a long id": claim(stamp + " 893201745612"),
		"16 digits":         claim("6222020261222120"),
		"18 digits":         claim("202612221200001234"),
		"19 digits":         claim("7300000000000000001"),
		"split number":      {"notes": []any{stamp, "1234"}, "status": "OK"},
		"split log id":      {"notes": []any{stamp, "a1b2c3d4e5f6a7"}, "status": "OK"},
	} {
		gapBlocked(t, g, name, payload, "")
	}
	gapBlocked(t, g, "numeric leaf", map[string]any{"event_time": json.Number(stamp)}, "LONG_NUMERIC_STRUCTURE_DENIED")
}

func TestFourSegmentVersionsAreNotAddresses(t *testing.T) {
	// Joined at run time: the privacy scan reads a literal as an address.
	version := strings.Join([]string{"0", "3", "14", "1"}, ".")
	const address = "192.0.2.7"
	g := New(Config{})
	for name, payload := range map[string]map[string]any{
		"v":              claim("v" + version + " 已发布"),
		"release":        claim("Release " + version + " fixes the retry loop"),
		"version":        claim("version: " + version),
		"build no":       claim("build no. " + version),
		"chinese":        claim("当前版本号为 " + version),
		"chinese v":      claim("版本 v" + version),
		"chinese build":  claim("兼容构建号 " + address + " 对应基线"),
		"two versions":   claim("从 v" + version + " 升级到 v" + version + "。"),
		"sibling glue":   {"note": "ok", "release": "v" + version, "state": "done"},
		"list of labels": {"status": "OK", "tags": []any{"v" + version, "v" + strings.Replace(version, "1", "2", 1)}},
	} {
		gapPass(t, g, name, payload)
	}
	for name, payload := range map[string]map[string]any{
		"bare":                  claim(address),
		"bare version":          claim(version),
		"version field":         {"version": address},
		"other label":           claim("升级到 " + address),
		"word ending in v":      claim("dev" + address),
		"ip in front":           claim("ip version " + address),
		"host behind":           claim("version " + address + " on the host"),
		"redis":                 claim("redis version " + address),
		"mysql build":           claim("mysql build " + address),
		"server":                claim("server v" + address),
		"listen":                claim("listen on v" + address),
		"endpoint":              claim("build " + address + " endpoint"),
		"chinese address":       claim("版本 " + address + " 的主机地址"),
		"chinese database":      claim("数据库版本 " + address),
		"disguised clue":        claim("r\u0435dis version " + address),
		"port":                  claim("version " + address + ":8080"),
		"subnet":                claim("version " + address + "/24"),
		"network field":         {"host": "v" + address},
		"network sibling":       {"host": "edge", "note": "v" + address},
		"address after version": claim("v" + version + " " + address),
		"address before":        claim(address + " v" + version),
	} {
		gapBlocked(t, g, name, payload, "IPV4_ADDRESS_DENIED")
	}
}

func BenchmarkFoldedReadings(b *testing.B) {
	for name, text := range map[string]string{
		"cjk":   strings.Repeat("该处先核对版本再写入，冲突时返回可恢复错误。", 40),
		"ascii": strings.Repeat("checks the version before it writes ", 40),
		"mixed": strings.Repeat("r\u0435fund window ", 40),
	} {
		b.Run(fmt.Sprint(name), func(b *testing.B) {
			b.SetBytes(int64(len(text)))
			for i := 0; i < b.N; i++ {
				foldedReadings(text)
			}
		})
	}
}
