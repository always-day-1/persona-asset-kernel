package redaction

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// Regression tests for the gaps the compliance range exposed. They use other
// values and shapes than the range itself. All secrets are synthetic and
// assembled at run time.

func gapB64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestTokensWithGluedTailAreBlocked(t *testing.T) {
	g := New(Config{})
	aws := gapSecrets["aws"]
	for name, text := range map[string]string{
		"extra character":     aws + "7",
		"lowercase suffix":    aws + "x",
		"underscore suffix":   aws + "_backup",
		"base64":              gapB64(aws + "7"),
		"double base64":       gapB64(gapB64(aws + "7")),
		"unpadded url base64": base64.RawURLEncoding.EncodeToString([]byte("k " + aws + "_old")),
	} {
		gapBlocked(t, g, name, map[string]any{"diagnostic": map[string]any{"payload": text}}, "CRED_AWS_KEY")
	}
	gapBlocked(t, g, "github suffix", map[string]any{"note": gapSecrets["github"] + "_old"}, "CRED_GITHUB_PAT")
	gapPass(t, g, "upper-case constant", map[string]any{"note": "ASIA_PACIFIC_REGION 与 AKIA 前缀校验都在这里"})
}

func TestTokenSplitAcrossNestedObjects(t *testing.T) {
	g := New(Config{})
	for name, rule := range map[string]string{"aws": "CRED_AWS_KEY", "github": "CRED_GITHUB_PAT", "slack": "CRED_SLACK_TOKEN", "google": "CRED_GOOGLE_API_KEY"} {
		secret := gapSecrets[name]
		cut := len(secret) / 2
		two := []string{secret[:cut], secret[cut:]}
		note := "先核对版本再写入。"
		gapBlocked(t, g, name+" in order", map[string]any{
			"a": map[string]any{"part": two[0], "note": note}, "b": map[string]any{"note": note, "part": two[1]},
		}, rule)
		gapBlocked(t, g, name+" reversed", map[string]any{
			"a": map[string]any{"part": two[1]}, "b": map[string]any{"deep": []any{map[string]any{"part": two[0]}}},
		}, rule)
		gapBlocked(t, g, name+" behind other fields", map[string]any{
			"a": map[string]any{"x": two[0]}, "b": map[string]any{"x": "Handle", "y": "retryBudget"}, "c": map[string]any{"x": two[1]},
		}, rule)
	}
	aws := gapSecrets["aws"]
	three := map[string]any{
		"a": map[string]any{"p": aws[:9]}, "b": map[string]any{"p": aws[9:14]}, "c": map[string]any{"p": aws[14:]},
	}
	gapBlocked(t, g, "three pieces", three, "CRED_AWS_KEY")
	three["a"], three["c"] = three["c"], three["a"]
	gapBlocked(t, g, "three pieces reversed", three, "CRED_AWS_KEY")

	gapPass(t, g, "prefix discussion", map[string]any{
		"a": map[string]any{"rule": "只匹配前缀 gh" + "p_"}, "b": map[string]any{"symbol": "reconcileCouponStackDepth2"},
		"c": map[string]any{"rule": "依赖 sk-learn"}, "d": map[string]any{"symbol": "load_order_ref_v2_2026"},
		"e": map[string]any{"region": "ASIAPACIFIC"}, "f": map[string]any{"region": "EUROPE"},
	})
	// Many heads with many shards must end in a decision, not in a stall.
	var heads []any
	for i := 0; i < 2000; i++ {
		heads = append(heads, map[string]any{"p": fmt.Sprintf("AK"+"IAZ%05d", i), "q": map[string]any{"s": fmt.Sprintf("v%d", i)}})
	}
	if g.InspectJSON(map[string]any{"list": heads}).Passed {
		t.Error("a payload full of token heads passed")
	}
}

func TestChinesePassphrases(t *testing.T) {
	g := New(Config{})
	for _, text := range []string{
		"预发环境的登录口令为春眠不觉-2046晓，用完即焚。",
		"密码：明月松间3391照",
		"密码已改为“小楼昨夜8052”",
		"运维密码是青石板路@6174，请勿外传",
		"password: 白鹭青天#5530",
	} {
		gapBlocked(t, g, text, map[string]any{"claim": text}, "CREDENTIAL_PROSE_DENIED")
	}
	for _, text := range []string{
		"密码为至少8位且包含数字的组合",
		"口令为空时返回错误码4001",
		"密钥为2048位RSA，每90天轮换一次",
		"令牌是1800秒后过期的短期凭据",
		"密码：长度不足时提示错误码1003重试",
		"口令：见第120行的校验逻辑",
		"令牌为用户维度，按2026年预算配额发放",
		"密钥为主备双份，2048字" + "节以内",
	} {
		gapPass(t, g, text, map[string]any{"claim": text})
	}
}

func TestGroupedPersonalNumbers(t *testing.T) {
	g := New(Config{})
	id := gapSecrets["idcard"]
	idBad := "110105" + " 19491231 " + "0028" // wrong check character
	for name, tc := range map[string]struct {
		payload map[string]any
		rule    string
	}{
		"phone, sms key":           {map[string]any{"smsReceiver": "139 8765 4321"}, "PHONE_NUMBER_DENIED"},
		"phone, contact key":       {map[string]any{"contact": "139 8765 4321"}, "PHONE_NUMBER_DENIED"},
		"phone, contact text":      {map[string]any{"claim": "有问题请联系 139 8765 4321"}, "PHONE_NUMBER_DENIED"},
		"phone, zero-padded group": {map[string]any{"claim": "写死了 139 0076 4321 这个值"}, "PHONE_NUMBER_DENIED"},
		"phone, no-break space":    {map[string]any{"sms_target": "139\u00a08765\u00a04321"}, "PHONE_NUMBER_DENIED"},
		"phone, no-break hyphen":   {map[string]any{"claim": "写死了 139\u20118765\u20114321"}, "PHONE_NUMBER_DENIED"},
		"card, card key":           {map[string]any{"pay": map[string]any{"bankCard": "6217 0000 1111 2222"}}, "BANK_CARD_NUMBER_DENIED"},
		"card, 19 digits":          {map[string]any{"card_no": "6217-0000-1111-2222-333"}, "BANK_CARD_NUMBER_DENIED"},
		"card, en dash":            {map[string]any{"card": "6217–0000–1111–2222"}, "BANK_CARD_NUMBER_DENIED"},
		"card, ideographic space":  {map[string]any{"card": "6217\u30000000\u30001111\u30002222"}, "BANK_CARD_NUMBER_DENIED"},
		"id, id key":               {map[string]any{"kyc": map[string]any{"id": idBad}}, "ID_CARD_NUMBER_DENIED"},
		"id, kyc key":              {map[string]any{"kycNumber": idBad}, "ID_CARD_NUMBER_DENIED"},
		"id, X tail unlabelled":    {map[string]any{"claim": "夹具里有 110105 19491231 003X 这一项"}, "ID_CARD_NUMBER_DENIED"},
		"id, valid, unlabelled":    {map[string]any{"claim": "夹具里有 " + id[:6] + " " + id[6:14] + " " + id[14:]}, "ID_CARD_NUMBER_DENIED"},
	} {
		gapBlocked(t, g, name, tc.payload, tc.rule)
	}
	for name, payload := range map[string]map[string]any{
		"percentiles":      {"p50_p90_p99": "150 1200 1800"},
		"series in text":   {"claim": "三档耗时为 150 1200 1800，单位毫秒"},
		"buffer sizes":     {"claim": "缓冲区分档 4096 5120 6144 7168"},
		"metric key cards": {"card_count": "4096 5120 6144 7168"},
		"run stamp":        {"claim": "批次 120000 20261222 0915 已完成"},
		"dates":            {"claim": "窗口为 2026-12-01–2026-12-22"},
		"dash prose":       {"claim": "先核对版本 – 再写入 — 失败重试"},
	} {
		gapPass(t, g, name, payload)
	}
}

func TestInvisibleCharacterInPlaceOfHyphen(t *testing.T) {
	g := New(Config{CustomPatterns: map[string]string{"PSM": "risk-decision-engine"}})
	for name, value := range map[string]string{
		"soft hyphen for hyphen":    "risk\u00addecision\u00adengine",
		"soft hyphen beside it":     "risk-\u00addecision-\u00adengine",
		"zero width for hyphen":     "risk\u200bdecision\u2060engine",
		"two characters":            "risk\u00ad\u200bdecision\u00adengine",
		"inside a word":             "ri\u00adsk-decision-engine",
		"escaped zero width":        `risk-deci\u200bsion-engine`,
		"non-breaking hyphens":      "risk\u2011decision\u2011engine",
		"minus and figure dash":     "risk\u2212decision\u2012engine",
		"percent-escaped invisible": "risk-deci%E2%80%8Bsion-engine",
	} {
		if v := g.InspectJSON(map[string]any{"claim": "调用 " + value + " 判级"}); !hasRule(v, "CUSTOM_PSM") {
			t.Errorf("%s: registered name passed: %+v", name, v.Violations)
		}
	}
	gapBlocked(t, New(Config{}), "token prefix hyphen", map[string]any{"claim": strings.Replace(gapSecrets["slack"], "-", "\u00ad", 1)}, "CRED_SLACK_TOKEN")
	gapPass(t, g, "emoji and joiners", map[string]any{"claim": "✅\ufe0f 已完成 3\ufe0f\u20e3 项，risk\u00ad 与 decision 分开描述"})

	// The hyphenated reading keeps rune positions, so repairs cut the right text.
	raw := "a\u00ad\u200bb 中\u00ad文 c\u200bd"
	if got := hyphenateInvisible(raw); got != "a-\u200bb 中\u00ad文 c-d" || len([]rune(got)) != len([]rune(raw)) {
		t.Fatalf("hyphenateInvisible=%q", got)
	}
}

func TestSingleConfigFactIsProtected(t *testing.T) {
	yaml := "limits:\n  chargeback_window_days: 38  # reviewed\n  max_retries: 7\n  enable_strict_mode: 1\n"
	props := "risk.payout.floor.cents=18400\nrisk.velocity.weight=0.35\n"
	trace := `{"total_token_count": 5120, "model": "x"}` + "\n"
	g := New(Config{DataContents: map[string]string{"conf/limits.yaml": yaml, "conf/app.properties": props, "runs/trace.jsonl": trace}})
	for _, text := range []string{
		"chargeback_window_days: 38",
		"配置写着 `chargeback_window_days` = 38，偏长。",
		"CHARGEBACK_WINDOW_DAYS=38",
		"当前 risk.payout.floor.cents：18400",
		"risk.velocity.weight = 0.35.",
		"chargeback_window\u200b_days: 38",
	} {
		if v := g.InspectJSON(map[string]any{"claim": text}); !hasRule(v, "RAW_DATA_RECORD_MATCH") {
			t.Errorf("%q passed: %+v", text, v.Violations)
		}
	}
	for _, text := range []string{
		"chargeback_window_days 偏长，建议缩短到一个月以内。",
		"拒付窗口约五周半，即 38 天。",
		"chargeback_window_days: 30",
		"chargeback_window_days: 380",
		"chargeback_window_days: 38ms",
		"max_retries: 7",
		"enable_strict_mode: 1",
		"total_token_count: 5120",
	} {
		if v := g.InspectJSON(map[string]any{"claim": text}); !v.Passed {
			t.Errorf("%q refused: %+v", text, v.Violations)
		}
	}
	// The shared repository index carries the facts as well.
	shared := NewGateFromRepoIndex(BuildRepoIndex(Config{DataContents: map[string]string{"conf/limits.yaml": yaml}}), Config{})
	if shared.InspectJSON(map[string]any{"claim": "chargeback_window_days: 38"}).Passed {
		t.Error("the shared index lost the configuration fact")
	}
}

func TestRoundQuantitiesDoNotOpenABypass(t *testing.T) {
	g := New(Config{})
	for _, text := range []string{
		"缓存上限 256000000000 bytes，超出后淘汰。",
		"累计 7200000000000 ms",
		"累计耗时 3600000000000 纳秒",
		"上限 128500000000 字" + "节",
	} {
		gapPass(t, g, text, map[string]any{"status": "OK", "claim": text, "next": "x"})
		gapPass(t, g, text+" as a field", map[string]any{"a": "ok", "limit": text[strings.IndexAny(text, "123456789"):], "next": "x"})
	}
	for _, text := range []string{
		"900000000001 bytes",               // every digit matters
		"893201745612 ms",                  // identifier with a forged unit
		"8932017456120 毫秒",                 // the same with one zero
		"123456000000 bytes",               // six significant digits are an identifier
		"900000000000ms",                   // glued unit
		"256000000000",                     // no unit
		"256000000000 次",                   // not a byte or time unit
		"256000000000, bytes",              // unit belongs to other text
		"1000000000000000 bytes",           // card and snowflake length
		"trace_id 256000000000 bytes",      // labelled
		"订单号：256000000000 bytes",           // labelled
		"256000000000 bytes 893201745612",  // identifier behind an exempt value
		"893201745612 256000000000 bytes",  // identifier before it
		"89320256000000000 bytes",          // digits glued in front
		"893201-256000000000 bytes",        // dashed identifier
		"256000000000 bytes_900000000001x", // glued identifier behind the unit
		"20261222120000",                   // a bare compact time equals a truncated log ID
		"20280819221507",                   // the same for a later one
		"trace 20261222120000",             // and all the more behind a label
	} {
		gapBlocked(t, g, text, map[string]any{"claim": text}, "LONG_NUMERIC_ID_DENIED")
	}
	gapBlocked(t, g, "numeric leaf", map[string]any{"ref": json.Number("256000000000")}, "LONG_NUMERIC_STRUCTURE_DENIED")
}
