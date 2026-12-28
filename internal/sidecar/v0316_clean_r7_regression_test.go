package sidecar

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// Regressions for the five blockers of the r6 cold review. All data is
// synthetic; the gate is the real frozen gate and no clock is asserted on.

type r7Step = func(r6Call) (string, error)

const r7Words = "cedar hazel violet birch pine willow lilac clover daisy olive"

func r7Tokens() string {
	return strings.ReplaceAll(r7Words, " ", "ColdA ") + "ColdA"
}

func r7Sources() map[string]string {
	return map[string]string{"items0.csv": strings.ReplaceAll(r7Tokens(), " ", ",") + "\n"}
}

func r7Gate() *redaction.Gate {
	return redaction.New(redaction.Config{DataFiles: []string{"items0.csv"}, DataContents: r7Sources()})
}

func r7Claims(claims ...string) map[string]any {
	findings := make([]any, len(claims))
	for i, claim := range claims {
		findings[i] = map[string]any{"claim": claim}
	}
	return map[string]any{"status": "PARTIAL", "summary": "共核对多条结论。", "findings": findings, "gaps": []any{}}
}

func r7Patches(kv ...string) r7Step {
	patches := map[string]any{}
	for i := 0; i < len(kv); i += 2 {
		patches[kv[i]] = kv[i+1]
	}
	return r6Reply(map[string]any{"patches": patches})
}

func r7Pools(calls []r6Call, mode string) map[string]int {
	out := map[string]int{}
	for _, c := range calls {
		if c.mode == mode {
			out[c.pool]++
		}
	}
	return out
}

// A1: a fragment that repeats the kept words right at its edge, down to a
// two-character negation, rejects the whole batch.
func TestV0316CleanR7_A1_ColdShortEcho(t *testing.T) {
	const tail = "；第 17 次也不能写入。"
	draft := r7Claims("不得" + r7Tokens() + tail)
	drift := r7Patches("findings[0].claim", "允许提交。")

	t.Run("worker_never_delivers_the_echo", func(t *testing.T) {
		echo := r6Reply(map[string]any{"replacements": map[string]any{"1": "不得提交"}})
		client := &r6LLM{t: t, steps: []r7Step{drift, echo, echo}}
		run := r6Drive(t, context.Background(), draft, r7Sources(), client, 0)
		if run.err == nil || run.res.Payload != nil {
			t.Fatalf("the doubled negation must never be delivered: %v", run.res.Payload)
		}
		if client.trace() != "pool_s:field_patch pool_k:span_replacement pool_k:span_replacement" || !strings.Contains(run.log, "span_replacement_invalid") {
			t.Fatalf("want two rejected fragment batches inside the budget, got %s", client.trace())
		}
	})

	t.Run("worker_recovers_with_an_independent_fragment", func(t *testing.T) {
		client := &r6LLM{t: t, steps: []r7Step{drift,
			r6Reply(map[string]any{"replacements": r6Fragments("不得提交")}),
			r6Reply(map[string]any{"replacements": r6FragmentMap("提交十类记录")})}}
		run := r6Drive(t, context.Background(), draft, r7Sources(), client, 0)
		if run.err != nil || r6ClaimOf(t, run.res.Payload, 0) != "不得提交十类记录"+tail {
			t.Fatalf("a legal fragment must still be delivered: %v", run.err)
		}
	})

	for _, tc := range []struct {
		name, left, right, text string
		want                    bool
	}{
		{"not_allowed", "不得", "；其余不变", "不得提交", false},
		{"cannot", "访客不能", "", "不能提交", false},
		{"not_yet_single_rune", "审批未", "", "未通过", false},
		{"forbid", "禁止", "", "禁止提交", false},
		{"forbid_partial", "严禁", "", "禁止提交", false},
		{"may_not", "不可", "", "不可提交", false},
		{"whole_fragment", "不得", "提交", "不得", false},
		{"plain_words", "先核对权限", "", "权限清单", false},
		{"right_plain", "先核对", "写入动作", "十类写入", false},
		{"right_negation", "访客", "不得写入", "批量操作不得", false},
		{"right_single_rune", "访客", "未通过", "审批未", false},
		{"long_overlap", "前文；失败超过三次时访客不得", "", "三次时访客不得提交", false},
		{"across_space", "不得 ", "", "不得提交", false},
		{"across_invisible", "不得", "", "\u200b不得提交", false},
		{"negation_across_punctuation", "不得：", "", "不得提交", false},
		{"english_words", "you must not ", "", "must not submit", false},
		{"english_case", "Must Not ", "", "not submit", false},
		{"inner_double_space", "Do not ", "", "do  not submit", false},
		{"inner_double_space_kept", "Do  not ", "", "do not submit", false},
		{"inner_blank_mix_upper", "DO \t NOT ", "", "do\u00a0\u3000not submit", false},
		{"inner_blank_right", "", " do not submit", "we do  not", false},
		{"inner_invisible_and_blank", "Do not ", "", "do\u200b not submit", false},
		{"inner_invisible_as_blank", "Do not ", "", "do\u200bnot submit", false},
		{"inner_invisible_in_word", "不得", "", "不\u200b得提交", false},
		{"inner_blank_negation_across_punctuation", "不得 提交：", "", "不得  提交记录", false},
		{"whole_word", "Update: ", "", "Update records", false},
		{"whole_word_blanks", "Please  update: ", "", "Please \t update records", false},
		{"whole_word_before_punctuation", "Update: ", "", "Update, then records", false},
		{"whole_word_inside", "Update: ", "", "Then Update records", false},
		{"whole_word_last", "", " Update.", "records to Update", false},
		{"whole_word_after_inflection", "Update: ", "", "Updated by Update", false},
		{"whole_word_beside_han", "Update: ", "", "先Update记录", false},
		{"han_inside_longer_text", "先核对访问权限：", "", "再先核对访问权限清单", false},
		{"han_right", "", "：核对访问权限。", "先核对访问权限表", false},

		{"independent", "不得", "；其余不变", "提交十类记录", true},
		{"other_negation", "不得", "", "批量写入未审批内容", true},
		{"letters_inside_words", "reserved for ", " tasks", "order processing", true},
		{"digits_inside_numbers", "编号 117", "", "17 号入口", true},
		{"one_shared_plain_rune", "权限检查", "", "查询动作", true},
		{"count_after_colon", "共 10 项：", "", "10 项写入动作", true},
		{"punctuation_only", "结论……", "……完毕", "写入动作", true},
		{"same_word_not_at_edge", "写入前", "后写入", "核对写入权限", true},
		{"inflected_word", "Update: ", "; check 17.", "Updated records", true},
		{"inflected_word_upper", "UPDATE: ", "", "UPDATED records", true},
		{"inflected_word_lower", "update: ", "", "all updated records", true},
		{"derived_word", "Review ", "", "Reviewer permissions", true},
		{"prefixed_word", "", " review.", "a preview", true},
		{"prefixed_and_inflected", "update: ", "", "unupdated records", true},
		{"number_goes_on", "编号 123456：", "", "编号 1234567 入口", true},
		{"other_word", "Update: ", "", "Revised records", true},
		{"inner_blanks_no_repeat", "Do not ", "", "submit  any   records", true},
		{"inner_blanks_letters_inside_words", "reserved  for ", " tasks", "order  processing", true},
		{"inner_blanks_count_after_colon", "共  10 项：", "", "10  项动作", true},
	} {
		t.Run("fragment_"+tc.name, func(t *testing.T) {
			raw := tc.left + "甲乙丙丁" + tc.right
			start := len([]rune(tc.left))
			item := redaction.RewriteFeedbackItem{FieldPath: "summary", RuleID: "DOC_BODY_TOKEN_SMUGGLE", Category: "doc_body",
				Spans: []redaction.FeedbackSpan{{StartRune: start, EndRune: start + 4}}}
			sub := map[string]string{"summary": raw}
			_, spans, _ := markViolatingFieldsWithNonceSpans(sub, []redaction.RewriteFeedbackItem{item}, "n")
			targets := spanSpliceTargets(sub, spans)
			if len(targets) != 1 {
				t.Fatalf("precondition: want one target, got %d", len(targets))
			}
			for shape, replacements := range map[string]any{"list": r6Fragments(tc.text), "map": r6FragmentMap(tc.text)} {
				out, ok := applySpanReplacements(sub, targets, replacements)
				if ok != tc.want {
					t.Fatalf("%s: accepted=%v want %v (%q)", shape, ok, tc.want, out["summary"])
				}
			}
		})
	}

	// The same edges through the whole worker, for both fragment shapes.
	for _, tc := range []struct {
		name, left, text string
		want             bool
	}{
		{"updated", "Update: ", "Updated records", true},
		{"reviewer", "Review ", "Reviewer permissions", true},
		{"revised", "Update: ", "Revised records", true},
		{"update", "Update: ", "Update records", false},
		{"do_not", "Do not ", "do  not submit", false},
	} {
		for shape, replacements := range map[string]any{"list": r6Fragments(tc.text), "map": r6FragmentMap(tc.text)} {
			t.Run("worker_"+tc.name+"_"+shape, func(t *testing.T) {
				reply := r6Reply(map[string]any{"replacements": replacements})
				client := &r6LLM{t: t, steps: []r7Step{drift, reply, reply}}
				run := r6Drive(t, context.Background(), r7Claims(tc.left+r7Tokens()+"; check 17."), r7Sources(), client, 0)
				if !tc.want {
					if run.err == nil || run.res.Payload != nil || strings.Count(run.log, "span_replacement_invalid") != 2 {
						t.Fatalf("a restated edge must never be delivered: %v", run.res.Payload)
					}
					return
				}
				if run.err != nil || r6ClaimOf(t, run.res.Payload, 0) != tc.left+tc.text+"; check 17." {
					t.Fatalf("a legal fragment must be delivered: %v", run.err)
				}
				if client.trace() != "pool_s:field_patch pool_k:span_replacement" {
					t.Fatalf("the first fragment batch must be enough, got %s", client.trace())
				}
			})
		}
	}

	t.Run("neighbouring_fragments", func(t *testing.T) {
		sub := map[string]string{"summary": "访客甲乙 丙丁。"}
		targets := []spanSpliceTarget{
			{path: "summary", mark: 1, span: markedSpanInterval{start: 2, end: 4}, left: 0, right: 5},
			{path: "summary", mark: 2, span: markedSpanInterval{start: 5, end: 7}, left: 4, right: 8},
		}
		if _, ok := applySpanReplacements(sub, targets, r6Fragments("不得", "不得提交")); ok {
			t.Fatal("two fragments must not double a negation between them")
		}
		if _, ok := applySpanReplacements(sub, targets, r6Fragments("you do not", "do  not submit")); ok {
			t.Fatal("inner blanks must not hide a repeat between two fragments")
		}
		if out, ok := applySpanReplacements(sub, targets, r6Fragments("不得", "提交")); !ok || out["summary"] != "访客不得 提交。" {
			t.Fatalf("independent neighbours must pass, got %q", out["summary"])
		}
	})
}

// A2: business metadata is never rewritten, even when the gate names it.
func TestV0316CleanR7_A2_ColdBusiness(t *testing.T) {
	const head, tail = "审核未通过不得变更：", "；第 17 次也不能写入。"
	const badOwner = "10." + "26.13.97"
	base := func(clean int) map[string]any {
		draft := r7Claims(head + r7Tokens() + tail)
		draft["findings"].([]any)[0].(map[string]any)["owner"] = badOwner
		for i := 0; i < clean; i++ {
			draft["findings"] = append(draft["findings"].([]any), map[string]any{"claim": fmt.Sprintf("第%c类入口已核对。", '甲'+rune(i)), "owner": "甲组"})
		}
		return draft
	}
	drift := r7Patches("findings[0].claim", "允许提交。")

	t.Run("mixed_batch_is_rejected", func(t *testing.T) {
		mixed := r6Reply(map[string]any{"replacements": map[string]any{"1": "十类操作"}, "patches": map[string]any{"findings[0].owner": "另一组"}})
		client := &r6LLM{t: t, steps: []r7Step{drift, mixed, mixed}}
		run := r6Drive(t, context.Background(), base(0), r7Sources(), client, 0)
		if run.err == nil || run.res.Payload != nil {
			t.Fatalf("a changed owner must never be delivered: %s", mustJSON(t, run.res.Payload))
		}
		for _, c := range client.calls {
			if slices.Contains(c.keys(), "findings[0].owner") || c.body["patch_fields"] != nil {
				t.Fatalf("owner must never be offered as writable: %v %v", c.keys(), c.body["patch_fields"])
			}
		}
	})

	t.Run("repaired_claim_still_fails_closed_on_owner", func(t *testing.T) {
		good := r6Reply(map[string]any{"replacements": map[string]any{"1": "十类操作"}})
		client := &r6LLM{t: t, steps: []r7Step{drift, good}}
		run := r6Drive(t, context.Background(), base(0), r7Sources(), client, 0)
		if run.err == nil || run.res.Payload != nil || !strings.Contains(run.log, "metadata_locked") {
			t.Fatalf("an owner the gate refuses blocks the draft without another call: err=%v %s", run.err, client.trace())
		}
	})

	t.Run("original_quarantine_policy_applies", func(t *testing.T) {
		client := &r6LLM{t: t, steps: []r7Step{drift, r6Reply(map[string]any{"replacements": map[string]any{"1": "十类操作"}})}}
		run := r6Drive(t, context.Background(), base(3), r7Sources(), client, 0)
		if run.err != nil || len(run.res.Payload["findings"].([]any)) != 3 || run.res.Payload["status"] != "PARTIAL" {
			t.Fatalf("the unchanged share rule drops the whole finding: err=%v", run.err)
		}
		for _, f := range run.res.Payload["findings"].([]any) {
			if f.(map[string]any)["owner"] != "甲组" {
				t.Fatalf("a surviving owner changed: %v", f)
			}
		}
	})

	t.Run("no_patch_channel_writes_metadata", func(t *testing.T) {
		g := r7Gate()
		for _, key := range []string{"owner", "severity", "custom_tag"} {
			draft := r7Claims("节点 10."+"24.36.48 已核对，保留 7 天。", "结论。")
			draft["findings"].([]any)[0].(map[string]any)[key] = badOwner
			path := "findings[0]." + key
			for name, reply := range map[string]r7Step{
				"patches":     r7Patches("findings[0].claim", "节点已核对，保留 7 天。", path, "另一组"),
				"alias":       r7Patches("findings[0].claim", "节点已核对，保留 7 天。", "/findings/0/"+key, "另一组"),
				"whole_draft": r6Reply(r6With(t, draft, map[string]string{"findings[0].claim": "节点已核对，保留 7 天。", path: "另一组"})),
			} {
				out, err, client := r6Rewrite(t, context.Background(), r6Request(g, draft, 2), reply)
				if err != nil || !slices.Equal(client.calls[0].keys(), []string{"findings[0].claim"}) {
					t.Fatalf("%s/%s: the claim is still repaired alone: err=%v keys=%v", key, name, err, client.calls[0].keys())
				}
				r6Equal(t, out, r6With(t, draft, map[string]string{"findings[0].claim": "节点已核对，保留 7 天。"}))
			}
			if _, applied := applyFieldPatches(draft, map[string]any{path: "另一组"}, map[string]string{path: badOwner}); applied && key != "severity" {
				t.Fatalf("%s: an allow-list must not grant metadata", key)
			}
		}
	})

	t.Run("unscoped_whole_draft_keeps_metadata", func(t *testing.T) {
		g := r7Gate()
		draft := r7Claims("结论一。", "结论二。")
		draft["meta"] = map[string]any{"owner": "甲组", "count": 3}
		first := draft["findings"].([]any)[0].(map[string]any)
		first["owner"], first["raw_source"] = "甲组", "x := 1"
		first["meta"] = map[string]any{"raw_source": "y := 2", "tags": []any{"a", "b"}}
		rw := r6Request(g, draft, 1)
		if !slices.ContainsFunc(rw.Feedback, func(f redaction.RewriteFeedbackItem) bool { return f.RuleID == "FORBIDDEN_RAW_FIELD" }) {
			t.Fatalf("precondition: want a forbidden key, got %+v", rw.Feedback)
		}
		edit := func(change func(root, finding map[string]any)) r7Step {
			reply, _ := cloneJSONMap(draft)
			f := reply["findings"].([]any)[0].(map[string]any)
			delete(f, "raw_source")
			delete(f["meta"].(map[string]any), "raw_source")
			change(reply, f)
			return r6Reply(reply)
		}
		out, err, _ := r6Rewrite(t, context.Background(), rw, edit(func(_, _ map[string]any) {}))
		if err != nil || !g.InspectJSON(out).Passed {
			t.Fatalf("removing the forbidden key alone must pass: %v", err)
		}
		for name, change := range map[string]func(root, finding map[string]any){
			"changed": func(_, f map[string]any) { f["owner"] = "乙组" },
			"dropped": func(_, f map[string]any) { delete(f, "owner") },
			"added":   func(_, f map[string]any) { f["severity"] = "P0" },
			"meta":    func(root, _ map[string]any) { root["meta"].(map[string]any)["owner"] = "乙组" },
			"tag":     func(_, f map[string]any) { f["meta"].(map[string]any)["tags"] = []any{"a"} },
			"number":  func(root, _ map[string]any) { root["meta"].(map[string]any)["count"] = 9 },
		} {
			if out, err, _ := r6Rewrite(t, context.Background(), rw, edit(change)); out != nil || redaction.RewriteFormatReason(err) != "metadata_mutated" {
				t.Fatalf("%s: want metadata_mutated, got %v", name, err)
			}
		}
	})

	t.Run("metadata_paths", func(t *testing.T) {
		for path, want := range map[string]bool{
			"findings[0].owner": true, "findings[0].meta.reason": true, "findings[0].evidence[1].owner": true, "findings[0].severity": true,
			"findings[0].tags[2]": true, "meta.owner": true, "owner": true, "decisions[0].owner": true, "gaps[1].assignee": true,
			"findings[0].claim": false, "findings[0].evidence[1].note": false, "findings[0]": false, "findings": false,
			"summary": false, "gaps[0]": false, "claims[0].text": false, "doc_updates.owner": false, "verification.id": false, "$": false, "": false,
		} {
			if got := isImmutableMetadataPath(path); got != want {
				t.Errorf("%q: got %v want %v", path, got, want)
			}
		}
	})
}

func r7Item(rule, path string, boundary ...string) redaction.RewriteFeedbackItem {
	return redaction.RewriteFeedbackItem{RuleID: rule, FieldPath: path, BoundaryFields: boundary, Category: "network_identifier"}
}

// B1: in one pool only the same attribution counts as stalled.
func TestV0316CleanR7_B1_ColdSignature(t *testing.T) {
	const ip, dir = "IPV4_ADDRESS_DENIED", "HOST_ABS_PATH_DENIED"
	before := []redaction.RewriteFeedbackItem{r7Item(ip, "findings"), r7Item(dir, "findings[0].claim")}
	for _, tc := range []struct {
		name      string
		pool      string
		prev, cur []redaction.RewriteFeedbackItem
		want      bool
	}{
		{"same_attribution", "s", before, before, true},
		{"same_attribution_reordered", "s", before, []redaction.RewriteFeedbackItem{before[1], before[0]}, true},
		{"same_attribution_more_hits", "s", before, append(slices.Clone(before), before[1]), true},
		{"path_moved", "s", before, []redaction.RewriteFeedbackItem{before[0], r7Item(dir, "findings[1].claim")}, false},
		{"path_spread", "s", before, append(slices.Clone(before), r7Item(dir, "findings[1].claim")), false},
		{"shrunk", "s", before, before[:1], false},
		{"boundary_moved", "s", []redaction.RewriteFeedbackItem{r7Item(ip, "findings", "findings[0].claim")}, []redaction.RewriteFeedbackItem{r7Item(ip, "findings", "findings[1].claim")}, false},
		{"boundary_same", "s", []redaction.RewriteFeedbackItem{r7Item(ip, "findings", "findings[0].claim")}, []redaction.RewriteFeedbackItem{r7Item(ip, "findings", "findings[0].claim")}, true},
		{"path_became_boundary", "s", []redaction.RewriteFeedbackItem{r7Item(ip, "findings[0].claim", "findings")}, []redaction.RewriteFeedbackItem{r7Item(ip, "findings", "findings[0].claim")}, false},
		{"other_pool_moved", "k", before, []redaction.RewriteFeedbackItem{before[0], r7Item(dir, "findings[1].claim")}, true},
		{"other_pool_shrunk", "k", before, before[:1], true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			steer := &rewriteSteering{}
			steer.advanceSeam("s", tc.prev, true)
			steer.markSeam(seamStrategyWholeDraft)
			if got := steer.advanceSeam(tc.pool, tc.cur, true); got != tc.want {
				t.Fatalf("redirect=%v want %v", got, tc.want)
			}
		})
	}
}

// r7Moving is the reviewed shape: a directory in one claim next to an address
// split over two others.
func r7Moving() (map[string]any, map[string]any) {
	const dir, ok = "服务由 /home/coldnode/work 托管。", "已确认。"
	rest := []string{"目标是 10.26.", "13.97 需核对。", "仅观察。"}
	return r7Claims(append([]string{dir, ok}, rest...)...), r7Claims(append([]string{ok, dir}, rest...)...)
}

func TestV0316CleanR7_B1_ColdReassigned(t *testing.T) {
	g := redaction.New(redaction.Config{})
	before, after := r7Moving()
	fb1, fb2 := g.InspectJSON(before).RewriteFeedback(), g.InspectJSON(after).RewriteFeedback()
	if len(fb1) != 2 || len(fb2) != 2 || fb1[0].RuleID != fb2[0].RuleID || fb1[1].RuleID != fb2[1].RuleID {
		t.Fatalf("precondition: two rounds of the same two rules, got %+v then %+v", fb1, fb2)
	}
	ctx := withRewriteSteering(context.Background(), &rewriteSteering{})
	if _, err, c := r6Rewrite(t, ctx, r6Request(g, before, 1), r6Reply(after)); err != nil || c.trace() != "pool_k:full_draft" {
		t.Fatalf("precondition: first round is a whole draft: %v %s", err, c.trace())
	}
	if _, err, c := r6Rewrite(t, ctx, r6Request(g, after, 2), r6Reply(before)); err != nil || c.trace() != "pool_k:full_draft" {
		t.Fatalf("a moved attribution keeps the whole draft: %v %s", err, c.trace())
	}
	// Moving straight back is the first block again: this pool already spent a
	// whole draft on it, so it is targeted now.
	if _, err, c := r6Rewrite(t, ctx, r6Request(g, before, 3), r7Patches("findings[0].claim", "服务由平台托管。")); err != nil || c.trace() != "pool_k:field_patch" {
		t.Fatalf("an oscillating block must not repeat its whole draft: %v %s", err, c.trace())
	}
}

func TestV0316CleanR7_B1_ColdRealMove(t *testing.T) {
	before, after := r7Moving()
	clean := r6With(t, after, map[string]string{"findings[1].claim": "服务由平台托管。", "findings[2].claim": "目标节点", "findings[3].claim": "需核对。"})

	client := &r6LLM{t: t, steps: []r7Step{r6Reply(after), r6Reply(clean)}}
	run := r6Drive(t, context.Background(), before, nil, client, 0)
	if run.err != nil || client.trace() != "pool_s:full_draft pool_s:full_draft" {
		t.Fatalf("a moved attribution is progress in the same pool: %s err=%v", client.trace(), run.err)
	}

	// The same move seen across a pool switch is still redirected.
	client = &r6LLM{t: t, steps: []r7Step{r6Reply(after), r7Patches("findings[1].claim", "服务由平台托管。"), r7Patches("findings[2].claim", "目标节点", "findings[3].claim", "需核对。")}}
	run = r6Drive(t, context.Background(), before, nil, client, 1)
	if run.err != nil || client.trace() != "pool_s:full_draft pool_k:field_patch pool_k:field_patch" {
		t.Fatalf("a residual that outlives the pool must be targeted: %s err=%v", client.trace(), run.err)
	}
}

// B2: no targeted request spans more than two findings or six leaves.
func TestV0316CleanR7_B2_ColdCapControl(t *testing.T) {
	g := redaction.New(redaction.Config{})
	build := func(dirs int) map[string]any {
		claims := []string{}
		for i := 0; i < 3; i++ {
			claim := "已确认。"
			if i < dirs {
				claim = "目录为 /home/coldnode/" + []string{"one", "two", "three"}[i]
			}
			claims = append(claims, claim)
		}
		return r7Claims(append(claims, "地址为 10.26.", "13.97 仅核对。", "保留。")...)
	}
	reworded := func(d map[string]any, n int) map[string]any {
		return r6With(t, d, map[string]string{"findings[5].claim": fmt.Sprintf("保留，第 %d 版。", n)})
	}

	t.Run("three_findings_never_share_a_patch", func(t *testing.T) {
		draft := build(3)
		client := &r6LLM{t: t, steps: []r7Step{r6Reply(reworded(draft, 1)), r6Reply(reworded(draft, 2))}}
		run := r6Drive(t, context.Background(), draft, nil, client, 0)
		if run.err == nil || run.res.Payload != nil || client.trace() != "pool_s:full_draft pool_k:full_draft" {
			t.Fatalf("over the cap the original scoped repair and refusal stay: %s err=%v", client.trace(), run.err)
		}
	})

	t.Run("two_findings_are_patched", func(t *testing.T) {
		draft := build(2)
		client := &r6LLM{t: t, steps: []r7Step{r6Reply(reworded(draft, 1)),
			r7Patches("findings[0].claim", "目录由平台托管", "findings[1].claim", "目录由平台托管"),
			r7Patches("findings[3].claim", "地址", "findings[4].claim", "仅核对。")}}
		run := r6Drive(t, context.Background(), draft, nil, client, 0)
		if run.err != nil || !slices.Equal(client.calls[1].keys(), []string{"findings[0].claim", "findings[1].claim"}) {
			t.Fatalf("two findings stay inside the cap: %s keys=%v err=%v", client.trace(), client.calls[1].keys(), run.err)
		}
	})

	t.Run("leaf_and_finding_caps", func(t *testing.T) {
		keys := []string{"claim", "detail", "note", "impact"}
		for _, tc := range []struct{ findings, leaves, want int }{{1, 4, 4}, {2, 3, 6}, {2, 4, 0}, {3, 1, 0}, {3, 2, 0}} {
			draft := build(0)
			fb := []redaction.RewriteFeedbackItem{r7Item("IPV4_ADDRESS_DENIED", "findings")}
			for i := 0; i < tc.findings; i++ {
				for _, key := range keys[:tc.leaves] {
					draft["findings"].([]any)[i].(map[string]any)[key] = "目录为 /home/coldnode/x"
					fb = append(fb, r7Item("HOST_ABS_PATH_DENIED", fmt.Sprintf("findings[%d].%s", i, key)))
				}
			}
			scope, _ := crossFieldRewriteScopeOf(fb)
			if got := len(stalledSeamFields(context.Background(), g, draft, fb, scope)); got != tc.want {
				t.Fatalf("%d findings x %d leaves: got %d writable want %d", tc.findings, tc.leaves, got, tc.want)
			}
		}
	})

	t.Run("summary_is_not_a_finding", func(t *testing.T) {
		draft := build(2)
		draft["summary"] = "汇总目录为 /home/coldnode/report"
		rw := r6Request(g, draft, 2)
		scope, _ := crossFieldRewriteScopeOf(rw.Feedback)
		scope.withSummary = true
		if got := stalledSeamFields(context.Background(), g, draft, rw.Feedback, scope); len(got) != 3 || got["summary"] == "" {
			t.Fatalf("summary plus two findings stays inside the cap, got %v", got)
		}
	})
}

// B3: a pool that answered a block with a whole draft and got the same block
// back does not ask for that whole draft again when nothing can be targeted.
func TestV0316CleanR7_B3_ColdNoTarget(t *testing.T) {
	g := redaction.New(redaction.Config{})
	draft := r7Claims("地址为 10.", "26.13.", "97 需核对。", "原结论。")
	rw := r6Request(g, draft, 2)
	scope, structural := crossFieldRewriteScopeOf(rw.Feedback)
	if !structural || stalledSeamFields(context.Background(), g, draft, rw.Feedback, scope) != nil {
		t.Fatalf("precondition: a three-finding seam has no reliable target, got %+v", rw.Feedback)
	}
	version := func(n int) map[string]any {
		return r6With(t, draft, map[string]string{"findings[3].claim": fmt.Sprintf("结论第 %d 版。", n)})
	}
	clean := r6With(t, draft, map[string]string{"findings[0].claim": "地址已登记", "findings[1].claim": "节点正常", "findings[2].claim": "需核对。"})

	for _, retries := range []int{0, 1, 3} {
		t.Run(fmt.Sprintf("one_whole_draft_per_pool_retries_%d", retries), func(t *testing.T) {
			client := &r6LLM{t: t, steps: []r7Step{r6Reply(version(1)), r6Reply(version(2))}}
			run := r6Drive(t, context.Background(), draft, nil, client, retries)
			if run.err == nil || run.err.Error() != redaction.CodeBlocked || run.res.Payload != nil || run.agents != 1 {
				t.Fatalf("want fail-closed, got err=%v", run.err)
			}
			if got := r7Pools(client.calls, "full_draft"); len(client.calls) != 2 || got["pool_s"] != 1 || got["pool_k"] != 1 {
				t.Fatalf("each pool keeps exactly its first whole draft: %s", client.trace())
			}
			if !strings.Contains(run.log, "seam_stalled") {
				t.Fatal("the skipped repeat must be visible in the audit log")
			}
			// A clock reading such as 05:16:10.26 is not a leaked address.
			timeless := r6LogTimeRX.ReplaceAllString(run.log, "")
			for _, leak := range []string{"findings[0]", "findings[1]", "地址为", "10.26", "26.13", "97 需核对"} {
				if strings.Contains(timeless, leak) {
					t.Fatalf("the audit log must stay content free: %q", leak)
				}
			}
		})
	}

	t.Run("fallback_pool_still_gets_its_whole_draft", func(t *testing.T) {
		client := &r6LLM{t: t, steps: []r7Step{r6Reply(version(1)), r6Reply(clean)}}
		run := r6Drive(t, context.Background(), draft, nil, client, 0)
		if run.err != nil || client.trace() != "pool_s:full_draft pool_k:full_draft" {
			t.Fatalf("stopping one pool must hand over, not refuse: %s err=%v", client.trace(), run.err)
		}
	})

	t.Run("unusable_reply_is_not_a_stall", func(t *testing.T) {
		client := &r6LLM{t: t, steps: []r7Step{r6Reply(version(1)), r6Raw("not a json object"), r6Reply(clean)}}
		run := r6Drive(t, context.Background(), draft, nil, client, 0)
		if run.err != nil || client.trace() != "pool_s:full_draft pool_k:full_draft pool_k:full_draft" {
			t.Fatalf("a reply that never became a candidate keeps its budgeted retry: %s err=%v", client.trace(), run.err)
		}
	})

	t.Run("cancelled_run_reports_the_cancellation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(withRewriteSteering(context.Background(), &rewriteSteering{}))
		defer cancel()
		if _, err, _ := r6Rewrite(t, ctx, r6Request(g, draft, 1), r6Reply(version(1))); err != nil {
			t.Fatal(err)
		}
		cancel()
		if _, err, c := r6Rewrite(t, ctx, r6Request(g, version(1), 2)); err != context.Canceled || len(c.calls) != 0 {
			t.Fatalf("want the context error without a call, got %v %s", err, c.trace())
		}
	})

	t.Run("source_token_seam_keeps_both_rounds", func(t *testing.T) {
		_, _, tokenGate, tokenDraft := crossFieldFixture(t)
		ctx := withRewriteSteering(context.Background(), &rewriteSteering{})
		reply, err := json.Marshal(tokenDraft)
		if err != nil {
			t.Fatal(err)
		}
		for round := 2; round <= 3; round++ {
			if _, err, c := r6Rewrite(t, ctx, r6Request(tokenGate, tokenDraft, round), r6Raw(string(reply))); redaction.RewriteFormatReason(err) == "seam_stalled" || len(c.calls) != 1 {
				t.Fatalf("only path and network seams stop early: %v %s", err, c.trace())
			}
		}
	})
}
