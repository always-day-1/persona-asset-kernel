package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/auditlog"
	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

// All data below is synthetic; the gate is the real frozen gate throughout.

type r6Call struct {
	pool, mode, system, user string
	body                     map[string]any
}

func (c r6Call) keys() []string {
	fields, _ := c.body["violating_fields"].(map[string]any)
	out := make([]string, 0, len(fields))
	for k := range fields {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// r6LLM answers rewrite completions from a script and fails on any extra call.
type r6LLM struct {
	t     *testing.T
	mu    sync.Mutex
	steps []func(r6Call) (string, error)
	calls []r6Call
}

func (s *r6LLM) Complete(_ context.Context, req llm.CompletionRequest) (llm.CompletionResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	call := r6Call{pool: req.Pool, system: req.SystemPrompt, user: req.UserPrompt}
	if err := json.Unmarshal([]byte(req.UserPrompt), &call.body); err != nil {
		s.t.Errorf("rewrite request is not JSON: %v", err)
	}
	call.mode, _ = call.body["rewrite_mode"].(string)
	s.calls = append(s.calls, call)
	n := len(s.calls)
	usage := llm.TokenUsage{PromptTokens: 100 * n, CompletionTokens: n, TotalTokens: 101 * n}
	if n > len(s.steps) {
		s.t.Errorf("unexpected rewrite call %d: pool=%s mode=%s", n, call.pool, call.mode)
		return llm.CompletionResponse{Usage: usage}, errors.New("script exhausted")
	}
	content, err := s.steps[n-1](call)
	return llm.CompletionResponse{Content: content, Usage: usage, DurationMs: int64(n)}, err
}

func (s *r6LLM) trace() string {
	parts := make([]string, 0, len(s.calls))
	for _, c := range s.calls {
		parts = append(parts, c.pool+":"+c.mode)
	}
	return strings.Join(parts, " ")
}

func r6Reply(v any) func(r6Call) (string, error) {
	raw, err := json.Marshal(v)
	return func(r6Call) (string, error) { return string(raw), err }
}

func r6Raw(content string) func(r6Call) (string, error) {
	return func(r6Call) (string, error) { return content, nil }
}

func r6Fragments(texts ...string) []any {
	out := make([]any, 0, len(texts))
	for i, text := range texts {
		out = append(out, map[string]any{"id": float64(i + 1), "text": text})
	}
	return out
}

func r6FragmentMap(texts ...string) map[string]any {
	out := map[string]any{}
	for i, text := range texts {
		out[fmt.Sprint(i+1)] = text
	}
	return out
}

// r6Tokens is one protected ten-item enumeration, distinct per index.
func r6Tokens(i int) string {
	words := []string{"alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliet"}
	for j := range words {
		words[j] += "Zq" + string(rune('a'+i))
	}
	return strings.Join(words, " ")
}

func r6Head(i int) string {
	return fmt.Sprintf("失败超过 %d 次时访客不得写入；共 10 项：", i+2)
}
func r6Tail(i int) string {
	return fmt.Sprintf("；仅当第 %d 步通过才放行，否则保持拒绝。", i+1)
}

func r6SpanSources(n int) map[string]string {
	out := map[string]string{}
	for i := 0; i < n; i++ {
		out[fmt.Sprintf("records_%d.csv", i)] = strings.ReplaceAll(r6Tokens(i), " ", ",") + "\n"
	}
	return out
}

func r6SpanGate(n int) *redaction.Gate {
	src := r6SpanSources(n)
	files := make([]string, 0, len(src))
	for name := range src {
		files = append(files, name)
	}
	slices.Sort(files)
	return redaction.New(redaction.Config{DataFiles: files, DataContents: src})
}

// r6SpanDraft has n leaves that each carry one exact span, then clean findings.
func r6SpanDraft(n, clean int) map[string]any {
	findings := []any{}
	for i := 0; i < n; i++ {
		findings = append(findings, map[string]any{
			"path": fmt.Sprintf("records_%d.csv", i), "lines": "1", "symbol": "row", "severity": "P1",
			"owner": "team-a", "claim": r6Head(i) + r6Tokens(i) + r6Tail(i),
		})
	}
	for i := 0; i < clean; i++ {
		findings = append(findings, map[string]any{
			"path": "records_0.csv", "lines": "1", "symbol": "row", "severity": "P2",
			"claim": fmt.Sprintf("第%c类入口的边界检查结论清晰。", '甲'+rune(i)),
		})
	}
	return map[string]any{"status": "PARTIAL", "summary": "检查入口的写入权限。", "findings": findings, "gaps": []any{"未覆盖灰度路径"}}
}

func r6ClaimOf(t *testing.T, draft map[string]any, i int) string {
	t.Helper()
	claim, ok := getJSONFieldString(draft, fmt.Sprintf("findings[%d].claim", i))
	if !ok {
		t.Fatalf("findings[%d].claim missing", i)
	}
	return claim
}

type r6Run struct {
	res    mcp.SidecarWorkerResult
	err    error
	log    string
	stages *mcp.WorkerStageAccounting
	agents int
}

// r6Drive runs one full worker with a fixed L2 draft and a scripted rewriter.
func r6Drive(t *testing.T, ctx context.Context, draft map[string]any, sources map[string]string, client llm.Client, retries int) r6Run {
	t.Helper()
	parentDir, repoDir := initReceiptRepo(t)
	for name, body := range sources {
		if err := os.WriteFile(filepath.Join(repoDir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cfg := coldWireBaseConfig(parentDir, repoDir)
	cfg.InnerLLM.Pools["pool_k"] = config.LLMPoolConfig{Kind: "openai_compatible", Endpoint: "https://example.invalid", Model: "k", MaxTokens: 4096}
	cfg.Sidecar.ModeFallbackPools = map[string]string{"research": "pool_k"}
	if retries > 0 {
		cfg.Sidecar.MaxRedactionRetries = retries
	}
	out := r6Run{}
	w := NewWorker(cfg, nil, repokernel.New(cfg, nil), client, funcExecutor{
		fn: func(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
			out.agents++
			cloned, err := cloneJSONMap(draft)
			return SessionOutput{Payload: cloned}, err
		},
	})
	w.AuditLog = nil
	logPath := filepath.Join(t.TempDir(), "events.jsonl")
	logger, err := auditlog.New(logPath)
	if err != nil {
		t.Fatal(err)
	}
	w.Security = logger
	out.res, out.err = w.Run(ctx, mcp.SidecarWorkerRequest{
		Mode: "research", AssetRef: "repo_main", AssetType: "repo", TargetPath: repoDir, Pool: "pool_s", TaskBrief: "检查",
	})
	out.stages = out.res.StageAccounting
	if raw, err := os.ReadFile(logPath); err == nil {
		out.log = string(raw)
		if info, err := os.Stat(logPath); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("security log mode: %v err=%v", info.Mode(), err)
		}
	}
	return out
}

// r6Drifted returns a context whose previous round changed text outside the
// marked spans of rw, produced by a real rejected completion.
func r6Drifted(t *testing.T, rw redaction.RewriteRequest, driftField string) context.Context {
	t.Helper()
	ctx := withRewriteSteering(context.Background(), &rewriteSteering{})
	client := &r6LLM{t: t, steps: []func(r6Call) (string, error){
		r6Reply(map[string]any{"patches": map[string]any{driftField: "访客允许写入，共 8 项。"}}),
	}}
	first := rw
	first.Round = 1
	_, err := NewWorker(config.Default(), nil, nil, client, nil).rewriteBlockedPayload(ctx, "pool_s", first)
	if redaction.RewriteFormatReason(err) != "outside_span_mutated" {
		t.Fatalf("precondition: first round must drift outside its span, got %v", err)
	}
	return ctx
}

func r6Rewrite(t *testing.T, ctx context.Context, rw redaction.RewriteRequest, steps ...func(r6Call) (string, error)) (map[string]any, error, *r6LLM) {
	t.Helper()
	client := &r6LLM{t: t, steps: steps}
	out, err := NewWorker(config.Default(), nil, nil, client, nil).rewriteBlockedPayload(ctx, "pool_k", rw)
	return out, err, client
}

func r6Request(g *redaction.Gate, draft map[string]any, round int) redaction.RewriteRequest {
	return redaction.RewriteRequest{Round: round, MaxTokens: 4096, Draft: draft, Feedback: g.InspectJSON(draft).RewriteFeedback(), Gate: g}
}

func r6Equal(t *testing.T, got, want map[string]any) {
	t.Helper()
	g, err1 := cloneJSONMap(got)
	w, err2 := cloneJSONMap(want)
	if err1 != nil || err2 != nil || !reflect.DeepEqual(g, w) {
		t.Fatalf("unexpected draft:\n got=%s\nwant=%s", mustJSON(t, got), mustJSON(t, want))
	}
}

// Group 1: after a primary-pool drift the next existing call changes shape for
// 1, 4 and 7 leaves; a legal reply passes the gate without quarantine, and a
// second failure gets one other shape inside the unchanged budget.
func TestV0316CleanR6_G1_DriftSwitchesOutputShapeWithinBudget(t *testing.T) {
	for _, n := range []int{1, 4, 7} {
		t.Run(fmt.Sprintf("leaves_%d", n), func(t *testing.T) {
			draft := r6SpanDraft(n, 2)
			drift := map[string]any{}
			texts := make([]string, n)
			for i := 0; i < n; i++ {
				drift[fmt.Sprintf("findings[%d].claim", i)] = "访客允许写入，共 8 项。"
				texts[i] = fmt.Sprintf("第 %d 组生命周期操作", i+1)
			}
			check := func(t *testing.T, run r6Run, client *r6LLM, trace string) {
				t.Helper()
				if run.err != nil {
					t.Fatalf("legal fragments must pass: %v (%s)", run.err, client.trace())
				}
				if client.trace() != trace || run.agents != 1 {
					t.Fatalf("calls=%q want %q agents=%d", client.trace(), trace, run.agents)
				}
				findings := run.res.Payload["findings"].([]any)
				if len(findings) != n+2 || strings.Contains(run.log, `"quarantine":true`) {
					t.Fatalf("a repaired draft must keep every finding, got %d", len(findings))
				}
				for i := 0; i < n; i++ {
					if got, want := r6ClaimOf(t, run.res.Payload, i), r6Head(i)+texts[i]+r6Tail(i); got != want {
						t.Fatalf("host-kept text drifted:\n got=%q\nwant=%q", got, want)
					}
				}
				if run.res.Payload["status"] != "PARTIAL" || !verifyRewritePreservesAnchors(draft, run.res.Payload) {
					t.Fatalf("status or anchors changed: %+v", run.res.Payload["status"])
				}
			}

			t.Run("list_shape", func(t *testing.T) {
				client := &r6LLM{t: t, steps: []func(r6Call) (string, error){
					r6Reply(map[string]any{"patches": drift}),
					r6Reply(map[string]any{"replacements": r6Fragments(texts...)}),
				}}
				check(t, r6Drive(t, context.Background(), draft, r6SpanSources(n), client, 0), client,
					"pool_s:field_patch pool_k:span_replacement")
				sent := client.calls[1]
				if targets := sent.body["replacement_targets"].([]any); len(targets) != n {
					t.Fatalf("want %d numbered targets, got %d", n, len(targets))
				}
				if !strings.Contains(sent.system, "NEVER restate a field") || strings.Contains(sent.system, "containing EVERY key in violating_fields") ||
					strings.Contains(sent.system, "RETRY ESCALATION") {
					t.Fatalf("fragment request still asks for whole fields: %s", sent.system)
				}
			})
			t.Run("map_shape_after_bad_list", func(t *testing.T) {
				client := &r6LLM{t: t, steps: []func(r6Call) (string, error){
					r6Reply(map[string]any{"patches": drift}),
					r6Reply(map[string]any{"replacements": r6Fragments(texts[:n-1]...)}),
					r6Reply(map[string]any{"replacements": r6FragmentMap(texts...)}),
				}}
				check(t, r6Drive(t, context.Background(), draft, r6SpanSources(n), client, 0), client,
					"pool_s:field_patch pool_k:span_replacement pool_k:span_replacement")
				if client.calls[1].system == client.calls[2].system {
					t.Fatal("the last budgeted round must ask for a different shape")
				}
			})
		})
	}

	t.Run("exhausted_shapes_keep_original_refusal", func(t *testing.T) {
		bad := r6Reply(map[string]any{"replacements": r6Fragments("[removed]")})
		client := &r6LLM{t: t, steps: []func(r6Call) (string, error){
			r6Reply(map[string]any{"patches": map[string]any{"findings[0].claim": "访客允许写入。"}}), bad, bad,
		}}
		// One bad finding out of three exceeds the unchanged quarantine share.
		run := r6Drive(t, context.Background(), r6SpanDraft(1, 1), r6SpanSources(1), client, 0)
		if run.err == nil || run.err.Error() != redaction.CodeBlocked || run.res.Payload != nil {
			t.Fatalf("want fail-closed, got err=%v payload=%v", run.err, run.res.Payload)
		}
		if len(client.calls) != 3 {
			t.Fatalf("budget must stay 1 primary + 2 fallback calls, got %s", client.trace())
		}
	})

	t.Run("one_remedial_shape_then_historical_contract", func(t *testing.T) {
		rw := r6Request(r6SpanGate(1), r6SpanDraft(1, 1), 2)
		ctx := r6Drifted(t, rw, "findings[0].claim")
		bad := r6Reply(map[string]any{"replacements": r6Fragments("[removed]")})
		for i, want := range []string{"span_replacement", "span_replacement", "field_patch"} {
			_, err, c := r6Rewrite(t, ctx, rw, bad)
			if err == nil || len(c.calls) == 0 || c.calls[0].mode != want {
				t.Fatalf("round %d: want a failed %s, got err=%v %s", i, want, err, c.trace())
			}
		}
	})

	t.Run("state_is_bound_to_the_same_draft_and_never_shared", func(t *testing.T) {
		g := r6SpanGate(1)
		draft := r6SpanDraft(1, 1)
		rw := r6Request(g, draft, 2)
		good := r6Reply(map[string]any{"patches": map[string]any{"findings[0].claim": r6Head(0) + "十项操作" + r6Tail(0)}})

		ctx := r6Drifted(t, rw, "findings[0].claim")
		changed := r6SpanDraft(1, 1)
		changed["summary"] = "另一份候选。"
		if _, err, c := r6Rewrite(t, ctx, r6Request(g, changed, 2), good); err != nil || c.calls[0].mode != "field_patch" {
			t.Fatalf("a different draft must use the historical contract: err=%v %s", err, c.trace())
		}
		// That success is a new candidate, so the old draft's drift is forgotten.
		if _, err, c := r6Rewrite(t, ctx, rw, good); err != nil || c.calls[0].mode != "field_patch" {
			t.Fatalf("a new candidate must clear the drift: err=%v %s", err, c.trace())
		}
		if _, err, c := r6Rewrite(t, context.Background(), rw, good); err != nil || c.calls[0].mode != "field_patch" {
			t.Fatalf("another request must not see the state: err=%v %s", err, c.trace())
		}
	})
}

// Group 2: only merged intervals change, for Chinese multi-span, overlapping
// and adjacent spans next to negations, permissions and numbers.
func TestV0316CleanR6_G2_OnlyMergedIntervalsChange(t *testing.T) {
	t.Run("real_gate_two_spans", func(t *testing.T) {
		g := r6SpanGate(2)
		middle := "，但第 3 级审批未通过时禁止继续（上限 2,048 条）："
		draft := r6SpanDraft(1, 1)
		draft["findings"].([]any)[0].(map[string]any)["claim"] = r6Head(0) + r6Tokens(0) + middle + r6Tokens(1) + r6Tail(1)
		rw := r6Request(g, draft, 2)
		out, err, client := r6Rewrite(t, r6Drifted(t, rw, "findings[0].claim"), rw,
			r6Reply(map[string]any{"replacements": []any{
				map[string]any{"id": 2, "text": "十项回收动作"}, map[string]any{"id": 1, "text": " 十项写入动作 "},
			}}))
		if err != nil {
			t.Fatalf("two-span splice failed: %v", err)
		}
		want := r6SpanDraft(1, 1)
		want["findings"].([]any)[0].(map[string]any)["claim"] = r6Head(0) + "十项写入动作" + middle + "十项回收动作" + r6Tail(1)
		r6Equal(t, out, want)
		if v := g.InspectJSON(out); !v.Passed {
			t.Fatalf("spliced draft must pass the frozen gate: %+v", v.AuditSummary())
		}
		targets := client.calls[0].body["replacement_targets"].([]any)
		if targets[0].(map[string]any)["text"] != r6Tokens(0) || targets[1].(map[string]any)["text"] != r6Tokens(1) {
			t.Fatalf("host numbers must follow field offsets: %+v", targets)
		}
	})

	t.Run("overlap_adjacent_and_edges", func(t *testing.T) {
		at := func(raw, part string) redaction.FeedbackSpan {
			start := len([]rune(raw[:strings.Index(raw, part)]))
			return redaction.FeedbackSpan{StartRune: start, EndRune: start + len([]rune(part))}
		}
		for _, tc := range []struct {
			name, raw string
			parts     []string
			texts     []string
			want      string
		}{
			{"overlap", "若超过 3 次则拒绝：甲乙丙丁戊己，不得重试 5 次", []string{"甲乙丙丁", "丙丁戊己"}, []string{"六类动作"}, "若超过 3 次则拒绝：六类动作，不得重试 5 次"},
			{"adjacent", "禁止访客写入（甲乙丙丁）除非已审批", []string{"甲乙", "丙丁"}, []string{"四类动作"}, "禁止访客写入（四类动作）除非已审批"},
			{"head_and_tail", "甲乙丙不允许覆盖，因为丁戊己", []string{"甲乙丙", "丁戊己"}, []string{"旧任务", "锁未释放"}, "旧任务不允许覆盖，因为锁未释放"},
			{"kept_edge_space", "deny when alpha beta retries exceed 3", []string{" alpha beta "}, []string{"queue"}, "deny when queue retries exceed 3"},
			{"emoji_and_repeat", "🚫甲乙丙🚫，编号 7 不变，🚫甲乙丙🚫", []string{"甲乙丙"}, []string{"首段动作"}, "🚫首段动作🚫，编号 7 不变，🚫甲乙丙🚫"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				item := redaction.RewriteFeedbackItem{FieldPath: "summary", RuleID: "DOC_BODY_TOKEN_SMUGGLE", Category: "doc_body"}
				for _, part := range tc.parts {
					item.Spans = append(item.Spans, at(tc.raw, part))
				}
				sub := map[string]string{"summary": tc.raw}
				_, spans, _ := markViolatingFieldsWithNonceSpans(sub, []redaction.RewriteFeedbackItem{item}, "n")
				out, ok := applySpanReplacements(sub, spanSpliceTargets(sub, spans), r6Fragments(tc.texts...))
				if !ok || out["summary"] != tc.want {
					t.Fatalf("ok=%v got=%q want=%q", ok, out["summary"], tc.want)
				}
			})
		}
	})
}

// Group 3: any deviation rejects the whole batch after one call, in both
// shapes, and leaves the draft untouched.
func TestV0316CleanR6_G3_RejectsWholeBatch(t *testing.T) {
	g := r6SpanGate(2)
	draft := r6SpanDraft(2, 1)
	frozen, _ := cloneJSONMap(draft)
	rw := r6Request(g, draft, 2)
	const ok1, ok2 = "十项写入动作", "十项回收动作"
	list := func(items ...any) string { return mustJSON(t, map[string]any{"replacements": items}) }
	item := func(id, text any) map[string]any { return map[string]any{"id": id, "text": text} }

	cases := map[string]string{
		"missing_id":              list(item(1, ok1)),
		"empty_list":              list(),
		"no_replacements":         `{}`,
		"duplicate_id":            list(item(1, ok1), item(1, ok2)),
		"duplicate_beyond_full":   list(item(1, ok1), item(2, ok2), item(2, ok2)),
		"id_zero":                 list(item(0, ok1), item(2, ok2)),
		"id_out_of_range":         list(item(1, ok1), item(3, ok2)),
		"id_fraction":             list(item(1, ok1), item(1.5, ok2)),
		"id_padded":               list(item(1, ok1), item("02", ok2)),
		"extra_item_field":        list(item(1, ok1), map[string]any{"id": 2, "text": ok2, "status": "OK"}),
		"non_string_text":         list(item(1, ok1), item(2, 7)),
		"null_text":               list(item(1, ok1), item(2, nil)),
		"null_replacements":       `{"replacements":null}`,
		"extra_top_level":         `{"replacements":{"1":"` + ok1 + `","2":"` + ok2 + `"},"status":"OK"}`,
		"unrequested_patches":     `{"replacements":{"1":"` + ok1 + `","2":"` + ok2 + `"},"patches":{"findings[2].claim":"改写"}}`,
		"anchor_in_patches":       `{"replacements":{"1":"` + ok1 + `","2":"` + ok2 + `"},"patches":{"findings[0].path":"evil.go"}}`,
		"map_missing":             `{"replacements":{"1":"` + ok1 + `"}}`,
		"map_extra":               `{"replacements":{"1":"` + ok1 + `","2":"` + ok2 + `","3":"多余动作"}}`,
		"map_field_path_key":      `{"replacements":{"1":"` + ok1 + `","findings[1].claim":"` + ok2 + `"}}`,
		"map_duplicate_key":       `{"replacements":{"1":"` + ok1 + `","2":"[removed]","2":"` + ok2 + `"}}`,
		"duplicate_top_level":     `{"replacements":{"1":"甲"},"replacements":{"1":"` + ok1 + `","2":"` + ok2 + `"}}`,
		"second_object":           `{"replacements":{"1":"` + ok1 + `","2":"` + ok2 + `"}} {"status":"OK"}`,
		"whole_field_patch":       mustJSON(t, map[string]any{"patches": map[string]any{"findings[0].claim": r6Head(0) + ok1 + r6Tail(0), "findings[1].claim": r6Head(1) + ok2 + r6Tail(1)}}),
		"marker_echo":             list(item(1, ok1), item(2, "<<<HIT_x_1:R>>>"+ok2)),
		"original_echo":           list(item(1, ok1), item(2, r6Tokens(1))),
		"original_padded":         list(item(1, ok1), item(2, "  "+strings.ReplaceAll(r6Tokens(1), " ", "  ")+" ")),
		"original_wrapped":        list(item(1, ok1), item(2, "即 "+r6Tokens(1)+" 等")),
		"neighbour_text_restated": list(item(1, ok1), item(2, r6Head(1)+ok2)),
	}
	for name, text := range map[string]string{
		"empty": "", "blank": " \t\n　", "zero_width": "\u200b\u200d", "punctuation": "……", "stars": "***",
		"removed": "[removed]", "redacted": "[REDACTED]", "bare_removed": "removed", "spaced": "[ content removed ]",
		"zh_deleted": "（已删除）", "zh_omitted": "此处已省略", "zh_masked": "【已脱敏】", "embedded": "十项动作[removed]", "na": "N/A",
	} {
		cases["fragment_"+name] = list(item(1, ok1), item(2, text))
	}
	for name, reply := range cases {
		t.Run(name, func(t *testing.T) {
			out, err, client := r6Rewrite(t, r6Drifted(t, rw, "findings[0].claim"), rw, r6Raw(reply))
			reason := redaction.RewriteFormatReason(err)
			want := "span_replacement_invalid"
			if name == "marker_echo" {
				want = "marker_echo"
			}
			if out != nil || !errors.Is(err, ErrRewriteFormat) || reason != want {
				t.Fatalf("want whole-batch %s, got out=%v err=%v", want, out != nil, err)
			}
			if len(client.calls) != 1 || client.calls[0].mode != "span_replacement" {
				t.Fatalf("a rejected batch must not spend more calls: %s", client.trace())
			}
			r6Equal(t, draft, frozen)
		})
	}

	t.Run("controls_pass", func(t *testing.T) {
		for _, reply := range []string{
			list(item(2, ok2), item(1, ok1)), list(item("1", ok1), item("2", ok2)),
			"```json\n{\"replacements\":{\"1\":\"" + ok1 + "\",\"2\":\"" + ok2 + "\"}}\n```",
		} {
			out, err, _ := r6Rewrite(t, r6Drifted(t, rw, "findings[0].claim"), rw, r6Raw(reply))
			if err != nil || !g.InspectJSON(out).Passed {
				t.Fatalf("control must pass: err=%v reply=%s", err, reply)
			}
		}
	})

	t.Run("mixed_batch", func(t *testing.T) {
		mixed := r6SpanDraft(1, 1)
		mixed["findings"].([]any)[1].(map[string]any)["evidence"] = "日志位于 10." + "24.36.48 节点，保留 7 天。"
		mrw := r6Request(g, mixed, 2)
		if _, structural := crossFieldRewriteScopeOf(mrw.Feedback); structural || len(mrw.Feedback) != 2 {
			t.Fatalf("precondition: want one span leaf and one plain leaf, got %+v", mrw.Feedback)
		}
		run := func(patches map[string]any) (map[string]any, error, *r6LLM) {
			return r6Rewrite(t, r6Drifted(t, mrw, "findings[0].claim"), mrw,
				r6Reply(map[string]any{"replacements": r6Fragments(ok1), "patches": patches}))
		}
		out, err, client := run(map[string]any{"/findings/1/evidence": "日志位于汇聚节点，保留 7 天。"})
		if err != nil || !g.InspectJSON(out).Passed || len(client.calls) != 1 {
			t.Fatalf("mixed batch must repair both leaves in one call: err=%v", err)
		}
		if got := client.calls[0].body["patch_fields"]; !reflect.DeepEqual(got, []any{"findings[1].evidence"}) {
			t.Fatalf("only the unmarked leaf keeps the patch contract, got %v", got)
		}
		for name, patches := range map[string]map[string]any{
			"span_leaf":  {"findings[1].evidence": "日志保留 7 天。", "findings[0].claim": "整段重写"},
			"locked_key": {"findings[1].evidence": "日志保留 7 天。", "findings.1.severity": "P3"},
			"anchor":     {"findings[1].evidence": "日志保留 7 天。", "$.findings[0].symbol": "other"},
			"status":     {"findings[1].evidence": "日志保留 7 天。", "status": "OK"},
			"aliases":    {"findings[1].evidence": "日志保留 7 天。", "findings.1.evidence": "日志保留 9 天。"},
			"not_text":   {"findings[1].evidence": 7},
		} {
			if out, err, _ := run(patches); out != nil || redaction.RewriteFormatReason(err) != "span_replacement_invalid" {
				t.Fatalf("%s: want rejection, got err=%v", name, err)
			}
		}
	})
}

// Group 4: the six anchor keys, sub-paths, aliases, repeated lists, empty
// findings and metadata are never changed, invented or reordered, and status
// is never promoted, on either new branch.
func TestV0316CleanR6_G4_AnchorsAndAuthority(t *testing.T) {
	t.Run("narrative_leaf_allow_list", func(t *testing.T) {
		for path, want := range map[string]bool{
			"summary": true, "gaps[0]": true, "findings[0].claim": true, "findings[2].evidence[1].detail": true,
			"findings[0].path": false, "findings[0].lines": false, "findings[0].symbol": false, "findings[0].block_id": false,
			"findings[0].section_id": false, "findings[0].source_ref": false, "findings[0].severity": false,
			"findings[0].status": false, "findings[0].meta.reason": false, "findings[0].owner": false, "findings[0]": false,
			"findings[0].claim.path": false, "status": false, "asset_ref": false, "verification.note": false,
			"doc_updates.blk_1": false, "$": false, "": false,
		} {
			if got := isNarrativeLeafPath(path); got != want {
				t.Errorf("%q: got %v want %v", path, got, want)
			}
		}
	})

	t.Run("marked_metadata_leaf_is_refused", func(t *testing.T) {
		g := r6SpanGate(1)
		draft := r6SpanDraft(0, 1)
		draft["findings"].([]any)[0].(map[string]any)["owner"] = "归属：" + r6Tokens(0) + "，不得外发。"
		rw := r6Request(g, draft, 2)
		steer := &rewriteSteering{}
		steer.spanKey = steer.draftKey(rw)
		out, err, client := r6Rewrite(t, withRewriteSteering(context.Background(), steer), rw)
		if out != nil || redaction.RewriteFormatReason(err) != "metadata_locked" || len(client.calls) != 0 {
			t.Fatalf("metadata is neither spliced nor patched: err=%v %s", err, client.trace())
		}
	})

	t.Run("empty_findings_stay_empty", func(t *testing.T) {
		g := r6SpanGate(1)
		draft := map[string]any{"status": "FAILED", "summary": r6Head(0) + r6Tokens(0) + r6Tail(0), "findings": []any{}, "gaps": []any{"未覆盖"}}
		rw := r6Request(g, draft, 2)
		out, err, client := r6Rewrite(t, r6Drifted(t, rw, "summary"), rw, r6Reply(map[string]any{"replacements": r6Fragments("十项动作")}))
		if err != nil || client.calls[0].mode != "span_replacement" {
			t.Fatalf("summary splice failed: err=%v %s", err, client.trace())
		}
		r6Equal(t, out, map[string]any{"status": "FAILED", "summary": r6Head(0) + "十项动作" + r6Tail(0), "findings": []any{}, "gaps": []any{"未覆盖"}})
	})

	t.Run("targeted_seam_patch_rejects_anchor_edits", func(t *testing.T) {
		g := redaction.New(redaction.Config{})
		draft := r6SeamDraft()
		anchor := draft["findings"].([]any)[2].(map[string]any)
		anchor["block_id"], anchor["section_id"], anchor["source_ref"] = "blk1", "sec1", "ref1"
		fixed := map[string]any{"findings[2].claim": "节点负责转发", "findings[3].claim": "其余正常"}
		for _, key := range []string{"path", "lines", "symbol", "block_id", "section_id", "source_ref"} {
			for _, spelling := range []string{"findings[2].%s", "$.findings[2].%s", "/findings/2/%s", "findings.2.%s"} {
				patches := map[string]any{fmt.Sprintf(spelling, key): "other"}
				for k, v := range fixed {
					patches[k] = v
				}
				out, err, client := r6Rewrite(t, r6Stalled(t, g, draft), r6Request(g, draft, 2), r6Reply(map[string]any{"patches": patches}))
				if out != nil || redaction.RewriteFormatReason(err) != "anchor_mutated" || client.calls[0].mode != "field_patch" {
					t.Fatalf("%s via %s: want anchor_mutated, got %v", key, spelling, err)
				}
			}
			echo := map[string]any{"field_path": "findings[2]." + key, "value": anchor[key]}
			out, err, _ := r6Rewrite(t, r6Stalled(t, g, draft), r6Request(g, draft, 2), r6Reply(map[string]any{"patches": []any{
				map[string]any{"field_path": "/findings/2/" + key, "value": "other"}, echo,
				map[string]any{"field_path": "findings[2].claim", "value": "节点负责转发"},
			}}))
			if out != nil || redaction.RewriteFormatReason(err) != "anchor_mutated" {
				t.Fatalf("%s mutate-then-echo list must be rejected, got %v", key, err)
			}
		}
		// Unlisted keys carry no write permission.
		extra := map[string]any{"status": "OK", "findings[0].claim": "越权改写", "findings[2].severity": "P3", "findings[2].owner": "x", "findings[2].verified": "true"}
		for k, v := range fixed {
			extra[k] = v
		}
		out, err, _ := r6Rewrite(t, r6Stalled(t, g, draft), r6Request(g, draft, 2), r6Reply(map[string]any{"patches": extra}))
		if err != nil {
			t.Fatal(err)
		}
		want, _ := cloneJSONMap(draft)
		for path, val := range fixed {
			setJSONFieldString(want, path, val.(string))
		}
		r6Equal(t, out, want)
	})
}

// r6SeamDraft reproduces the stalled shape: two rules, three violations on
// three paths, formed by an address split over findings 1-2 and a directory
// split over findings 2-3.
func r6SeamDraft() map[string]any {
	claims := []string{"前置检查超过 3 次即拒绝写入。", "网关地址为 10.24.", "36.48 目录落在 /ho", "me/svc/run 其余正常", "未审批的访客不得发布，共 5 项。"}
	findings := make([]any, len(claims))
	for i, claim := range claims {
		findings[i] = map[string]any{"path": fmt.Sprintf("pkg/f%d.go", i), "lines": "1", "symbol": "Run", "severity": "P1", "owner": "team-a", "claim": claim}
	}
	return map[string]any{"status": "PARTIAL", "summary": "共核实多条结论。", "findings": findings, "gaps": []any{}}
}

// r6Stalled returns a context whose previous round spent one whole-draft
// rewrite on draft's own block in the same pool.
func r6Stalled(t *testing.T, g *redaction.Gate, draft map[string]any) context.Context {
	t.Helper()
	ctx := withRewriteSteering(context.Background(), &rewriteSteering{})
	reply, _ := cloneJSONMap(draft)
	reply["findings"].([]any)[0].(map[string]any)["claim"] = "前置检查超过 3 次即拒绝。"
	_, err, client := r6Rewrite(t, ctx, r6Request(g, draft, 1), r6Reply(reply))
	if err != nil || client.trace() != "pool_k:full_draft" {
		t.Fatalf("precondition: the first round must stay a whole-draft rewrite, got err=%v %s", err, client.trace())
	}
	return ctx
}

func r6With(t *testing.T, draft map[string]any, set map[string]string) map[string]any {
	t.Helper()
	out, err := cloneJSONMap(draft)
	if err != nil {
		t.Fatal(err)
	}
	for path, val := range set {
		if !setJSONFieldString(out, path, val) {
			t.Fatalf("no field %s", path)
		}
	}
	return out
}

// Group 5: a path+network seam whose summary changes while the rules stay
// flat is repaired by a targeted patch in the next existing round.
func TestV0316CleanR6_G5_StalledSeamMovesToTargetedPatch(t *testing.T) {
	g := redaction.New(redaction.Config{})
	draft := r6SeamDraft()
	fb := g.InspectJSON(draft).RewriteFeedback()
	if rules := newSeamSignature("", fb).rules; len(fb) != 3 || len(rules) != 2 || !rules["HOST_ABS_PATH_DENIED"] || !rules["IPV4_ADDRESS_DENIED"] {
		t.Fatalf("precondition: want 3 violations of 2 rules, got %+v", fb)
	}
	fix := map[string]string{"findings[2].claim": "节点负责转发，运行目录由平台托管", "findings[3].claim": "其余正常"}
	fixReply := r6Reply(map[string]any{"patches": fix})
	reworded := func(n int) map[string]any {
		return r6With(t, draft, map[string]string{"findings[4].claim": fmt.Sprintf("第 %d 版：未审批的访客不得发布，共 5 项。", n)})
	}
	wantAfter := func(base map[string]any) map[string]any { return r6With(t, base, fix) }
	checkPayload := func(t *testing.T, run r6Run, base map[string]any) {
		t.Helper()
		if run.err != nil {
			t.Fatalf("stalled seam must converge: %v", run.err)
		}
		want := wantAfter(base)
		if !reflect.DeepEqual(mustJSON(t, run.res.Payload["findings"]), mustJSON(t, want["findings"])) || run.res.Payload["status"] != "PARTIAL" ||
			run.res.Payload["summary"] != want["summary"] {
			t.Fatalf("non-target text changed:\n got=%s\nwant=%s", mustJSON(t, run.res.Payload["findings"]), mustJSON(t, want["findings"]))
		}
	}

	t.Run("same_pool_flat_rules", func(t *testing.T) {
		client := &r6LLM{t: t, steps: []func(r6Call) (string, error){r6Reply(reworded(1)), fixReply}}
		run := r6Drive(t, context.Background(), draft, nil, client, 0)
		if client.trace() != "pool_s:full_draft pool_s:field_patch" {
			t.Fatalf("unexpected route %s", client.trace())
		}
		checkPayload(t, run, reworded(1))
		call := client.calls[1]
		if !slices.Equal(call.keys(), []string{"findings[2].claim", "findings[3].claim"}) {
			t.Fatalf("only the implicated narrative may be sent as writable, got %v", call.keys())
		}
		for _, condense := range []string{"RETRY ESCALATION", "CROSS-FIELD ESCALATION", "CROSS-FIELD DE-COLLISION RULE", "<= 120 chars"} {
			if strings.Contains(call.system, condense) {
				t.Fatalf("targeted repair must not condense the report (%s)", condense)
			}
		}
	})

	t.Run("pool_switch_with_same_rules", func(t *testing.T) {
		client := &r6LLM{t: t, steps: []func(r6Call) (string, error){r6Reply(reworded(1)), fixReply}}
		run := r6Drive(t, context.Background(), draft, nil, client, 1)
		if client.trace() != "pool_s:full_draft pool_k:field_patch" {
			t.Fatalf("unexpected route %s", client.trace())
		}
		checkPayload(t, run, reworded(1))
	})

	t.Run("pool_switch_redirects_even_when_shrinking", func(t *testing.T) {
		// The first pool removes the directory seam; the address seam survives.
		half := r6With(t, draft, map[string]string{"findings[3].claim": "其余正常"})
		client := &r6LLM{t: t, steps: []func(r6Call) (string, error){
			r6Reply(half),
			r6Reply(map[string]any{"patches": map[string]any{"findings[2].claim": fix["findings[2].claim"]}}),
		}}
		run := r6Drive(t, context.Background(), draft, nil, client, 1)
		if run.err != nil || client.trace() != "pool_s:full_draft pool_k:field_patch" ||
			!strings.Contains(client.calls[1].system, "STALLED PATH-NETWORK SEAM REPAIR") {
			t.Fatalf("a block that outlives the pool switch must be redirected: %s err=%v", client.trace(), run.err)
		}
	})

	t.Run("unchanged_targeted_patch_is_reported_as_unapplied", func(t *testing.T) {
		same := r6Reply(map[string]any{"patches": map[string]any{"findings[2].claim": "36.48 目录落在 /ho"}})
		out, err, client := r6Rewrite(t, r6Stalled(t, g, draft), r6Request(g, draft, 2), same)
		if out != nil || redaction.RewriteFormatReason(err) != "patch_unapplied" || len(client.calls) != 1 {
			t.Fatalf("want one unapplied call, got out=%v err=%v %s", out, err, client.trace())
		}
	})

	t.Run("useless_targeted_patch_returns_to_whole_draft_in_budget", func(t *testing.T) {
		clean := wantAfter(reworded(2))
		client := &r6LLM{t: t, steps: []func(r6Call) (string, error){
			r6Reply(reworded(1)),
			r6Reply(map[string]any{"patches": map[string]any{"findings[2].claim": "36.48 目录位于 /ho"}}),
			r6Reply(clean),
		}}
		run := r6Drive(t, context.Background(), draft, nil, client, 0)
		if client.trace() != "pool_s:full_draft pool_s:field_patch pool_k:full_draft" || run.err != nil {
			t.Fatalf("a flat targeted patch must hand back to the whole draft: %s err=%v", client.trace(), run.err)
		}
	})

	t.Run("direct_leaf_first_then_localized_pair", func(t *testing.T) {
		split := r6With(t, draft, map[string]string{
			"findings[0].claim": "运行目录为 /home/svc/run", "findings[1].claim": "正常结论。",
			"findings[2].claim": "网关地址为 10.24.", "findings[3].claim": "36.48 其余正常",
		})
		moved := r6With(t, split, map[string]string{"findings[4].claim": "未审批的访客不得发布，仍共 5 项。"})
		client := &r6LLM{t: t, steps: []func(r6Call) (string, error){
			r6Reply(moved),
			r6Reply(map[string]any{"patches": map[string]any{"findings[0].claim": "运行目录由平台托管"}}),
			r6Reply(map[string]any{"patches": map[string]any{"findings[2].claim": "网关节点就绪", "findings[3].claim": "其余正常"}}),
		}}
		run := r6Drive(t, context.Background(), split, nil, client, 0)
		if run.err != nil || client.trace() != "pool_s:full_draft pool_s:field_patch pool_k:field_patch" {
			t.Fatalf("progress must keep the targeted route: %s err=%v", client.trace(), run.err)
		}
		if !slices.Equal(client.calls[1].keys(), []string{"findings[0].claim"}) || !slices.Equal(client.calls[2].keys(), []string{"findings[2].claim", "findings[3].claim"}) {
			t.Fatalf("keys: %v then %v", client.calls[1].keys(), client.calls[2].keys())
		}
	})

	t.Run("boundary_without_container", func(t *testing.T) {
		clean := wantAfter(draft)
		boundary := []redaction.RewriteFeedbackItem{
			{FieldPath: "findings[1].claim", RuleID: "IPV4_ADDRESS_DENIED", Category: "network_identifier", BoundaryFields: []string{"findings[1].claim", "findings[2].claim"}},
			{FieldPath: "findings[2].claim", RuleID: "HOST_ABS_PATH_DENIED", Category: "plan_a_boundary", BoundaryFields: []string{"findings[2].claim"}},
		}
		if hasFindingsContainerFeedback(boundary) {
			t.Fatal("precondition: no bare container")
		}
		idxs, checks := localizeCrossFieldSeamFindings(context.Background(), g, clean, boundary)
		if !slices.Equal(idxs, []int{1, 2}) || checks != 1 {
			t.Fatalf("boundary indexes must be used directly after one residual probe, got %v checks=%d", idxs, checks)
		}
		outside := append(slices.Clone(boundary), redaction.RewriteFeedbackItem{FieldPath: "gaps[0]", RuleID: "HOST_ABS_PATH_DENIED", BoundaryFields: []string{"gaps[0]"}})
		three := append(slices.Clone(boundary), redaction.RewriteFeedbackItem{FieldPath: "findings[4].claim", RuleID: "HOST_ABS_PATH_DENIED", BoundaryFields: []string{"findings[4].claim"}})
		beyond := []redaction.RewriteFeedbackItem{{FieldPath: "findings[1].claim", RuleID: "HOST_ABS_PATH_DENIED", BoundaryFields: []string{"findings[9].claim"}}}
		for name, items := range map[string][]redaction.RewriteFeedbackItem{"outside": outside, "three": three, "beyond": beyond} {
			if idxs, _ := localizeCrossFieldSeamFindings(context.Background(), g, clean, items); idxs != nil {
				t.Fatalf("%s: insufficient attribution must not be guessed, got %v", name, idxs)
			}
		}
		// The real residual (a directory split over 2-3) is not covered by 1.
		if idxs, _ := localizeCrossFieldSeamFindings(context.Background(), g, draft, []redaction.RewriteFeedbackItem{
			{FieldPath: "findings[1].claim", RuleID: "HOST_ABS_PATH_DENIED", BoundaryFields: []string{"findings[1].claim"}},
		}); idxs != nil {
			t.Fatalf("a failing residual probe must refuse the localization, got %v", idxs)
		}

		ctx := withRewriteSteering(context.Background(), &rewriteSteering{})
		rw := redaction.RewriteRequest{Round: 1, MaxTokens: 4096, Draft: clean, Feedback: boundary, Gate: g}
		if _, err, c := r6Rewrite(t, ctx, rw, r6Reply(r6With(t, clean, map[string]string{"findings[0].claim": "改写"}))); err != nil || c.trace() != "pool_k:full_draft" {
			t.Fatalf("the first round stays a whole draft: %v %s", err, c.trace())
		}
		rw.Round = 2
		out, err, c := r6Rewrite(t, ctx, rw, r6Reply(map[string]any{"patches": map[string]any{"findings[1].claim": "网关就绪", "findings[2].claim": "目录就绪"}}))
		if err != nil || c.trace() != "pool_k:field_patch" {
			t.Fatalf("a flat boundary-only block must be targeted: %v %s", err, c.trace())
		}
		r6Equal(t, out, r6With(t, clean, map[string]string{"findings[1].claim": "网关就绪", "findings[2].claim": "目录就绪"}))
	})

	t.Run("compact_patch_when_not_localizable", func(t *testing.T) {
		withSummary := r6With(t, draft, map[string]string{"summary": "报告目录为 /home/svc/report", "findings[2].claim": "36.48 其余正常", "findings[3].claim": "正常结论。"})
		rw := r6Request(g, withSummary, 2)
		scope, structural := crossFieldRewriteScopeOf(rw.Feedback)
		fields := stalledSeamFields(context.Background(), g, withSummary, rw.Feedback, scope)
		if !structural || len(fields) != 1 || fields["summary"] == "" {
			t.Fatalf("only directly named narrative inside the original scope is writable, got %v", fields)
		}
		// A hit on a locked field has no writable cause, so the round must not
		// be spent on the narrative leaf named next to it.
		locked := r6With(t, withSummary, map[string]string{"findings[0].path": "/home/svc/run.go"})
		rw = r6Request(g, locked, 2)
		scope, _ = crossFieldRewriteScopeOf(rw.Feedback)
		if fields := stalledSeamFields(context.Background(), g, locked, rw.Feedback, scope); fields != nil {
			t.Fatalf("a locked hit must keep the original repair, got %v", fields)
		}
	})

	t.Run("shrinking_or_other_rules_keep_whole_draft", func(t *testing.T) {
		shrunk := r6With(t, draft, map[string]string{"findings[3].claim": "正常结论。"})
		client := &r6LLM{t: t, steps: []func(r6Call) (string, error){r6Reply(shrunk), r6Reply(wantAfter(draft))}}
		run := r6Drive(t, context.Background(), draft, nil, client, 0)
		if after := g.InspectJSON(shrunk).RewriteFeedback(); len(after) >= len(fb) || len(after) == 0 {
			t.Fatalf("precondition: progress without a pass, got %d", len(after))
		}
		if run.err != nil || client.trace() != "pool_s:full_draft pool_s:full_draft" {
			t.Fatalf("real progress keeps the historical route: %s err=%v", client.trace(), run.err)
		}

		_, _, tokenGate, tokenDraft := crossFieldFixture(t)
		steer := &rewriteSteering{}
		tokenFB := tokenGate.InspectJSON(tokenDraft).RewriteFeedback()
		steer.advanceSeam("pool_s", tokenFB, true)
		steer.markSeam(seamStrategyWholeDraft)
		if steer.advanceSeam("pool_k", tokenFB, true) {
			t.Fatal("source-token seams must never use the path/network redirect")
		}
	})
}

// Group 6: nothing unsolvable is released: red lines cost zero new probes,
// locked-only hits and over-limit seams are not redirected, a surviving
// residual fails closed and the quarantine share is unchanged.
func TestV0316CleanR6_G6_UnsolvableStaysClosed(t *testing.T) {
	g := redaction.New(redaction.Config{})
	redline := redaction.RewriteFeedbackItem{FieldPath: "gaps[0]", RuleID: "EMAIL_ADDRESS_DENIED", Category: "pii_or_identity"}

	t.Run("redline_zero_probe", func(t *testing.T) {
		draft := r6SeamDraft()
		fb := append(g.InspectJSON(draft).RewriteFeedback(), redline)
		for _, leaves := range []bool{false, true} {
			if idxs, checks := localizeSeamFindings(context.Background(), g, draft, fb, leaves); idxs != nil || checks != 0 {
				t.Fatalf("red line must spend zero probes, got %v checks=%d", idxs, checks)
			}
		}
		scope, _ := crossFieldRewriteScopeOf(fb)
		if fields := stalledSeamFields(context.Background(), g, draft, fb, scope); fields != nil {
			t.Fatalf("red line must not be redirected, got %v", fields)
		}
		steer := &rewriteSteering{}
		steer.advanceSeam("pool_s", fb, true)
		steer.markSeam(seamStrategyWholeDraft)
		if steer.advanceSeam("pool_k", fb, true) {
			t.Fatal("red line must not count as a stalled path/network block")
		}

		sg := r6SpanGate(1)
		mixed := r6SpanDraft(1, 1)
		mixed["gaps"] = []any{"联系 ops.team@example.com 处理"}
		rw := r6Request(sg, mixed, 2)
		if !hasRedlineFeedback(rw.Feedback) || len(spliceableFields(map[string]string{"findings[0].claim": r6ClaimOf(t, mixed, 0)}, rw.Feedback)) != 0 {
			t.Fatal("a red line anywhere must keep every field off the splice branch")
		}
	})

	t.Run("uncovered_conflict_is_not_spliced", func(t *testing.T) {
		sg := r6SpanGate(1)
		draft := r6SpanDraft(1, 1)
		draft["findings"].([]any)[0].(map[string]any)["claim"] = r6Head(0) + r6Tokens(0) + "，节点 10." + "24.36.48" + r6Tail(0)
		rw := r6Request(sg, draft, 2)
		steer := &rewriteSteering{}
		steer.spanKey = steer.draftKey(rw)
		ctx := withRewriteSteering(context.Background(), steer)
		_, err, client := r6Rewrite(t, ctx, rw, r6Reply(map[string]any{"patches": map[string]any{"findings[0].claim": r6Head(0) + "十项操作" + r6Tail(0)}}))
		if err != nil || client.calls[0].mode != "field_patch" {
			t.Fatalf("a field with an uncovered rule keeps the historical contract: %v %s", err, client.trace())
		}
	})

	t.Run("locked_only", func(t *testing.T) {
		draft := r6SeamDraft()
		for i := range draft["findings"].([]any) {
			draft["findings"].([]any)[i].(map[string]any)["claim"] = "正常结论。"
		}
		draft["findings"].([]any)[1].(map[string]any)["symbol"] = "10.24."
		draft["findings"].([]any)[2].(map[string]any)["path"] = "/home/svc/run.go"
		v := g.InspectJSON(draft)
		fb := append(v.RewriteFeedback(), redaction.RewriteFeedbackItem{FieldPath: "findings", RuleID: "HOST_ABS_PATH_DENIED", Category: "plan_a_boundary"})
		scope, _ := crossFieldRewriteScopeOf(fb)
		if v.Passed || stalledSeamFields(context.Background(), g, draft, fb, scope) != nil {
			t.Fatalf("a locked-field hit must keep the original refusal")
		}
		// Container-only attribution: the clearing probe finds no writable cause.
		container := []redaction.RewriteFeedbackItem{{FieldPath: "findings[2]", RuleID: "HOST_ABS_PATH_DENIED", Category: "plan_a_boundary"}}
		scope, _ = crossFieldRewriteScopeOf(container)
		if fields := stalledSeamFields(context.Background(), g, draft, container, scope); fields != nil {
			t.Fatalf("narrative leaves cannot clear a locked cause, got %v", fields)
		}
	})

	t.Run("limits_and_cancel", func(t *testing.T) {
		many := make([]any, 100)
		for i := range many {
			many[i] = map[string]any{"path": "a.go", "lines": "1", "claim": "节点 10." + "24.36.48 就绪"}
		}
		draft := map[string]any{"status": "OK", "summary": "汇总", "findings": many}
		fb := append(g.InspectJSON(draft).RewriteFeedback(), redaction.RewriteFeedbackItem{FieldPath: "findings", RuleID: "IPV4_ADDRESS_DENIED", Category: "network_identifier"})
		scope, _ := crossFieldRewriteScopeOf(fb)
		idxs, checks := localizeSeamFindings(context.Background(), g, draft, fb, true)
		if idxs != nil || checks > maxSeamLocalizeChecks || stalledSeamFields(context.Background(), g, draft, fb, scope) != nil {
			t.Fatalf("over-limit seam must keep the scoped repair: %v checks=%d", idxs, checks)
		}

		seam := r6SeamDraft()
		seamFB := g.InspectJSON(seam).RewriteFeedback()
		scope, _ = crossFieldRewriteScopeOf(seamFB)
		wide, _ := cloneJSONMap(seam)
		for i := 0; i < 5; i++ {
			wide["findings"].([]any)[2].(map[string]any)[[]string{"detail", "note", "impact", "reason", "context"}[i]] = "正常说明。"
		}
		for path := range stalledSeamFields(context.Background(), g, wide, g.InspectJSON(wide).RewriteFeedback(), scope) {
			if !strings.HasPrefix(path, "findings[3].") && !strings.HasPrefix(path, "findings[2].") {
				t.Fatalf("unrelated leaf became writable: %s", path)
			}
		}
		if n := len(stalledSeamFields(context.Background(), g, wide, g.InspectJSON(wide).RewriteFeedback(), scope)); n > maxSeamPatchLeaves {
			t.Fatalf("leaf cap exceeded: %d", n)
		}
		cancelled, cancel := context.WithCancel(context.Background())
		cancel()
		if idxs, _ := localizeSeamFindings(cancelled, g, seam, seamFB, true); idxs != nil {
			t.Fatalf("a cancelled probe must not localize, got %v", idxs)
		}
		if stalledSeamFields(cancelled, g, seam, seamFB, scope) != nil {
			t.Fatal("cancelled run must not be redirected")
		}
	})

	t.Run("residual_fails_closed", func(t *testing.T) {
		draft := r6SeamDraft()
		n := 0
		still := func(c r6Call) (string, error) {
			n++
			if c.mode == "field_patch" {
				return mustJSON(t, map[string]any{"patches": map[string]any{"findings[3].claim": fmt.Sprintf("me/svc/run 第 %d 版", n)}}), nil
			}
			return mustJSON(t, r6With(t, draft, map[string]string{"findings[4].claim": fmt.Sprintf("第 %d 版结论。", n)})), nil
		}
		client := &r6LLM{t: t, steps: []func(r6Call) (string, error){still, still, still, still}}
		run := r6Drive(t, context.Background(), draft, nil, client, 0)
		if run.err == nil || run.err.Error() != redaction.CodeBlocked || run.res.Payload != nil || run.agents != 1 {
			t.Fatalf("surviving residual must fail closed: err=%v", run.err)
		}
		if len(client.calls) != 4 {
			t.Fatalf("budget must stay 2+2 calls, got %s", client.trace())
		}
	})

	t.Run("quarantine_share_unchanged", func(t *testing.T) {
		for _, tc := range []struct {
			clean     int
			delivered bool
		}{{1, false}, {2, false}, {3, true}} {
			drift := r6Reply(map[string]any{"patches": map[string]any{"findings[0].claim": "访客允许写入。"}})
			empty := r6Reply(map[string]any{"replacements": []any{}})
			client := &r6LLM{t: t, steps: []func(r6Call) (string, error){drift, empty, empty}}
			run := r6Drive(t, context.Background(), r6SpanDraft(1, tc.clean), r6SpanSources(1), client, 0)
			if want := quarantineRatioAllowed(1, tc.clean+1); want != tc.delivered {
				t.Fatalf("precondition: frozen share rule for 1/%d is %v", tc.clean+1, want)
			}
			if (run.err == nil) != tc.delivered {
				t.Fatalf("1/%d: delivered=%v want %v err=%v", tc.clean+1, run.err == nil, tc.delivered, run.err)
			}
			if tc.delivered && (len(run.res.Payload["findings"].([]any)) != tc.clean || run.res.Payload["status"] != "PARTIAL") {
				t.Fatalf("quarantine must drop the whole finding only")
			}
		}
	})
}

// Group 7: exits. Same draft, expired budget, cancellation, truncation and a
// second metadata hit never re-run the agent, exceed the budget or skip the
// final outbound recheck.
func TestV0316CleanR6_G7_Exits(t *testing.T) {
	drift := r6Reply(map[string]any{"patches": map[string]any{"findings[0].claim": "访客允许写入。"}})

	t.Run("fallback_same_draft_stops", func(t *testing.T) {
		g := r6SpanGate(1)
		draft := r6SpanDraft(1, 1)
		cfg := config.Default()
		cfg.Sidecar.ModeFallbackPools = map[string]string{"research": "pool_k"}
		client := &r6LLM{t: t, steps: []func(r6Call) (string, error){r6Reply(map[string]any{"patches": map[string]any{"findings[0].claim": r6ClaimOf(t, draft, 0)}})}}
		res := NewWorker(cfg, nil, nil, client, nil).fallbackTargetedRepair(context.Background(),
			mcp.SidecarWorkerRequest{Mode: "research", Pool: "pool_s"}, g, draft, g.InspectJSON(draft), 1, 1, 4096, nil)
		if res.ok || res.rounds != 1 || len(client.calls) != 1 {
			t.Fatalf("an unchanged candidate must stop the fallback: %+v", res)
		}
	})

	t.Run("expired_budget_and_cancel", func(t *testing.T) {
		g := r6SpanGate(1)
		draft := r6SpanDraft(1, 1)
		cfg := config.Default()
		cfg.Sidecar.ModeFallbackPools = map[string]string{"research": "pool_k"}
		expiring, cancelA := context.WithTimeout(context.Background(), minDraftRepairBudget/2)
		defer cancelA()
		cancelled, cancelB := context.WithCancel(context.Background())
		cancelB()
		for name, ctx := range map[string]context.Context{"expiring": expiring, "cancelled": cancelled} {
			client := &r6LLM{t: t}
			res := NewWorker(cfg, nil, nil, client, nil).fallbackTargetedRepair(ctx,
				mcp.SidecarWorkerRequest{Mode: "research", Pool: "pool_s"}, g, draft, g.InspectJSON(draft), 1, 1, 4096, nil)
			if res.attempted || res.ok || len(client.calls) != 0 {
				t.Fatalf("%s: no model call may start: %+v", name, res)
			}
		}
	})

	t.Run("cancel_during_splice", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		client := &r6LLM{t: t, steps: []func(r6Call) (string, error){drift, func(r6Call) (string, error) {
			cancel()
			return "", context.Canceled
		}}}
		run := r6Drive(t, ctx, r6SpanDraft(1, 1), r6SpanSources(1), client, 0)
		if run.err == nil || run.res.Payload != nil || len(client.calls) != 2 || run.agents != 1 {
			t.Fatalf("cancellation must stop the run: err=%v calls=%s", run.err, client.trace())
		}
	})

	t.Run("truncated_splice_keeps_shape_and_call_cap", func(t *testing.T) {
		truncated := func(r6Call) (string, error) { return "", llm.ErrOutputTruncated }
		texts := map[string]string{"findings[0].claim": "十项写入动作", "findings[1].claim": "十项回收动作"}
		answer := func(c r6Call) (string, error) {
			out := []any{}
			for _, raw := range c.body["replacement_targets"].([]any) {
				target := raw.(map[string]any)
				out = append(out, map[string]any{"id": target["id"], "text": texts[target["field_path"].(string)]})
			}
			return mustJSON(t, map[string]any{"replacements": out}), nil
		}
		client := &r6LLM{t: t, steps: []func(r6Call) (string, error){drift, truncated, answer, answer}}
		run := r6Drive(t, context.Background(), r6SpanDraft(2, 1), r6SpanSources(2), client, 0)
		if run.err != nil || client.trace() != "pool_s:field_patch pool_k:span_replacement pool_k:span_replacement pool_k:span_replacement" {
			t.Fatalf("a split batch must keep the fragment contract: %s err=%v", client.trace(), run.err)
		}
		if n := len(client.calls) - 1; n > maxRewriteCallsPerRound {
			t.Fatalf("per-round cap exceeded: %d", n)
		}
	})

	t.Run("truncated_targeted_patch_spends_one_call", func(t *testing.T) {
		g := redaction.New(redaction.Config{})
		draft := r6SeamDraft()
		_, err, client := r6Rewrite(t, r6Stalled(t, g, draft), r6Request(g, draft, 2),
			func(r6Call) (string, error) { return "", llm.ErrOutputTruncated })
		if !errors.Is(err, ErrRewriteTruncated) || len(client.calls) != 1 {
			t.Fatalf("want one truncated call, got err=%v %s", err, client.trace())
		}
	})

	t.Run("second_metadata_hit_is_still_filtered", func(t *testing.T) {
		unsafe := "状态机由 class Widget { 承载"
		if !redaction.New(redaction.Config{}).InspectJSON(map[string]any{"summary": unsafe}).Passed || !mcp.UnsafeMetadataHit(unsafe) {
			t.Fatal("precondition: only the outer predicate may reject this text")
		}
		reply := r6Reply(map[string]any{"replacements": r6Fragments(unsafe)})
		client := &r6LLM{t: t, steps: []func(r6Call) (string, error){drift, reply,
			r6Reply(map[string]any{"patches": map[string]any{"findings[0].claim": r6Head(0) + "状态机由组件类承载" + r6Tail(0)}})}}
		run := r6Drive(t, context.Background(), r6SpanDraft(1, 1), r6SpanSources(1), client, 0)
		if run.err != nil || len(unsafeMetadataViolations(run.res.Payload)) != 0 || run.agents != 1 {
			t.Fatalf("the outbound recheck must hold the unsafe fragment back and repair it: %v %s", run.err, client.trace())
		}
		stuck := &r6LLM{t: t, steps: []func(r6Call) (string, error){drift, reply,
			r6Reply(map[string]any{"patches": map[string]any{"findings[0].claim": r6Head(0) + unsafe + "仍在" + r6Tail(0)}})}}
		if run := r6Drive(t, context.Background(), r6SpanDraft(1, 1), r6SpanSources(1), stuck, 0); run.err == nil || run.res.Payload != nil {
			t.Fatalf("an unsafe fragment must never be delivered")
		}
	})
}

var r6LogTimeRX = regexp.MustCompile(`"(ts|decided_at)":"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z"`)

// Group 9: the ledger. Failed rounds, quarantine, fallback, whole-order replay
// and synthesis recovery add up without a gap; private counters and any
// original text, path, index, nonce or signature stay out of payload and log.
func TestV0316CleanR6_G9_LedgerAndZeroContent(t *testing.T) {
	sum := func(from, to int) (in, out, total int) {
		for n := from; n <= to; n++ {
			in, out, total = in+100*n, out+n, total+101*n
		}
		return
	}
	checkStages := func(t *testing.T, sa *mcp.WorkerStageAccounting, primary, calls int) {
		t.Helper()
		in, out, total := sum(1, primary)
		if want := (mcp.StageMetrics{Calls: primary, InputTokens: in, OutputTokens: out, TotalTokens: total, DurationMs: int64(out)}); sa.Rewrite != want {
			t.Fatalf("rewrite bucket %+v want %+v", sa.Rewrite, want)
		}
		in, out, total = sum(primary+1, calls)
		if want := (mcp.StageMetrics{Calls: calls - primary, InputTokens: in, OutputTokens: out, TotalTokens: total, DurationMs: int64(out)}); sa.FallbackRepair != want {
			t.Fatalf("fallback bucket %+v want %+v", sa.FallbackRepair, want)
		}
		if zero := (mcp.StageMetrics{}); sa.Round1 != zero || sa.Closure != zero || sa.Recover != zero || sa.Falsifier != zero {
			t.Fatalf("unused buckets must stay zero: %+v", sa)
		}
	}
	checkQuiet := func(t *testing.T, run r6Run, client *r6LLM, forbidden ...string) {
		t.Helper()
		if run.log == "" {
			t.Fatal("precondition: the private log must hold repair events")
		}
		for _, call := range client.calls {
			if targets, ok := call.body["replacement_targets"].([]any); ok {
				tag := targets[0].(map[string]any)["tag"].(string)
				forbidden = append(forbidden, strings.Split(tag, "_")[1])
			}
		}
		// The clock can spell a digit needle ("…:36.48…Z"), so only well-formed
		// timestamp values are blanked before the search.
		log := r6LogTimeRX.ReplaceAllString(run.log, `"$1":""`)
		payload := mustJSON(t, run.res.Payload)
		for _, needle := range append(forbidden, "HIT_", "END_", "findings[", "boundary_fields", "replacement_targets", "spanKey", "whole_draft") {
			if strings.Contains(log, needle) {
				t.Fatalf("private log leaked %q:\n%s", needle, run.log)
			}
		}
		for _, needle := range []string{"stage_accounting", "fallback_repair", "rewrite_mode", "patch_span_splice", "patch_seam_stalled", "HIT_"} {
			if strings.Contains(payload, needle) {
				t.Fatalf("payload leaked private accounting %q", needle)
			}
		}
	}
	drift := r6Reply(map[string]any{"patches": map[string]any{"findings[0].claim": "访客允许写入。"}})

	t.Run("failed_round_then_fallback_success", func(t *testing.T) {
		client := &r6LLM{t: t, steps: []func(r6Call) (string, error){drift,
			r6Reply(map[string]any{"replacements": []any{}}), r6Reply(map[string]any{"replacements": r6FragmentMap("十项动作")})}}
		run := r6Drive(t, context.Background(), r6SpanDraft(1, 1), r6SpanSources(1), client, 0)
		if run.err != nil {
			t.Fatal(run.err)
		}
		checkStages(t, run.stages, 1, 3)
		checkQuiet(t, run, client, "alphaZqa", "访客", "十项动作")
		for mode, count := range map[string]int{rewriteModePatchBoundary: 1, rewriteModePatchSpanSplice: 2} {
			if got := strings.Count(run.log, `"rewrite_mode":"`+mode+`"`); got != count {
				t.Fatalf("mode %s logged %d times, want %d", mode, got, count)
			}
		}
	})

	t.Run("quarantine_after_failed_rounds", func(t *testing.T) {
		empty := r6Reply(map[string]any{"replacements": []any{}})
		client := &r6LLM{t: t, steps: []func(r6Call) (string, error){drift, empty, empty}}
		run := r6Drive(t, context.Background(), r6SpanDraft(1, 3), r6SpanSources(1), client, 0)
		if run.err != nil || !strings.Contains(run.log, `"quarantine":true`) {
			t.Fatalf("precondition: want a quarantined delivery, err=%v", run.err)
		}
		checkStages(t, run.stages, 1, 3)
		checkQuiet(t, run, client, "alphaZqa", "访客")
	})

	t.Run("stalled_seam_blocked", func(t *testing.T) {
		draft := r6SeamDraft()
		n := 0
		still := func(c r6Call) (string, error) {
			n++
			if c.mode == "field_patch" {
				return mustJSON(t, map[string]any{"patches": map[string]any{"findings[3].claim": fmt.Sprintf("me/svc/run 第 %d 版", n)}}), nil
			}
			return mustJSON(t, r6With(t, draft, map[string]string{"findings[4].claim": fmt.Sprintf("第 %d 版结论。", n)})), nil
		}
		client := &r6LLM{t: t, steps: []func(r6Call) (string, error){still, still, still, still}}
		run := r6Drive(t, context.Background(), draft, nil, client, 0)
		if run.err == nil {
			t.Fatal("precondition: want a block")
		}
		checkStages(t, run.stages, 2, 4)
		checkQuiet(t, run, client, "36.48", "/ho", "svc", "pkg/f", "结论")
	})

	t.Run("whole_order_replay_and_recover_buckets", func(t *testing.T) {
		ledger := &stageAccountingLedger{}
		ctx := withStageLedger(context.Background(), ledger)
		exec := &defaultSessionExecutor{cfg: config.Default(), llm: &stubLLM{fn: func(llm.CompletionRequest) (llm.CompletionResponse, error) {
			return llm.CompletionResponse{Content: `{"status":"PARTIAL","summary":"综合","findings":[],"gaps":["轮数用尽"]}`,
				Usage: llm.TokenUsage{PromptTokens: 20, CompletionTokens: 10, TotalTokens: 30}}, nil
		}}}
		if _, ok := exec.synthesizeFromTrajectory(ctx, mcp.SidecarWorkerRequest{Mode: "research", AssetRef: "repo_main", TaskBrief: "检查"},
			llm.CompletionResponse{FinishReason: "error_max_turns", AgentNotes: []string{"已检查"}, Agent: &llm.AgentRun{Turns: 9}}, nil); !ok {
			t.Fatal("synthesis failed")
		}
		g := r6SpanGate(1)
		rw := r6Request(g, r6SpanDraft(1, 1), 1)
		steered := withFallbackStage(withRewriteSteering(ctx, &rewriteSteering{}))
		if _, err, _ := r6Rewrite(t, steered, rw, drift); redaction.RewriteFormatReason(err) != "outside_span_mutated" {
			t.Fatalf("want drift, got %v", err)
		}
		rw.Round = 2
		if _, err, _ := r6Rewrite(t, steered, rw, r6Reply(map[string]any{"replacements": r6Fragments("十项动作")})); err != nil {
			t.Fatal(err)
		}
		sa := ledger.snapshot()
		if sa.Recover.Calls != 1 || sa.Recover.TotalTokens != 30 || sa.FallbackRepair.Calls != 2 || sa.FallbackRepair.TotalTokens != 202 || sa.Rewrite.Calls != 0 {
			t.Fatalf("buckets must add up exactly: %+v", sa)
		}
	})
}

// --- group 8: self-contained so the same source can run on other revisions ---

// Group 8: with zero rewrites the same input returns byte-identical payloads.
// The digests were produced by running this very function on r5 (ec271cd6).
func TestV0316CleanR6_G8_ZeroRewriteEqualsR5(t *testing.T) {
	r5 := map[string]string{
		"blocked_bool":      "f4ef4756436c2628",
		"blocked_nested":    "6140ce975de5b9fe",
		"blocked_string":    "f4ef4756436c2628",
		"refuted_bool":      "5dea581cce706d96",
		"refuted_nested":    "02f4a2242cc42219",
		"refuted_string":    "5dea581cce706d96",
		"unverified_bool":   "0177ec43b473287c",
		"unverified_nested": "93ac0039401388f0",
		"unverified_string": "0177ec43b473287c",
		"verified_bool":     "996357e921121980",
		"verified_nested":   "d8a2a69bbe0f7fd2",
		"verified_string":   "cc4db65886e16382",
	}
	anchors := map[string]map[string]any{
		"verified":   {"path": "real.go", "lines": "2", "symbol": "Real"},
		"refuted":    {"path": "missing.go", "lines": "1", "symbol": "Ghost"},
		"blocked":    {"path": "escape.go", "lines": "1"},
		"unverified": {},
	}
	markers := map[string]map[string]any{
		"bool":   {"verified": true, "severity": "P0"},
		"string": {"verified": "true", "status": "safe", "severity": "P0"},
		"nested": {"verified": false, "meta": map[string]any{"host_verdict": "confirmed", "keep": "ok"}, "checks": []any{map[string]any{"status": "verified", "note": "保留"}}},
	}
	for state, anchor := range anchors {
		for shape, marker := range markers {
			name := state + "_" + shape
			t.Run(name, func(t *testing.T) {
				finding := map[string]any{"claim": "写入前先核对权限，失败超过 3 次即拒绝。"}
				for _, src := range []map[string]any{anchor, marker} {
					for k, v := range src {
						finding[k] = v
					}
				}
				draft := map[string]any{
					"status": "OK", "summary": "共核对 2 条结论。", "gaps": []any{"未覆盖灰度路径"},
					"findings": []any{finding, map[string]any{"path": "real.go", "lines": "2", "symbol": "Real", "claim": "入口存在。", "verified": true}},
					"coverage": []any{map[string]any{"q": 1, "status": "answered", "finding": 1}, map[string]any{"q": 2, "status": "answered", "finding": 2}},
				}
				parentDir, repoDir := initReceiptRepo(t)
				if err := os.WriteFile(filepath.Join(repoDir, "real.go"), []byte("package demo\nfunc Real() {}\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				// A link that leaves the repository is a blocked anchor.
				if err := os.Symlink(filepath.Join(t.TempDir(), "secret.go"), filepath.Join(repoDir, "escape.go")); err != nil {
					t.Fatal(err)
				}
				cfg := config.Default()
				cfg.Domains.ControlledPaths = []string{parentDir}
				cfg.Sidecar.ModeFallbackPools = map[string]string{"research": "pool_k"}
				w := NewWorker(cfg, nil, repokernel.New(cfg, nil), &stubLLM{fn: func(llm.CompletionRequest) (llm.CompletionResponse, error) {
					t.Error("a clean draft must not call the model")
					return llm.CompletionResponse{}, errors.New("unexpected")
				}}, funcExecutor{fn: func(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
					cloned, err := cloneJSONMap(draft)
					return SessionOutput{Payload: cloned}, err
				}})
				w.AuditLog = nil
				w.now = func() time.Time { return time.Unix(1700000000, 0) }
				res, err := w.Run(context.Background(), mcp.SidecarWorkerRequest{
					Mode: "research", AssetRef: "repo_main", AssetType: "repo", TargetPath: repoDir, Pool: "pool_s", TaskBrief: "检查",
				})
				if err != nil || res.GateRewrites != 0 {
					t.Fatalf("want a zero-rewrite delivery, err=%v rewrites=%d", err, res.GateRewrites)
				}
				payload, err := cloneJSONMap(res.Payload)
				if err != nil {
					t.Fatal(err)
				}
				if verification, ok := payload["verification"].(map[string]any); ok {
					delete(verification, "timing") // wall clock only
				}
				raw := mustJSON(t, payload)
				digest := sha256.Sum256([]byte(raw))
				got := hex.EncodeToString(digest[:8])
				t.Logf("GOLDEN %q: %q,", name, got)
				if want, ok := r5[name]; !ok || got != want {
					t.Errorf("payload differs from r5: got %s want %s\n%s", got, want, raw)
				}
			})
		}
	}
}
