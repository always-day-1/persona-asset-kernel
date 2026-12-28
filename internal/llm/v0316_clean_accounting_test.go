package llm

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

// TestV0316Clean_CompleteAccumulatesFormatRetryWithoutTraceDoubleCount verifies
// that format-repair retries accumulate TokenUsage across all attempts without
// double-counting the final attempt, derive missing TotalTokens cleanly, and
// emit single-attempt usage (not cumulative totalUsage) in each LLM trace line.
func TestV0316Clean_CompleteAccumulatesFormatRetryWithoutTraceDoubleCount(t *testing.T) {
	t.Run("two_attempts_sum_20_and_trace_has_per_attempt_10", func(t *testing.T) {
		tracePath := filepath.Join(t.TempDir(), "trace.jsonl")
		t.Setenv(TraceFileEnv, tracePath)

		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := attempts.Add(1)
			content := "not-json"
			if n >= 2 {
				content = `{"ok":true}`
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "r-two",
				"choices": []map[string]any{{
					"finish_reason": "stop",
					"message":       map[string]any{"content": content},
				}},
				"usage": map[string]any{
					"prompt_tokens":     7,
					"completion_tokens": 3,
					"total_tokens":      10,
				},
			})
		}))
		defer srv.Close()

		router := NewRouter(config.InnerLLMConfig{
			DefaultPool: "p",
			Pools: map[string]config.LLMPoolConfig{
				"p": {Kind: "openai_compatible", Endpoint: srv.URL, Model: "m", MaxTokens: 256},
			},
		})
		resp, err := router.Complete(context.Background(), CompletionRequest{
			Pool:       "p",
			UserPrompt: "u",
			TraceTag:   "test-format-retry",
			FormatFeedback: func(content string) string {
				var obj map[string]any
				if json.Unmarshal([]byte(content), &obj) != nil {
					return "invalid json"
				}
				return ""
			},
		})
		if err != nil {
			t.Fatalf("Complete failed: %v", err)
		}
		if resp.Attempts != 2 || resp.FailedAttempts != 1 {
			t.Fatalf("expected attempts=2 failed=1, got %d/%d", resp.Attempts, resp.FailedAttempts)
		}
		if resp.Usage.PromptTokens != 14 || resp.Usage.CompletionTokens != 6 || resp.Usage.TotalTokens != 20 {
			t.Fatalf("expected accumulated usage 14+6=20, got %+v", resp.Usage)
		}

		// Verify trace records each attempt individually (10 + 10), never 10 + 20.
		f, err := os.Open(tracePath)
		if err != nil {
			t.Fatalf("open trace file: %v", err)
		}
		defer f.Close()
		var totals []int
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var line struct {
				TotalTokens int `json:"total_tokens"`
			}
			if err := json.Unmarshal(sc.Bytes(), &line); err != nil {
				t.Fatalf("decode trace line: %v", err)
			}
			totals = append(totals, line.TotalTokens)
		}
		if len(totals) != 2 || totals[0] != 10 || totals[1] != 10 {
			t.Fatalf("trace lines must record single-attempt usage [10, 10] without double counting, got %v", totals)
		}
	})

	t.Run("three_attempts_missing_total_tokens_derived", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := attempts.Add(1)
			content := "bad"
			promptTok, compTok := 2, 1
			if n == 2 {
				promptTok, compTok = 3, 4
			} else if n >= 3 {
				content = `{"ok":true}`
				promptTok, compTok = 3, 8
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "r-three",
				"choices": []map[string]any{{
					"finish_reason": "stop",
					"message":       map[string]any{"content": content},
				}},
				"usage": map[string]any{
					"prompt_tokens":     promptTok,
					"completion_tokens": compTok,
				},
			})
		}))
		defer srv.Close()

		router := NewRouter(config.InnerLLMConfig{
			DefaultPool: "p",
			Pools: map[string]config.LLMPoolConfig{
				"p": {Kind: "openai_compatible", Endpoint: srv.URL, Model: "m", MaxTokens: 256},
			},
		})
		resp, err := router.Complete(context.Background(), CompletionRequest{
			Pool:       "p",
			UserPrompt: "u",
			FormatFeedback: func(content string) string {
				var obj map[string]any
				if json.Unmarshal([]byte(content), &obj) != nil {
					return "invalid json"
				}
				return ""
			},
		})
		if err != nil {
			t.Fatalf("Complete failed: %v", err)
		}
		if resp.Attempts != 3 || resp.Usage.PromptTokens != 8 || resp.Usage.CompletionTokens != 13 || resp.Usage.TotalTokens != 21 {
			t.Fatalf("expected 3 attempts 8+13=21, got attempts=%d usage=%+v", resp.Attempts, resp.Usage)
		}
	})
}

// TestV0316Clean_ThinkingExhaustedAndEmptyChoicesPreserveUsage verifies that
// THINKING_BUDGET_EXHAUSTED and zero-choices/empty-content error paths keep
// known upstream token usage across OpenAI JSON/SSE and Anthropic JSON/SSE.
func TestV0316Clean_ThinkingExhaustedAndEmptyChoicesPreserveUsage(t *testing.T) {
	t.Run("openai_json_thinking_exhausted", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "th-1",
				"choices": []map[string]any{{
					"finish_reason": "length",
					"message":       map[string]any{"content": "", "reasoning_content": "thinking"},
				}},
				"usage": map[string]any{"prompt_tokens": 5, "completion_tokens": 9, "total_tokens": 14},
			})
		}))
		defer srv.Close()

		router := NewRouter(config.InnerLLMConfig{
			DefaultPool: "p",
			Pools:       map[string]config.LLMPoolConfig{"p": {Kind: "openai_compatible", Endpoint: srv.URL, Model: "m"}},
		})
		resp, err := router.Complete(context.Background(), CompletionRequest{Pool: "p", UserPrompt: "u"})
		if err == nil || !strings.Contains(err.Error(), CodeThinkingExhausted) {
			t.Fatalf("expected THINKING_BUDGET_EXHAUSTED, got err=%v", err)
		}
		if resp.Usage.PromptTokens != 5 || resp.Usage.CompletionTokens != 9 || resp.Usage.TotalTokens != 14 {
			t.Fatalf("expected preserved usage 5+9=14, got %+v", resp.Usage)
		}
	})

	t.Run("openai_json_zero_choices_preserves_usage", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "zero-1",
				"choices": []map[string]any{},
				"usage":   map[string]any{"prompt_tokens": 7, "completion_tokens": 3, "total_tokens": 10},
			})
		}))
		defer srv.Close()

		router := NewRouter(config.InnerLLMConfig{
			DefaultPool: "p",
			Pools:       map[string]config.LLMPoolConfig{"p": {Kind: "openai_compatible", Endpoint: srv.URL, Model: "m"}},
		})
		resp, err := router.Complete(context.Background(), CompletionRequest{Pool: "p", UserPrompt: "u"})
		if err == nil {
			t.Fatal("expected error for zero choices")
		}
		if resp.Usage.PromptTokens != 7 || resp.Usage.CompletionTokens != 3 || resp.Usage.TotalTokens != 10 {
			t.Fatalf("expected preserved usage 7+3=10 on zero choices, got %+v", resp.Usage)
		}
	})

	t.Run("openai_sse_thinking_exhausted", func(t *testing.T) {
		sse := strings.Join([]string{
			`data: {"id":"sse-1","choices":[{"delta":{"reasoning_content":"step 1"}}]}`,
			`data: {"id":"sse-1","choices":[{"finish_reason":"length","delta":{}}],"usage":{"prompt_tokens":4,"completion_tokens":6,"total_tokens":10}}`,
			`data: [DONE]`,
		}, "\n") + "\n"
		resp, err := parseOpenAISSE(strings.NewReader(sse), "p", "m", &CallAudit{})
		if err == nil || !strings.Contains(err.Error(), CodeThinkingExhausted) {
			t.Fatalf("expected THINKING_BUDGET_EXHAUSTED, got err=%v", err)
		}
		if resp.Usage.TotalTokens != 10 || resp.Usage.PromptTokens != 4 || resp.Usage.CompletionTokens != 6 {
			t.Fatalf("expected SSE thinking usage 4+6=10, got %+v", resp.Usage)
		}
	})

	t.Run("anthropic_json_and_sse_thinking_exhausted", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":          "ant-1",
				"stop_reason": "max_tokens",
				"content":     []map[string]any{{"type": "thinking", "text": ""}},
				"usage":       map[string]any{"input_tokens": 11, "output_tokens": 13, "cache_read_input_tokens": 2},
			})
		}))
		defer srv.Close()

		router := NewRouter(config.InnerLLMConfig{
			DefaultPool: "p",
			Pools:       map[string]config.LLMPoolConfig{"p": {Kind: "anthropic_messages", Endpoint: srv.URL, Model: "m"}},
		})
		resp, err := router.Complete(context.Background(), CompletionRequest{Pool: "p", UserPrompt: "u"})
		if err == nil || !strings.Contains(err.Error(), CodeThinkingExhausted) {
			t.Fatalf("expected THINKING_BUDGET_EXHAUSTED, got err=%v", err)
		}
		if resp.Usage.PromptTokens != 11 || resp.Usage.CompletionTokens != 13 || resp.Usage.CacheReadTokens != 2 || resp.Usage.TotalTokens != 26 {
			t.Fatalf("expected anthropic thinking usage 11+13+2=26, got %+v", resp.Usage)
		}

		sse := strings.Join([]string{
			`data: {"type":"message_start","message":{"id":"ant-sse","usage":{"input_tokens":6,"output_tokens":0}}}`,
			`data: {"type":"content_block_delta","delta":{"type":"thinking_delta"}}`,
			`data: {"type":"message_delta","delta":{"stop_reason":"max_tokens"},"usage":{"output_tokens":8}}`,
		}, "\n") + "\n"
		sseResp, sseErr := parseAnthropicSSE(strings.NewReader(sse), "p", "m", &CallAudit{})
		if sseErr == nil || !strings.Contains(sseErr.Error(), CodeThinkingExhausted) {
			t.Fatalf("expected THINKING_BUDGET_EXHAUSTED from anthropic SSE, got err=%v", sseErr)
		}
		if sseResp.Usage.PromptTokens != 6 || sseResp.Usage.CompletionTokens != 8 || sseResp.Usage.TotalTokens != 14 {
			t.Fatalf("expected anthropic SSE thinking usage 6+8=14, got %+v", sseResp.Usage)
		}
	})
}

// TestV0316Clean_SourceLevelAntiNegativeAndMaxIntSaturation verifies that
// negative counts and MaxInt overflow are rejected/saturated at the first
// accumulation and total derivation point inside internal/llm.
func TestV0316Clean_SourceLevelAntiNegativeAndMaxIntSaturation(t *testing.T) {
	t.Run("negative_first_attempt_cannot_subtract_from_second_attempt", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := attempts.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if n == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":      "neg-1",
					"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"content": "bad"}}},
					"usage":   map[string]any{"prompt_tokens": -2, "completion_tokens": -5, "total_tokens": -7},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "neg-2",
				"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"content": `{"ok":true}`}}},
				"usage":   map[string]any{"prompt_tokens": 7, "completion_tokens": 3, "total_tokens": 10},
			})
		}))
		defer srv.Close()

		router := NewRouter(config.InnerLLMConfig{
			DefaultPool: "p",
			Pools:       map[string]config.LLMPoolConfig{"p": {Kind: "openai_compatible", Endpoint: srv.URL, Model: "m"}},
		})
		resp, err := router.Complete(context.Background(), CompletionRequest{
			Pool:       "p",
			UserPrompt: "u",
			FormatFeedback: func(content string) string {
				var obj map[string]any
				if json.Unmarshal([]byte(content), &obj) != nil {
					return "invalid json"
				}
				return ""
			},
		})
		if err != nil {
			t.Fatalf("Complete failed: %v", err)
		}
		if resp.Usage.PromptTokens != 7 || resp.Usage.CompletionTokens != 3 || resp.Usage.TotalTokens != 10 {
			t.Fatalf("negative attempt must not reduce total: want 7+3=10, got %+v", resp.Usage)
		}
	})

	t.Run("maxint_retry_saturates_without_wrapping", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := attempts.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if n == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":      "ovf-1",
					"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"content": "bad"}}},
					"usage":   map[string]any{"prompt_tokens": math.MaxInt, "completion_tokens": 0, "total_tokens": math.MaxInt},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "ovf-2",
				"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"content": `{"ok":true}`}}},
				"usage":   map[string]any{"prompt_tokens": 2, "completion_tokens": 3, "total_tokens": 5},
			})
		}))
		defer srv.Close()

		router := NewRouter(config.InnerLLMConfig{
			DefaultPool: "p",
			Pools:       map[string]config.LLMPoolConfig{"p": {Kind: "openai_compatible", Endpoint: srv.URL, Model: "m"}},
		})
		resp, err := router.Complete(context.Background(), CompletionRequest{
			Pool:       "p",
			UserPrompt: "u",
			FormatFeedback: func(content string) string {
				var obj map[string]any
				if json.Unmarshal([]byte(content), &obj) != nil {
					return "invalid json"
				}
				return ""
			},
		})
		if err != nil {
			t.Fatalf("Complete failed: %v", err)
		}
		if resp.Usage.PromptTokens != math.MaxInt || resp.Usage.CompletionTokens != 3 || resp.Usage.TotalTokens != math.MaxInt {
			t.Fatalf("MaxInt retry must saturate cleanly without wrap/zeroing, got %+v", resp.Usage)
		}
	})

	t.Run("anthropic_usage_and_add_token_usage_saturate_and_clamp", func(t *testing.T) {
		au := anthropicUsage{
			InputTokens:   -5,
			OutputTokens:  math.MaxInt - 1,
			CacheRead:     10,
			CacheCreation: -3,
		}.tokens()
		if au.PromptTokens != 0 || au.OutputTokens() != math.MaxInt-1 || au.CacheReadTokens != 10 || au.CacheCreationTokens != 0 || au.TotalTokens != math.MaxInt {
			t.Fatalf("anthropicUsage.tokens() failed clamp/saturation: %+v", au)
		}
		var dst TokenUsage
		addTokenUsage(&dst, TokenUsage{PromptTokens: -10, CompletionTokens: math.MaxInt - 2, TotalTokens: 0})
		addTokenUsage(&dst, TokenUsage{PromptTokens: 5, CompletionTokens: 10, TotalTokens: 0})
		if dst.PromptTokens != 5 || dst.CompletionTokens != math.MaxInt || dst.TotalTokens != math.MaxInt {
			t.Fatalf("addTokenUsage failed clamp/saturation: %+v", dst)
		}
	})
}

// TestV0316CleanR2_MultiMessageOverflowSaturationAndPerAttemptTraceNormalization
// reproduces Astra cold review's two accounting findings:
// (1) multi-message assistant stream accumulation saturates at math.MaxInt
//
//	instead of wrapping negative on MaxInt+1, and
//
// (2) Router.Complete normalizes each attempt's resp.Usage before both
//
//	totalUsage accumulation and recordLLMTrace so trace lines never retain
//	negative counts (-7/11/-6) or zero omitted totals (9/4 -> 13).
func TestV0316CleanR2_MultiMessageOverflowSaturationAndPerAttemptTraceNormalization(t *testing.T) {
	t.Run("parse_agent_stream_multi_message_maxint_plus_one_saturates", func(t *testing.T) {
		raw := strings.Join([]string{
			`{"type":"assistant","message":{"usage":{"input_tokens":9223372036854775807}}}`,
			`{"type":"assistant","message":{"usage":{"input_tokens":1}}}`,
			`{"type":"result","result":"ok"}`,
		}, "\n") + "\n"
		stream := parseAgentStream([]byte(raw))
		if !stream.Completed {
			t.Fatalf("expected Completed=true, got %+v", stream)
		}
		if stream.Usage.PromptTokens != math.MaxInt || stream.Usage.TotalTokens != math.MaxInt {
			t.Fatalf("expected saturated MaxInt (%d), got %+v", math.MaxInt, stream.Usage)
		}
		norm := normalizeTokenUsage(stream.Usage)
		if norm.PromptTokens != math.MaxInt || norm.TotalTokens != math.MaxInt {
			t.Fatalf("normalized stream usage must stay MaxInt, got %+v", norm)
		}
	})

	t.Run("router_complete_and_trace_normalize_negative_and_omitted_totals", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			usage      map[string]any
			wantPrompt int
			wantComp   int
			wantTotal  int
		}{
			{
				name:       "negative_counts_minus7_11_minus6",
				usage:      map[string]any{"prompt_tokens": -7, "completion_tokens": 11, "total_tokens": -6},
				wantPrompt: 0, wantComp: 11, wantTotal: 11,
			},
			{
				name:       "omitted_total_9_4_derives_13",
				usage:      map[string]any{"prompt_tokens": 9, "completion_tokens": 4},
				wantPrompt: 9, wantComp: 4, wantTotal: 13,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tracePath := filepath.Join(t.TempDir(), "trace.jsonl")
				t.Setenv(TraceFileEnv, tracePath)

				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"id": "norm-1",
						"choices": []map[string]any{{
							"finish_reason": "stop",
							"message":       map[string]any{"content": `{"ok":true}`},
						}},
						"usage": tc.usage,
					})
				}))
				defer srv.Close()

				router := NewRouter(config.InnerLLMConfig{
					DefaultPool: "p",
					Pools: map[string]config.LLMPoolConfig{
						"p": {Kind: "openai_compatible", Endpoint: srv.URL, Model: "m", MaxTokens: 256},
					},
				})
				resp, err := router.Complete(context.Background(), CompletionRequest{
					Pool: "p", UserPrompt: "u", TraceTag: "test-norm",
				})
				if err != nil {
					t.Fatalf("Complete failed: %v", err)
				}
				if resp.Usage.PromptTokens != tc.wantPrompt || resp.Usage.CompletionTokens != tc.wantComp || resp.Usage.TotalTokens != tc.wantTotal {
					t.Fatalf("Complete usage=%+v want %d/%d/%d", resp.Usage, tc.wantPrompt, tc.wantComp, tc.wantTotal)
				}

				data, err := os.ReadFile(tracePath)
				if err != nil {
					t.Fatalf("read trace: %v", err)
				}
				lines := strings.Split(strings.TrimSpace(string(data)), "\n")
				if len(lines) != 1 {
					t.Fatalf("expected 1 trace line, got %d: %s", len(lines), string(data))
				}
				var tr struct {
					InputTokens      int `json:"input_tokens"`
					OutputTokens     int `json:"output_tokens"`
					PromptTokens     int `json:"prompt_tokens"`
					CompletionTokens int `json:"completion_tokens"`
					TotalTokens      int `json:"total_tokens"`
				}
				if err := json.Unmarshal([]byte(lines[0]), &tr); err != nil {
					t.Fatalf("unmarshal trace: %v", err)
				}
				if tr.InputTokens != tc.wantPrompt || tr.OutputTokens != tc.wantComp ||
					tr.PromptTokens != tc.wantPrompt || tr.CompletionTokens != tc.wantComp || tr.TotalTokens != tc.wantTotal {
					t.Fatalf("trace usage mismatch: got %+v want %d/%d/%d (raw=%s)", tr, tc.wantPrompt, tc.wantComp, tc.wantTotal, lines[0])
				}
			})
		}
	})
}

func (u TokenUsage) OutputTokens() int { return u.CompletionTokens }

var _ = errors.New
