package sidecar

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// TestV0316CleanR5_PatchFormatsBothRoundsAllSevenAnchorsAndControls verifies
// that Round 1 and Round 2 handle wrapped patches objects, bare path maps, and
// patch lists identically: all 7 locked-anchor mutations reject the whole batch
// immediately with ErrRewriteFormat + anchor_mutated in 1 call, while both
// positive controls (claims only, and claims + verbatim echoed anchors) update
// only the two claims, preserve every other field verbatim, and pass the frozen
// gate.
func TestV0316CleanR5_PatchFormatsBothRoundsAllSevenAnchorsAndControls(t *testing.T) {
	const (
		cleanClaim1 = "核对配额控制条件。"
		cleanClaim2 = "批次完成时记录审计结论。"
	)

	mutatedAnchors := []struct {
		name  string
		key   string
		value any
	}{
		{name: "symbol_mutated", key: "findings[1].symbol", value: "newName"},
		{name: "pointer_symbol_cleared", key: "/findings/1/symbol", value: ""},
		{name: "dotted_block_id_fabricated", key: "findings.1.block_id", value: "newBlock"},
		{name: "lines_numeric_mutated", key: "findings[1].lines", value: 3},
		{name: "dollar_path_mutated", key: "$.findings[1].path", value: "internal/ledger/other.go"},
		{name: "pointer_section_id_fabricated", key: "/findings/1/section_id", value: "sec_new"},
		{name: "dotted_source_ref_fabricated", key: "findings.1.source_ref", value: "ref_new"},
	}

	buildPayload := func(shape string, extra []struct {
		key string
		val any
	}) map[string]any {
		switch shape {
		case "wrapped_patches":
			m := map[string]any{
				"findings[1].claim": cleanClaim1,
				"findings[2].claim": cleanClaim2,
			}
			for _, e := range extra {
				m[e.key] = e.val
			}
			return map[string]any{"patches": m}
		case "bare_map":
			m := map[string]any{
				"findings[1].claim": cleanClaim1,
				"findings[2].claim": cleanClaim2,
			}
			for _, e := range extra {
				m[e.key] = e.val
			}
			return m
		case "patch_list":
			list := []any{
				map[string]any{"path": "findings[1].claim", "value": cleanClaim1},
				map[string]any{"path": "findings[2].claim", "value": cleanClaim2},
			}
			for _, e := range extra {
				list = append(list, map[string]any{"path": e.key, "value": e.val})
			}
			return map[string]any{"patches": list}
		default:
			panic("unknown shape: " + shape)
		}
	}

	assertOnlyTwoClaimsChanged := func(t *testing.T, orig, got map[string]any) {
		t.Helper()
		expected, err := cloneJSONMap(orig)
		if err != nil {
			t.Fatal(err)
		}
		fs := expected["findings"].([]any)
		fs[1].(map[string]any)["claim"] = cleanClaim1
		fs[2].(map[string]any)["claim"] = cleanClaim2
		gotNorm, err := cloneJSONMap(got)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(gotNorm, expected) {
			t.Fatalf("unexpected diff beyond findings[1..2].claim:\n got=%+v\nwant=%+v", gotNorm, expected)
		}
	}

	for _, round := range []int{1, 2} {
		for _, shape := range []string{"wrapped_patches", "bare_map", "patch_list"} {
			for _, tc := range mutatedAnchors {
				name := fmt.Sprintf("round%d/%s/mutated/%s", round, shape, tc.name)
				t.Run(name, func(t *testing.T) {
					_, _, gate, draft := crossFieldFixture(t)
					fb := gate.InspectJSON(draft).RewriteFeedback()
					body := buildPayload(shape, []struct {
						key string
						val any
					}{{key: tc.key, val: tc.value}})

					var calls atomic.Int32
					client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
						calls.Add(1)
						return llm.CompletionResponse{Content: mustJSON(t, body)}, nil
					}}
					w := NewWorker(config.Default(), nil, nil, client, nil)
					out, err := w.rewriteBlockedPayload(context.Background(), "primary", redaction.RewriteRequest{
						Round: round, MaxTokens: 4096, Draft: draft, Feedback: fb, Gate: gate,
					})
					if out != nil {
						t.Fatalf("want nil output on anchor mutation, got %+v", out)
					}
					if !errors.Is(err, ErrRewriteFormat) || redaction.RewriteFormatReason(err) != "anchor_mutated" {
						t.Fatalf("want ErrRewriteFormat(anchor_mutated), got err=%v", err)
					}
					if calls.Load() != 1 {
						t.Fatalf("want immediate rejection in 1 call, got %d calls", calls.Load())
					}
				})
			}

			controls := []struct {
				name  string
				extra []struct {
					key string
					val any
				}
			}{
				{name: "claims_only"},
				{
					name: "claims_with_verbatim_anchors",
					extra: []struct {
						key string
						val any
					}{
						{key: "findings[1].symbol", val: "kiloEpoch"},
						{key: "$.findings[1].path", val: "internal/ledger/reconcile.go"},
						{key: "findings[1].lines", val: "3-6"},
					},
				},
			}
			for _, ctrl := range controls {
				name := fmt.Sprintf("round%d/%s/control/%s", round, shape, ctrl.name)
				t.Run(name, func(t *testing.T) {
					_, _, gate, draft := crossFieldFixture(t)
					fb := gate.InspectJSON(draft).RewriteFeedback()
					body := buildPayload(shape, ctrl.extra)

					var calls atomic.Int32
					client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
						calls.Add(1)
						return llm.CompletionResponse{Content: mustJSON(t, body)}, nil
					}}
					w := NewWorker(config.Default(), nil, nil, client, nil)
					out, err := w.rewriteBlockedPayload(context.Background(), "primary", redaction.RewriteRequest{
						Round: round, MaxTokens: 4096, Draft: draft, Feedback: fb, Gate: gate,
					})
					if err != nil {
						t.Fatalf("positive control must pass, got err=%v", err)
					}
					if calls.Load() != 1 {
						t.Fatalf("want 1 call for positive control, got %d", calls.Load())
					}
					assertOnlyTwoClaimsChanged(t, draft, out)
					assertCrossFieldAnchorsIntact(t, draft, out)
					if v := gate.InspectJSON(out); !v.Passed {
						t.Fatalf("positive control output failed frozen gate: %+v", v.AuditSummary())
					}
				})
			}
		}
	}
}

// TestV0316CleanR5_PatchListDuplicateLockedAnchorOrderIndependence verifies
// that array-form patch lists check every locked finding anchor entry against
// draft before map deduplication: mutate-then-echo, echo-then-mutate,
// cross-spelling mutate-then-echo, wrapped mutate-then-echo, null-then-echo,
// and single-mutate all reject the whole batch with anchor_mutated in both
// Round 1 and Round 2, while verbatim echo-only passes cleanly.
func TestV0316CleanR5_PatchListDuplicateLockedAnchorOrderIndependence(t *testing.T) {
	const (
		cleanClaim1 = "核对配额控制条件。"
		cleanClaim2 = "批次完成时记录审计结论。"
	)

	baseList := func(tail ...map[string]any) []any {
		out := []any{
			map[string]any{"path": "findings[1].claim", "value": cleanClaim1},
			map[string]any{"path": "findings[2].claim", "value": cleanClaim2},
		}
		for _, item := range tail {
			out = append(out, item)
		}
		return out
	}

	cases := []struct {
		name       string
		wrapResult bool
		list       []any
		wantReject bool
	}{
		{
			name: "mutate_then_echo_same_symbol",
			list: baseList(
				map[string]any{"path": "findings[1].symbol", "value": "newName"},
				map[string]any{"path": "findings[1].symbol", "value": "kiloEpoch"},
			),
			wantReject: true,
		},
		{
			name: "echo_then_mutate_same_symbol",
			list: baseList(
				map[string]any{"path": "findings[1].symbol", "value": "kiloEpoch"},
				map[string]any{"path": "findings[1].symbol", "value": "newName"},
			),
			wantReject: true,
		},
		{
			name: "single_mutate_symbol",
			list: baseList(
				map[string]any{"path": "findings[1].symbol", "value": "newName"},
			),
			wantReject: true,
		},
		{
			name: "echo_only_symbol_path_lines",
			list: baseList(
				map[string]any{"path": "findings[1].symbol", "value": "kiloEpoch"},
				map[string]any{"path": "$.findings[1].path", "value": "internal/ledger/reconcile.go"},
				map[string]any{"path": "findings.1.lines", "value": "3-6"},
			),
			wantReject: false,
		},
		{
			name: "mutate_then_echo_path",
			list: baseList(
				map[string]any{"path": "$.findings[1].path", "value": "internal/ledger/other.go"},
				map[string]any{"path": "$.findings[1].path", "value": "internal/ledger/reconcile.go"},
			),
			wantReject: true,
		},
		{
			name: "mutate_then_echo_lines",
			list: baseList(
				map[string]any{"path": "findings[1].lines", "value": 3},
				map[string]any{"path": "findings[1].lines", "value": "3-6"},
			),
			wantReject: true,
		},
		{
			name: "cross_spelling_mutate_then_echo_symbol",
			list: baseList(
				map[string]any{"path": "/findings/1/symbol", "value": "newName"},
				map[string]any{"path": "findings[1].symbol", "value": "kiloEpoch"},
			),
			wantReject: true,
		},
		{
			name: "clear_null_then_echo_symbol",
			list: baseList(
				map[string]any{"path": "findings[1].symbol", "value": nil},
				map[string]any{"path": "findings[1].symbol", "value": "kiloEpoch"},
			),
			wantReject: true,
		},
		{
			name:       "wrapped_result_mutate_then_echo",
			wrapResult: true,
			list: baseList(
				map[string]any{"path": "findings[1].symbol", "value": "newName"},
				map[string]any{"path": "findings[1].symbol", "value": "kiloEpoch"},
			),
			wantReject: true,
		},
	}

	for _, round := range []int{1, 2} {
		for _, tc := range cases {
			t.Run(fmt.Sprintf("round%d/%s", round, tc.name), func(t *testing.T) {
				_, _, gate, draft := crossFieldFixture(t)
				fb := gate.InspectJSON(draft).RewriteFeedback()
				var payload map[string]any
				if tc.wrapResult {
					payload = map[string]any{"result": map[string]any{"patches": tc.list}}
				} else {
					payload = map[string]any{"patches": tc.list}
				}

				var calls atomic.Int32
				client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
					calls.Add(1)
					return llm.CompletionResponse{Content: mustJSON(t, payload)}, nil
				}}
				w := NewWorker(config.Default(), nil, nil, client, nil)
				out, err := w.rewriteBlockedPayload(context.Background(), "primary", redaction.RewriteRequest{
					Round: round, MaxTokens: 4096, Draft: draft, Feedback: fb, Gate: gate,
				})
				if calls.Load() != 1 {
					t.Fatalf("want 1 call, got %d", calls.Load())
				}
				if tc.wantReject {
					if out != nil {
						t.Fatalf("want nil output on rejected patch list, got %+v", out)
					}
					if !errors.Is(err, ErrRewriteFormat) || redaction.RewriteFormatReason(err) != "anchor_mutated" {
						t.Fatalf("want ErrRewriteFormat(anchor_mutated), got err=%v", err)
					}
					return
				}
				if err != nil {
					t.Fatalf("echo-only patch list must pass, got err=%v", err)
				}
				assertCrossFieldAnchorsIntact(t, draft, out)
				if v := gate.InspectJSON(out); !v.Passed {
					t.Fatalf("echo-only patch list output failed frozen gate: %+v", v.AuditSummary())
				}
			})
		}
	}
}
