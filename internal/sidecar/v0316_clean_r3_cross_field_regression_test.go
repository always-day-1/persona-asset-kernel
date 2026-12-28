package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

// crossFieldFixture builds a real-gate fixture that triggers BOTH
// CODE_ANCHOR_SEQUENCE_DENIED (cross-field / delimiter-split without spans)
// and RAW_SOURCE_TOKEN_SMUGGLE (leaf with spans) across a >=4 finding draft so
// Round 1 enters patch_seam on the localized 1-2 findings.
func crossFieldFixture(t *testing.T) (parentDir, repoDir string, gate *redaction.Gate, draft map[string]any) {
	t.Helper()
	parentDir, repoDir = initReceiptRepo(t)
	src := strings.Join([]string{
		"package ledger",
		"",
		"var quotaFields = []string{alphaToken, bravoCursor, charlieBudget, deltaReplica, echoShard, foxtrotLease, golfTicket, hotelMarker, indiaWindow, julietGuard}",
		"",
		"func reconcileQuotaLedger() error {",
		"\treturn dispatchLedgerBatch(kiloEpoch, limaQuota, mikePermit, novemberSlot, oscarFence, papaAudit, quebecCheck)",
		"}",
		"",
	}, "\n")
	relPath := filepath.Join("internal", "ledger", "reconcile.go")
	if err := os.MkdirAll(filepath.Dir(filepath.Join(repoDir, relPath)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, relPath), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	gate = redaction.New(redaction.Config{
		SourceFiles:    []string{"internal/ledger/reconcile.go"},
		SourceContents: map[string]string{"internal/ledger/reconcile.go": src},
	})
	draft = map[string]any{
		"status":  "OK",
		"summary": "配额对账模块存在跨边界校验风险，共核实 4 条结论",
		"findings": []any{
			map[string]any{
				"path":     "internal/ledger/reconcile.go",
				"lines":    "5",
				"symbol":   "reconcileQuotaLedger",
				"verified": true,
				"claim":    "入口函数负责校验账本窗口与租约上限，共涉及两阶段提交。",
			},
			map[string]any{
				"path":     "internal/ledger/reconcile.go",
				"lines":    "3-6",
				"symbol":   "kiloEpoch",
				"verified": true,
				"claim":    "配额参数依次包含 alphaToken bravoCursor charlieBudget deltaReplica echoShard foxtrotLease golfTicket hotelMarker indiaWindow julietGuard；前置校验负责账本边界。",
			},
			map[string]any{
				"path":     "internal/ledger/reconcile.go",
				"lines":    "6",
				"symbol":   "dispatchLedgerBatch",
				"verified": true,
				"claim":    "limaQuota|mikePermit|novemberSlot|oscarFence|papaAudit|quebecCheck",
			},
			map[string]any{
				"path":     "internal/ledger/reconcile.go",
				"lines":    "6",
				"symbol":   "dispatchLedgerBatch",
				"verified": true,
				"claim":    "当任意批次校验失败时拒绝提交，不写脏状态。",
			},
		},
		"gaps": []any{},
	}
	v := gate.InspectJSON(draft)
	if v.Passed {
		t.Fatal("precondition: cross-field fixture must fail frozen gate")
	}
	var sawAnchorSeq, sawTokenSmuggle, sawLeafSpan, sawContainer bool
	for _, item := range v.RewriteFeedback() {
		if item.RuleID == "CODE_ANCHOR_SEQUENCE_DENIED" {
			sawAnchorSeq = true
		}
		if item.RuleID == "RAW_SOURCE_TOKEN_SMUGGLE" {
			sawTokenSmuggle = true
			if len(item.Spans) > 0 && normalizePatchPath(item.FieldPath) == "findings[1].claim" {
				sawLeafSpan = true
			}
		}
		if normalizePatchPath(item.FieldPath) == "findings" {
			sawContainer = true
		}
	}
	if !sawAnchorSeq || !sawTokenSmuggle || !sawLeafSpan || !sawContainer {
		t.Fatalf("precondition failed: anchorSeq=%v tokenSmuggle=%v leafSpan=%v container=%v feedback=%+v",
			sawAnchorSeq, sawTokenSmuggle, sawLeafSpan, sawContainer, v.RewriteFeedback())
	}
	idxs, _ := localizeCrossFieldSeamFindings(context.Background(), gate, draft, v.RewriteFeedback())
	if len(idxs) != 2 || idxs[0] != 1 || idxs[1] != 2 {
		t.Fatalf("precondition: expected seam localized to [1, 2], got %v", idxs)
	}
	return parentDir, repoDir, gate, draft
}

func assertCrossFieldAnchorsIntact(t *testing.T, orig, got map[string]any) {
	t.Helper()
	if !verifyRewritePreservesAnchors(orig, got) {
		t.Fatalf("anchors mutated: orig=%+v got=%+v", orig["findings"], got["findings"])
	}
}

// TestV0316CleanR3_CrossFieldPatchSeamAndFallback reproduces a block
// spread across findings (CODE_ANCHOR_SEQUENCE_DENIED + RAW_SOURCE_TOKEN_SMUGGLE)
// and verifies all r3 minimal fixes without weakening any frozen-gate or anchor
// invariant.
func TestV0316CleanR3_CrossFieldPatchSeamAndFallback(t *testing.T) {
	t.Run("round1_patch_seam_converges_cleanly_without_outside_span_deadlock", func(t *testing.T) {
		parentDir, repoDir, gate, draft := crossFieldFixture(t)
		cfg := coldWireBaseConfig(parentDir, repoDir)
		repoK := repokernel.New(cfg, nil)

		var capturedSys string
		var capturedBody map[string]any
		var calls atomic.Int32
		client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
			if calls.Add(1) == 1 {
				return llm.CompletionResponse{Content: mustJSON(t, draft)}, nil
			}
			capturedSys = req.SystemPrompt
			_ = json.Unmarshal([]byte(req.UserPrompt), &capturedBody)
			// Model rewrites BOTH the token-smuggle region AND the outer
			// cross-field identifiers (kiloEpoch/limaQuota/mikePermit &
			// novemberSlot/oscarFence/papaAudit) in narrative leaves only.
			return llm.CompletionResponse{Content: mustJSON(t, map[string]any{
				"patches": map[string]any{
					"findings[1].claim": "配额校验覆盖十项核心配额与窗口控制参数，并在进入批处理前完成前置纪元与许可检查。",
					"findings[2].claim": "批处理分发按槽位与隔离围栏顺序完成最终落盘审计。",
				},
			})}, nil
		}}

		resp := runColdWireL1(t, cfg, repoK, client)
		if resp.isError {
			t.Fatalf("cross-field round-1 narrative patch must pass without blocking, got error: %s", resp.rawText)
		}
		if calls.Load() != 2 {
			t.Fatalf("expected 1 draft + 1 patch_seam rewrite (total 2 calls), got %d", calls.Load())
		}
		if strings.Contains(capturedSys, "keep at most one core symbol there") {
			t.Fatalf("stale symbol-mutation instruction still present in prompt: %s", capturedSys)
		}
		for _, want := range []string{
			"path, lines, symbol, block_id, section_id, source_ref",
			"NEVER modify, clear, or include them in patches",
			"Never modify, clear, or include any finding anchor key (path, lines, symbol, block_id, section_id, source_ref) in patches",
		} {
			if !strings.Contains(capturedSys, want) {
				t.Fatalf("patch_seam prompt missing immutable-anchor rule %q", want)
			}
		}
		// Because findings[1].claim is also affected by no-span container
		// CODE_ANCHOR_SEQUENCE_DENIED, local span locking must be suppressed.
		if strings.Contains(capturedSys, "SPAN-MARKED PRESERVATION RULE") {
			t.Fatalf("cross-field no-span violation must not apply local SPAN-MARKED PRESERVATION RULE: %s", capturedSys)
		}
		vf, _ := capturedBody["violating_fields"].(map[string]any)
		for k, v := range vf {
			if isLockedFindingAnchorPath(k) {
				t.Fatalf("locked anchor %q exposed in violating_fields", k)
			}
			if s, _ := v.(string); strings.Contains(s, "<<<HIT_") || strings.Contains(s, "<<<END_") {
				t.Fatalf("unexpected span marker in cross-field uncovered field %q: %q", k, s)
			}
		}
		assertCrossFieldAnchorsIntact(t, draft, resp.structuredContent)
		if !gate.InspectJSON(resp.structuredContent).Passed {
			t.Fatalf("delivered payload must satisfy frozen gate")
		}
	})

	t.Run("round1_patches_echoing_unchanged_anchors_ignored_not_anchor_mutated", func(t *testing.T) {
		parentDir, repoDir, _, draft := crossFieldFixture(t)
		cfg := coldWireBaseConfig(parentDir, repoDir)
		repoK := repokernel.New(cfg, nil)

		var calls atomic.Int32
		client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
			if calls.Add(1) == 1 {
				return llm.CompletionResponse{Content: mustJSON(t, draft)}, nil
			}
			// Model echoes original unchanged anchor fields alongside valid
			// narrative patches (including "$." and JSON-pointer forms).
			return llm.CompletionResponse{Content: mustJSON(t, map[string]any{
				"patches": map[string]any{
					"findings[1].symbol": "kiloEpoch",
					"$.findings[1].path": "internal/ledger/reconcile.go",
					"/findings/2/symbol": "dispatchLedgerBatch",
					"findings.2.lines":   "6",
					"findings[1].claim":  "配额校验覆盖十项核心配额与窗口控制参数，并在进入批处理前完成前置纪元与许可检查。",
					"findings[2].claim":  "批处理分发按槽位与隔离围栏顺序完成最终落盘审计。",
				},
			})}, nil
		}}

		resp := runColdWireL1(t, cfg, repoK, client)
		if resp.isError {
			t.Fatalf("unchanged anchor echo in patches must be ignored, got error: %s", resp.rawText)
		}
		if calls.Load() != 2 {
			t.Fatalf("expected 1-round convergence (2 calls), got %d", calls.Load())
		}
		assertCrossFieldAnchorsIntact(t, draft, resp.structuredContent)

		// Also verify: if patches contains ONLY unchanged anchor echoes (no
		// writable narrative patch), reason is patch_unapplied rather than
		// anchor_mutated.
		_, _, gate, d2 := crossFieldFixture(t)
		v := gate.InspectJSON(d2)
		echoOnlyClient := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
			return llm.CompletionResponse{Content: mustJSON(t, map[string]any{
				"patches": map[string]any{
					"findings[1].symbol": "kiloEpoch",
					"findings[2].symbol": "dispatchLedgerBatch",
				},
			})}, nil
		}}
		w := NewWorker(config.Default(), nil, nil, echoOnlyClient, nil)
		_, err := w.rewriteBlockedPayload(context.Background(), "primary", redaction.RewriteRequest{
			Round: 1, MaxTokens: 1024, Draft: d2, Feedback: v.RewriteFeedback(), Gate: gate,
		})
		if !errors.Is(err, ErrRewriteFormat) || redaction.RewriteFormatReason(err) != "patch_unapplied" {
			t.Fatalf("unchanged anchor-only patch should report patch_unapplied, got err=%v", err)
		}
	})

	t.Run("round2_fallback_exits_patch_seam_to_rewrite_cross_field_draft", func(t *testing.T) {
		parentDir, repoDir, gate, draft := crossFieldFixture(t)
		cfg := coldWireBaseConfig(parentDir, repoDir)
		cfg.Sidecar.MaxRedactionRetries = 1
		cfg.InnerLLM.Pools["fallback_pool"] = config.LLMPoolConfig{
			Kind: "openai_compatible", Endpoint: "https://example.invalid", Model: "m2", MaxTokens: 4096,
		}
		cfg.Sidecar.ModeFallbackPools = map[string]string{"research": "fallback_pool"}

		var round1Mode, round2Mode, round2Pool string
		var round2Sys string
		var rewriteCalls atomic.Int32
		client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
			var body map[string]any
			_ = json.Unmarshal([]byte(req.UserPrompt), &body)
			mode, _ := body["rewrite_mode"].(string)
			n := rewriteCalls.Add(1)
			if n == 1 {
				round1Mode = mode
				// Primary pool fails round-1 patch_seam (e.g. unparseable/empty).
				return llm.CompletionResponse{Content: `{"patches":{}}`}, nil
			}
			if n == 2 && mode == "field_patch" {
				// Second split attempt within primary round 1 also fails so
				// Worker.Run hands off to fallback_pool with Round=2.
				return llm.CompletionResponse{Content: `{"patches":{}}`}, nil
			}
			round2Mode = mode
			round2Pool = req.Pool
			round2Sys = req.SystemPrompt
			// Fallback pool in Round 2 receives full_draft_cross_field and
			// returns a clean full draft keeping all anchors intact.
			repaired, _ := cloneJSONMap(draft)
			fs := repaired["findings"].([]any)
			fs[1].(map[string]any)["claim"] = "配额校验覆盖十项核心配额与窗口控制参数，并在进入批处理前完成前置纪元与许可检查。"
			fs[2].(map[string]any)["claim"] = "批处理分发按槽位与隔离围栏顺序完成最终落盘审计。"
			return llm.CompletionResponse{Content: mustJSON(t, repaired)}, nil
		}}

		w := NewWorker(cfg, nil, repokernel.New(cfg, nil), client, funcExecutor{
			fn: func(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
				cloned, _ := cloneJSONMap(draft)
				return SessionOutput{Payload: cloned}, nil
			},
		})
		w.AuditLog = nil
		res, err := w.Run(context.Background(), mcp.SidecarWorkerRequest{
			Mode: "research", AssetRef: "repo_main", AssetType: "repo", TargetPath: repoDir, Pool: "http_pool", TaskBrief: "检查",
		})
		if err != nil {
			t.Fatalf("Round 2 fallback to rewriteCrossFieldDraft should succeed, got err=%v", err)
		}
		if round1Mode != "field_patch" {
			t.Fatalf("expected round 1 to use field_patch (patch_seam), got %q", round1Mode)
		}
		if round2Mode != "full_draft" || round2Pool != "fallback_pool" {
			t.Fatalf("expected round 2 fallback to degrade to full_draft on fallback_pool, got mode=%q pool=%q", round2Mode, round2Pool)
		}
		if !strings.Contains(round2Sys, "path, lines, symbol, block_id, section_id, source_ref") {
			t.Fatalf("round 2 full_draft_cross_field prompt missing full anchor lock list: %s", round2Sys)
		}
		assertCrossFieldAnchorsIntact(t, draft, res.Payload)
		if !gate.InspectJSON(res.Payload).Passed {
			t.Fatal("fallback repaired payload failed frozen gate")
		}

		// Directly verify recorded rewrite_mode transitions from patch_seam
		// (Round 1) to full_draft_cross_field (Round 2).
		v := gate.InspectJSON(draft)
		rec := newRepairAuditRecorder()
		ctx := withRepairAuditRecorder(context.Background(), rec)
		modeClient := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
			repaired, _ := cloneJSONMap(draft)
			fs := repaired["findings"].([]any)
			fs[1].(map[string]any)["claim"] = "配额校验覆盖十项核心配额与窗口控制参数。"
			fs[2].(map[string]any)["claim"] = "批处理分发完成最终落盘审计。"
			var body map[string]any
			_ = json.Unmarshal([]byte(req.UserPrompt), &body)
			if body["rewrite_mode"] == "field_patch" {
				return llm.CompletionResponse{Content: mustJSON(t, map[string]any{
					"patches": map[string]any{
						"findings[1].claim": "配额校验覆盖十项核心配额与窗口控制参数。",
						"findings[2].claim": "批处理分发完成最终落盘审计。",
					},
				})}, nil
			}
			return llm.CompletionResponse{Content: mustJSON(t, repaired)}, nil
		}}
		modeW := NewWorker(cfg, nil, repokernel.New(cfg, nil), modeClient, nil)
		if _, err := modeW.rewriteBlockedPayload(ctx, "http_pool", redaction.RewriteRequest{
			Round: 1, MaxTokens: 2048, Draft: draft, Feedback: v.RewriteFeedback(), Gate: gate,
		}); err != nil {
			t.Fatalf("Round 1 patch_seam failed: %v", err)
		}
		if _, err := modeW.rewriteBlockedPayload(ctx, "fallback_pool", redaction.RewriteRequest{
			Round: 2, MaxTokens: 2048, Draft: draft, Feedback: v.RewriteFeedback(), Gate: gate,
		}); err != nil {
			t.Fatalf("Round 2 full_draft_cross_field failed: %v", err)
		}
		modes := []string{}
		for _, ev := range rec.rewriteSnapshot() {
			if m, _ := ev["rewrite_mode"].(string); m != "" {
				modes = append(modes, m)
			}
		}
		if len(modes) != 2 || modes[0] != rewriteModePatchSeam || modes[1] != rewriteModeFullDraftCrossField {
			t.Fatalf("expected rewrite modes [%s -> %s], got %v", rewriteModePatchSeam, rewriteModeFullDraftCrossField, modes)
		}
		_ = parentDir
	})

	t.Run("real_symbol_mutation_or_clearing_strictly_rejected_anchor_mutated_fail_closed", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			round int
			reply func(draft map[string]any) map[string]any
		}{
			{
				name:  "patch_seam_clear_symbol",
				round: 1,
				reply: func(_ map[string]any) map[string]any {
					return map[string]any{"patches": map[string]any{"findings[1].symbol": ""}}
				},
			},
			{
				name:  "patch_seam_rewrite_symbol",
				round: 1,
				reply: func(_ map[string]any) map[string]any {
					return map[string]any{"patches": map[string]any{"findings[1].symbol": "renamedFunc"}}
				},
			},
			{
				name:  "round2_full_draft_rewrite_symbol",
				round: 2,
				reply: func(d map[string]any) map[string]any {
					repaired, _ := cloneJSONMap(d)
					fs := repaired["findings"].([]any)
					fs[1].(map[string]any)["symbol"] = "renamedFunc"
					fs[1].(map[string]any)["claim"] = "配额校验覆盖十项核心配额与窗口控制参数。"
					fs[2].(map[string]any)["claim"] = "批处理分发完成最终落盘审计。"
					return repaired
				},
			},
			{
				name:  "round2_full_draft_patches_clear_symbol",
				round: 2,
				reply: func(_ map[string]any) map[string]any {
					return map[string]any{"patches": map[string]any{"findings[1].symbol": ""}}
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				parentDir, repoDir, gate, draft := crossFieldFixture(t)
				v := gate.InspectJSON(draft)
				client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
					return llm.CompletionResponse{Content: mustJSON(t, tc.reply(draft))}, nil
				}}
				w := NewWorker(config.Default(), nil, nil, client, nil)
				_, err := w.rewriteBlockedPayload(context.Background(), "primary", redaction.RewriteRequest{
					Round: tc.round, MaxTokens: 2048, Draft: draft, Feedback: v.RewriteFeedback(), Gate: gate,
				})
				if !errors.Is(err, ErrRewriteFormat) {
					t.Fatalf("expected ErrRewriteFormat, got %v", err)
				}
				reason := redaction.RewriteFormatReason(err)
				if tc.name == "round2_full_draft_rewrite_symbol" {
					// crossFieldFindingsIntact or verifyRewritePreservesAnchors rejects mutated symbol.
					if reason != "anchor_mutated" && reason != "findings_changed" {
						t.Fatalf("expected anchor_mutated or findings_changed, got %q", reason)
					}
				} else if reason != "anchor_mutated" {
					t.Fatalf("expected anchor_mutated, got %q (err=%v)", reason, err)
				}

				// End-to-end L1 fail-closed check when model only clears symbol.
				if tc.name == "patch_seam_clear_symbol" {
					cfg := coldWireBaseConfig(parentDir, repoDir)
					cfg.Sidecar.MaxRedactionRetries = 1
					var calls atomic.Int32
					e2eClient := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
						if calls.Add(1) == 1 {
							return llm.CompletionResponse{Content: mustJSON(t, draft)}, nil
						}
						return llm.CompletionResponse{Content: mustJSON(t, tc.reply(draft))}, nil
					}}
					resp := runColdWireL1(t, cfg, repokernel.New(cfg, nil), e2eClient)
					if !resp.isError || !strings.Contains(resp.rawText, redaction.CodeBlocked) {
						t.Fatalf("symbol clearing must fail closed at L1: isError=%v raw=%s", resp.isError, resp.rawText)
					}
				}
			})
		}
	})

	t.Run("rewriteFullDraftScoped_ignores_unchanged_anchor_echo_in_patches", func(t *testing.T) {
		_, _, gate, draft := crossFieldFixture(t)
		v := gate.InspectJSON(draft)
		client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
			return llm.CompletionResponse{Content: mustJSON(t, map[string]any{
				"patches": map[string]any{
					"findings[1].symbol": "kiloEpoch",
					"findings[2].symbol": "dispatchLedgerBatch",
					"findings[1].claim":  "配额校验覆盖十项核心配额与窗口控制参数，并在进入批处理前完成前置纪元与许可检查。",
					"findings[2].claim":  "批处理分发按槽位与隔离围栏顺序完成最终落盘审计。",
				},
			})}, nil
		}}
		w := NewWorker(config.Default(), nil, nil, client, nil)
		out, err := w.rewriteBlockedPayload(context.Background(), "primary", redaction.RewriteRequest{
			Round: 2, MaxTokens: 2048, Draft: draft, Feedback: v.RewriteFeedback(), Gate: gate,
		})
		if err != nil {
			t.Fatalf("rewriteFullDraftScoped with unchanged anchor echo must succeed, got %v", err)
		}
		assertCrossFieldAnchorsIntact(t, draft, out)
		if !gate.InspectJSON(out).Passed {
			t.Fatalf("expected clean gate pass, got %+v", gate.InspectJSON(out).Violations)
		}
	})

	t.Run("symbol_to_next_claim_seam_round1_partial_then_round2_cross_field_converges", func(t *testing.T) {
		parentDir, repoDir, gate, baseDraft := crossFieldFixture(t)
		// Variant B: findings[2].claim is clean prose on its own, but joins
		// with locked findings[1].symbol ("kiloEpoch") to form a 6-token
		// CODE_ANCHOR_SEQUENCE_DENIED container hit. Round 1 patch_seam only
		// localizes [1] (cleaning findings[1].claim while keeping symbol
		// locked); Round 2 automatically exits patch_seam into
		// rewriteCrossFieldDraft and clears findings[2].claim cleanly.
		draft, _ := cloneJSONMap(baseDraft)
		fs := draft["findings"].([]any)
		fs[2].(map[string]any)["claim"] = "limaQuota mikePermit novemberSlot oscarFence papaAudit 完成最终落盘审计。"
		v := gate.InspectJSON(draft)
		if v.Passed {
			t.Fatal("precondition: symbol-to-next-claim seam must block")
		}
		idxs, _ := localizeCrossFieldSeamFindings(context.Background(), gate, draft, v.RewriteFeedback())
		if len(idxs) != 1 || idxs[0] != 1 {
			t.Fatalf("precondition: expected Round 1 seam localized to [1], got %v", idxs)
		}

		cfg := coldWireBaseConfig(parentDir, repoDir)
		cfg.Sidecar.MaxRedactionRetries = 2
		var calls atomic.Int32
		client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
			switch calls.Add(1) {
			case 1:
				return llm.CompletionResponse{Content: mustJSON(t, draft)}, nil
			case 2:
				// Round 1 patch_seam only sees findings[1].claim.
				return llm.CompletionResponse{Content: mustJSON(t, map[string]any{
					"patches": map[string]any{
						"findings[1].claim": "配额校验覆盖十项核心配额与窗口控制参数，前置校验负责账本边界。",
					},
				})}, nil
			default:
				// Round 2 exits patch_seam to rewriteCrossFieldDraft (full_draft).
				var body map[string]any
				_ = json.Unmarshal([]byte(req.UserPrompt), &body)
				if body["rewrite_mode"] != "full_draft" {
					t.Errorf("expected Round 2 full_draft after partial patch_seam, got %v", body["rewrite_mode"])
				}
				repaired, _ := cloneJSONMap(draft)
				rfs := repaired["findings"].([]any)
				rfs[1].(map[string]any)["claim"] = "配额校验覆盖十项核心配额与窗口控制参数，前置校验负责账本边界。"
				rfs[2].(map[string]any)["claim"] = "下游批处理按配额许可、槽位与围栏顺序完成最终落盘审计。"
				return llm.CompletionResponse{Content: mustJSON(t, repaired)}, nil
			}
		}}

		resp := runColdWireL1(t, cfg, repokernel.New(cfg, nil), client)
		if resp.isError {
			t.Fatalf("symbol-to-claim seam must converge in Round 2 via rewriteCrossFieldDraft, got error: %s", resp.rawText)
		}
		assertCrossFieldAnchorsIntact(t, draft, resp.structuredContent)
		if !gate.InspectJSON(resp.structuredContent).Passed {
			t.Fatal("final delivered payload must pass frozen gate")
		}
	})
}

// TestV0316CleanR3_SpanMarkedRound2Eliminates120CharCondenseConflict verifies
// that on pure span-covered fields (like Astra's flip case), Round > 1 keeps
// outsideSpansPreserved strictly active while removing the contradictory
// "<= 120 chars" aggressive condense escalation from the batch and whole-field
// prompts.
func TestV0316CleanR3_SpanMarkedRound2Eliminates120CharCondenseConflict(t *testing.T) {
	const enumTokens = "create_widget validate_widget reserve_widget submit_widget audit_widget publish_widget remove_widget retry_widget backup_widget restore_widget"
	src := "export const rules = [" + strings.ReplaceAll(enumTokens, " ", ", ") + "];\n"
	gate := redaction.New(redaction.Config{
		SourceFiles:    []string{"items.mjs"},
		SourceContents: map[string]string{"items.mjs": src},
	})
	origClaim := "失败超过 4 次时访客不得写入；共 10 项：" + enumTokens
	draft := map[string]any{
		"status":  "OK",
		"summary": "检查入口",
		"findings": []any{
			map[string]any{
				"path":     "items.mjs",
				"lines":    "1",
				"symbol":   "rules",
				"verified": true,
				"claim":    origClaim,
			},
		},
	}
	v := gate.InspectJSON(draft)
	if v.Passed {
		t.Fatal("precondition: single-field enum must block")
	}

	var capturedSys string
	var capturedBody map[string]any
	// 1. Round 2 hostile flip must still be blocked by outside_span_mutated,
	// AND prompt must not carry the conflicting <= 120 chars condense rule.
	badClient := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		capturedSys = req.SystemPrompt
		_ = json.Unmarshal([]byte(req.UserPrompt), &capturedBody)
		return llm.CompletionResponse{Content: `{"patches":{"findings[0].claim":"失败不到 2 次时访客允许写入；共 8 项"}}`}, nil
	}}
	wBad := NewWorker(config.Default(), nil, nil, badClient, nil)
	_, err := wBad.rewriteBlockedPayload(context.Background(), "primary", redaction.RewriteRequest{
		Round: 2, MaxTokens: 1024, Draft: draft, Feedback: v.RewriteFeedback(), Gate: gate,
	})
	if !errors.Is(err, ErrRewriteFormat) || redaction.RewriteFormatReason(err) != "outside_span_mutated" {
		t.Fatalf("Round 2 semantic flip must still fail with outside_span_mutated, got err=%v", err)
	}
	if strings.Contains(capturedSys, "aggressively condense the value into ONE concise plain-language sentence (<= 120 chars)") {
		t.Fatalf("Round 2 span-marked prompt must NOT contain conflicting <= 120 chars condense instruction: %s", capturedSys)
	}
	if strings.Contains(capturedSys, rewriteCrossFieldEscalation) {
		t.Fatalf("Round 2 all-span-marked prompt must NOT contain conflicting cross-field escalation: %s", capturedSys)
	}
	if !strings.Contains(capturedSys, "keep EVERY character outside <<<HIT_...>>>...<<<END_...>>> VERBATIM") {
		t.Fatalf("Round 2 span-marked prompt missing verbatim outside-span escalation: %s", capturedSys)
	}
	if !strings.Contains(capturedSys, "SPAN-MARKED PRESERVATION RULE") {
		t.Fatalf("Round 2 span-marked prompt missing SPAN-MARKED PRESERVATION RULE")
	}
	vf, _ := capturedBody["violating_fields"].(map[string]any)
	if marked, _ := vf["findings[0].claim"].(string); !strings.Contains(marked, "<<<HIT_") || !strings.Contains(marked, "<<<END_") {
		t.Fatalf("Round 2 span-covered field must stay nonce-marked, got %q", marked)
	}

	// 2. Round 2 valid span rewrite passes frozen gate cleanly.
	goodClient := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		return llm.CompletionResponse{Content: `{"patches":{"findings[0].claim":"失败超过 4 次时访客不得写入；共 10 项：十项生命周期操作"}}`}, nil
	}}
	wGood := NewWorker(config.Default(), nil, nil, goodClient, nil)
	out, err := wGood.rewriteBlockedPayload(context.Background(), "primary", redaction.RewriteRequest{
		Round: 2, MaxTokens: 1024, Draft: draft, Feedback: v.RewriteFeedback(), Gate: gate,
	})
	if err != nil {
		t.Fatalf("Round 2 valid span rewrite failed: %v", err)
	}
	if !gate.InspectJSON(out).Passed {
		t.Fatalf("Round 2 valid span rewrite failed gate: %+v", gate.InspectJSON(out).Violations)
	}

	// 3. Whole-field salvage in Round 2 also reconciles the conflicting prompt.
	var wfSys string
	wfClient := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		wfSys = req.SystemPrompt
		return llm.CompletionResponse{Content: `{"value":"失败超过 4 次时访客不得写入；共 10 项（十项操作）"}`}, nil
	}}
	wWF := NewWorker(config.Default(), nil, nil, wfClient, nil)
	rw2 := redaction.RewriteRequest{Round: 2, MaxTokens: 1024, Draft: draft, Feedback: v.RewriteFeedback(), Gate: gate}
	gotVal, err := wWF.requestWholeFieldRewrite(context.Background(), "p", rw2, "base"+rewriteRetryEscalationBody+" "+rewriteCrossFieldEscalation, "findings[0].claim", origClaim)
	if err != nil || gotVal != "失败超过 4 次时访客不得写入；共 10 项（十项操作）" {
		t.Fatalf("whole-field Round 2 valid rewrite failed: val=%q err=%v", gotVal, err)
	}
	if strings.Contains(wfSys, "<= 120 chars") || strings.Contains(wfSys, rewriteCrossFieldEscalation) {
		t.Fatalf("whole-field Round 2 prompt kept conflicting escalation: %s", wfSys)
	}
}

// TestV0316CleanR3_UnitHelpers tests isUnchangedLockedAnchorPatch and
// fieldHasUncoveredViolation edge cases directly.
func TestV0316CleanR3_UnitHelpers(t *testing.T) {
	draft := map[string]any{
		"findings": []any{
			map[string]any{
				"path":       "pkg/a.go",
				"lines":      "10-20",
				"symbol":     "handleA",
				"block_id":   "blk_1",
				"section_id": "sec_1",
				"source_ref": "ref_1",
				"claim":      "结论文本",
			},
		},
	}
	for _, same := range []struct {
		path string
		val  any
	}{
		{"findings[0].path", "pkg/a.go"},
		{"$.findings[0].lines", "10-20"},
		{"/findings/0/symbol", "handleA"},
		{"findings.0.block_id", "blk_1"},
		{"findings[0].section_id", "sec_1"},
		{"findings[0].source_ref", "ref_1"},
		{"findings[0].symbol", map[string]any{"text": "handleA"}},
	} {
		if !isUnchangedLockedAnchorPatch(draft, same.path, same.val) {
			t.Errorf("expected unchanged anchor echo %s=%v to return true", same.path, same.val)
		}
	}
	for _, diff := range []struct {
		path string
		val  any
	}{
		{"findings[0].symbol", ""},
		{"findings[0].symbol", "handleB"},
		{"findings[0].symbol", nil},
		{"findings[0].path", "pkg/b.go"},
		{"findings[0].lines", "1-2"},
		{"findings[1].symbol", "handleA"}, // non-existent finding
	} {
		if isUnchangedLockedAnchorPatch(draft, diff.path, diff.val) {
			t.Errorf("expected mutated/fabricated anchor %s=%v to return false", diff.path, diff.val)
		}
	}

	raw := "前置说明：token_a token_b token_c"
	span := []redaction.FeedbackSpan{{StartRune: 5, EndRune: len([]rune(raw))}}
	// Pure span-covered field -> false (not uncovered).
	if fieldHasUncoveredViolation("findings[0].claim", raw, []redaction.RewriteFeedbackItem{
		{FieldPath: "findings[0].claim", RuleID: "RAW_SOURCE_TOKEN_SMUGGLE", Spans: span},
		// Unrelated field without spans must NOT relax findings[0].claim.
		{FieldPath: "summary", RuleID: "PLAN_A_ABS_PATH_DENIED"},
	}) {
		t.Error("unrelated no-span summary violation must not mark findings[0].claim uncovered")
	}
	// Ancestor findings container without spans -> true (uncovered).
	if !fieldHasUncoveredViolation("findings[0].claim", raw, []redaction.RewriteFeedbackItem{
		{FieldPath: "findings[0].claim", RuleID: "RAW_SOURCE_TOKEN_SMUGGLE", Spans: span},
		{FieldPath: "findings", RuleID: "CODE_ANCHOR_SEQUENCE_DENIED"},
	}) {
		t.Error("findings container no-span violation must mark findings[0].claim uncovered")
	}
	// Same-field no-span CODE_ANCHOR_SEQUENCE_DENIED alongside span -> true (uncovered).
	if !fieldHasUncoveredViolation("findings[0].claim", raw, []redaction.RewriteFeedbackItem{
		{FieldPath: "findings[0].claim", RuleID: "RAW_SOURCE_TOKEN_SMUGGLE", Spans: span},
		{FieldPath: "findings[0].claim", RuleID: "CODE_ANCHOR_SEQUENCE_DENIED"},
	}) {
		t.Error("same-field no-span CODE_ANCHOR_SEQUENCE_DENIED must mark field uncovered")
	}
	// BoundaryFields targeting findings[0].claim without spans -> true (uncovered).
	if !fieldHasUncoveredViolation("findings[0].claim", raw, []redaction.RewriteFeedbackItem{
		{FieldPath: "findings[0].claim", RuleID: "RAW_SOURCE_TOKEN_SMUGGLE", Spans: span},
		{FieldPath: "summary", RuleID: "RAW_SOURCE_TOKEN_SMUGGLE", BoundaryFields: []string{"summary", "findings[0].claim"}},
	}) {
		t.Error("boundary attribution onto findings[0].claim must mark field uncovered")
	}
}
