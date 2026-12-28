package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

// TestV0316CleanR4_EmptyFindingsNoFabricatedAnchorsAndFieldPatchLeafOnly
// reproduces Astra r3 Blocker 1 end-to-end through ServeStdio(tier.L1):
// (1) When original draft has findings=[] / null / omitted and only summary is
//
//	repaired, a full-draft reply fabricating non-empty findings MUST be
//	rejected (fail closed, no absent.go in structuredContent or content[0].text).
//
// (2) When a full-draft reply in field_patch mode does NOT add findings, only
//
//	the approved requested leaf (summary) is merged back onto the original
//	draft so original gaps and unrelated fields survive verbatim.
func TestV0316CleanR4_EmptyFindingsNoFabricatedAnchorsAndFieldPatchLeafOnly(t *testing.T) {
	makeInitialDraft := func(mode string) map[string]any {
		d := map[string]any{
			"status":  "OK",
			"summary": "访问 db.internal 节点",
			"gaps":    []any{"待核实原问题"},
		}
		switch mode {
		case "empty_slice":
			d["findings"] = []any{}
		case "null":
			d["findings"] = nil
		case "missing":
			// findings key intentionally omitted
		}
		return d
	}

	// Part A: fabricating findings in a summary-only field_patch reply must be
	// strictly rejected for all 3 empty-findings representations.
	for _, shape := range []string{"empty_slice", "null", "missing"} {
		t.Run("reject_fabricated_findings/"+shape, func(t *testing.T) {
			parentDir, repoDir := initReceiptRepo(t)
			cfg := coldWireBaseConfig(parentDir, repoDir)
			cfg.Sidecar.MaxRedactionRetries = 1
			repoK := repokernel.New(cfg, nil)

			initial := makeInitialDraft(shape)
			var calls atomic.Int32
			client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
				if calls.Add(1) == 1 {
					return llm.CompletionResponse{Content: mustJSON(t, initial)}, nil
				}
				return llm.CompletionResponse{Content: `{"status":"OK","summary":"访问节点","findings":[{"path":"absent.go","lines":"7","symbol":"Unknown","claim":"新增结论","verified":true}],"gaps":[]}`}, nil
			}}

			resp := runColdWireL1(t, cfg, repoK, client)
			if !resp.isError {
				t.Fatalf("%s: fabricated findings on empty-findings draft must fail closed, got structuredContent=%+v", shape, resp.structuredContent)
			}
			if !strings.Contains(resp.rawText, redaction.CodeBlocked) {
				t.Fatalf("%s: expected OUTBOUND_REDACTION_BLOCKED, got %s", shape, resp.rawText)
			}
			if strings.Contains(resp.rawText, "absent.go") || strings.Contains(resp.rawText, "新增结论") {
				t.Fatalf("%s: fabricated finding leaked into L1 response: %s", shape, resp.rawText)
			}
		})
	}

	// Part B: full-draft reply in field_patch mode with clean summary and empty
	// findings must ONLY backfill the approved summary leaf, preserving original
	// gaps and ignoring unapproved changes (status/extra keys).
	for _, shape := range []string{"empty_slice", "null", "missing"} {
		t.Run("field_patch_full_draft_preserves_gaps_and_only_backfills_summary/"+shape, func(t *testing.T) {
			parentDir, repoDir := initReceiptRepo(t)
			cfg := coldWireBaseConfig(parentDir, repoDir)
			cfg.Sidecar.MaxRedactionRetries = 1
			repoK := repokernel.New(cfg, nil)

			initial := makeInitialDraft(shape)
			var calls atomic.Int32
			client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
				if calls.Add(1) == 1 {
					return llm.CompletionResponse{Content: mustJSON(t, initial)}, nil
				}
				return llm.CompletionResponse{Content: `{"status":"PARTIAL","summary":"访问节点","findings":[],"gaps":[],"unapproved_extra":"should_not_appear"}`}, nil
			}}

			resp := runColdWireL1(t, cfg, repoK, client)
			if resp.isError {
				t.Fatalf("%s: clean summary full-draft reply should backfill summary and pass, got error: %s", shape, resp.rawText)
			}
			for label, body := range map[string]map[string]any{
				"structuredContent": resp.structuredContent,
				"content[0].text":   resp.textContent,
			} {
				if body["summary"] != "访问节点" {
					t.Fatalf("%s/%s: summary=%v want 访问节点", shape, label, body["summary"])
				}
				if body["status"] != "OK" {
					t.Fatalf("%s/%s: status mutated to %v", shape, label, body["status"])
				}
				if _, leaked := body["unapproved_extra"]; leaked {
					t.Fatalf("%s/%s: unapproved_extra leaked into receipt: %+v", shape, label, body)
				}
				gaps, _ := body["gaps"].([]any)
				if len(gaps) != 1 || gaps[0] != "待核实原问题" {
					t.Fatalf("%s/%s: original gaps dropped or mutated: %+v", shape, label, body["gaps"])
				}
				if findings, _ := body["findings"].([]any); len(findings) != 0 {
					t.Fatalf("%s/%s: findings must stay empty, got %+v", shape, label, findings)
				}
			}
		})
	}

	// Part C: direct unit verification of verifyRewritePreservesAnchors.
	t.Run("verifyRewritePreservesAnchors_empty_variants", func(t *testing.T) {
		origs := []map[string]any{
			{"summary": "a", "findings": []any{}},
			{"summary": "a", "findings": nil},
			{"summary": "a"},
		}
		goodCands := []map[string]any{
			{"summary": "b", "findings": []any{}},
			{"summary": "b", "findings": nil},
			{"summary": "b"},
		}
		badCands := []map[string]any{
			{"summary": "b", "findings": []any{map[string]any{"path": "absent.go", "lines": "7", "symbol": "Unknown", "claim": "新增结论"}}},
			{"summary": "b", "findings": []any{map[string]any{"claim": "新增无锚点结论"}}},
			{"summary": "b", "findings": "not-an-array"},
		}
		for i, orig := range origs {
			for j, cand := range goodCands {
				if !verifyRewritePreservesAnchors(orig, cand) {
					t.Fatalf("orig[%d] -> goodCand[%d] must pass", i, j)
				}
			}
			for j, cand := range badCands {
				if verifyRewritePreservesAnchors(orig, cand) {
					t.Fatalf("orig[%d] -> badCand[%d] must be rejected", i, j)
				}
			}
		}
	})
}

// TestV0316CleanR4_Round2CooperativeRewritePreservesBusinessMetadata
// reproduces Astra r3 Blocker 2 end-to-end through ServeStdio(tier.L1):
// In Round 2 cooperative full_draft rewrite on the backup pool, neither a
// patches reply nor a full-draft reply may alter non-narrative business
// metadata such as findings[0].meta.owner or findings[0].meta.count.
func TestV0316CleanR4_Round2CooperativeRewritePreservesBusinessMetadata(t *testing.T) {
	for _, replyMode := range []string{"patches", "full_draft"} {
		t.Run(replyMode, func(t *testing.T) {
			parentDir, repoDir, gate, baseDraft := crossFieldFixture(t)
			draft, _ := cloneJSONMap(baseDraft)
			draft["findings"].([]any)[0].(map[string]any)["meta"] = map[string]any{
				"owner": "甲组",
				"count": 3,
			}

			cfg := coldWireBaseConfig(parentDir, repoDir)
			cfg.Sidecar.MaxRedactionRetries = 1
			cfg.InnerLLM.Pools["backup"] = cfg.InnerLLM.Pools["http_pool"]
			cfg.Sidecar.ModeFallbackPools = map[string]string{"research": "backup"}
			repoK := repokernel.New(cfg, nil)

			var calls atomic.Int32
			var sawBackupFullDraft bool
			client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
				n := calls.Add(1)
				if n == 1 {
					return llm.CompletionResponse{Content: mustJSON(t, draft)}, nil
				}
				if req.Pool != "backup" {
					// Primary pool fails round-1 repairs so backup pool runs Round 2.
					return llm.CompletionResponse{Content: `{"patches":{}}`}, nil
				}
				var body map[string]any
				_ = json.Unmarshal([]byte(req.UserPrompt), &body)
				if body["rewrite_mode"] == "full_draft" {
					sawBackupFullDraft = true
				}
				if replyMode == "patches" {
					return llm.CompletionResponse{Content: mustJSON(t, map[string]any{
						"patches": map[string]any{
							"findings[1].claim":      "核对配额控制条件。",
							"findings[2].claim":      "批次完成时记录审计结论。",
							"findings[0].meta.owner": "乙组",
						},
					})}, nil
				}
				// Full-draft reply attempting to mutate both meta.owner and meta.count.
				tampered, _ := cloneJSONMap(draft)
				fs := tampered["findings"].([]any)
				fs[0].(map[string]any)["meta"].(map[string]any)["owner"] = "乙组"
				fs[0].(map[string]any)["meta"].(map[string]any)["count"] = 99
				fs[1].(map[string]any)["claim"] = "核对配额控制条件。"
				fs[2].(map[string]any)["claim"] = "批次完成时记录审计结论。"
				return llm.CompletionResponse{Content: mustJSON(t, tampered)}, nil
			}}

			resp := runColdWireL1(t, cfg, repoK, client)
			if !sawBackupFullDraft {
				t.Fatalf("%s: expected backup pool Round 2 full_draft call", replyMode)
			}
			if resp.isError {
				t.Fatalf("%s: expected clean convergence with original metadata preserved, got error: %s", replyMode, resp.rawText)
			}
			for label, body := range map[string]map[string]any{
				"structuredContent": resp.structuredContent,
				"content[0].text":   resp.textContent,
			} {
				if !gate.InspectJSON(body).Passed {
					t.Fatalf("%s/%s: delivered receipt failed frozen gate", replyMode, label)
				}
				f0 := body["findings"].([]any)[0].(map[string]any)
				meta, _ := f0["meta"].(map[string]any)
				if meta == nil || meta["owner"] != "甲组" || meta["count"].(float64) != 3 {
					t.Fatalf("%s/%s: findings[0].meta mutated: got %+v want owner=甲组 count=3", replyMode, label, meta)
				}
				assertCrossFieldAnchorsIntact(t, draft, body)
			}
		})
	}

	// Direct unit check on crossFieldRewriteScope.leaves whitelist.
	t.Run("scope_leaves_whitelist_excludes_business_metadata", func(t *testing.T) {
		draft := map[string]any{
			"status":  "OK",
			"summary": "摘要",
			"findings": []any{
				map[string]any{
					"path":           "a.go",
					"lines":          "1",
					"symbol":         "fnA",
					"block_id":       "b1",
					"section_id":     "s1",
					"source_ref":     "ref1",
					"verified":       true,
					"severity":       "P1",
					"claim":          "c0",
					"detail":         "d0",
					"explanation":    "e0",
					"root_cause":     "rc0",
					"recommendation": "rec0",
					"evidence":       []any{"ev0", map[string]any{"note": "n0", "source_ref": "sr0", "owner": "x"}},
					"meta":           map[string]any{"owner": "甲组", "count": 3, "note": "不应进入白名单"},
					"owner":          "顶层负责人",
					"custom_tag":     "tag-1",
				},
			},
		}
		leaves := crossFieldRewriteScope{}.leaves(draft, nil)
		got := make([]string, 0, len(leaves))
		for k := range leaves {
			got = append(got, k)
		}
		sort.Strings(got)
		want := []string{
			"findings[0].claim",
			"findings[0].detail",
			"findings[0].evidence[0]",
			"findings[0].evidence[1].note",
			"findings[0].explanation",
			"findings[0].recommendation",
			"findings[0].root_cause",
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("scope leaves mismatch:\n got %v\nwant %v", got, want)
		}
	})
}

// TestV0316CleanR4_MixedPatchMutatedAnchorWholeBatchRejected reproduces Astra
// r3 Blocker 3 across all 8 (round 1/2 x 4 mutated locked anchor) combinations
// and confirms:
// (1) Any substantive mutation/clearing/fabrication of a locked anchor key
//
//	mixed with valid narrative patches rejects the ENTIRE batch immediately
//	with anchor_mutated.
//
// (2) Unchanged verbatim echoes of locked anchor keys alongside valid narrative
//
//	patches continue to be ignored and pass cleanly in both rounds.
func TestV0316CleanR4_MixedPatchMutatedAnchorWholeBatchRejected(t *testing.T) {
	mutatedCases := []struct {
		name  string
		key   string
		value any
	}{
		{name: "mutated_symbol", key: "findings[1].symbol", value: "newName"},
		{name: "cleared_pointer_symbol", key: "/findings/1/symbol", value: ""},
		{name: "fabricated_dotted_block_id", key: "findings.1.block_id", value: "newBlock"},
		{name: "mutated_numeric_lines", key: "findings[1].lines", value: 3},
	}

	for _, round := range []int{1, 2} {
		for _, tc := range mutatedCases {
			t.Run("round"+string(rune('0'+round))+"/"+tc.name, func(t *testing.T) {
				_, _, gate, draft := crossFieldFixture(t)
				fb := gate.InspectJSON(draft).RewriteFeedback()
				var calls atomic.Int32
				client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
					calls.Add(1)
					return llm.CompletionResponse{Content: mustJSON(t, map[string]any{
						"patches": map[string]any{
							"findings[1].claim": "配额校验覆盖十项核心配额与窗口控制参数，并在进入批处理前完成前置检查。",
							"findings[2].claim": "批处理分发按槽位与隔离围栏顺序完成最终落盘审计。",
							tc.key:              tc.value,
						},
					})}, nil
				}}
				w := NewWorker(config.Default(), nil, nil, client, nil)
				out, err := w.rewriteBlockedPayload(context.Background(), "primary", redaction.RewriteRequest{
					Round: round, MaxTokens: 4096, Draft: draft, Feedback: fb, Gate: gate,
				})
				if out != nil {
					t.Fatalf("round %d %s: mutated anchor mixed patch must return nil payload, got %+v", round, tc.name, out)
				}
				if !errors.Is(err, ErrRewriteFormat) || redaction.RewriteFormatReason(err) != "anchor_mutated" {
					t.Fatalf("round %d %s: want anchor_mutated, got err=%v", round, tc.name, err)
				}
				if calls.Load() != 1 {
					t.Fatalf("round %d %s: mixed patch anchor_mutated must abort batch immediately on call 1, got %d calls", round, tc.name, calls.Load())
				}
			})
		}

		// Positive control: unchanged anchor echoes alongside valid claims pass.
		t.Run("round"+string(rune('0'+round))+"/unchanged_anchor_echo_passes", func(t *testing.T) {
			_, _, gate, draft := crossFieldFixture(t)
			fb := gate.InspectJSON(draft).RewriteFeedback()
			client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
				return llm.CompletionResponse{Content: mustJSON(t, map[string]any{
					"patches": map[string]any{
						"findings[1].claim":  "配额校验覆盖十项核心配额与窗口控制参数，并在进入批处理前完成前置检查。",
						"findings[2].claim":  "批处理分发按槽位与隔离围栏顺序完成最终落盘审计。",
						"findings[1].symbol": "kiloEpoch",
						"/findings/2/symbol": "dispatchLedgerBatch",
						"$.findings[1].path": "internal/ledger/reconcile.go",
						"findings.2.lines":   "6",
					},
				})}, nil
			}}
			w := NewWorker(config.Default(), nil, nil, client, nil)
			out, err := w.rewriteBlockedPayload(context.Background(), "primary", redaction.RewriteRequest{
				Round: round, MaxTokens: 4096, Draft: draft, Feedback: fb, Gate: gate,
			})
			if err != nil {
				t.Fatalf("round %d unchanged anchor echo should pass, got err=%v", round, err)
			}
			assertCrossFieldAnchorsIntact(t, draft, out)
			if !gate.InspectJSON(out).Passed {
				t.Fatalf("round %d unchanged anchor echo output failed frozen gate", round)
			}
		})
	}

	// Bare direct-map mixed patch (without {"patches":...} wrapper) carrying a
	// mutated locked anchor must also reject whole batch with anchor_mutated.
	t.Run("bare_map_mixed_patch_mutated_anchor_rejected", func(t *testing.T) {
		_, _, gate, draft := crossFieldFixture(t)
		fb := gate.InspectJSON(draft).RewriteFeedback()
		client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
			return llm.CompletionResponse{Content: mustJSON(t, map[string]any{
				"findings[1].claim":  "配额校验覆盖十项核心配额与窗口控制参数，并在进入批处理前完成前置检查。",
				"findings[2].claim":  "批处理分发按槽位与隔离围栏顺序完成最终落盘审计。",
				"findings[1].symbol": "newName",
			})}, nil
		}}
		w := NewWorker(config.Default(), nil, nil, client, nil)
		out, err := w.rewriteBlockedPayload(context.Background(), "primary", redaction.RewriteRequest{
			Round: 1, MaxTokens: 4096, Draft: draft, Feedback: fb, Gate: gate,
		})
		if out != nil || !errors.Is(err, ErrRewriteFormat) || redaction.RewriteFormatReason(err) != "anchor_mutated" {
			t.Fatalf("bare-map mixed patch with mutated anchor must return anchor_mutated, got out=%v err=%v", out, err)
		}
	})
}

// TestV0316CleanR4_DocPromptSingleSentenceDiffAndNonDocZeroDrift asserts that
// all non-doc first-round prompts match v0.3.15 (4aa7d1f0) byte-for-byte, while
// agent doc differs ONLY in the single replaced incremental edit summary clause.
func TestV0316CleanR4_DocPromptSingleSentenceDiffAndNonDocZeroDrift(t *testing.T) {
	const (
		oldClause = "An incremental edit summary is the deliverable, not a receipt: per changed section give the conclusion and the actual change skeleton (status labels, key decisions, table dimensions, the flow points each card shows); count cards in the host caliber"
		newClause = "An incremental edit summary is the deliverable, not a receipt: for each changed section map every topic, entry, decision, metric, risk, or concrete action you changed to its abstract conclusion with its section_id or registered source_ref, always in your own words and never copied from protected or reference passages; a bare skeleton or tally is not enough; count cards in the host caliber"
	)

	parentDir, repoDir := initReceiptRepo(t)
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{parentDir}
	cfg.Domains.RepoRefs = map[string]string{"repo_main": repoDir}
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{
		"http_pool": {Kind: "openai_compatible", Endpoint: "https://example.invalid", Model: "m", MaxTokens: 2048},
		"agent_pool": {
			Kind:                "worktree_agent",
			Mode:                "worktree_agent",
			Endpoint:            "https://example.invalid",
			Model:               "m",
			MaxTokens:           4096,
			AgentTimeoutMode:    config.AgentTimeoutModeWall,
			AgentTimeoutSeconds: 300,
		},
	}

	var docSys string
	client := &v0316CleanAgentStub{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		docSys = req.SystemPrompt
		return llm.CompletionResponse{
			Content: `{"status":"OK","summary":"单轮完成","findings":[],"gaps":[]}`,
			Agent:   &llm.AgentRun{Turns: 1, ModelRequests: 1},
		}, nil
	}}
	exec := &defaultSessionExecutor{cfg: cfg, repo: repokernel.New(cfg, nil), llm: client}
	req := mcp.SidecarWorkerRequest{
		Mode: "doc", AssetRef: "doc_main", AssetType: "doc",
		Pool: "agent_pool", TaskBrief: "检查",
	}
	if _, _, err := exec.runDocAgentInWorkspace(context.Background(), req, t.TempDir(), nil, nil, nil, 0, nil); err != nil {
		t.Fatalf("runDocAgentInWorkspace: %v", err)
	}
	if strings.Contains(docSys, "actual change skeleton") || strings.Contains(docSys, oldClause) {
		t.Fatalf("doc prompt still contains removed skeleton guidance")
	}
	if strings.Count(docSys, newClause) != 1 {
		t.Fatalf("doc prompt must contain exact new mapping clause once, got count=%d", strings.Count(docSys, newClause))
	}
	restored := strings.Replace(docSys, newClause, oldClause, 1)
	if len(restored) != 9387 {
		t.Fatalf("replacing new clause back to v0.3.15 clause gave len=%d want 9387", len(restored))
	}
}
