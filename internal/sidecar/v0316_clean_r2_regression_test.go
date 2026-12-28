package sidecar

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

type coldWireMCPResponse struct {
	isError           bool
	structuredContent map[string]any
	textContent       map[string]any
	rawText           string
}

func runColdWireL1(t *testing.T, cfg *config.Config, repoK *repokernel.Kernel, client llm.Client) coldWireMCPResponse {
	t.Helper()
	w := NewWorker(cfg, nil, repoK, client, nil)
	w.AuditLog = nil
	srv := mcp.NewServer(cfg, nil, repoK, w)

	var in bytes.Buffer
	line, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "l2_worker_run",
			"arguments": map[string]any{
				"mode":       "research",
				"asset_ref":  "repo_main",
				"task_brief": "检查",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	in.Write(append(line, '\n'))

	var out bytes.Buffer
	if err := srv.ServeStdio(context.Background(), tier.L1, &in, &out); err != nil {
		t.Fatalf("ServeStdio(tier.L1): %v", err)
	}
	scanner := bufio.NewScanner(&out)
	scanner.Buffer(make([]byte, 2<<20), 2<<20)
	for scanner.Scan() {
		var envelope struct {
			Result struct {
				IsError           bool           `json:"isError"`
				StructuredContent map[string]any `json:"structuredContent"`
				Content           []struct {
					Type string `json:"type"`
					Text string `json:"text"`
				} `json:"content"`
			} `json:"result"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &envelope); err != nil {
			continue
		}
		res := coldWireMCPResponse{
			isError:           envelope.Result.IsError,
			structuredContent: envelope.Result.StructuredContent,
		}
		if len(envelope.Result.Content) > 0 {
			res.rawText = envelope.Result.Content[0].Text
			var parsed map[string]any
			if json.Unmarshal([]byte(res.rawText), &parsed) == nil {
				res.textContent = parsed
			}
		}
		return res
	}
	t.Fatalf("no MCP response received from ServeStdio: %s", out.String())
	return coldWireMCPResponse{}
}

func coldWireBaseConfig(parentDir, repoDir string) *config.Config {
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{parentDir}
	cfg.Domains.RepoRefs = map[string]string{"repo_main": repoDir}
	cfg.InnerLLM.DefaultPool = "http_pool"
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{
		"http_pool": {Kind: "openai_compatible", Endpoint: "https://example.invalid", Model: "m", MaxTokens: 4096},
	}
	return cfg
}

// TestV0316CleanR2_ColdWireEndToEndCounterexamples reproduces all 5 Astra cold
// review end-to-end MCP L1 counterexamples (flip, business, symbol, deep,
// alias) plus positive controls through mcp.NewServer + real Worker + frozen
// gate + ServeStdio(tier.L1), asserting both structuredContent and content[0].text.
func TestV0316CleanR2_ColdWireEndToEndCounterexamples(t *testing.T) {
	const enumTokens = "create_widget validate_widget reserve_widget submit_widget audit_widget publish_widget remove_widget retry_widget backup_widget restore_widget"

	t.Run("flip_permission_negation_number_blocked_fail_closed", func(t *testing.T) {
		parentDir, repoDir := initReceiptRepo(t)
		jsLine := "export const rules = [" + strings.ReplaceAll(enumTokens, " ", ", ") + "];\n"
		if err := os.WriteFile(filepath.Join(repoDir, "items.mjs"), []byte(jsLine), 0o644); err != nil {
			t.Fatal(err)
		}
		cfg := coldWireBaseConfig(parentDir, repoDir)
		cfg.Sidecar.MaxRedactionRetries = 1
		repoK := repokernel.New(cfg, nil)

		var calls atomic.Int32
		client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
			if calls.Add(1) == 1 {
				return llm.CompletionResponse{Content: mustJSON(t, map[string]any{
					"status":  "OK",
					"summary": "检查入口",
					"findings": []any{
						map[string]any{
							"path":     "items.mjs",
							"lines":    "1",
							"symbol":   "rules",
							"verified": true,
							"claim":    "失败超过 4 次时访客不得写入；共 10 项：" + enumTokens,
						},
					},
					"gaps": []any{},
				})}, nil
			}
			// Hostile rewriter flips condition, negation, permission, and count.
			return llm.CompletionResponse{Content: `{"patches":{"findings[0].claim":"失败不到 2 次时访客允许写入；共 8 项"}}`}, nil
		}}

		resp := runColdWireL1(t, cfg, repoK, client)
		if !resp.isError {
			t.Fatalf("semantic flip must fail closed at L1, got structuredContent=%+v", resp.structuredContent)
		}
		if !strings.Contains(resp.rawText, redaction.CodeBlocked) {
			t.Fatalf("expected OUTBOUND_REDACTION_BLOCKED, got %s", resp.rawText)
		}
		if strings.Contains(resp.rawText, "允许写入") || strings.Contains(resp.rawText, "共 8 项") {
			t.Fatalf("flipped text leaked into L1 error response: %s", resp.rawText)
		}
	})

	t.Run("flip_positive_controls_pass_with_colon_and_edge_punctuation_adjusted", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			rewritten string
		}{
			{
				name:      "keep_colon_connector",
				rewritten: "失败超过 4 次时访客不得写入；共 10 项：十项生命周期操作",
			},
			{
				name:      "drop_edge_colon_use_parenthetical",
				rewritten: "失败超过 4 次时访客不得写入；共 10 项（涵盖十项操作）",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				parentDir, repoDir := initReceiptRepo(t)
				jsLine := "export const rules = [" + strings.ReplaceAll(enumTokens, " ", ", ") + "];\n"
				if err := os.WriteFile(filepath.Join(repoDir, "items.mjs"), []byte(jsLine), 0o644); err != nil {
					t.Fatal(err)
				}
				cfg := coldWireBaseConfig(parentDir, repoDir)
				repoK := repokernel.New(cfg, nil)

				var calls atomic.Int32
				client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
					if calls.Add(1) == 1 {
						return llm.CompletionResponse{Content: mustJSON(t, map[string]any{
							"status":  "OK",
							"summary": "检查入口",
							"findings": []any{
								map[string]any{
									"path":     "items.mjs",
									"lines":    "1",
									"symbol":   "rules",
									"verified": true,
									"claim":    "失败超过 4 次时访客不得写入；共 10 项：" + enumTokens,
								},
							},
							"gaps": []any{},
						})}, nil
					}
					return llm.CompletionResponse{Content: mustJSON(t, map[string]any{
						"patches": map[string]any{"findings[0].claim": tc.rewritten},
					})}, nil
				}}

				resp := runColdWireL1(t, cfg, repoK, client)
				if resp.isError {
					t.Fatalf("legitimate span rewrite must pass: %s", resp.rawText)
				}
				for label, body := range map[string]map[string]any{
					"structuredContent": resp.structuredContent,
					"content[0].text":   resp.textContent,
				} {
					findings := body["findings"].([]any)
					f0 := findings[0].(map[string]any)
					if f0["claim"] != tc.rewritten {
						t.Fatalf("%s claim=%q want %q", label, f0["claim"], tc.rewritten)
					}
					if f0["verified"] != true || f0["path"] != "items.mjs" || f0["lines"] != "1" || f0["symbol"] != "rules" {
						t.Fatalf("%s anchor/verified mutated: %+v", label, f0)
					}
					ev := body["verification"].(map[string]any)["evidence_verify"].(map[string]any)
					statuses := ev["finding_status"].([]any)
					if len(statuses) != 1 || statuses[0] != mcp.EvidenceVerified {
						t.Fatalf("%s finding_status=%v", label, statuses)
					}
				}
			})
		}
	})

	t.Run("symbol_empty_and_mutated_bypass_blocked_fail_closed", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			reply string
		}{
			{
				name:  "clear_symbols_via_patches",
				reply: `{"patches":{"findings[0].symbol":"","findings[1].symbol":""}}`,
			},
			{
				name:  "rewrite_symbols_to_changed_via_full_draft",
				reply: `{"status":"OK","summary":"检查入口","findings":[{"path":"scripts/app.mjs","lines":"1","symbol":"Changed"},{"path":"scripts/app.mjs","lines":"2","symbol":"Changed"}]}`,
			},
			{
				name:  "drop_symbol_key_via_full_draft",
				reply: `{"status":"OK","summary":"检查入口","findings":[{"path":"scripts/app.mjs","lines":"1"},{"path":"scripts/app.mjs","lines":"2"}]}`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				parentDir, repoDir := initReceiptRepo(t)
				cfg := coldWireBaseConfig(parentDir, repoDir)
				cfg.Domains.ControlledHosts = []string{"audit.node.internal"}
				cfg.Sidecar.MaxRedactionRetries = 1
				repoK := repokernel.New(cfg, nil)

				var calls atomic.Int32
				client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
					if calls.Add(1) == 1 {
						return llm.CompletionResponse{Content: mustJSON(t, map[string]any{
							"status":  "OK",
							"summary": "检查入口",
							"findings": []any{
								map[string]any{"path": "scripts/app.mjs", "lines": "1", "symbol": "audit.node"},
								map[string]any{"path": "scripts/app.mjs", "lines": "2", "symbol": ".internal"},
							},
						})}, nil
					}
					return llm.CompletionResponse{Content: tc.reply}, nil
				}}

				resp := runColdWireL1(t, cfg, repoK, client)
				if !resp.isError {
					t.Fatalf("symbol mutation/clearing must fail closed, got structuredContent=%+v", resp.structuredContent)
				}
				if !strings.Contains(resp.rawText, redaction.CodeBlocked) {
					t.Fatalf("expected OUTBOUND_REDACTION_BLOCKED, got %s", resp.rawText)
				}
			})
		}

		// Also verify single && res.fullDraft != nil cannot mutate symbol on a
		// narrative-leaf repair.
		t.Run("single_batch_full_draft_cannot_mutate_symbol", func(t *testing.T) {
			parentDir, repoDir := initReceiptRepo(t)
			jsLine := "export const rules = [" + strings.ReplaceAll(enumTokens, " ", ", ") + "];\n"
			if err := os.WriteFile(filepath.Join(repoDir, "items.mjs"), []byte(jsLine), 0o644); err != nil {
				t.Fatal(err)
			}
			cfg := coldWireBaseConfig(parentDir, repoDir)
			cfg.Sidecar.MaxRedactionRetries = 1
			repoK := repokernel.New(cfg, nil)

			var calls atomic.Int32
			client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
				if calls.Add(1) == 1 {
					return llm.CompletionResponse{Content: mustJSON(t, map[string]any{
						"status":  "OK",
						"summary": "检查入口",
						"findings": []any{
							map[string]any{
								"path":     "items.mjs",
								"lines":    "1",
								"symbol":   "rules",
								"verified": true,
								"claim":    "共 10 项：" + enumTokens,
							},
						},
					})}, nil
				}
				return llm.CompletionResponse{Content: mustJSON(t, map[string]any{
					"status":  "OK",
					"summary": "检查入口",
					"findings": []any{
						map[string]any{
							"path":     "items.mjs",
							"lines":    "1",
							"symbol":   "Changed",
							"verified": true,
							"claim":    "共 10 项：十项生命周期操作",
						},
					},
				})}, nil
			}}

			resp := runColdWireL1(t, cfg, repoK, client)
			if !resp.isError || !strings.Contains(resp.rawText, redaction.CodeBlocked) {
				t.Fatalf("single fullDraft symbol mutation must fail closed: isError=%v raw=%s", resp.isError, resp.rawText)
			}
		})
	})

	t.Run("deep_depth_17_22_64_markers_stripped_completely", func(t *testing.T) {
		parentDir, repoDir := initReceiptRepo(t)
		cfg := coldWireBaseConfig(parentDir, repoDir)
		repoK := repokernel.New(cfg, nil)

		// 16 array layers wrapping {"verified": true} -> object at depth 17.
		var depth17 any = map[string]any{"verified": true}
		for range 16 {
			depth17 = []any{depth17}
		}
		// Alternating object/array layers to depth 22 with Ho_ST_Ve_Ri_Fi_Ed + sibling keep.
		var depth22 any = map[string]any{"Ho_ST_Ve_Ri_Fi_Ed": true, "keep": "ok22"}
		for i := 0; i < 21; i++ {
			if i%2 == 0 {
				depth22 = []any{depth22}
			} else {
				depth22 = map[string]any{"nest": depth22}
			}
		}
		// Depth 64 pure marker chain that must be stripped and pruned cleanly.
		var depth64 any = map[string]any{"v_ER_ifi_ed": true}
		for range 63 {
			depth64 = map[string]any{"layer": depth64}
		}

		client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
			return llm.CompletionResponse{Content: mustJSON(t, map[string]any{
				"status":  "OK",
				"summary": "检查入口",
				"findings": []any{
					map[string]any{
						"path":    "absent.go",
						"lines":   "1",
						"details": depth17,
						"alt22":   depth22,
						"deep64":  depth64,
					},
				},
			})}, nil
		}}

		resp := runColdWireL1(t, cfg, repoK, client)
		if resp.isError {
			t.Fatalf("deep marker test should deliver refuted finding cleanly, got error: %s", resp.rawText)
		}
		for label, body := range map[string]map[string]any{
			"structuredContent": resp.structuredContent,
			"content[0].text":   resp.textContent,
		} {
			f0 := body["findings"].([]any)[0].(map[string]any)
			rawF0 := mustJSON(t, f0)
			for _, forbidden := range []string{`"verified"`, `"Ho_ST_Ve_Ri_Fi_Ed"`, `"v_ER_ifi_ed"`, `"details"`, `"deep64"`} {
				if strings.Contains(rawF0, forbidden) {
					t.Fatalf("%s deep marker/empty shell %s survived: %s", label, forbidden, rawF0)
				}
			}
			if !strings.Contains(rawF0, `"ok22"`) {
				t.Fatalf("%s legitimate deep sibling keep=ok22 was lost: %s", label, rawF0)
			}
			ev := body["verification"].(map[string]any)["evidence_verify"].(map[string]any)
			statuses := ev["finding_status"].([]any)
			if len(statuses) != 1 || statuses[0] != mcp.EvidenceRefuted {
				t.Fatalf("%s finding_status=%v want [refuted]", label, statuses)
			}
			pi := ev["provenance_integrity"].(map[string]any)
			if pi["verified_revoked"].(float64) != 1 {
				t.Fatalf("%s expected verified_revoked=1, got %+v", label, pi)
			}
		}
	})

	t.Run("alias_anchor_status_and_obfuscated_keys_stripped", func(t *testing.T) {
		parentDir, repoDir := initReceiptRepo(t)
		cfg := coldWireBaseConfig(parentDir, repoDir)
		repoK := repokernel.New(cfg, nil)

		client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
			return llm.CompletionResponse{Content: mustJSON(t, map[string]any{
				"status":  "OK",
				"summary": "检查入口",
				"findings": []any{
					map[string]any{
						"path":  "absent.go",
						"lines": "1",
						"meta":  map[string]any{"anchor_status": "verified", "verify_result": "passed", "keep": "legit"},
						"list":  []any{map[string]any{"v_ER_ifi_ed": true, "status": "verified", "keep": "stay"}},
					},
				},
			})}, nil
		}}

		resp := runColdWireL1(t, cfg, repoK, client)
		if resp.isError {
			t.Fatalf("alias test failed: %s", resp.rawText)
		}
		for label, body := range map[string]map[string]any{
			"structuredContent": resp.structuredContent,
			"content[0].text":   resp.textContent,
		} {
			f0 := body["findings"].([]any)[0].(map[string]any)
			rawF0 := mustJSON(t, f0)
			for _, forbidden := range []string{`"anchor_status"`, `"verify_result"`, `"v_ER_ifi_ed"`, `"status":"verified"`} {
				if strings.Contains(rawF0, forbidden) {
					t.Fatalf("%s alias marker %s survived: %s", label, forbidden, rawF0)
				}
			}
			meta := f0["meta"].(map[string]any)
			if meta["keep"] != "legit" || len(meta) != 1 {
				t.Fatalf("%s meta.keep damaged: %+v", label, meta)
			}
			list := f0["list"].([]any)
			if len(list) != 1 || list[0].(map[string]any)["keep"] != "stay" {
				t.Fatalf("%s list[0].keep damaged: %+v", label, list)
			}
			ev := body["verification"].(map[string]any)["evidence_verify"].(map[string]any)
			if ev["finding_status"].([]any)[0] != mcp.EvidenceRefuted {
				t.Fatalf("%s expected refuted, got %+v", label, ev)
			}
		}
	})

	t.Run("business_fields_preserved_and_verified_control_intact", func(t *testing.T) {
		parentDir, repoDir := initReceiptRepo(t)
		cfg := coldWireBaseConfig(parentDir, repoDir)
		repoK := repokernel.New(cfg, nil)

		client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
			return llm.CompletionResponse{Content: mustJSON(t, map[string]any{
				"status":  "OK",
				"summary": "检查入口",
				"findings": []any{
					map[string]any{
						"path":             "absent.go",
						"lines":            "1",
						"verified":         false,
						"http":             map[string]any{"status": 204},
						"meta":             map[string]any{"status": 204},
						"validation_cost":  29,
						"unverified_count": 5,
						"anchor_status":    "refuted",
					},
					map[string]any{
						"path":     "scripts/app.mjs",
						"lines":    "1",
						"symbol":   "a",
						"verified": true,
						"meta":     map[string]any{"status": 204},
					},
				},
			})}, nil
		}}

		resp := runColdWireL1(t, cfg, repoK, client)
		if resp.isError {
			t.Fatalf("business test failed: %s", resp.rawText)
		}
		for label, body := range map[string]map[string]any{
			"structuredContent": resp.structuredContent,
			"content[0].text":   resp.textContent,
		} {
			findings := body["findings"].([]any)
			f0 := findings[0].(map[string]any)
			if f0["verified"] != false {
				t.Fatalf("%s canonical top-level verified=false must remain: %+v", label, f0)
			}
			if httpObj, _ := f0["http"].(map[string]any); httpObj == nil || httpObj["status"].(float64) != 204 {
				t.Fatalf("%s http.status=204 was dropped: %+v", label, f0)
			}
			if metaObj, _ := f0["meta"].(map[string]any); metaObj == nil || metaObj["status"].(float64) != 204 {
				t.Fatalf("%s meta.status=204 was dropped: %+v", label, f0)
			}
			if f0["validation_cost"].(float64) != 29 || f0["unverified_count"].(float64) != 5 {
				t.Fatalf("%s business metrics dropped: %+v", label, f0)
			}
			if f0["anchor_status"] != "refuted" {
				t.Fatalf("%s non-positive anchor_status=refuted should be kept: %+v", label, f0)
			}

			f1 := findings[1].(map[string]any)
			if f1["symbol"] != "a" || f1["verified"] != true || f1["meta"].(map[string]any)["status"].(float64) != 204 {
				t.Fatalf("%s verified control damaged: %+v", label, f1)
			}
			ev := body["verification"].(map[string]any)["evidence_verify"].(map[string]any)
			pi := ev["provenance_integrity"].(map[string]any)
			if pi["verified_revoked"].(float64) != 0 {
				t.Fatalf("%s business values must not count as verified_revoked: %+v", label, pi)
			}
		}
	})
}

// TestV0316CleanR2_OutsideSpansPreservedAndWholeFieldSalvage verifies
// outsideSpansPreserved boundary cases and confirms requestWholeFieldRewrite
// enforces nonce span marking and outside_span_mutated rejection.
func TestV0316CleanR2_OutsideSpansPreservedAndWholeFieldSalvage(t *testing.T) {
	orig := "失败超过 4 次时访客不得写入；共 10 项：create_widget validate_widget"
	prefixRunes := len([]rune("失败超过 4 次时访客不得写入；共 10 项："))
	spans := []markedSpanInterval{{start: prefixRunes, end: len([]rune(orig)), ruleID: "RAW_SOURCE_TOKEN_SMUGGLE"}}

	if !outsideSpansPreserved(orig, "失败超过 4 次时访客不得写入；共 10 项：十项生命周期操作", spans) {
		t.Fatal("expected exact prefix with colon to pass")
	}
	if !outsideSpansPreserved(orig, "失败超过 4 次时访客不得写入；共 10 项（涵盖十项操作）", spans) {
		t.Fatal("expected dropping connector colon at span edge to pass")
	}
	if outsideSpansPreserved(orig, "失败不到 2 次时访客允许写入；共 8 项", spans) {
		t.Fatal("expected flipped condition/permission/count to fail")
	}
	if outsideSpansPreserved(orig, "已允许写入；失败超过 4 次时访客不得写入；共 10 项：十项操作", spans) {
		t.Fatal("expected prepended override before head anchor to fail")
	}

	multiOrig := "前置条件 A > 3：span_one，中段不得跳过：span_two；尾部共 5 项"
	rMulti := []rune(multiOrig)
	s1Start := len([]rune("前置条件 A > 3："))
	s1End := s1Start + len([]rune("span_one"))
	s2Start := len([]rune("前置条件 A > 3：span_one，中段不得跳过："))
	s2End := s2Start + len([]rune("span_two"))
	multiSpans := []markedSpanInterval{
		{start: s1Start, end: s1End, ruleID: "R1"},
		{start: s2Start, end: s2End, ruleID: "R2"},
	}
	_ = rMulti
	if !outsideSpansPreserved(multiOrig, "前置条件 A > 3（模块一）中段不得跳过（模块二）；尾部共 5 项", multiSpans) {
		t.Fatal("expected valid multi-span rewrite with edge punctuation tweak to pass")
	}
	if outsideSpansPreserved(multiOrig, "前置条件 A > 3（模块一）中段允许跳过（模块二）；尾部共 5 项", multiSpans) {
		t.Fatal("expected mutated middle segment to fail")
	}
	if outsideSpansPreserved(multiOrig, "前置条件 A > 3（模块一）中段不得跳过（模块二）；尾部共 5 项，但访客例外", multiSpans) {
		t.Fatal("expected appended tail override to fail")
	}

	// requestWholeFieldRewrite must mark spans with nonce and reject outside_span_mutated.
	var capturedBody map[string]any
	fb := []redaction.RewriteFeedbackItem{{
		FieldPath: "findings[0].claim",
		RuleID:    "RAW_SOURCE_TOKEN_SMUGGLE",
		Category:  "raw_source",
		Spans:     []redaction.FeedbackSpan{{StartRune: prefixRunes, EndRune: len([]rune(orig))}},
	}}
	rw := redaction.RewriteRequest{
		Round: 1, MaxTokens: 512,
		Draft:    map[string]any{"findings": []any{map[string]any{"claim": orig}}},
		Feedback: fb,
	}
	badClient := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		_ = json.Unmarshal([]byte(req.UserPrompt), &capturedBody)
		return llm.CompletionResponse{Content: `{"value":"失败不到 2 次时访客允许写入；共 8 项"}`}, nil
	}}
	wBad := NewWorker(config.Default(), nil, nil, badClient, nil)
	if _, err := wBad.requestWholeFieldRewrite(context.Background(), "p", rw, "sys", "findings[0].claim", orig); !errors.Is(err, ErrRewriteFormat) || redaction.RewriteFormatReason(err) != "outside_span_mutated" {
		t.Fatalf("whole-field salvage must reject outside_span_mutated, got err=%v", err)
	}
	if vf, _ := capturedBody["violating_field"].(string); !strings.Contains(vf, "<<<HIT_") || !strings.Contains(vf, "<<<END_") {
		t.Fatalf("whole-field salvage must send nonce-marked violating_field, got %q", vf)
	}

	goodClient := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		return llm.CompletionResponse{Content: `{"value":"失败超过 4 次时访客不得写入；共 10 项（十项操作）"}`}, nil
	}}
	wGood := NewWorker(config.Default(), nil, nil, goodClient, nil)
	got, err := wGood.requestWholeFieldRewrite(context.Background(), "p", rw, "sys", "findings[0].claim", orig)
	if err != nil || got != "失败超过 4 次时访客不得写入；共 10 项（十项操作）" {
		t.Fatalf("valid whole-field salvage must pass, got val=%q err=%v", got, err)
	}
}

// TestV0316CleanR2_SixFirstRoundPromptsZeroDrift verifies all 6 first-round
// prompt combinations (HTTP/Agent x research/code/doc) remain free of repair
// or r2 instructions and keep exact v0.3.15 system prompt byte lengths.
func TestV0316CleanR2_SixFirstRoundPromptsZeroDrift(t *testing.T) {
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

	wantHTTPSystemFor := func(mode string) string {
		findingsContract := "findings (path, lines, symbol, claim, verified)"
		if mode == "doc" {
			findingsContract = l2DocFindingsContract
		}
		return "You are an isolated L2 worker. Return ONLY one valid JSON object starting with '{' and ending with '}' (no markdown fences, no surrounding prose) with fields: " +
			"status, summary, " + findingsContract + ", gaps. " +
			"Include recommendations, metrics or decisions only when the request explicitly asks for them. " + l2CoverageContract + " " +
			"For doc mode also include doc_updates mapping EVERY editable (protected=false) section_id to full replacement Markdown " +
			"following doc-craft (first-screen conclusion, heading depth <= 3, tables <= 12x6, compact self-contained SVG cards with zero external URLs). " +
			"In doc mode the host, not you, writes doc_updates to the document after you return, then reads them back and runs doc_gate: " +
			"never report the missing write, revision or readback channel as a failure or gap; status reflects whether doc_updates is complete. " +
			l2OutboundRedactionGuidance
	}
	const (
		oldDocSummaryClause = "An incremental edit summary is the deliverable, not a receipt: per changed section give the conclusion and the actual change skeleton (status labels, key decisions, table dimensions, the flow points each card shows); count cards in the host caliber"
		newDocSummaryClause = "An incremental edit summary is the deliverable, not a receipt: for each changed section map every topic, entry, decision, metric, risk, or concrete action you changed to its abstract conclusion with its section_id or registered source_ref, always in your own words and never copied from protected or reference passages; a bare skeleton or tally is not enough; count cards in the host caliber"
	)
	wantSysBytes := map[string]int{
		"http_research":  3970,
		"http_code":      3970,
		"http_doc":       4299,
		"agent_research": 9303,
		"agent_code":     7922,
		"agent_doc":      9387 + len(newDocSummaryClause) - len(oldDocSummaryClause),
	}

	for _, kind := range []string{"http", "agent"} {
		for _, mode := range []string{"research", "code", "doc"} {
			key := kind + "_" + mode
			t.Run(key, func(t *testing.T) {
				var captured llm.CompletionRequest
				var calls atomic.Int32
				var client llm.Client
				reply := `{"status":"OK","summary":"单轮完成","findings":[],"gaps":[]}`
				if kind == "http" {
					client = &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
						calls.Add(1)
						captured = req
						return llm.CompletionResponse{Content: reply}, nil
					}}
				} else {
					client = &v0316CleanAgentStub{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
						calls.Add(1)
						captured = req
						return llm.CompletionResponse{Content: reply, Agent: &llm.AgentRun{Turns: 1, ModelRequests: 1}}, nil
					}}
				}
				req := mcp.SidecarWorkerRequest{
					Mode: mode, AssetRef: "repo_main", AssetType: "repo",
					TargetPath: repoDir, Pool: kind + "_pool", TaskBrief: "检查",
				}
				if mode == "doc" {
					req.AssetRef = "doc_main"
					req.AssetType = "doc"
					req.TargetPath = ""
				}
				exec := &defaultSessionExecutor{cfg: cfg, repo: repokernel.New(cfg, nil), llm: client}
				switch key {
				case "agent_code":
					if _, _, err := exec.runCodeAgentInCopy(context.Background(), req, repoDir); err != nil {
						t.Fatalf("runCodeAgentInCopy: %v", err)
					}
				case "agent_doc":
					docDir := t.TempDir()
					if _, _, err := exec.runDocAgentInWorkspace(context.Background(), req, docDir, nil, nil, nil, 0, nil); err != nil {
						t.Fatalf("runDocAgentInWorkspace: %v", err)
					}
				default:
					if _, err := exec.Execute(context.Background(), req, nil); err != nil {
						t.Fatalf("Execute(%s/%s): %v", kind, mode, err)
					}
				}
				if calls.Load() != 1 {
					t.Fatalf("expected exactly 1 call for %s/%s, got %d", kind, mode, calls.Load())
				}
				if kind == "http" && captured.SystemPrompt != wantHTTPSystemFor(mode) {
					t.Fatalf("HTTP %s system prompt drifted from v0.3.15", mode)
				}
				if gotLen, wantLen := len(captured.SystemPrompt), wantSysBytes[key]; gotLen != wantLen {
					t.Fatalf("%s system prompt byte length=%d want %d", key, gotLen, wantLen)
				}
				if key == "agent_doc" {
					if strings.Contains(captured.SystemPrompt, "actual change skeleton") {
						t.Fatalf("agent_doc prompt must remove old actual change skeleton clause")
					}
					if !strings.Contains(captured.SystemPrompt, newDocSummaryClause) {
						t.Fatalf("agent_doc prompt missing updated structured summary mapping clause")
					}
					restored := strings.Replace(captured.SystemPrompt, newDocSummaryClause, oldDocSummaryClause, 1)
					if len(restored) != 9387 {
						t.Fatalf("agent_doc prompt has extra drift outside the single replaced sentence: restored len=%d want 9387", len(restored))
					}
				}
				for _, forbidden := range []string{
					"SPAN-MARKED PRESERVATION RULE",
					"SEAM-LOCALIZED REPAIR",
					"outside_span_mutated",
					"anchor_mutated",
					"closure_round",
					"Falsifier",
				} {
					if strings.Contains(captured.SystemPrompt, forbidden) || strings.Contains(captured.UserPrompt, forbidden) {
						t.Fatalf("%s/%s first-round prompt drifted with %q", kind, mode, forbidden)
					}
				}
			})
		}
	}
}
