package redaction

import (
	"encoding/json"
	"strings"
	"testing"
)

const sampleSource = `export async function waitForVisibleImages(page, deadlineMs, renderReserveMs) {
  const waitBudgetMs = Math.max(0, deadlineMs - Date.now() - renderReserveMs);
  if (waitBudgetMs <= 0) {
    throw new Error('IMAGE_WAIT_TIMEOUT_BUDGET_EXHAUSTED');
  }
  const pendingImages = await page.evaluate(() => Array.from(document.images).filter((img) => !img.complete));
  return { waitBudgetMs, pendingCount: pendingImages.length };
}
`

const sampleDocParagraph = "真机 283ms 内连续 3 次真实并发勾选后仍可正常进入 Order summary 结算页，证伪「正常手速必锁死」，仅定向注入故障时阻断。"

func newTestGate(strictLegacy bool) *Gate {
	return New(Config{
		SourceContents: map[string]string{
			"shot-browser.mjs": sampleSource,
		},
		DocParagraphs: []string{sampleDocParagraph},
		ForbiddenHosts: []string{
			"git.internal.example.com",
			"docs.internal.example.com",
		},
		ForbiddenRawIdentifiers: []string{
			"/srv/workspace/protected-repo",
			"raw_sandbox_doc_999",
			"sandbox-folder",
		},
		StrictLegacySlash: strictLegacy,
	})
}

func TestCJKSlashBoundaryFixesFalsePositivesWhileBlockingRealHostPaths(t *testing.T) {
	gate := newTestGate(false)

	// 1. CJK glued to /ascii/ terms and plain English words like "function" MUST pass.
	allowedTexts := []string{
		"采用默认策略/capture/fail作为回退状态说明",
		"中英文混排如汉字/ascii/词汇不应被误判为宿主机绝对路径",
		"核对图片/loading/error状态切换逻辑与脚本scripts/shot-browser.mjs一致",
		"路由切换/mock/real由配置文件控制，不涉及外部地址",
		"The shared capture function waits for lazy images before taking a screenshot.",
	}
	for _, txt := range allowedTexts {
		if HasHostAbsolutePath(txt) {
			t.Fatalf("expected CJK slash phrase to be allowed, got blocked: %q", txt)
		}
		v := gate.InspectJSON(map[string]any{
			"status":  "OK",
			"summary": txt,
		})
		if !v.Passed {
			t.Fatalf("expected payload with %q to pass, got violations: %+v", txt, v.Violations)
		}
	}

	// 2. Real host/sandbox absolute paths and file:// URLs MUST 100% be blocked,
	//    even when glued directly to CJK characters!
	blockedCases := []struct {
		label string
		text  string
		rule  string
	}{
		{"work_glued_cjk", "查看/work/scripts/shot-browser.mjs定位问题", "HOST_ABS_PATH_DENIED"},
		{"data00_glued_cjk", "位于/data00/srv/repos/demo/main.go", "HOST_ABS_PATH_DENIED"},
		{"home_glued_cjk", "读取/home/devuser/project/file.go", "HOST_ABS_PATH_DENIED"},
		{"etc_glued_cjk", "检查/etc/hosts配置", "HOST_ABS_PATH_DENIED"},
		{"tmp_path", "临时文件落在 /tmp/run-123/out.log", "HOST_ABS_PATH_DENIED"},
		{"custom_abs_after_colon", "路径：/custom/dir/file.txt", "HOST_ABS_PATH_DENIED"},
		{"custom_abs_after_space", "inspect /opt/tools/bin/node next", "HOST_ABS_PATH_DENIED"},
		{"custom_abs_start", "/srv/private/repo/index.ts", "HOST_ABS_PATH_DENIED"},
		{"tilde_home", "查看~/workspace/secret.yaml", "HOST_ABS_PATH_DENIED"},
		{"windows_drive", `see C:\Users\dev\repo\a.go`, "HOST_ABS_PATH_DENIED"},
		{"file_url", "opened file:///etc/passwd in sandbox", "URL_SCHEME_DENIED"},
	}
	for _, tc := range blockedCases {
		v := gate.InspectJSON(map[string]any{
			"status": "OK",
			"findings": []any{
				map[string]any{"claim": tc.text},
			},
		})
		if v.Passed {
			t.Fatalf("case %s (%q): expected block, got pass", tc.label, tc.text)
		}
		foundRule := false
		foundField := false
		for _, viol := range v.Violations {
			if viol.RuleID == tc.rule {
				foundRule = true
			}
			if viol.FieldPath == "findings[0].claim" {
				foundField = true
			}
		}
		if !foundRule || !foundField {
			t.Fatalf("case %s: expected rule=%s on findings[0].claim, got %+v", tc.label, tc.rule, v.Violations)
		}
	}

	// 3. StrictLegacySlash mode flags CJK+/ascii/ with exact field_path so legacy wire auditors stay 0/0.
	strictGate := newTestGate(true)
	v := strictGate.InspectJSON(map[string]any{
		"status": "OK",
		"findings": []any{
			map[string]any{"claim": "干净结论"},
			map[string]any{"claim": "策略/capture/fail 触发回退"},
		},
	})
	if v.Passed {
		t.Fatal("expected StrictLegacySlash to catch CJK+/ascii/ for legacy wire compatibility")
	}
	fb := v.RewriteFeedback()
	if len(fb) != 1 || fb[0].FieldPath != "findings[1].claim" || fb[0].RuleID != "PLAN_A_ABS_PATH_DENIED" {
		t.Fatalf("unexpected strict feedback: %+v", fb)
	}
}

func TestAntiSmugglingRulesAndExactFieldAttribution(t *testing.T) {
	gate := newTestGate(false)

	// Comma-split source code smuggling.
	vComma := gate.InspectJSON(map[string]any{
		"status": "OK",
		"findings": []any{
			map[string]any{
				"claim": "tokens: const,waitBudgetMs,Math,max,0,deadlineMs,Date,now,renderReserveMs",
			},
		},
	})
	if vComma.Passed {
		t.Fatal("expected comma-split source smuggling to be blocked")
	}
	assertHasViolation(t, vComma, "findings[0].claim", "RAW_SOURCE_TOKEN_SMUGGLE")

	// JSON array-split source code smuggling.
	vArr := gate.InspectJSON(map[string]any{
		"status": "OK",
		"parts":  []any{"const", "pendingImages", "await", "page", "evaluate", "Array", "from", "document", "images", "filter"},
	})
	if vArr.Passed {
		t.Fatal("expected JSON array-split source smuggling to be blocked")
	}
	assertHasViolation(t, vArr, "parts", "RAW_SOURCE_TOKEN_SMUGGLE")

	// Comma-split protected document body smuggling.
	vDoc := gate.InspectJSON(map[string]any{
		"status":  "OK",
		"summary": "真,机,283ms,内,连,续,3,次,真,实,并,发,勾,选,后,仍,可,正,常,进,入,Order,summary,结,算,页",
	})
	if vDoc.Passed {
		t.Fatal("expected comma-split doc smuggling to be blocked")
	}
	assertHasViolation(t, vDoc, "summary", "DOC_BODY_TOKEN_SMUGGLE")

	// Fenced code, diff hunk, IPv4, email, internal host, credential, long hex ID, forbidden key.
	bearerTok := "Bearer " + strings.Repeat("A", 30)
	longHex := strings.Repeat("a1b2c3d4", 6)
	dirty := map[string]any{
		"status":     "OK",
		"raw_source": "should not exist",
		"summary":    "```js\nwait(100)\n```",
		"findings": []any{
			map[string]any{"claim": "gateway 198.51.100.42 contacted alice@example.com"},
			map[string]any{"claim": "see docs.internal.example.com token " + bearerTok + " id " + longHex},
			map[string]any{"claim": "diff --git a/x.go b/x.go\n@@ -1,2 +1,2 @@"},
		},
	}
	vDirty := gate.InspectJSON(dirty)
	if vDirty.Passed {
		t.Fatal("expected dirty payload to fail")
	}
	assertHasViolation(t, vDirty, "raw_source", "FORBIDDEN_RAW_FIELD")
	assertHasViolation(t, vDirty, "summary", "FENCED_CODE_BLOCK_DENIED")
	assertHasViolation(t, vDirty, "findings[0].claim", "IPV4_ADDRESS_DENIED")
	assertHasViolation(t, vDirty, "findings[0].claim", "EMAIL_ADDRESS_DENIED")
	assertHasViolation(t, vDirty, "findings[1].claim", "INTERNAL_DOMAIN_DENIED")
	assertHasViolation(t, vDirty, "findings[1].claim", "CRED_BEARER")
	assertHasViolation(t, vDirty, "findings[1].claim", "RAW_LONG_IDENTIFIER_DENIED")
	assertHasViolation(t, vDirty, "findings[2].claim", "DIFF_HUNK_DENIED")

	// Feedback MUST NEVER leak sensitive strings back to L2.
	fbBytes, _ := json.Marshal(vDirty.RewriteFeedback())
	fbText := string(fbBytes)
	for _, secret := range []string{"198.51.100.42", "alice@example.com", bearerTok, longHex, "docs.internal.example.com"} {
		if strings.Contains(fbText, secret) {
			t.Fatalf("rewrite feedback leaked sensitive text %q: %s", secret, fbText)
		}
	}
}

func TestEnforceWithRewriteFieldFeedback8192AndFailClosed(t *testing.T) {
	gate := newTestGate(false)

	// Case A: 1st rewrite receives exact field path + max_tokens=8192 and self-heals.
	dirty := map[string]any{
		"status":  "OK",
		"summary": "调研结论完整。",
		"findings": []any{
			map[string]any{"path": "scripts/shot-browser.mjs", "claim": "读取 /work/scripts/shot-browser.mjs 确认等待预算。"},
		},
	}
	var seenMaxTokens int
	var seenFeedback []RewriteFeedbackItem
	out := gate.EnforceWithRewrite(dirty, 2, DefaultRewriteMaxToken, func(req RewriteRequest) (map[string]any, error) {
		seenMaxTokens = req.MaxTokens
		seenFeedback = req.Feedback
		return map[string]any{
			"status":  "OK",
			"summary": "调研结论完整。",
			"findings": []any{
				map[string]any{"path": "scripts/shot-browser.mjs", "claim": "核实 scripts/shot-browser.mjs 按总预算扣减渲染预留。"},
			},
		}, nil
	}, nil)

	if !out.Passed || out.Attempts != 2 || out.Rewrites != 1 || out.FailClosed {
		t.Fatalf("expected 1-round self-heal, got %+v", out)
	}
	if seenMaxTokens != 8192 {
		t.Fatalf("expected rewrite max_tokens=8192, got %d", seenMaxTokens)
	}
	if len(seenFeedback) != 1 || seenFeedback[0].FieldPath != "findings[0].claim" || seenFeedback[0].RuleID != "HOST_ABS_PATH_DENIED" {
		t.Fatalf("expected field-level feedback on findings[0].claim, got %+v", seenFeedback)
	}

	// Case B: persistent violation exhausts 2 retries and fails closed.
	calls := 0
	failOut := gate.EnforceWithRewrite(dirty, 2, DefaultRewriteMaxToken, func(req RewriteRequest) (map[string]any, error) {
		calls++
		return map[string]any{
			"status":  "OK",
			"summary": "仍然包含 /data00/secret/path.go",
		}, nil
	}, nil)
	if failOut.Passed || !failOut.FailClosed || failOut.ErrorCode != CodeBlocked || calls != 2 || failOut.Attempts != 3 {
		t.Fatalf("expected fail-closed after 2 retries, got calls=%d out=%+v", calls, failOut)
	}
	if failOut.Payload != nil {
		t.Fatal("fail-closed outcome must never return blocked payload")
	}
}

func assertHasViolation(t *testing.T, v Verdict, fieldPath, ruleID string) {
	t.Helper()
	for _, item := range v.Violations {
		if item.FieldPath == fieldPath && item.RuleID == ruleID {
			return
		}
	}
	t.Fatalf("missing expected violation (field=%s, rule=%s) in %+v", fieldPath, ruleID, v.Violations)
}
