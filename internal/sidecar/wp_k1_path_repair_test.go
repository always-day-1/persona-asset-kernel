package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/auditlog"
	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

func wpk1TestLogger(t *testing.T, w *Worker) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "security.jsonl")
	logger, err := auditlog.New(path)
	if err != nil {
		t.Fatal(err)
	}
	w.Security = logger
	return path
}

func wpk1RowsByEvent(t *testing.T, path, event string) []map[string]any {
	t.Helper()
	var rows []map[string]any
	for _, row := range readSecurityRows(t, path) {
		if row["event"] == event {
			rows = append(rows, row)
		}
	}
	return rows
}

// ① Known checkout, isolated-copy, sandbox, temp and cache prefixes are
// normalized before the first gate inspection. The original gate then passes
// the complete payload without spending a model rewrite.
func TestWPK1WorkerNormalizesRuntimePathsBeforeFirstGate(t *testing.T) {
	cfg := config.Default()
	cfg.Sidecar.MaxRedactionRetries = 1
	cfg.Sidecar.ModeFallbackPools = map[string]string{}
	client := &stubLLM{fn: func(llm.CompletionRequest) (llm.CompletionResponse, error) {
		t.Fatal("pre-gate normalization must not invoke the rewrite model")
		return llm.CompletionResponse{}, nil
	}}
	target := t.TempDir()
	hostCheckout := filepath.ToSlash(target)
	draft := map[string]any{
		"status":  "OK",
		"summary": "logs /tmp/run-123/out.log and /modules/example@v1/dep.go plus /home/dev/.cargo/registry/src/dep.rs",
		"findings": []any{
			map[string]any{"claim": "entry at /work/crates/gateway/src/ingest.rs:42"},
		},
		"verification": map[string]any{
			"recent": []string{"/tmp/l2-copy-123/crates/gateway/src/ingest.rs"},
		},
		hostCheckout + "/crates/gateway/src/ingest.rs": "keyed file",
	}
	w := NewWorker(cfg, nil, nil, client, funcExecutor{fn: func(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		return SessionOutput{Payload: draft, Executor: "worktree_agent"}, nil
	}})
	logPath := wpk1TestLogger(t, w)
	res, err := w.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "research", AssetRef: "repo_main", TargetPath: target, Pool: "primary", WorkerRunID: "wr_k1_paths",
	})
	if err != nil {
		t.Fatalf("normalized payload should pass the full gate: %v", err)
	}
	rg := res.Payload["redaction_gate"].(map[string]any)
	if rg["attempts"] != 1 || rg["rewrites"] != 0 {
		t.Fatalf("want one initial gate verdict and no rewrite, got %+v", rg)
	}
	var encoded bytes.Buffer
	enc := json.NewEncoder(&encoded)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(res.Payload); err != nil {
		t.Fatal(err)
	}
	raw := encoded.Bytes()
	for _, leaked := range []string{"/tmp/", "/modules/", "/.cargo/", hostCheckout, "/work/"} {
		if strings.Contains(string(raw), leaked) {
			t.Fatalf("runtime prefix %q remains in outbound payload: %s", leaked, raw)
		}
	}
	for _, want := range []string{"<temp_path>", "<cache_path>", "crates/gateway/src/ingest.rs:42"} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("normalized payload missing %q: %s", want, raw)
		}
	}
	rows := wpk1RowsByEvent(t, logPath, "runtime_path_normalization")
	if len(rows) != 1 || rows[0]["changed_fields"].(float64) < 3 {
		t.Fatalf("missing content-free path normalization audit: %+v", rows)
	}
}

// ② patch_unapplied and an unchanged returned value both degrade to one
// whole-field completion for a single violating field, then pass the full
// gate and leave a recovery audit row.
func TestWPK1SingleFieldRepairRecoveryAndAudit(t *testing.T) {
	cases := []struct {
		name          string
		firstResponse func(original string) string
		trigger       string
	}{
		{
			name: "patch_unapplied",
			firstResponse: func(string) string {
				return `{"patches":{"wrong.aliased.path":"已改为抽象结论与仓内相对路径"}}`
			},
			trigger: "patch_unapplied",
		},
		{
			name: "unchanged_rewrite",
			firstResponse: func(original string) string {
				raw, _ := json.Marshal(map[string]any{"patches": map[string]any{
					"findings[0].claim": original,
				}})
				return string(raw)
			},
			trigger: "unchanged_rewrite",
		},
		{
			name: "unchanged_full_draft",
			firstResponse: func(original string) string {
				raw, _ := json.Marshal(map[string]any{
					"status": "OK",
					"findings": []any{
						map[string]any{"claim": original},
					},
				})
				return string(raw)
			},
			trigger: "unchanged_rewrite",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.Sidecar.MaxRedactionRetries = 1
			cfg.Sidecar.ModeFallbackPools = map[string]string{}
			const original = "see /srv/build/private/module.go for the boundary"
			calls := 0
			client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
				calls++
				var body map[string]any
				if err := json.Unmarshal([]byte(req.UserPrompt), &body); err != nil {
					t.Fatal(err)
				}
				switch body["rewrite_mode"] {
				case "field_patch":
					return llm.CompletionResponse{Content: tc.firstResponse(original)}, nil
				case "whole_field":
					if body["field_path"] != "findings[0].claim" {
						t.Fatalf("whole-field fallback path mismatch: %+v", body["field_path"])
					}
					return llm.CompletionResponse{Content: `{"value":"边界位于构建模块的相对路径中，结论已抽象化"}`}, nil
				default:
					t.Fatalf("unexpected rewrite mode %q", body["rewrite_mode"])
					return llm.CompletionResponse{}, nil
				}
			}}
			draft := map[string]any{
				"status": "OK",
				"findings": []any{
					map[string]any{"claim": original},
				},
			}
			w := NewWorker(cfg, nil, nil, client, funcExecutor{fn: func(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
				return SessionOutput{Payload: draft}, nil
			}})
			logPath := wpk1TestLogger(t, w)
			res, err := w.Run(context.Background(), mcp.SidecarWorkerRequest{
				Mode: "research", AssetRef: "repo_main", TargetPath: t.TempDir(), Pool: "primary", WorkerRunID: "wr_k1_repair",
			})
			if err != nil {
				t.Fatalf("whole-field fallback should recover: %v", err)
			}
			if calls != 2 {
				t.Fatalf("want one patch attempt and one whole-field fallback, got %d", calls)
			}
			claims := res.Payload["findings"].([]any)
			got := claims[0].(map[string]any)["claim"].(string)
			if strings.Contains(got, "/srv/") || !strings.Contains(got, "抽象化") {
				t.Fatalf("unexpected repaired claim: %q", got)
			}
			actions := wpk1RowsByEvent(t, logPath, "redaction_repair_action")
			if len(actions) != 1 || actions[0]["trigger"] != tc.trigger || actions[0]["outcome"] != "recovered" {
				t.Fatalf("missing %s recovery audit: %+v", tc.trigger, actions)
			}
			verdicts := wpk1RowsByEvent(t, logPath, auditlog.EventRedactionVerdict)
			if len(verdicts) != 2 || verdicts[len(verdicts)-1]["passed"] != true {
				t.Fatalf("full gate recheck did not pass: %+v", verdicts)
			}
		})
	}
}

// ③ Deterministic path cleanup is not a blanket scrub: URLs, internal hosts,
// credentials and unrelated host trees remain intact and blocked.
func TestWPK1NormalizerLeavesNonPathSecretsAndUnknownHostsBlocked(t *testing.T) {
	secret := "sk-" + "proj-" + strings.Repeat("a", 28)
	cases := []struct {
		name     string
		value    string
		wantRule string
	}{
		{"url", "https://docs.example.invalid/private/doc", "URL_SCHEME_DENIED"},
		{"internal_host", "database host db.internal reachable", "INTERNAL_DOMAIN_DENIED"},
		{"credential", "credential " + secret, "CRED_SK_KEY"},
		{"unknown_host_tree", "see /data00/unrelated/private/module.go", "HOST_ABS_PATH_DENIED"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := redaction.New(redaction.Config{ForbiddenHosts: []string{"db.internal"}})
			policy := newRuntimePathPolicy("", nil, "", true)
			draft := map[string]any{
				"status":  "OK",
				"summary": "temporary log /tmp/run/out.log; " + tc.value,
			}
			policy.normalizePayload(g, draft)
			normalized := draft["summary"].(string)
			if strings.Contains(normalized, "/tmp/run") {
				t.Fatalf("known temp path was not normalized: %q", normalized)
			}
			if !strings.Contains(normalized, tc.value) {
				t.Fatalf("non-target content was altered: got %q", normalized)
			}
			verdict := g.InspectJSON(draft)
			if verdict.Passed {
				t.Fatalf("%s must remain blocked after path cleanup", tc.name)
			}
			found := false
			for _, v := range verdict.Violations {
				if v.RuleID == tc.wantRule {
					found = true
				}
			}
			if !found {
				t.Fatalf("want residual %s, got %+v", tc.wantRule, verdict.Violations)
			}
		})
	}
}

// ④ A real unified diff containing an absolute temp path in context and
// removed/added lines is atomic for normalization: it stays byte-identical
// and remains applicable with git apply --check.
func TestWPK1PathNormalizerPreservesApplicableGitDiff(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Tester",
			"GIT_AUTHOR_EMAIL=tester@example.com",
			"GIT_COMMITTER_NAME=Tester",
			"GIT_COMMITTER_EMAIL=tester@example.com",
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	runGit("init", "-q")
	body := "first line\nsee /tmp/build/output.log here\nthird line\n"
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "notes.txt")
	runGit("commit", "-q", "-m", "init")
	updated := strings.Replace(body, "output.log", "output-v2.log", 1)
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte(updated), 0o600); err != nil {
		t.Fatal(err)
	}
	patch := runGit("diff", "--no-color", "--", "notes.txt")
	if !strings.Contains(patch, "diff --git") || !strings.Contains(patch, "/tmp/build/output") {
		t.Fatalf("fixture is not the expected path-bearing diff:\n%s", patch)
	}

	g := redaction.New(redaction.Config{KnownRelPaths: []string{"notes.txt"}})
	policy := newRuntimePathPolicy(dir, nil, "", true)
	stats := runtimePathStats{}
	got := normalizeRuntimeHostPath(g, patch, "summary", policy, &stats)
	if got != patch || stats.ChangedFields != 0 {
		t.Fatalf("unified diff must stay byte-identical, stats=%+v\nbefore:\n%s\nafter:\n%s", stats, patch, got)
	}

	check := exec.Command("git", "-C", dir, "apply", "--cached", "--check", "-")
	check.Stdin = strings.NewReader(patch)
	check.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	if out, err := check.CombinedOutput(); err != nil {
		t.Fatalf("normalized diff no longer applies: %v\n%s\npatch:\n%s", err, out, patch)
	}
}
