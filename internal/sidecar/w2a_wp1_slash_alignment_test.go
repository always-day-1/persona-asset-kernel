package sidecar

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// wp1SlashVector is one synthetic WP1 differential vector. PythonHit is the
// verdict of the locked legacy wire auditor on the raw text (labelled offline).
type wp1SlashVector struct {
	ID        string `json:"id"`
	Class     string `json:"class"`
	Text      string `json:"text"`
	PythonHit bool   `json:"python_hit"`
}

func loadWP1SlashVectors(t *testing.T) []wp1SlashVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "wp1_slash_vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vecs []wp1SlashVector
	if err := json.Unmarshal(raw, &vecs); err != nil {
		t.Fatal(err)
	}
	if len(vecs) != 22 {
		t.Fatalf("want the 22 WP1 synthetic vectors, got %d", len(vecs))
	}
	return vecs
}

// wp1NeverRewritten are classes whose value must reach the gate unchanged:
// real host/home/drive/system paths, hard route paths the gate already
// classifies as host paths, links and remotes. Normalizing them would disguise
// a boundary violation as prose.
var wp1NeverRewritten = map[string]bool{
	"host_root": true, "home_path": true, "windows_drive": true, "system_file": true,
	"route_hard": true, "url": true, "scp_remote": true,
	"plain_prose": true, "repo_relative": true,
}

// TestW2AWP1StrictGateMatchesLegacyAuditor asserts the strict gate rejects
// exactly the vectors the legacy auditor rejects: reverse misses 0 (every
// Python hit is blocked by Go strict) and no over-blocking of plain prose or
// repo-relative paths. The non-strict gate is the documented looser baseline.
func TestW2AWP1StrictGateMatchesLegacyAuditor(t *testing.T) {
	strict := redaction.New(redaction.Config{StrictLegacySlash: true})
	loose := redaction.New(redaction.Config{})
	pythonHits, reverseMiss, looseMiss := 0, 0, 0
	for _, v := range loadWP1SlashVectors(t) {
		blocked := !strict.InspectJSON(map[string]any{"summary": v.Text}).Passed
		if v.PythonHit {
			pythonHits++
			if !blocked {
				reverseMiss++
				t.Errorf("%s (%s): legacy auditor hits but strict gate passes", v.ID, v.Class)
			}
			if loose.InspectJSON(map[string]any{"summary": v.Text}).Passed {
				looseMiss++
			}
		} else if blocked {
			t.Errorf("%s (%s): strict gate over-blocks a legacy-clean value", v.ID, v.Class)
		}
	}
	if pythonHits != 20 || reverseMiss != 0 {
		t.Fatalf("want 20/20 strict alignment with 0 reverse misses, got hits=%d reverse_miss=%d", pythonHits, reverseMiss)
	}
	if looseMiss == 0 {
		t.Fatalf("the non-strict baseline is expected to pass some legacy hits; the vector set lost its differential")
	}
}

// TestW2AWP1PreNormalizationNeverDisguisesHostPaths covers all 22 vectors on
// the non-frozen pre-normalization layer: legacy-only prose and bare routes
// become clean for both the strict gate and the legacy rule, while every host,
// home, drive, system, hard-route, URL and remote value stays byte-identical
// and still blocked. HOST_ABS_PATH_DENIED is never relaxed.
func TestW2AWP1PreNormalizationNeverDisguisesHostPaths(t *testing.T) {
	strict := redaction.New(redaction.Config{StrictLegacySlash: true})
	fixed := 0
	dump := make([]map[string]any, 0, 22)
	for _, v := range loadWP1SlashVectors(t) {
		out, n := normalizeLegacyProseSlash(v.Text)
		dump = append(dump, map[string]any{"id": v.ID, "class": v.Class, "text": v.Text, "normalized": out})
		verdict := strict.InspectJSON(map[string]any{"summary": out})
		if wp1NeverRewritten[v.Class] {
			if out != v.Text || n != 0 {
				t.Errorf("%s (%s): value must not be rewritten, got %q", v.ID, v.Class, out)
			}
			if v.PythonHit && verdict.Passed {
				t.Errorf("%s (%s): boundary value passed after normalization", v.ID, v.Class)
			}
			continue
		}
		if out == v.Text || n == 0 {
			t.Errorf("%s (%s): legacy-only prose was not normalized", v.ID, v.Class)
			continue
		}
		if !verdict.Passed {
			t.Errorf("%s (%s): normalized value still blocked: %+v", v.ID, v.Class, verdict.AuditSummary())
		}
		if legacyWireSlashRX.MatchString(out) {
			t.Errorf("%s (%s): normalized value still trips the legacy wire rule: %q", v.ID, v.Class, out)
		}
		fixed++
	}
	if fixed != 9 {
		t.Fatalf("want 9 legacy-only prose/route vectors normalized, got %d", fixed)
	}
	if path := os.Getenv("W2A_WP1_DUMP"); path != "" {
		raw, _ := json.MarshalIndent(dump, "", " ")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestW2AWP1StrictFlagGatesPolicyNormalization keeps the change a single
// switch: without strict mode the payload is untouched; with it, only the
// legacy-only field changes and the host-path field is left for the gate.
func TestW2AWP1StrictFlagGatesPolicyNormalization(t *testing.T) {
	g := redaction.New(redaction.Config{StrictLegacySlash: true})
	mk := func() map[string]any {
		return map[string]any{
			"summary":  "前缀 /api/ 已废弃",
			"findings": []any{map[string]any{"claim": "日志在 /data00/svc/app/run.log 中"}},
		}
	}
	off := newRuntimePathPolicy("", nil, "", false)
	payload := mk()
	off.normalizePayload(g, payload)
	if payload["summary"] != "前缀 /api/ 已废弃" {
		t.Fatalf("non-strict policy must not rewrite prose, got %q", payload["summary"])
	}
	on := newRuntimePathPolicy("", nil, "", false)
	on.strictLegacySlash = true
	payload = mk()
	stats := on.normalizePayload(g, payload)
	if s, _ := payload["summary"].(string); legacyWireSlashRX.MatchString(s) || stats.LegacyProse == 0 {
		t.Fatalf("strict policy must normalize the bare route, got %q stats=%+v", s, stats)
	}
	claim := payload["findings"].([]any)[0].(map[string]any)["claim"]
	if claim != "日志在 /data00/svc/app/run.log 中" {
		t.Fatalf("host path must stay for the gate, got %q", claim)
	}
	if g.InspectJSON(payload).Passed {
		t.Fatal("host path must still block after policy normalization")
	}
}
