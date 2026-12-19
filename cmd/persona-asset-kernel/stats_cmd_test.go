package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRunStatsHumanAndJSON(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "events.jsonl")
	base := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano)
	events := []map[string]any{
		{"event": "worker_run", "mode": "research", "asset_ref": "a", "result": "ok",
			"started_at": base, "duration_ms": float64(120), "fallback": false},
		{"event": "worker_run", "mode": "code", "asset_ref": "b", "result": "blocked",
			"started_at": base, "duration_ms": float64(300), "fallback": true, "rewrites": float64(2)},
		{"event": "redaction_verdict", "passed": false, "is_rewrite": true},
	}
	f, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	enc := json.NewEncoder(f)
	for _, ev := range events {
		if err := enc.Encode(ev); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	var human bytes.Buffer
	if err := runStats([]string{"--log", logPath}, &human); err != nil {
		t.Fatal(err)
	}
	out := human.String()
	for _, want := range []string{"worker runs: 2", "concurrency peak", "fallback runs: 1", "blocked: 1"} {
		if !strings.Contains(out, want) {
			t.Fatalf("human stats missing %q:\n%s", want, out)
		}
	}

	var js bytes.Buffer
	if err := runStats([]string{"--log", logPath, "--json"}, &js); err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(js.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["worker_runs"].(float64) != 2 {
		t.Fatalf("json worker_runs=%v", parsed["worker_runs"])
	}
}

func TestRunStatsRequiresLog(t *testing.T) {
	t.Setenv("ASSET_KERNEL_SECURITY_LOG", "")
	if err := runStats(nil, &bytes.Buffer{}); err == nil {
		t.Fatal("expected error when --log and env are absent")
	}
}
