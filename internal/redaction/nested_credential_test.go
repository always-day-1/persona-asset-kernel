package redaction

import (
	"encoding/json"
	"testing"
)

func TestSecretsBelowACredentialName(t *testing.T) {
	const secret = "q7Vd" + "92kLm4Xz"
	blocked := map[string]any{
		"object":            map[string]any{"token": map[string]any{"current": secret}},
		"deeper":            map[string]any{"db": map[string]any{"passwords": map[string]any{"prod": map[string]any{"value": secret}}, "clientSecret": map[string]any{"prod": map[string]any{"v": secret}}}},
		"generated key":     map[string]any{"token": map[string]any{"current": "hTqWabc3" + "defgh52Kxyzab8mnQ"}},
		"single-item list":  map[string]any{"api_key": []any{secret}},
		"list in an object": map[string]any{"credentials": map[string]any{"active": []any{"none", secret}}},
		"objects in a list": map[string]any{"secrets": []any{map[string]any{"name": "billing", "data": secret}}},
	}
	allowed := map[string]any{
		"usage":       map[string]any{"tokens": map[string]any{"input": 48210, "output": 913, "model": "claude-opus-4-5-20251101"}},
		"statement":   map[string]any{"authorization": map[string]any{"rule": "目录管理员复核后开放"}},
		"date":        map[string]any{"authorization": map[string]any{"since": "2026-12-01T08:30:00Z"}},
		"schema":      map[string]any{"password": map[string]any{"algorithm": "argon2id-v19", "min_length": 12}},
		"checksum":    map[string]any{"token": map[string]any{"integrity": "sha512-a8Kd03jfLq92"}},
		"reference":   map[string]any{"token": map[string]any{"approval_ref": "ap7f3k9d2c"}},
		"file":        map[string]any{"token": map[string]any{"path": "internal/auth/token_store2.go"}},
		"symbol":      map[string]any{"token": map[string]any{"symbol": "parseTokenV2"}},
		"placeholder": map[string]any{"token": map[string]any{"current": "[redacted]"}},
		"variable":    map[string]any{"token": map[string]any{"previous": "${TOKEN_V2}"}},
	}
	// With two or more text fields the gate already refuses the object as a
	// whole, so the allowed payloads hold one.
	g := New(Config{})
	verdicts := func(payload any) map[string]Verdict {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]Verdict{"gate": g.InspectJSON(raw), "backstop": InspectStructuralJSON(raw)}
	}
	for name, payload := range blocked {
		for layer, v := range verdicts(payload) {
			if !hasRule(v, "CREDENTIAL_KEY_CONTEXT_DENIED") {
				t.Errorf("%s: %s let the secret pass: %+v", name, layer, v.Violations)
			}
		}
	}
	for name, payload := range allowed {
		for layer, v := range verdicts(payload) {
			if !v.Passed {
				t.Errorf("%s: %s refused %+v", name, layer, v.Violations)
			}
		}
	}
	v := g.InspectJSON(blocked["object"])
	if len(v.Violations) != 1 || v.Violations[0].FieldPath != "token.current" {
		t.Errorf("want one finding at token.current, got %+v", v.Violations)
	}
}
