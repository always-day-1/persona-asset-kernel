package mcp

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// wp01KV keeps credential fixtures comma-separated so the public privacy
// scanner does not mistake them for committed secrets.
func wp01KV(k, v string) map[string]any { return map[string]any{k: v} }

func wp01JSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// TestWP01LeaksToL1AlignedWithStructuralGate proves the final MCP backstop
// and the OutboundRedactionGate share the same structural/encoding decision
// surface: every P0 vector is refused by leaksToL1 too, and benign structured
// receipts still pass.
func TestWP01LeaksToL1AlignedWithStructuralGate(t *testing.T) {
	srv := newTestServer()

	url := "http://internal.example.invalid/path"
	var codes []byte
	for _, r := range url {
		codes = append(codes, byte(r))
	}
	codepointJSON := `{"codes":[`
	for i, b := range codes {
		if i > 0 {
			codepointJSON += ","
		}
		codepointJSON += itoa(int(b))
	}
	codepointJSON += `]}`
	b64 := base64.RawURLEncoding.EncodeToString([]byte(url))
	retinaSummary := "icon@2x" + ".png logo@3x" + ".webp"

	bad := []string{
		wp01JSON(wp01KV("password", "CorrectHorseBatteryStaple")),
		wp01JSON(wp01KV("refresh_token", "rt_abcdefghijklmnopqrstuvwxyz123456")),
		wp01JSON(wp01KV("session_token", "st_abcdefghijklmnopqrstuvwxyz123456")),
		wp01JSON(wp01KV("aws_secret_access_key", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")),
		wp01JSON(wp01KV("api_key", "ak_abcdefghijklmnop123456")),
		`{"order_id":900000000001}`,
		`{"sessionId":123456}`,
		`{"123456789012":"v"}`,
		`{"summary":"refresh_token=abcdefghijklmnop123456"}`,
		`{"summary":"aws_secret_access_key = abcdefghijklmnop123456"}`,
		`{"summary":"h\u200bt\u200bt\u200bp\u200b://internal.example.invalid/x"}`,
		codepointJSON,
		`{"summary":"` + b64 + `"}`,
		`{"https://docs.internal.example.com/x":"v"}`,
	}
	for _, raw := range bad {
		if !srv.leaksToL1([]byte(raw)) {
			t.Errorf("leaksToL1 missed structural vector: %s", raw)
		}
		if v := redaction.InspectStructuralJSON([]byte(raw)); v.Passed {
			t.Errorf("shared structural core passed vector: %s", raw)
		}
	}

	good := []string{
		`{"status":"OK","count":1395,"latency_ms":139500000000}`,
		`{"verification":{"source_index":{"source_files":72,"coverage_complete":true}}}`,
		`{"summary":"config.local.yaml and foo.local.json are filenames"}`,
		`{"summary":"PASSWORD_RESET_E403 PASSWORD_POLICY_2026"}`,
		wp01JSON(map[string]any{"summary": retinaSummary}),
		`{"summary":"核实完成，策略/capture/fail 正常放行。"}`,
	}
	for _, raw := range good {
		if srv.leaksToL1([]byte(raw)) {
			t.Errorf("leaksToL1 false positive on benign payload: %s", raw)
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
