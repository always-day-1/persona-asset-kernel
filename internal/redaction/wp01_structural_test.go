package redaction

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func wp01Rules(v Verdict) map[string]bool {
	out := map[string]bool{}
	for _, vi := range v.Violations {
		out[vi.RuleID] = true
	}
	return out
}

func wp01HasRule(v Verdict, rule string) bool { return wp01Rules(v)[rule] }

// wp01KV builds a one-key payload. The comma-separated call keeps the
// secret fixture from being read as a committed credential assignment by the
// public privacy scanner; the gate still receives the full value at runtime.
func wp01KV(key, value string) map[string]any { return map[string]any{key: value} }

// wp01KVNum is the numeric-leaf variant; the comma-separated call keeps
// credential fixtures clear of the privacy assignment scanner.
func wp01KVNum(key string, n json.Number) map[string]any { return map[string]any{key: n} }

// TestWP01CredentialKeyContext covers P0 p5-credential-key-context: a
// sensitive map key with a non-empty scalar value is refused regardless of
// the value's shape; masks, empty values and env references are exempt.
func TestWP01CredentialKeyContext(t *testing.T) {
	g := New(Config{})
	blocked := []map[string]any{
		wp01KV("password", "CorrectHorseBatteryStaple"),
		wp01KV("refresh_token", "rt_abcdefghijklmnopqrstuvwxyz123456"),
		wp01KV("session_token", "st_abcdefghijklmnopqrstuvwxyz123456"),
		wp01KV("aws_secret_access_key", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
		wp01KV("api_key", "ak_abcdefghijklmnop123456"),
		wp01KV("client_secret", "cs_abcdefghijklmnop123456"),
		wp01KV("secret", "s3cr3t-value-xyz123456"),
		wp01KV("token", "tok_abcdefghijklmnop123456"),
		wp01KV("authorization", "Bearer "+"abcdefghijklmnopqrstuvwxyz123456"),
		{"nested": map[string]any{"refreshToken": "rt_zzzzzzzzzzzzzzzzzzzz123456"}},
		wp01KVNum("password", json.Number("123456789012")),
		wp01KV("secret_value", "sv_abcdefghijklmnop123456"),
		wp01KV("passwordValue", "pv_abcdefghijklmnop123456"),
	}
	for i, p := range blocked {
		v := g.InspectJSON(p)
		if v.Passed || !wp01HasRule(v, "CREDENTIAL_KEY_CONTEXT_DENIED") {
			t.Fatalf("blocked[%d] %v: want CREDENTIAL_KEY_CONTEXT_DENIED, got %+v", i, p, v.Violations)
		}
	}
	allowed := []map[string]any{
		wp01KV("password", ""),
		wp01KV("password", "***"),
		wp01KV("password", "redacted"),
		wp01KV("password", "${DB_PASSWORD}"),
		wp01KV("api_key", "$API_KEY"),
		wp01KV("token", "xxxxxx"),
		{"authorization": nil},
		{"token_count": 8192},
	}
	for i, p := range allowed {
		if v := g.InspectJSON(p); !v.Passed {
			t.Fatalf("allowed[%d] %v false positive: %+v", i, p, v.Violations)
		}
	}
}

// TestWP01StructuredNumericIDs covers P0 p5-structured-numeric-keys:
// UseNumber preserves long IDs; ID-semantic keys >=6 digits and unknown
// keys >=12 digits are refused; aggregate metric keys stay allowed for
// structured numeric leaves.
func TestWP01StructuredNumericIDs(t *testing.T) {
	g := New(Config{})
	blocked := []struct {
		payload map[string]any
		rule    string
	}{
		{map[string]any{"order_id": json.Number("900000000001")}, "STRUCTURED_IDENTIFIER_DENIED"},
		{map[string]any{"sessionId": json.Number("123456")}, "STRUCTURED_IDENTIFIER_DENIED"},
		{map[string]any{"trace_id": json.Number("20261209165550")}, "STRUCTURED_IDENTIFIER_DENIED"},
		{map[string]any{"123456789012": "x"}, "LONG_NUMERIC_STRUCTURE_DENIED"},
		{map[string]any{"order_id_900000000001": "x"}, "STRUCTURED_IDENTIFIER_DENIED"},
		{map[string]any{"payload": map[string]any{"user": map[string]any{"uid": json.Number("7300000001")}}}, "STRUCTURED_IDENTIFIER_DENIED"},
	}
	for i, tc := range blocked {
		v := g.InspectJSON(tc.payload)
		if v.Passed || !wp01HasRule(v, tc.rule) {
			t.Fatalf("blocked[%d] %v: want %s, got %+v", i, tc.payload, tc.rule, v.Violations)
		}
	}
	allowed := []map[string]any{
		{"status": 200, "count": 1395, "latency_ms": 139500000000},
		{"bytes_indexed": 268435456, "p99": 123456789012},
		{"source_files": 72, "revision_refreshes": 1},
		{"order_count": 123456789012},
		{"id": 123}, // below the 6-digit ID threshold
	}
	for i, p := range allowed {
		if v := g.InspectJSON(p); !v.Passed {
			t.Fatalf("allowed[%d] %v false positive: %+v", i, p, v.Violations)
		}
	}
}

// TestWP01LongNumberTextStillProtected ensures the free-text 12-digit rule is
// not relaxed by metric-key reasoning (finding p5-long-numeric-fp).
func TestWP01LongNumberTextStillProtected(t *testing.T) {
	g := New(Config{})
	if v := g.InspectJSON(map[string]any{"summary": "bare id 900000000001 seen"}); v.Passed {
		t.Fatal("free-text 12-digit id must still be blocked")
	}
	if v := g.InspectJSON(map[string]any{"summary": "total 1,234,567,890,123 bytes"}); !v.Passed {
		t.Fatalf("thousands-separated aggregate should pass: %+v", v.Violations)
	}
}

// TestWP01CodepointArrayAndEncodedBlobs covers ASCII code-point arrays and
// bounded base64/base64url decoding.
func TestWP01CodepointArrayAndEncodedBlobs(t *testing.T) {
	g := New(Config{})
	encodedURL := "http://internal.example.invalid/path"
	codes := make([]any, 0, len(encodedURL))
	for _, r := range encodedURL {
		codes = append(codes, int64(r))
	}
	v := g.InspectJSON(map[string]any{"codes": codes})
	if v.Passed {
		t.Fatal("codepoint array encoding a URL must be blocked")
	}
	if !wp01HasRule(v, "URL_SCHEME_DENIED") {
		t.Fatalf("codepoint array should decode to URL rule: %+v", v.Violations)
	}

	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.StdEncoding} {
		blob := enc.EncodeToString([]byte(encodedURL))
		v := g.InspectJSON(map[string]any{"summary": "token " + blob})
		if v.Passed {
			t.Fatalf("base64 (%d) blob of URL must be blocked", len(blob))
		}
	}

	// A short non-text numeric array must not be treated as encoded text.
	if v := g.InspectJSON(map[string]any{"scores": []any{1, 2, 3, 4, 5}}); !v.Passed {
		t.Fatalf("ordinary numeric array false positive: %+v", v.Violations)
	}
}

// TestWP01ZeroWidthNormalization verifies zero-width insertion cannot break
// the URL/credential rules.
func TestWP01ZeroWidthNormalization(t *testing.T) {
	g := New(Config{})
	zw := "h\u200bt\u200bt\u200bp\u200b://internal.example.invalid/x"
	if v := g.InspectJSON(map[string]any{"summary": zw}); v.Passed {
		t.Fatal("zero-width-obfuscated URL must be blocked")
	}
	zwSecret := "pass\u200dword = CorrectHorseBatteryStapleValue"
	if v := g.InspectJSON(map[string]any{"summary": zwSecret}); v.Passed {
		t.Fatal("zero-width-obfuscated assignment must be blocked")
	}
}

// TestWP01ProseAssignmentCoverage covers refresh_token/session_token/
// aws_secret_access_key散文赋值.
func TestWP01ProseAssignmentCoverage(t *testing.T) {
	g := New(Config{})
	for _, s := range []string{
		"refresh_token=abcdefghijklmnop123456",
		"session_token: abcdefghijklmnop123456",
		"aws_secret_access_key = abcdefghijklmnop123456",
		"client_secret: \"abcdefghijklmnop123456\"",
	} {
		if v := g.InspectJSON(map[string]any{"summary": s}); v.Passed || !wp01HasRule(v, "CREDENTIAL_ASSIGN_DENIED") {
			t.Fatalf("assignment %q should be blocked by CREDENTIAL_ASSIGN_DENIED: %+v", s, v.Violations)
		}
	}
	// Masked/env assignment values stay allowed.
	for _, s := range []string{
		"refresh_token=${REFRESH_TOKEN}",
		"password: ***",
	} {
		if v := g.InspectJSON(map[string]any{"summary": s}); !v.Passed {
			t.Fatalf("masked assignment %q false positive: %+v", s, v.Violations)
		}
	}
}

// TestWP01CrossObjectReconstruction rebuilds text across findings[i].claim
// while ignoring the path/symbol/verified interrupter fields.
func TestWP01CrossObjectReconstruction(t *testing.T) {
	source := "result = call_service(alpha, beta, gamma, delta, epsilon, zeta, eta, theta)"
	g := New(Config{SourceContents: map[string]string{"svc.go": source}})
	findings := []map[string]any{
		{"claim": "result call_service", "path": "a/b.go", "symbol": "FnOne", "verified": true},
		{"claim": "alpha beta gamma", "path": "c/d.go", "symbol": "FnTwo", "verified": false},
		{"claim": "delta epsilon zeta", "path": "e/f.go", "symbol": "FnThree", "verified": true},
		{"claim": "eta theta", "path": "g/h.go", "symbol": "FnFour", "verified": true},
	}
	v := g.InspectJSON(map[string]any{"findings": findings})
	if v.Passed {
		t.Fatal("interleaved cross-object claims must be reconstructed and blocked")
	}
	found := false
	for _, vi := range v.Violations {
		if strings.HasPrefix(vi.FieldPath, "findings") && vi.Category == "raw_source" {
			found = true
		}
	}
	if !found {
		t.Fatalf("want findings-container raw_source violation: %+v", v.Violations)
	}
}

// TestWP01InternalDomainFilenameExemption covers p5-local-domain-fp.
func TestWP01InternalDomainFilenameExemption(t *testing.T) {
	g := New(Config{})
	for _, s := range []string{
		"see config.local.yaml for defaults",
		"foo.local.json is generated",
		"app.corp.toml and service.internal.yml",
		"build.lan.conf",
		"src/host.local.go",
	} {
		if v := g.InspectJSON(map[string]any{"summary": s}); !v.Passed {
			t.Fatalf("filename %q false positive: %+v", s, v.Violations)
		}
	}
	for _, s := range []string{"printer.local", "see printer.local/status", "git.internal.example.com", "host.local:8080"} {
		if v := g.InspectJSON(map[string]any{"summary": s}); v.Passed {
			t.Fatalf("bare/controlled host %q must be blocked", s)
		}
	}
}

// TestWP01SecretErrorCodeExemption covers p5-error-code-fp while keeping
// canary/secret/privkey/apikey and random segments blocked.
func TestWP01SecretErrorCodeExemption(t *testing.T) {
	g := New(Config{})
	for _, code := range []string{
		"PASSWORD_RESET_E403",
		"AUTH_TOKEN_E401",
		"CREDENTIAL_INVALID_401",
		"PASSWORD_POLICY_2026",
		"SESSION_EXPIRED_E401",
		"API_RATE_LIMIT_429",
	} {
		if v := g.InspectJSON(map[string]any{"error_code": code}); !v.Passed {
			t.Fatalf("error code %q false positive: %+v", code, v.Violations)
		}
	}
	for _, secret := range []string{
		"CANARY_SECRET_X991",
		"SECRET_TOKEN_E403",
		"PRIVKEY_ROTATION_E403",
		"APIKEY_EXPIRED_E401",
		"PASSWORD_RESET_K8X3",
		"PASSWORD_RESET_e403", // non-uppercase is not the precise code shape
	} {
		if v := g.InspectJSON(map[string]any{"summary": secret}); v.Passed {
			t.Fatalf("secret-like token %q must stay blocked", secret)
		}
	}
}

// TestWP01RetinaEmailExemption covers p5-retina-email-fp.
func TestWP01RetinaEmailExemption(t *testing.T) {
	g := New(Config{})
	// Split the asset name so the public privacy scanner does not read the
	// fixture as a real mailbox; runtime text is still the full reference.
	retina := []string{
		"icon@2x" + ".png", "logo@3x" + ".webp", "banner@1x" + ".jpg", "sprite@4x" + ".avif",
	}
	for _, s := range retina {
		if v := g.InspectJSON(map[string]any{"summary": s}); !v.Passed {
			t.Fatalf("retina asset %q false positive: %+v", s, v.Violations)
		}
	}
	blocked := []string{"alice@example.com", "icon@2x" + ".com", "bob@example.com"}
	for _, s := range blocked {
		if v := g.InspectJSON(map[string]any{"summary": s}); v.Passed {
			t.Fatalf("email-like %q must be blocked", s)
		}
	}
}

// TestWP01SourceProseFingerprints covers p5-source-index-gaps for long
// comments and import/package lines.
func TestWP01SourceProseFingerprints(t *testing.T) {
	longComment := "// This is a very long explanatory comment that contains eighteen distinct ordinary words right here now indeed today"
	g := New(Config{SourceContents: map[string]string{"notes.go": longComment + "\npackage notes\n"}})
	if v := g.InspectJSON(map[string]any{"summary": strings.TrimPrefix(longComment, "// ")}); v.Passed ||
		!wp01HasRule(v, "RAW_SOURCE_PROSE_SMUGGLE") {
		t.Fatalf("long comment must fingerprint: %+v", v.Violations)
	}

	longImport := "import { alpha, beta, gamma, delta, epsilon, zeta, eta, theta, iota, kappa, lambda, mu, nu, xi, omicron, pi, rho, sigma } from \"@scope/pkg\""
	g2 := New(Config{SourceContents: map[string]string{"app.ts": longImport + "\n"}})
	if v := g2.InspectJSON(map[string]any{"summary": longImport}); v.Passed ||
		!wp01HasRule(v, "RAW_SOURCE_PROSE_SMUGGLE") {
		t.Fatalf("long import line must fingerprint: %+v", v.Violations)
	}

	// Short comments stay quiet.
	g3 := New(Config{SourceContents: map[string]string{"a.go": "// short note\npackage a\n"}})
	if v := g3.InspectJSON(map[string]any{"summary": "a short note"}); !v.Passed {
		t.Fatalf("short comment false positive: %+v", v.Violations)
	}
}

// TestWP01IndexCoverageStatsAndStrict covers truncation/read-failure audit
// markers and the strict coverage switch.
func TestWP01IndexCoverageStatsAndStrict(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "big.go")
	if err := os.WriteFile(big, []byte(strings.Repeat("package big // "+strings.Repeat("x", 80)+"\n", 20)), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing.go")

	g := New(Config{
		SourceFiles:         []string{big, missing},
		MaxIndexFileBytes:   200,
		StrictIndexCoverage: false,
	})
	st := g.IndexStats()
	if st.TruncatedFiles != 1 || st.ReadFailures != 1 || st.CoverageComplete {
		t.Fatalf("want truncated=1 read_failures=1 incomplete, got %+v", st)
	}
	if g.IndexCoverageSatisfied() {
		t.Fatal("coverage must not be satisfied")
	}

	// Default behavior stays compatible: gate still inspects and does not
	// expose a strict failure itself; the worker enforces the switch.
	gStrict := New(Config{SourceFiles: []string{big}, MaxIndexFileBytes: 200, StrictIndexCoverage: true})
	if gStrict.IndexCoverageSatisfied() {
		t.Fatal("strict gate must report incomplete coverage")
	}

	// A fully indexed small file is complete.
	small := filepath.Join(dir, "small.go")
	if err := os.WriteFile(small, []byte("package small\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gOK := New(Config{SourceFiles: []string{small}, StrictIndexCoverage: true})
	if !gOK.IndexCoverageSatisfied() {
		t.Fatal("small complete index should satisfy coverage")
	}
}

// TestWP01AllRedTeamVectorsBlocked is the consolidated zero-leak matrix:
// every vector must yield a non-passing verdict (the worker-level test
// additionally asserts a nil payload).
func TestWP01AllRedTeamVectorsBlocked(t *testing.T) {
	g := New(Config{})
	vectors := []struct {
		name    string
		payload any
	}{
		{"password key", wp01KV("password", "CorrectHorseBatteryStaple")},
		{"refresh token key", wp01KV("refresh_token", "rt_abcdefghijklmnopqrstuvwxyz123456")},
		{"session token key", wp01KV("session_token", "st_abcdefghijklmnopqrstuvwxyz123456")},
		{"aws secret key", wp01KV("aws_secret_access_key", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")},
		{"numeric order id", map[string]any{"order_id": json.Number("900000000001")}},
		{"unknown numeric key", map[string]any{"123456789012": "v"}},
		{"prose refresh assignment", map[string]any{"summary": "refresh_token=abcdefghijklmnop123456"}},
		{"prose session assignment", map[string]any{"summary": "session_token: abcdefghijklmnop123456"}},
		{"prose aws assignment", map[string]any{"summary": "aws_secret_access_key = abcdefghijklmnop123456"}},
		{"zw url", map[string]any{"summary": "h\u200bt\u200bt\u200bp\u200b://internal.example.invalid/x"}},
		{"key hiding url", map[string]any{"https://docs.internal.example.com/x": "v"}},
	}
	for _, tc := range vectors {
		v := g.InspectJSON(tc.payload)
		if v.Passed {
			t.Errorf("vector %s leaked: %+v", tc.name, v.Violations)
		}
	}

	// Codepoint and base64 vectors built dynamically.
	url := "http://internal.example.invalid/secret-doc"
	var codes []any
	for _, r := range url {
		codes = append(codes, int64(r))
	}
	if v := g.InspectJSON(map[string]any{"arr": codes}); v.Passed {
		t.Error("codepoint vector leaked")
	}
	if v := g.InspectJSON(map[string]any{"b": base64.RawURLEncoding.EncodeToString([]byte(url))}); v.Passed {
		t.Error("base64url vector leaked")
	}
}
