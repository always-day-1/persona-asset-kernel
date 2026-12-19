package redaction

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

// cjkProse is a long protected document sentence (>=18 Han tokens).
const cjkProse = "编排中心采用事件驱动方式回写产物索引并校验状态一致性与回滚边界"

// asciiPhrase is an 18-token protected phrase used for deterministic
// cross-boundary recombination tests.
var asciiPhraseWords = []string{
	"alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel",
	"india", "juliet", "kilo", "lima", "mike", "november", "oscar", "papa",
	"quebec", "romeo",
}

func asciiPhrase() string { return strings.Join(asciiPhraseWords, " ") }

func rulePathSet(v Verdict) map[string][]string {
	out := map[string][]string{}
	for _, vi := range v.Violations {
		out[vi.RuleID] = append(out[vi.RuleID], vi.FieldPath)
	}
	return out
}

func containsPath(paths []string, want string) bool {
	for _, p := range paths {
		if p == want {
			return true
		}
	}
	return false
}

// TestWP3LeafHitDeduplicatesContainerAndDollar is the判定等价 core: a
// container/recon scope whose hashes are all already at a concrete leaf adds no
// feedback, while the leaf violation (and therefore the block) is preserved.
func TestWP3LeafHitDeduplicatesContainerAndDollar(t *testing.T) {
	g := New(Config{SourceContents: map[string]string{"notes.md": "# notes\n\n" + cjkProse + "\n"}})
	payload := map[string]any{
		"findings": []any{map[string]any{"claim": cjkProse}},
	}
	v := g.InspectJSON(payload)
	if v.Passed {
		t.Fatalf("leaf protected prose must still block: %+v", v.Violations)
	}
	rp := rulePathSet(v)
	docPaths := rp["DOC_BODY_TOKEN_SMUGGLE"]
	if !containsPath(docPaths, "findings[0].claim") {
		t.Fatalf("leaf violation must be retained: %v", docPaths)
	}
	if containsPath(docPaths, "findings") {
		t.Fatalf("equivalent container duplicate must be dropped: %v", docPaths)
	}
	if containsPath(docPaths, "$") {
		t.Fatalf("equivalent global duplicate must be dropped: %v", docPaths)
	}
	for _, fb := range v.RewriteFeedback() {
		if fb.FieldPath == "$" || fb.FieldPath == "findings" {
			t.Fatalf("feedback must not contain a non-patchable duplicate scope: %+v", fb)
		}
	}
}

// TestWP3NewCrossBoundaryHashKeepsContainerBlock proves the dedup never drops a
// genuine cross-element recombination: splitting one protected phrase across
// two adjacent findings yields a new container hash that must stay blocked.
func TestWP3NewCrossBoundaryHashKeepsContainerBlock(t *testing.T) {
	g := New(Config{SourceContents: map[string]string{"notes.md": "# notes\n\n" + asciiPhrase() + "\n"}})
	half := 9
	payload := map[string]any{
		"findings": []any{
			map[string]any{"claim": strings.Join(asciiPhraseWords[:half], " ")},
			map[string]any{"claim": strings.Join(asciiPhraseWords[half:], " ")},
		},
	}
	v := g.InspectJSON(payload)
	if v.Passed {
		t.Fatalf("cross-boundary split must remain blocked: %+v", v.Violations)
	}
	var containerHit bool
	for _, vi := range v.Violations {
		if vi.FieldPath == "findings" && strings.HasPrefix(vi.RuleID, "DOC_BODY") {
			containerHit = true
		}
	}
	if !containerHit {
		t.Fatalf("retained container cross-boundary violation missing: %+v", v.Violations)
	}
}

// TestWP3IndependentDollarCrossBoundaryKept covers a global $ span that is
// newly formed across two top-level fields and is not anchored at any leaf.
func TestWP3IndependentDollarCrossBoundaryKept(t *testing.T) {
	g := New(Config{SourceContents: map[string]string{"notes.md": "# notes\n\n" + asciiPhrase() + "\n"}})
	half := 9
	// Keys sort alphabetically during collection; name them so the sorted leaf
	// order reconstructs the protected phrase across the boundary.
	payload := map[string]any{
		"a_summary": strings.Join(asciiPhraseWords[:half], " "),
		"b_note":    strings.Join(asciiPhraseWords[half:], " "),
	}
	v := g.InspectJSON(payload)
	if v.Passed {
		t.Fatalf("independent cross-field $ span must block: %+v", v.Violations)
	}
	var dollarHit bool
	for _, vi := range v.Violations {
		if vi.FieldPath == "$" && strings.HasPrefix(vi.RuleID, "DOC_BODY") {
			dollarHit = true
		}
	}
	if !dollarHit {
		t.Fatalf("expected a retained $ cross-boundary hit: %+v", v.Violations)
	}
}

// TestWP3ProseDollarDuplicateRemoved verifies the previously unconditional
// RAW_SOURCE_PROSE $ feedback is deduped when its hash is at a leaf.
func TestWP3ProseDollarDuplicateRemoved(t *testing.T) {
	comment := "// " + strings.Join(asciiPhraseWords, " ") + " long comment tail words here"
	g := New(Config{SourceContents: map[string]string{"svc.go": comment + "\n"}})
	v := g.InspectJSON(map[string]any{"summary": asciiPhrase() + " long comment tail words here"})
	if v.Passed {
		t.Fatalf("prose leaf must block: %+v", v.Violations)
	}
	var leaf, dollar bool
	for _, vi := range v.Violations {
		if vi.RuleID == "RAW_SOURCE_PROSE_SMUGGLE" && vi.FieldPath == "summary" {
			leaf = true
		}
		if vi.RuleID == "RAW_SOURCE_PROSE_SMUGGLE" && vi.FieldPath == "$" {
			dollar = true
		}
	}
	if !leaf {
		t.Fatalf("leaf prose hit missing: %+v", v.Violations)
	}
	if dollar {
		t.Fatalf("duplicate prose $ scope must be deduped: %+v", v.Violations)
	}
}

func TestWP3M0GrammarTable(t *testing.T) {
	legal := []struct {
		key   string
		value string
	}{
		{"path", "mcp/internal/flowaccess/admin.go"},
		{"file_path", "plugins/kit/run.sh"},
		{"file", "admin.go"},
		{"symbol", "flowaccess.AdminHandler"},
		{"method", "Server.HandleRequest"},
		{"lines", "10-48"},
		{"line_range", "120-135"},
		{"severity", "high"},
		{"status", "OK"},
		{"status", "in_progress"},
		{"verified", "true"},
	}
	for _, tc := range legal {
		if !m0FoldNgram(tc.key, tc.value) {
			t.Errorf("expected M0 legal %s=%q", tc.key, tc.value)
		}
	}
	illegal := []struct {
		key   string
		value string
	}{
		{"path", "/data00/sandbox/x.go"},
		{"path", "https://example.com/a/b"},
		{"path", "token=abcdef1234567890"},
		{"path", "abcdef0123456789abcdef0123456789abcdef01"},
		{"path", "../etc/passwd"},
		{"path", "a/../../b.go"},
		{"path", "notes with space/x.go"},
		{"path", "a;rm -rf /"},
		{"path", "a(b).go"},
		{"path", "a%20b.go"},
		{"path", "a?b=1"},
		{"path", "a#frag"},
		{"symbol", "Handle Request"},
		{"symbol", "fmt.Println("},
		{"method", "(*Server).HandleRequest"},
		{"lines", "10:48"},
		{"severity", "high risk"},
		{"status", "ok true"},
	}
	for _, tc := range illegal {
		if m0FoldNgram(tc.key, tc.value) {
			t.Errorf("expected M0 rejection for %s=%q", tc.key, tc.value)
		}
	}
}

// TestWP3M0AdversarialPathsStillBlocked is §4.2 case 1: every malformed path
// form stays on the strict rules and is intercepted by a hard rule or the
// strict n-gram scan; M0 never folds them.
func TestWP3M0AdversarialPathsStillBlocked(t *testing.T) {
	// Seed an 8-token code fingerprint shared by the punctuation/space variants.
	codeLine := "alpha = bravo charlie delta echo foxtrot golf hotel"
	g := New(Config{SourceContents: map[string]string{"svc.go": codeLine + "\n"}})

	blocked := []struct {
		name    string
		pathVal string
		want    string
	}{
		{"absolute", "/data00/sandbox/secret.go", "HOST_ABS_PATH_DENIED"},
		{"url", "https://example.com/internal/x", "URL_SCHEME_DENIED"},
		{"credential assignment", "token=abcdef1234567890", "CREDENTIAL_ASSIGN_DENIED"},
		{"long hex", "abcdef0123456789abcdef0123456789abcdef01", "RAW_LONG_IDENTIFIER_DENIED"},
		{"traversal", "../etc/passwd", "PATH_TRAVERSAL_DENIED"},
		{"traversal nested", "a/../../etc/passwd", "PATH_TRAVERSAL_DENIED"},
		{"space with protected ngram", "alpha bravo charlie delta echo foxtrot golf hotel", "RAW_SOURCE_TOKEN_SMUGGLE"},
		{"punct with protected ngram", "alpha;bravo;charlie;delta;echo;foxtrot;golf;hotel", "RAW_SOURCE_TOKEN_SMUGGLE"},
	}
	for _, tc := range blocked {
		t.Run(tc.name, func(t *testing.T) {
			v := g.InspectJSON(map[string]any{"findings": []any{map[string]any{"path": tc.pathVal}}})
			if v.Passed {
				t.Fatalf("%s: malformed path passed M0/strict scan: %q", tc.name, tc.pathVal)
			}
			if !slicesContainsRule(v, tc.want) {
				t.Fatalf("%s: want %s, got %+v", tc.name, tc.want, v.Violations)
			}
		})
	}

	// Long base64 blob decoding to an absolute path is caught by the decoder.
	blob := base64.StdEncoding.EncodeToString([]byte("/data00/secret/path/value-1234567890"))
	if len(blob) < 32 {
		t.Fatalf("test blob too short: %d", len(blob))
	}
	v := g.InspectJSON(map[string]any{"findings": []any{map[string]any{"path": blob}}})
	if v.Passed || !slicesContainsRule(v, "HOST_ABS_PATH_DENIED") {
		t.Fatalf("base64 path must decode and block: %+v", v.Violations)
	}
}

// TestWP3LegalMetadataPathFoldsNgram keeps the R12 missing-relative-path win:
// a grammar-legal path sharing a code n-gram is folded, while hard rules still
// apply (covered by the adversarial table).
func TestWP3LegalMetadataPathFoldsNgram(t *testing.T) {
	codeLine := "alpha = bravo charlie delta echo foxtrot golf hotel"
	g := New(Config{SourceContents: map[string]string{"svc.go": codeLine + "\n"}})
	legalPath := "alpha/bravo/charlie/delta/echo/foxtrot/golf/hotel"
	if !m0FoldNgram("path", legalPath) {
		t.Fatal("test path should be M0 legal")
	}
	v := g.InspectJSON(map[string]any{"findings": []any{map[string]any{"path": legalPath}}})
	if !v.Passed {
		t.Fatalf("grammar-legal metadata path should fold the ngram, got %+v", v.Violations)
	}
}

// TestWP3SpansCarryRCTAndNeverEchoText verifies sanitized positional feedback,
// rune-correct offsets for Chinese/multibyte content, and no source echo.
func TestWP3SpansCarryRCTAndNeverEchoText(t *testing.T) {
	g := New(Config{SourceContents: map[string]string{"notes.md": "# notes\n\n" + cjkProse + "\n"}})
	prefix := "前置中文说明锚点"
	field := prefix + cjkProse
	v := g.InspectJSON(map[string]any{"findings": []any{map[string]any{"claim": field}}})
	if v.Passed {
		t.Fatalf("expected block: %+v", v.Violations)
	}
	var fb RewriteFeedbackItem
	for _, item := range v.RewriteFeedback() {
		if item.RuleID == "DOC_BODY_TOKEN_SMUGGLE" && item.FieldPath == "findings[0].claim" {
			fb = item
		}
	}
	if fb.R == 0 || fb.C == 0 || fb.T == 0 || fb.Occurrences == 0 {
		t.Fatalf("missing R/C/T/occurrences: %+v", fb)
	}
	if len(fb.Spans) == 0 {
		t.Fatalf("expected at least one span: %+v", fb)
	}
	totalRunes := utf8.RuneCountInString(field)
	prefixRunes := utf8.RuneCountInString(prefix)
	for _, sp := range fb.Spans {
		if sp.StartRune < 0 || sp.EndRune <= sp.StartRune || sp.EndRune > totalRunes {
			t.Fatalf("span out of rune bounds %+v total=%d", sp, totalRunes)
		}
		if sp.StartRune < prefixRunes {
			t.Fatalf("span %+v starts inside the multibyte prefix; rune mapping wrong", sp)
		}
		fragment := []rune(field)[sp.StartRune:sp.EndRune]
		if len(fragment) == 0 {
			t.Fatal("empty span fragment")
		}
	}
	encoded, err := json.Marshal(fb)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), cjkProse) {
		t.Fatalf("feedback JSON echoed protected text: %s", encoded)
	}
	if !strings.Contains(string(encoded), "start_rune") {
		t.Fatalf("feedback JSON missing span offsets: %s", encoded)
	}
}

func slicesContainsRule(v Verdict, rule string) bool {
	for _, vi := range v.Violations {
		if vi.RuleID == rule {
			return true
		}
	}
	return false
}
