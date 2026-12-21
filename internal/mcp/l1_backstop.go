package mcp

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// unsafeMetadata is the outer backstop's token-level detector for code fences,
// diff headers, private keys and credential-shaped assignments. The sidecar
// worker runs the same predicate (UnsafeMetadataHit) inside its self-heal loop
// so a payload the inner gate passed is repaired there instead of being killed
// here without attribution.
var unsafeMetadata = regexp.MustCompile("```" + `|(?im)^(?:diff --git |@@ -|--- [ab]/|\+\+\+ [ab]/)|-----BEGIN [A-Z ]*PRIVATE\s+KEY-----|\b(?:bearer\s+\S+|(?:access[_-]?token|token|password|api[_-]?key|secret)\s*[:=]\s*\S+|(?:sk-|ghp_|github_pat_)[a-z0-9_-]{8,}|eyJ[a-z0-9_-]{6,}\.)|://[^\s/]+:[^\s/]+@|\b(?:func|def|class)\s+[^{}\n]+\{`)

// unsafeMetadataCredential is the credential subset of unsafeMetadata. It only
// classifies a hit; it never decides one.
var unsafeMetadataCredential = regexp.MustCompile(`(?i)-----BEGIN [A-Z ]*PRIVATE\s+KEY-----|\b(?:bearer\s+\S+|(?:access[_-]?token|token|password|api[_-]?key|secret)\s*[:=]\s*\S+|(?:sk-|ghp_|github_pat_)[a-z0-9_-]{8,}|eyJ[a-z0-9_-]{6,}\.)|://[^\s/]+:[^\s/]+@`)

// UnsafeMetadataHit reports whether one decoded JSON string (object key or
// value) trips the outer L1 unsafe-metadata backstop. It is a pure function of
// its input and the single source of truth for both layers.
func UnsafeMetadataHit(value string) bool { return unsafeMetadata.MatchString(value) }

// UnsafeMetadataCategory classifies a hit as "credential" or "raw_source" and
// returns "" for a value that does not hit. Credential wins when both match, so
// callers that exclude credentials from any relaxation stay conservative.
func UnsafeMetadataCategory(value string) string {
	if !unsafeMetadata.MatchString(value) {
		return ""
	}
	if unsafeMetadataCredential.MatchString(value) {
		return "credential"
	}
	return "raw_source"
}

// l1LeakHit is the content-free attribution of an outer-backstop rejection.
// FieldPath is sanitized through redaction.SanitizeFieldPath before it reaches
// the audit sink; Rule and Reason are closed machine tokens.
type l1LeakHit struct {
	Reason    string
	Rule      string
	FieldPath string
}

// inspectL1Payload runs the token-level checks and the shared structural
// boundary. known contains the request-scoped genuine repository paths and is
// passed to both layers that classify paths.
func (s *Server) inspectL1Payload(payload []byte, known *redaction.RelPathSet) (l1LeakHit, bool) {
	// Exempted nonces/hashes are long random strings. Decode and mask them only
	// when their keys are present, so ordinary payloads pay no extra parse.
	if bytes.Contains(payload, []byte(`"operation_id"`)) || bytes.Contains(payload, []byte(`"stderr_sha256"`)) {
		neutral, invalidHash := neutralizeL1ExemptFields(payload)
		if invalidHash {
			return l1LeakHit{
				Reason:    "raw_identifier",
				Rule:      "INVALID_STDERR_SHA256",
				FieldPath: "stderr_sha256",
			}, true
		}
		payload = neutral
	}

	secrets := s.cfg.Domains.Secrets()
	lowerSecrets := make([]string, 0, len(secrets))
	for _, secret := range secrets {
		if len(secret) >= 4 {
			lowerSecrets = append(lowerSecrets, strings.ToLower(secret))
		}
	}

	decoder := json.NewDecoder(bytes.NewReader(payload))
	paths := l1JSONPath{}
	for {
		token, err := decoder.Token()
		if err != nil {
			if err != io.EOF {
				return l1LeakHit{Reason: "format", Rule: "INVALID_PAYLOAD_JSON", FieldPath: "$"}, true
			}
			break
		}
		switch value := token.(type) {
		case json.Delim:
			switch value {
			case '{', '[':
				paths.open(value)
			case '}', ']':
				paths.close()
			}
			continue
		case string:
			isKey := paths.isObjectKey()
			if isKey {
				paths.setObjectKey(value)
			}
			lower := strings.ToLower(value)
			fieldPath := paths.current()
			if UnsafeMetadataHit(value) {
				return l1LeakHit{Reason: "raw_source", Rule: "UNSAFE_METADATA_DENIED", FieldPath: fieldPath}, true
			}
			// With a request-scoped known set, leave host-path classification to
			// InspectStructuralJSONWithRelPaths: it masks exact genuine relative
			// paths before classifying, just like the worker gate. Running the
			// context-free precheck here would re-block those paths first.
			if known == nil && redaction.HasHostAbsolutePath(value) {
				return l1LeakHit{Reason: "plan_a_boundary", Rule: "HOST_ABS_PATH_DENIED", FieldPath: fieldPath}, true
			}
			if l1DeniedSidecar.MatchString(value) {
				return l1LeakHit{Reason: "plan_a_boundary", Rule: "URL_OR_SCP_DENIED", FieldPath: fieldPath}, true
			}
			for _, secret := range lowerSecrets {
				if strings.Contains(lower, secret) {
					return l1LeakHit{Reason: "credential", Rule: "CONFIGURED_SECRET_DENIED", FieldPath: fieldPath}, true
				}
			}
			if !isKey {
				paths.finishValue()
			}
		default:
			// Numbers, booleans and null complete the current array/object value.
			paths.finishValue()
		}
	}

	if len(bytes.TrimSpace(payload)) > 0 {
		verdict := redaction.InspectStructuralJSONWithRelPaths(payload, known)
		if !verdict.Passed {
			hit := l1LeakHit{Reason: "policy", Rule: "STRUCTURAL_LEAK_DENIED", FieldPath: "$"}
			if len(verdict.Violations) > 0 {
				first := verdict.Violations[0]
				hit.Reason = first.Category
				hit.Rule = first.RuleID
				hit.FieldPath = first.FieldPath
			}
			return hit, true
		}
	}
	return l1LeakHit{}, false
}

// plainClosedCancelEnvelope recognises a cancellation terminal object built
// by cancellationResponse whose optional fields are limited to closed enums,
// booleans and the typed budget. It contains no worker-controlled prose or
// long identifiers, so it can skip the expensive general structural regex
// pass. Revision/section/operation/hash/provider fields deliberately fall
// back to the full scanner. The budget must be the internal typed struct,
// never a decoded worker map.
func plainClosedCancelEnvelope(s *Server, business any) bool {
	sc, ok := business.(map[string]any)
	if !ok || len(sc) < 5 {
		return false
	}
	code, ok := sc["code"].(string)
	if !ok || code != CodeRequestCancelled {
		return false
	}
	errorCode, ok := sc["error_code"].(string)
	if !ok || errorCode != CodeRequestCancelled {
		return false
	}
	if _, ok := sc["started"].(bool); !ok {
		return false
	}
	if _, ok := sc["budget_reserved"].(bool); !ok {
		return false
	}
	if !validCancelBudget(sc["worker_budget"]) {
		return false
	}
	for key, value := range sc {
		switch key {
		case "code", "error_code", "started", "budget_reserved", "worker_budget":
			continue // validated above
		case "partial", "uncertain", "write_started", "recoverable":
			if _, ok := value.(bool); !ok {
				return false
			}
		case "phase":
			phase, ok := value.(string)
			if !ok || !closedCancelPhase(phase) {
				return false
			}
		case "action":
			action, ok := value.(string)
			if !ok || !closedCancelAction(action) {
				return false
			}
		case "reason":
			reason, ok := value.(string)
			if !ok || !closedCancelReason(reason) {
				return false
			}
		case "exit_code":
			exitCode, ok := value.(int)
			if !ok || exitCode < -1 || exitCode > 255 {
				return false
			}
		default:
			return false
		}
	}
	// Preserve the configured-secret backstop even for fixed protocol tokens.
	if s != nil && s.cfg != nil {
		for _, secret := range s.cfg.Domains.Secrets() {
			if len(secret) >= 4 && strings.Contains(strings.ToLower(code), strings.ToLower(secret)) {
				return false
			}
		}
	}
	return true
}

func validCancelBudget(value any) bool {
	var budget budgetSnapshot
	switch typed := value.(type) {
	case budgetSnapshot:
		budget = typed
	case *budgetSnapshot:
		if typed == nil {
			return false
		}
		budget = *typed
	default:
		return false
	}
	return budget.Scope == BudgetScopeDaemonProcess && budget.Used >= 0 && budget.Max > 0 &&
		budget.Remaining >= 0 && budget.ReservationSeq >= 0
}

func closedCancelPhase(value string) bool {
	switch value {
	case "worker_run", "doc_commit", "doc_export", "doc_preview":
		return true
	default:
		return false
	}
}

func closedCancelAction(value string) bool {
	switch value {
	case "doc_meta", "doc_outline", "doc_read_snapshot", "doc_read_section",
		"doc_patch", "commit_lock", "content_conflicts":
		return true
	default:
		return false
	}
}

func closedCancelReason(value string) bool {
	switch value {
	case "cancelled", "deadline_exceeded", "timeout", "provider_error",
		"exit", "invalid_json", "interrupted":
		return true
	default:
		return false
	}
}

func isLowerSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'f' {
			continue
		}
		return false
	}
	return true
}

func isTerminalL1Details(obj map[string]any) bool {
	if obj == nil {
		return false
	}
	for _, key := range []string{"error_code", "code"} {
		if code, ok := obj[key].(string); ok && dockernel.KnownL1Code(code) {
			return true
		}
	}
	return false
}

func isRPCErrorObject(obj map[string]any) bool {
	if obj == nil {
		return false
	}
	switch obj["code"].(type) {
	case json.Number, float64, int, int64:
	default:
		return false
	}
	message, _ := obj["message"].(string)
	return message != ""
}

func sameL1Path(path []string, want ...string) bool {
	if len(path) != len(want) {
		return false
	}
	for i := range want {
		if path[i] != want[i] {
			return false
		}
	}
	return true
}

func isStructuredContentPath(path []string) bool {
	return sameL1Path(path, "structuredContent") ||
		sameL1Path(path, "result", "structuredContent")
}

func isDocGateObjectPath(path []string) bool {
	return sameL1Path(path, "verification", "doc_gate") ||
		sameL1Path(path, "structuredContent", "verification", "doc_gate") ||
		sameL1Path(path, "result", "verification", "doc_gate") ||
		sameL1Path(path, "result", "structuredContent", "verification", "doc_gate")
}

// neutralizeL1ExemptFields returns a scan-only copy with kernel nonces and
// provider hashes replaced at exact legal paths. It never mutates the response
// bytes. operation_id is masked only at verification.doc_gate or directly on
// a recognised terminal error-details object (including its one-level details
// object); findings and every other nested object stay gated. A stderr_sha256
// at those terminal paths must be exactly 64 lowercase hex; anything else is
// rejected rather than merely left unmasked.
func neutralizeL1ExemptFields(raw []byte) ([]byte, bool) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var root any
	if err := decoder.Decode(&root); err != nil {
		// The token pass reports malformed JSON; do not invent a verdict here.
		return raw, false
	}
	rootObject, _ := root.(map[string]any)
	rootTerminal := isTerminalL1Details(rootObject)
	rpcRoot := isRPCErrorObject(rootObject)
	fullRPC := false
	if errorObject, ok := rootObject["error"].(map[string]any); ok && isRPCErrorObject(errorObject) {
		fullRPC = true
	}

	path := make([]string, 0, 8)
	changed := false
	invalidHash := false

	var walk func(value any, allowTerminalID bool)
	walk = func(value any, allowTerminalID bool) {
		switch current := value.(type) {
		case map[string]any:
			if !allowTerminalID && isStructuredContentPath(path) && isTerminalL1Details(current) {
				allowTerminalID = true
			}
			// The error-details object has a stable root-level path even when
			// the caller hands the details map to leaksToL1 directly.
			if !allowTerminalID && (sameL1Path(path, "details") ||
				sameL1Path(path, "structuredContent", "details") ||
				sameL1Path(path, "result", "details") ||
				sameL1Path(path, "result", "structuredContent", "details")) {
				allowTerminalID = true
			}
			if !allowTerminalID && (sameL1Path(path, "data", "details") && rpcRoot ||
				sameL1Path(path, "error", "data", "details") && fullRPC) {
				allowTerminalID = true
			}
			for key, child := range current {
				path = append(path, key)
				if text, ok := child.(string); ok {
					switch key {
					case "operation_id":
						if kernelOperationIDValue.MatchString(text) &&
							(allowTerminalID || isDocGateObjectPath(path[:len(path)-1])) {
							current[key] = "op"
							changed = true
						}
					case "stderr_sha256":
						// Empty/null means the provider produced no hash; it is
						// not a non-empty value trying to use the exemption.
						if allowTerminalID && text != "" {
							if !isLowerSHA256(text) {
								invalidHash = true
							} else {
								current[key] = "sha256"
								changed = true
							}
						}
					}
				} else if key == "stderr_sha256" && allowTerminalID && child != nil {
					invalidHash = true
				}

				childAllow := false
				if allowTerminalID && key == "details" {
					// Only the direct details object of a terminal envelope is
					// trusted; do not propagate into findings or deeper nesting.
					if _, ok := child.(map[string]any); ok {
						childAllow = true
					}
				}
				walk(child, childAllow)
				path = path[:len(path)-1]
			}
		case []any:
			// A sentinel segment prevents array elements from inheriting the
			// object path of their container.
			path = append(path, "[]")
			for _, item := range current {
				walk(item, false)
			}
			path = path[:len(path)-1]
		}
	}

	walk(root, rootTerminal)
	if invalidHash {
		return raw, true
	}
	if !changed {
		return raw, false
	}
	out, err := json.Marshal(root)
	if err != nil {
		return raw, false
	}
	return out, false
}

// l1JSONPath tracks object keys and array indexes for content-free audit
// attribution. It builds the path string only when a rejection is recorded.
type l1JSONPath struct {
	frames []l1JSONFrame
}

type l1JSONFrame struct {
	kind      json.Delim
	expectKey bool
	hasKey    bool
	key       string
	index     int
}

func (p *l1JSONPath) open(delim json.Delim) {
	p.frames = append(p.frames, l1JSONFrame{kind: delim, expectKey: delim == '{'})
}

func (p *l1JSONPath) close() {
	if len(p.frames) == 0 {
		return
	}
	p.frames = p.frames[:len(p.frames)-1]
	p.finishValue()
}

func (p *l1JSONPath) top() *l1JSONFrame {
	if len(p.frames) == 0 {
		return nil
	}
	return &p.frames[len(p.frames)-1]
}

func (p *l1JSONPath) isObjectKey() bool {
	top := p.top()
	return top != nil && top.kind == '{' && top.expectKey
}

func (p *l1JSONPath) setObjectKey(key string) {
	if top := p.top(); top != nil && top.kind == '{' {
		top.key = key
		top.hasKey = true
		top.expectKey = false
	}
}

func (p *l1JSONPath) finishValue() {
	top := p.top()
	if top == nil {
		return
	}
	switch top.kind {
	case '{':
		top.expectKey = true
	case '[':
		top.index++
	}
}

func (p *l1JSONPath) current() string {
	var out strings.Builder
	out.WriteByte('$')
	for _, frame := range p.frames {
		switch frame.kind {
		case '{':
			if frame.hasKey {
				out.WriteByte('.')
				out.WriteString(frame.key)
			}
		case '[':
			out.WriteByte('[')
			out.WriteString(strconv.Itoa(frame.index))
			out.WriteByte(']')
		}
	}
	return out.String()
}
