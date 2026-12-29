package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/auditlog"
	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// SafeAuditAssetRef returns ref only when it is a registered logical handle.
// Unknown model-supplied refs are omitted rather than copied into logs.
func SafeAuditAssetRef(cfg *config.Config, ref string) string {
	if cfg == nil || ref == "" {
		return ""
	}
	if _, ok := cfg.Domains.RepoRefs[ref]; ok {
		return ref
	}
	if _, ok := cfg.Domains.DocRefs[ref]; ok {
		return ref
	}
	return ""
}

// SafeAuditPool returns pool only when it exists in the resolved inner-LLM
// pool configuration. Rejected override strings never reach audit logs.
func SafeAuditPool(cfg *config.Config, pool string) string {
	if cfg == nil || pool == "" {
		return ""
	}
	if _, ok := cfg.InnerLLM.Pools[pool]; ok {
		return pool
	}
	// Direct Worker tests and embedders may construct a minimal config without
	// an InnerLLM pool map. MCP-resolved pools are always checked above; when
	// the map is absent, accept only the stable lowercase alias shape.
	if len(cfg.InnerLLM.Pools) == 0 && safePoolToken(pool) {
		return pool
	}
	return ""
}

func safePoolToken(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func safeAuditMode(mode string) string {
	switch mode {
	case "research", "doc", "code":
		return mode
	default:
		return "unknown"
	}
}

func safeLowerToken(s string) bool {
	if len(s) < 2 || len(s) > 64 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func safeUpperToken(s string) bool {
	return dockernel.StableErrorCode(s)
}

func safeSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil && s == strings.ToLower(s)
}

func auditInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		if n != float64(int(n)) {
			return 0, false
		}
		return int(n), true
	default:
		return 0, false
	}
}

func auditStringList(v any, upper bool) []string {
	var raw []string
	switch xs := v.(type) {
	case []string:
		raw = xs
	case []any:
		for _, item := range xs {
			s, ok := item.(string)
			if !ok {
				continue
			}
			raw = append(raw, s)
		}
	default:
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		valid := safeLowerToken(s)
		if upper {
			valid = safeUpperToken(s)
		}
		if valid {
			out = append(out, s)
		}
	}
	return out
}

// sanitizeSecurityFields is the closed allowlist for security_decision
// fields. Unknown keys are dropped; requested_pool is never accepted.
func (s *Server) sanitizeSecurityFields(fields map[string]any) map[string]any {
	out := map[string]any{}
	if fields == nil {
		return out
	}
	if tool, _ := fields["tool"].(string); tool == "l2_worker_run" || tool == "list_assets" {
		out["tool"] = tool
	}
	if mode, ok := fields["mode"].(string); ok {
		out["mode"] = safeAuditMode(mode)
	}
	if ref, had := fields["asset_ref"].(string); had {
		if safe := SafeAuditAssetRef(s.cfg, ref); safe != "" {
			out["asset_ref"] = safe
		} else if ref != "" {
			out["asset_ref_unknown"] = true
		}
	}
	if pool, _ := fields["pool"].(string); pool != "" {
		if safe := SafeAuditPool(s.cfg, pool); safe != "" {
			out["pool"] = safe
		}
	}
	if stage, _ := fields["stage"].(string); stage == "preflight" || stage == "arguments" || stage == "handler" || stage == "mcp_final" || stage == "doc_updates" {
		out["stage"] = stage
	}
	if reason, _ := fields["reason"].(string); reason != "" && safeLowerToken(reason) {
		out["reason"] = reason
	}
	if rule, _ := fields["rule"].(string); rule != "" && safeUpperToken(rule) {
		out["rule"] = rule
	}
	if fieldPath, _ := fields["field_path"].(string); fieldPath != "" {
		out["field_path"] = redaction.SanitizeFieldPath(fieldPath)
	}
	for _, key := range []string{"categories", "rules"} {
		if v, ok := fields[key]; ok {
			upper := key == "rules"
			if list := auditStringList(v, upper); len(list) > 0 {
				out[key] = list
			}
		}
	}
	for _, key := range []string{"violation_count", "attempts", "rewrites", "max"} {
		if v, ok := fields[key]; ok {
			if n, valid := auditInt(v); valid && n >= 0 {
				out[key] = n
			}
		}
	}
	if sum, _ := fields["payload_sha256"].(string); safeSHA256(sum) {
		out["payload_sha256"] = sum
	}
	if paths, ok := fields["field_paths"]; ok {
		// Field paths contain dots, brackets and "*" so the token-list helper
		// does not apply; normalize each through the schema allowlist.
		var raw []string
		switch xs := paths.(type) {
		case []string:
			raw = xs
		case []any:
			for _, item := range xs {
				if p, ok := item.(string); ok {
					raw = append(raw, p)
				}
			}
		}
		var list []string
		for _, p := range raw {
			list = append(list, redaction.SanitizeFieldPath(p))
			if len(list) == 8 {
				break
			}
		}
		if len(list) > 0 {
			out["field_paths"] = list
		}
	}
	if truncated, ok := fields["field_paths_truncated"].(bool); ok && truncated {
		out["field_paths_truncated"] = true
	}
	if rejected, ok := fields["pool_override_rejected"].(bool); ok && rejected {
		out["pool_override_rejected"] = true
	}
	return out
}

// sanitizeWorkerRunFields applies the same registered-ref and resolved-pool
// rules to worker_run and circuit-admission events, which bypass
// securityDecision. Other fields are internally generated but still rebuilt
// into a closed map.
func (s *Server) sanitizeWorkerRunFields(fields map[string]any) map[string]any {
	out := make(map[string]any, len(fields))
	for key, value := range fields {
		switch key {
		case "asset_ref":
			ref, _ := value.(string)
			if safe := SafeAuditAssetRef(s.cfg, ref); safe != "" {
				out[key] = safe
			} else if ref != "" {
				out["asset_ref_unknown"] = true
			}
		case "pool":
			pool, _ := value.(string)
			if safe := SafeAuditPool(s.cfg, pool); safe != "" {
				out[key] = safe
			}
		case "mode":
			mode, _ := value.(string)
			out[key] = safeAuditMode(mode)
		case "error_code":
			code, _ := value.(string)
			if code != "" {
				out[key] = auditlog.SanitizeErrorCode(code)
			}
		case "error_stage":
			stage, _ := value.(string)
			if safeAuditErrorStage(stage) {
				out[key] = stage
			}
		case "error_path":
			relPath, _ := value.(string)
			if safeAuditErrorPath(relPath) {
				out[key] = relPath
			}
		default:
			out[key] = value
		}
	}
	return out
}

// safeAuditErrorStage accepts only the fixed lowercase stage chain emitted by
// repokernel.WrapHarvestError; arbitrary error text never reaches the audit.
func safeAuditErrorStage(stage string) bool {
	if stage == "" || len(stage) > 96 {
		return false
	}
	for _, r := range stage {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.' {
			continue
		}
		return false
	}
	return true
}

func safeAuditErrorPath(relPath string) bool {
	if relPath == "" || len(relPath) > 240 || strings.HasPrefix(relPath, "/") ||
		strings.ContainsAny(relPath, "\\\x00\r\n\t:") {
		return false
	}
	for _, part := range strings.Split(relPath, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

// safeAssetRefFromArgs extracts the asset_ref only when it is a well-formed
// logical handle. Raw arguments are never logged, so a malformed value yields
// an empty string instead of echoing it.
func safeAssetRefFromArgs(args json.RawMessage) string {
	var probe struct {
		AssetRef string `json:"asset_ref"`
	}
	if err := json.Unmarshal(args, &probe); err != nil {
		return ""
	}
	if !safeAliasRX.MatchString(probe.AssetRef) {
		return ""
	}
	return probe.AssetRef
}

// safeWorkerModeFromArgs reduces the mode argument to the closed whitelist of
// execution modes. Anything absent, malformed or outside the whitelist is
// reported as "unknown" so a request string can never become a high-cardinality
// stats label.
func safeWorkerModeFromArgs(args json.RawMessage) string {
	var probe struct {
		Mode string `json:"mode"`
	}
	if err := json.Unmarshal(args, &probe); err != nil {
		return "unknown"
	}
	switch probe.Mode {
	case "research", "doc", "code":
		return probe.Mode
	default:
		return "unknown"
	}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// workerRunCategory maps a handler error to a stable result category.
// Cancellation and timeout are first-class non-error outcomes so they do not
// land in by_result.error or feed the redaction breaker.
func workerRunCategory(err error) string {
	if err == nil {
		return auditlog.ResultOK
	}
	// Cancellation and timeout are deliberate stops, never fault categories.
	// errors.Is plus the typed doc code keep matching wrapped agent/commit
	// errors without string guessing.
	if isWorkerCancellation(err) {
		return auditlog.ResultCancelled
	}
	if isWorkerTimeout(err) {
		return auditlog.ResultTimeout
	}
	code := workerErrorCode(err)
	switch code {
	case "REDACTION_CIRCUIT_OPEN":
		return auditlog.ResultCircuitOpen
	case "WORKER_CALL_BUDGET_EXCEEDED":
		return auditlog.ResultBudgetExceeded
	case "ASSET_RAW_IDENTIFIER_DENIED":
		return auditlog.ResultRawIdentifier
	case "TIER_CLAIM_FORBIDDEN":
		return auditlog.ResultTierClaim
	case "INNER_LLM_POOL_DENIED":
		return auditlog.ResultPoolDenied
	case "ASSET_REF_UNKNOWN":
		return auditlog.ResultRefUnknown
	case "MODE_DENIED":
		return auditlog.ResultModeDenied
	case "OUTBOUND_REDACTION_BLOCKED":
		return auditlog.ResultBlocked
	case "THINKING_BUDGET_EXHAUSTED":
		return auditlog.ResultThinkingBudget
	default:
		return auditlog.ResultError
	}
}

// workerErrorCode returns the stable, L1-safe error code for an audit event,
// preferring a structured envelope code and then context classification.
func workerErrorCode(err error) string {
	if err == nil {
		return ""
	}
	if code := structuredErrorCode(err); code != "" {
		return code
	}
	if isWorkerCancellation(err) {
		return CodeRequestCancelled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return dockernel.CodeDeadlineExceeded
	}
	return auditlog.SanitizeErrorCode(err.Error())
}

// structuredErrorCode extracts the outermost stable typed code, then falls
// back to the merged L1 detail envelope for types that only expose details.
func structuredErrorCode(err error) string {
	if err == nil {
		return ""
	}
	var coded interface{ ErrorCode() string }
	if errors.As(err, &coded) {
		if code := auditlog.SanitizeErrorCode(coded.ErrorCode()); code != "" && code != "KERNEL_ERROR" {
			return code
		}
	}
	if d := errorL1Details(err); d != nil {
		if code, _ := d["code"].(string); code != "" {
			return code
		}
	}
	return ""
}

// errorL1Details merges every typed detail layer in the error chain. The
// outermost terminal code wins; inner layers contribute the closest
// phase/action/reason and write facts. Boolean write observations are ORed.
// The final map is rebuilt by dockernel's closed schema before it can cross to
// L1, so unknown fields or provider text never survive the merge.
func errorL1Details(err error) map[string]any {
	if err == nil {
		return nil
	}
	// Plain cancellations/timeouts dominate the hot path. Avoid allocating a
	// layer slice and merged map unless at least one typed detail provider
	// exists; errors.As itself walks the chain without allocation.
	var typed interface{ L1ErrorDetails() map[string]any }
	if !errors.As(err, &typed) {
		return nil
	}
	layers := make([]error, 0, 8)
	collectErrorLayers(err, &layers, 0)
	merged := map[string]any{}
	code := ""
	haveCode := false
	hasRecoverable := false
	recoverable := true
	for _, layer := range layers {
		detailed, ok := layer.(interface{ L1ErrorDetails() map[string]any })
		if !ok {
			continue
		}
		d := detailed.L1ErrorDetails()
		if len(d) == 0 {
			continue
		}
		if !haveCode {
			if c, _ := d["code"].(string); c != "" {
				code, haveCode = c, true
			} else if c, _ := d["error_code"].(string); c != "" {
				code, haveCode = c, true
			}
		}
		for _, key := range []string{
			"phase", "action", "reason", "operation_id", "revision",
			"current_revision", "changed_sections", "conflict_sections",
			"provider_code", "exit_code", "stderr_sha256",
		} {
			if v, exists := d[key]; exists && detailValuePresent(v) {
				// Traversal is outer -> inner, so the deepest non-empty value wins.
				merged[key] = v
			}
		}
		for _, key := range []string{"partial", "uncertain", "write_started"} {
			if b, _ := d[key].(bool); b {
				merged[key] = true
			}
		}
		if b, exists := d["recoverable"].(bool); exists {
			hasRecoverable = true
			if !b {
				recoverable = false
			}
		}
	}
	if hasRecoverable {
		merged["recoverable"] = recoverable
	}
	if haveCode {
		merged["code"] = code
		merged["error_code"] = code
	}
	return dockernel.SanitizeL1Details(merged)
}

func collectErrorLayers(err error, out *[]error, depth int) {
	if err == nil || depth > 32 || len(*out) >= 64 {
		return
	}
	*out = append(*out, err)
	switch u := err.(type) {
	case interface{ Unwrap() []error }:
		for _, child := range u.Unwrap() {
			collectErrorLayers(child, out, depth+1)
		}
	case interface{ Unwrap() error }:
		collectErrorLayers(u.Unwrap(), out, depth+1)
	}
}

func detailValuePresent(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case string:
		return x != ""
	case []string:
		return len(x) > 0
	case []any:
		return len(x) > 0
	case bool:
		return x
	case int:
		return x != 0
	case int64:
		return x != 0
	case float64:
		return x != 0
	default:
		return true
	}
}

// isWorkerCancellation matches a caller cancellation however it surfaced: the
// typed handler marker or a bare/wrapped context.Canceled (both via errors.Is)
// or a typed doc commit error carrying the unified code.
func isWorkerCancellation(err error) bool {
	return errors.Is(err, context.Canceled) || structuredErrorCode(err) == CodeRequestCancelled
}

func isWorkerTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	code := structuredErrorCode(err)
	return code == dockernel.CodeCommitTimeout || code == dockernel.CodeDeadlineExceeded
}
