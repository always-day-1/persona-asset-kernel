package llm

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"math/rand"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/procenv"
	"github.com/always-day-1/persona-asset-kernel/internal/runid"
)

// CompletionRequest is a single stateless bounded call to an inner_llm pool.
type CompletionRequest struct {
	FormatFeedback func(string) string `json:"-"`
	Pool           string              `json:"pool"`
	SystemPrompt   string              `json:"system_prompt"`
	UserPrompt     string              `json:"user_prompt"`
	MaxTokens      int                 `json:"max_tokens,omitempty"`
	// TraceTag binds trace records to a packet run (e.g. "task-1/turn-2").
	TraceTag string `json:"-"`
	// TraceAudit binds input slice manifest metadata and artifact digest to trace lines.
	TraceAudit *TraceAudit `json:"-"`
	// Agent runs the request as an isolated worktree session on a
	// worktree_agent pool; other pools and modes refuse it.
	Agent *AgentSpec `json:"-"`
	// TraceDenyTier labels a redaction rewrite call with the closed tier of
	// the violations it repairs (leaf, summary, cross_field, root or none).
	// Any other value is dropped from the trace.
	TraceDenyTier string `json:"-"`
	// TraceUnchanged, when set, reports from the response text whether the
	// rewrite returned every repaired field unchanged. Only the bool is
	// traced.
	TraceUnchanged func(content string) bool `json:"-"`
}

// traceDenyTiers is the closed gate_deny_tier vocabulary of trace lines.
var traceDenyTiers = map[string]bool{"leaf": true, "summary": true, "cross_field": true, "root": true, "none": true}

// TokenUsage records token counts returned by an inner_llm provider (in-domain L2 telemetry only).
type TokenUsage struct {
	CacheReadTokens     int `json:"cache_read_tokens,omitempty"`
	CacheCreationTokens int `json:"cache_creation_tokens,omitempty"`
	PromptTokens        int `json:"prompt_tokens,omitempty"`
	CompletionTokens    int `json:"completion_tokens,omitempty"`
	TotalTokens         int `json:"total_tokens,omitempty"`
}

func saturatingAddInt(dst *int, delta int) {
	if dst == nil || delta <= 0 {
		return
	}
	if *dst > math.MaxInt-delta {
		*dst = math.MaxInt
		return
	}
	*dst += delta
}

// normalizeTokenUsage rejects negative counts field-by-field and saturates
// derived TotalTokens at math.MaxInt so no negative or wrapped count can
// corrupt retry or stage totals.
func normalizeTokenUsage(u TokenUsage) TokenUsage {
	out := TokenUsage{
		CacheReadTokens:     max(0, u.CacheReadTokens),
		CacheCreationTokens: max(0, u.CacheCreationTokens),
		PromptTokens:        max(0, u.PromptTokens),
		CompletionTokens:    max(0, u.CompletionTokens),
		TotalTokens:         max(0, u.TotalTokens),
	}
	if out.TotalTokens == 0 {
		saturatingAddInt(&out.TotalTokens, out.PromptTokens)
		saturatingAddInt(&out.TotalTokens, out.CompletionTokens)
		saturatingAddInt(&out.TotalTokens, out.CacheReadTokens)
		saturatingAddInt(&out.TotalTokens, out.CacheCreationTokens)
	}
	return out
}

// CompletionResponse is returned by an inner_llm pool.
type CompletionResponse struct {
	ExitCode     int        `json:"-"`
	Pool         string     `json:"pool"`
	Model        string     `json:"model"`
	Content      string     `json:"content"`
	FinishReason string     `json:"finish_reason,omitempty"`
	Usage        TokenUsage `json:"usage,omitempty"`
	DurationMs   int64      `json:"duration_ms,omitempty"`
	// Audit identifies the upstream exchange for independent reconciliation.
	Audit CallAudit `json:"-"`
	// Attempts and FailedAttempts count the attempts made by this call.
	Attempts       int `json:"-"`
	FailedAttempts int `json:"-"`
	// Agent summarises a worktree session; nil for single calls.
	Agent *AgentRun `json:"-"`
	// AgentNotes holds the last assistant text blocks from a worktree_agent
	// session for in-domain synthesis on turn-limit or deadline termination.
	// Never written to trace logs or returned to L1.
	AgentNotes []string `json:"-"`
	// AgentToolNotes holds compact in-domain tool invocation and result
	// summaries from a worktree_agent session so trajectory synthesis still has
	// verified file/grep/test evidence when the model emits tool calls without
	// prose text before hitting max_turns or deadline. Never written to trace
	// logs or returned to L1.
	AgentToolNotes []string `json:"-"`
	// AgentTestRuns holds content-free receipts of the last test and build
	// commands a worktree_agent session ran, oldest first.
	AgentTestRuns []TestRunSummary `json:"-"`
	proofs        []attemptProof
}

// Attempt status values written to every trace line.
const (
	AttemptStatusOK    = "ok"
	AttemptStatusError = "error"
)

// CallAudit is recorded for every attempt so trace lines can be reconciled
// with gateway logs: the gateway request id, the upstream response id,
// SHA-256 digests of the exact request and response bytes, input slice
// manifest binding, and final artifact digest.
type CallAudit struct {
	AttemptID           string
	HTTPStatus          int
	RequestID           string
	UpstreamID          string
	RequestSHA256       string
	ResponseSHA256      string
	ResponseBytes       int64
	SliceAudit          string
	SliceManifestSHA256 string
	SliceCount          int
	AnyTruncated        bool
	ArtifactSHA256      string

	RawSliceManifestSHA256       string
	EffectiveSliceManifestSHA256 string
	TruncationReason             string
	WitnessSHA256                string
}

// Client invokes ONLY whitelisted inner_llm pools declared in config.
type Client interface {
	Complete(ctx context.Context, req CompletionRequest) (CompletionResponse, error)
}

// Router dispatches completion requests exclusively to whitelisted pools.
type Router struct {
	cfg        config.InnerLLMConfig
	httpClient *http.Client
	now        func() time.Time
	rng        *rand.Rand
	wait       func(ctx context.Context, d time.Duration) error
}

// AgentPools reports whether a pool runs code-change packets as worktree
// agent sessions. Clients that do not implement it never do.
type AgentPools interface {
	AgentPool(name string) bool
}

func (r *Router) AgentPool(name string) bool {
	if strings.TrimSpace(name) == "" {
		name = r.cfg.DefaultPool
	}
	return r.cfg.Pools[name].Mode == "worktree_agent"
}

func NewRouter(cfg config.InnerLLMConfig) *Router {
	return &Router{
		cfg:        cfg,
		httpClient: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		now:        time.Now,
		rng:        rand.New(rand.NewSource(time.Now().UnixNano())),
		wait:       waitBackoff,
	}
}

func (r *Router) Complete(ctx context.Context, req CompletionRequest) (CompletionResponse, error) {
	poolName := strings.TrimSpace(req.Pool)
	if poolName == "" {
		poolName = r.cfg.DefaultPool
	}
	if poolName == "" {
		return CompletionResponse{}, errors.New("POLICY_DENIED: no whitelisted inner_llm pool configured")
	}
	pool, ok := r.cfg.Pools[poolName]
	if !ok {
		return CompletionResponse{}, fmt.Errorf("POLICY_DENIED: pool %q is not in inner_llm whitelist", poolName)
	}

	timeout := time.Duration(pool.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 600 * time.Second
	}
	if req.Agent != nil {
		if pool.Mode != "worktree_agent" {
			return CompletionResponse{}, errors.New("POLICY_DENIED: pool does not run worktree agents")
		}
		timeout = agentSessionLimit(pool, req.Agent)
		if req.Agent.TimeoutSeconds > 0 {
			capTimeout := time.Duration(req.Agent.TimeoutSeconds) * time.Second
			if timeout <= 0 || capTimeout < timeout {
				timeout = capTimeout
			}
		}
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	maxTokens := req.MaxTokens
	if maxTokens <= 0 || (pool.MaxTokens > 0 && maxTokens > pool.MaxTokens) {
		maxTokens = pool.MaxTokens
	}
	if maxTokens <= 0 {
		maxTokens = 2048
	}

	switch pool.Mode {
	case "", "http", "worktree_agent":
		// A worktree_agent pool serves single calls over its HTTP endpoint.
		switch pool.Kind {
		case "openai_compatible", "anthropic_messages", "command":
		default:
			return CompletionResponse{}, fmt.Errorf("unsupported inner_llm pool kind %q", pool.Kind)
		}
	default:
		return CompletionResponse{}, errors.New("unsupported execution mode")
	}

	resolvedAudit := ResolveTraceAudit(ctx, req)
	witnessDir := WitnessDir()
	if r.cfg.RequireAudit {
		if err := CheckAudit(); err != nil {
			return CompletionResponse{}, err
		}
		if !traceTagPattern.MatchString(req.TraceTag) {
			return CompletionResponse{}, errors.New("AUDIT_TRACE_TAG_INVALID")
		}
		if err := checkWitnessInputs(resolvedAudit); err != nil {
			return CompletionResponse{}, err
		}
	}
	var witnessErr error
	if witnessDir != "" {
		witnessErr = prepareAttemptWitness(witnessDir, req, resolvedAudit)
	}
	start := time.Now()
	var (
		resp       CompletionResponse
		totalUsage TokenUsage
		err        error
		attempts   int
		failed     int
		proofs     []attemptProof
	)
	maxAttempts := 3
	kind := pool.Kind
	if req.Agent != nil {
		// A session already iterates internally; it is never replayed.
		maxAttempts, kind = 1, "worktree_agent"
	}
	// A single repair turned one malformed body into a lost call; round 03 hit
	// this on roughly a fifth of pool calls on both inner models. Two repairs
	// stay inside maxAttempts and still bound the spend.
	repairs, maxRepairs := 0, 2
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		attemptStart := time.Now()
		attemptID, idErr := newAuditID()
		if idErr != nil {
			err = idErr
			break
		}
		attempts = attempt
		audit := &CallAudit{
			AttemptID:                    attemptID,
			SliceAudit:                   resolvedAudit.SliceAudit,
			SliceManifestSHA256:          resolvedAudit.SliceManifestSHA256,
			SliceCount:                   resolvedAudit.SliceCount,
			AnyTruncated:                 resolvedAudit.AnyTruncated,
			ArtifactSHA256:               resolvedAudit.ArtifactSHA256,
			RawSliceManifestSHA256:       resolvedAudit.RawSliceManifestSHA256,
			EffectiveSliceManifestSHA256: resolvedAudit.EffectiveSliceManifestSHA256,
			TruncationReason:             resolvedAudit.TruncationReason,
		}
		// The witness is written before any byte leaves the process; when it
		// cannot be written the attempt fails closed and nothing is sent.
		if witnessDir != "" && witnessErr == nil {
			audit.WitnessSHA256, witnessErr = writeAttemptWitness(witnessDir, attemptWitnessInput{
				id: attemptID, tag: req.TraceTag, attempt: attempt, pool: poolName, model: pool.Model,
				kind: kind, maxTokens: maxTokens, req: req, audit: resolvedAudit,
			})
		}
		if witnessErr != nil {
			resp = CompletionResponse{Audit: *audit}
			err = fmt.Errorf("AUDIT_WITNESS_WRITE_FAILED: %w", witnessErr)
		} else {
			ctxA := withAudit(callCtx, audit)
			switch kind {
			case "worktree_agent":
				if err := config.ValidateEndpoint(pool.Endpoint, r.cfg.RequirePrivateEndpoint, r.cfg.AllowedEndpointHosts); err != nil {
					return CompletionResponse{}, fmt.Errorf("POLICY_DENIED: pool %q %w", poolName, err)
				}
				resp, err = callAgent(ctxA, poolName, pool, req, maxTokens)
			case "openai_compatible":
				resp, err = r.callOpenAICompatible(ctxA, poolName, pool, req, maxTokens)
			case "anthropic_messages":
				resp, err = r.callAnthropicMessages(ctxA, poolName, pool, req, maxTokens)
			case "command":
				resp, err = r.callCommand(ctxA, poolName, pool, req, maxTokens)
			}
			resp.Usage = normalizeTokenUsage(resp.Usage)
			addTokenUsage(&totalUsage, resp.Usage)
		}
		feedback := ""
		if err == nil && req.FormatFeedback != nil {
			if IsOutputTruncated(resp.FinishReason) {
				err = fmt.Errorf("%w: finish_reason=%s", ErrOutputTruncated, resp.FinishReason)
			} else {
				feedback = req.FormatFeedback(resp.Content)
				if feedback != "" {
					resp.Content = ""
					err = errors.New("INNER_OUTPUT_INVALID")
				}
			}
		}
		resp.Audit = *audit
		var unchanged *bool
		if err == nil && req.TraceUnchanged != nil {
			same := req.TraceUnchanged(resp.Content)
			unchanged = &same
		}
		traceErr := recordLLMTrace(traceRecord{
			required:    r.cfg.RequireAudit,
			tag:         req.TraceTag,
			workerRunID: runid.FromContext(callCtx),
			attempt:     attempt,
			pool:        poolName,
			model:       pool.Model,
			kind:        kind,
			duration:    time.Since(attemptStart),
			resp:        resp,
			err:         err,
			denyTier:    req.TraceDenyTier,
			unchanged:   unchanged,
		})
		if traceErr != nil {
			failed++
			resp.Content = ""
			err = errors.Join(traceErr, err)
			break
		}
		if r.cfg.RequireAudit {
			proofs = append(proofs, attemptProof{attemptID, req.TraceTag, attempt, audit.WitnessSHA256, audit.RequestSHA256, audit.ResponseSHA256, err == nil})
		}
		if err != nil {
			failed++
		}
		if feedback != "" && repairs < maxRepairs && attempt < maxAttempts && callCtx.Err() == nil {
			repairs++
			req.SystemPrompt += "\nCorrect the previous JSON format error: " + feedback +
				". Return the complete JSON object only: no prose, no explanation and no code fence around it."
			if witnessDir != "" {
				witnessErr = prepareAttemptWitness(witnessDir, req, resolvedAudit)
			}
			continue
		}
		if witnessErr != nil || err == nil || callCtx.Err() != nil || !isTransientLLMError(err) || attempt == maxAttempts || repairs > 0 {
			break
		}
		var retryAfter time.Duration
		if ue, ok := asUpstreamHTTPError(err); ok {
			retryAfter = ue.RetryAfter
		}
		backoff := retryBackoff(attempt, retryAfter, r.rng)
		if r.wait == nil {
			r.wait = waitBackoff
		}
		if waitErr := r.wait(callCtx, backoff); waitErr != nil {
			err = callCtx.Err()
			break
		}
		if callCtx.Err() != nil {
			break
		}
	}
	resp.Usage = totalUsage
	resp.DurationMs = time.Since(start).Milliseconds()
	resp.Attempts = attempts
	resp.FailedAttempts = failed
	resp.proofs = proofs
	return resp, err
}

// agentSessionLimit returns the deadline of one agent session. In wall mode
// it is the pool or per-mode wall clock; in idle mode it is the pool or
// per-mode safety limit, and the idle watchdog in callAgent ends a stalled
// session earlier.
func agentSessionLimit(pool config.LLMPoolConfig, spec *AgentSpec) time.Duration {
	if !pool.WallClockAgentTimeout() {
		capSec := pool.AgentSessionCap()
		if spec != nil && spec.SessionCapSeconds > 0 {
			capSec = spec.SessionCapSeconds
		}
		return time.Duration(capSec) * time.Second
	}
	timeout := time.Duration(pool.AgentTimeoutSeconds) * time.Second
	if spec != nil && spec.SessionTimeoutSeconds > 0 {
		timeout = time.Duration(spec.SessionTimeoutSeconds) * time.Second
	}
	return timeout
}

// CodeThinkingExhausted reports a reasoning model that spent its whole
// output budget on thinking and returned no answer text. It is distinct from
// a generic failure so L1 can retry with a narrower task or another pool.
const CodeThinkingExhausted = "THINKING_BUDGET_EXHAUSTED"

var ErrOutputTruncated = errors.New("INNER_OUTPUT_TRUNCATED")

func IsOutputTruncated(reason string) bool {
	switch strings.ToLower(strings.TrimSpace(reason)) {
	case "max_tokens", "max_output_tokens", "length", "token_limit", "output_token_limit":
		return true
	}
	return false
}
func errThinkingExhausted(stopReason string) error {
	if stopReason == "" {
		stopReason = "none"
	}
	return fmt.Errorf("%s: model returned thinking output but no answer text (stop_reason=%s); set the pool thinking option or raise max_tokens", CodeThinkingExhausted, stopReason)
}

// applyReasoningOptions copies the pool's optional thinking settings into a
// request body; pools without them send exactly the previous body.
func applyReasoningOptions(body map[string]any, pool config.LLMPoolConfig, effort bool) {
	if pool.Thinking != nil {
		body["thinking"] = pool.Thinking
	}
	if effort && pool.ReasoningEffort != "" {
		body["reasoning_effort"] = pool.ReasoningEffort
	}
}

func isTransientLLMError(err error) bool {
	if err == nil {
		return false
	}
	if ue, ok := asUpstreamHTTPError(err); ok {
		return ue.Transient()
	}
	msg := err.Error()
	for _, code := range []string{"status 408", "status 429", "status 500", "status 502", "status 503", "status 504", "connection reset", "EOF"} {
		if strings.Contains(msg, code) {
			return true
		}
	}
	return false
}

type auditKey struct{}

func withAudit(ctx context.Context, a *CallAudit) context.Context {
	return context.WithValue(ctx, auditKey{}, a)
}

func auditFrom(ctx context.Context) *CallAudit {
	if a, ok := ctx.Value(auditKey{}).(*CallAudit); ok {
		return a
	}
	return &CallAudit{}
}

// hashingBody tees the response body into a SHA-256 digest as it is read.
type hashingBody struct {
	r io.Reader
	h hash.Hash
	n int64
}

func newHashingBody(r io.Reader) *hashingBody {
	hb := &hashingBody{h: sha256.New()}
	hb.r = io.TeeReader(r, hb)
	return hb
}

func (hb *hashingBody) Write(p []byte) (int, error) {
	hb.n += int64(len(p))
	return hb.h.Write(p)
}

func (hb *hashingBody) Read(p []byte) (int, error) { return hb.r.Read(p) }

func (hb *hashingBody) finish(a *CallAudit) {
	a.ResponseSHA256 = hex.EncodeToString(hb.h.Sum(nil))
	a.ResponseBytes = hb.n
}

// captureHTTP records request id headers and status for the attempt.
func captureHTTP(a *CallAudit, resp *http.Response) {
	a.HTTPStatus = resp.StatusCode
	for _, h := range []string{"x-request-id", "request-id", "x-amzn-requestid", "x-trace-id"} {
		if v := strings.TrimSpace(resp.Header.Get(h)); v != "" {
			a.RequestID = v
			break
		}
	}
}

type traceRecord struct {
	required    bool
	tag         string
	workerRunID string
	attempt     int
	pool        string
	model       string
	kind        string
	duration    time.Duration
	resp        CompletionResponse
	err         error
	// denyTier and unchanged are the closed rewrite-call telemetry fields
	// (gate_deny_tier, unchanged_rewrite); both are omitted when unset.
	denyTier  string
	unchanged *bool
}

var upstreamIDPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
var traceTagPattern = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,128}$`)
var workerRunIDPattern = regexp.MustCompile(`^wr_[A-Za-z0-9_]{1,96}$`)

// recordLLMTrace appends one audit line per attempt to
// $ASSET_KERNEL_LLM_TRACE_FILE. Every line carries an RFC3339 timestamp, the
// gateway request id (x-request-id), the upstream response id, and SHA-256
// digests of the request and response bytes. Prompts and completions are
// never written.
func recordLLMTrace(t traceRecord) error {
	tracePath := strings.TrimSpace(os.Getenv(TraceFileEnv))
	if tracePath == "" {
		if t.required {
			return ErrTraceRequired
		}
		return nil
	}
	a := t.resp.Audit
	reqID := a.RequestID
	if !upstreamIDPattern.MatchString(reqID) {
		reqID = ""
	}
	upID := a.UpstreamID
	if !upstreamIDPattern.MatchString(upID) {
		upID = ""
	}
	normAudit := NormalizeTraceAudit(TraceAudit{
		SliceAudit:                   a.SliceAudit,
		SliceManifestSHA256:          a.SliceManifestSHA256,
		SliceCount:                   a.SliceCount,
		AnyTruncated:                 a.AnyTruncated,
		ArtifactSHA256:               a.ArtifactSHA256,
		RawSliceManifestSHA256:       a.RawSliceManifestSHA256,
		EffectiveSliceManifestSHA256: a.EffectiveSliceManifestSHA256,
		TruncationReason:             a.TruncationReason,
	})
	attemptStatus := AttemptStatusOK
	if t.err != nil {
		attemptStatus = AttemptStatusError
	}
	if !traceTagPattern.MatchString(t.tag) {
		t.tag = ""
	}
	if !workerRunIDPattern.MatchString(t.workerRunID) {
		t.workerRunID = ""
	}
	if !upstreamIDPattern.MatchString(t.resp.FinishReason) {
		t.resp.FinishReason = ""
	}
	rec := map[string]any{
		"ts":                    time.Now().UTC().Format(time.RFC3339Nano),
		"trace_tag":             t.tag,
		"worker_run_id":         t.workerRunID,
		"attempt_id":            a.AttemptID,
		"audit_required":        t.required,
		"attempt":               t.attempt,
		"pool":                  t.pool,
		"model":                 t.model,
		"kind":                  t.kind,
		"mode":                  "http",
		"input_tokens":          t.resp.Usage.PromptTokens,
		"output_tokens":         t.resp.Usage.CompletionTokens,
		"cache_read_tokens":     t.resp.Usage.CacheReadTokens,
		"cache_creation_tokens": t.resp.Usage.CacheCreationTokens,
		"http_status":           a.HTTPStatus,
		"request_id":            reqID,
		"upstream_id":           upID,
		"request_sha256":        a.RequestSHA256,
		"response_sha256":       a.ResponseSHA256,
		"response_bytes":        a.ResponseBytes,
		"duration_ms":           t.duration.Milliseconds(),
		"finish_reason":         t.resp.FinishReason,
		"prompt_tokens":         t.resp.Usage.PromptTokens,
		"completion_tokens":     t.resp.Usage.CompletionTokens,
		"total_tokens":          t.resp.Usage.TotalTokens,
		"content_chars":         len(t.resp.Content),
		"content_sha256":        SHA256Hex([]byte(t.resp.Content)),
		"slice_audit":           normAudit.SliceAudit,
		"slice_manifest_sha256": normAudit.SliceManifestSHA256,
		"slice_count":           normAudit.SliceCount,
		"any_truncated":         normAudit.AnyTruncated,
		"artifact_sha256":       normAudit.ArtifactSHA256,
		// Input-manifest extension (metadata only, zero plaintext).
		"raw_slice_manifest_sha256":       normAudit.RawSliceManifestSHA256,
		"effective_slice_manifest_sha256": normAudit.EffectiveSliceManifestSHA256,
		"truncation_reason":               normAudit.TruncationReason,
		"witness_sha256":                  normalizeSHA256Hex(a.WitnessSHA256),
		"attempt_status":                  attemptStatus,
	}
	if t.kind == "worktree_agent" || t.kind == "command" {
		rec["mode"] = t.kind
		rec["exit_code"] = t.resp.ExitCode
	}
	if traceDenyTiers[t.denyTier] {
		rec["gate_deny_tier"] = t.denyTier
	}
	if t.unchanged != nil {
		rec["unchanged_rewrite"] = *t.unchanged
	}
	if run := t.resp.Agent; run != nil {
		rec["agent_turns"], rec["agent_model_requests"] = run.Turns, run.ModelRequests
		if run.StopReason != "" {
			rec["agent_stop_reason"] = run.StopReason
		}
	}
	if t.err != nil {
		rec["error"] = "INNER_LLM_CALL_FAILED"
		if strings.HasPrefix(t.err.Error(), "AUDIT_WITNESS_WRITE_FAILED") {
			rec["error"] = "AUDIT_WITNESS_WRITE_FAILED"
		}
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("AUDIT_TRACE_ENCODE_FAILED: %w", err)
	}
	return appendTrace(tracePath, append(line, '\n'))
}

func (r *Router) callOpenAICompatible(ctx context.Context, poolName string, pool config.LLMPoolConfig, req CompletionRequest, maxTokens int) (CompletionResponse, error) {
	if strings.TrimSpace(pool.Endpoint) == "" {
		return CompletionResponse{}, fmt.Errorf("pool %q missing endpoint", poolName)
	}
	if err := config.ValidateEndpoint(pool.Endpoint, r.cfg.RequirePrivateEndpoint, r.cfg.AllowedEndpointHosts); err != nil {
		return CompletionResponse{}, fmt.Errorf("POLICY_DENIED: pool %q %w", poolName, err)
	}
	bodyObj := map[string]any{
		"model":          pool.Model,
		"max_tokens":     maxTokens,
		"stream":         true,
		"stream_options": map[string]any{"include_usage": true},
		"messages": []map[string]string{
			{"role": "system", "content": req.SystemPrompt},
			{"role": "user", "content": req.UserPrompt},
		},
	}
	applyReasoningOptions(bodyObj, pool, true)
	payload, err := json.Marshal(bodyObj)
	if err != nil {
		return CompletionResponse{}, err
	}
	audit := auditFrom(ctx)
	audit.RequestSHA256 = SHA256Hex(payload)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, pool.Endpoint, bytes.NewReader(payload))
	if err != nil {
		return CompletionResponse{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if pool.APIKeyEnv != "" {
		if key := strings.TrimSpace(os.Getenv(pool.APIKeyEnv)); key != "" {
			httpReq.Header.Set("Authorization", "Bearer "+key)
		}
	}

	resp, err := r.httpClient.Do(httpReq)
	if err != nil {
		return CompletionResponse{}, fmt.Errorf("inner_llm http call failed: %w", err)
	}
	defer resp.Body.Close()
	captureHTTP(audit, resp)
	body := newHashingBody(resp.Body)
	defer body.finish(audit)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.ReadAll(io.LimitReader(body, 4096))
		return CompletionResponse{}, &UpstreamHTTPError{
			Status:     resp.StatusCode,
			RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), r.now()),
		}
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "text/event-stream") {
		return parseOpenAISSE(body, poolName, pool.Model, audit)
	}

	raw, err := io.ReadAll(io.LimitReader(body, 4<<20))
	if err != nil {
		return CompletionResponse{}, err
	}
	if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("data:")) {
		return parseOpenAISSE(bytes.NewReader(raw), poolName, pool.Model, audit)
	}

	var parsed struct {
		ID      string `json:"id"`
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
				Content          string `json:"content"`
				ReasoningContent string `json:"reasoning_content"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
			TotalTokens      int `json:"total_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return CompletionResponse{}, fmt.Errorf("decode inner_llm response: %w", err)
	}
	audit.UpstreamID = parsed.ID
	usage := TokenUsage{
		PromptTokens:     parsed.Usage.PromptTokens,
		CompletionTokens: parsed.Usage.CompletionTokens,
		TotalTokens:      parsed.Usage.TotalTokens,
	}
	if len(parsed.Choices) == 0 {
		return CompletionResponse{
			Pool:  poolName,
			Model: pool.Model,
			Usage: usage,
		}, errors.New("inner_llm returned zero choices")
	}
	if msg := parsed.Choices[0].Message; msg.Content == "" && msg.ReasoningContent != "" {
		return CompletionResponse{
			Pool:         poolName,
			Model:        pool.Model,
			FinishReason: parsed.Choices[0].FinishReason,
			Usage:        usage,
		}, errThinkingExhausted(parsed.Choices[0].FinishReason)
	}
	return CompletionResponse{
		Pool:         poolName,
		Model:        pool.Model,
		Content:      parsed.Choices[0].Message.Content,
		FinishReason: parsed.Choices[0].FinishReason,
		Usage:        usage,
	}, nil
}

func parseOpenAISSE(r io.Reader, poolName, model string, audit *CallAudit) (CompletionResponse, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	var content strings.Builder
	var finishReason string
	var usage TokenUsage
	chunks, reasoningChunks := 0, 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "" || data == "[DONE]" {
			continue
		}
		var ev struct {
			ID      string `json:"id"`
			Choices []struct {
				FinishReason string `json:"finish_reason"`
				Delta        struct {
					Content          string `json:"content"`
					ReasoningContent string `json:"reasoning_content"`
				} `json:"delta"`
			} `json:"choices"`
			Usage *struct {
				PromptTokens     int `json:"prompt_tokens"`
				CompletionTokens int `json:"completion_tokens"`
				TotalTokens      int `json:"total_tokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal([]byte(data), &ev); err != nil {
			continue
		}
		chunks++
		if audit.UpstreamID == "" && ev.ID != "" {
			audit.UpstreamID = ev.ID
		}
		if ev.Usage != nil && (ev.Usage.TotalTokens > 0 || ev.Usage.PromptTokens > 0 || ev.Usage.CompletionTokens > 0) {
			usage = TokenUsage{
				PromptTokens:     ev.Usage.PromptTokens,
				CompletionTokens: ev.Usage.CompletionTokens,
				TotalTokens:      ev.Usage.TotalTokens,
			}
		}
		for _, ch := range ev.Choices {
			if ch.Delta.Content != "" {
				content.WriteString(ch.Delta.Content)
			}
			if ch.Delta.ReasoningContent != "" {
				reasoningChunks++
			}
			if ch.FinishReason != "" {
				finishReason = ch.FinishReason
			}
		}
	}
	if err := sc.Err(); err != nil {
		return CompletionResponse{}, fmt.Errorf("read inner_llm sse stream: %w", err)
	}
	if chunks == 0 {
		return CompletionResponse{}, errors.New("inner_llm sse stream returned zero chunks")
	}
	if content.Len() == 0 && reasoningChunks > 0 {
		return CompletionResponse{
			Pool:         poolName,
			Model:        model,
			FinishReason: finishReason,
			Usage:        usage,
		}, errThinkingExhausted(finishReason)
	}
	return CompletionResponse{
		Pool:         poolName,
		Model:        model,
		Content:      content.String(),
		FinishReason: finishReason,
		Usage:        usage,
	}, nil
}

func (r *Router) callAnthropicMessages(ctx context.Context, poolName string, pool config.LLMPoolConfig, req CompletionRequest, maxTokens int) (CompletionResponse, error) {
	if strings.TrimSpace(pool.Endpoint) == "" {
		return CompletionResponse{}, fmt.Errorf("pool %q missing endpoint", poolName)
	}
	if err := config.ValidateEndpoint(pool.Endpoint, r.cfg.RequirePrivateEndpoint, r.cfg.AllowedEndpointHosts); err != nil {
		return CompletionResponse{}, fmt.Errorf("POLICY_DENIED: pool %q %w", poolName, err)
	}
	bodyObj := map[string]any{
		"model":      pool.Model,
		"max_tokens": maxTokens,
		"stream":     true,
		"system":     req.SystemPrompt,
		"messages": []map[string]string{
			{"role": "user", "content": req.UserPrompt},
		},
	}
	applyReasoningOptions(bodyObj, pool, false)
	payload, err := json.Marshal(bodyObj)
	if err != nil {
		return CompletionResponse{}, err
	}
	audit := auditFrom(ctx)
	audit.RequestSHA256 = SHA256Hex(payload)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, pool.Endpoint, bytes.NewReader(payload))
	if err != nil {
		return CompletionResponse{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("anthropic-version", "2023-06-01")
	if pool.APIKeyEnv != "" {
		if key := strings.TrimSpace(os.Getenv(pool.APIKeyEnv)); key != "" {
			httpReq.Header.Set("x-api-key", key)
		}
	}

	resp, err := r.httpClient.Do(httpReq)
	if err != nil {
		return CompletionResponse{}, fmt.Errorf("inner_llm http call failed: %w", err)
	}
	defer resp.Body.Close()
	captureHTTP(audit, resp)
	body := newHashingBody(resp.Body)
	defer body.finish(audit)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.ReadAll(io.LimitReader(body, 4096))
		return CompletionResponse{}, &UpstreamHTTPError{
			Status:     resp.StatusCode,
			RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), r.now()),
		}
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "text/event-stream") {
		return parseAnthropicSSE(body, poolName, pool.Model, audit)
	}

	raw, err := io.ReadAll(io.LimitReader(body, 4<<20))
	if err != nil {
		return CompletionResponse{}, err
	}
	trimmed := bytes.TrimSpace(raw)
	if bytes.HasPrefix(trimmed, []byte("event:")) || bytes.HasPrefix(trimmed, []byte("data:")) {
		return parseAnthropicSSE(bytes.NewReader(raw), poolName, pool.Model, audit)
	}

	var parsed struct {
		ID         string `json:"id"`
		StopReason string `json:"stop_reason"`
		Content    []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		Usage anthropicUsage `json:"usage"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return CompletionResponse{}, fmt.Errorf("decode inner_llm anthropic response: %w", err)
	}
	audit.UpstreamID = parsed.ID
	var sb strings.Builder
	thinkingBlocks := 0
	for _, blk := range parsed.Content {
		if blk.Type == "text" || blk.Type == "" {
			sb.WriteString(blk.Text)
		}
		if blk.Type == "thinking" || blk.Type == "redacted_thinking" {
			thinkingBlocks++
		}
	}
	if sb.Len() == 0 && thinkingBlocks > 0 {
		return CompletionResponse{
			Pool:         poolName,
			Model:        pool.Model,
			FinishReason: parsed.StopReason,
			Usage:        parsed.Usage.tokens(),
		}, errThinkingExhausted(parsed.StopReason)
	}
	if sb.Len() == 0 {
		return CompletionResponse{
			Pool:         poolName,
			Model:        pool.Model,
			FinishReason: parsed.StopReason,
			Usage:        parsed.Usage.tokens(),
		}, errors.New("inner_llm returned empty content")
	}
	return CompletionResponse{
		Pool:         poolName,
		Model:        pool.Model,
		Content:      sb.String(),
		FinishReason: parsed.StopReason,
		Usage:        parsed.Usage.tokens(),
	}, nil
}

func parseAnthropicSSE(r io.Reader, poolName, model string, audit *CallAudit) (CompletionResponse, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	var content strings.Builder
	var stopReason string
	var usage anthropicUsage
	events, thinkingDeltas := 0, 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "" || data == "[DONE]" {
			continue
		}
		var ev struct {
			Type  string `json:"type"`
			Error *struct {
				Type    string `json:"type"`
				Message string `json:"message"`
			} `json:"error"`
			Message *struct {
				ID    string         `json:"id"`
				Usage anthropicUsage `json:"usage"`
			} `json:"message"`
			Delta *struct {
				Type       string `json:"type"`
				Text       string `json:"text"`
				StopReason string `json:"stop_reason"`
			} `json:"delta"`
			Usage anthropicUsage `json:"usage"`
		}
		if err := json.Unmarshal([]byte(data), &ev); err != nil {
			continue
		}
		events++
		switch ev.Type {
		case "error":
			if ev.Error != nil {
				return CompletionResponse{}, fmt.Errorf("inner_llm anthropic sse error (%s): %s", ev.Error.Type, ev.Error.Message)
			}
			return CompletionResponse{}, errors.New("inner_llm anthropic sse error")
		case "message_start":
			if ev.Message != nil && ev.Message.ID != "" {
				audit.UpstreamID = ev.Message.ID
			}
			if ev.Message != nil {
				usage = ev.Message.Usage
			}
		case "content_block_delta":
			if ev.Delta != nil && ev.Delta.Type == "text_delta" {
				content.WriteString(ev.Delta.Text)
			}
			if ev.Delta != nil && ev.Delta.Type == "thinking_delta" {
				thinkingDeltas++
			}
		case "message_delta":
			if ev.Delta != nil && ev.Delta.StopReason != "" {
				stopReason = ev.Delta.StopReason
			}
			usage.InputTokens = max(usage.InputTokens, ev.Usage.InputTokens)
			usage.OutputTokens = max(usage.OutputTokens, ev.Usage.OutputTokens)
			usage.CacheRead = max(usage.CacheRead, ev.Usage.CacheRead)
			usage.CacheCreation = max(usage.CacheCreation, ev.Usage.CacheCreation)
		}
	}
	if err := sc.Err(); err != nil {
		return CompletionResponse{}, fmt.Errorf("read inner_llm anthropic sse: %w", err)
	}
	if content.Len() == 0 && thinkingDeltas > 0 {
		return CompletionResponse{
			Pool:         poolName,
			Model:        model,
			FinishReason: stopReason,
			Usage:        usage.tokens(),
		}, errThinkingExhausted(stopReason)
	}
	if events == 0 || content.Len() == 0 {
		return CompletionResponse{
			Pool:         poolName,
			Model:        model,
			FinishReason: stopReason,
			Usage:        usage.tokens(),
		}, errors.New("inner_llm anthropic sse returned empty content")
	}
	return CompletionResponse{
		Pool:         poolName,
		Model:        model,
		Content:      content.String(),
		FinishReason: stopReason,
		Usage:        usage.tokens(),
	}, nil
}

// Output caps of one command-pool call.
const (
	commandOutputLimit = 16 << 20
	commandStderrLimit = 1 << 20
)

func (r *Router) callCommand(ctx context.Context, poolName string, pool config.LLMPoolConfig, req CompletionRequest, maxTokens int) (CompletionResponse, error) {
	if strings.TrimSpace(pool.Command) == "" {
		return CompletionResponse{}, fmt.Errorf("pool %q missing command", poolName)
	}
	cmd := exec.CommandContext(ctx, pool.Command, pool.Args...)
	cmdReq := map[string]any{
		"pool":          poolName,
		"model":         pool.Model,
		"system_prompt": req.SystemPrompt,
		"user_prompt":   req.UserPrompt,
		"max_tokens":    maxTokens,
	}
	applyReasoningOptions(cmdReq, pool, true)
	inBytes, err := json.Marshal(cmdReq)
	if err != nil {
		return CompletionResponse{}, err
	}
	audit := auditFrom(ctx)
	audit.RequestSHA256 = SHA256Hex(inBytes)
	cmd.Stdin = bytes.NewReader(inBytes)
	cmd.Env = procenv.Scrubbed(os.Environ())
	stdout := procenv.LimitedBuffer{Max: commandOutputLimit}
	stderr := procenv.LimitedBuffer{Max: commandStderrLimit}
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	procenv.ConfigureProcessGroup(cmd)
	runErr := cmd.Run()
	procenv.KillProcessGroup(cmd)
	audit.ResponseSHA256 = SHA256Hex(stdout.Bytes())
	audit.ResponseBytes = int64(stdout.Len())
	if runErr != nil {
		// Cmd.Wait reports ExitError ("signal: killed") before the context cause
		// that killed the process. Join both so errors.Is(err, context.Canceled/
		// DeadlineExceeded) works while the exit diagnostic stays in-process.
		if ctxErr := ctx.Err(); ctxErr != nil {
			return CompletionResponse{}, fmt.Errorf("inner_llm command interrupted: %w", errors.Join(ctxErr, runErr))
		}
		return CompletionResponse{}, fmt.Errorf("inner_llm command failed: %w", runErr)
	}
	if stdout.Exceeded() {
		return CompletionResponse{}, fmt.Errorf("inner_llm command: %w", procenv.ErrOutputLimit)
	}
	var out struct {
		ID      string `json:"id"`
		Content string `json:"content"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		return CompletionResponse{}, fmt.Errorf("decode inner_llm command output: %w", err)
	}
	audit.UpstreamID = out.ID
	return CompletionResponse{
		Pool:    poolName,
		Model:   pool.Model,
		Content: out.Content,
	}, nil
}
