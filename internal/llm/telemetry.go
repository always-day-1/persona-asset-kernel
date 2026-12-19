package llm

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
)

// maxPrefixFingerprintBody bounds the JSON parsed solely for prefix hashes.
// Larger bodies still relay normally; their fingerprint is marked unavailable.
const maxPrefixFingerprintBody = 8 << 20

// maxTelemetryRequests bounds the per-message-request slice so an unusually
// long session cannot grow the receipt without limit. The total attempt count
// is still retained separately.
const maxTelemetryRequests = 128

// maxSeenResultHashes bounds the duplicate-result hash set. It is an
// observability dedup cache, not correctness state: once full, further results
// are still counted but no longer compared.
const maxSeenResultHashes = 4096

// buildAgentTelemetry merges stream-derived tool/thinking accounting with the
// relay's per-request wall timing and the budget pass report. It never reads
// or retains message text beyond the fixed-size hashes already accumulated.
//
// messageRequests/countTokenRequests are the split counters: model_requests
// counts only /v1/messages generation calls so it reconciles with the requests
// slice, while count_tokens is reported separately.
func buildAgentTelemetry(messageRequests, countTokenRequests int, stream agentStream, relayMetrics []RequestMetric, usage TokenUsage, budget ToolResultBudgetReport, maxChars int) *AgentTelemetry {
	tel := &AgentTelemetry{
		ModelRequests:       messageRequests,
		CountTokenRequests:  countTokenRequests,
		Requests:            slices.Clone(relayMetrics),
		InputTokens:         usage.PromptTokens,
		CacheReadTokens:     usage.CacheReadTokens,
		CacheCreationTokens: usage.CacheCreationTokens,
		OutputTokens:        usage.CompletionTokens,
		ThinkingChars:       stream.ThinkingChars,
		Tools:               stream.tel.build(),
	}
	for _, m := range relayMetrics {
		tel.RequestWallMsTotal += m.WallMs
		if m.WallMs > tel.RequestWallMsMax {
			tel.RequestWallMsMax = m.WallMs
		}
		if tel.FirstByteMs == 0 && m.TTFBMs > 0 {
			tel.FirstByteMs = m.TTFBMs
		}
		switch m.UsageStatus {
		case "unknown":
			tel.CacheMissUnknownRequests++
		case "known":
			tel.CacheMissKnownRequests++
			if m.CacheMissExtra != nil {
				tel.CacheMissExtraTokens += *m.CacheMissExtra
				if *m.CacheMissExtra > 0 {
					tel.CacheMissRequests++
				}
			}
		}
		if m.Prefix != nil {
			if m.Prefix.Forwarded.CacheBreak {
				tel.CacheBreaks++
			}
			if m.Prefix.Raw.CacheBreak {
				tel.RawPrefixBreaks++
			}
			if m.Prefix.KernelBreak {
				tel.KernelPrefixBreaks++
			}
		}
	}
	tel.DuplicateResultBytes = stream.tel.duplicateBytes()
	if maxChars > 0 {
		// Report budget status whenever the pass is enabled, even when zero
		// blocks were truncated, so operators can confirm it is active.
		b := budget
		b.Enabled = true
		b.MaxChars = maxChars
		tel.ToolResultBudget = &b
	}
	return tel
}

// ToolUsageStats is content-free per-tool accounting for one agent session.
// It never retains tool arguments or result text.
type ToolUsageStats struct {
	// Calls counts tool_use blocks resolved to this tool name.
	Calls int `json:"calls"`
	// ResultBytes is the summed UTF-8 byte length of tool results.
	ResultBytes int64 `json:"result_bytes"`
	// MaxResultBytes is the largest single result byte length.
	MaxResultBytes int `json:"max_result_bytes"`
	// DuplicateResultBytes counts bytes of results whose content hash was
	// already seen in the same session (repeat reads/greps).
	DuplicateResultBytes int64 `json:"duplicate_result_bytes"`
}

// RequestMetric is one /v1/messages attempt's content-free timing, status and
// output accounting. Count-token calls are excluded because they are metered
// separately.
type RequestMetric struct {
	WallMs       int64 `json:"wall_ms"`
	TTFBMs       int64 `json:"ttfb_ms,omitempty"`
	Status       int   `json:"status,omitempty"`
	OutputTokens int   `json:"output_tokens,omitempty"`
	// InputTokens/CacheReadTokens/CacheCreationTokens are the upstream usage
	// counters for this request. PromptTokens = input + cache_read +
	// cache_creation, matching the "previous prompt" used in cache-miss
	// attribution.
	InputTokens         int `json:"input_tokens,omitempty"`
	CacheReadTokens     int `json:"cache_read_tokens,omitempty"`
	CacheCreationTokens int `json:"cache_creation_tokens,omitempty"`
	PromptTokens        int `json:"prompt_tokens,omitempty"`
	// UsageStatus is "known", "unknown" (a 2xx response without parseable
	// usage), or "not_applicable" (non-2xx/no usage tap).
	UsageStatus string `json:"usage_status,omitempty"`
	// CacheMissExtra = max(0, previous prompt - current cache_read). It is a
	// pointer so an observed zero is distinguishable from unknown. Status is
	// "known", "no_previous", "previous_unknown" or "unknown".
	CacheMissExtra  *int   `json:"cache_miss_extra,omitempty"`
	CacheMissStatus string `json:"cache_miss_status,omitempty"`
	// Prefix compares content-free message hashes for the CLI's raw request and
	// the kernel-forwarded body against the previous generation request.
	Prefix *RequestPrefix `json:"prefix,omitempty"`
	// Budget is the per-request tool_result budget report when enabled.
	Budget *ToolResultBudgetReport `json:"budget,omitempty"`
}

// RequestPrefix bundles both views of one request. KernelBreak means the raw
// history was append-only while the forwarded history changed an older message
// or the system/tools prefix, implicating a kernel transformation rather than
// the CLI or upstream cache routing.
type RequestPrefix struct {
	Raw         PrefixDiff `json:"raw"`
	Forwarded   PrefixDiff `json:"forwarded"`
	KernelBreak bool       `json:"kernel_break,omitempty"`
}

// PrefixDiff is a content-free comparison with the previous request.
// FirstChanged is -1 for a first request, invalid fingerprint or identical
// messages; on append-only requests it equals the previous message count (the
// first newly appended message index). CommonPrefix counts unchanged leading
// messages. PrefixHash covers system, tools and every current message hash.
type PrefixDiff struct {
	Valid            bool   `json:"valid"`
	Messages         int    `json:"messages"`
	PreviousMessages int    `json:"previous_messages,omitempty"`
	CommonPrefix     int    `json:"common_prefix"`
	FirstChanged     int    `json:"first_changed"`
	PrefixHash       string `json:"prefix_hash,omitempty"`
	SystemHash       string `json:"system_hash,omitempty"`
	ToolsHash        string `json:"tools_hash,omitempty"`
	SystemChanged    bool   `json:"system_changed,omitempty"`
	ToolsChanged     bool   `json:"tools_changed,omitempty"`
	CacheBreak       bool   `json:"cache_break"`
	BreakReason      string `json:"break_reason,omitempty"`
}

// AgentTelemetry is the content-free per-session observability bundle. Every
// field is a count, byte length or duration; source text, parameters and
// result bodies are never stored here.
type AgentTelemetry struct {
	ModelRequests      int   `json:"model_requests"`
	CountTokenRequests int   `json:"count_token_requests,omitempty"`
	RequestWallMsTotal int64 `json:"request_wall_ms_total"`
	RequestWallMsMax   int64 `json:"request_wall_ms_max"`
	// SessionWallMs is the whole worktree_agent subprocess wall time, including
	// all model calls and local tool execution (the "tool loop").
	SessionWallMs int64 `json:"session_wall_ms,omitempty"`
	// FirstByteMs is the time-to-first-upstream-byte of the first model call,
	// i.e. the model queue + prefill latency before streaming starts.
	FirstByteMs int64           `json:"first_byte_ms,omitempty"`
	Requests    []RequestMetric `json:"requests,omitempty"`
	// RequestMetricsTotal is the total /v1/messages attempts observed, even
	// after Requests is capped at maxTelemetryRequests.
	RequestMetricsTotal  int                       `json:"request_metrics_total,omitempty"`
	InputTokens          int                       `json:"input_tokens"`
	CacheReadTokens      int                       `json:"cache_read_tokens,omitempty"`
	CacheCreationTokens  int                       `json:"cache_creation_tokens,omitempty"`
	OutputTokens         int                       `json:"output_tokens"`
	ThinkingChars        int                       `json:"thinking_chars"`
	Tools                map[string]ToolUsageStats `json:"tools,omitempty"`
	DuplicateResultBytes int64                     `json:"duplicate_result_bytes,omitempty"`
	// CacheBreaks counts forwarded requests whose older message prefix or
	// system/tools fingerprint changed. RawPrefixBreaks counts the same for the
	// CLI body; KernelPrefixBreaks isolates breaks introduced after forwarding.
	CacheBreaks        int `json:"cache_breaks,omitempty"`
	RawPrefixBreaks    int `json:"raw_prefix_breaks,omitempty"`
	KernelPrefixBreaks int `json:"kernel_prefix_breaks,omitempty"`
	// CacheMissRequests counts known requests with positive cache_miss_extra;
	// CacheMissExtraTokens is their sum. Unknown usage is never converted to 0.
	CacheMissRequests        int `json:"cache_miss_requests,omitempty"`
	CacheMissExtraTokens     int `json:"cache_miss_extra_tokens,omitempty"`
	CacheMissKnownRequests   int `json:"cache_miss_known_requests,omitempty"`
	CacheMissUnknownRequests int `json:"cache_miss_unknown_requests,omitempty"`
	// ToolResultBudget summarises the deterministic result budget pass. It is
	// present whenever the pool configured a positive cap, including zero
	// truncations.
	ToolResultBudget *ToolResultBudgetReport `json:"tool_result_budget,omitempty"`
	// WorkerRunID joins this session to the worker_run audit event and the
	// llm trace. It is internal only and never serialized into the receipt.
	WorkerRunID string `json:"-"`
}

// toolTelemetryAccumulator aggregates tool result observations during stream
// parsing. It keeps only fixed-size content hashes, never the result text.
type toolTelemetryAccumulator struct {
	tools       map[string]*ToolUsageStats
	names       map[string]string
	seenResults map[string]struct{}
}

func newToolTelemetryAccumulator() *toolTelemetryAccumulator {
	return &toolTelemetryAccumulator{
		tools:       map[string]*ToolUsageStats{},
		names:       map[string]string{},
		seenResults: map[string]struct{}{},
	}
}

func (a *toolTelemetryAccumulator) noteToolUse(id, name string) {
	if a == nil || id == "" || name == "" {
		return
	}
	a.names[id] = name
}

func (a *toolTelemetryAccumulator) noteResult(toolUseID, name, text string) {
	if a == nil {
		return
	}
	if name == "" {
		name = a.names[toolUseID]
	}
	if name == "" {
		name = "_unknown"
	}
	stats := a.tools[name]
	if stats == nil {
		stats = &ToolUsageStats{}
		a.tools[name] = stats
	}
	stats.Calls++
	n := len(text)
	stats.ResultBytes += int64(n)
	if n > stats.MaxResultBytes {
		stats.MaxResultBytes = n
	}
	hash := SHA256Hex([]byte(text))
	if _, seen := a.seenResults[hash]; seen {
		stats.DuplicateResultBytes += int64(n)
	} else if len(a.seenResults) < maxSeenResultHashes {
		a.seenResults[hash] = struct{}{}
	}
}

func (a *toolTelemetryAccumulator) build() map[string]ToolUsageStats {
	if a == nil || len(a.tools) == 0 {
		return nil
	}
	out := make(map[string]ToolUsageStats, len(a.tools))
	for name, stats := range a.tools {
		out[name] = *stats
	}
	return out
}

func (a *toolTelemetryAccumulator) duplicateBytes() int64 {
	if a == nil {
		return 0
	}
	var total int64
	for _, stats := range a.tools {
		total += stats.DuplicateResultBytes
	}
	return total
}

// recordRequestMetric appends one relay request metric under the caller's lock
// and keeps at most maxTelemetryRequests entries. A sub-millisecond local call
// is still recorded with WallMs=0 so per-request counts are not lost.
func recordRequestMetric(metrics []RequestMetric, m RequestMetric) []RequestMetric {
	if len(metrics) >= maxTelemetryRequests {
		metrics = append(metrics[:0], metrics[1:]...)
	}
	return append(metrics, m)
}

// ---------------------------------------------------------------------------
// Content-free request prefix fingerprints
// ---------------------------------------------------------------------------

type bodyFingerprint struct {
	valid         bool
	messageHashes []string
	systemHash    string
	systemPresent bool
	toolsHash     string
	toolsPresent  bool
	prefixHash    string
}

func canonicalJSONHash(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return SHA256Hex(raw), nil
}

func fingerprintRequestBody(body []byte) bodyFingerprint {
	if len(body) == 0 || len(body) > maxPrefixFingerprintBody {
		return bodyFingerprint{}
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil || doc == nil {
		return bodyFingerprint{}
	}
	fp := bodyFingerprint{valid: true}
	if messages, ok := doc["messages"].([]any); ok {
		fp.messageHashes = make([]string, 0, len(messages))
		for _, msg := range messages {
			h, err := canonicalJSONHash(msg)
			if err != nil {
				return bodyFingerprint{}
			}
			fp.messageHashes = append(fp.messageHashes, h)
		}
	}
	if v, ok := doc["system"]; ok {
		h, err := canonicalJSONHash(v)
		if err != nil {
			return bodyFingerprint{}
		}
		fp.systemHash, fp.systemPresent = h, true
	}
	if v, ok := doc["tools"]; ok {
		h, err := canonicalJSONHash(v)
		if err != nil {
			return bodyFingerprint{}
		}
		fp.toolsHash, fp.toolsPresent = h, true
	}
	h := sha256.New()
	write := func(s string) {
		_, _ = h.Write([]byte(s))
		_, _ = h.Write([]byte{0})
	}
	write(fp.systemHash)
	write(fp.toolsHash)
	for _, mh := range fp.messageHashes {
		write(mh)
	}
	fp.prefixHash = hex.EncodeToString(h.Sum(nil))
	return fp
}

func diffPrefixFingerprint(prev, curr bodyFingerprint, hasPrev bool) PrefixDiff {
	d := PrefixDiff{
		Valid:        curr.valid,
		Messages:     len(curr.messageHashes),
		FirstChanged: -1,
		PrefixHash:   curr.prefixHash,
		SystemHash:   curr.systemHash,
		ToolsHash:    curr.toolsHash,
	}
	if !curr.valid {
		d.Valid = false
		return d
	}
	if !hasPrev || !prev.valid {
		d.BreakReason = "baseline"
		return d
	}
	d.PreviousMessages = len(prev.messageHashes)
	common := 0
	for common < len(prev.messageHashes) && common < len(curr.messageHashes) &&
		prev.messageHashes[common] == curr.messageHashes[common] {
		common++
	}
	d.CommonPrefix = common

	var reasons []string
	// A difference inside the previous message range, or a shorter history,
	// rewrites the cached prefix. Appending new messages does not.
	if common < len(prev.messageHashes) {
		d.FirstChanged = common
		reasons = append(reasons, "messages")
	} else if len(curr.messageHashes) > len(prev.messageHashes) {
		d.FirstChanged = common
	}
	if prev.systemPresent != curr.systemPresent || prev.systemHash != curr.systemHash {
		d.SystemChanged = true
		reasons = append(reasons, "system")
	}
	if prev.toolsPresent != curr.toolsPresent || prev.toolsHash != curr.toolsHash {
		d.ToolsChanged = true
		reasons = append(reasons, "tools")
	}
	d.CacheBreak = len(reasons) > 0
	d.BreakReason = strings.Join(reasons, ",")
	return d
}
