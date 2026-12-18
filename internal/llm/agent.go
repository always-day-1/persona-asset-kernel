package llm

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/procenv"
	"github.com/always-day-1/persona-asset-kernel/internal/runid"
)

// Agent sandbox layout. The session shares the host network; its model
// traffic goes to a per-session relay the kernel binds on an ephemeral host
// loopback port behind a random token (HostLoopbackRelay), or, for the legacy
// agent-relay path, to a kernel-owned Unix socket through an in-sandbox port.
const (
	AgentRelayCommand = "agent-relay"
	// AgentCLITarget is the canonical virtual mount target of the agent CLI
	// executable shared between llm.callAgent and platform sandbox launchers.
	AgentCLITarget = "/opt/claude/claude"
	// AgentSettingsTarget is the canonical virtual mount target of the read-only
	// agent settings JSON file shared between llm.callAgent and platform sandbox launchers.
	AgentSettingsTarget = "/etc/agent/settings.json"
	agentWorkDir        = "/work"
	agentHome           = "/home/agent"
	agentRunDir         = "/run/agent"
	agentKernel         = "/opt/kernel/persona-asset-kernel"
	agentListen         = "127.0.0.1:17080"
	// Streaming output carries every turn, not just a final result, so the
	// stdout cap is sized for a full session rather than one JSON object.
	agentMaxStdout = 64 << 20
	agentMaxStderr = 64 << 10
	agentMaxBody   = 32 << 20
)

type anthropicUsage struct {
	InputTokens   int `json:"input_tokens"`
	OutputTokens  int `json:"output_tokens"`
	CacheRead     int `json:"cache_read_input_tokens"`
	CacheCreation int `json:"cache_creation_input_tokens"`
}

func (usage anthropicUsage) tokens() TokenUsage {
	u := TokenUsage{
		PromptTokens:        max(0, usage.InputTokens),
		CompletionTokens:    max(0, usage.OutputTokens),
		CacheReadTokens:     max(0, usage.CacheRead),
		CacheCreationTokens: max(0, usage.CacheCreation),
	}
	saturatingAddInt(&u.TotalTokens, u.PromptTokens)
	saturatingAddInt(&u.TotalTokens, u.CompletionTokens)
	saturatingAddInt(&u.TotalTokens, u.CacheReadTokens)
	saturatingAddInt(&u.TotalTokens, u.CacheCreationTokens)
	return u
}

// AgentMount is one host path the sandbox launcher binds.
type AgentMount struct {
	Source, Target string
	Writable       bool
}

// AgentSpec turns a completion request into an isolated multi-turn session.
// Launch wraps the in-sandbox argv and environment into the sandbox command;
// it owns the work copy mount and the toolchain mounts.
type AgentSpec struct {
	Launch   func(ctx context.Context, mounts []AgentMount, argv, env []string) (*exec.Cmd, error)
	ReadOnly bool
	MaxTurns int
	// SessionTimeoutSeconds, when positive, replaces the pool's
	// agent_timeout_seconds for this session in wall mode.
	SessionTimeoutSeconds int
	// SessionCapSeconds, when positive, replaces the pool's
	// agent_max_session_seconds for this session in idle mode.
	SessionCapSeconds int
	// TimeoutSeconds, when positive, caps the session limit.
	TimeoutSeconds int
	ExtraMounts    []AgentMount
	ExtraEnv       []string
	// HostLoopbackRelay binds the model relay directly on an ephemeral host
	// IPv4 loopback port with a per-session random bearer token instead of
	// running an in-sandbox Unix-socket relay on the fixed agentListen port.
	// Every production session sets it: sandboxes share the host network, so
	// a fixed port would collide across concurrent sessions.
	HostLoopbackRelay bool
	// WorkDir is the real host working directory when the sandbox does not
	// remap /work via a mount namespace (macOS), so trajectory notes strip
	// host paths before entering synthesis or redaction gates.
	WorkDir string
	// TempRoot optionally pins the dedicated private 0700 root for agent
	// scratch directories (isolated from same-UID L1 sessions).
	TempRoot string
}

// AgentRun summarises one session for the kernel; it never carries model text.
type AgentRun struct {
	Turns         int
	ModelRequests int
	Subtype       string
	// StopReason names why the kernel ended the session early (idle_timeout,
	// session_cap or deadline); empty when it finished on its own.
	StopReason string
	// Telemetry is the content-free per-session timing/token/tool bundle.
	Telemetry *AgentTelemetry
}

// agentStream is one session's NDJSON stdout reduced to counters. Completed
// reports whether the final result event arrived; when it did not, the turn,
// token and model values are what the session had produced by then, so a
// session the deadline terminated is accounted instead of recorded as no work.
type agentStream struct {
	Subtype        string
	Result         string
	IsError        bool
	Turns          int
	Usage          TokenUsage
	Models         []string
	Completed      bool
	AssistantTexts []string
	ToolNotes      []string
	TestRuns       []TestRunSummary
	// ThinkingChars counts reasoning/thinking runes without retaining the text.
	ThinkingChars int
	tel           *toolTelemetryAccumulator
}

func (stream *agentStream) note(model string) {
	if model == "" || model == "<synthetic>" || slices.Contains(stream.Models, model) {
		return
	}
	stream.Models = append(stream.Models, model)
}

// normalizeModelUsageKey strips the context-window variant suffix that newer
// Claude Code builds append to modelUsage statistics keys (for example
// "claude-sonnet-4-5[1m]" -> "claude-sonnet-4-5"). The suffix marks a context
// window tier, not a distinct model, so the stats key must match the exact
// whitelisted model name. This normalization applies ONLY to modelUsage keys:
// the HTTP relay's exact head.Model whitelist is never relaxed. When no
// non-empty model prefix remains, the original key is returned instead of "":
// stream.note ignores empty names, which would silently drop a malformed bare
// "[1m]" key from the every-model policy check.
func normalizeModelUsageKey(model string) string {
	model = strings.TrimSpace(model)
	if model == "" {
		return ""
	}
	open := strings.LastIndex(model, "[")
	if open < 0 || !strings.HasSuffix(model, "]") {
		return model
	}
	suffix := model[open+1 : len(model)-1]
	if len(suffix) < 2 || suffix[len(suffix)-1] != 'm' {
		return model
	}
	digits := suffix[:len(suffix)-1]
	allDigits := digits != ""
	for _, r := range digits {
		if r < '0' || r > '9' {
			allDigits = false
			break
		}
	}
	if !allDigits {
		return model
	}
	base := strings.TrimSpace(model[:open])
	if base == "" {
		return model
	}
	return base
}

// parseAgentStream reads the event stream and captures bounded in-domain
// assistant text plus compact tool invocation/result trajectory summaries for
// synthesis recovery on max_turns or deadline termination. Nothing captured
// here is ever written to trace logs or returned raw to L1.
func parseAgentStream(raw []byte) agentStream {
	return parseAgentStreamWithWorkDir(raw, "")
}

func parseAgentStreamWithWorkDir(raw []byte, workDir string) agentStream {
	var stream agentStream
	stream.tel = newToolTelemetryAccumulator()
	toolLabels := make(map[string]string)
	testCommands := make(map[string]string)
	editTools := make(map[string]bool)
	workPrefix := ""
	if trimmed := strings.TrimSpace(workDir); trimmed != "" {
		if real, err := canonicalPath(trimmed); err == nil && real != "" {
			workPrefix = filepath.Clean(real)
		} else {
			workPrefix = filepath.Clean(trimmed)
		}
	}
	lines := bytes.Split(raw, []byte("\n"))
	// A pretty-printed single object spans several lines, so a multi-line
	// buffer is also offered whole. Valid NDJSON fails that parse and is then
	// read line by line; a single-line buffer is already covered below.
	if bytes.Contains(bytes.TrimSpace(raw), []byte("\n")) {
		lines = append([][]byte{raw}, lines...)
	}
	for _, line := range lines {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var event struct {
			Type    string `json:"type"`
			Subtype string `json:"subtype"`
			Message struct {
				Model   string         `json:"model"`
				Usage   anthropicUsage `json:"usage"`
				Content []struct {
					Type      string          `json:"type"`
					Text      string          `json:"text"`
					Thinking  string          `json:"thinking"`
					ID        string          `json:"id"`
					Name      string          `json:"name"`
					Input     json.RawMessage `json:"input"`
					ToolUseID string          `json:"tool_use_id"`
					Content   json.RawMessage `json:"content"`
					IsError   bool            `json:"is_error"`
				} `json:"content"`
			} `json:"message"`
			Result     string                     `json:"result"`
			IsError    bool                       `json:"is_error"`
			NumTurns   int                        `json:"num_turns"`
			Usage      anthropicUsage             `json:"usage"`
			ModelUsage map[string]json.RawMessage `json:"modelUsage"`
		}
		if json.Unmarshal(line, &event) != nil {
			continue
		}
		// A single result object with no type is the non-streaming shape; it is
		// still accepted so the parser does not depend on one output format.
		kind := event.Type
		if kind == "" && (event.NumTurns > 0 || event.Result != "" || event.ModelUsage != nil) {
			kind = "result"
		}
		switch kind {
		case "assistant":
			stream.Turns++
			used := event.Message.Usage.tokens()
			addTokenUsage(&stream.Usage, used)
			stream.note(event.Message.Model)
			for _, blk := range event.Message.Content {
				switch blk.Type {
				case "text":
					if trimmed := strings.TrimSpace(blk.Text); trimmed != "" {
						stream.AssistantTexts = append(stream.AssistantTexts, trimmed)
						if len(stream.AssistantTexts) > 16 {
							stream.AssistantTexts = stream.AssistantTexts[len(stream.AssistantTexts)-16:]
						}
					}
				case "thinking", "redacted_thinking":
					// Count only; thinking text is never retained or logged.
					stream.ThinkingChars += runeLen(blk.Thinking)
				case "tool_use":
					label := summarizeToolUse(blk.Name, blk.Input, workPrefix)
					stream.tel.noteToolUse(blk.ID, blk.Name)
					if blk.ID != "" {
						toolLabels[blk.ID] = label
						if command := bashTestCommand(blk.Name, blk.Input); command != "" {
							testCommands[blk.ID] = command
						}
						if isFileMutatingTool(blk.Name) {
							editTools[blk.ID] = true
						}
					}
				}
			}
		case "user":
			for _, blk := range event.Message.Content {
				if blk.Type != "tool_result" {
					continue
				}
				label := toolLabels[blk.ToolUseID]
				if label == "" {
					label = "Tool"
				}
				full := extractToolResultText(blk.Content)
				stream.tel.noteResult(blk.ToolUseID, "", full)
				if editTools[blk.ToolUseID] && !blk.IsError {
					for i := range stream.TestRuns {
						stream.TestRuns[i].Stale = true
					}
				}
				if command := testCommands[blk.ToolUseID]; command != "" {
					stream.TestRuns = appendTestRun(stream.TestRuns, summarizeTestCommand(command, full, blk.IsError))
				}
				body := stripSandboxWorkPrefix(full, workPrefix)
				body = compactHeadTail(strings.TrimSpace(body), 1400)
				if body == "" {
					continue
				}
				status := ""
				if blk.IsError {
					status = " [error]"
				}
				entry := fmt.Sprintf("[%s]%s: %s", label, status, body)
				stream.ToolNotes = appendBoundedToolNote(stream.ToolNotes, entry, 28, 4)
			}
		case "result":
			stream.Completed = true
			stream.Subtype, stream.Result, stream.IsError = event.Subtype, event.Result, event.IsError
			if event.NumTurns > 0 {
				stream.Turns = event.NumTurns
			}
			if final := event.Usage.tokens(); final.TotalTokens > 0 {
				stream.Usage = final
			}
			// modelUsage keys may carry a context-window suffix ([1m]);
			// normalize only these statistics keys before whitelist matching.
			for model := range event.ModelUsage {
				stream.note(normalizeModelUsageKey(model))
			}
		}
	}
	return stream
}

// isFileMutatingTool reports whether a Claude Code tool edits files on disk.
func isFileMutatingTool(name string) bool {
	switch strings.TrimSpace(name) {
	case "Edit", "MultiEdit", "Write", "NotebookEdit":
		return true
	default:
		return false
	}
}

// bashTestCommand returns the command of a Bash tool call that runs a test or
// build tool, or "".
func bashTestCommand(name string, rawInput json.RawMessage) string {
	if strings.TrimSpace(name) != "Bash" || len(rawInput) == 0 {
		return ""
	}
	var input struct {
		Command string `json:"command"`
	}
	if json.Unmarshal(rawInput, &input) != nil {
		return ""
	}
	if classifyTestCommand(input.Command) == "" {
		return ""
	}
	return input.Command
}

func stripSandboxWorkPrefix(s, workDir string) string {
	s = strings.ReplaceAll(s, agentWorkDir+"/", "")
	if workDir != "" && workDir != "/" {
		s = strings.ReplaceAll(s, workDir+"/", "")
		s = strings.ReplaceAll(s, workDir, ".")
	}
	return s
}

func summarizeToolUse(name string, rawInput json.RawMessage, workDir string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "Tool"
	}
	if len(rawInput) == 0 {
		return name
	}
	var m map[string]any
	if err := json.Unmarshal(rawInput, &m); err != nil || len(m) == 0 {
		return name
	}
	strField := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := m[k].(string); ok {
				v = strings.TrimSpace(stripSandboxWorkPrefix(v, workDir))
				if v != "" {
					return compactHeadTail(v, 160)
				}
			}
		}
		return ""
	}
	switch name {
	case "Read", "Edit", "MultiEdit", "Write":
		if p := strField("file_path", "path"); p != "" {
			if off, ok := m["offset"].(float64); ok && off > 0 {
				if lim, ok2 := m["limit"].(float64); ok2 && lim > 0 {
					return fmt.Sprintf("%s %s (L%d+%d)", name, p, int(off), int(lim))
				}
				return fmt.Sprintf("%s %s (L%d)", name, p, int(off))
			}
			return name + " " + p
		}
	case "Grep":
		pat := strField("pattern")
		p := strField("path", "glob")
		if pat != "" && p != "" {
			return fmt.Sprintf("Grep %q in %s", pat, p)
		}
		if pat != "" {
			return fmt.Sprintf("Grep %q", pat)
		}
	case "Glob":
		pat := strField("pattern")
		p := strField("path")
		if pat != "" && p != "" {
			return fmt.Sprintf("Glob %q in %s", pat, p)
		}
		if pat != "" {
			return fmt.Sprintf("Glob %q", pat)
		}
	case "LS":
		if p := strField("path"); p != "" {
			return "LS " + p
		}
	case "Bash":
		if cmd := strField("command"); cmd != "" {
			return "Bash " + cmd
		}
	}
	return name
}

func extractToolResultText(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return ""
	}
	var direct string
	if json.Unmarshal(trimmed, &direct) == nil {
		return direct
	}
	var blocks []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if json.Unmarshal(trimmed, &blocks) == nil {
		var parts []string
		for _, b := range blocks {
			if t := strings.TrimSpace(b.Text); t != "" {
				parts = append(parts, t)
			}
		}
		return strings.Join(parts, "\n")
	}
	return ""
}

func compactHeadTail(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	half := maxRunes / 2
	return string(runes[:half]) + "\n...[truncated]...\n" + string(runes[len(runes)-half:])
}

func appendBoundedToolNote(notes []string, entry string, maxItems, keepHead int) []string {
	notes = append(notes, entry)
	if len(notes) <= maxItems {
		return notes
	}
	if keepHead < 0 || keepHead >= maxItems {
		return notes[len(notes)-maxItems:]
	}
	tailCount := maxItems - keepHead
	out := make([]string, 0, maxItems)
	out = append(out, notes[:keepHead]...)
	out = append(out, notes[len(notes)-tailCount:]...)
	return out
}

// cappedBuffer keeps at most limit bytes and reports overflow.
type cappedBuffer struct {
	bytes.Buffer
	limit    int
	overflow bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if room := b.limit - b.Len(); room < len(p) {
		b.overflow = true
		if room > 0 {
			b.Buffer.Write(p[:room])
		}
		return len(p), nil
	}
	return b.Buffer.Write(p)
}

// messageNoticeKey identifies one message occurrence in a request history.
// The position disambiguates byte-identical repeated messages (four identical
// user turns must not share one notice slot), and the hash guards against
// replaying a stale notice onto a position whose content changed.
type messageNoticeKey struct {
	position int
	hash     string
}

// modelRelay forwards sandbox model calls to the configured gateway. Only the
// Messages API paths and whitelisted models pass; the credential is added
// here and never enters the sandbox.
type modelRelay struct {
	upstream       *url.URL
	key            string
	models         []string
	expectedToken  string
	client         *http.Client
	maxTurns       int
	startedAt      time.Time
	sessionTimeout time.Duration
	thinking       map[string]any
	// toolResultMaxChars enables deterministic per-result head/tail budgeting
	// of tool_result text on forwarded /v1/messages bodies; 0 disables it.
	toolResultMaxChars int
	// blockHostedTools, when true, rejects requests carrying hosted
	// web_search/web_fetch tools, mcp_toolset, or remote mcp_servers entries.
	blockHostedTools bool
	// watch, when set, records every request and response chunk as session
	// progress for the idle watchdog.
	watch *activityWatch

	mu sync.Mutex
	// requests counts every accepted relay POST (messages + count_tokens +
	// any other accepted path). messageRequests/countTokenRequests are the
	// reconciled split used for model_requests and the per-request metrics.
	requests           int
	messageRequests    int
	countTokenRequests int
	msgTurns           int
	softNoticedTurn    int
	maxReqDur          time.Duration
	violations         int
	usage              TokenUsage
	metrics            []RequestMetric
	metricsTotal       int
	resultBudgetReport ToolResultBudgetReport
	// Prefix state compares successive generation requests. Only fixed-size
	// hashes are retained; message bodies are never stored here.
	prevRawPrefix       bodyFingerprint
	prevForwardedPrefix bodyFingerprint
	hasRawPrefix        bool
	hasForwardedPrefix  bool
	// Previous observed upstream prompt for cache_miss_extra. A request with
	// unknown usage marks the chain stale rather than inventing a zero.
	prevPromptTokens int
	hasPrevPrompt    bool
	prevPromptStale  bool
	// noticesByMessage replays an already injected budget notice when the CLI
	// resends its own history without kernel-injected blocks. Without replay the
	// notice would vanish from the old prefix on the next turn and itself cause
	// a cache break. Keys identify one occurrence: the message position is
	// stable across the append-only history of a session, while the raw
	// canonical hash distinguishes that position's content (compaction/edits)
	// and keeps identical repeated messages at different positions apart.
	noticesByMessage map[messageNoticeKey]string
	// lastTransient records the most recent transient upstream status observed
	// by the relay (and its Retry-After), so a zero-turn early failure can be
	// classified for a safe pool switch.
	lastTransientStatus int
	lastRetryAfter      time.Duration
	sawTransient        bool
}

// noteUpstreamTransient records a transient upstream response status.
func (r *modelRelay) noteUpstreamTransient(status int, retryAfter time.Duration) {
	if !transientStatuses[status] {
		return
	}
	r.mu.Lock()
	r.sawTransient = true
	r.lastTransientStatus = status
	r.lastRetryAfter = retryAfter
	r.mu.Unlock()
}

// transientUpstream returns the recorded transient signal, if any.
func (r *modelRelay) transientUpstream() (int, time.Duration, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastTransientStatus, r.lastRetryAfter, r.sawTransient
}

func addTokenUsage(dst *TokenUsage, u TokenUsage) {
	if dst == nil {
		return
	}
	u = normalizeTokenUsage(u)
	saturatingAddInt(&dst.PromptTokens, u.PromptTokens)
	saturatingAddInt(&dst.CompletionTokens, u.CompletionTokens)
	saturatingAddInt(&dst.CacheReadTokens, u.CacheReadTokens)
	saturatingAddInt(&dst.CacheCreationTokens, u.CacheCreationTokens)
	saturatingAddInt(&dst.TotalTokens, u.TotalTokens)
}

// relayUsageTap extracts token counters from forwarded /v1/messages responses
// (SSE or JSON) without retaining message content. If the agent CLI is killed
// before emitting its final stream-json result event, the relay's accumulated
// counters still give an accurate accounting of completed upstream calls.
type relayUsageTap struct {
	sse      bool
	decided  bool
	lineBuf  []byte
	lineDrop bool
	jsonBuf  bytes.Buffer
	jsonOver bool
	usage    anthropicUsage
	known    bool
}

const (
	relayUsageMaxSSELine = 256 << 10
	relayUsageMaxJSON    = 4 << 20
)

func newRelayUsageTap(contentType string) *relayUsageTap {
	ct := strings.ToLower(contentType)
	if strings.Contains(ct, "text/event-stream") {
		return &relayUsageTap{sse: true, decided: true}
	}
	if strings.Contains(ct, "application/json") {
		return &relayUsageTap{sse: false, decided: true}
	}
	return &relayUsageTap{}
}

func (t *relayUsageTap) Write(p []byte) {
	if len(p) == 0 {
		return
	}
	if !t.decided {
		trimmed := bytes.TrimLeft(p, " \t\r\n")
		if len(trimmed) == 0 {
			return
		}
		t.decided = true
		t.sse = trimmed[0] != '{'
	}
	if t.sse {
		t.writeSSE(p)
		return
	}
	if t.jsonOver {
		return
	}
	if t.jsonBuf.Len()+len(p) > relayUsageMaxJSON {
		t.jsonOver = true
		t.jsonBuf.Reset()
		return
	}
	t.jsonBuf.Write(p)
}

func (t *relayUsageTap) writeSSE(p []byte) {
	for len(p) > 0 {
		nl := bytes.IndexByte(p, '\n')
		var chunk []byte
		if nl < 0 {
			chunk = p
			p = nil
		} else {
			chunk = p[:nl]
			p = p[nl+1:]
		}
		if !t.lineDrop {
			if len(t.lineBuf)+len(chunk) > relayUsageMaxSSELine {
				t.lineDrop = true
				t.lineBuf = t.lineBuf[:0]
			} else {
				t.lineBuf = append(t.lineBuf, chunk...)
			}
		}
		if nl >= 0 {
			if !t.lineDrop {
				t.consumeSSELine(t.lineBuf)
			}
			t.lineBuf = t.lineBuf[:0]
			t.lineDrop = false
		}
	}
}

func (t *relayUsageTap) consumeSSELine(line []byte) {
	line = bytes.TrimSpace(line)
	if !bytes.HasPrefix(line, []byte("data:")) || !bytes.Contains(line, []byte(`"usage"`)) {
		return
	}
	data := bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:")))
	if len(data) == 0 || bytes.Equal(data, []byte("[DONE]")) {
		return
	}
	var ev struct {
		Type    string `json:"type"`
		Message *struct {
			Usage anthropicUsage `json:"usage"`
		} `json:"message"`
		Usage anthropicUsage `json:"usage"`
	}
	if json.Unmarshal(data, &ev) != nil {
		return
	}
	var u anthropicUsage
	switch ev.Type {
	case "message_start":
		if ev.Message != nil {
			u = ev.Message.Usage
			t.known = true
		}
	case "message_delta":
		u = ev.Usage
		t.known = true
	default:
		return
	}
	t.usage.InputTokens = max(t.usage.InputTokens, u.InputTokens)
	t.usage.OutputTokens = max(t.usage.OutputTokens, u.OutputTokens)
	t.usage.CacheRead = max(t.usage.CacheRead, u.CacheRead)
	t.usage.CacheCreation = max(t.usage.CacheCreation, u.CacheCreation)
}

// Finish returns the observed usage and whether a usage object was actually
// seen. Missing usage stays unknown in cache-miss attribution rather than
// becoming a misleading zero.
func (t *relayUsageTap) Finish() (TokenUsage, bool) {
	if !t.decided {
		return TokenUsage{}, false
	}
	if t.sse {
		if !t.lineDrop && len(t.lineBuf) > 0 {
			t.consumeSSELine(t.lineBuf)
			t.lineBuf = t.lineBuf[:0]
		}
		return t.usage.tokens(), t.known
	}
	if t.jsonOver || t.jsonBuf.Len() == 0 {
		return TokenUsage{}, false
	}
	var parsed struct {
		Usage *anthropicUsage `json:"usage"`
	}
	if json.Unmarshal(t.jsonBuf.Bytes(), &parsed) != nil || parsed.Usage == nil {
		return TokenUsage{}, false
	}
	return parsed.Usage.tokens(), true
}

func (relay *modelRelay) deny(w http.ResponseWriter, status int) {
	relay.mu.Lock()
	relay.violations++
	relay.mu.Unlock()
	http.Error(w, http.StatusText(status), status)
}

// buildRelayBudgetNotice returns a compact turn/wall-clock closeout reminder
// when a worktree_agent session approaches its hard max-turns or wall-clock
// deadline, so models stop calling tools in time to emit a valid JSON report
// rather than terminating empty-handed with error_max_turns or timeout.
// Once soft wrap-up fires on a turn, every subsequent turn escalates directly
// to FINAL TURN WARNING so slow pools never drift silently into a hard timeout.
func buildRelayBudgetNotice(msgTurn, maxTurns int, elapsed, timeout, maxReqDur time.Duration, softNoticedTurn int) (string, int) {
	if maxTurns < 4 || msgTurn <= 0 {
		return "", softNoticedTurn
	}
	timePart := ""
	nearHardWall := false
	nearSoftWall := false
	if timeout >= 60*time.Second {
		timePart = fmt.Sprintf(", elapsed %ds/%ds", int(elapsed.Seconds()), int(timeout.Seconds()))
		remaining := timeout - elapsed
		baseHard := timeout * 25 / 100
		if baseHard > 150*time.Second {
			baseHard = 150 * time.Second
		}
		hardCap := timeout * 42 / 100
		hardReserve := baseHard
		if adaptive := maxReqDur * 2; adaptive > hardReserve {
			hardReserve = adaptive
		}
		if hardReserve > hardCap {
			hardReserve = hardCap
		}
		baseSoft := timeout * 38 / 100
		if baseSoft > 210*time.Second {
			baseSoft = 210 * time.Second
		}
		softCap := timeout * 52 / 100
		softReserve := baseSoft
		if adaptive := hardReserve + maxReqDur; adaptive > softReserve {
			softReserve = adaptive
		}
		if softReserve > softCap {
			softReserve = softCap
		}
		nearHardWall = remaining <= hardReserve
		nearSoftWall = softNoticedTurn == 0 && remaining <= softReserve
	}
	afterSoftTurn := softNoticedTurn > 0 && msgTurn > softNoticedTurn
	if msgTurn >= maxTurns-1 || nearHardWall || afterSoftTurn {
		nextSoft := softNoticedTurn
		if nextSoft == 0 {
			nextSoft = msgTurn
		}
		return fmt.Sprintf(
			"<budget-notice>FINAL TURN WARNING (turn %d of %d%s): Do NOT invoke any tools on this turn—calling a tool will trigger error_max_turns or timeout and discard your report. Output ONLY one complete, valid, redaction-compliant raw JSON object now (starting with '{' and ending with '}', zero markdown fences, zero surrounding prose).</budget-notice>",
			msgTurn, maxTurns, timePart,
		), nextSoft
	}
	if (msgTurn == maxTurns-2 && softNoticedTurn == 0) || nearSoftWall {
		return fmt.Sprintf(
			"<budget-notice>BUDGET WRAP-UP (turn %d of %d%s): Stop new exploration. Finish your final verification step now (if coding, run your final verbose test command now and make no further edits) so your very next response emits ONLY the complete raw JSON object with zero tool calls.</budget-notice>",
			msgTurn, maxTurns, timePart,
		), msgTurn
	}
	return "", softNoticedTurn
}

// transformRelayMessagesBody applies optional turn/wall-clock budget notices
// and explicit pool.Thinking overrides to a /v1/messages request body. When
// thinking is nil it leaves the CLI's thinking field untouched; when set it
// enforces the pool's configured thinking policy (e.g. disabled or bounded
// budget_tokens) even when the agent CLI defaults to adaptive thinking.
// replay[i], when non-empty, is the exact notice previously appended to
// message i; because the CLI resends its own history without kernel-injected
// blocks, those notices must be appended again byte-for-byte so the cached
// prefix stays stable. notice applies to the final message only when replay
// has no entry there.
func transformRelayMessagesBody(body []byte, notice string, thinking map[string]any, replay []string) []byte {
	wantNotice := strings.TrimSpace(notice) != ""
	wantThinking := thinking != nil
	wantReplay := false
	for _, n := range replay {
		if n != "" {
			wantReplay = true
			break
		}
	}
	if (!wantNotice && !wantThinking && !wantReplay) || len(body) == 0 {
		return body
	}
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil || doc == nil {
		return body
	}
	changed := false
	if wantThinking {
		doc["thinking"] = thinking
		changed = true
	}
	if msgs, ok := doc["messages"].([]any); ok && len(msgs) > 0 {
		for i, rawMsg := range msgs {
			n := ""
			if i == len(msgs)-1 {
				n = notice
			}
			if i < len(replay) && replay[i] != "" {
				n = replay[i]
			}
			if strings.TrimSpace(n) == "" {
				continue
			}
			msg, ok := rawMsg.(map[string]any)
			if !ok {
				continue
			}
			if role, _ := msg["role"].(string); role != "user" {
				continue
			}
			if appendNoticeToMessage(msg, n) {
				changed = true
			}
		}
	}
	if !changed {
		return body
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return body
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

// appendNoticeToMessage appends one text block (or a string suffix) and reports
// whether the message changed. Exact duplicate prevention makes a retried body
// idempotent and avoids stacking notices on the same raw message.
func appendNoticeToMessage(msg map[string]any, notice string) bool {
	switch content := msg["content"].(type) {
	case string:
		if strings.HasSuffix(content, "\n\n"+notice) {
			return false
		}
		msg["content"] = content + "\n\n" + notice
		return true
	case []any:
		for _, raw := range content {
			if block, ok := raw.(map[string]any); ok && block["type"] == "text" {
				if text, _ := block["text"].(string); text == notice {
					return false
				}
			}
		}
		msg["content"] = append(content, map[string]any{"type": "text", "text": notice})
		return true
	default:
		return false
	}
}

func (relay *modelRelay) validSessionToken(r *http.Request) bool {
	if relay.expectedToken == "" {
		return true
	}
	want := []byte(relay.expectedToken)
	if k := strings.TrimSpace(r.Header.Get("X-Api-Key")); k != "" &&
		subtle.ConstantTimeCompare([]byte(k), want) == 1 {
		return true
	}
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		tok := strings.TrimSpace(auth[7:])
		if subtle.ConstantTimeCompare([]byte(tok), want) == 1 {
			return true
		}
	}
	return false
}

// hasUnauthorizedHostedPayload reports whether a relay request body declares
// hosted web_search/web_fetch tools, mcp_toolset, or remote mcp_servers.
func hasUnauthorizedHostedPayload(mcpServers []json.RawMessage, tools []struct {
	Type string `json:"type"`
	Name string `json:"name"`
}) bool {
	if len(mcpServers) > 0 {
		return true
	}
	for _, tool := range tools {
		t := strings.ToLower(strings.TrimSpace(tool.Type))
		if t == "web_search" || strings.HasPrefix(t, "web_search_") ||
			t == "web_fetch" || strings.HasPrefix(t, "web_fetch_") ||
			t == "mcp_toolset" {
			return true
		}
	}
	return false
}

func (relay *modelRelay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !relay.validSessionToken(r) {
		// Reject unauthenticated probes on shared loopback before handling
		// HEAD / or model routes, without tripping relay.violations so foreign
		// same-user processes cannot DoS or fingerprint the active L2 session
		// (this also safely absorbs Claude Code's fire-and-forget HEAD / warm-up).
		http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
		return
	}
	if r.Method == http.MethodHead && r.URL.Path == "/" && r.URL.RawQuery == "" && !r.URL.ForceQuery {
		// Newer Claude Code builds send a bare HEAD / liveness/preconnect probe
		// to ANTHROPIC_BASE_URL; answer locally after session authentication
		// without forwarding upstream or flagging a model-whitelist violation.
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost || r.URL.Path != "/v1/messages" && r.URL.Path != "/v1/messages/count_tokens" {
		relay.deny(w, http.StatusForbidden)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, agentMaxBody+1))
	if err != nil {
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}
	if len(body) > agentMaxBody {
		http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
		return
	}
	var head struct {
		Model      string            `json:"model"`
		MCPServers []json.RawMessage `json:"mcp_servers"`
		Tools      []struct {
			Type string `json:"type"`
			Name string `json:"name"`
		} `json:"tools"`
	}
	if json.Unmarshal(body, &head) != nil || !slices.Contains(relay.models, head.Model) {
		relay.deny(w, http.StatusForbidden)
		return
	}
	if relay.blockHostedTools && hasUnauthorizedHostedPayload(head.MCPServers, head.Tools) {
		relay.deny(w, http.StatusForbidden)
		return
	}
	if relay.watch != nil {
		relay.watch.begin()
		defer relay.watch.end()
	}
	isMessages := r.URL.Path == "/v1/messages"
	isCountTokens := r.URL.Path == "/v1/messages/count_tokens"
	var rawPrefix bodyFingerprint
	if isMessages {
		rawPrefix = fingerprintRequestBody(body)
	}
	// Deterministic per-result budget runs before any notice injection so the
	// forwarded body carries bounded tool results and the marker survives.
	var budgetReport ToolResultBudgetReport
	if isMessages && relay.toolResultMaxChars > 0 {
		body, budgetReport = ApplyToolResultBudget(body, relay.toolResultMaxChars)
	}
	relay.mu.Lock()
	relay.requests++
	if isMessages {
		relay.messageRequests++
		relay.resultBudgetReport.Add(budgetReport)
	} else if isCountTokens {
		relay.countTokenRequests++
	}
	var notice string
	var noticeReplay []string
	if isMessages {
		relay.msgTurns++
		if relay.maxTurns >= 4 {
			elapsed := time.Duration(0)
			if !relay.startedAt.IsZero() {
				elapsed = time.Since(relay.startedAt)
			}
			notice, relay.softNoticedTurn = buildRelayBudgetNotice(relay.msgTurns, relay.maxTurns, elapsed, relay.sessionTimeout, relay.maxReqDur, relay.softNoticedTurn)
		}
		if rawPrefix.valid && len(rawPrefix.messageHashes) > 0 {
			if relay.noticesByMessage == nil {
				relay.noticesByMessage = make(map[messageNoticeKey]string)
			}
			noticeReplay = make([]string, len(rawPrefix.messageHashes))
			last := len(rawPrefix.messageHashes) - 1
			for i, hash := range rawPrefix.messageHashes {
				// Only messages that are already history are replayed. The
				// trailing message belongs to this request and must still
				// escalate turn/wall warnings.
				if i < last {
					noticeReplay[i] = relay.noticesByMessage[messageNoticeKey{position: i, hash: hash}]
				}
			}
			if notice != "" {
				relay.noticesByMessage[messageNoticeKey{position: last, hash: rawPrefix.messageHashes[last]}] = notice
				noticeReplay[last] = notice
			}
		}
	}
	relay.mu.Unlock()
	if isMessages {
		body = transformRelayMessagesBody(body, notice, relay.thinking, noticeReplay)
	}
	var requestPrefix *RequestPrefix
	if isMessages {
		forwardedPrefix := fingerprintRequestBody(body)
		relay.mu.Lock()
		rawDiff := diffPrefixFingerprint(relay.prevRawPrefix, rawPrefix, relay.hasRawPrefix)
		forwardedDiff := diffPrefixFingerprint(relay.prevForwardedPrefix, forwardedPrefix, relay.hasForwardedPrefix)
		if rawPrefix.valid {
			relay.prevRawPrefix = rawPrefix
			relay.hasRawPrefix = true
		}
		if forwardedPrefix.valid {
			relay.prevForwardedPrefix = forwardedPrefix
			relay.hasForwardedPrefix = true
		}
		requestPrefix = &RequestPrefix{
			Raw:         rawDiff,
			Forwarded:   forwardedDiff,
			KernelBreak: forwardedDiff.CacheBreak && !rawDiff.CacheBreak,
		}
		relay.mu.Unlock()
	}
	reqStart := time.Now()
	upstreamStart := time.Now()
	var (
		ttfbMs          int64
		metricStatus    int
		outTokens       int
		usageStatus     string
		inputTokens     int
		cacheReadTokens int
		cacheCreation   int
		promptTokens    int
		cacheMissExtra  *int
		cacheMissStatus string
	)
	if isMessages {
		defer func() {
			dur := time.Since(reqStart)
			if usageStatus == "" {
				if metricStatus >= 200 && metricStatus < 300 {
					usageStatus = "unknown"
					cacheMissStatus = "unknown"
				} else {
					usageStatus = "not_applicable"
				}
			}
			relay.mu.Lock()
			if dur > relay.maxReqDur {
				relay.maxReqDur = dur
			}
			m := RequestMetric{
				WallMs:              dur.Milliseconds(),
				TTFBMs:              ttfbMs,
				Status:              metricStatus,
				OutputTokens:        outTokens,
				InputTokens:         inputTokens,
				CacheReadTokens:     cacheReadTokens,
				CacheCreationTokens: cacheCreation,
				PromptTokens:        promptTokens,
				UsageStatus:         usageStatus,
				CacheMissExtra:      cacheMissExtra,
				CacheMissStatus:     cacheMissStatus,
				Prefix:              requestPrefix,
			}
			if relay.toolResultMaxChars > 0 {
				br := budgetReport
				br.Enabled = true
				br.MaxChars = relay.toolResultMaxChars
				m.Budget = &br
			}
			relay.metrics = recordRequestMetric(relay.metrics, m)
			relay.metricsTotal++
			relay.mu.Unlock()
		}()
	}
	target := *relay.upstream
	target.Path = strings.TrimSuffix(target.Path, "/") + r.URL.Path
	target.RawQuery = r.URL.RawQuery
	out, err := http.NewRequestWithContext(r.Context(), http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	for _, name := range []string{"Content-Type", "Accept", "Anthropic-Version", "Anthropic-Beta"} {
		if value := r.Header.Get(name); value != "" {
			out.Header.Set(name, value)
		}
	}
	if relay.key != "" {
		out.Header.Set("X-Api-Key", relay.key)
		out.Header.Set("Authorization", "Bearer "+relay.key)
	}
	resp, err := relay.client.Do(out)
	if err != nil {
		if r.Context().Err() == nil {
			relay.noteUpstreamTransient(http.StatusBadGateway, 0)
		}
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	metricStatus = resp.StatusCode
	if transientStatuses[resp.StatusCode] {
		relay.noteUpstreamTransient(resp.StatusCode, parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()))
	}
	for _, name := range []string{"Content-Type", "Request-Id", "Retry-After"} {
		if value := resp.Header.Get(name); value != "" {
			w.Header().Set(name, value)
		}
	}
	w.WriteHeader(resp.StatusCode)
	var usageTap *relayUsageTap
	if isMessages && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		usageTap = newRelayUsageTap(resp.Header.Get("Content-Type"))
		defer func() {
			used, known := usageTap.Finish()
			outTokens = used.CompletionTokens
			if !known {
				usageStatus = "unknown"
				cacheMissStatus = "unknown"
				relay.mu.Lock()
				if relay.hasPrevPrompt {
					// The next request cannot be compared to an unobserved
					// prompt as if the chain were intact.
					relay.prevPromptStale = true
				}
				relay.mu.Unlock()
				return
			}
			usageStatus = "known"
			inputTokens = used.PromptTokens
			cacheReadTokens = used.CacheReadTokens
			cacheCreation = used.CacheCreationTokens
			promptTokens = used.PromptTokens + used.CacheReadTokens + used.CacheCreationTokens
			relay.mu.Lock()
			if used.TotalTokens > 0 {
				addTokenUsage(&relay.usage, used)
			}
			switch {
			case !relay.hasPrevPrompt:
				cacheMissStatus = "no_previous"
			case relay.prevPromptStale:
				cacheMissStatus = "previous_unknown"
			default:
				miss := max(0, relay.prevPromptTokens-used.CacheReadTokens)
				cacheMissExtra = &miss
				cacheMissStatus = "known"
			}
			relay.prevPromptTokens = promptTokens
			relay.hasPrevPrompt = true
			relay.prevPromptStale = false
			relay.mu.Unlock()
		}()
	}
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 32<<10)
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if ttfbMs == 0 {
				ttfbMs = time.Since(upstreamStart).Milliseconds()
			}
			if relay.watch != nil {
				relay.watch.touch()
			}
			if usageTap != nil {
				usageTap.Write(buf[:n])
			}
			if _, err := w.Write(buf[:n]); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if readErr != nil {
			return
		}
	}
}

func agentEnv(pool config.LLMPoolConfig, maxTokens int) []string {
	return agentEnvWithRelay(pool, maxTokens, "", "")
}

func agentEnvWithRelay(pool config.LLMPoolConfig, maxTokens int, baseURL, sessionToken string) []string {
	if baseURL == "" {
		baseURL = "http://" + agentListen
	}
	if sessionToken == "" {
		sessionToken = "sandbox"
	}
	env := []string{
		"HOME=" + agentHome, "CLAUDE_CONFIG_DIR=" + agentHome + "/.claude", "TMPDIR=/tmp", "USER=agent",
		"LANG=C.UTF-8", "LC_ALL=C.UTF-8", "SHELL=/bin/bash",
		// The relay is on loopback; a proxy a tool sets up must never carry it.
		"NO_PROXY=127.0.0.1,localhost", "no_proxy=127.0.0.1,localhost",
		"ANTHROPIC_BASE_URL=" + baseURL, "ANTHROPIC_API_KEY=" + sessionToken, "ANTHROPIC_AUTH_TOKEN=" + sessionToken,
		"API_TIMEOUT_MS=" + strconv.Itoa(pool.TimeoutSeconds*1000),
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1", "DISABLE_AUTOUPDATER=1", "DISABLE_TELEMETRY=1",
		"DISABLE_ERROR_REPORTING=1", "DISABLE_BUG_COMMAND=1", "CLAUDE_CODE_DISABLE_TERMINAL_TITLE=1",
		"CLAUDE_CODE_MAX_OUTPUT_TOKENS=" + strconv.Itoa(maxTokens),
	}
	for _, name := range []string{"ANTHROPIC_MODEL", "ANTHROPIC_SMALL_FAST_MODEL", "ANTHROPIC_DEFAULT_HAIKU_MODEL",
		"ANTHROPIC_DEFAULT_SONNET_MODEL", "ANTHROPIC_DEFAULT_OPUS_MODEL", "CLAUDE_CODE_SUBAGENT_MODEL"} {
		env = append(env, name+"="+pool.Model)
	}
	// The agent CLI reads its thinking budget from MAX_THINKING_TOKENS; 0
	// turns thinking off. Pools without a thinking option keep the default.
	if pool.ThinkingDisabled() {
		env = append(env, "MAX_THINKING_TOKENS=0")
	} else if budget := pool.ThinkingBudget(); budget > 0 {
		env = append(env, "MAX_THINKING_TOKENS="+strconv.Itoa(budget))
	}
	return env
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func effectiveAgentMaxTurns(pool config.LLMPoolConfig, spec *AgentSpec) int {
	turns := pool.AgentMaxTurns
	if spec != nil && spec.MaxTurns > 0 && (turns <= 0 || spec.MaxTurns < turns) {
		turns = spec.MaxTurns
	}
	if turns <= 0 {
		turns = 60
	}
	return turns
}

// agentReservedEnv are the keys an AgentSpec.ExtraEnv entry may never set:
// they steer the model endpoint, the session's identity and home, its proxies
// or what every child process loads, and callAgent owns them.
var agentReservedEnv = []string{
	"HOME", "TMPDIR", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy",
	"all_proxy", "no_proxy", "NODE_OPTIONS", "LD_PRELOAD", "LD_LIBRARY_PATH", "BASH_ENV", "ENV",
	"SSH_AUTH_SOCK", "KRB5CCNAME",
}

// agentExtraEnv drops ExtraEnv entries that would override a key callAgent
// owns; the session environment is appended after them as well, so a
// reserved key keeps the kernel's value either way.
func agentExtraEnv(extra []string) []string {
	var kept []string
	for _, entry := range extra {
		key, _, ok := strings.Cut(entry, "=")
		upper := strings.ToUpper(key)
		if !ok || key == "" || strings.HasPrefix(upper, "ANTHROPIC_") || strings.HasPrefix(upper, "CLAUDE_") ||
			slices.Contains(agentReservedEnv, key) || slices.Contains(agentReservedEnv, upper) {
			continue
		}
		kept = append(kept, entry)
	}
	return kept
}

// agentArgs carries no tool allow or deny list: every built-in tool is on.
// callAgent refuses a spec without a sandbox Launch; the sandbox shares the
// host network but sees only its own home, scratch, toolchains and /work
// (read-only for read-only sessions); the relay only serves whitelisted
// models to the session token.
func agentArgs(pool config.LLMPoolConfig, maxTurns int, hostLoopback bool) []string {
	// stream-json emits one event per turn as it happens, so a session the
	// deadline cuts short still leaves its turns, token usage and model names
	// on stdout. --verbose is mandatory for this format under --print.
	var args []string
	if hostLoopback {
		args = []string{agentKernel, AgentRelayCommand, "--no-relay", "--"}
	} else {
		args = []string{agentKernel, AgentRelayCommand, "--listen", agentListen, "--socket", agentRunDir + "/llm.sock", "--"}
	}
	args = append(args,
		AgentCLITarget, "-p", "--output-format", "stream-json", "--verbose",
		"--model", pool.Model, "--max-turns", strconv.Itoa(maxTurns),
		"--setting-sources", "", "--strict-mcp-config", "--mcp-config", `{"mcpServers":{}}`,
		"--no-session-persistence", "--permission-mode", "bypassPermissions")
	if pool.AgentSettings != "" {
		args = append(args, "--settings", AgentSettingsTarget)
	}
	return args
}

func randomSessionToken() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

// forceRemoveAll restores owner access to subdirectories before removing root
// so a sandboxed worker that creates 0500 directories cannot pin scratch data.
func forceRemoveAll(root string) error {
	_ = filepath.WalkDir(root, func(p string, entry fs.DirEntry, err error) error {
		if err == nil && entry.IsDir() {
			_ = os.Chmod(p, 0o700)
		} else if err != nil && p != root {
			if info, statErr := os.Lstat(p); statErr == nil && info.IsDir() {
				_ = os.Chmod(p, 0o700)
			}
		}
		return nil
	})
	return os.RemoveAll(root)
}

// callAgent runs one bounded Claude Code session in the sandbox the spec
// launches. The process group is killed on return, stdout is capped and the
// session fails closed unless every model it used is whitelisted.
func callAgent(ctx context.Context, name string, pool config.LLMPoolConfig, req CompletionRequest, maxTokens int) (CompletionResponse, error) {
	resp := CompletionResponse{Pool: name, Model: pool.Model, ExitCode: -1}
	denied := errors.New("POLICY_DENIED: incomplete worktree agent configuration")
	models := pool.AgentModels()
	tools := config.GatesConfig{ToolPaths: map[string]string{"claude": pool.CLIBinary}}
	binary, err := tools.ConfiguredTool("claude", pool.ControlledPaths)
	if req.Agent == nil || req.Agent.Launch == nil || err != nil || binary == "" || len(models) == 0 ||
		!slices.Contains(models, pool.Model) {
		return resp, denied
	}
	keyEnv := pool.APIKeyEnv
	if keyEnv == "" {
		keyEnv = "ASSET_KERNEL_INNER_API_KEY"
	}
	key := strings.TrimSpace(os.Getenv(keyEnv))
	upstream, err := url.Parse(strings.TrimSuffix(strings.TrimRight(pool.Endpoint, "/"), "/v1/messages"))
	if err != nil || config.ValidateEndpoint(upstream.String(), false, nil) != nil {
		return resp, denied
	}
	if key == "" && !isLoopbackHost(upstream.Hostname()) {
		return resp, denied
	}
	self, err := os.Executable()
	if err == nil {
		self, err = canonicalPath(self)
	}
	if err != nil {
		return resp, denied
	}
	if pool.AgentSettings != "" {
		if info, err := os.Stat(pool.AgentSettings); err != nil || !info.Mode().IsRegular() {
			return resp, denied
		}
	}
	var scratch string
	if req.Agent.HostLoopbackRelay {
		scratch, err = config.MkdirTempL2(req.Agent.TempRoot, pool.ControlledPaths, "ak-agent-")
	} else {
		scratch, err = config.MkdirTempL2ForUnixSocket(req.Agent.TempRoot, pool.ControlledPaths, "ak-agent-", filepath.Join("run", "llm.sock"))
	}
	if err != nil {
		return resp, err
	}
	defer forceRemoveAll(scratch)
	run, home := filepath.Join(scratch, "run"), filepath.Join(scratch, "home")
	for _, dir := range []string{run, home} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			return resp, err
		}
	}
	var darwinTmp string
	if runtime.GOOS == "darwin" {
		darwinTmp = filepath.Join(scratch, "tmp")
		if err := os.Mkdir(darwinTmp, 0o700); err != nil {
			return resp, err
		}
	}
	maxTurns := effectiveAgentMaxTurns(pool, req.Agent)
	var sessionTimeout time.Duration
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem > 0 {
			sessionTimeout = rem
		}
	}
	var (
		listener     net.Listener
		baseURL      string
		sessionToken string
	)
	if req.Agent.HostLoopbackRelay {
		sessionToken, err = randomSessionToken()
		if err != nil {
			return resp, err
		}
		listener, err = net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return resp, err
		}
		baseURL = "http://" + listener.Addr().String()
	} else {
		listener, err = net.Listen("unix", filepath.Join(run, "llm.sock"))
		if err != nil {
			return resp, err
		}
	}
	relay := &modelRelay{
		upstream:           upstream,
		key:                key,
		models:             models,
		expectedToken:      sessionToken,
		maxTurns:           maxTurns,
		startedAt:          time.Now(),
		sessionTimeout:     sessionTimeout,
		thinking:           pool.Thinking,
		toolResultMaxChars: pool.AgentToolResultMaxChars,
		blockHostedTools:   pool.BlockHostedTools,
		client: &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	// In idle mode the session runs under its own cancel: the watchdog ends
	// it after the idle limit without progress, while ctx still carries the
	// safety limit and the caller's cancellation.
	sessionCtx := ctx
	idleMode := !pool.WallClockAgentTimeout()
	if idleMode {
		idle := time.Duration(pool.AgentIdleTimeout()) * time.Second
		relay.watch = newActivityWatch(idle, time.Duration(pool.TimeoutSeconds)*time.Second+30*time.Second)
		var cancel context.CancelCauseFunc
		sessionCtx, cancel = context.WithCancelCause(ctx)
		defer cancel(nil)
		go relay.watch.run(sessionCtx, func() { cancel(ErrAgentIdleTimeout) })
	}
	server := &http.Server{Handler: relay, ReadHeaderTimeout: 30 * time.Second}
	go server.Serve(listener)
	defer server.Close()

	mounts := []AgentMount{
		{Source: self, Target: agentKernel}, {Source: binary, Target: AgentCLITarget},
		{Source: home, Target: agentHome, Writable: true},
	}
	if !req.Agent.HostLoopbackRelay {
		mounts = append(mounts, AgentMount{Source: run, Target: agentRunDir, Writable: true})
	}
	if darwinTmp != "" {
		mounts = append(mounts, AgentMount{Source: darwinTmp, Target: "/tmp", Writable: true})
	}
	if pool.AgentSettings != "" {
		mounts = append(mounts, AgentMount{Source: pool.AgentSettings, Target: AgentSettingsTarget})
	}
	if len(req.Agent.ExtraMounts) > 0 {
		mounts = append(mounts, req.Agent.ExtraMounts...)
	}
	// ExtraEnv goes first and the session keys last: on a duplicate key the
	// last value wins, so ExtraEnv can never redirect the model relay.
	env := append(agentExtraEnv(req.Agent.ExtraEnv), agentEnvWithRelay(pool, maxTokens, baseURL, sessionToken)...)
	if idleMode {
		env = append(env, agentBashTimeoutEnv(pool.AgentIdleTimeout())...)
	}
	cmd, err := req.Agent.Launch(sessionCtx, mounts, agentArgs(pool, maxTurns, req.Agent.HostLoopbackRelay), env)
	if err != nil {
		return resp, fmt.Errorf("POLICY_DENIED: agent sandbox unavailable")
	}
	prompt := req.SystemPrompt + "\n\n" + req.UserPrompt
	audit := auditFrom(ctx)
	audit.RequestSHA256 = SHA256Hex([]byte(prompt))
	stdout, stderr := &cappedBuffer{limit: agentMaxStdout}, &cappedBuffer{limit: agentMaxStderr}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(prompt), io.Writer(stdout), stderr
	if relay.watch != nil {
		cmd.Stdout = activityWriter{w: stdout, watch: relay.watch}
	}
	// The group is killed outright on the deadline: a background process in a
	// non-interactive shell ignores SIGINT, so a graceful signal would let it
	// outlive the session. Nothing is lost by this now, because the streaming
	// output has already written each turn as it happened.
	procenv.ConfigureProcessGroup(cmd)
	sessionStart := time.Now()
	runErr := cmd.Run()
	sessionWallMs := time.Since(sessionStart).Milliseconds()
	procenv.KillProcessGroup(cmd)
	// Let any in-flight relay ServeHTTP defer finish recording usage before
	// reading relay counters, while bounding shutdown so a stalled upstream
	// never delays return.
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	_ = server.Shutdown(shutdownCtx)
	shutdownCancel()
	_ = server.Close()
	raw := stdout.Bytes()
	audit.ResponseSHA256 = SHA256Hex(raw)
	audit.ResponseBytes = int64(len(raw))
	if cmd.ProcessState != nil {
		resp.ExitCode = cmd.ProcessState.ExitCode()
	}
	relay.mu.Lock()
	messageRequests := relay.messageRequests
	countTokenRequests := relay.countTokenRequests
	violations, relayUsage := relay.violations, relay.usage
	relayMetrics := slices.Clone(relay.metrics)
	relayMetricsTotal := relay.metricsTotal
	budgetReport := relay.resultBudgetReport
	budgetMaxChars := relay.toolResultMaxChars
	relay.mu.Unlock()
	stream := parseAgentStreamWithWorkDir(raw, req.Agent.WorkDir)
	// Partial counters and in-domain assistant notes are attached before any
	// failure path returns, so a terminated session reports the turns/tokens it
	// really used and enables trajectory synthesis when permitted. When the
	// CLI is killed before emitting a final result (or omits per-turn usage),
	// fall back to the relay's observed upstream usage.
	resp.Usage = stream.Usage
	if (!stream.Completed || resp.Usage.TotalTokens == 0) && relayUsage.TotalTokens > resp.Usage.TotalTokens {
		resp.Usage = relayUsage
	}
	telemetry := buildAgentTelemetry(messageRequests, countTokenRequests, stream, relayMetrics, resp.Usage, budgetReport, budgetMaxChars)
	telemetry.SessionWallMs = sessionWallMs
	telemetry.RequestMetricsTotal = relayMetricsTotal
	if id := runid.FromContext(ctx); id != "" {
		telemetry.WorkerRunID = id
	}
	resp.Agent = &AgentRun{Turns: stream.Turns, ModelRequests: messageRequests, Subtype: stream.Subtype, Telemetry: telemetry}
	stopErr := agentStopError(ctx, sessionCtx, idleMode)
	if stopErr != nil && !stream.Completed {
		resp.Agent.StopReason = agentStopReason(stopErr, idleMode)
	}
	resp.AgentNotes = stream.AssistantTexts
	resp.AgentToolNotes = stream.ToolNotes
	resp.AgentTestRuns = stream.TestRuns
	if violations > 0 {
		return resp, errors.New("POLICY_DENIED: agent model request outside whitelist")
	}
	// Every model named anywhere in the stream is checked, not just the ones a
	// completed result summarises, so a terminated session cannot smuggle one.
	for _, model := range stream.Models {
		if !slices.Contains(models, model) {
			return resp, errors.New("POLICY_DENIED: unexpected inner agent model")
		}
	}
	if stdout.overflow || !stream.Completed || runErr != nil && stream.Subtype == "" {
		// The deadline is reported as itself so it stops being indistinguishable
		// from a crash; the caller decides whether to spend another session.
		if stopErr != nil {
			return resp, stopErr
		}
		// A transient upstream failure before the agent completed any turn is
		// the only agent failure eligible for a pool switch; a session that
		// already produced turns is never replayed wholesale.
		if status, retryAfter, saw := relay.transientUpstream(); saw && stream.Turns == 0 {
			return resp, fmt.Errorf("inner agent early upstream transient: %w", &UpstreamHTTPError{
				Status:     status,
				RetryAfter: retryAfter,
			})
		}
		return resp, errors.New("inner agent execution failed")
	}
	if len(stream.Models) == 0 || messageRequests == 0 {
		return resp, errors.New("POLICY_DENIED: agent reported no whitelisted model")
	}
	audit.HTTPStatus = http.StatusOK
	resp.Content, resp.FinishReason = stream.Result, stream.Subtype
	return resp, nil
}

// agentStopError returns why the session context ended, if it did: the
// caller's cancellation or deadline first, then the idle watchdog.
func agentStopError(ctx, sessionCtx context.Context, idleMode bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if idleMode && sessionCtx.Err() != nil {
		return context.Cause(sessionCtx)
	}
	return nil
}

func agentStopReason(err error, idleMode bool) string {
	switch {
	case IsAgentIdleTimeout(err):
		return StopReasonIdle
	case errors.Is(err, context.DeadlineExceeded) && idleMode:
		return StopReasonSessionCap
	case errors.Is(err, context.DeadlineExceeded):
		return StopReasonDeadline
	}
	return ""
}

// agentBashTimeoutEnv bounds one Bash tool call below the idle limit. A
// running command produces neither model traffic nor stream output, so an
// unbounded one would look idle; with this cap every command returns, and
// the session shows progress, before the watchdog could fire.
func agentBashTimeoutEnv(idleSeconds int) []string {
	maxMS := max(idleSeconds-30, 30) * 1000
	return []string{
		"BASH_DEFAULT_TIMEOUT_MS=" + strconv.Itoa(min(120_000, maxMS)),
		"BASH_MAX_TIMEOUT_MS=" + strconv.Itoa(maxMS),
	}
}

// RelayMain runs inside the sandbox: it optionally forwards loopback TCP
// connections to the kernel relay socket, runs the agent command and returns
// its exit code. Resource limits are applied by cmd/persona-asset-kernel before
// invoking RelayMain so in-process unit tests do not mutate the test host.
func RelayMain(args []string) int {
	fs := flag.NewFlagSet(AgentRelayCommand, flag.ContinueOnError)
	listen := fs.String("listen", agentListen, "loopback address")
	socket := fs.String("socket", agentRunDir+"/llm.sock", "relay socket")
	noRelay := fs.Bool("no-relay", false, "skip local relay listener (host-bound loopback relay)")
	if fs.Parse(args) != nil || fs.NArg() == 0 {
		return 2
	}
	if !*noRelay {
		host, _, err := net.SplitHostPort(*listen)
		if err != nil || host != "127.0.0.1" {
			return 2
		}
		ln, err := net.Listen("tcp4", *listen)
		if err != nil {
			return 2
		}
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					upstream, err := net.Dial("unix", *socket)
					if err != nil {
						return
					}
					defer upstream.Close()
					done := make(chan struct{}, 2)
					go func() { _, _ = io.Copy(upstream, conn); done <- struct{}{} }()
					go func() { _, _ = io.Copy(conn, upstream); done <- struct{}{} }()
					<-done
				}(conn)
			}
		}()
	}
	cmd := exec.Command(fs.Arg(0), fs.Args()[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			return exit.ExitCode()
		}
		return 127
	}
	return 0
}
