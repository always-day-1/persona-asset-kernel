package llm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ToolResultBudgetSentinel marks a tool_result text that has already been
// head/tail-budgeted by the kernel. The relay forwards a freshly reconstructed
// request on every turn (the agent CLI keeps the full result locally), so the
// sentinel mainly makes ApplyToolResultBudget idempotent when a body is
// transformed more than once in-process.
const ToolResultBudgetSentinel = "KERNEL_TOOL_RESULT_BUDGET_TRUNCATED"

// MinToolResultMaxChars is the smallest positive budget accepted by config
// validation. It must stay comfortably above the marker length so a budgeted
// block never grows beyond the configured cap.
const MinToolResultMaxChars = 1024

// budgetMarkerRe matches the complete marker shape we emit, including the
// original rune count. A bare mention of the sentinel inside repository output
// is not enough to treat the block as already budgeted.
var budgetMarkerRe = regexp.MustCompile(
	`\.\.\[` + regexp.QuoteMeta(ToolResultBudgetSentinel) + `: original (\d+) chars[^\]]*\]\.\.\.`)

// Anchor extraction keeps the evidence a model needs when the omitted middle
// contains a failure. Every pattern is content-free to compile; matches are
// result text already destined for the upstream model.
var (
	anchorFailRe  = regexp.MustCompile(`--- FAIL\b`)
	anchorTraceRe = regexp.MustCompile(`Traceback \(most recent call last\)`)
	anchorPanicRe = regexp.MustCompile(`\bpanic:\s`)
	anchorStackRe = regexp.MustCompile(`(?m)^\s*(?:at\s+\S|File\s+"[^"]+", line\s+\d+)`)
	anchorFileRe  = regexp.MustCompile(`(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.[A-Za-z]{1,12}:\d{1,6}(?::\d{1,6})?`)
	// Read results additionally benefit from control-flow evidence: a function
	// signature, error branch or fallback often explains a finding even when the
	// surrounding implementation body is omitted.
	readSignatureRe = regexp.MustCompile(`^\s*(?:\d+\s*(?:→|│|\t|\|)\s*)?(?:func\b|pub\s+(?:async\s+)?fn\b|(?:async\s+)?fn\b|def\b|class\b|interface\b|type\s+[A-Za-z_][A-Za-z0-9_]*\s+(?:struct|interface)\b|(?:export\s+)?(?:default\s+)?(?:async\s+)?function\b|(?:public|private|protected)\s+[\w<>\[\], ?]+\s+[A-Za-z_][A-Za-z0-9_]*\s*\()`)
	readBranchRe    = regexp.MustCompile(`\b(?:if\s+err\s*!=\s*nil|if\s+.*\berr\b|errors\.(?:Is|As)\b|except\b|catch\s*\(|\.catch\s*\(|fallback\b|onError\b|return\s+.*(?:err|error|fallback)|switch\b)\b`)
)

const (
	maxAnchorWindows = 8
	maxAnchorLine    = 240 // runes per retained anchor line
	anchorContext    = 1   // surrounding lines kept with a hit
)

// ToolResultBudgetReport is content-free accounting of one budget pass. It
// never contains result text, tool arguments or source. Character counts are
// runes per inspected text block (see the telemetry contract).
type ToolResultBudgetReport struct {
	// Enabled reports whether the pass was active. A disabled pass returns the
	// exact body and an empty report; an enabled pass with zero truncations
	// still reports the inspected counts.
	Enabled bool `json:"enabled"`
	// MaxChars is the configured per-text-block rune cap.
	MaxChars int `json:"max_chars,omitempty"`
	// ToolResults counts tool_result blocks inspected.
	ToolResults int `json:"tool_results"`
	// Truncated counts text blocks whose text was rewritten.
	Truncated int `json:"truncated"`
	// OriginalChars is the total original rune count of inspected result text.
	OriginalChars int `json:"original_chars"`
	// KeptChars is the total rune count of the (possibly budgeted) text.
	KeptChars int `json:"kept_chars"`
	// Anchors counts failure/stack/file:line windows recovered from omitted
	// middles.
	Anchors int `json:"anchors,omitempty"`
	// Skipped counts tool_result blocks whose content shape could not be
	// budgeted (preserved untouched).
	Skipped int `json:"skipped,omitempty"`
	// DecodeFailed is set when the request body was not valid JSON; the body is
	// forwarded byte-for-byte.
	DecodeFailed bool `json:"decode_failed,omitempty"`
	// ByTool breaks the same counters down by the tool name attached to each
	// tool_use_id. It contains no arguments, paths or result text.
	ByTool map[string]ToolBudgetStats `json:"by_tool,omitempty"`
	// Preserved counts oversized result texts deliberately left untouched, such
	// as a zero-hit Grep whose negative conclusion must survive verbatim.
	Preserved int `json:"preserved,omitempty"`
}

// ToolBudgetStats is the per-tool slice of ToolResultBudgetReport. Calls counts
// tool_result blocks; Truncated counts individual text blocks, matching the
// top-level contract.
type ToolBudgetStats struct {
	Calls         int `json:"calls"`
	Truncated     int `json:"truncated,omitempty"`
	OriginalChars int `json:"original_chars"`
	KeptChars     int `json:"kept_chars"`
	Anchors       int `json:"anchors,omitempty"`
}

// Add merges another request report into dst. Map entries are merged by tool
// name so per-request accounting survives the session-level accumulation.
func (dst *ToolResultBudgetReport) Add(src ToolResultBudgetReport) {
	if dst == nil {
		return
	}
	dst.ToolResults += src.ToolResults
	dst.Truncated += src.Truncated
	dst.OriginalChars += src.OriginalChars
	dst.KeptChars += src.KeptChars
	dst.Anchors += src.Anchors
	dst.Skipped += src.Skipped
	dst.Preserved += src.Preserved
	if len(src.ByTool) > 0 && dst.ByTool == nil {
		dst.ByTool = make(map[string]ToolBudgetStats, len(src.ByTool))
	}
	for name, s := range src.ByTool {
		cur := dst.ByTool[name]
		cur.Calls += s.Calls
		cur.Truncated += s.Truncated
		cur.OriginalChars += s.OriginalChars
		cur.KeptChars += s.KeptChars
		cur.Anchors += s.Anchors
		dst.ByTool[name] = cur
	}
}

func (report *ToolResultBudgetReport) noteToolCall(name string) {
	name = budgetToolLabel(name)
	if report.ByTool == nil {
		report.ByTool = map[string]ToolBudgetStats{}
	}
	s := report.ByTool[name]
	s.Calls++
	report.ByTool[name] = s
}

func (report *ToolResultBudgetReport) noteToolText(name string, orig, kept, anchors int, truncated, preserved bool) {
	name = budgetToolLabel(name)
	s := report.ByTool[name]
	s.OriginalChars += orig
	s.KeptChars += kept
	s.Anchors += anchors
	if truncated {
		s.Truncated++
	}
	report.ByTool[name] = s
	if preserved {
		report.Preserved++
	}
}

func budgetToolLabel(name string) string {
	if strings.TrimSpace(name) == "" {
		return "_unknown"
	}
	return name
}

// ApplyToolResultBudget deterministically line-aligned head/tail-truncates
// oversized tool_result text in an Anthropic /v1/messages request body, while
// recovering failure/stack/file:line anchors from the omitted middle.
//
// It walks messages[].content[] and rewrites ONLY tool_result text blocks:
// tool_use_id, is_error, cache_control, image and every unknown field are
// preserved. maxChars <= 0 disables the pass and returns the exact input bytes,
// so the default configuration performs zero rewrites. When nothing exceeds
// the budget the original bytes are returned unchanged to preserve
// prompt-cache prefixes.
func ApplyToolResultBudget(body []byte, maxChars int) ([]byte, ToolResultBudgetReport) {
	if maxChars <= 0 || len(body) == 0 {
		return body, ToolResultBudgetReport{}
	}
	report := ToolResultBudgetReport{Enabled: true, MaxChars: maxChars}
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil || doc == nil {
		// Fail open: never alter a body we cannot parse.
		report.DecodeFailed = true
		return body, report
	}
	messages, ok := doc["messages"].([]any)
	if !ok {
		return body, report
	}
	budgetMessages(messages, maxChars, &report)
	if report.Truncated == 0 {
		return body, report
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return body, ToolResultBudgetReport{Enabled: true, MaxChars: maxChars, DecodeFailed: true}
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), report
}

// budgetMessages first builds the tool_use_id -> tool name map, then budgets
// every tool_result in place. The pre-scan makes classification independent of
// message ordering and, importantly, keeps it a pure function of this body.
func budgetMessages(messages []any, maxChars int, report *ToolResultBudgetReport) {
	names := make(map[string]string)
	for _, rawMsg := range messages {
		msg, ok := rawMsg.(map[string]any)
		if !ok || msg["role"] != "assistant" {
			continue
		}
		blocks, ok := msg["content"].([]any)
		if !ok {
			continue
		}
		for _, rawBlock := range blocks {
			block, ok := rawBlock.(map[string]any)
			if !ok || block["type"] != "tool_use" {
				continue
			}
			id, _ := block["id"].(string)
			name, _ := block["name"].(string)
			if id != "" && name != "" {
				names[id] = name
			}
		}
	}
	for _, rawMsg := range messages {
		msg, ok := rawMsg.(map[string]any)
		if !ok {
			continue
		}
		blocks, ok := msg["content"].([]any)
		if !ok {
			// A plain string content is the message itself, not a tool_result.
			continue
		}
		for _, rawBlock := range blocks {
			block, ok := rawBlock.(map[string]any)
			if !ok || block["type"] != "tool_result" {
				continue
			}
			report.ToolResults++
			id, _ := block["tool_use_id"].(string)
			name := names[id]
			report.noteToolCall(name)
			budgetToolResultBlock(block, name, maxChars, report)
		}
	}
}

// budgetToolResultBlock budgets each textual block independently (the contract
// cap is per tool_result text block). Non-text blocks (images, etc.) and all
// sibling fields are left exactly as they are.
func budgetToolResultBlock(block map[string]any, toolName string, maxChars int, report *ToolResultBudgetReport) {
	switch content := block["content"].(type) {
	case string:
		next, outcome := budgetToolText(content, toolName, maxChars)
		report.OriginalChars += outcome.orig
		report.KeptChars += outcome.kept
		report.Anchors += outcome.anchors
		report.noteToolText(toolName, outcome.orig, outcome.kept, outcome.anchors, outcome.truncated, outcome.preserved)
		if outcome.truncated {
			block["content"] = next
			report.Truncated++
		}
	case []any:
		for _, raw := range content {
			tb, ok := raw.(map[string]any)
			if !ok || tb["type"] != "text" {
				continue
			}
			text, ok := tb["text"].(string)
			if !ok {
				report.Skipped++
				continue
			}
			next, outcome := budgetToolText(text, toolName, maxChars)
			report.OriginalChars += outcome.orig
			report.KeptChars += outcome.kept
			report.Anchors += outcome.anchors
			report.noteToolText(toolName, outcome.orig, outcome.kept, outcome.anchors, outcome.truncated, outcome.preserved)
			if outcome.truncated {
				tb["text"] = next
				report.Truncated++
			}
		}
	default:
		// Unknown content shape (e.g. a structured object): preserve untouched.
		report.Skipped++
	}
}

// lineInfo is one '\n'-delimited line with its rune length. Splitting on the
// ASCII newline byte is safe for UTF-8 because newline never appears inside a
// multibyte sequence.
type lineInfo struct {
	text  string
	runes int
}

func splitLines(text string) []lineInfo {
	parts := strings.Split(text, "\n")
	lines := make([]lineInfo, len(parts))
	for i, p := range parts {
		lines[i] = lineInfo{text: p, runes: utf8.RuneCountInString(p)}
	}
	return lines
}

func runeLen(s string) int { return utf8.RuneCountInString(s) }

type toolKind int

const (
	toolGeneric toolKind = iota
	toolRead
	toolGrep
	toolList
)

// classifyBudgetTool maps common coding-agent tool names onto the small set of
// output structures the budget knows how to compress. Unknown tools keep the
// original failure-anchor policy.
func classifyBudgetTool(name string) toolKind {
	switch strings.ToLower(strings.ReplaceAll(strings.TrimSpace(name), "-", "_")) {
	case "read", "read_file", "view_file", "view", "cat", "open_file":
		return toolRead
	case "grep", "grep_search", "search", "search_files", "ripgrep", "rg", "find_text":
		return toolGrep
	case "glob", "ls", "list_dir", "list_directory", "list_files", "find", "fd", "directory_tree":
		return toolList
	default:
		return toolGeneric
	}
}

type budgetOutcome struct {
	text      string
	truncated bool
	orig      int
	kept      int
	anchors   int
	preserved bool
}

func budgetToolText(text, toolName string, maxChars int) (string, budgetOutcome) {
	kind := classifyBudgetTool(toolName)
	orig := runeLen(text)
	outcome := budgetOutcome{text: text, orig: orig, kept: orig}
	if maxChars <= 0 || orig <= maxChars || budgetMarkerRe.MatchString(text) {
		return text, outcome
	}
	var out string
	var truncated bool
	var anchors int
	switch kind {
	case toolGrep:
		if grepZeroHit(text) {
			// A negative claim is evidence, not noise. Never summarise it away.
			outcome.preserved = true
			return text, outcome
		}
		out, truncated, anchors = budgetGrepText(text, maxChars, orig)
		if !truncated {
			out, truncated, _, _, anchors = budgetGenericText(text, maxChars, orig, kind)
		}
	case toolList:
		out, truncated, anchors = budgetListText(text, maxChars, orig)
	default: // toolRead adds control-flow anchors inside the generic strategy.
		out, truncated, _, _, anchors = budgetGenericText(text, maxChars, orig, kind)
	}
	if !truncated {
		return text, outcome
	}
	outcome.text = out
	outcome.truncated = true
	outcome.kept = runeLen(out)
	outcome.anchors = anchors
	return out, outcome
}

// budgetGenericText is the shared line-aligned head/tail plus evidence-anchor
// strategy; the result is at most maxChars runes. maxCharsOrig may be 0 when
// the caller has not counted runes yet.
func budgetGenericText(text string, maxChars, maxCharsOrig int, kind toolKind) (out string, truncated bool, orig, kept, anchors int) {
	if maxCharsOrig > 0 {
		orig = maxCharsOrig
	} else {
		orig = runeLen(text)
	}
	// Byte/rune fast path: no []rune allocation for the common short case.
	if orig <= maxChars {
		return text, false, orig, orig, 0
	}
	// Already our complete marker shape: never stack a second marker.
	if budgetMarkerRe.MatchString(text) {
		return text, false, orig, orig, 0
	}

	lines := splitLines(text)
	marker := toolResultTruncationMarkerForTool(orig, kind, omittedLineRange{})
	// The final marker carries actual line numbers. Reserve fixed slack for
	// those digits so adding the range cannot squeeze out the tail.
	markerRunes := runeLen(marker) + 96

	// Reserve a bounded anchor window and join newlines up front. With the
	// 1024 minimum the marker always leaves a usable head/tail budget.
	anchorPercent := 35
	anchorMin, anchorMax := 140, 420
	if kind == toolRead {
		// Read evidence includes control-flow windows in addition to failures.
		anchorPercent, anchorMin, anchorMax = 45, 180, 620
	}
	anchorCap := maxChars * anchorPercent / 100
	if anchorCap < anchorMin {
		anchorCap = anchorMin
	}
	if anchorCap > anchorMax {
		anchorCap = anchorMax
	}
	const chromeSlack = 12
	headTailBudget := maxChars - markerRunes - anchorCap - chromeSlack
	if headTailBudget < 16 {
		// Extremely small budgets (below the supported minimum) degrade to a
		// hard rune cut rather than exceeding the cap.
		runes := []rune(text)
		if len(runes) > maxChars {
			runes = runes[:maxChars]
		}
		return string(runes), true, orig, maxChars, 0
	}
	headBudget := headTailBudget / 2
	tailBudget := headTailBudget - headBudget

	headCount := takeHeadLines(lines, headBudget)
	tailStart := takeTailStart(lines, tailBudget)
	if headCount > tailStart {
		// Very few long lines: don't double count; shrink head to leave tail.
		headCount = max(0, tailStart)
	}

	headStr := joinLines(lines[:headCount])
	tailStr := joinLines(lines[tailStart:])

	middle := lines[headCount:tailStart]
	anchorSection, anchorWindows := extractAnchorsForTool(middle, anchorCap, kind == toolRead)
	anchors = anchorWindows
	marker = toolResultTruncationMarkerForTool(orig, kind, rangeForOmittedLines(lines, headCount, tailStart))

	parts := make([]string, 0, 4)
	if headStr != "" {
		parts = append(parts, headStr)
	}
	parts = append(parts, marker)
	if anchorSection != "" {
		parts = append(parts, anchorSection)
	}
	if tailStr != "" {
		parts = append(parts, tailStr)
	}
	out = strings.Join(parts, "\n")

	// Exact invariant guard: the accounting above reserves slack, but enforce
	// the rune cap defensively. Cutting runes is UTF-8 safe and never panics.
	if runeLen(out) > maxChars {
		runes := []rune(out)
		out = string(runes[:maxChars])
	}
	return out, true, orig, runeLen(out), anchors
}

// takeHeadLines returns the number of whole leading lines that fit budget. A
// single line longer than budget is still included (it is later hard-capped by
// the invariant guard) so line alignment is preferred where possible.
func takeHeadLines(lines []lineInfo, budget int) int {
	used := 0
	n := 0
	for n < len(lines) {
		add := lines[n].runes
		if n > 0 {
			add++ // joining newline
		}
		if used+add > budget && n > 0 {
			break
		}
		used += add
		n++
	}
	return n
}

// takeTailStart returns the index of the first line in the retained tail.
func takeTailStart(lines []lineInfo, budget int) int {
	used := 0
	start := len(lines)
	for i := len(lines) - 1; i >= 0; i-- {
		add := lines[i].runes
		if start < len(lines) {
			add++ // joining newline
		}
		if used+add > budget && start < len(lines) {
			break
		}
		used += add
		start = i
	}
	return start
}

func joinLines(ls []lineInfo) string {
	parts := make([]string, len(ls))
	for i, l := range ls {
		parts[i] = l.text
	}
	return strings.Join(parts, "\n")
}

// extractAnchorsForTool scans omitted middle lines for failure/stack/file:line
// evidence and, for Read results, control-flow lines, returning a bounded,
// labeled excerpt plus the number of retained windows. Critical evidence is
// collected across the whole middle before lower-priority signatures so an
// early function declaration cannot crowd out a later panic; matched lines
// take priority over context and the first hit is line-capped, never dropped.
func extractAnchorsForTool(middle []lineInfo, capRunes int, includeControl bool) (string, int) {
	if len(middle) == 0 || capRunes <= 0 {
		return "", 0
	}
	header := "...[recovered failure/stack/file:line anchors from omitted middle]...\n"
	if includeControl {
		header = "...[recovered failure/stack/file:line and control-flow anchors from omitted middle]...\n"
	}
	headerLen := runeLen(header)
	if headerLen+16 > capRunes {
		return "", 0
	}

	var criticalHits, controlHits []int
	for i, l := range middle {
		switch {
		case lineHasAnchor(l.text):
			if len(criticalHits) < 64 {
				criticalHits = append(criticalHits, i)
			}
		case includeControl && lineHasControlFlow(l.text):
			if len(controlHits) < 64 {
				controlHits = append(controlHits, i)
			}
		}
	}
	if len(criticalHits) == 0 && len(controlHits) == 0 {
		return "", 0
	}
	type window struct{ start, end int }
	buildWindows := func(hits []int) []window {
		var windows []window
		for _, hi := range hits {
			s := max(0, hi-anchorContext)
			e := min(len(middle)-1, hi+anchorContext)
			if len(windows) > 0 && s <= windows[len(windows)-1].end+1 {
				w := &windows[len(windows)-1]
				if e > w.end {
					w.end = e
				}
			} else {
				windows = append(windows, window{start: s, end: e})
			}
			if len(windows) >= maxAnchorWindows {
				break
			}
		}
		return windows
	}

	var b strings.Builder
	b.WriteString(header)
	used := headerLen
	count := 0
	groups := []struct {
		hits        []int
		pred        func(string) bool
		limit       int
		compactOnly bool
	}{
		{criticalHits, lineHasAnchor, capRunes, false},
		{controlHits, lineHasControlFlow, capRunes, true},
	}
	if includeControl && len(controlHits) > 0 {
		// Reserve a bounded share for signatures/branches so several large
		// stack windows cannot consume the entire evidence section.
		groups[0].limit = headerLen + (capRunes-headerLen)*62/100
	}
	for _, group := range groups {
		for _, w := range buildWindows(group.hits) {
			if used >= group.limit {
				break
			}
			remaining := group.limit - used
			if remaining < 8 {
				break
			}
			// Prefer the matched anchor lines; include context only while it fits.
			var candidates []string
			for j := w.start; j <= w.end; j++ {
				line := capAnchorLine(middle[j].text)
				candidates = append(candidates, line)
			}
			block := strings.Join(candidates, "\n")
			blockLen := runeLen(block)
			need := blockLen + 1 // trailing newline
			if !group.compactOnly && need <= remaining {
				b.WriteString(block)
				b.WriteByte('\n')
				used += need
				count++
				continue
			}
			// Window too big: keep only the anchor-hit lines first, then hard-fit
			// the block to the remaining rune budget so evidence is not dropped.
			hitLines := make([]string, 0, len(candidates))
			for j := w.start; j <= w.end; j++ {
				if group.pred(middle[j].text) {
					hitLines = append(hitLines, capAnchorLine(middle[j].text))
				}
			}
			compact := strings.Join(hitLines, "\n")
			if runeLen(compact)+1 <= remaining {
				b.WriteString(compact)
				b.WriteByte('\n')
				used += runeLen(compact) + 1
				count++
				continue
			}
			// Last resort: hard-runecap the compact anchor block to fit. It is still
			// valid UTF-8 and preserves the leading anchor evidence.
			runes := []rune(compact)
			if len(runes) > remaining-1 {
				runes = runes[:max(0, remaining-1)]
			}
			if len(runes) == 0 {
				break
			}
			b.WriteString(string(runes))
			b.WriteByte('\n')
			count++
			break
		}
	}
	if count == 0 {
		return "", 0
	}
	return strings.TrimSuffix(b.String(), "\n"), count
}

// capAnchorLine bounds one retained anchor line so a single enormous file:line
// or stack line cannot consume the whole anchor budget.
func capAnchorLine(line string) string {
	if runeLen(line) <= maxAnchorLine {
		return line
	}
	return string([]rune(line)[:maxAnchorLine]) + "…"
}

func lineHasAnchor(line string) bool {
	return anchorFailRe.MatchString(line) ||
		anchorTraceRe.MatchString(line) ||
		anchorPanicRe.MatchString(line) ||
		anchorStackRe.MatchString(line) ||
		anchorFileRe.MatchString(line)
}

func lineHasControlFlow(line string) bool {
	return readSignatureRe.MatchString(line) || readBranchRe.MatchString(line)
}

// omittedLineRange describes the contiguous gap between retained head and tail
// lines. When the tool output carries source line numbers, start/end are those
// numbers; otherwise they are 1-based output line positions and source is false.
type omittedLineRange struct {
	start, end int
	source     bool
	valid      bool
}

var (
	numberedOutputLineRe = regexp.MustCompile(`^\s*(\d+)\s*(?:→|│|\t|\|)`)
	locationOutputLineRe = regexp.MustCompile(`^.+?:(\d+)(?::\d+)?[:-]`)
)

func outputSourceLineNumber(line string) (int, bool) {
	for _, re := range []*regexp.Regexp{numberedOutputLineRe, locationOutputLineRe} {
		m := re.FindStringSubmatch(line)
		if len(m) < 2 {
			continue
		}
		if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
			return n, true
		}
	}
	return 0, false
}

func rangeForOmittedLines(lines []lineInfo, headCount, tailStart int) omittedLineRange {
	if headCount >= tailStart || headCount < 0 || tailStart > len(lines) {
		return omittedLineRange{}
	}
	out := omittedLineRange{start: headCount + 1, end: tailStart, valid: true}
	first, firstOK := outputSourceLineNumber(lines[headCount].text)
	last, lastOK := outputSourceLineNumber(lines[tailStart-1].text)
	if firstOK && lastOK && last >= first {
		out.start, out.end, out.source = first, last, true
	}
	return out
}

func toolResultTruncationMarkerForTool(originalRunes int, kind toolKind, lr omittedLineRange) string {
	var b strings.Builder
	fmt.Fprintf(&b, "...[%s: original %d chars; ", ToolResultBudgetSentinel, originalRunes)
	if lr.valid {
		fmt.Fprintf(&b, "omitted lines %d-%d", lr.start, lr.end)
		if lr.source {
			b.WriteString(" in source numbering")
		}
		b.WriteString("; ")
	}
	switch kind {
	case toolGrep:
		b.WriteString("grep path:line locations are retained where they fit; re-run with a narrower path or pattern or a smaller head_limit instead of treating omitted matches as absent")
	case toolList:
		b.WriteString("only complete path entries are retained and omitted entries are counted explicitly; re-run Glob/LS with a narrower path if an omitted entry is needed")
	case toolRead:
		b.WriteString("head/tail and failure/control-flow anchors retained; ")
		if lr.valid && lr.source {
			fmt.Fprintf(&b, "re-read with Read offset=%d limit=%d, split into <=400-line chunks when needed, or Grep the narrow region", lr.start, lr.end-lr.start+1)
		} else {
			b.WriteString("re-read the omitted middle with a narrower Read offset/limit (<=400 lines) or Grep head_limit (<=80)")
		}
	default:
		b.WriteString("head/tail and failure anchors retained; re-read the omitted middle with a narrower Read offset/limit (<=400 lines) or a Grep head_limit (<=80), or narrow the query instead of assuming the omitted section is absent")
	}
	b.WriteString("]...")
	return b.String()
}

// grepZeroHit recognises an explicit empty result. Such text is normally short;
// if a wrapper pads it with warnings we still preserve the negative conclusion
// verbatim rather than aggregating it into a misleading match summary.
var grepZeroHitRe = regexp.MustCompile(`(?i)(?:no\s+(?:matches|results|files)\s+found|found\s+0\s+(?:matches|results|files)|0\s+matches\b|no\s+matches\b)`)

func grepZeroHit(text string) bool {
	if !grepZeroHitRe.MatchString(text) {
		return false
	}
	// A source line containing the phrase "no matches" must not turn a real
	// location list into a preserved zero-hit result. parseGrepLocations covers
	// both ripgrep path:line rows and the heading form (a path heading followed
	// by bare line numbers); checking only parseGrepStandardLine let heading
	// shaped hit lists be misclassified as zero-hit and preserved wholesale,
	// bypassing maxChars.
	locs := parseGrepLocations(splitLines(text))
	for _, loc := range locs {
		if loc.path != "" {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// Grep/search results
// ---------------------------------------------------------------------------

var (
	grepStandardLocationRe = regexp.MustCompile(`^([^ \t].*?):(\d+)(?::(\d+))?([:-])(.*)$`)
	grepBareLineRe         = regexp.MustCompile(`^\s*(\d+)(?::(\d+))?[:-](.*)$`)
	grepSummaryRe          = regexp.MustCompile(`(?i)\b(?:found|matches|results|files|no\s+matches)\b`)
)

type grepLocation struct {
	path   string
	line   string
	column string
	code   string
}

func (loc grepLocation) prefix() string {
	var b strings.Builder
	b.WriteString(loc.path)
	b.WriteByte(':')
	b.WriteString(loc.line)
	if loc.column != "" {
		b.WriteByte(':')
		b.WriteString(loc.column)
	}
	return b.String()
}

func parseGrepStandardLine(line string) (grepLocation, bool) {
	line = strings.TrimSpace(line)
	m := grepStandardLocationRe.FindStringSubmatch(line)
	if len(m) < 6 {
		return grepLocation{}, false
	}
	n, err := strconv.Atoi(m[2])
	if err != nil || n <= 0 {
		return grepLocation{}, false
	}
	// Reject timestamp-like prefixes with spaces unless they also look like a
	// path. Real paths containing spaces and a dot/slash remain supported.
	if strings.ContainsAny(m[1], " \t") && !strings.ContainsAny(m[1], `/\.`) {
		return grepLocation{}, false
	}
	return grepLocation{path: m[1], line: m[2], column: m[3], code: m[5]}, true
}

func looksLikeGrepHeading(line string) bool {
	line = strings.TrimSpace(line)
	if line == "" || strings.ContainsAny(line, " \t") || strings.HasPrefix(line, "--") {
		return false
	}
	return strings.ContainsAny(line, `/\.`)
}

// parseGrepLocations handles both ripgrep's path:line format and the heading
// form where a file path is followed by bare line numbers.
func parseGrepLocations(lines []lineInfo) []grepLocation {
	locs := make([]grepLocation, len(lines))
	heading := ""
	for i, l := range lines {
		if loc, ok := parseGrepStandardLine(l.text); ok {
			locs[i] = loc
			heading = loc.path
			continue
		}
		if m := grepBareLineRe.FindStringSubmatch(l.text); len(m) == 4 && heading != "" {
			if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
				locs[i] = grepLocation{path: heading, line: m[1], column: m[2], code: m[3]}
				continue
			}
		}
		if trimmed := strings.TrimSpace(l.text); looksLikeGrepHeading(trimmed) {
			heading = trimmed
		}
	}
	return locs
}

func capLineRunes(s string, limit int) string {
	if limit <= 0 {
		return ""
	}
	if runeLen(s) <= limit {
		return s
	}
	r := []rune(s)
	if limit == 1 {
		return "…"
	}
	return string(r[:limit-1]) + "…"
}

func grepOmittedRange(selected []bool) omittedLineRange {
	first, last, count := 0, 0, 0
	for i, kept := range selected {
		if kept {
			continue
		}
		if first == 0 {
			first = i + 1
		}
		last = i + 1
		count++
	}
	if count == 0 {
		return omittedLineRange{}
	}
	return omittedLineRange{start: first, end: last, valid: true}
}

func assembleLineSelection(lines []string, selected []bool, marker string) string {
	var b strings.Builder
	wrote := false
	markerWritten := false
	writeSep := func() {
		if wrote {
			b.WriteByte('\n')
		}
		wrote = true
	}
	for i, line := range lines {
		if i < len(selected) && !selected[i] {
			if !markerWritten && marker != "" {
				writeSep()
				b.WriteString(marker)
				markerWritten = true
			}
			continue
		}
		writeSep()
		b.WriteString(line)
	}
	if !markerWritten && marker != "" {
		writeSep()
		b.WriteString(marker)
	}
	return b.String()
}

func budgetGrepText(text string, maxChars, orig int) (out string, truncated bool, anchors int) {
	lines := splitLines(text)
	locs := parseGrepLocations(lines)
	matchCount := 0
	for _, loc := range locs {
		if loc.path != "" {
			matchCount++
		}
	}
	if matchCount == 0 {
		return text, false, 0
	}

	// Keep short summary/error lines in addition to every location. Context
	// code is optional and is the first thing shed under pressure.
	special := make([]bool, len(lines))
	for i, l := range lines {
		if i < 2 || i >= len(lines)-2 || lineHasAnchor(l.text) || grepSummaryRe.MatchString(l.text) {
			special[i] = true
		}
	}

	tryMode := func(codeCap int, keepSpecial bool) (string, bool, int) {
		rendered := make([]string, len(lines))
		selected := make([]bool, len(lines))
		seenMatches := make(map[string]struct{})
		duplicates := 0
		anchorCount := 0
		for i, l := range lines {
			loc := locs[i]
			switch {
			case loc.path != "":
				if _, duplicate := seenMatches[l.text]; duplicate {
					duplicates++
					continue
				}
				seenMatches[l.text] = struct{}{}
				selected[i] = true
				rendered[i] = loc.prefix()
				if codeCap > 0 {
					code := strings.TrimLeft(loc.code, " \t")
					if code != "" {
						rendered[i] += ": " + capLineRunes(code, codeCap)
					}
				}
			case keepSpecial && special[i]:
				selected[i] = true
				rendered[i] = capLineRunes(l.text, maxAnchorLine)
				if lineHasAnchor(l.text) {
					anchorCount++
				}
			}
		}
		marker := toolResultTruncationMarkerForTool(orig, toolGrep, grepOmittedRange(selected))
		if duplicates > 0 {
			marker = strings.Replace(marker,
				"grep path:line locations are retained",
				fmt.Sprintf("%d duplicate match lines collapsed; grep path:line locations are retained", duplicates), 1)
		}
		candidate := assembleLineSelection(rendered, selected, marker)
		if runeLen(candidate) <= maxChars {
			return candidate, true, anchorCount
		}
		return "", false, 0
	}

	if candidate, ok, n := tryMode(160, true); ok {
		return candidate, true, n
	}
	if candidate, ok, n := tryMode(0, true); ok {
		return candidate, true, n
	}
	if candidate, ok, n := tryMode(0, false); ok {
		return candidate, true, n
	}
	return budgetGrepAggregate(lines, locs, maxChars, orig)
}

// budgetGrepAggregate collapses a result whose bare path:line prefixes alone
// no longer fit. Files retain first-seen order; each entry carries the first
// exact location and the number of additional matches in that file.
func budgetGrepAggregate(lines []lineInfo, locs []grepLocation, maxChars, orig int) (string, bool, int) {
	type fileCount struct {
		path  string
		first grepLocation
		count int
	}
	order := make([]string, 0)
	byPath := make(map[string]*fileCount)
	for _, loc := range locs {
		if loc.path == "" {
			continue
		}
		fc := byPath[loc.path]
		if fc == nil {
			fc = &fileCount{path: loc.path, first: loc}
			byPath[loc.path] = fc
			order = append(order, loc.path)
		}
		fc.count++
	}
	omitted := omittedLineRange{start: 1, end: len(lines), valid: len(lines) > 0}
	marker := toolResultTruncationMarkerForTool(orig, toolGrep, omitted)
	var b strings.Builder
	b.WriteString(marker)
	used := runeLen(marker)
	anchors := 0
	// Reserve room for an explicit overflow summary and a few critical lines.
	const overflowReserve = 180
	limit := maxChars - 1
	shown := 0
	for _, path := range order {
		fc := byPath[path]
		entry := fc.first.prefix()
		if fc.count > 1 {
			entry += fmt.Sprintf(" (+%d more matches in this file)", fc.count-1)
		}
		entry = capLineRunes(entry, 320)
		need := runeLen(entry) + 1
		if used+need+overflowReserve > limit {
			break
		}
		b.WriteByte('\n')
		b.WriteString(entry)
		used += need
		shown++
	}
	if shown < len(order) {
		more := len(order) - shown
		summary := fmt.Sprintf("... and %d more files omitted; narrow the Grep path or pattern", more)
		if used+runeLen(summary)+1 <= limit {
			b.WriteByte('\n')
			b.WriteString(summary)
			used += runeLen(summary) + 1
		}
	}
	// Preserve explicit failure/stack lines even when match locations had to be
	// aggregated. They are capped and only included when they fit.
	for i, l := range lines {
		if anchors >= 3 || !lineHasAnchor(l.text) || locs[i].path != "" {
			continue
		}
		entry := capLineRunes(l.text, maxAnchorLine)
		if used+runeLen(entry)+1 > limit {
			continue
		}
		b.WriteByte('\n')
		b.WriteString(entry)
		used += runeLen(entry) + 1
		anchors++
	}
	out := b.String()
	if runeLen(out) > maxChars {
		out = capLineRunes(out, maxChars)
	}
	return out, true, anchors
}

// ---------------------------------------------------------------------------
// Glob / LS / directory listings
// ---------------------------------------------------------------------------

var lsMetadataRe = regexp.MustCompile(`^[bcdlps-][rwxStTs-]{9}[+.@]?\s+\d+\s+\S+\s+\S+\s+\d+\s+[A-Za-z]{3}\s+\d{1,2}\s+(?:\d{1,2}:\d{2}|\d{4})\s+`)

func compactListLine(line string) string {
	trimmed := strings.TrimRight(line, " \t\r")
	if loc := lsMetadataRe.FindStringIndex(trimmed); loc != nil && loc[0] == 0 {
		return trimmed[loc[1]:]
	}
	return trimmed
}

func budgetListText(text string, maxChars, orig int) (out string, truncated bool, anchors int) {
	lines := splitLines(text)
	entries := make([]string, 0, len(lines))
	entryLine := make([]int, 0, len(lines))
	seen := make(map[string]struct{}, len(lines))
	duplicates := 0
	for i, l := range lines {
		entry := compactListLine(l.text)
		if entry == "" || strings.HasPrefix(entry, "total ") {
			continue
		}
		if _, ok := seen[entry]; ok {
			duplicates++
			continue
		}
		seen[entry] = struct{}{}
		entries = append(entries, entry)
		entryLine = append(entryLine, i)
	}
	if len(entries) == 0 {
		// Every line was blank, a "total" summary, or otherwise not a complete
		// path entry (e.g. a repeated list header). Such text can still be far
		// over maxChars, so it must never be returned untouched. Fall back to
		// the shared head/tail plus failure/stack/file:line anchor strategy,
		// whose final guard guarantees the rune cap.
		out, truncated, _, _, anchors := budgetGenericText(text, maxChars, orig, toolList)
		return out, truncated, anchors
	}

	baseMarker := toolResultTruncationMarkerForTool(orig, toolList, omittedLineRange{})
	markerReserve := runeLen(baseMarker) + 96
	available := maxChars - markerReserve - 16
	if available < 32 {
		// Below the supported minimum: keep a bounded prefix without touching
		// the middle of a path more than necessary.
		return capLineRunes(text, maxChars), true, 0
	}

	selected := make([]bool, len(entries))
	used := 0
	headBudget := available * 45 / 100
	headCount := 0
	for headCount < len(entries) {
		n := runeLen(entries[headCount])
		add := n
		if headCount > 0 {
			add++
		}
		if used+add > headBudget && headCount > 0 {
			break
		}
		if n > available {
			break
		}
		used += add
		selected[headCount] = true
		headCount++
	}
	tailBudget := available - used
	tailStart := len(entries)
	tailUsed := 0
	for i := len(entries) - 1; i >= headCount; i-- {
		n := runeLen(entries[i])
		add := n
		if tailStart < len(entries) {
			add++
		}
		if tailUsed+add > tailBudget && tailStart < len(entries) {
			break
		}
		if n > available {
			break
		}
		tailUsed += add
		tailStart = i
		selected[i] = true
	}

	firstOmitted, lastOmitted := 0, 0
	omittedCount := 0
	for i, kept := range selected {
		if kept {
			continue
		}
		if firstOmitted == 0 {
			firstOmitted = entryLine[i] + 1
		}
		lastOmitted = entryLine[i] + 1
		omittedCount++
	}
	var lr omittedLineRange
	if omittedCount > 0 {
		lr = omittedLineRange{start: firstOmitted, end: lastOmitted, valid: true}
	}
	marker := toolResultTruncationMarkerForTool(orig, toolList, lr)
	if duplicates > 0 {
		marker = strings.Replace(marker,
			"only complete path entries are retained",
			fmt.Sprintf("%d duplicate paths collapsed; only complete path entries are retained", duplicates), 1)
	}
	// Render in entry order, inserting the marker at the first omitted gap.
	candidate := assembleLineSelection(entries, selected, marker)
	if runeLen(candidate) > maxChars {
		// Defensive fit for unusually long marker/path combinations. Prefer a
		// valid UTF-8 cap over returning over the configured limit.
		candidate = capLineRunes(candidate, maxChars)
	}
	return candidate, true, 0
}
