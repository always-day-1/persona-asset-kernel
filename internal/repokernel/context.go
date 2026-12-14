package repokernel

import (
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/always-day-1/persona-asset-kernel/internal/llm"
)

// textSegment is one contiguous piece of model input: an original source line
// (line >= 1, including its newline) or a kernel marker (line == 0). Keeping
// segments lets every sent byte be mapped back to a source line.
type textSegment struct {
	line int
	text string
}

func joinSegments(segs []textSegment) string {
	var sb strings.Builder
	for _, s := range segs {
		sb.WriteString(s.text)
	}
	return sb.String()
}

// lineSegments splits text into per-line segments; joining them yields text
// byte for byte.
func lineSegments(text string) []textSegment {
	var segs []textSegment
	line := 1
	for len(text) > 0 {
		i := strings.IndexByte(text, '\n')
		if i < 0 {
			segs = append(segs, textSegment{line: line, text: text})
			break
		}
		segs = append(segs, textSegment{line: line, text: text[:i+1]})
		text = text[i+1:]
		line++
	}
	return segs
}

// relevantWindowSegments keeps head/tail framing plus keyword windows of a
// large file under maxBytes. The joined output is identical to the previous
// string-only windowing.
func relevantWindowSegments(text string, keywords []string, maxBytes int) []textSegment {
	lines := strings.Split(text, "\n")
	n := len(lines)
	keep := make([]bool, n)
	// Always keep head and tail for structural framing.
	for i := 0; i < min(40, n); i++ {
		keep[i] = true
	}
	for i := max(0, n-40); i < n; i++ {
		keep[i] = true
	}
	for i, line := range lines {
		for _, kw := range keywords {
			if strings.Contains(line, kw) {
				lo := max(0, i-25)
				hi := min(n-1, i+45)
				for j := lo; j <= hi; j++ {
					keep[j] = true
				}
				break
			}
		}
	}
	segs := []textSegment{{text: "/* LARGE FILE SLICED BY KERNEL TO RELEVANT WINDOWS; USE TARGETED replacements */\n"}}
	size := len(segs[0].text)
	inGap := false
	for i, line := range lines {
		if !keep[i] {
			inGap = true
			continue
		}
		if inGap {
			segs = append(segs, textSegment{text: "\n... [omitted lines] ...\n"})
			size += len(segs[len(segs)-1].text)
			inGap = false
		}
		if size+len(line)+1 > maxBytes {
			segs = append(segs, textSegment{text: "\n... [truncated at budget] ...\n"})
			break
		}
		segs = append(segs, textSegment{line: i + 1, text: line + "\n"})
		size += len(line) + 1
	}
	return segs
}

// effectiveLineRanges returns the source line ranges (1-based, inclusive)
// whose bytes start within the first limit bytes of the joined segments.
func effectiveLineRanges(segs []textSegment, limit int) [][2]int {
	var ranges [][2]int
	off := 0
	for _, s := range segs {
		if off >= limit {
			break
		}
		if s.line > 0 {
			if k := len(ranges); k > 0 && ranges[k-1][1] == s.line-1 {
				ranges[k-1][1] = s.line
			} else {
				ranges = append(ranges, [2]int{s.line, s.line})
			}
		}
		off += len(s.text)
	}
	return ranges
}

// trimToRuneBoundary cuts s to at most n bytes without splitting a UTF-8
// rune, so the bytes JSON-encoded into the prompt equal the bytes witnessed.
func trimToRuneBoundary(s string, n int) string {
	if n >= len(s) {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// loadAllowedFileContextWithAudit reads allowed files from the worktree as
// they are at this attempt, applies per-file windowing and the total budget,
// and returns the prompt file map plus a TraceAudit describing it.
//
// The original slice manifest (full-file coordinates, digest of the sent
// text) is kept unchanged for compatibility. The input witness adds, per
// file, the digest of the worktree version read, the pre-trim slice, the
// exact effective byte count and source line ranges, and the truncation
// reason; with ASSET_KERNEL_AUDIT_WITNESS_DIR set, the file versions are
// kept as in-domain blobs so later attempts stay replayable after edits.
func loadAllowedFileContextWithAudit(worktree string, allowed []string, hint string, perFileCap, totalCap int) (map[string]string, llm.TraceAudit) {
	snap := &wtSnapshot{root: worktree, files: map[string]fileState{}}
	for _, rel := range allowed {
		if state, err := readState(worktree, rel); err == nil && state.exists {
			snap.files[rel] = state
		}
	}
	return snap.fileContext(allowed, hint, perFileCap, totalCap)
}

func (snap *wtSnapshot) fileContext(allowed []string, hint string, perFileCap, totalCap int) (map[string]string, llm.TraceAudit) {
	return snap.inputContext(allowed, hint, perFileCap, totalCap, false)
}

func (snap *wtSnapshot) inputContext(allowed []string, hint string, perFileCap, totalCap int, numbered bool) (map[string]string, llm.TraceAudit) {
	ctxMap := map[string]string{}
	used := 0
	keywords := extractHintKeywords(hint)
	seen := map[string]bool{}
	var entries []llm.SliceAuditEntry
	witness := &llm.InputWitness{}
	keepBlobs := llm.WitnessEnabled()
	extraTruncated := false

	for _, rel := range allowed {
		if seen[rel] {
			continue
		}
		seen[rel] = true
		state := snap.files[rel]
		if !state.exists {
			continue
		}
		data := state.data
		origText := string(data)
		origLines := countTextLines(origText)
		fileSHA := llm.SHA256Hex(data)
		if keepBlobs {
			witness.AddBlob(data)
		}
		if used >= totalCap {
			extraTruncated = true
			witness.Entries = append(witness.Entries, llm.InputWitnessEntry{
				Path:               rel,
				Mode:               llm.InputModeOmitted,
				WorktreeFileSHA256: fileSHA,
				SourceBytes:        len(data),
				SourceLines:        origLines,
				Truncated:          true,
				BudgetTrimmed:      true,
				TruncationReason:   llm.TruncationBudgetExhausted,
			})
			continue
		}

		segs := lineSegments(origText)
		mode := "full"
		truncated := false
		var reasons []string
		if len(origText) > perFileCap {
			segs = relevantWindowSegments(origText, keywords, perFileCap)
			mode = "window"
			truncated = true
			reasons = append(reasons, llm.TruncationWindow)
		}
		if numbered {
			for index, segment := range segs {
				if segment.line > 0 {
					segs[index].text = strconv.Itoa(segment.line) + " " + segment.text
				}
			}
		}
		rawText := joinSegments(segs)
		text := rawText
		budgetTrimmed := false
		if used+len(text) > totalCap {
			text = trimToRuneBoundary(text, totalCap-used)
			if numbered {
				text = text[:strings.LastIndexByte(text, '\n')+1]
			}
			if mode == "full" {
				mode = "budget_truncated"
			}
			truncated = true
			budgetTrimmed = true
			reasons = append(reasons, llm.TruncationBudgetTrimmed)
		}
		ctxMap[rel] = text
		used += len(text)
		startLine := 0
		endLine := 0
		if origLines > 0 {
			startLine = 1
			endLine = origLines
		}
		entries = append(entries, llm.SliceAuditEntry{
			Path:        rel,
			Mode:        mode,
			StartLine:   startLine,
			EndLine:     endLine,
			Truncated:   truncated,
			SliceSHA256: llm.SHA256Hex([]byte(text)),
		})

		ranges := effectiveLineRanges(segs, len(text))
		effStart, effEnd := 0, 0
		if len(ranges) > 0 {
			effStart, effEnd = ranges[0][0], ranges[len(ranges)-1][1]
		}
		witness.Entries = append(witness.Entries, llm.InputWitnessEntry{
			Path:                 rel,
			Mode:                 mode,
			WorktreeFileSHA256:   fileSHA,
			SourceBytes:          len(data),
			SourceLines:          origLines,
			RawSliceSHA256:       llm.SHA256Hex([]byte(rawText)),
			RawBytes:             len(rawText),
			EffectiveStartLine:   effStart,
			EffectiveEndLine:     effEnd,
			EffectiveBytes:       len(text),
			EffectiveRanges:      ranges,
			Truncated:            truncated,
			BudgetTrimmed:        budgetTrimmed,
			TruncationReason:     strings.Join(reasons, ","),
			EffectiveSliceSHA256: llm.SHA256Hex([]byte(text)),
		})
	}
	audit := llm.BuildSliceAudit(entries, extraTruncated)
	audit.Witness = witness
	return ctxMap, llm.NormalizeTraceAudit(audit)
}
