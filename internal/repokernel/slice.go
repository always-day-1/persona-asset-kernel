package repokernel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

const (
	SliceModeLines   = "lines"
	SliceModeSymbol  = "symbol"
	SliceModeConst   = "const"
	SliceModeCallers = "callers"

	sliceAudience       = "L2_L3_DOMAIN_ONLY"
	maxSliceFileBytes   = 4 << 20
	maxSearchFiles      = 5000
	maxSliceCandidates  = 10
	defaultCallerSlices = 5
	maxCallerSlices     = 20
)

// SliceRequest carries no caller identity: the tier is bound by the transport.
type SliceRequest struct {
	Worktree   string `json:"worktree"`
	File       string `json:"file,omitempty"`
	Mode       string `json:"mode,omitempty"`
	Symbol     string `json:"symbol,omitempty"`
	StartLine  int    `json:"start_line,omitempty"`
	EndLine    int    `json:"end_line,omitempty"`
	Subpath    string `json:"subpath,omitempty"`
	MaxResults int    `json:"max_results,omitempty"`
}

// SliceLocation identifies another definition with the requested name.
type SliceLocation struct {
	ResolvedPath string `json:"resolved_path"`
	StartLine    int    `json:"start_line"`
	EndLine      int    `json:"end_line"`
	Kind         string `json:"kind"`
}

// SliceResult reports the exact line range returned. slice_sha256 is the
// SHA-256 of the raw source lines start_line..end_line, each terminated by
// "\n" (the output of `sed -n 'START,ENDp' FILE`), so auditors can recompute it.
type SliceResult struct {
	source        []byte
	Audience      string          `json:"audience"`
	Mode          string          `json:"mode"`
	ResolvedPath  string          `json:"resolved_path"`
	Language      string          `json:"language,omitempty"`
	Symbol        string          `json:"symbol,omitempty"`
	Kind          string          `json:"kind,omitempty"`
	StartLine     int             `json:"start_line"`
	EndLine       int             `json:"end_line"`
	DefEndLine    int             `json:"def_end_line,omitempty"`
	TotalLines    int             `json:"total_lines"`
	CallSiteLine  int             `json:"call_site_line,omitempty"`
	Truncated     bool            `json:"truncated"`
	NextStartLine int             `json:"next_start_line,omitempty"`
	SliceSHA256   string          `json:"slice_sha256"`
	Content       string          `json:"content"`
	Candidates    []SliceLocation `json:"candidates,omitempty"`
	Callers       []SliceResult   `json:"callers,omitempty"`
}

func (result SliceResult) AppendWitness(input *llm.InputWitness) {
	if len(result.Callers) > 0 {
		for _, call := range result.Callers {
			call.AppendWitness(input)
		}
		return
	}
	if result.SliceSHA256 == "" || result.ResolvedPath == "" {
		return
	}
	entry := llm.InputWitnessEntry{
		Path: result.ResolvedPath, Mode: result.Mode,
		WorktreeFileSHA256: input.AddBlob(result.source), SourceBytes: len(result.source), SourceLines: result.TotalLines,
		EffectiveStartLine: result.StartLine, EffectiveEndLine: result.EndLine, Truncated: result.Truncated,
		EffectiveBytes: len(result.Content), EffectiveSliceSHA256: llm.SHA256Hex([]byte(result.Content)),
	}
	entry.RawBytes, entry.RawSliceSHA256 = entry.EffectiveBytes, entry.EffectiveSliceSHA256
	if entry.EffectiveBytes > 0 {
		entry.EffectiveRanges = [][2]int{{result.StartLine, result.EndLine}}
	}
	if result.Truncated {
		entry.TruncationReason = "window"
	}
	input.Entries = append(input.Entries, entry)
}

// AuditEntries converts a SliceResult (including callers fan-out) into
// metadata-only SliceAuditEntry items without source text. The second return
// value reports whether the aggregate itself was truncated.
func (r SliceResult) AuditEntries() ([]llm.SliceAuditEntry, bool) {
	if r.Mode == SliceModeCallers {
		if len(r.Callers) == 0 {
			return nil, r.Truncated
		}
		out := make([]llm.SliceAuditEntry, 0, len(r.Callers))
		for _, c := range r.Callers {
			out = append(out, llm.SliceAuditEntry{
				Path:        c.ResolvedPath,
				Mode:        c.Mode,
				StartLine:   c.StartLine,
				EndLine:     c.EndLine,
				Truncated:   c.Truncated,
				SliceSHA256: c.SliceSHA256,
			})
		}
		return out, r.Truncated
	}
	if strings.TrimSpace(r.ResolvedPath) == "" || strings.TrimSpace(r.SliceSHA256) == "" {
		return nil, r.Truncated
	}
	return []llm.SliceAuditEntry{{
		Path:        r.ResolvedPath,
		Mode:        r.Mode,
		StartLine:   r.StartLine,
		EndLine:     r.EndLine,
		Truncated:   r.Truncated,
		SliceSHA256: r.SliceSHA256,
	}}, r.Truncated
}

// SliceAuditFromResults aggregates one or more SliceResult values into a
// normalized llm.TraceAudit suitable for context propagation.
func SliceAuditFromResults(results ...SliceResult) llm.TraceAudit {
	var entries []llm.SliceAuditEntry
	extraTrunc := false
	for _, r := range results {
		es, tr := r.AuditEntries()
		entries = append(entries, es...)
		if tr {
			extraTrunc = true
		}
	}
	return llm.BuildSliceAudit(entries, extraTrunc)
}

type sourceFile struct {
	rel   string
	src   []byte
	lines []string
}

// Slice is a 0-LLM source slicer. Only L2 transports and in-kernel callers may
// read source; the caller tier comes from the session binding.
func (k *Kernel) Slice(ctx context.Context, caller tier.Tier, req SliceRequest) (SliceResult, error) {
	if !caller.MaySliceSource() {
		return SliceResult{}, fmt.Errorf("POLICY_DENIED: tier_method_forbidden: repo_slice is not available to %s", caller)
	}
	if strings.TrimSpace(req.Worktree) == "" {
		return SliceResult{}, errors.New("worktree is required")
	}
	base, err := k.authorizedDir(req.Worktree)
	if err != nil {
		return SliceResult{}, err
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = SliceModeLines
		if strings.TrimSpace(req.Symbol) != "" {
			mode = SliceModeSymbol
		}
	}
	sym := strings.TrimSpace(req.Symbol)
	switch mode {
	case SliceModeLines:
		if strings.TrimSpace(req.File) == "" {
			return SliceResult{}, errors.New("file is required for mode=lines")
		}
		sf, err := k.readSource(base, req.File)
		if err != nil {
			return SliceResult{}, err
		}
		return k.sliceLines(sf, mode, req.StartLine, req.EndLine), nil
	case SliceModeSymbol, SliceModeConst:
		if !symbolPattern.MatchString(sym) {
			return SliceResult{}, fmt.Errorf("SYMBOL_INVALID: %q", sym)
		}
		return k.sliceDefinition(ctx, base, req, sym, mode == SliceModeConst)
	case SliceModeCallers:
		if !symbolPattern.MatchString(sym) {
			return SliceResult{}, fmt.Errorf("SYMBOL_INVALID: %q", sym)
		}
		return k.sliceCallers(ctx, base, req, sym)
	default:
		return SliceResult{}, fmt.Errorf("unsupported slice mode %q", req.Mode)
	}
}

func (k *Kernel) sliceBudget(mode string) int {
	b := k.cfg.MaxSliceBytes
	if b <= 0 {
		b = 16384
	}
	if mode != SliceModeLines && k.cfg.MaxSymbolSliceBytes > b {
		b = k.cfg.MaxSymbolSliceBytes
	}
	return b
}

// readSource resolves rel inside base (rejecting traversal and symlink escape)
// and loads it.
func (k *Kernel) readSource(base, rel string) (sourceFile, error) {
	state, err := readObject(base, rel, maxSliceFileBytes)
	if err != nil {
		return sourceFile{}, err
	}
	return sourceFile{rel: filepath.ToSlash(filepath.Clean(rel)), src: state.data, lines: splitSourceLines(state.data)}, nil
}

func splitSourceLines(src []byte) []string {
	if len(src) == 0 {
		return nil
	}
	s := strings.ReplaceAll(string(src), "\r\n", "\n")
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}

// render returns the numbered content, hash and actual end for start..end
// within budget bytes. It always cuts at a line boundary.
func render(lines []string, start, end, budget int) (content, sum string, actualEnd int, truncated bool) {
	var buf strings.Builder
	h := sha256.New()
	actualEnd = start - 1
	for ln := start; ln <= end; ln++ {
		formatted := fmt.Sprintf("%d: %s\n", ln, lines[ln-1])
		if buf.Len()+len(formatted) > budget {
			truncated = true
			break
		}
		buf.WriteString(formatted)
		h.Write([]byte(lines[ln-1] + "\n"))
		actualEnd = ln
	}
	return buf.String(), hex.EncodeToString(h.Sum(nil)), actualEnd, truncated
}

func (k *Kernel) fillRange(res *SliceResult, sf sourceFile, start, end int, mode string) {
	if llm.WitnessEnabled() {
		res.source = sf.src
	}
	total := len(sf.lines)
	res.TotalLines = total
	res.ResolvedPath = sf.rel
	if total == 0 {
		empty := sha256.Sum256(nil)
		res.SliceSHA256 = hex.EncodeToString(empty[:])
		return
	}
	start = max(1, min(start, total))
	end = max(start, min(end, total))
	content, sum, actualEnd, truncated := render(sf.lines, start, end, k.sliceBudget(mode))
	if actualEnd < start {
		// A single line exceeds the budget: report it as not returned.
		res.StartLine, res.EndLine = start, start-1
		res.Truncated, res.NextStartLine = true, start
		res.SliceSHA256 = sum
		return
	}
	res.StartLine, res.EndLine = start, actualEnd
	res.Content, res.SliceSHA256, res.Truncated = content, sum, truncated
	if truncated {
		res.NextStartLine = actualEnd + 1
	}
}

func (k *Kernel) sliceLines(sf sourceFile, mode string, start, end int) SliceResult {
	res := SliceResult{Audience: sliceAudience, Mode: mode}
	if start <= 0 {
		start = 1
	}
	if end <= 0 {
		end = start + 120
	}
	k.fillRange(&res, sf, start, end, mode)
	return res
}

func (k *Kernel) sliceDefinition(ctx context.Context, base string, req SliceRequest, sym string, constOnly bool) (SliceResult, error) {
	mode := SliceModeSymbol
	if constOnly {
		mode = SliceModeConst
	}
	var files []string
	if strings.TrimSpace(req.File) != "" {
		files = []string{req.File}
	} else {
		var err error
		files, err = k.searchFiles(ctx, base, req.Subpath)
		if err != nil {
			return SliceResult{}, err
		}
	}
	type hit struct {
		sf   sourceFile
		span defSpan
		lang string
	}
	var hits []hit
	for _, rel := range files {
		lang, loc := languageOf(rel)
		if loc == nil {
			continue
		}
		sf, err := k.readSource(base, rel)
		if err != nil {
			if len(files) == 1 {
				return SliceResult{}, err
			}
			continue
		}
		if !bytes.Contains(sf.src, []byte(lastSegment(sym))) {
			continue
		}
		for _, sp := range loc.definitions(sf.src, sf.lines, sym, constOnly) {
			hits = append(hits, hit{sf: sf, span: sp, lang: lang})
		}
		if len(hits) > maxSliceCandidates {
			break
		}
	}
	if len(hits) == 0 {
		if len(files) == 1 {
			if lang, _ := languageOf(files[0]); lang == "" {
				return SliceResult{}, fmt.Errorf("SYMBOL_LANGUAGE_UNSUPPORTED: %s", files[0])
			}
		}
		return SliceResult{}, fmt.Errorf("SYMBOL_NOT_FOUND: %s", sym)
	}
	first := hits[0]
	res := SliceResult{
		Audience:   sliceAudience,
		Mode:       mode,
		Language:   first.lang,
		Symbol:     first.span.Name,
		Kind:       first.span.Kind,
		DefEndLine: first.span.End,
	}
	k.fillRange(&res, first.sf, first.span.Start, first.span.End, mode)
	for _, h := range hits[1:] {
		if len(res.Candidates) >= maxSliceCandidates {
			break
		}
		res.Candidates = append(res.Candidates, SliceLocation{ResolvedPath: h.sf.rel, StartLine: h.span.Start, EndLine: h.span.End, Kind: h.span.Kind})
	}
	return res, nil
}

func (k *Kernel) sliceCallers(ctx context.Context, base string, req SliceRequest, sym string) (SliceResult, error) {
	limit := req.MaxResults
	if limit <= 0 {
		limit = defaultCallerSlices
	}
	limit = min(limit, maxCallerSlices)
	files, err := k.searchFiles(ctx, base, req.Subpath)
	if err != nil {
		return SliceResult{}, err
	}
	res := SliceResult{Audience: sliceAudience, Mode: SliceModeCallers, Symbol: sym, ResolvedPath: filepath.ToSlash(filepath.Clean(req.Subpath))}
	if req.Subpath == "" {
		res.ResolvedPath = "."
	}
	budget := k.sliceBudget(SliceModeCallers) * 2
	used := 0
	agg := sha256.New()
	seen := map[string]bool{}
	for _, rel := range files {
		if ctx.Err() != nil {
			return SliceResult{}, ctx.Err()
		}
		lang, loc := languageOf(rel)
		if loc == nil {
			continue
		}
		sf, err := k.readSource(base, rel)
		if err != nil || !bytes.Contains(sf.src, []byte(lastSegment(sym))) {
			continue
		}
		spans := loc.enclosing(sf.src, sf.lines)
		for _, cs := range loc.callSites(sf.src, sf.lines, sym) {
			encl, ok := innermost(spans, cs.Line)
			if !ok {
				encl = defSpan{Name: "", Kind: "module", Start: max(1, cs.Line-10), End: min(len(sf.lines), cs.Line+10)}
			}
			key := fmt.Sprintf("%s:%d", sf.rel, encl.Start)
			if seen[key] {
				continue
			}
			if len(res.Callers) >= limit || used >= budget {
				res.Truncated = true
				break
			}
			seen[key] = true
			c := SliceResult{
				Audience:     sliceAudience,
				Mode:         SliceModeCallers,
				Language:     lang,
				Symbol:       encl.Name,
				Kind:         encl.Kind,
				DefEndLine:   encl.End,
				CallSiteLine: cs.Line,
			}
			k.fillRange(&c, sf, encl.Start, encl.End, SliceModeCallers)
			used += len(c.Content)
			agg.Write([]byte(c.SliceSHA256))
			res.Callers = append(res.Callers, c)
		}
		if res.Truncated {
			break
		}
	}
	res.SliceSHA256 = hex.EncodeToString(agg.Sum(nil))
	if len(res.Callers) > 0 {
		res.StartLine, res.EndLine = res.Callers[0].StartLine, res.Callers[0].EndLine
	}
	return res, nil
}

func lastSegment(sym string) string {
	if i := strings.LastIndex(sym, "."); i >= 0 {
		return sym[i+1:]
	}
	return sym
}

// searchFiles lists candidate source files (sorted, regular files only)
// beneath base/subpath, preferring git's tracked file list.
func (k *Kernel) searchFiles(ctx context.Context, base, subpath string) ([]string, error) {
	root := base
	if strings.TrimSpace(subpath) != "" {
		joined, err := safeJoin(base, subpath)
		if err != nil {
			return nil, err
		}
		root = joined
	}
	var files []string
	out, err := k.gitCommand(ctx, root, "ls-files", "-z", "--full-name", "--", ".").Output()
	if err == nil && k.gitTopLevelMatches(ctx, base) {
		for _, line := range strings.Split(string(out), "\x00") {
			if line == "" {
				continue
			}
			files = append(files, line)
		}
	} else {
		walkErr := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				switch d.Name() {
				case ".git", "node_modules", ".venv", "vendor":
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type().IsRegular() {
				rel, _ := filepath.Rel(base, p)
				files = append(files, filepath.ToSlash(rel))
			}
			if len(files) > maxSearchFiles {
				return fs.SkipAll
			}
			return nil
		})
		if walkErr != nil {
			return nil, walkErr
		}
	}
	var kept []string
	for _, f := range files {
		if lang, _ := languageOf(f); lang == "" {
			continue
		}
		full, err := safeJoin(base, f)
		if err != nil {
			continue
		}
		st, err := os.Lstat(full)
		if err != nil || !st.Mode().IsRegular() || st.Size() > maxSliceFileBytes {
			continue
		}
		kept = append(kept, f)
		if len(kept) >= maxSearchFiles {
			break
		}
	}
	sort.Strings(kept)
	return kept, nil
}

// gitTopLevelMatches reports whether base is the top level of its git
// repository, so ls-files --full-name paths are relative to base.
func (k *Kernel) gitTopLevelMatches(ctx context.Context, base string) bool {
	top := k.gitTopLevel(ctx, base)
	if top == "" {
		return false
	}
	if r, err := filepath.EvalSymlinks(top); err == nil {
		top = r
	}
	return filepath.Clean(top) == filepath.Clean(base)
}
