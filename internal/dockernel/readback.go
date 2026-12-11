package dockernel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/packet"
)

// Read-back violation codes. Any of them blocks OK.
const (
	CodeReadbackTargetMissing    = "DOC_READBACK_TARGET_MISSING"
	CodeReadbackTargetUnchanged  = "DOC_READBACK_TARGET_UNCHANGED"
	CodeReadbackDuplicateHeading = "DOC_READBACK_DUPLICATE_HEADING"
	CodeReadbackBoundaryChanged  = "DOC_READBACK_BOUNDARY_CHANGED"
	CodeReadbackProtectedChanged = "DOC_READBACK_PROTECTED_CHANGED"
)

var errBaseChanged = errors.New("DOC_BASE_CHANGED")

// pinnedSection is the stable identity of an allowed section, fixed before
// any write: id, heading, level, outline position and the full content.
type pinnedSection struct {
	SectionID string
	Heading   string
	Level     int
	Index     int // -1 when the provider exposes no outline
	Content   string
	SHA256    string
}

// docBaseline is the pre-write state the read-back is judged against.
type docBaseline struct {
	revision  string
	outline   []OutlineNode
	pinned    map[string]pinnedSection
	protected map[string]string // section_id -> content SHA-256
}

func pinSections(outline []OutlineNode, contents map[string]string) map[string]pinnedSection {
	idx := map[string]int{}
	for i, n := range outline {
		if _, dup := idx[n.SectionID]; !dup {
			idx[n.SectionID] = i
		}
	}
	out := make(map[string]pinnedSection, len(contents))
	for sec, text := range contents {
		p := pinnedSection{SectionID: sec, Index: -1, Content: text, SHA256: llm.SHA256Hex([]byte(text))}
		if i, ok := idx[sec]; ok {
			p.Index, p.Heading, p.Level = i, outline[i].Heading, outline[i].Level
		}
		out[sec] = p
	}
	return out
}

func normHeading(h string) string {
	return strings.ToLower(strings.Join(strings.Fields(h), " "))
}

// subtreeEnd returns the index after the last descendant of outline[i].
func subtreeEnd(outline []OutlineNode, i int) int {
	for j := i + 1; j < len(outline); j++ {
		if outline[j].Level <= outline[i].Level {
			return j
		}
	}
	return len(outline)
}

// outlineScopes marks nodes strictly inside an allowed subtree (free to
// change) and ancestors of allowed sections (identity kept, content may
// legitimately include the edited child).
func outlineScopes(outline []OutlineNode, allowed map[string]bool) (inside, ancestor []bool) {
	inside = make([]bool, len(outline))
	ancestor = make([]bool, len(outline))
	for i, n := range outline {
		if !allowed[n.SectionID] {
			continue
		}
		for j := i + 1; j < subtreeEnd(outline, i); j++ {
			inside[j] = true
		}
		lvl := n.Level
		for p := i - 1; p >= 0; p-- {
			if outline[p].Level < lvl {
				ancestor[p] = true
				lvl = outline[p].Level
			}
		}
	}
	return inside, ancestor
}

type boundaryNode struct {
	SectionID string `json:"section_id"`
	Level     int    `json:"level"`
	Heading   string `json:"heading"`
}

// boundarySequence is every node not strictly inside an allowed subtree, in
// order. It must be identical before and after the write.
func boundarySequence(outline []OutlineNode, allowed map[string]bool) []boundaryNode {
	inside, _ := outlineScopes(outline, allowed)
	var out []boundaryNode
	for i, n := range outline {
		if !inside[i] {
			out = append(out, boundaryNode{SectionID: n.SectionID, Level: n.Level, Heading: normHeading(n.Heading)})
		}
	}
	return out
}

// protectedSections are boundary nodes that are neither allowed nor
// ancestors of allowed sections; their content must not change.
func protectedSections(outline []OutlineNode, allowed map[string]bool) []string {
	inside, ancestor := outlineScopes(outline, allowed)
	var out []string
	for i, n := range outline {
		if !inside[i] && !ancestor[i] && !allowed[n.SectionID] {
			out = append(out, n.SectionID)
		}
	}
	return out
}

func sameOutline(a, b []OutlineNode) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].SectionID != b[i].SectionID || a[i].Level != b[i].Level || normHeading(a[i].Heading) != normHeading(b[i].Heading) {
			return false
		}
	}
	return true
}

// duplicateHeadingIncreased reports whether a top-level heading, or the
// heading of an allowed section at its level, appears more often than in
// the baseline and more than once.
func duplicateHeadingIncreased(before, after []OutlineNode, pinned map[string]pinnedSection) bool {
	type key struct {
		level   int
		heading string
	}
	top := 0
	for i, n := range before {
		if i == 0 || n.Level < top {
			top = n.Level
		}
	}
	watched := func(k key) bool {
		if k.level == top {
			return true
		}
		for _, p := range pinned {
			if p.Index >= 0 && p.Level == k.level && normHeading(p.Heading) == k.heading {
				return true
			}
		}
		return false
	}
	count := func(nodes []OutlineNode) map[key]int {
		m := map[key]int{}
		for _, n := range nodes {
			m[key{n.Level, normHeading(n.Heading)}]++
		}
		return m
	}
	cb, ca := count(before), count(after)
	for k, n := range ca {
		if watched(k) && n > 1 && n > cb[k] {
			return true
		}
	}
	return false
}

// captureBaseline re-reads the document right before the write and fails
// with errBaseChanged when revision, outline or a pinned section moved since
// the model was prompted. It also snapshots every protected section.
func (k *Kernel) captureBaseline(ctx context.Context, docID, revision string, outline []OutlineNode, pinned map[string]pinnedSection, allowed map[string]bool) (docBaseline, error) {
	base := docBaseline{revision: revision, outline: outline, pinned: pinned, protected: map[string]string{}}
	if revision != "" {
		meta, err := k.provider.Meta(ctx, docID)
		if err != nil {
			return base, err
		}
		if meta.Revision != "" && meta.Revision != revision {
			return base, errBaseChanged
		}
	}
	if len(outline) > 0 {
		cur, err := k.provider.Outline(ctx, docID)
		if err != nil {
			return base, err
		}
		if !sameOutline(cur, outline) {
			return base, errBaseChanged
		}
	}
	for sec, p := range pinned {
		text, err := k.provider.ReadSection(ctx, docID, sec)
		if err != nil {
			return base, err
		}
		if llm.SHA256Hex([]byte(text)) != p.SHA256 {
			return base, errBaseChanged
		}
	}
	for _, sec := range protectedSections(outline, allowed) {
		text, err := k.provider.ReadSection(ctx, docID, sec)
		if err != nil {
			return base, err
		}
		base.protected[sec] = llm.SHA256Hex([]byte(text))
	}
	return base, nil
}

// readbackResult is what the provider reports as committed after the write.
type readbackResult struct {
	committed map[string]string // allowed section -> committed bytes
	outline   []OutlineNode
	codes     []string
}

// readBack reads the committed state by the pinned section ids and checks
// that every patched section really changed, no duplicate heading was
// introduced, boundaries outside allowed subtrees are intact, protected
// sections are byte-identical, and the contract still holds on the
// committed bytes. Provider failures are returned as errors.
func (k *Kernel) readBack(ctx context.Context, docID string, base docBaseline, patched map[string]bool, units []string, contract *packet.Compiled) (readbackResult, error) {
	res := readbackResult{committed: map[string]string{}}
	allowed := map[string]bool{}
	for _, u := range units {
		allowed[u] = true
	}
	add := func(code string) {
		for _, c := range res.codes {
			if c == code {
				return
			}
		}
		res.codes = append(res.codes, code)
	}

	if len(base.outline) > 0 {
		after, err := k.provider.Outline(ctx, docID)
		if err != nil {
			return res, err
		}
		res.outline = after
		present := map[string]OutlineNode{}
		for _, n := range after {
			present[n.SectionID] = n
		}
		for _, sec := range units {
			n, ok := present[sec]
			p := base.pinned[sec]
			if !ok || (p.Index >= 0 && (n.Level != p.Level || normHeading(n.Heading) != normHeading(p.Heading))) {
				add(CodeReadbackTargetMissing)
			}
		}
		if duplicateHeadingIncreased(base.outline, after, base.pinned) {
			add(CodeReadbackDuplicateHeading)
		}
		bb, ba := boundarySequence(base.outline, allowed), boundarySequence(after, allowed)
		if len(bb) != len(ba) {
			add(CodeReadbackBoundaryChanged)
		} else {
			for i := range bb {
				if bb[i] != ba[i] {
					add(CodeReadbackBoundaryChanged)
					break
				}
			}
		}
	}

	for _, sec := range units {
		text, err := k.provider.ReadSection(ctx, docID, sec)
		if err != nil {
			return res, err
		}
		res.committed[sec] = text
		if patched[sec] && llm.SHA256Hex([]byte(text)) == base.pinned[sec].SHA256 {
			add(CodeReadbackTargetUnchanged)
		}
	}

	protected := make([]string, 0, len(base.protected))
	for sec := range base.protected {
		protected = append(protected, sec)
	}
	sort.Strings(protected)
	for _, sec := range protected {
		text, err := k.provider.ReadSection(ctx, docID, sec)
		if err != nil {
			add(CodeReadbackProtectedChanged)
			continue
		}
		if llm.SHA256Hex([]byte(text)) != base.protected[sec] {
			add(CodeReadbackProtectedChanged)
		}
	}

	before := map[string]string{}
	var changes []packet.Change
	for _, sec := range units {
		before[sec] = base.pinned[sec].Content
		if patched[sec] {
			changes = append(changes, packet.Change{Path: sec, Before: before[sec], After: res.committed[sec], BeforeExists: true, AfterExists: true})
		}
	}
	vs := contract.CheckMustNot(changes)
	vs = append(vs, contract.CheckMustChange(changes)...)
	vs = append(vs, contract.CheckInvariants(sectionView{units: units, before: before, after: res.committed})...)
	for _, c := range violationCodes(vs) {
		add(c)
	}
	return res, nil
}

func outlineSHA256(outline []OutlineNode) string {
	if len(outline) == 0 {
		return ""
	}
	raw, err := json.Marshal(outline)
	if err != nil {
		return ""
	}
	return llm.SHA256Hex(raw)
}

// writeDocReadbackWitness persists the before/after section snapshots and the
// read-back verdict in-domain. It is a no-op when the witness is disabled.
func writeDocReadbackWitness(taskID, docID string, traceTags []string, base docBaseline, rb readbackResult, patched map[string]bool, units []string, artSHA string) error {
	if !llm.WitnessEnabled() {
		return nil
	}
	type secRec struct {
		SectionID    string `json:"section_id"`
		Heading      string `json:"heading"`
		Level        int    `json:"level"`
		Index        int    `json:"index"`
		Patched      bool   `json:"patched"`
		BeforeSHA256 string `json:"before_sha256"`
		AfterSHA256  string `json:"after_sha256"`
	}
	w := &llm.InputWitness{}
	secs := make([]secRec, 0, len(units))
	for _, sec := range units {
		p := base.pinned[sec]
		r := secRec{SectionID: sec, Heading: p.Heading, Level: p.Level, Index: p.Index, Patched: patched[sec], BeforeSHA256: w.AddBlob([]byte(p.Content))}
		if text, ok := rb.committed[sec]; ok {
			r.AfterSHA256 = w.AddBlob([]byte(text))
		}
		secs = append(secs, r)
	}
	codes := rb.codes
	if codes == nil {
		codes = []string{}
	}
	_, err := llm.WriteWitnessRecord("doc_readback", taskID, map[string]any{
		"schema":                "AssetKernelDocReadback.v1",
		"task_id":               taskID,
		"doc_id":                docID,
		"trace_tags":            traceTags,
		"revision_before":       base.revision,
		"outline_before_sha256": outlineSHA256(base.outline),
		"outline_after_sha256":  outlineSHA256(rb.outline),
		"protected_sections":    len(base.protected),
		"sections":              secs,
		"violations":            codes,
		"artifact_sha256":       artSHA,
	}, w.Blobs)
	if err != nil {
		return fmt.Errorf("AUDIT_WITNESS_WRITE_FAILED: %w", err)
	}
	return nil
}
