package dockernel

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// MaxSlotSections bounds the section reads behind one skeleton request.
const MaxSlotSections = 64

// SectionSlots are abstract dimensions of one section body: counts only.
type SectionSlots struct {
	Paragraphs        int `json:"paragraphs"`
	TableRows         int `json:"table_rows"`
	Tables            int `json:"tables"`
	Cards             int `json:"cards"`
	Bytes             int `json:"bytes"`
	Numerals          int `json:"numerals"`
	Links             int `json:"links"`
	Chars             int `json:"chars"`
	MaxTableRows      int `json:"max_table_rows,omitempty"`
	MaxTableCols      int `json:"max_table_cols,omitempty"`
	DeepHeadings      int `json:"deep_headings,omitempty"`
	WhiteboardRefs    int `json:"whiteboard_refs,omitempty"`
	ExternalMediaRefs int `json:"external_media_refs,omitempty"`
	FluffHits         int `json:"fluff_hits,omitempty"`
}

// DocSummary aggregates abstract document-level structural metrics across
// non-protected sections: counts, revision and booleans only; no body text.
type DocSummary struct {
	Revision              string `json:"revision,omitempty"`
	TotalSections         int    `json:"total_sections"`
	ProtectedSections     int    `json:"protected_sections"`
	EditableSections      int    `json:"editable_sections"`
	UniqueTitles          bool   `json:"unique_titles"`
	TotalCards            int    `json:"total_cards"`
	TotalTables           int    `json:"total_tables"`
	MaxTableRows          int    `json:"max_table_rows"`
	MaxTableCols          int    `json:"max_table_cols"`
	DeepHeadings          int    `json:"deep_headings"`
	WhiteboardRefs        int    `json:"whiteboard_refs"`
	ExternalMediaRefs     int    `json:"external_media_refs"`
	FluffHits             int    `json:"fluff_hits"`
	FirstScreenConclusion bool   `json:"first_screen_conclusion"`
	CraftChecksPassed     bool   `json:"craft_checks_passed"`
}

// SkeletonNode is the L1 view of a section: structure, a protection marker
// and optional slots. Headings keep their words; links,
// absolute paths and numerals are masked.
type SkeletonNode struct {
	SectionID string        `json:"section_id"`
	Level     int           `json:"level"`
	Heading   string        `json:"heading"`
	Protected bool          `json:"protected,omitempty"`
	ReadOnly  bool          `json:"read_only,omitempty"`
	Slots     *SectionSlots `json:"slots,omitempty"`
}

// PublicMeta is the L1 view of document metadata: no URL, folder or token.
type PublicMeta struct {
	Title                string `json:"title"`
	DocType              string `json:"doc_type"`
	Revision             string `json:"revision,omitempty"`
	ConditionalWrite     bool   `json:"conditional_write"`
	RevisionCheckedWrite bool   `json:"revision_checked_write,omitempty"`
}

var (
	cardBlockMarkup   = regexp.MustCompile(`(?is)<svg\b.*?</svg>|<html\b.*?</html>|<div\b[^>]*style=.*?</div>`)
	inlineCardMarkup  = regexp.MustCompile(`(?i)<img(?:\s|/?>)|!\[[^\]]*\]\([^)]+\)`)
	tableMarkup       = regexp.MustCompile(`(?i)<table(?:\s|>)`)
	rowMarkup         = regexp.MustCompile(`(?i)<tr(?:\s|>)`)
	mdTableSepCell    = regexp.MustCompile(`^:?-+:?$`)
	deepHeadingLine   = regexp.MustCompile(`^#{4,}\s+`)
	whiteboardMarkup  = regexp.MustCompile(`(?i)<whiteboard\b|[a-z]+-whiteboard\b|原生画板(?:链接|嵌入)`)
	externalMediaAttr = regexp.MustCompile(`(?i)(?:src|href)\s*=\s*['"]https?:`)
	fluffPhrase       = regexp.MustCompile(`全面赋能|深度打通|极致体验|综上所述|本文将介绍`)
	conclusionSignal  = regexp.MustCompile(`结论|核心判断|一屏|首屏|总结|判定|目标|结论与`)
	decisionSignal    = regexp.MustCompile(`下一步|待决策|待拍板|建议|行动|风险`)
	numeral           = regexp.MustCompile(`[0-9]+(?:[.,:/-][0-9]+)*%?`)
	link              = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://`)
	linkText          = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://\S*|\b[a-z0-9._-]+@[a-z0-9.-]+:\S*`)
	pathText          = regexp.MustCompile(`(?:^|[^A-Za-z0-9_.~-])(?:~?/|[A-Za-z]:\\)[A-Za-z0-9_.@+-]+(?:[/\\][A-Za-z0-9_.@+-]*)+`)
)

// publicText masks links, configured document and Git hosts, absolute paths
// and every numeral of a title or heading before it crosses to L1.
func (k *Kernel) publicText(text string) string {
	text = linkText.ReplaceAllString(text, "[link]")
	for _, h := range append(slices.Clone(k.cfg.Domains.DocumentHosts), k.cfg.Domains.ControlledHosts...) {
		if h != "" {
			text = regexp.MustCompile(`(?i)\S*`+regexp.QuoteMeta(h)+`\S*`).ReplaceAllString(text, "[link]")
		}
	}
	text = pathText.ReplaceAllString(text, " [path]")
	return numeral.ReplaceAllString(text, "#")
}

// Skeleton returns section structure without bodies. With slots it reads up
// to MaxSlotSections sections in-domain and returns only their counts.
func (k *Kernel) Skeleton(ctx context.Context, docID string, slots bool) ([]SkeletonNode, bool, error) {
	nodes, _, truncated, err := k.SkeletonSummary(ctx, docID, slots)
	return nodes, truncated, err
}

// SkeletonSummary returns section structure plus an optional document-level
// structural summary (when slots is true). No document body text crosses.
func (k *Kernel) SkeletonSummary(ctx context.Context, docID string, slots bool) ([]SkeletonNode, *DocSummary, bool, error) {
	nodes, err := k.Outline(ctx, docID)
	if err != nil {
		return nil, nil, false, err
	}
	var rev string
	if slots {
		if meta, metaErr := k.Meta(ctx, docID); metaErr == nil {
			rev = meta.Revision
		}
	}
	out := make([]SkeletonNode, 0, len(nodes))
	truncated := false
	seenTitles := map[string]bool{}
	uniqueTitles := true
	var nonProtectedBodies []string
	var summary *DocSummary
	if slots {
		summary = &DocSummary{
			Revision:      rev,
			TotalSections: len(nodes),
		}
	}
	for index, node := range nodes {
		if seenTitles[node.Heading] {
			uniqueTitles = false
		}
		seenTitles[node.Heading] = true
		readOnly := node.Protected || validateTargets(nodes, map[string]bool{node.SectionID: true}) != nil
		view := SkeletonNode{
			SectionID: node.SectionID,
			Level:     node.Level,
			Heading:   k.publicText(node.Heading),
			Protected: node.Protected,
			ReadOnly:  readOnly,
		}
		if summary != nil {
			if node.Protected {
				summary.ProtectedSections++
			}
			if !readOnly {
				summary.EditableSections++
			}
		}
		if slots && index < MaxSlotSections {
			body, readErr := k.provider.ReadSection(ctx, docID, node.SectionID)
			if readErr != nil {
				return nil, nil, false, errors.New("DOC_SECTION_READ_FAILED")
			}
			secSlots := sectionSlots(body)
			view.Slots = secSlots
			if !node.Protected {
				nonProtectedBodies = append(nonProtectedBodies, body)
				summary.TotalCards += secSlots.Cards
				summary.TotalTables += secSlots.Tables
				if secSlots.MaxTableRows > summary.MaxTableRows {
					summary.MaxTableRows = secSlots.MaxTableRows
				}
				if secSlots.MaxTableCols > summary.MaxTableCols {
					summary.MaxTableCols = secSlots.MaxTableCols
				}
				summary.DeepHeadings += secSlots.DeepHeadings
				summary.WhiteboardRefs += secSlots.WhiteboardRefs
				summary.ExternalMediaRefs += secSlots.ExternalMediaRefs
				summary.FluffHits += secSlots.FluffHits
			}
		}
		truncated = truncated || slots && index >= MaxSlotSections
		out = append(out, view)
	}
	if summary != nil {
		summary.UniqueTitles = uniqueTitles
		summary.FirstScreenConclusion = hasFirstScreenConclusion(strings.Join(nonProtectedBodies, "\n"))
		summary.CraftChecksPassed = summary.FirstScreenConclusion &&
			summary.DeepHeadings == 0 &&
			summary.MaxTableRows <= 12 &&
			summary.MaxTableCols <= 6 &&
			summary.WhiteboardRefs == 0 &&
			summary.ExternalMediaRefs == 0
	}
	return out, summary, truncated, nil
}

// PublicMeta returns the document metadata L1 may receive.
func (k *Kernel) PublicMeta(ctx context.Context, docID string) (PublicMeta, error) {
	meta, err := k.Meta(ctx, docID)
	if err != nil {
		return PublicMeta{}, err
	}
	return PublicMeta{
		Title: k.publicText(meta.Title), DocType: meta.DocType, Revision: meta.Revision,
		ConditionalWrite: meta.ConditionalWrite, RevisionCheckedWrite: meta.RevisionCheckedWrite,
	}, nil
}

func hasFirstScreenConclusion(body string) bool {
	var nonEmpty []string
	for _, line := range strings.Split(body, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			nonEmpty = append(nonEmpty, trimmed)
			if len(nonEmpty) >= 30 {
				break
			}
		}
	}
	firstScreen := strings.Join(nonEmpty, "\n")
	return conclusionSignal.MatchString(firstScreen) && decisionSignal.MatchString(firstScreen)
}

func isMarkdownTableSeparator(cells []string) bool {
	hasCell := false
	for _, cell := range cells {
		c := strings.TrimSpace(cell)
		if c == "" {
			continue
		}
		hasCell = true
		if !mdTableSepCell.MatchString(c) {
			return false
		}
	}
	return hasCell
}

func sectionSlots(body string) *SectionSlots {
	slots := &SectionSlots{
		Bytes:             len(body),
		Chars:             utf8.RuneCountInString(body),
		Numerals:          len(numeral.FindAllStringIndex(body, -1)),
		Links:             len(link.FindAllStringIndex(body, -1)),
		WhiteboardRefs:    len(whiteboardMarkup.FindAllStringIndex(body, -1)),
		ExternalMediaRefs: len(externalMediaAttr.FindAllStringIndex(body, -1)),
		FluffHits:         len(fluffPhrase.FindAllStringIndex(body, -1)),
	}
	var unfenced []string
	inTable := false
	curDataRows := 0
	fence := ""
	for _, rawLine := range strings.Split(body, "\n") {
		line := strings.TrimSpace(rawLine)
		if fence != "" {
			if line == fence {
				fence = ""
			}
			continue
		}
		if strings.HasPrefix(line, "```") || strings.HasPrefix(line, "~~~") {
			fence = line[:3]
			inTable = false
			curDataRows = 0
			switch strings.ToLower(strings.TrimSpace(line[3:])) {
			case "mermaid", "svg", "html":
				slots.Cards++
			}
			continue
		}
		unfenced = append(unfenced, rawLine)
		if deepHeadingLine.MatchString(line) {
			slots.DeepHeadings++
		}
		slots.Tables += len(tableMarkup.FindAllStringIndex(line, -1))
		slots.TableRows += len(rowMarkup.FindAllStringIndex(line, -1))
		row := strings.HasPrefix(line, "|") && strings.Contains(line[1:], "|")
		if row {
			cells := strings.Split(strings.Trim(line, "|"), "|")
			if !isMarkdownTableSeparator(cells) {
				if !inTable {
					slots.Tables++
					inTable = true
					curDataRows = 0
				} else {
					curDataRows++
				}
				if len(cells) > slots.MaxTableCols {
					slots.MaxTableCols = len(cells)
				}
				if curDataRows > slots.MaxTableRows {
					slots.MaxTableRows = curDataRows
				}
			} else if !inTable {
				slots.Tables++
				inTable = true
				curDataRows = 0
			}
		} else {
			inTable = false
			curDataRows = 0
		}
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case row:
			slots.TableRows++
		default:
			slots.Paragraphs++
		}
	}
	outside := strings.Join(unfenced, "\n")
	blockMatches := cardBlockMarkup.FindAllStringIndex(outside, -1)
	slots.Cards += len(blockMatches)
	remainder := cardBlockMarkup.ReplaceAllString(outside, "")
	slots.Cards += len(inlineCardMarkup.FindAllStringIndex(remainder, -1))
	return slots
}

// summarizeDocumentBodies computes a DocSummary directly from in-memory
// section bodies without re-reading the provider.
func summarizeDocumentBodies(outline []OutlineNode, revision string, bodies map[string]string) DocSummary {
	seenTitles := map[string]bool{}
	uniqueTitles := true
	var nonProtectedBodies []string
	summary := DocSummary{
		Revision:      revision,
		TotalSections: len(outline),
	}
	for _, node := range outline {
		if seenTitles[node.Heading] {
			uniqueTitles = false
		}
		seenTitles[node.Heading] = true
		readOnly := node.Protected || validateTargets(outline, map[string]bool{node.SectionID: true}) != nil
		if node.Protected {
			summary.ProtectedSections++
		}
		if !readOnly {
			summary.EditableSections++
		}
		if !node.Protected {
			body := bodies[node.SectionID]
			nonProtectedBodies = append(nonProtectedBodies, body)
			secSlots := sectionSlots(body)
			summary.TotalCards += secSlots.Cards
			summary.TotalTables += secSlots.Tables
			if secSlots.MaxTableRows > summary.MaxTableRows {
				summary.MaxTableRows = secSlots.MaxTableRows
			}
			if secSlots.MaxTableCols > summary.MaxTableCols {
				summary.MaxTableCols = secSlots.MaxTableCols
			}
			summary.DeepHeadings += secSlots.DeepHeadings
			summary.WhiteboardRefs += secSlots.WhiteboardRefs
			summary.ExternalMediaRefs += secSlots.ExternalMediaRefs
			summary.FluffHits += secSlots.FluffHits
		}
	}
	summary.UniqueTitles = uniqueTitles
	summary.FirstScreenConclusion = hasFirstScreenConclusion(strings.Join(nonProtectedBodies, "\n"))
	summary.CraftChecksPassed = summary.FirstScreenConclusion &&
		summary.DeepHeadings == 0 &&
		summary.MaxTableRows <= 12 &&
		summary.MaxTableCols <= 6 &&
		summary.WhiteboardRefs == 0 &&
		summary.ExternalMediaRefs == 0
	return summary
}
