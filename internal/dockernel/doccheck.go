package dockernel

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// DocWorkspaceMeta describes an exported in-sandbox document workspace written
// as _doc_meta.json for isolated L2 doc workers and deterministic doc-check.
type DocWorkspaceMeta struct {
	Title        string                    `json:"title"`
	Revision     string                    `json:"revision"`
	MinimumCards int                       `json:"minimum_cards"`
	Sections     []DocWorkspaceMetaSection `json:"sections"`
}

// DocWorkspaceMetaSection records safe metadata for one section in _doc_meta.json.
type DocWorkspaceMetaSection struct {
	SectionID     string `json:"section_id"`
	Heading       string `json:"heading"`
	Level         int    `json:"level"`
	Protected     bool   `json:"protected"`
	CanPatch      *bool  `json:"can_patch,omitempty"`
	InitialSHA256 string `json:"initial_sha256"`
}

// DocCheckResult is the deterministic doc lint report printed by
// `persona-asset-kernel doc-check`. Style/craft findings are advisory
// (Warnings) unless EnforceCraft is set; Passed always reflects the hard
// integrity conditions (protected sections untouched).
type DocCheckResult struct {
	Passed            bool             `json:"passed"`
	EnforceCraft      bool             `json:"enforce_craft"`
	CraftPassed       bool             `json:"craft_passed"`
	CardCount         int              `json:"card_count"`
	MinimumCards      int              `json:"minimum_cards"`
	HasExternalLinks  bool             `json:"has_external_links"`
	UnchangedSections []string         `json:"unchanged_sections"`
	Warnings          []DocLintWarning `json:"warnings"`
	HardFailures      []string         `json:"hard_failures"`
	Checks            map[string]any   `json:"checks"`
}

// Lint warning codes. They are stable machine tokens for optional leaf linters.
const (
	LintFirstScreen       = "LINT_FIRST_SCREEN_CONCLUSION"
	LintDeepHeading       = "LINT_HEADING_DEPTH"
	LintTableRows         = "LINT_TABLE_TOO_MANY_ROWS"
	LintTableCols         = "LINT_TABLE_TOO_WIDE"
	LintFluff             = "LINT_FLUFF_PHRASE"
	LintWhiteboard        = "LINT_NATIVE_WHITEBOARD"
	LintExternalLink      = "LINT_EXTERNAL_LINK"
	LintLowCards          = "LINT_LOW_CARD_COUNT"
	LintUnchangedSection  = "LINT_UNCHANGED_SECTION"
	LintProtectedModified = "DOC_READBACK_PROTECTED_CHANGED"
)

// craftWarningsForChanges scopes doc-craft lint to the sections a commit
// actually changed. Pre-existing issues in untouched sections never produce
// warnings for a local edit. minCards<=0 disables the card-count advisory.
func craftWarningsForChanges(changedIDs []string, bodies map[string]string, minCards int) []DocLintWarning {
	warnings := []DocLintWarning{}
	totalCards := 0
	for _, sid := range changedIDs {
		body, ok := bodies[sid]
		if !ok {
			continue
		}
		sl := sectionSlots(body)
		totalCards += sl.Cards
		if sl.DeepHeadings > 0 {
			warnings = append(warnings, DocLintWarning{Code: LintDeepHeading, SectionID: sid, Message: "heading depth exceeds h3"})
		}
		if sl.MaxTableRows > 12 {
			warnings = append(warnings, DocLintWarning{Code: LintTableRows, SectionID: sid, Message: "table has more than 12 data rows"})
		}
		if sl.MaxTableCols > 6 {
			warnings = append(warnings, DocLintWarning{Code: LintTableCols, SectionID: sid, Message: "table has more than 6 columns"})
		}
		if sl.FluffHits > 0 {
			warnings = append(warnings, DocLintWarning{Code: LintFluff, SectionID: sid, Message: "boilerplate fluff phrase detected"})
		}
		if sl.WhiteboardRefs > 0 {
			warnings = append(warnings, DocLintWarning{Code: LintWhiteboard, SectionID: sid, Message: "native whiteboard reference detected"})
		}
		if sl.ExternalMediaRefs > 0 {
			warnings = append(warnings, DocLintWarning{Code: LintExternalLink, SectionID: sid, Message: "external http(s) media reference detected"})
		}
		if !hasFirstScreenConclusion(body) {
			warnings = append(warnings, DocLintWarning{Code: LintFirstScreen, SectionID: sid, Message: "no first-screen conclusion/decision signals in the section"})
		}
	}
	if minCards > 0 && totalCards < minCards {
		warnings = append(warnings, DocLintWarning{Code: LintLowCards, Message: "fewer self-contained visual cards than requested"})
	}
	return warnings
}

// CheckWorkspaceDir evaluates deterministic doc lint on an isolated doc
// workspace containing _doc_meta.json and sections/<id>.md. Craft checks are
// advisory by default; with enforceCraft they additionally flip Passed.
// Protected section files are always hash-verified (hard integrity).
func CheckWorkspaceDir(dir string, minCardsOverride int, enforceCraft bool) (DocCheckResult, error) {
	if strings.TrimSpace(dir) == "" {
		return DocCheckResult{}, errors.New("workspace dir is required")
	}
	metaBytes, err := os.ReadFile(filepath.Join(dir, "_doc_meta.json"))
	if err != nil {
		return DocCheckResult{}, err
	}
	var meta DocWorkspaceMeta
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		return DocCheckResult{}, err
	}
	minCards := meta.MinimumCards
	if minCardsOverride > 0 {
		minCards = minCardsOverride
	}

	var (
		bodies            []string
		unchanged         = []string{}
		totalCards        int
		maxTableRows      int
		maxTableCols      int
		deepHeadings      int
		whiteboardRefs    int
		externalMediaRefs int
		fluffHits         int
	)
	hardFailures := []string{}
	warnings := []DocLintWarning{}

	for _, sec := range meta.Sections {
		sp := filepath.Join(dir, "sections", sec.SectionID+".md")
		info, statErr := os.Lstat(sp)
		var txt string
		if statErr == nil && info.Mode().IsRegular() {
			if raw, readErr := os.ReadFile(sp); readErr == nil {
				txt = string(raw)
			}
		}
		trimmed := strings.TrimSpace(txt)
		if sec.Protected {
			// Hard integrity: a protected workspace file must match the
			// exported hash. It is mounted read-only in the agent sandbox.
			if sec.InitialSHA256 != "" && sha256Hex(txt) != sec.InitialSHA256 {
				hardFailures = append(hardFailures, LintProtectedModified+":"+sec.SectionID)
			}
			continue
		}
		if canPatchExplicitFalse(sec.CanPatch) {
			// Explicitly non-patchable rich sections are mounted read-only and
			// excluded from editable-section craft/unchanged lint.
			continue
		}
		if trimmed == "" || trimmed == "待撰写" || (sec.InitialSHA256 != "" && sha256Hex(txt) == sec.InitialSHA256) {
			unchanged = append(unchanged, sec.SectionID)
			warnings = append(warnings, DocLintWarning{Code: LintUnchangedSection, SectionID: sec.SectionID, Message: "section was not changed"})
		}
		bodies = append(bodies, txt)
		sl := sectionSlots(txt)
		totalCards += sl.Cards
		if sl.MaxTableRows > maxTableRows {
			maxTableRows = sl.MaxTableRows
		}
		if sl.MaxTableCols > maxTableCols {
			maxTableCols = sl.MaxTableCols
		}
		deepHeadings += sl.DeepHeadings
		whiteboardRefs += sl.WhiteboardRefs
		externalMediaRefs += sl.ExternalMediaRefs
		fluffHits += sl.FluffHits

		sectionWarnings := craftWarningsForChanges([]string{sec.SectionID}, map[string]string{sec.SectionID: txt}, 0)
		warnings = append(warnings, sectionWarnings...)
	}

	firstScreen := hasFirstScreenConclusion(strings.Join(bodies, "\n"))
	tablesOK := maxTableRows <= 12 && maxTableCols <= 6
	headingOK := deepHeadings == 0
	fluffOK := fluffHits == 0
	whiteboardOK := whiteboardRefs == 0
	hasExtLinks := externalMediaRefs > 0

	craftPassed := firstScreen && headingOK && tablesOK && fluffOK && whiteboardOK && !hasExtLinks
	cardsOK := totalCards >= minCards
	craftHardOK := craftPassed && cardsOK && !hasExtLinks

	// Default: style is advisory; only protected integrity blocks. Under
	// explicit enforcement the legacy craft/card verdict also blocks. The
	// "all editable sections must be rewritten" rule is intentionally gone:
	// unchanged sections are warnings, never hard failures.
	passed := len(hardFailures) == 0 && (!enforceCraft || craftHardOK)

	return DocCheckResult{
		Passed:            passed,
		EnforceCraft:      enforceCraft,
		CraftPassed:       craftPassed,
		CardCount:         totalCards,
		MinimumCards:      minCards,
		HasExternalLinks:  hasExtLinks,
		UnchangedSections: unchanged,
		Warnings:          warnings,
		HardFailures:      hardFailures,
		Checks: map[string]any{
			"first_screen_conclusion": firstScreen,
			"heading_depth_le_3":      headingOK,
			"deep_heading_count":      deepHeadings,
			"tables_within_12x6":      tablesOK,
			"max_table_rows":          maxTableRows,
			"max_table_cols":          maxTableCols,
			"zero_fluff_phrases":      fluffOK,
			"fluff_hits":              fluffHits,
			"no_native_whiteboard":    whiteboardOK,
			"external_media_refs":     externalMediaRefs,
			"cards_meet_minimum":      cardsOK,
		},
	}, nil
}

// Fixed caliber labels of DocCraftMetrics. They name what the counts cover so
// a zero is never read as "the document has no table/card".
const (
	// DocCraftScopeChangedSections: every count covers only the sections this
	// run changed, never the whole document.
	DocCraftScopeChangedSections = "changed_sections"
	// DocCraftTableSyntax: table rows/cols come from Markdown pipe tables and
	// visible HTML table/tr/td/th markup. A 0 means no such table syntax in
	// the changed sections; plain-text field layouts are not tables.
	DocCraftTableSyntax = "markdown_pipe_and_html_table"
	// DocCraftCardScopeOutermostAtomic: svg, html and figure counts are
	// outermost elements; visuals nested inside an atomic html/svg container
	// are part of that container and are not counted again.
	DocCraftCardScopeOutermostAtomic = "outermost_atomic"
)

// DocCraftMetrics is the bounded structural receipt of the sections a run
// changed: plain integers, booleans and the fixed caliber labels above only,
// never section text, headings or paths. It surfaces what doc-craft lint
// already measures so a summary can cite counts instead of self-assessment.
type DocCraftMetrics struct {
	Scope                   string `json:"scope"`
	TableMetricSyntax       string `json:"table_metric_syntax"`
	CardCountScope          string `json:"card_count_scope"`
	ChangedSections         int    `json:"changed_sections"`
	MaxHeadingDepth         int    `json:"max_heading_depth"`
	PlaceholderHeadingCount int    `json:"placeholder_heading_count"`
	MaxTableRows            int    `json:"max_table_rows"`
	MaxTableCols            int    `json:"max_table_cols"`
	LeadSummaryOK           bool   `json:"lead_summary_ok"`
	CompleteCards           int    `json:"complete_cards"`
	SVGElements             int    `json:"svg_elements"`
	HTMLContainers          int    `json:"html_containers"`
	FigureElements          int    `json:"figure_elements"`
	// VisualFigureCards and StandaloneSVGCards split CompleteCards the way the
	// structural review does: figure card wrappers versus bare closed svg.
	VisualFigureCards  int `json:"visual_figure_cards"`
	StandaloneSVGCards int `json:"standalone_svg_cards"`
	ExternalLinks      int `json:"external_links"`
	NativeBoards       int `json:"native_boards"`
}

var (
	// markdownHeadingLine captures the marker of an ATX heading, including an
	// empty one ("##" alone).
	markdownHeadingLine = regexp.MustCompile(`^(#{1,6})(?:\s|$)`)
	htmlHeadingTag      = regexp.MustCompile(`(?i)<h([1-6])\b`)
)

// DocCraftMetricsFor measures the changed sections, in order, from their
// bodies. A changed id without a body is counted as changed and measured as
// empty.
func DocCraftMetricsFor(changedIDs []string, bodies map[string]string) DocCraftMetrics {
	m := DocCraftMetrics{
		Scope:             DocCraftScopeChangedSections,
		TableMetricSyntax: DocCraftTableSyntax,
		CardCountScope:    DocCraftCardScopeOutermostAtomic,
		ChangedSections:   len(changedIDs),
	}
	var joined []string
	var cards VisualCardClassification
	for _, sid := range changedIDs {
		body := bodies[sid]
		joined = append(joined, body)
		sl := sectionSlots(body)
		m.MaxTableRows = max(m.MaxTableRows, sl.MaxTableRows)
		m.MaxTableCols = max(m.MaxTableCols, sl.MaxTableCols)
		htmlRows, htmlCols := htmlTableShape(body)
		m.MaxTableRows = max(m.MaxTableRows, htmlRows)
		m.MaxTableCols = max(m.MaxTableCols, htmlCols)
		m.ExternalLinks += sl.ExternalMediaRefs
		m.NativeBoards += sl.WhiteboardRefs
		cards = cards.Add(ClassifyVisualCards(body))
		depth, placeholders := headingShape(body)
		m.MaxHeadingDepth = max(m.MaxHeadingDepth, depth)
		m.PlaceholderHeadingCount += placeholders
	}
	m.LeadSummaryOK = len(joined) > 0 && hasFirstScreenConclusion(strings.Join(joined, "\n"))
	m.CompleteCards = cards.CompleteCards
	m.SVGElements = cards.SVGElements
	m.HTMLContainers = cards.HTMLContainers
	m.FigureElements = cards.FigureElements
	m.VisualFigureCards = cards.VisualFigureCards
	m.StandaloneSVGCards = cards.StandaloneSVGCards
	return m
}

// headingShape returns the deepest heading level outside fenced blocks
// (Markdown or HTML h1-h6) and the number of placeholder headings: a heading
// marker with no text, or text made only of further '#' marks.
func headingShape(body string) (maxDepth, placeholders int) {
	for _, line := range strings.Split(stripFencedBlocks(body), "\n") {
		trimmed := strings.TrimSpace(line)
		if m := markdownHeadingLine.FindStringSubmatch(trimmed); m != nil {
			maxDepth = max(maxDepth, len(m[1]))
			if strings.Trim(trimmed, "# \t") == "" {
				placeholders++
			}
		}
		for _, h := range htmlHeadingTag.FindAllStringSubmatch(trimmed, -1) {
			maxDepth = max(maxDepth, int(h[1][0]-'0'))
		}
	}
	return maxDepth, placeholders
}
