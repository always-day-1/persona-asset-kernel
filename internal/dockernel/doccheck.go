package dockernel

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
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
