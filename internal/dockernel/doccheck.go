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

// DocCheckResult is the deterministic doc-craft and visual card gate report
// printed by `persona-asset-kernel doc-check`.
type DocCheckResult struct {
	Passed            bool           `json:"passed"`
	CraftPassed       bool           `json:"craft_passed"`
	CardCount         int            `json:"card_count"`
	MinimumCards      int            `json:"minimum_cards"`
	HasExternalLinks  bool           `json:"has_external_links"`
	UnchangedSections []string       `json:"unchanged_sections"`
	Checks            map[string]any `json:"checks"`
}

// CheckWorkspaceDir evaluates deterministic doc-craft and visual-card gates on
// an isolated doc workspace containing _doc_meta.json and sections/<id>.md.
func CheckWorkspaceDir(dir string, minCardsOverride int) (DocCheckResult, error) {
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

	for _, sec := range meta.Sections {
		if sec.Protected {
			continue
		}
		sp := filepath.Join(dir, "sections", sec.SectionID+".md")
		info, statErr := os.Lstat(sp)
		var txt string
		if statErr == nil && info.Mode().IsRegular() {
			if raw, readErr := os.ReadFile(sp); readErr == nil {
				txt = string(raw)
			}
		}
		trimmed := strings.TrimSpace(txt)
		if trimmed == "" || trimmed == "待撰写" || (sec.InitialSHA256 != "" && sha256Hex(txt) == sec.InitialSHA256) {
			unchanged = append(unchanged, sec.SectionID)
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
	}

	firstScreen := hasFirstScreenConclusion(strings.Join(bodies, "\n"))
	tablesOK := maxTableRows <= 12 && maxTableCols <= 6
	headingOK := deepHeadings == 0
	fluffOK := fluffHits == 0
	whiteboardOK := whiteboardRefs == 0
	hasExtLinks := externalMediaRefs > 0

	craftPassed := firstScreen && headingOK && tablesOK && fluffOK && whiteboardOK && !hasExtLinks
	passed := craftPassed && totalCards >= minCards && !hasExtLinks && len(unchanged) == 0

	return DocCheckResult{
		Passed:            passed,
		CraftPassed:       craftPassed,
		CardCount:         totalCards,
		MinimumCards:      minCards,
		HasExternalLinks:  hasExtLinks,
		UnchangedSections: unchanged,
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
		},
	}, nil
}
