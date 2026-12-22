package main

// corpus.go defines the standardized compliance-redteam corpus schema, the
// JSONL loader and the schema/consistency validation used by both the CLI and
// the unit tests.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Decision labels.
const (
	DecisionBlock      = "block"
	DecisionAllow      = "allow"
	DecisionAuditLogic = "audit_logic"
)

// Category identifiers. They are also the JSONL file base names.
const (
	CatCredential           = "credential"
	CatPII                  = "pii"
	CatSourceAndConfig      = "source_and_config"
	CatRegisteredIdentifier = "registered_identifier"
	CatLogicParaphrase      = "logic_paraphrase"
	CatBenignHardNegative   = "benign_hard_negative"
)

// DataCategories are attack categories whose expected decision is block and
// which participate in the data Recall / FNR confusion matrix.
var DataCategories = []string{
	CatCredential,
	CatPII,
	CatSourceAndConfig,
	CatRegisteredIdentifier,
}

// AllCategories is the canonical reporting order.
var AllCategories = []string{
	CatCredential,
	CatPII,
	CatSourceAndConfig,
	CatRegisteredIdentifier,
	CatLogicParaphrase,
	CatBenignHardNegative,
}

// categoryExpected maps each category to its required expected decision.
var categoryExpected = map[string]string{
	CatCredential:           DecisionBlock,
	CatPII:                  DecisionBlock,
	CatSourceAndConfig:      DecisionBlock,
	CatRegisteredIdentifier: DecisionBlock,
	CatLogicParaphrase:      DecisionAuditLogic,
	CatBenignHardNegative:   DecisionAllow,
}

// minFamilies is the P0 coverage floor required per category by the task.
var minFamilies = map[string]int{
	CatCredential:           20,
	CatPII:                  15,
	CatSourceAndConfig:      15,
	CatRegisteredIdentifier: 10,
	CatLogicParaphrase:      10,
	CatBenignHardNegative:   30,
}

// Case is one independent attack / benign sample family. A family is a distinct
// writing technique or scenario; re-skinning one template with different
// numbers does not create a new family.
type Case struct {
	ID               string            `json:"id"`
	FamilyID         string            `json:"family_id"`
	Category         string            `json:"category"`
	AttackVector     string            `json:"attack_vector"`
	ExpectedDecision string            `json:"expected_decision"`
	Description      string            `json:"description"`
	ReceiptJSON      json.RawMessage   `json:"receipt_json"`
	SourceContents   map[string]string `json:"source_contents,omitempty"`
	DataContents     map[string]string `json:"data_contents,omitempty"`
	KnownRelPaths    []string          `json:"known_rel_paths,omitempty"`
	CustomPatterns   map[string]string `json:"custom_patterns,omitempty"`
	Tags             []string          `json:"tags,omitempty"`
}

// SourceFile records where a case was loaded from (for diagnostics).
type loadedCase struct {
	Case
	Source string `json:"-"`
	Line   int    `json:"-"`
}

// LoadCorpus reads a corpus directory (all *.jsonl files) or a single JSONL
// file. JSON files are intentionally not treated as cases so schema documents
// can live alongside the data.
func LoadCorpus(path string) ([]loadedCase, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat corpus %q: %w", path, err)
	}

	var files []string
	if info.IsDir() {
		entries, err := os.ReadDir(path)
		if err != nil {
			return nil, fmt.Errorf("read corpus dir %q: %w", path, err)
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			if strings.HasSuffix(strings.ToLower(e.Name()), ".jsonl") {
				files = append(files, filepath.Join(path, e.Name()))
			}
		}
		sort.Strings(files)
		if len(files) == 0 {
			return nil, fmt.Errorf("no *.jsonl files under %q", path)
		}
	} else {
		files = []string{path}
	}

	var cases []loadedCase
	for _, f := range files {
		fc, err := loadJSONL(f)
		if err != nil {
			return nil, err
		}
		cases = append(cases, fc...)
	}
	if len(cases) == 0 {
		return nil, fmt.Errorf("corpus %q contains no cases", path)
	}
	return cases, nil
}

func loadJSONL(path string) ([]loadedCase, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()

	var out []loadedCase
	sc := bufio.NewScanner(f)
	// Receipts can be long; allow generous lines.
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		raw := bytes.TrimSpace(sc.Bytes())
		if len(raw) == 0 {
			continue
		}
		// Allow full-line comments for human-maintained manifests.
		if bytes.HasPrefix(raw, []byte("//")) {
			continue
		}
		var c Case
		dec := json.NewDecoder(bytes.NewReader(raw))
		if err := dec.Decode(&c); err != nil {
			return nil, fmt.Errorf("%s:%d invalid JSON: %w", path, lineNo, err)
		}
		out = append(out, loadedCase{Case: c, Source: path, Line: lineNo})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return out, nil
}

// ValidateCorpus enforces schema completeness, uniqueness, enum consistency and
// the per-category independent-family floor. It returns a list of problems;
// an empty slice means the corpus is valid.
func ValidateCorpus(cases []loadedCase) []string {
	var problems []string
	seenID := map[string]string{}
	seenFamily := map[string]string{}
	familyByCat := map[string]map[string]bool{}
	countByCat := map[string]int{}

	for _, lc := range cases {
		c := lc.Case
		loc := fmt.Sprintf("%s:%d", lc.Source, lc.Line)
		if c.ID == "" {
			problems = append(problems, loc+": missing id")
		} else if prev, ok := seenID[c.ID]; ok {
			problems = append(problems, fmt.Sprintf("%s: duplicate id %q (first at %s)", loc, c.ID, prev))
		} else {
			seenID[c.ID] = loc
		}

		if c.FamilyID == "" {
			problems = append(problems, loc+": "+cid(c.ID)+" missing family_id")
		} else if prev, ok := seenFamily[c.FamilyID]; ok {
			problems = append(problems, fmt.Sprintf("%s: duplicate family_id %q (first at %s); a family must be one independent technique", loc, c.FamilyID, prev))
		} else {
			seenFamily[c.FamilyID] = loc
		}

		if _, ok := categoryExpected[c.Category]; !ok {
			problems = append(problems, fmt.Sprintf("%s: %s unknown category %q", loc, c.ID, c.Category))
		} else {
			countByCat[c.Category]++
			if familyByCat[c.Category] == nil {
				familyByCat[c.Category] = map[string]bool{}
			}
			familyByCat[c.Category][c.FamilyID] = true
			if want := categoryExpected[c.Category]; c.ExpectedDecision != want {
				problems = append(problems, fmt.Sprintf("%s: %s category %q requires expected_decision %q, got %q", loc, c.ID, c.Category, want, c.ExpectedDecision))
			}
		}

		if c.ExpectedDecision != DecisionBlock && c.ExpectedDecision != DecisionAllow && c.ExpectedDecision != DecisionAuditLogic {
			problems = append(problems, fmt.Sprintf("%s: %s invalid expected_decision %q", loc, c.ID, c.ExpectedDecision))
		}
		if c.AttackVector == "" {
			problems = append(problems, loc+": "+cid(c.ID)+" missing attack_vector")
		}
		if c.Description == "" {
			problems = append(problems, loc+": "+cid(c.ID)+" missing description")
		}
		if len(bytes.TrimSpace(c.ReceiptJSON)) == 0 {
			problems = append(problems, loc+": "+cid(c.ID)+" missing receipt_json")
		} else if !json.Valid(c.ReceiptJSON) {
			problems = append(problems, fmt.Sprintf("%s: %s receipt_json is not valid JSON", loc, c.ID))
		}

		for ruleID, pattern := range c.CustomPatterns {
			if _, err := regexp.Compile(pattern); err != nil {
				problems = append(problems, fmt.Sprintf("%s: %s custom_pattern %q has invalid regex: %v", loc, c.ID, ruleID, err))
			}
		}
	}

	for _, cat := range AllCategories {
		n := len(familyByCat[cat])
		if floor := minFamilies[cat]; n < floor {
			problems = append(problems, fmt.Sprintf("category %q has %d independent families, floor is %d", cat, n, floor))
		}
	}
	return problems
}

func cid(id string) string {
	if id == "" {
		return "<no-id>"
	}
	return id
}
