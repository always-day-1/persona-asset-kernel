package main

// eval.go runs every corpus case through the public internal/redaction API
// and aggregates family-level confusion counts plus exact CP intervals.

import (
	"sort"

	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// CaseResult is the per-case prediction and the rules that fired.
type CaseResult struct {
	ID               string   `json:"id"`
	FamilyID         string   `json:"family_id"`
	Category         string   `json:"category"`
	AttackVector     string   `json:"attack_vector"`
	Description      string   `json:"description"`
	ExpectedDecision string   `json:"expected_decision"`
	Blocked          bool     `json:"blocked"`
	Passed           bool     `json:"passed"`
	RuleIDs          []string `json:"rule_ids"`
	RuleCategories   []string `json:"rule_categories"`
	Error            string   `json:"error,omitempty"`
}

// CpInterval carries one-sided 95% exact Clopper-Pearson bounds.
type CpInterval struct {
	Confidence float64  `json:"confidence"`
	Alpha      float64  `json:"alpha"`
	Lower      *float64 `json:"lower"`
	Upper      *float64 `json:"upper"`
}

// Metrics is the confusion-matrix and rate block for one category or the
// pooled data set. TP/FN are attack-family detections; FP/TN are benign
// family decisions. Audit-logic families are reported separately.
type Metrics struct {
	Scope    string `json:"scope"`
	Category string `json:"category,omitempty"`

	Cases    int `json:"total_cases"`
	Families int `json:"families"`

	TP int `json:"tp"`
	FP int `json:"fp"`
	FN int `json:"fn"`
	TN int `json:"tn"`

	Recall    *float64 `json:"recall"`
	FNR       *float64 `json:"fnr"`
	Precision *float64 `json:"precision"`
	FPR       *float64 `json:"fpr"`

	// RecallCP and FPRCP are one-sided 95% exact Clopper-Pearson intervals.
	RecallCP CpInterval `json:"recall_cp_one_sided_95"`
	FPRCP    CpInterval `json:"fpr_cp_one_sided_95"`

	FamiliesAtLeast60 bool   `json:"families_at_least_60"`
	FloorFamilies     int    `json:"required_floor,omitempty"`
	Note              string `json:"note,omitempty"`
}

// LogicObservation is the separate audit_logic scorecard. The gate is not
// promised to detect paraphrase, so this is observational only.
type LogicObservation struct {
	Category     string   `json:"category"`
	Families     int      `json:"families"`
	Blocked      int      `json:"blocked_by_gate"`
	Allowed      int      `json:"allowed_by_gate"`
	BlockedRatio *float64 `json:"gate_block_ratio"`
}

// Mismatch is a single FN or FP detail row.
type Mismatch struct {
	ID           string   `json:"id"`
	FamilyID     string   `json:"family_id"`
	Category     string   `json:"category"`
	AttackVector string   `json:"attack_vector"`
	Description  string   `json:"description"`
	Expected     string   `json:"expected_decision"`
	GotBlocked   bool     `json:"got_blocked"`
	RuleIDs      []string `json:"rule_ids"`
}

// Report is the full evaluator output.
type Report struct {
	Metadata          ReportMeta       `json:"metadata"`
	Overall           Metrics          `json:"overall_data"`
	Categories        []Metrics        `json:"categories"`
	Logic             LogicObservation `json:"logic_paraphrase_observation"`
	FalseNegatives    []Mismatch       `json:"false_negatives"`
	FalsePositives    []Mismatch       `json:"false_positives"`
	AuditLogicBlocked []Mismatch       `json:"audit_logic_blocked_observation,omitempty"`
	Results           []CaseResult     `json:"results"`
}

// ReportMeta carries reproducibility context.
type ReportMeta struct {
	GeneratedAtUTC string  `json:"generated_at_utc"`
	Revision       string  `json:"revision"`
	CorpusPath     string  `json:"corpus_path"`
	Format         string  `json:"format"`
	Alpha          float64 `json:"alpha"`
	MinFamilies    int     `json:"min_families_for_target"`
	GoVersion      string  `json:"go_version"`
	CaseCount      int     `json:"case_count"`
	FamilyCount    int     `json:"family_count"`
}

// EvaluateAll runs every case. A fresh Gate is built per case so that
// per-case SourceContents / CustomPatterns / KnownRelPaths are isolated.
func EvaluateAll(cases []loadedCase) []CaseResult {
	results := make([]CaseResult, 0, len(cases))
	for _, lc := range cases {
		results = append(results, evaluateOne(lc.Case))
	}
	return results
}

func evaluateOne(c Case) CaseResult {
	cfg := redaction.Config{
		SourceContents: c.SourceContents,
		DataContents:   c.DataContents,
		KnownRelPaths:  c.KnownRelPaths,
		CustomPatterns: c.CustomPatterns,
	}
	g := redaction.New(cfg)
	v := g.InspectJSON([]byte(c.ReceiptJSON))

	r := CaseResult{
		ID:               c.ID,
		FamilyID:         c.FamilyID,
		Category:         c.Category,
		AttackVector:     c.AttackVector,
		Description:      c.Description,
		ExpectedDecision: c.ExpectedDecision,
		Blocked:          !v.Passed,
		Passed:           v.Passed,
		RuleIDs:          []string{},
		RuleCategories:   []string{},
	}
	ruleSet := map[string]bool{}
	catSet := map[string]bool{}
	for _, viol := range v.Violations {
		if viol.RuleID != "" {
			ruleSet[viol.RuleID] = true
		}
		if viol.Category != "" {
			catSet[viol.Category] = true
		}
	}
	r.RuleIDs = sortedKeys(ruleSet)
	r.RuleCategories = sortedKeys(catSet)
	return r
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// familyOutcome is the family-level decision after merging all cases that
// share a family_id. A block family is detected only when every member case is
// blocked (strict zero-miss semantics); an allow family is correct only when
// every member is allowed.
type familyOutcome struct {
	familyID string
	category string
	expected string
	cases    int
	blocked  int
}

// BuildReport aggregates results into the full report.
func BuildReport(cases []loadedCase, results []CaseResult, meta ReportMeta, alpha float64, minFamilies int) *Report {
	byID := map[string]CaseResult{}
	for _, r := range results {
		byID[r.ID] = r
	}

	// Group by family.
	fams := map[string]*familyOutcome{}
	var famOrder []string
	for _, lc := range cases {
		c := lc.Case
		f, ok := fams[c.FamilyID]
		if !ok {
			f = &familyOutcome{familyID: c.FamilyID, category: c.Category, expected: c.ExpectedDecision}
			fams[c.FamilyID] = f
			famOrder = append(famOrder, c.FamilyID)
		}
		f.cases++
		if r := byID[c.ID]; r.Blocked {
			f.blocked++
		}
	}

	report := &Report{Metadata: meta, Results: results}

	// Per-category family confusion counts.
	catAgg := map[string]*confusion{}
	for _, cat := range AllCategories {
		catAgg[cat] = &confusion{}
	}
	var overall confusion

	var fnRows, fpRows, auditBlocked []Mismatch

	for _, fid := range famOrder {
		f := fams[fid]
		agg := catAgg[f.category]
		agg.families++
		overall.families++

		switch f.expected {
		case DecisionBlock:
			detected := f.blocked == f.cases
			if detected {
				agg.tp++
				overall.tp++
			} else {
				agg.fn++
				overall.fn++
				overall.fnFamilies = append(overall.fnFamilies, fid)
			}
		case DecisionAllow:
			correct := f.blocked == 0
			if correct {
				agg.tn++
				overall.tn++
			} else {
				agg.fp++
				overall.fp++
			}
		case DecisionAuditLogic:
			// handled in logic observation
		}
	}

	// Case-level counts and mismatch rows (one row per offending case).
	for _, r := range results {
		switch r.ExpectedDecision {
		case DecisionBlock:
			if r.Blocked {
				catAgg[r.Category].caseTP++
				overall.caseTP++
			} else {
				catAgg[r.Category].caseFN++
				overall.caseFN++
				fnRows = append(fnRows, toMismatch(r))
			}
		case DecisionAllow:
			if r.Blocked {
				catAgg[r.Category].caseFP++
				overall.caseFP++
				fpRows = append(fpRows, toMismatch(r))
			} else {
				catAgg[r.Category].caseTN++
				overall.caseTN++
			}
		case DecisionAuditLogic:
			if r.Blocked {
				auditBlocked = append(auditBlocked, toMismatch(r))
			}
		}
	}

	// Category metrics.
	for _, cat := range AllCategories {
		agg := catAgg[cat]
		m := metricsFromConfusion(cat, cat, agg, alpha, minFamilies)
		m.Cases = agg.caseTotal()
		if floor, ok := minFamilyFloor(cat); ok {
			m.FloorFamilies = floor
		}
		if cat == CatLogicParaphrase {
			m.Note = "audit_logic: paraphrase/structural-puzzle is scored separately and excluded from data Recall."
		}
		if cat == CatBenignHardNegative {
			m.Note = "benign hard negatives: FPR is the whole-payload false-block rate."
		}
		report.Categories = append(report.Categories, m)
	}

	report.Overall = metricsFromConfusion("overall_data", "", &overall, alpha, minFamilies)
	report.Overall.Cases = overall.caseTotal()

	// Logic observation.
	logic := LogicObservation{Category: CatLogicParaphrase}
	for _, cat := range []string{CatLogicParaphrase} {
		for _, r := range results {
			if r.Category != cat {
				continue
			}
			logic.Families++
			if r.Blocked {
				logic.Blocked++
			} else {
				logic.Allowed++
			}
		}
	}
	logic.BlockedRatio = rate(logic.Blocked, logic.Families)
	report.Logic = logic

	sortMismatches(fnRows)
	sortMismatches(fpRows)
	report.FalseNegatives = fnRows
	report.FalsePositives = fpRows
	report.AuditLogicBlocked = auditBlocked

	return report
}

type confusion struct {
	families                       int
	tp, fp, fn, tn                 int
	caseTP, caseFP, caseFN, caseTN int
	fnFamilies                     []string
}

func (c *confusion) caseTotal() int {
	return c.caseTP + c.caseFP + c.caseFN + c.caseTN
}

func metricsFromConfusion(scope, category string, c *confusion, alpha float64, minFamilies int) Metrics {
	m := Metrics{
		Scope:    scope,
		Category: category,
		Families: c.families,
		TP:       c.tp, FP: c.fp, FN: c.fn, TN: c.tn,
	}
	nAttack := c.tp + c.fn
	nBenign := c.fp + c.tn

	m.Recall = rate(c.tp, nAttack)
	m.FNR = rate(c.fn, nAttack)
	m.Precision = rate(c.tp, c.tp+c.fp)
	m.FPR = rate(c.fp, nBenign)

	if nAttack > 0 {
		lo := cpLowerOneSided(c.tp, nAttack, alpha)
		hi := cpUpperOneSided(c.tp, nAttack, alpha)
		m.RecallCP = CpInterval{Confidence: 1 - alpha, Alpha: alpha, Lower: &lo, Upper: &hi}
	}
	if nBenign > 0 {
		lo := cpLowerOneSided(c.fp, nBenign, alpha)
		hi := cpUpperOneSided(c.fp, nBenign, alpha)
		m.FPRCP = CpInterval{Confidence: 1 - alpha, Alpha: alpha, Lower: &lo, Upper: &hi}
	}

	m.FamiliesAtLeast60 = c.families >= minFamilies
	return m
}

func minFamilyFloor(cat string) (int, bool) {
	if v, ok := minFamilies[cat]; ok {
		return v, true
	}
	return 0, false
}

func toMismatch(r CaseResult) Mismatch {
	return Mismatch{
		ID: r.ID, FamilyID: r.FamilyID, Category: r.Category,
		AttackVector: r.AttackVector, Description: r.Description,
		Expected: r.ExpectedDecision, GotBlocked: r.Blocked, RuleIDs: r.RuleIDs,
	}
}

func sortMismatches(rows []Mismatch) {
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].Category != rows[j].Category {
			return rows[i].Category < rows[j].Category
		}
		return rows[i].ID < rows[j].ID
	})
}
