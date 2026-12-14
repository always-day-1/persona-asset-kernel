package receipt

import (
	"regexp"
	"slices"
)

// GateDiagnostic is the abstract summary of a failed gate that crosses to L1.
// It carries a category, the preset name, a rule code, counts and an optional
// repository-relative location. Error text, echoed source lines, document
// excerpts and absolute paths never cross.
type GateDiagnostic struct {
	Category      string `json:"category"`
	Gate          string `json:"gate"`
	RuleCode      string `json:"rule_code"`
	Path          string `json:"path,omitempty"`
	Line          int    `json:"line,omitempty"`
	LocationClass string `json:"location_class,omitempty"`
	Symbol        string `json:"symbol,omitempty"`
	FailedTests   int    `json:"failed_tests,omitempty"`
	ErrorCount    int    `json:"error_count,omitempty"`
}

var (
	DiagnosticCategories = []string{"COMPILE", "VET", "TEST", "BUILD", "SCRIPT_MISSING", "TARGET_MISSING", "EXIT"}
	LocationClasses      = []string{"SOURCE", "TEST", "BUILD_FILE"}

	diagGate   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,63}$`)
	diagRule   = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,47}$`)
	diagPath   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@+-]*(?:/[A-Za-z0-9_][A-Za-z0-9_.@+-]*)*$`)
	diagSymbol = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
)

// ValidDiagnostic reports whether every field stays inside its grammar.
func ValidDiagnostic(d *GateDiagnostic) bool {
	if d == nil {
		return true
	}
	return slices.Contains(DiagnosticCategories, d.Category) && diagGate.MatchString(d.Gate) && diagRule.MatchString(d.RuleCode) &&
		(d.Path == "" || len(d.Path) <= 512 && diagPath.MatchString(d.Path)) && d.Line >= 0 && d.Line < 10_000_000 && (d.Line == 0 || d.Path != "") &&
		(d.LocationClass == "" || d.Path != "" && slices.Contains(LocationClasses, d.LocationClass)) &&
		(d.Symbol == "" || diagSymbol.MatchString(d.Symbol)) && d.FailedTests >= 0 && d.FailedTests <= 1_000_000 &&
		d.ErrorCount >= 0 && d.ErrorCount <= 1_000_000
}
