// Package assertion implements pre-registered acceptance assertions.
//
// The L1 commander registers machine-checkable assertions for a plan before
// any execution. The kernel persists them under the plan id with an integrity
// fingerprint, refuses any later call that would alter or drop them, evaluates
// every assertion itself on the committed state, and reports a compact
// assertion matrix. Assertions name units (paths or section ids), server gate
// presets, symbols, patterns and literals. They never carry commands, and the
// matrix never carries content: only verdicts, evidence digests and machine
// diagnostics.
package assertion

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/packet"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
)

const (
	DomainRepo = "repo"
	DomainDoc  = "doc"

	MaxAssertions  = 32
	MaxUnits       = 32
	MaxLiterals    = 32
	MaxLiteralLen  = 128
	MaxPatternLen  = 512
	FingerprintTag = "PreRegisteredAssertions.v1"
)

// Assertion kinds. unit_* kinds and content kinds apply to both domains.
const (
	KindUnitChanged      = "unit_changed"      // every listed unit changed
	KindUnitUntouched    = "unit_untouched"    // no listed unit changed (no-touch zone)
	KindScopeWithin      = "scope_within"      // every changed unit is listed
	KindNonEmptyChange   = "nonempty_change"   // at least one unit changed
	KindPatternAbsent    = "pattern_absent"    // no match in the final content of listed units
	KindLiteralsPresent  = "literals_present"  // every literal occurs in the final content of listed units
	KindMinLengthRatio   = "min_length_ratio"  // final length >= percent of the original length
	KindGatePass         = "gate_pass"         // repo: a server gate preset passes on the final tree
	KindSymbolChanged    = "symbol_changed"    // repo: the definition of a symbol changed
	KindRevisionAdvanced = "revision_advanced" // doc: the committed revision moved forward
)

// Assertion is one pre-registered acceptance check. Fields that a kind does
// not use must stay empty.
type Assertion struct {
	ID       string   `json:"id"`
	Kind     string   `json:"kind"`
	Optional bool     `json:"optional,omitempty"`
	Units    []string `json:"units,omitempty"`
	Pattern  string   `json:"pattern,omitempty"`
	Literals []string `json:"literals,omitempty"`
	Percent  int      `json:"percent,omitempty"`
	Gate     string   `json:"gate,omitempty"`
	Symbol   string   `json:"symbol,omitempty"`
}

type fields struct{ units, pattern, literals, percent, gate, symbol bool }

func (a Assertion) ReadsContent() bool {
	switch a.Kind {
	case KindPatternAbsent, KindLiteralsPresent, KindMinLengthRatio, KindSymbolChanged:
		return true
	}
	return false
}

var kinds = map[string]struct {
	domains []string
	use     fields
}{
	KindUnitChanged:      {[]string{DomainRepo, DomainDoc}, fields{units: true}},
	KindUnitUntouched:    {[]string{DomainRepo, DomainDoc}, fields{units: true}},
	KindScopeWithin:      {[]string{DomainRepo, DomainDoc}, fields{units: true}},
	KindNonEmptyChange:   {[]string{DomainRepo, DomainDoc}, fields{}},
	KindPatternAbsent:    {[]string{DomainRepo, DomainDoc}, fields{units: true, pattern: true}},
	KindLiteralsPresent:  {[]string{DomainRepo, DomainDoc}, fields{units: true, literals: true}},
	KindMinLengthRatio:   {[]string{DomainRepo, DomainDoc}, fields{units: true, percent: true}},
	KindGatePass:         {[]string{DomainRepo}, fields{gate: true}},
	KindSymbolChanged:    {[]string{DomainRepo}, fields{units: true, symbol: true}},
	KindRevisionAdvanced: {[]string{DomainDoc}, fields{}},
}

var (
	idPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)
	planIDPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	presetPattern  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,63}$`)
	symbolPattern  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?$`)
	sectionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)
)

// ValidPlanID reports whether id is an acceptable plan identifier.
func ValidPlanID(id string) bool { return planIDPattern.MatchString(id) }

func RequiredFields(domain string) map[string][]string {
	result := map[string][]string{}
	for kind, spec := range kinds {
		if domain != "" && !contains(spec.domains, domain) {
			continue
		}
		required := []string{"id", "kind"}
		for index, used := range []bool{spec.use.units, spec.use.pattern, spec.use.literals, spec.use.percent, spec.use.gate, spec.use.symbol} {
			if used {
				required = append(required, []string{"units", "pattern", "literals", "percent", "gate", "symbol"}[index])
			}
		}
		result[kind] = required
	}
	return result
}

// Compiled is a validated assertion set for one domain.
type Compiled struct {
	Domain     string
	Assertions []Assertion
	patterns   map[string]*regexp.Regexp
}

// Compile validates assertions for domain and returns them sorted by id.
func Compile(domain string, in []Assertion) (*Compiled, error) {
	if domain != DomainRepo && domain != DomainDoc {
		return nil, fmt.Errorf("unknown assertion domain %q", domain)
	}
	if len(in) == 0 || len(in) > MaxAssertions {
		return nil, fmt.Errorf("pre_registered_assertions must list 1..%d assertions", MaxAssertions)
	}
	out := &Compiled{Domain: domain, patterns: map[string]*regexp.Regexp{}}
	seen := map[string]bool{}
	for _, a := range in {
		if !idPattern.MatchString(a.ID) || seen[packet.CodeID(a.ID)] {
			return nil, fmt.Errorf("assertion id %q is invalid or duplicated", a.ID)
		}
		seen[packet.CodeID(a.ID)] = true
		spec, ok := kinds[a.Kind]
		if !ok || !contains(spec.domains, domain) {
			return nil, fmt.Errorf("assertion %q: kind %q is not available for %s", a.ID, a.Kind, domain)
		}
		used := fields{len(a.Units) > 0, a.Pattern != "", len(a.Literals) > 0, a.Percent != 0, a.Gate != "", a.Symbol != ""}
		if used != spec.use {
			return nil, fmt.Errorf("assertion %q: fields do not match kind %q", a.ID, a.Kind)
		}
		a.Units = append([]string(nil), a.Units...)
		a.Literals = append([]string(nil), a.Literals...)
		if err := validateUnits(domain, a); err != nil {
			return nil, err
		}
		switch {
		case spec.use.pattern:
			if len(a.Pattern) > MaxPatternLen {
				return nil, fmt.Errorf("assertion %q: pattern too long", a.ID)
			}
			re, err := regexp.Compile(a.Pattern)
			if err != nil {
				return nil, fmt.Errorf("assertion %q: %w", a.ID, err)
			}
			out.patterns[a.ID] = re
		case spec.use.literals:
			if len(a.Literals) > MaxLiterals {
				return nil, fmt.Errorf("assertion %q: too many literals", a.ID)
			}
			for _, lit := range a.Literals {
				if lit == "" || len(lit) > MaxLiteralLen || strings.ContainsAny(lit, "\r\n\x00") {
					return nil, fmt.Errorf("assertion %q: literals must be single-line, 1..%d bytes", a.ID, MaxLiteralLen)
				}
			}
		case spec.use.percent:
			if a.Percent < 1 || a.Percent > 100 {
				return nil, fmt.Errorf("assertion %q: percent must be 1..100", a.ID)
			}
		case spec.use.gate:
			// Only a server preset name is accepted; the kernel resolves it
			// against its own configuration. Commands never pass through.
			if !presetPattern.MatchString(a.Gate) {
				return nil, fmt.Errorf("assertion %q: gate must name a server preset", a.ID)
			}
		}
		if spec.use.symbol {
			if !symbolPattern.MatchString(a.Symbol) || len(a.Units) != 1 || hasGlob(a.Units[0]) {
				return nil, fmt.Errorf("assertion %q: symbol_changed needs one exact path and a symbol name", a.ID)
			}
		}
		out.Assertions = append(out.Assertions, a)
	}
	sort.Slice(out.Assertions, func(i, j int) bool { return out.Assertions[i].ID < out.Assertions[j].ID })
	return out, nil
}

func validateUnits(domain string, a Assertion) error {
	if len(a.Units) > MaxUnits {
		return fmt.Errorf("assertion %q: too many units", a.ID)
	}
	for _, u := range a.Units {
		switch domain {
		case DomainDoc:
			if !sectionPattern.MatchString(u) {
				return fmt.Errorf("assertion %q: units must be section ids", a.ID)
			}
		default:
			clean := path.Clean(u)
			if u != strings.TrimSpace(u) || u == "" || strings.HasPrefix(u, "/") || clean == ".." ||
				strings.HasPrefix(clean, "../") || strings.ContainsAny(u, "\\\x00\r\n") {
				return fmt.Errorf("assertion %q: units must be relative paths or globs", a.ID)
			}
			for _, part := range strings.Split(clean, "/") {
				if strings.EqualFold(part, ".git") {
					return fmt.Errorf("assertion %q: units must not name repository metadata", a.ID)
				}
			}
		}
	}
	return nil
}

// Gates lists the server presets referenced by gate_pass assertions.
func (c *Compiled) Gates() []string {
	var out []string
	for _, a := range c.Assertions {
		if a.Kind == KindGatePass && !contains(out, a.Gate) {
			out = append(out, a.Gate)
		}
	}
	return out
}

// Units lists every exact unit named by the assertions, for domains that must
// read them explicitly.
func (c *Compiled) Units() []string {
	var out []string
	for _, a := range c.Assertions {
		for _, u := range a.Units {
			if !contains(out, u) {
				out = append(out, u)
			}
		}
	}
	sort.Strings(out)
	return out
}

// Required counts assertions that block success.
func (c *Compiled) Required() int {
	n := 0
	for _, a := range c.Assertions {
		if !a.Optional {
			n++
		}
	}
	return n
}

// Fingerprint is the integrity digest of a plan registration: plan id, domain,
// target and the sorted assertions.
func Fingerprint(planID, domain, target string, c *Compiled) string {
	raw, _ := json.Marshal([]any{FingerprintTag, planID, domain, target, c.Assertions})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Outcome is a domain-specific verdict for kinds the generic evaluator does
// not handle (gate_pass, symbol_changed, revision_advanced).
type Outcome struct {
	Passed     bool
	Diagnostic string
	Evidence   any
	// Deferred marks a check that cannot be judged on the current state
	// (e.g. a revision before the write). Deferred rows are omitted.
	Deferred bool
}

// Input is the state an assertion set is judged on.
type Input struct {
	Snapshot packet.Snapshot
	Changes  []packet.Change
	// Exact matches units by identity (document sections) instead of globs.
	Exact  bool
	Custom func(Assertion) Outcome
	// TaskID names the in-domain witness record written when auditing is
	// enabled; it holds each row's digest preimage (definitions, verdicts and
	// unit SHA-256 values, no content).
	TaskID string
}

// Request is the plan part of an execution request. Registrant is set by the
// transport from the session tier, never by the caller.
type Request struct {
	PlanID                  string      `json:"plan_id,omitempty"`
	PreRegisteredAssertions []Assertion `json:"pre_registered_assertions,omitempty"`
	AssertionsSHA256        string      `json:"assertions_sha256,omitempty"`
	Registrant              string      `json:"-"`
}

// Evaluate judges every assertion and returns one matrix row per assertion,
// except deferred rows. Rows never carry content. An error means the witness
// record could not be written.
func (c *Compiled) Evaluate(in Input) ([]receipt.AssertionRow, error) {
	match := func(a Assertion, unit string) bool {
		for _, u := range a.Units {
			if in.Exact && u == unit || !in.Exact && packet.MatchGlob(u, unit) {
				return true
			}
		}
		return false
	}
	changed := map[string]bool{}
	for _, ch := range in.Changes {
		if ch.Before != ch.After || ch.BeforeExists != ch.AfterExists {
			changed[ch.Path] = true
		}
	}
	var units []string
	if c.needsUnits() {
		units = in.Snapshot.Units()
	}
	rows := make([]receipt.AssertionRow, 0, len(c.Assertions))
	var preimages []string
	for _, a := range c.Assertions {
		var out Outcome
		scoped := a.Units
		switch a.Kind {
		case KindUnitChanged:
			missing := 0
			for _, u := range a.Units {
				hit := false
				for p := range changed {
					if match(Assertion{Units: []string{u}}, p) {
						hit = true
						break
					}
				}
				if !hit {
					missing++
				}
			}
			out = verdict(missing == 0, "UNCHANGED")
			scoped = sortedKeys(changed)
		case KindUnitUntouched, KindScopeWithin:
			bad := 0
			for p := range changed {
				if match(a, p) == (a.Kind == KindUnitUntouched) {
					bad++
				}
			}
			code := "TOUCHED"
			if a.Kind == KindScopeWithin {
				code = "OUT_OF_SCOPE"
			}
			out = verdict(bad == 0, code)
			scoped = sortedKeys(changed)
		case KindNonEmptyChange:
			out = verdict(len(changed) > 0, "EMPTY_CHANGE")
			scoped = sortedKeys(changed)
		case KindPatternAbsent, KindLiteralsPresent, KindMinLengthRatio:
			scoped = nil
			for _, u := range units {
				if match(a, u) {
					scoped = append(scoped, u)
				}
			}
			out = c.content(a, in.Snapshot, scoped)
		default:
			if in.Custom == nil {
				out = Outcome{Diagnostic: "NOT_EVALUATED"}
			} else {
				out = in.Custom(a)
			}
		}
		if out.Deferred {
			continue
		}
		if !receipt.ValidGateSummary(out.Diagnostic) {
			out.Diagnostic = ""
		}
		salt := make([]byte, 32)
		if _, err := rand.Read(salt); err != nil {
			return nil, err
		}
		preimage := witnessPreimage(a, out, in.Snapshot, scoped, hex.EncodeToString(salt))
		preimages = append(preimages, string(preimage))
		rows = append(rows, receipt.AssertionRow{
			AssertionID:   a.ID,
			Kind:          a.Kind,
			Required:      !a.Optional,
			Passed:        out.Passed,
			WitnessDigest: hash(string(preimage)),
			Diagnostic:    out.Diagnostic,
		})
	}
	if in.TaskID != "" && llm.WitnessEnabled() {
		if _, err := llm.WriteWitnessRecord("assertion_matrix", in.TaskID, map[string]any{
			"schema": "AssetKernelAssertionMatrix.v1", "task_id": in.TaskID, "domain": c.Domain,
			"rows": rows, "preimages": preimages,
		}, nil); err != nil {
			return rows, err
		}
	}
	return rows, nil
}

func (c *Compiled) needsUnits() bool {
	for _, a := range c.Assertions {
		switch a.Kind {
		case KindPatternAbsent, KindLiteralsPresent, KindMinLengthRatio:
			return true
		}
	}
	return false
}

func verdict(passed bool, failure string) Outcome {
	if passed {
		return Outcome{Passed: true}
	}
	return Outcome{Diagnostic: failure}
}

func (c *Compiled) content(a Assertion, snap packet.Snapshot, scoped []string) Outcome {
	if len(scoped) == 0 {
		// A content assertion over nothing would pass vacuously.
		return Outcome{Diagnostic: "NO_UNITS"}
	}
	switch a.Kind {
	case KindPatternAbsent:
		for _, u := range scoped {
			if c.patterns[a.ID].MatchString(snap.After(u)) {
				return verdict(false, "PATTERN_HITS")
			}
		}
		return Outcome{Passed: true}
	case KindLiteralsPresent:
		for _, lit := range a.Literals {
			found := false
			for _, u := range scoped {
				if strings.Contains(snap.After(u), lit) {
					found = true
					break
				}
			}
			if !found {
				return verdict(false, "LITERALS_MISSING")
			}
		}
		return Outcome{Passed: true}
	default:
		before, after := 0, 0
		for _, u := range scoped {
			before += utf8.RuneCountInString(snap.Before(u))
			after += utf8.RuneCountInString(snap.After(u))
		}
		ratio := 100
		if before > 0 {
			ratio = after * 100 / before
		}
		return verdict(ratio >= a.Percent && (before > 0 || after > 0), "LENGTH_RATIO")
	}
}

// witnessPreimage binds the verdict to the assertion definition and the
// SHA-256 of every unit it was judged on, without recording content.
func witnessPreimage(a Assertion, out Outcome, snap packet.Snapshot, scoped []string, salt string) json.RawMessage {
	type unitDigest struct {
		Unit   string `json:"unit"`
		Before string `json:"before_sha256"`
		After  string `json:"after_sha256"`
	}
	digests := make([]unitDigest, 0, len(scoped))
	for _, u := range scoped {
		digests = append(digests, unitDigest{u, hash(snap.Before(u)), hash(snap.After(u))})
	}
	raw, _ := json.Marshal([]any{"AssertionWitness.v2", a, out.Passed, out.Diagnostic, out.Evidence, digests, salt})
	return raw
}

// Blocking returns error codes for failed required rows and for registered
// assertions without a row (a bypassed assertion).
func (c *Compiled) Blocking(rows []receipt.AssertionRow) []string {
	byID := map[string]receipt.AssertionRow{}
	for _, r := range rows {
		byID[r.AssertionID] = r
	}
	var codes []string
	for _, a := range c.Assertions {
		r, ok := byID[a.ID]
		switch {
		case !ok && !a.Optional:
			codes = append(codes, "ASSERTION_NOT_EVALUATED:"+packet.CodeID(a.ID))
		case ok && r.Required && !r.Passed:
			codes = append(codes, "ASSERTION_FAILED:"+packet.CodeID(a.ID))
		}
	}
	return codes
}

// Failures returns error codes for failed required rows only. It judges a
// partial evaluation, such as a proposal before the write, where deferred
// rows are legitimately absent; final verdicts use Blocking.
func (c *Compiled) Failures(rows []receipt.AssertionRow) []string {
	var codes []string
	for _, r := range rows {
		if r.Required && !r.Passed {
			codes = append(codes, "ASSERTION_FAILED:"+packet.CodeID(r.AssertionID))
		}
	}
	return codes
}

// Summary renders a compact pass count for gate_summary arguments.
func Summary(rows []receipt.AssertionRow) string {
	passed := 0
	for _, r := range rows {
		if r.Passed {
			passed++
		}
	}
	return fmt.Sprintf("assertions=%d/%d", passed, len(rows))
}

func hash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func hasGlob(s string) bool { return strings.ContainsAny(s, "*?[") }

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Errors returned by binding; Code renders them as receipt error codes.
var (
	ErrPlanRequired   = errors.New("ASSERTION_PLAN_REQUIRED")
	ErrPlanUnknown    = errors.New("ASSERTION_PLAN_UNKNOWN")
	ErrTampered       = errors.New("ASSERTION_TAMPERED")
	ErrTargetMismatch = errors.New("ASSERTION_PLAN_TARGET_MISMATCH")
	ErrRegistry       = errors.New("ASSERTION_REGISTRY_FAILED")
	ErrInvalid        = errors.New("ASSERTION_INVALID")
	ErrHalted         = errors.New("ASSERTION_TARGET_HALTED")
)

// Code maps a binding error to a stable receipt error code.
func Code(err error) string {
	for _, known := range []error{ErrPlanRequired, ErrPlanUnknown, ErrTampered, ErrTargetMismatch, ErrInvalid, ErrHalted} {
		if errors.Is(err, known) {
			return known.Error()
		}
	}
	return ErrRegistry.Error()
}
