// Package packet defines the acceptance contract carried by execution packets.
//
// A contract states what a packet must change, what its delta must never
// contain, which counts must be conserved, and which executable gates must
// pass. Checks are deterministic and operate on before/after snapshots of the
// units a packet touched (files for repositories, sections for documents).
package packet

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
)

const (
	MaxContractItems   = 32
	MaxPatternChars    = 512
	MaxByproductGlobs  = 32
	MaxRequiredPackets = 64
)

// MustChange requires a unit to be modified, optionally so that its final
// content matches Pattern.
type MustChange struct {
	ID      string `json:"id"`
	Path    string `json:"path"`
	Pattern string `json:"pattern,omitempty"`
}

// MustNot is a hard deny. Pattern is matched against lines the packet added;
// PathGlob alone forbids touching matching units; both together scope the
// pattern to matching units.
type MustNot struct {
	ID       string `json:"id"`
	Pattern  string `json:"pattern,omitempty"`
	PathGlob string `json:"path_glob,omitempty"`
}

const (
	InvariantPreserve      = "preserve"       // count after == count before
	InvariantNonDecreasing = "non_decreasing" // count after >= count before
	InvariantExact         = "exact"          // count after == expected
)

// Invariant conserves the number of Literal or Pattern occurrences across the
// units matching Paths (exact paths or globs).
type Invariant struct {
	ID       string   `json:"id"`
	Paths    []string `json:"paths"`
	Literal  string   `json:"literal,omitempty"`
	Pattern  string   `json:"pattern,omitempty"`
	Mode     string   `json:"mode,omitempty"`
	Expected int      `json:"expected,omitempty"`
}

// ExecutableGate is a deterministic command gate. ByproductGlobs lists cache or
// build outputs the command may create; they are removed after the run and
// never count as packet changes.
type ExecutableGate struct {
	ID             string   `json:"id"`
	Command        string   `json:"command"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty"`
	ByproductGlobs []string `json:"byproduct_globs,omitempty"`
}

// Contract is the acceptance contract of one execution packet.
type Contract struct {
	MustChange      []MustChange     `json:"must_change,omitempty"`
	MustNot         []MustNot        `json:"must_not,omitempty"`
	Invariants      []Invariant      `json:"invariants,omitempty"`
	ExecutableGates []ExecutableGate `json:"executable_gates,omitempty"`
}

// JointContract closes a bundle of packets with cross-packet gates.
type JointContract struct {
	BundleID        string           `json:"bundle_id"`
	RequiredPackets []string         `json:"required_packets"`
	JointGates      []ExecutableGate `json:"joint_gates,omitempty"`
	Invariants      []Invariant      `json:"invariants,omitempty"`
}

var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)

// CodeID renders a contract id as an error-code suffix.
func CodeID(id string) string {
	return strings.ToUpper(strings.ReplaceAll(id, "-", "_"))
}

// Compiled holds a validated contract with compiled patterns.
type Compiled struct {
	Contract
	mustChangeRe map[string]*regexp.Regexp
	mustNotRe    map[string]*regexp.Regexp
	invariantRe  map[string]*regexp.Regexp
}

// Compile validates ids, sizes, modes and regular expressions.
func (c Contract) Compile() (*Compiled, error) {
	c.MustChange = append([]MustChange(nil), c.MustChange...)
	c.MustNot = append([]MustNot(nil), c.MustNot...)
	c.Invariants = append([]Invariant(nil), c.Invariants...)
	c.ExecutableGates = append([]ExecutableGate(nil), c.ExecutableGates...)
	out := &Compiled{
		Contract:     c,
		mustChangeRe: map[string]*regexp.Regexp{},
		mustNotRe:    map[string]*regexp.Regexp{},
		invariantRe:  map[string]*regexp.Regexp{},
	}
	ids := map[string]bool{}
	claim := func(kind, id string) error {
		if !idPattern.MatchString(id) {
			return fmt.Errorf("%s id %q is invalid", kind, id)
		}
		key := CodeID(id)
		if ids[key] {
			return fmt.Errorf("duplicate contract id %q", id)
		}
		ids[key] = true
		return nil
	}
	if len(c.MustChange) > MaxContractItems || len(c.MustNot) > MaxContractItems ||
		len(c.Invariants) > MaxContractItems || len(c.ExecutableGates) > MaxContractItems {
		return nil, errors.New("contract has too many items")
	}
	for _, m := range c.MustChange {
		if err := claim("must_change", m.ID); err != nil {
			return nil, err
		}
		if strings.TrimSpace(m.Path) == "" {
			return nil, fmt.Errorf("must_change %q requires path", m.ID)
		}
		if m.Pattern != "" {
			re, err := compilePattern(m.Pattern)
			if err != nil {
				return nil, fmt.Errorf("must_change %q: %w", m.ID, err)
			}
			out.mustChangeRe[m.ID] = re
		}
	}
	for _, m := range c.MustNot {
		if err := claim("must_not", m.ID); err != nil {
			return nil, err
		}
		if m.Pattern == "" && m.PathGlob == "" {
			return nil, fmt.Errorf("must_not %q requires pattern or path_glob", m.ID)
		}
		if m.PathGlob != "" {
			if err := validateGlob(m.PathGlob); err != nil {
				return nil, fmt.Errorf("must_not %q: %w", m.ID, err)
			}
		}
		if m.Pattern != "" {
			re, err := compilePattern(m.Pattern)
			if err != nil {
				return nil, fmt.Errorf("must_not %q: %w", m.ID, err)
			}
			out.mustNotRe[m.ID] = re
		}
	}
	for i, inv := range c.Invariants {
		re, err := compileInvariant(inv)
		if err != nil {
			return nil, err
		}
		if err := claim("invariant", inv.ID); err != nil {
			return nil, err
		}
		if inv.Mode == "" {
			out.Invariants[i].Mode = InvariantPreserve
		}
		out.invariantRe[inv.ID] = re
	}
	for _, g := range c.ExecutableGates {
		if err := claim("executable_gate", g.ID); err != nil {
			return nil, err
		}
		if err := ValidateGate(g); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// ValidateGate checks a gate's shape; command policy is enforced at run time.
func ValidateGate(g ExecutableGate) error {
	if !idPattern.MatchString(g.ID) {
		return fmt.Errorf("executable_gate id %q is invalid", g.ID)
	}
	if strings.TrimSpace(g.Command) == "" {
		return fmt.Errorf("executable_gate %q requires command", g.ID)
	}
	if len(g.ByproductGlobs) > MaxByproductGlobs {
		return fmt.Errorf("executable_gate %q has too many byproduct_globs", g.ID)
	}
	for _, glob := range g.ByproductGlobs {
		if err := validateGlob(glob); err != nil {
			return fmt.Errorf("executable_gate %q: %w", g.ID, err)
		}
	}
	return nil
}

// Validate checks a joint contract's shape and returns compiled invariants.
func (j JointContract) Validate() (*Compiled, error) {
	if !idPattern.MatchString(j.BundleID) {
		return nil, fmt.Errorf("bundle_id %q is invalid", j.BundleID)
	}
	if len(j.RequiredPackets) == 0 || len(j.RequiredPackets) > MaxRequiredPackets {
		return nil, errors.New("required_packets must list 1..64 packet task ids")
	}
	return Contract{Invariants: j.Invariants, ExecutableGates: j.JointGates}.Compile()
}

func compileInvariant(inv Invariant) (*regexp.Regexp, error) {
	if len(inv.Paths) == 0 {
		return nil, fmt.Errorf("invariant %q requires paths", inv.ID)
	}
	for _, p := range inv.Paths {
		if err := validateGlob(p); err != nil {
			return nil, fmt.Errorf("invariant %q: %w", inv.ID, err)
		}
	}
	switch inv.Mode {
	case "", InvariantPreserve, InvariantNonDecreasing, InvariantExact:
	default:
		return nil, fmt.Errorf("invariant %q has unknown mode %q", inv.ID, inv.Mode)
	}
	if (inv.Literal == "") == (inv.Pattern == "") {
		return nil, fmt.Errorf("invariant %q requires exactly one of literal or pattern", inv.ID)
	}
	if inv.Literal != "" {
		if len(inv.Literal) > MaxPatternChars {
			return nil, fmt.Errorf("invariant %q literal too long", inv.ID)
		}
		return regexp.MustCompile(regexp.QuoteMeta(inv.Literal)), nil
	}
	re, err := compilePattern(inv.Pattern)
	if err != nil {
		return nil, fmt.Errorf("invariant %q: %w", inv.ID, err)
	}
	return re, nil
}

func compilePattern(p string) (*regexp.Regexp, error) {
	if len(p) > MaxPatternChars {
		return nil, errors.New("pattern too long")
	}
	return regexp.Compile(p)
}

func validateGlob(g string) error {
	g = strings.TrimSpace(g)
	if g == "" || strings.HasPrefix(g, "/") || g == ".." || strings.HasPrefix(g, "../") || strings.Contains(g, "/../") {
		return fmt.Errorf("glob %q must be a relative path pattern", g)
	}
	_, err := globRegexp(g)
	return err
}

// Change is the before/after state of one unit touched by a packet.
type Change struct {
	Path         string
	Before       string
	After        string
	BeforeExists bool
	AfterExists  bool
}

// Violation is a contract breach reported as a structured error code.
type Violation struct {
	Code string
	ID   string
}

func (v Violation) ErrorCode() string {
	if v.ID == "" {
		return v.Code
	}
	return v.Code + ":" + CodeID(v.ID)
}

const (
	CodeMustChangeUnmet  = "MUST_CHANGE_UNMET"
	CodeMustNotHit       = "MUST_NOT_HIT"
	CodeInvariantBroken  = "INVARIANT_BROKEN"
	CodeContractInvalid  = "CONTRACT_INVALID"
	CodeGateSideEffect   = "GATE_SIDE_EFFECT_REVERTED"
	CodeByproductCleaned = "GATE_BYPRODUCT_CLEANED"
)

// CheckMustNot returns hard-deny violations over the packet delta.
func (c *Compiled) CheckMustNot(changes []Change) []Violation {
	var out []Violation
	for _, m := range c.MustNot {
		re := c.mustNotRe[m.ID]
		for _, ch := range changes {
			if m.PathGlob != "" && !MatchGlob(m.PathGlob, ch.Path) {
				continue
			}
			if re == nil {
				out = append(out, Violation{Code: CodeMustNotHit, ID: m.ID})
				break
			}
			if slicesAny(AddedLines(ch.Before, ch.After), re.MatchString) {
				out = append(out, Violation{Code: CodeMustNotHit, ID: m.ID})
				break
			}
		}
	}
	return out
}

// CheckMustChange returns unmet must_change items.
func (c *Compiled) CheckMustChange(changes []Change) []Violation {
	var out []Violation
	for _, m := range c.MustChange {
		want := normalize(m.Path)
		met := false
		for _, ch := range changes {
			if normalize(ch.Path) != want || ch.Before == ch.After && ch.BeforeExists == ch.AfterExists {
				continue
			}
			if re := c.mustChangeRe[m.ID]; re != nil && !re.MatchString(ch.After) {
				continue
			}
			met = true
			break
		}
		if !met {
			out = append(out, Violation{Code: CodeMustChangeUnmet, ID: m.ID})
		}
	}
	return out
}

// Snapshot resolves the before/after content of every unit in scope.
type Snapshot interface {
	// Units lists units (paths or section ids) that may match invariant paths.
	Units() []string
	Before(unit string) string
	After(unit string) string
}

// CheckInvariants returns broken invariants.
func (c *Compiled) CheckInvariants(s Snapshot) []Violation {
	var out []Violation
	units := s.Units()
	for _, inv := range c.Invariants {
		re := c.invariantRe[inv.ID]
		before, after := 0, 0
		for _, u := range units {
			if !matchAny(inv.Paths, u) {
				continue
			}
			before += len(re.FindAllStringIndex(s.Before(u), -1))
			after += len(re.FindAllStringIndex(s.After(u), -1))
		}
		ok := true
		switch inv.Mode {
		case InvariantPreserve, "":
			ok = after == before
		case InvariantNonDecreasing:
			ok = after >= before
		case InvariantExact:
			ok = after == inv.Expected
		}
		if !ok {
			out = append(out, Violation{Code: CodeInvariantBroken, ID: inv.ID})
		}
	}
	return out
}

// AddedLines returns the lines of after that are not accounted for by before,
// using multiset line difference (moved lines are not reported as added).
func AddedLines(before, after string) []string {
	counts := map[string]int{}
	for _, l := range splitLines(before) {
		counts[l]++
	}
	var added []string
	for _, l := range splitLines(after) {
		if counts[l] > 0 {
			counts[l]--
			continue
		}
		added = append(added, l)
	}
	return added
}

// LineDelta returns added+removed line counts using multiset difference.
func LineDelta(before, after string) int {
	return len(AddedLines(before, after)) + len(AddedLines(after, before))
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}

func slicesAny(lines []string, pred func(string) bool) bool {
	for _, l := range lines {
		if pred(l) {
			return true
		}
	}
	return false
}

func matchAny(globs []string, unit string) bool {
	for _, g := range globs {
		if MatchGlob(g, unit) {
			return true
		}
	}
	return false
}

func normalize(p string) string {
	p = path.Clean(strings.ReplaceAll(strings.TrimSpace(p), "\\", "/"))
	return strings.TrimPrefix(p, "./")
}

// MatchGlob matches a slash-separated path. "*" and "?" stay within one
// segment, "**" spans segments, and a pattern without "/" matches any single
// segment (so "__pycache__" or "*.pyc" match at any depth).
func MatchGlob(glob, p string) bool {
	p = normalize(p)
	glob = strings.TrimSpace(glob)
	if !strings.Contains(glob, "/") {
		for _, seg := range strings.Split(p, "/") {
			if ok, _ := path.Match(glob, seg); ok {
				return true
			}
		}
		return false
	}
	re, err := globRegexp(strings.TrimSuffix(glob, "/"))
	if err != nil {
		return false
	}
	if re.MatchString(p) {
		return true
	}
	// A directory glob also matches everything beneath it.
	dirRe, err := globRegexp(strings.TrimSuffix(glob, "/") + "/**")
	return err == nil && dirRe.MatchString(p)
}

func globRegexp(glob string) (*regexp.Regexp, error) {
	var sb strings.Builder
	sb.WriteString("^")
	for i := 0; i < len(glob); i++ {
		ch := glob[i]
		switch {
		case ch == '*' && i+1 < len(glob) && glob[i+1] == '*':
			i++
			if i+1 < len(glob) && glob[i+1] == '/' {
				i++
				sb.WriteString("(?:.*/)?")
			} else {
				sb.WriteString(".*")
			}
		case ch == '*':
			sb.WriteString("[^/]*")
		case ch == '?':
			sb.WriteString("[^/]")
		default:
			sb.WriteString(regexp.QuoteMeta(string(ch)))
		}
	}
	sb.WriteString("$")
	return regexp.Compile(sb.String())
}
