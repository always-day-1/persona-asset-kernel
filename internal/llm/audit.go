package llm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	// SliceAuditAttached marks a call whose prompt included source code slices
	// with a verifiable manifest digest and truncation state.
	SliceAuditAttached = "attached"
	// SliceAuditNotApplicable marks a call that did not include source slices
	// (e.g. document editing, planning without code slices, or new-file creation).
	SliceAuditNotApplicable = "not_applicable"
)

var sha256HexPattern = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// SliceAuditEntry describes one source slice actually fed into an inner-LLM call.
// Only coordinates, truncation state, and SHA-256 digests are recorded; source
// text is never stored.
type SliceAuditEntry struct {
	Path        string `json:"path"`
	Mode        string `json:"mode,omitempty"`
	StartLine   int    `json:"start_line,omitempty"`
	EndLine     int    `json:"end_line,omitempty"`
	Truncated   bool   `json:"truncated"`
	SliceSHA256 string `json:"slice_sha256"`
}

// TraceAudit binds input slice manifest metadata and final artifact digest to
// every trace record written for an inner-LLM call.
//
// The first five fields are the original per-call contract and keep their
// digest algorithm. The input-manifest fields extend it: raw_slice_manifest
// covers the slices cut from each file version before budget trimming, and
// effective_slice_manifest covers exactly the bytes that reached the model.
type TraceAudit struct {
	SliceAudit          string            `json:"slice_audit"`
	SliceManifestSHA256 string            `json:"slice_manifest_sha256"`
	SliceCount          int               `json:"slice_count"`
	AnyTruncated        bool              `json:"any_truncated"`
	Slices              []SliceAuditEntry `json:"-"`
	ArtifactSHA256      string            `json:"artifact_sha256"`

	RawSliceManifestSHA256       string        `json:"raw_slice_manifest_sha256"`
	EffectiveSliceManifestSHA256 string        `json:"effective_slice_manifest_sha256"`
	TruncationReason             string        `json:"truncation_reason"`
	Witness                      *InputWitness `json:"-"`
}

// SHA256Hex returns the lowercase 64-character hex SHA-256 digest of b.
func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ValidSHA256Hex reports whether s is a 64-character hexadecimal SHA-256 digest.
func ValidSHA256Hex(s string) bool {
	return sha256HexPattern.MatchString(strings.TrimSpace(s))
}

func normalizeSHA256Hex(s string) string {
	s = strings.TrimSpace(s)
	if !sha256HexPattern.MatchString(s) {
		return ""
	}
	return strings.ToLower(s)
}

// NotApplicableSliceAudit returns an explicit TraceAudit for calls without source slices.
func NotApplicableSliceAudit() TraceAudit {
	return TraceAudit{
		SliceAudit:          SliceAuditNotApplicable,
		SliceManifestSHA256: "",
		SliceCount:          0,
		AnyTruncated:        false,
	}
}

// ComputeSliceManifestSHA256 returns the deterministic SHA-256 digest of a
// canonically sorted slice manifest. Returns "" when entries is empty.
func ComputeSliceManifestSHA256(entries []SliceAuditEntry) string {
	if len(entries) == 0 {
		return ""
	}
	norm := make([]SliceAuditEntry, len(entries))
	for i, e := range entries {
		norm[i] = SliceAuditEntry{
			Path:        strings.TrimSpace(e.Path),
			Mode:        strings.TrimSpace(e.Mode),
			StartLine:   e.StartLine,
			EndLine:     e.EndLine,
			Truncated:   e.Truncated,
			SliceSHA256: normalizeSHA256Hex(e.SliceSHA256),
		}
	}
	sort.Slice(norm, func(i, j int) bool {
		if norm[i].Path != norm[j].Path {
			return norm[i].Path < norm[j].Path
		}
		if norm[i].StartLine != norm[j].StartLine {
			return norm[i].StartLine < norm[j].StartLine
		}
		if norm[i].EndLine != norm[j].EndLine {
			return norm[i].EndLine < norm[j].EndLine
		}
		if norm[i].Mode != norm[j].Mode {
			return norm[i].Mode < norm[j].Mode
		}
		if norm[i].SliceSHA256 != norm[j].SliceSHA256 {
			return norm[i].SliceSHA256 < norm[j].SliceSHA256
		}
		return !norm[i].Truncated && norm[j].Truncated
	})
	raw, err := json.Marshal(norm)
	if err != nil {
		return ""
	}
	return SHA256Hex(raw)
}

// BuildSliceAudit constructs a normalized TraceAudit from actual input slices.
// When entries is empty, it returns SliceAuditNotApplicable.
func BuildSliceAudit(entries []SliceAuditEntry, extraTruncated bool) TraceAudit {
	if len(entries) == 0 {
		return NotApplicableSliceAudit()
	}
	copied := make([]SliceAuditEntry, len(entries))
	copy(copied, entries)
	anyTrunc := extraTruncated
	for _, e := range copied {
		if e.Truncated {
			anyTrunc = true
			break
		}
	}
	return TraceAudit{
		SliceAudit:          SliceAuditAttached,
		SliceManifestSHA256: ComputeSliceManifestSHA256(copied),
		SliceCount:          len(copied),
		AnyTruncated:        anyTrunc,
		Slices:              copied,
	}
}

// NormalizeTraceAudit enforces the trace audit invariants:
//   - slice_audit is strictly "attached" or "not_applicable"
//   - "attached" requires a valid 64-hex slice_manifest_sha256 and slice_count > 0
//   - "not_applicable" clears slice_manifest_sha256, slice_count, and any_truncated
//   - artifact_sha256 is accepted only when it is a valid 64-hex digest
//   - input-manifest fields are recomputed from the witness when present,
//     otherwise accepted only as 64-hex digests / known reason tokens
func NormalizeTraceAudit(ta TraceAudit) TraceAudit {
	out := normalizeSliceFields(ta)
	out.ArtifactSHA256 = normalizeSHA256Hex(ta.ArtifactSHA256)
	if ta.Witness != nil && len(ta.Witness.Entries) > 0 {
		out.RawSliceManifestSHA256 = ComputeRawSliceManifestSHA256(ta.Witness.Entries)
		out.EffectiveSliceManifestSHA256 = ComputeEffectiveSliceManifestSHA256(ta.Witness.Entries)
		out.TruncationReason = AggregateTruncationReason(ta.Witness.Entries)
	} else {
		out.RawSliceManifestSHA256 = normalizeSHA256Hex(ta.RawSliceManifestSHA256)
		out.EffectiveSliceManifestSHA256 = normalizeSHA256Hex(ta.EffectiveSliceManifestSHA256)
		out.TruncationReason = normalizeTruncationReason(ta.TruncationReason)
	}
	out.Witness = ta.Witness
	return out
}

func normalizeSliceFields(ta TraceAudit) TraceAudit {
	if len(ta.Slices) > 0 {
		return BuildSliceAudit(ta.Slices, ta.AnyTruncated)
	}
	mode := strings.ToLower(strings.TrimSpace(ta.SliceAudit))
	manifest := normalizeSHA256Hex(ta.SliceManifestSHA256)
	if mode == SliceAuditAttached && manifest != "" && ta.SliceCount > 0 {
		return TraceAudit{
			SliceAudit:          SliceAuditAttached,
			SliceManifestSHA256: manifest,
			SliceCount:          ta.SliceCount,
			AnyTruncated:        ta.AnyTruncated,
		}
	}
	return NotApplicableSliceAudit()
}

type traceAuditKey struct{}

// WithTraceAudit attaches trace audit metadata to ctx for downstream inner-LLM calls.
func WithTraceAudit(ctx context.Context, ta TraceAudit) context.Context {
	return context.WithValue(ctx, traceAuditKey{}, NormalizeTraceAudit(ta))
}

// TraceAuditFromContext extracts trace audit metadata from ctx when present.
func TraceAuditFromContext(ctx context.Context) (TraceAudit, bool) {
	if ctx == nil {
		return TraceAudit{}, false
	}
	ta, ok := ctx.Value(traceAuditKey{}).(TraceAudit)
	if !ok {
		return TraceAudit{}, false
	}
	return ta, true
}

func hasSliceAuditFields(ta TraceAudit) bool {
	return strings.TrimSpace(ta.SliceAudit) != "" ||
		len(ta.Slices) > 0 ||
		strings.TrimSpace(ta.SliceManifestSHA256) != "" ||
		ta.SliceCount > 0
}

// ResolveTraceAudit merges trace audit metadata from ctx and req (with req taking
// precedence) and normalizes it for trace serialization.
func ResolveTraceAudit(ctx context.Context, req CompletionRequest) TraceAudit {
	merged, _ := TraceAuditFromContext(ctx)
	if req.TraceAudit != nil {
		override := *req.TraceAudit
		if hasSliceAuditFields(override) {
			merged.SliceAudit = override.SliceAudit
			merged.SliceManifestSHA256 = override.SliceManifestSHA256
			merged.SliceCount = override.SliceCount
			merged.AnyTruncated = override.AnyTruncated
			merged.Slices = override.Slices
		}
		if strings.TrimSpace(override.ArtifactSHA256) != "" {
			merged.ArtifactSHA256 = override.ArtifactSHA256
		}
		if override.Witness != nil || strings.TrimSpace(override.EffectiveSliceManifestSHA256) != "" {
			merged.Witness = override.Witness
			merged.RawSliceManifestSHA256 = override.RawSliceManifestSHA256
			merged.EffectiveSliceManifestSHA256 = override.EffectiveSliceManifestSHA256
			merged.TruncationReason = override.TruncationReason
		}
	}
	return NormalizeTraceAudit(merged)
}

// ErrTraceDisabled is returned by the binding functions when
// ASSET_KERNEL_LLM_TRACE_FILE is unset. Kernels record the binding as
// "disabled"; explicit callers (review_receipt) treat it as an error.
var ErrTraceDisabled = errors.New("TRACE_DISABLED")

// BindTraceArtifact binds artifactSHA256 to all successful trace lines matching traceTag.
func BindTraceArtifact(traceTag, artifactSHA256 string) error {
	return BindTraceArtifacts([]string{traceTag}, artifactSHA256)
}

// BindTraceArtifacts strictly binds artifactSHA256 to all successful trace
// lines whose trace_tag is in traceTags. See BindTraceArtifactsCount.
func BindTraceArtifacts(traceTags []string, artifactSHA256 string) error {
	_, err := BindTraceArtifactsCount(traceTags, artifactSHA256)
	return err
}

// BindTraceArtifactsCount atomically binds artifactSHA256 to every successful
// trace line in $ASSET_KERNEL_LLM_TRACE_FILE whose trace_tag is in traceTags
// and returns how many lines now carry it. It fails when the digest or tag
// list is invalid, tracing is disabled (ErrTraceDisabled), the trace file is
// missing or unreadable, a trace line is corrupt, or no successful line ends
// up bound to the digest. Lines already bound to another digest (an earlier
// run that reused the tag) are left untouched and not counted.
func BindTraceArtifactsCount(traceTags []string, artifactSHA256 string) (int, error) {
	return bindTraceArtifacts(traceTags, artifactSHA256, nil, false)
}

type attemptProof struct {
	id, tag                    string
	attempt                    int
	witness, request, response string
	success                    bool
}

func (t AttemptTally) BindTraceArtifacts(tags []string, digest string, required bool) error {
	if !required && len(t.proofs) == 0 {
		return BindTraceArtifacts(tags, digest)
	}
	if t.Total == 0 || len(t.proofs) != t.Total || t.Total-t.Failed != len(tags) {
		return errors.New("TRACE_BIND_INCOMPLETE_ATTEMPTS")
	}
	proofs := make(map[string]attemptProof, t.Total)
	for _, proof := range t.proofs {
		if _, found := proofs[proof.id]; found {
			return errors.New("TRACE_BIND_DUPLICATE_ATTEMPT")
		}
		proofs[proof.id] = proof
	}
	_, err := bindTraceArtifacts(tags, digest, proofs, true)
	return err
}

func BindRequiredTraceArtifacts(tags []string, digest string) error {
	_, err := bindTraceArtifacts(tags, digest, nil, true)
	return err
}

// TraceBindingKind marks an append-only artifact binding line. Binding lines
// never carry attempt_status, so attempt readers skip them.
const TraceBindingKind = "artifact_binding"

// traceBinding is one append-only binding line: it binds artifact_sha256 to
// the successful attempt lines it lists by 1-based line number.
type traceBinding struct {
	Kind           string   `json:"kind"`
	TS             string   `json:"ts"`
	TraceTags      []string `json:"trace_tags"`
	ArtifactSHA256 string   `json:"artifact_sha256"`
	Lines          []int    `json:"lines"`
	AttemptIDs     []string `json:"attempt_ids,omitempty"`
}

// TraceRecord is one attempt line of the trace with the artifact digest it
// is bound to: its own artifact_sha256 when written bound, otherwise the
// first later artifact_binding line that lists it.
type TraceRecord struct {
	Line     int
	Fields   map[string]any
	Artifact string
}

// ParseTrace splits trace bytes into attempt records and resolves their
// append-only bindings. Corrupt lines and bindings that reference a missing
// or non-attempt line are errors.
func ParseTrace(raw []byte) ([]TraceRecord, error) {
	lines := bytes.Split(raw, []byte("\n"))
	var records []TraceRecord
	byLine := map[int]int{}
	for i, line := range lines {
		if i == len(lines)-1 && len(line) == 0 {
			continue
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal(trimmed, &rec); err != nil || rec == nil {
			return nil, fmt.Errorf("TRACE_BIND_CORRUPT_LINE: line %d", i+1)
		}
		if _, attempt := rec["attempt_status"]; !attempt && rec["kind"] == TraceBindingKind {
			var binding traceBinding
			if err := json.Unmarshal(trimmed, &binding); err != nil {
				return nil, fmt.Errorf("TRACE_BIND_CORRUPT_LINE: line %d", i+1)
			}
			digest := normalizeSHA256Hex(binding.ArtifactSHA256)
			if digest == "" || len(binding.Lines) == 0 {
				return nil, fmt.Errorf("TRACE_BIND_CORRUPT_LINE: line %d", i+1)
			}
			for _, target := range binding.Lines {
				index, ok := byLine[target]
				if !ok || target >= i+1 {
					return nil, fmt.Errorf("TRACE_BIND_CORRUPT_LINE: line %d", i+1)
				}
				if records[index].Artifact == "" {
					records[index].Artifact = digest
				}
			}
			continue
		}
		own, _ := rec["artifact_sha256"].(string)
		byLine[i+1] = len(records)
		records = append(records, TraceRecord{Line: i + 1, Fields: rec, Artifact: normalizeSHA256Hex(own)})
	}
	return records, nil
}

func bindTraceArtifacts(traceTags []string, artifactSHA256 string, proofs map[string]attemptProof, required bool) (int, error) {
	digest := normalizeSHA256Hex(artifactSHA256)
	if digest == "" {
		return 0, errors.New("TRACE_BIND_INVALID: artifact_sha256 must be a 64-character hex SHA-256 digest")
	}
	tagSet := make(map[string]bool, len(traceTags))
	var tags []string
	for _, input := range traceTags {
		tag := strings.TrimSpace(input)
		if tag == "" || tagSet[tag] {
			return 0, errors.New("TRACE_BIND_INVALID: empty or duplicate trace_tag")
		}
		tagSet[tag] = true
		tags = append(tags, tag)
	}
	if len(tagSet) == 0 {
		return 0, errors.New("TRACE_BIND_INVALID: no trace_tags to bind")
	}
	tracePath := strings.TrimSpace(os.Getenv(TraceFileEnv))
	if tracePath == "" {
		if required {
			return 0, ErrTraceRequired
		}
		return 0, ErrTraceDisabled
	}
	if required && !WitnessEnabled() {
		return 0, ErrWitnessRequired
	}
	// The lock only serializes this read-verify-append against other
	// writers; existing lines are never rewritten.
	lock, err := lockTrace(tracePath)
	if err != nil {
		return 0, fmt.Errorf("TRACE_BIND_READ_FAILED: %w", err)
	}
	defer lock.Close()
	raw, err := readPrivate(tracePath)
	if err != nil {
		return 0, fmt.Errorf("TRACE_BIND_READ_FAILED: %w", err)
	}
	if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		return 0, errors.New("TRACE_BIND_CORRUPT_LINE: incomplete trace")
	}
	records, err := ParseTrace(raw)
	if err != nil {
		return 0, err
	}
	matched := 0
	bound := make(map[string]bool)
	seen := make(map[string]bool)
	attempts := make(map[string]int)
	var newLines []int
	var newIDs []string
	for _, record := range records {
		rec := record.Fields
		tag, _ := rec["trace_tag"].(string)
		id, _ := rec["attempt_id"].(string)
		proof, expected := proofs[id]
		if proofs != nil {
			if !expected {
				continue
			}
		} else if !tagSet[tag] {
			continue
		}
		if required || rec["audit_required"] == true {
			if seen[id] || !verifyAttempt(rec, proof, expected) {
				return 0, errors.New("TRACE_BIND_INVALID_ATTEMPT")
			}
			seen[id] = true
			attempts[tag]++
			if rec["attempt"] != float64(attempts[tag]) {
				return 0, errors.New("TRACE_BIND_INCOMPLETE_ATTEMPTS")
			}
			if bound[tag] {
				return 0, errors.New("TRACE_BIND_AMBIGUOUS_ATTEMPT")
			}
		}
		if !traceLineSucceeded(rec) || !tagSet[tag] {
			continue
		}
		switch record.Artifact {
		case digest:
			bound[tag] = true
			matched++
			continue
		case "":
		default:
			// Bound by an earlier run that reused the tag: never rebind history.
			continue
		}
		newLines = append(newLines, record.Line)
		if id != "" {
			newIDs = append(newIDs, id)
		}
		bound[tag] = true
		matched++
	}
	if proofs != nil && len(seen) != len(proofs) {
		return 0, errors.New("TRACE_BIND_INCOMPLETE_ATTEMPTS")
	}
	if len(bound) != len(tagSet) {
		return 0, errors.New("TRACE_BIND_NO_MATCH: missing successful trace for at least one tag")
	}
	if len(newLines) == 0 {
		return matched, nil
	}
	line, err := json.Marshal(traceBinding{
		Kind: TraceBindingKind, TS: time.Now().UTC().Format(time.RFC3339Nano), TraceTags: tags,
		ArtifactSHA256: digest, Lines: newLines, AttemptIDs: newIDs,
	})
	if err != nil {
		return 0, fmt.Errorf("TRACE_BIND_ENCODE_FAILED: %w", err)
	}
	if err := appendTraceLocked(tracePath, append(line, '\n')); err != nil {
		return 0, fmt.Errorf("TRACE_BIND_WRITE_FAILED: %w", err)
	}
	return matched, nil
}

// traceLineSucceeded reports whether a trace line records a successful
// attempt. Lines written before attempt_status existed fall back to the
// absence of "error".
func traceLineSucceeded(rec map[string]any) bool {
	if st, ok := rec["attempt_status"].(string); ok {
		return st == AttemptStatusOK
	}
	_, hasErr := rec["error"]
	return !hasErr
}

// ResolveTraceRecords returns the attempt lines of a trace as field maps whose
// artifact_sha256 is the effective append-only binding. Binding lines are
// folded into the attempts they bind and are not returned.
func ResolveTraceRecords(raw []byte) ([]map[string]any, error) {
	records, err := ParseTrace(raw)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(records))
	for _, record := range records {
		fields := make(map[string]any, len(record.Fields))
		for key, value := range record.Fields {
			fields[key] = value
		}
		fields["artifact_sha256"] = record.Artifact
		out = append(out, fields)
	}
	return out, nil
}
