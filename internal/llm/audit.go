package llm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"sort"
	"strings"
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

// attemptProof is the in-memory digest proof of one recorded attempt. It is
// accumulated by the HTTP client and carried on CompletionResponse; the old
// append-only artifact binding resolver that consumed it was removed as dead
// infrastructure.
type attemptProof struct {
	id, tag                    string
	attempt                    int
	witness, request, response string
	success                    bool
}
