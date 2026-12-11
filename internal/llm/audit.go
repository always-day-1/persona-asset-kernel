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
	"path/filepath"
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
type TraceAudit struct {
	SliceAudit          string            `json:"slice_audit"`
	SliceManifestSHA256 string            `json:"slice_manifest_sha256"`
	SliceCount          int               `json:"slice_count"`
	AnyTruncated        bool              `json:"any_truncated"`
	Slices              []SliceAuditEntry `json:"-"`
	ArtifactSHA256      string            `json:"artifact_sha256"`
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
func NormalizeTraceAudit(ta TraceAudit) TraceAudit {
	art := normalizeSHA256Hex(ta.ArtifactSHA256)
	if len(ta.Slices) > 0 {
		out := BuildSliceAudit(ta.Slices, ta.AnyTruncated)
		out.ArtifactSHA256 = art
		return out
	}
	mode := strings.ToLower(strings.TrimSpace(ta.SliceAudit))
	manifest := normalizeSHA256Hex(ta.SliceManifestSHA256)
	if mode == SliceAuditAttached && manifest != "" && ta.SliceCount > 0 {
		return TraceAudit{
			SliceAudit:          SliceAuditAttached,
			SliceManifestSHA256: manifest,
			SliceCount:          ta.SliceCount,
			AnyTruncated:        ta.AnyTruncated,
			ArtifactSHA256:      art,
		}
	}
	return TraceAudit{
		SliceAudit:          SliceAuditNotApplicable,
		SliceManifestSHA256: "",
		SliceCount:          0,
		AnyTruncated:        false,
		ArtifactSHA256:      art,
	}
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
	}
	return NormalizeTraceAudit(merged)
}

// BindTraceArtifact binds artifactSHA256 to all successful trace lines matching traceTag.
func BindTraceArtifact(traceTag, artifactSHA256 string) error {
	if strings.TrimSpace(traceTag) == "" {
		return nil
	}
	return BindTraceArtifacts([]string{traceTag}, artifactSHA256)
}

// BindTraceArtifacts atomically binds artifactSHA256 to all successful trace lines
// in $ASSET_KERNEL_LLM_TRACE_FILE whose trace_tag is in traceTags.
func BindTraceArtifacts(traceTags []string, artifactSHA256 string) error {
	digest := normalizeSHA256Hex(artifactSHA256)
	if digest == "" {
		return errors.New("artifact_sha256 must be a 64-character hex SHA-256 digest")
	}
	tagSet := make(map[string]bool, len(traceTags))
	for _, t := range traceTags {
		if s := strings.TrimSpace(t); s != "" {
			tagSet[s] = true
		}
	}
	if len(tagSet) == 0 {
		return nil
	}
	tracePath := strings.TrimSpace(os.Getenv("ASSET_KERNEL_LLM_TRACE_FILE"))
	if tracePath == "" {
		return nil
	}

	traceMu.Lock()
	defer traceMu.Unlock()

	raw, err := os.ReadFile(tracePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	lines := bytes.Split(raw, []byte("\n"))
	changed := false
	var out bytes.Buffer
	for i, line := range lines {
		// Ignore the trailing empty element produced by a final newline.
		if i == len(lines)-1 && len(line) == 0 {
			continue
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal(trimmed, &rec); err == nil {
			tag, _ := rec["trace_tag"].(string)
			_, hasErr := rec["error"]
			if tagSet[tag] && !hasErr {
				if cur, _ := rec["artifact_sha256"].(string); cur != digest {
					rec["artifact_sha256"] = digest
					if updated, mErr := json.Marshal(rec); mErr == nil {
						out.Write(updated)
						out.WriteByte('\n')
						changed = true
						continue
					}
				}
			}
		}
		out.Write(line)
		out.WriteByte('\n')
	}
	if !changed {
		return nil
	}

	dir := filepath.Dir(tracePath)
	tmp, err := os.CreateTemp(dir, ".llm-trace-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp trace file: %w", err)
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if _, err := tmp.Write(out.Bytes()); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, tracePath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}
