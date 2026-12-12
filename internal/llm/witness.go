package llm

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

// Input witness: an in-domain, per-attempt record of exactly what an inner-LLM
// call was fed. It is written only when ASSET_KERNEL_AUDIT_WITNESS_DIR is set
// (directories 0700, files 0600). Witness files and blobs never cross to L1
// and are never sent to the gateway; trace lines carry only witness_sha256.
//
// Layout:
//
//	<dir>/blobs/<sha256>                               content-addressed input bytes
//	<dir>/attempts/<tag-dir>/attempt-<n>-<id>.json     one record per HTTP attempt
//	<dir>/records/<kind>/<tag-dir>-<id>.json           artifact read-back records
const (
	WitnessDirEnv = "ASSET_KERNEL_AUDIT_WITNESS_DIR"
	WitnessSchema = "AssetKernelInputWitness.v1"
)

// Truncation reasons recorded per input entry (and aggregated on trace lines).
const (
	TruncationWindow          = "window"           // per-file keyword windowing
	TruncationBudgetTrimmed   = "budget_trimmed"   // cut by the total input budget
	TruncationBudgetExhausted = "budget_exhausted" // not sent at all
)

// InputModeOmitted marks a witness entry whose input was not sent at all.
const InputModeOmitted = "omitted"

// InputWitnessEntry records one input as it was actually sent in one attempt.
// Only coordinates and digests appear here; the bytes live in blobs.
type InputWitnessEntry struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
	// WorktreeFileSHA256 is the digest of the full source bytes at attempt time.
	WorktreeFileSHA256 string `json:"worktree_file_sha256"`
	SourceBytes        int    `json:"source_bytes"`
	SourceLines        int    `json:"source_lines"`
	// RawSliceSHA256 is the per-input slice before the total budget trim.
	RawSliceSHA256 string `json:"raw_slice_sha256"`
	RawBytes       int    `json:"raw_bytes"`
	// Effective* describe the bytes that reached the model.
	EffectiveStartLine   int      `json:"effective_start_line"`
	EffectiveEndLine     int      `json:"effective_end_line"`
	EffectiveBytes       int      `json:"effective_bytes"`
	EffectiveRanges      [][2]int `json:"effective_ranges,omitempty"`
	Truncated            bool     `json:"truncated"`
	BudgetTrimmed        bool     `json:"budget_trimmed"`
	TruncationReason     string   `json:"truncation_reason"`
	EffectiveSliceSHA256 string   `json:"effective_slice_sha256"`
}

// InputWitness carries the input manifest of a call plus the in-domain bytes
// needed to replay it. Blobs are keyed by their SHA-256 and persisted only
// when the witness directory is configured.
type InputWitness struct {
	Entries []InputWitnessEntry
	Blobs   map[string][]byte
}

// AddBlob registers data under its SHA-256 and returns the digest.
func (w *InputWitness) AddBlob(data []byte) string {
	sum := SHA256Hex(data)
	if w.Blobs == nil {
		w.Blobs = map[string][]byte{}
	}
	if _, ok := w.Blobs[sum]; !ok {
		w.Blobs[sum] = append([]byte(nil), data...)
	}
	return sum
}

// WitnessDir returns the configured in-domain witness directory ("" = off).
func WitnessDir() string {
	return strings.TrimSpace(os.Getenv(WitnessDirEnv))
}

// WitnessEnabled reports whether per-attempt input witnesses are persisted.
func WitnessEnabled() bool { return WitnessDir() != "" }

var truncationReasonPattern = regexp.MustCompile(`^[a-z_]+(,[a-z_]+)*$`)

// ComputeRawSliceManifestSHA256 digests the pre-trim input set: which file
// version was read and which slice was cut from it before budget trimming.
func ComputeRawSliceManifestSHA256(entries []InputWitnessEntry) string {
	if len(entries) == 0 {
		return ""
	}
	type rawItem struct {
		Path               string `json:"path"`
		Mode               string `json:"mode"`
		WorktreeFileSHA256 string `json:"worktree_file_sha256"`
		SourceBytes        int    `json:"source_bytes"`
		RawSliceSHA256     string `json:"raw_slice_sha256"`
		RawBytes           int    `json:"raw_bytes"`
	}
	items := make([]rawItem, 0, len(entries))
	for _, e := range entries {
		items = append(items, rawItem{
			Path:               strings.TrimSpace(e.Path),
			Mode:               strings.TrimSpace(e.Mode),
			WorktreeFileSHA256: normalizeSHA256Hex(e.WorktreeFileSHA256),
			SourceBytes:        e.SourceBytes,
			RawSliceSHA256:     normalizeSHA256Hex(e.RawSliceSHA256),
			RawBytes:           e.RawBytes,
		})
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Path != items[j].Path {
			return items[i].Path < items[j].Path
		}
		return items[i].Mode < items[j].Mode
	})
	raw, err := json.Marshal(items)
	if err != nil {
		return ""
	}
	return SHA256Hex(raw)
}

// ComputeEffectiveSliceManifestSHA256 digests exactly the inputs that reached
// the model after windowing and budget trimming; omitted inputs are excluded.
func ComputeEffectiveSliceManifestSHA256(entries []InputWitnessEntry) string {
	type effItem struct {
		Path                 string   `json:"path"`
		EffectiveStartLine   int      `json:"effective_start_line"`
		EffectiveEndLine     int      `json:"effective_end_line"`
		EffectiveBytes       int      `json:"effective_bytes"`
		EffectiveRanges      [][2]int `json:"effective_ranges"`
		TruncationReason     string   `json:"truncation_reason"`
		EffectiveSliceSHA256 string   `json:"effective_slice_sha256"`
	}
	items := make([]effItem, 0, len(entries))
	for _, e := range entries {
		if e.Mode == InputModeOmitted {
			continue
		}
		ranges := e.EffectiveRanges
		if ranges == nil {
			ranges = [][2]int{}
		}
		items = append(items, effItem{
			Path:                 strings.TrimSpace(e.Path),
			EffectiveStartLine:   e.EffectiveStartLine,
			EffectiveEndLine:     e.EffectiveEndLine,
			EffectiveBytes:       e.EffectiveBytes,
			EffectiveRanges:      ranges,
			TruncationReason:     e.TruncationReason,
			EffectiveSliceSHA256: normalizeSHA256Hex(e.EffectiveSliceSHA256),
		})
	}
	if len(items) == 0 {
		return ""
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Path != items[j].Path {
			return items[i].Path < items[j].Path
		}
		return items[i].EffectiveStartLine < items[j].EffectiveStartLine
	})
	raw, err := json.Marshal(items)
	if err != nil {
		return ""
	}
	return SHA256Hex(raw)
}

// AggregateTruncationReason returns the sorted, de-duplicated reasons of all
// entries joined by "," ("" when nothing was cut).
func AggregateTruncationReason(entries []InputWitnessEntry) string {
	set := map[string]bool{}
	for _, e := range entries {
		for _, r := range strings.Split(e.TruncationReason, ",") {
			if r = strings.TrimSpace(r); r != "" {
				set[r] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for r := range set {
		out = append(out, r)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func normalizeTruncationReason(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 96 || !truncationReasonPattern.MatchString(s) {
		return ""
	}
	return s
}

var tagDirUnsafe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// witnessTagDir maps a trace tag to a single safe path component that cannot
// be "." or ".." and stays unique per tag.
func witnessTagDir(tag string) string {
	clean := tagDirUnsafe.ReplaceAllString(strings.TrimSpace(tag), "_")
	if len(clean) > 80 {
		clean = clean[:80]
	}
	return SHA256Hex([]byte(tag))[:12] + "-" + clean
}

func ensurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(filepath.Clean(dir))
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() || !info.IsDir() || info.Mode().Perm() != 0o700 {
		return errors.New("witness directory must be private with mode 0700")
	}
	return nil
}

func writePrivateFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := ensurePrivateDir(dir); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".witness-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := errors.Join(tmp.Sync(), tmp.Close()); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	linkErr := os.Link(tmpPath, path)
	if err := os.Remove(tmpPath); err != nil {
		return err
	}
	if linkErr != nil {
		return linkErr
	}
	return syncDirectory(dir)
}

// writeWitnessBlobs persists content-addressed blobs, verifying any existing
// blob instead of overwriting it.
func writeWitnessBlobs(dir string, blobs map[string][]byte) error {
	if err := ensurePrivateDir(dir); err != nil {
		return err
	}
	if err := ensurePrivateDir(filepath.Join(dir, "blobs")); err != nil {
		return err
	}
	for sum, data := range blobs {
		if SHA256Hex(data) != sum {
			return fmt.Errorf("blob digest mismatch for %s", sum)
		}
		path := filepath.Join(dir, "blobs", sum)
		if existing, err := readPrivate(path); err == nil {
			if SHA256Hex(existing) != sum {
				return fmt.Errorf("existing blob %s is corrupt", sum)
			}
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := writePrivateFileAtomic(path, data); err != nil {
			if !errors.Is(err, os.ErrExist) {
				return err
			}
			if existing, err := readPrivate(path); err != nil || SHA256Hex(existing) != sum {
				return errors.New("cannot verify concurrent blob")
			}
		}
	}
	return nil
}

// attemptWitness is the per-attempt witness record. Prompt bytes are stored
// as blobs so request_sha256 can be recomputed in-domain.
type attemptWitness struct {
	Schema                       string              `json:"schema"`
	AttemptID                    string              `json:"attempt_id"`
	TS                           string              `json:"ts"`
	TraceTag                     string              `json:"trace_tag"`
	Attempt                      int                 `json:"attempt"`
	Pool                         string              `json:"pool"`
	Model                        string              `json:"model"`
	Kind                         string              `json:"kind"`
	MaxTokens                    int                 `json:"max_tokens"`
	SystemPromptSHA256           string              `json:"system_prompt_sha256"`
	UserPromptSHA256             string              `json:"user_prompt_sha256"`
	UserPromptBytes              int                 `json:"user_prompt_bytes"`
	SliceAudit                   string              `json:"slice_audit"`
	SliceManifestSHA256          string              `json:"slice_manifest_sha256"`
	SliceCount                   int                 `json:"slice_count"`
	AnyTruncated                 bool                `json:"any_truncated"`
	RawSliceManifestSHA256       string              `json:"raw_slice_manifest_sha256"`
	EffectiveSliceManifestSHA256 string              `json:"effective_slice_manifest_sha256"`
	TruncationReason             string              `json:"truncation_reason"`
	Inputs                       []InputWitnessEntry `json:"inputs"`
}

type attemptWitnessInput struct {
	id        string
	tag       string
	attempt   int
	pool      string
	model     string
	kind      string
	maxTokens int
	req       CompletionRequest
	audit     TraceAudit
}

// prepareAttemptWitness persists the call-level blobs (inputs and prompts)
// once per Complete call.
func prepareAttemptWitness(dir string, req CompletionRequest, audit TraceAudit) error {
	blobs := map[string][]byte{}
	if audit.Witness != nil {
		for k, v := range audit.Witness.Blobs {
			blobs[k] = v
		}
	}
	blobs[SHA256Hex([]byte(req.SystemPrompt))] = []byte(req.SystemPrompt)
	blobs[SHA256Hex([]byte(req.UserPrompt))] = []byte(req.UserPrompt)
	return writeWitnessBlobs(dir, blobs)
}

// writeAttemptWitness writes one witness record and returns the SHA-256 of
// the exact bytes written.
func writeAttemptWitness(dir string, in attemptWitnessInput) (string, error) {
	var entries []InputWitnessEntry
	if in.audit.Witness != nil {
		entries = append(entries, in.audit.Witness.Entries...)
	}
	if entries == nil {
		entries = []InputWitnessEntry{}
	}
	rec := attemptWitness{
		Schema:                       WitnessSchema,
		AttemptID:                    in.id,
		TS:                           time.Now().UTC().Format(time.RFC3339Nano),
		TraceTag:                     in.tag,
		Attempt:                      in.attempt,
		Pool:                         in.pool,
		Model:                        in.model,
		Kind:                         in.kind,
		MaxTokens:                    in.maxTokens,
		SystemPromptSHA256:           SHA256Hex([]byte(in.req.SystemPrompt)),
		UserPromptSHA256:             SHA256Hex([]byte(in.req.UserPrompt)),
		UserPromptBytes:              len(in.req.UserPrompt),
		SliceAudit:                   in.audit.SliceAudit,
		SliceManifestSHA256:          in.audit.SliceManifestSHA256,
		SliceCount:                   in.audit.SliceCount,
		AnyTruncated:                 in.audit.AnyTruncated,
		RawSliceManifestSHA256:       in.audit.RawSliceManifestSHA256,
		EffectiveSliceManifestSHA256: in.audit.EffectiveSliceManifestSHA256,
		TruncationReason:             in.audit.TruncationReason,
		Inputs:                       entries,
	}
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return "", err
	}
	raw = append(raw, '\n')
	if err := ensurePrivateDir(filepath.Join(dir, "attempts")); err != nil {
		return "", err
	}
	path := attemptWitnessPath(dir, in.tag, in.attempt, in.id)
	if err := writePrivateFileAtomic(path, raw); err != nil {
		return "", err
	}
	return SHA256Hex(raw), nil
}

func attemptWitnessPath(dir, tag string, attempt int, id string) string {
	name := fmt.Sprintf("attempt-%d-%s.json", attempt, id)
	return filepath.Join(dir, "attempts", witnessTagDir(tag), name)
}

func checkWitnessInputs(audit TraceAudit) error {
	count := 0
	if audit.Witness != nil {
		for _, input := range audit.Witness.Entries {
			source, ok := audit.Witness.Blobs[input.WorktreeFileSHA256]
			if !ok || len(source) != input.SourceBytes || SHA256Hex(source) != input.WorktreeFileSHA256 {
				return errors.New("AUDIT_WITNESS_INPUT_MISSING")
			}
			if input.Mode != InputModeOmitted {
				count++
			}
		}
	}
	if audit.SliceAudit == SliceAuditAttached && count != audit.SliceCount {
		return errors.New("AUDIT_WITNESS_INPUT_MISSING")
	}
	return nil
}

var attemptIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

func verifyAttempt(rec map[string]any, expected attemptProof, exact bool) bool {
	id, _ := rec["attempt_id"].(string)
	tag, _ := rec["trace_tag"].(string)
	attempt, _ := rec["attempt"].(float64)
	witness, _ := rec["witness_sha256"].(string)
	success := rec["attempt_status"] == AttemptStatusOK
	if !attemptIDPattern.MatchString(id) || rec["audit_required"] != true || !WitnessEnabled() ||
		attempt < 1 || attempt > 3 || float64(int(attempt)) != attempt || !ValidSHA256Hex(witness) ||
		(!success && rec["attempt_status"] != AttemptStatusError) || success != (rec["error"] == nil) {
		return false
	}
	if exact && (expected.tag != tag || expected.attempt != int(attempt) || expected.success != success ||
		expected.witness != witness || expected.request != rec["request_sha256"] || expected.response != rec["response_sha256"]) {
		return false
	}
	dir := WitnessDir()
	raw, err := readPrivate(attemptWitnessPath(dir, tag, int(attempt), id))
	if err != nil || SHA256Hex(raw) != witness {
		return false
	}
	var stored attemptWitness
	if json.Unmarshal(raw, &stored) != nil || stored.Schema != WitnessSchema || stored.AttemptID != id ||
		stored.TraceTag != tag || stored.Attempt != int(attempt) || stored.SliceManifestSHA256 != rec["slice_manifest_sha256"] ||
		stored.RawSliceManifestSHA256 != rec["raw_slice_manifest_sha256"] ||
		stored.EffectiveSliceManifestSHA256 != rec["effective_slice_manifest_sha256"] {
		return false
	}
	digests := []string{stored.SystemPromptSHA256, stored.UserPromptSHA256}
	for _, input := range stored.Inputs {
		digests = append(digests, input.WorktreeFileSHA256)
	}
	for _, digest := range digests {
		if !sha256HexPattern.MatchString(digest) {
			return false
		}
		blob, err := readPrivate(filepath.Join(dir, "blobs", digest))
		if err != nil || SHA256Hex(blob) != digest {
			return false
		}
	}
	return true
}

var witnessKindPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// ErrWitnessDisabled is returned by WriteWitnessRecord when no witness
// directory is configured.
var ErrWitnessDisabled = errors.New("AUDIT_WITNESS_DISABLED")

// WriteWitnessRecord persists an in-domain record (e.g. artifact read-back)
// plus its blobs and returns the SHA-256 of the record bytes.
func WriteWitnessRecord(kind, tag string, rec any, blobs map[string][]byte) (string, error) {
	dir := WitnessDir()
	if dir == "" {
		return "", ErrWitnessDisabled
	}
	if !witnessKindPattern.MatchString(kind) {
		return "", fmt.Errorf("AUDIT_WITNESS_WRITE_FAILED: invalid record kind %q", kind)
	}
	if err := writeWitnessBlobs(dir, blobs); err != nil {
		return "", fmt.Errorf("AUDIT_WITNESS_WRITE_FAILED: %w", err)
	}
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return "", fmt.Errorf("AUDIT_WITNESS_WRITE_FAILED: %w", err)
	}
	raw = append(raw, '\n')
	id, err := newAuditID()
	if err != nil {
		return "", err
	}
	if err := ensurePrivateDir(filepath.Join(dir, "records")); err != nil {
		return "", fmt.Errorf("AUDIT_WITNESS_WRITE_FAILED: %w", err)
	}
	name := fmt.Sprintf("%s-%s.json", witnessTagDir(tag), id)
	if err := writePrivateFileAtomic(filepath.Join(dir, "records", kind, name), raw); err != nil {
		return "", fmt.Errorf("AUDIT_WITNESS_WRITE_FAILED: %w", err)
	}
	return SHA256Hex(raw), nil
}
