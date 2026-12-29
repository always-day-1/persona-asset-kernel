// Command fixtureprovider is a deterministic, vendor-neutral JSON-state CLI
// reference fixture for CommandDocProvider black-box conformance tests.
//
// It lives strictly under testdata/ as a test fixture and reference contract
// example; platform-specific cloud document adapters remain out-of-tree.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const hardMaxPatchBytes = 65536

type fixtureState struct {
	DocID                string                      `json:"doc_id"`
	Title                string                      `json:"title"`
	DocType              string                      `json:"doc_type"`
	FolderID             string                      `json:"folder_id,omitempty"`
	RevisionSeq          int                         `json:"revision_seq"`
	RevisionPrefix       string                      `json:"revision_prefix,omitempty"`
	ConditionalWrite     bool                        `json:"conditional_write"`
	RevisionCheckedWrite bool                        `json:"revision_checked_write,omitempty"`
	Sections             []fixtureSection            `json:"sections"`
	Operations           map[string]recordedOp       `json:"operations,omitempty"`
}

type fixtureSection struct {
	SectionID string `json:"section_id"`
	Level     int    `json:"level"`
	Heading   string `json:"heading"`
	Anchor    string `json:"anchor,omitempty"`
	Protected bool   `json:"protected,omitempty"`
	CanPatch  *bool  `json:"can_patch,omitempty"`
	Content   string `json:"content"`
}

type recordedOp struct {
	DocID            string         `json:"doc_id"`
	SectionID        string         `json:"section_id"`
	ExpectedRevision string         `json:"expected_revision"`
	Mode             string         `json:"mode"`
	Content          string         `json:"content"`
	Result           map[string]any `json:"result"`
}

func (s *fixtureState) revision() string {
	prefix := s.RevisionPrefix
	if prefix == "" {
		prefix = "rev-opaque-"
	}
	return fmt.Sprintf("%s%04d", prefix, s.RevisionSeq)
}

func (s *fixtureState) effectiveProtected(sectionID string) bool {
	locked := false
	lockedLevel := 0
	for _, sec := range s.Sections {
		if locked && sec.Level <= lockedLevel {
			locked = false
		}
		if sec.Protected && !locked {
			locked = true
			lockedLevel = sec.Level
		}
		if sec.SectionID == sectionID {
			return locked
		}
	}
	return false
}

func writeEnvelope(v any) {
	_ = json.NewEncoder(os.Stdout).Encode(v)
}

func failEnvelope(code, msg string) {
	writeEnvelope(map[string]any{
		"ok":         false,
		"error_code": code,
		"error":      msg,
	})
}

func withStateLock(statePath string, fn func() error) error {
	lockPath := statePath + ".lock"
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }()
	return fn()
}

func loadState(path string) (*fixtureState, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var st fixtureState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	if st.Operations == nil {
		st.Operations = map[string]recordedOp{}
	}
	return &st, nil
}

func saveState(path string, st *fixtureState) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".fixture-state-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, path)
}

func sectionPayload(st *fixtureState, sec fixtureSection, omitCanPatch bool, fault string) map[string]any {
	content := sec.Content
	sourceBytes := len(content)
	blocks := []map[string]any{
		{"block_id": sec.SectionID, "kind": "heading"},
		{"block_id": sec.SectionID + "_body", "kind": "paragraph"},
	}
	complete := true
	truncated := false
	hasMore := false

	switch fault {
	case "excerpt_section":
		content = content + "\n<excerpt>truncated preview</excerpt>"
		sourceBytes = len(content)
	case "complete_truncated_section":
		complete = true
		truncated = true
	case "has_more_section":
		hasMore = true
	case "source_bytes_mismatch":
		sourceBytes = len(content) + 17
	case "block_id_mismatch":
		blocks[0]["block_id"] = "wrong_" + sec.SectionID
	case "duplicate_block_id":
		blocks = append(blocks, map[string]any{"block_id": sec.SectionID, "kind": "duplicate"})
	}

	out := map[string]any{
		"doc_id":       st.DocID,
		"section_id":   sec.SectionID,
		"revision":     st.revision(),
		"content":      content,
		"blocks":       blocks,
		"complete":     complete,
		"truncated":    truncated,
		"source_bytes": sourceBytes,
	}
	if hasMore {
		out["has_more"] = true
	}
	if !omitCanPatch && sec.CanPatch != nil {
		out["can_patch"] = *sec.CanPatch
	}
	return out
}

func main() {
	var (
		statePath            string
		readOnly             bool
		writeDisabledAtPatch bool
		noBatch              bool
		omitCanPatch         bool
		fault                string
	)
	flag.StringVar(&statePath, "state", "", "path to JSON fixture state file")
	flag.BoolVar(&readOnly, "read-only", false, "advertise read-only meta and return DOC_WRITE_DISABLED on doc_patch")
	flag.BoolVar(&writeDisabledAtPatch, "write-disabled-at-patch", false, "advertise conditional_write=true in meta but return DOC_WRITE_DISABLED on doc_patch")
	flag.BoolVar(&noBatch, "no-batch", false, "reject doc_read_snapshot with UNSUPPORTED_ACTION")
	flag.BoolVar(&omitCanPatch, "omit-can-patch", false, "omit can_patch from section snapshots (legacy adapter compatibility)")
	flag.StringVar(&fault, "fault", "", "optional fault injection mode for negative conformance tests")
	flag.Parse()

	if statePath == "" {
		statePath = os.Getenv("FIXTURE_STATE_FILE")
	}
	if statePath == "" {
		failEnvelope("DOC_PROVIDER_FAILED", "missing --state path")
		os.Exit(1)
	}

	var req struct {
		Action string         `json:"action"`
		Params map[string]any `json:"params"`
	}
	if err := json.NewDecoder(os.Stdin).Decode(&req); err != nil {
		failEnvelope("DOC_PROVIDER_INVALID_JSON", "invalid request json")
		os.Exit(1)
	}
	paramStr := func(key string) string {
		v, _ := req.Params[key].(string)
		return v
	}

	if err := withStateLock(statePath, func() error {
		st, err := loadState(statePath)
		if err != nil {
			failEnvelope("DOC_PROVIDER_FAILED", "cannot load fixture state")
			return err
		}
		handleAction(statePath, st, req.Action, paramStr, readOnly, writeDisabledAtPatch, noBatch, omitCanPatch, fault)
		return nil
	}); err != nil {
		os.Exit(1)
	}
}

func handleAction(
	statePath string,
	st *fixtureState,
	action string,
	paramStr func(string) string,
	readOnly, writeDisabledAtPatch, noBatch, omitCanPatch bool,
	fault string,
) {
	docID := paramStr("doc_id")
	if docID != st.DocID {
		failEnvelope("DOC_NOT_FOUND", "unknown document id")
		return
	}

	switch action {
	case "doc_meta":
		condWrite := st.ConditionalWrite
		revChecked := st.RevisionCheckedWrite
		if readOnly {
			condWrite = false
			revChecked = false
		} else if writeDisabledAtPatch {
			condWrite = true
		}
		writeEnvelope(map[string]any{
			"ok": true,
			"data": map[string]any{
				"doc_id":                 st.DocID,
				"title":                  st.Title,
				"doc_type":               st.DocType,
				"folder_id":              st.FolderID,
				"revision":               st.revision(),
				"conditional_write":      condWrite,
				"revision_checked_write": revChecked,
			},
		})
	case "doc_outline":
		expRev := paramStr("expected_revision")
		if expRev != "" && expRev != st.revision() {
			failEnvelope("DOC_BASE_CHANGED", "revision mismatch")
			return
		}
		outline := make([]map[string]any, 0, len(st.Sections))
		for i, sec := range st.Sections {
			heading := sec.Heading
			if fault == "excerpt_outline" {
				heading = "<excerpt>" + heading + "</excerpt>"
			}
			level := sec.Level
			if fault == "level_zero_outline" && i == len(st.Sections)-1 {
				level = 0
			}
			node := map[string]any{
				"section_id": sec.SectionID,
				"level":      level,
				"heading":    heading,
				"protected":  sec.Protected,
			}
			if sec.Anchor != "" {
				node["anchor"] = sec.Anchor
			}
			outline = append(outline, node)
		}
		if fault == "duplicate_section_id" && len(outline) > 0 {
			outline = append(outline, outline[0])
		}
		data := map[string]any{
			"doc_id":    st.DocID,
			"revision":  st.revision(),
			"complete":  true,
			"truncated": fault == "complete_truncated_outline",
			"outline":   outline,
		}
		writeEnvelope(map[string]any{"ok": true, "data": data})
	case "doc_read_section":
		expRev := paramStr("expected_revision")
		if expRev != "" && expRev != st.revision() {
			failEnvelope("DOC_BASE_CHANGED", "revision mismatch")
			return
		}
		sid := paramStr("section_id")
		for _, sec := range st.Sections {
			if sec.SectionID == sid {
				writeEnvelope(map[string]any{
					"ok":   true,
					"data": sectionPayload(st, sec, omitCanPatch, fault),
				})
				return
			}
		}
		failEnvelope("DOC_SECTION_NOT_FOUND", "unknown section id")
	case "doc_read_snapshot":
		if noBatch {
			failEnvelope("UNSUPPORTED_ACTION", "batch read not supported")
			return
		}
		if fault == "batch_transient_error" {
			failEnvelope("DOC_PROVIDER_FAILED", "transient batch read error")
			return
		}
		expRev := paramStr("expected_revision")
		if expRev != "" && expRev != st.revision() {
			failEnvelope("DOC_BASE_CHANGED", "revision mismatch")
			return
		}
		sections := make([]map[string]any, 0, len(st.Sections))
		for i, sec := range st.Sections {
			if fault == "batch_missing_section" && i == len(st.Sections)-1 {
				continue
			}
			secFault := ""
			if fault == "excerpt_section" || fault == "source_bytes_mismatch" || fault == "block_id_mismatch" {
				secFault = fault
			}
			sections = append(sections, sectionPayload(st, sec, omitCanPatch, secFault))
		}
		writeEnvelope(map[string]any{
			"ok": true,
			"data": map[string]any{
				"doc_id":    st.DocID,
				"revision":  st.revision(),
				"complete":  true,
				"truncated": fault == "complete_truncated_batch",
				"sections":  sections,
			},
		})
	case "doc_patch":
		sid := paramStr("section_id")
		expRev := paramStr("expected_revision")
		opID := paramStr("operation_id")
		mode := paramStr("mode")
		content := paramStr("content")
		if mode == "" {
			mode = "replace"
		}
		if mode != "replace" && mode != "append" {
			failEnvelope("DOC_PATCH_FAILED", "unsupported patch mode")
			return
		}
		if expRev == "" || strings.TrimSpace(opID) == "" {
			failEnvelope("DOC_OPERATION_REQUIRED", "expected_revision and operation_id are required")
			return
		}
		if readOnly || writeDisabledAtPatch {
			failEnvelope("DOC_WRITE_DISABLED", "adapter policy disables writes")
			return
		}
		if fault == "operation_conflict_uncertain_false" {
			writeEnvelope(map[string]any{
				"ok": true,
				"data": map[string]any{
					"doc_id":       docID,
					"section_id":   sid,
					"operation_id": opID,
					"applied":      false,
					"uncertain":    false,
					"error_code":   "DOC_OPERATION_CONFLICT",
				},
			})
			return
		}
		// Persistent opaque operation_id idempotency check (runs before live
		// revision check so replaying an already-committed operation_id returns
		// its originally acknowledged PatchResult).
		if prev, exists := st.Operations[opID]; exists {
			if prev.DocID == docID && prev.SectionID == sid &&
				prev.ExpectedRevision == expRev && prev.Mode == mode && prev.Content == content {
				writeEnvelope(map[string]any{"ok": true, "data": prev.Result})
				return
			}
			writeEnvelope(map[string]any{
				"ok": true,
				"data": map[string]any{
					"doc_id":       docID,
					"section_id":   sid,
					"operation_id": opID,
					"applied":      false,
					"uncertain":    true,
					"error_code":   "DOC_OPERATION_CONFLICT",
				},
			})
			return
		}
		if len(content) > hardMaxPatchBytes {
			failEnvelope("DOC_PATCH_TOO_LARGE", "content exceeds "+strconv.Itoa(hardMaxPatchBytes)+" bytes")
			return
		}
		if expRev != st.revision() {
			writeEnvelope(map[string]any{
				"ok": true,
				"data": map[string]any{
					"doc_id":       docID,
					"section_id":   sid,
					"operation_id": opID,
					"applied":      false,
					"uncertain":    false,
					"error_code":   "DOC_BASE_CHANGED",
				},
			})
			return
		}
		if st.effectiveProtected(sid) {
			failEnvelope("DOC_SECTION_PROTECTED", "section is protected")
			return
		}
		targetIdx := -1
		for i, sec := range st.Sections {
			if sec.SectionID == sid {
				targetIdx = i
				break
			}
		}
		if targetIdx < 0 {
			failEnvelope("DOC_SECTION_NOT_FOUND", "unknown section id")
			return
		}
		if st.Sections[targetIdx].CanPatch != nil && !*st.Sections[targetIdx].CanPatch {
			writeEnvelope(map[string]any{
				"ok": true,
				"data": map[string]any{
					"doc_id":       docID,
					"section_id":   sid,
					"operation_id": opID,
					"applied":      false,
					"uncertain":    false,
					"error_code":   "DOC_BLOCK_UNSUPPORTED",
				},
			})
			return
		}
		if mode == "append" {
			st.Sections[targetIdx].Content += "\n" + content
		} else {
			st.Sections[targetIdx].Content = content
		}
		st.RevisionSeq++
		res := map[string]any{
			"doc_id":       docID,
			"section_id":   sid,
			"revision":     st.revision(),
			"applied":      true,
			"operation_id": opID,
		}
		st.Operations[opID] = recordedOp{
			DocID:            docID,
			SectionID:        sid,
			ExpectedRevision: expRev,
			Mode:             mode,
			Content:          content,
			Result:           res,
		}
		if err := saveState(statePath, st); err != nil {
			failEnvelope("DOC_PROVIDER_FAILED", "failed to persist fixture state")
			os.Exit(1)
		}
		writeEnvelope(map[string]any{"ok": true, "data": res})
	default:
		failEnvelope("UNSUPPORTED_ACTION", "action not implemented")
	}
}
