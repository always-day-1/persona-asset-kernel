package dockernel

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

func randomOpaqueOpID(t *testing.T, suffix string) string {
	t.Helper()
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatalf("generate operation_id nonce: %v", err)
	}
	return hex.EncodeToString(nonce[:]) + "-" + suffix
}

func sameTriStateBool(a, b *bool) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// ConformanceConfig defines a black-box CommandDocProvider certification run.
// By default (when DOC_CONFORMANCE_CMD is unset), TestDocProviderConformance
// builds and executes the deterministic testdata/fixtureprovider reference
// fixture across core-read, batch-read, write, read-only, and negative
// fail-closed suites.
//
// Out-of-tree adapters certify themselves by setting:
//   - DOC_CONFORMANCE_CMD: path to external provider executable
//   - DOC_CONFORMANCE_ARGS: optional JSON string array or space-separated args
//   - DOC_CONFORMANCE_DOC_ID: target document ID
//   - DOC_CONFORMANCE_PROFILES: comma-separated list of core-read,batch-read,write (or "all")
//   - DOC_CONFORMANCE_EDITABLE_SECTION: optional section ID to exercise in write tier
//   - DOC_CONFORMANCE_PROTECTED_SECTION: optional provider-protected section ID
//   - DOC_CONFORMANCE_NONPATCHABLE_SECTION: optional can_patch:false section ID
//   - DOC_CONFORMANCE_READONLY_CMD / DOC_CONFORMANCE_READONLY_ARGS: optional read-only invocation
//   - DOC_CONFORMANCE_TIMEOUT_SECONDS: optional per-call timeout (default 30)
type ConformanceConfig struct {
	Command             string
	Args                []string
	DocID               string
	Profiles            map[string]bool
	EditableSection     string
	ProtectedSection    string
	NonPatchableSection string
	ReadOnlyCommand     string
	ReadOnlyArgs        []string
	TimeoutSeconds      int
	External            bool
}

func parseConformanceArgs(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if strings.HasPrefix(raw, "[") {
		var out []string
		if err := json.Unmarshal([]byte(raw), &out); err != nil {
			return nil, err
		}
		return out, nil
	}
	return strings.Fields(raw), nil
}

func parseConformanceProfiles(raw string, defaultAll bool) (map[string]bool, error) {
	profiles := map[string]bool{"core-read": true}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		if defaultAll {
			profiles["batch-read"] = true
			profiles["write"] = true
		}
		return profiles, nil
	}
	for _, token := range strings.Split(raw, ",") {
		norm := strings.ToLower(strings.TrimSpace(token))
		if norm == "" {
			continue
		}
		switch norm {
		case "all":
			profiles["core-read"] = true
			profiles["batch-read"] = true
			profiles["write"] = true
		case "core-read", "batch-read", "write":
			profiles[norm] = true
		default:
			return nil, fmt.Errorf("unknown DOC_CONFORMANCE_PROFILES token %q (expected core-read, batch-read, write, or all)", token)
		}
	}
	return profiles, nil
}

func buildFixtureProvider(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "fixtureprovider")
	cmd := exec.Command("go", "build", "-o", bin, "./testdata/fixtureprovider")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build testdata/fixtureprovider: %v\n%s", err, string(out))
	}
	return bin
}

func writeFixtureState(t *testing.T, state map[string]any) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.json")
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func defaultFixtureState() map[string]any {
	return map[string]any{
		"doc_id":            "fixture-doc-1",
		"title":             "Conformance Fixture Document",
		"doc_type":          "doc",
		"folder_id":         "fixture-folder",
		"revision_seq":      1,
		"revision_prefix":   "rev-opaque-",
		"conditional_write": true,
		"sections": []map[string]any{
			{
				"section_id": "sec_editable",
				"level":      1,
				"heading":    "Summary",
				"anchor":     "summary",
				"can_patch":  true,
				"content":    "# Summary\nBaseline editable body.",
			},
			{
				"section_id": "sec_rich",
				"level":      1,
				"heading":    "Embedded Visual",
				"can_patch":  false,
				"content":    "# Embedded Visual\nRich block content.",
			},
			{
				"section_id": "sec_rich_child",
				"level":      2,
				"heading":    "Caption Under Rich Parent",
				"can_patch":  true,
				"content":    "## Caption Under Rich Parent\nEditable child under non-patchable parent.",
			},
			{
				"section_id": "sec_protected",
				"level":      1,
				"heading":    "Frozen Appendix",
				"protected":  true,
				"can_patch":  false,
				"content":    "# Frozen Appendix\nProtected baseline body.",
			},
			{
				"section_id": "sec_protected_child",
				"level":      2,
				"heading":    "Protected Sub-item",
				"can_patch":  true,
				"content":    "## Protected Sub-item\nInherited protected descendant.",
			},
		},
	}
}

func loadConformanceConfig(t *testing.T) (ConformanceConfig, string) {
	t.Helper()
	timeout := 30
	if raw := strings.TrimSpace(os.Getenv("DOC_CONFORMANCE_TIMEOUT_SECONDS")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			t.Fatalf("invalid DOC_CONFORMANCE_TIMEOUT_SECONDS %q (must be a positive integer)", raw)
		}
		timeout = n
	}
	if cmd := strings.TrimSpace(os.Getenv("DOC_CONFORMANCE_CMD")); cmd != "" {
		args, err := parseConformanceArgs(os.Getenv("DOC_CONFORMANCE_ARGS"))
		if err != nil {
			t.Fatalf("invalid DOC_CONFORMANCE_ARGS: %v", err)
		}
		roArgs, err := parseConformanceArgs(os.Getenv("DOC_CONFORMANCE_READONLY_ARGS"))
		if err != nil {
			t.Fatalf("invalid DOC_CONFORMANCE_READONLY_ARGS: %v", err)
		}
		profiles, err := parseConformanceProfiles(os.Getenv("DOC_CONFORMANCE_PROFILES"), false)
		if err != nil {
			t.Fatal(err)
		}
		docID := strings.TrimSpace(os.Getenv("DOC_CONFORMANCE_DOC_ID"))
		if docID == "" {
			t.Fatal("DOC_CONFORMANCE_DOC_ID is required when DOC_CONFORMANCE_CMD is set")
		}
		return ConformanceConfig{
			Command:             cmd,
			Args:                args,
			DocID:               docID,
			Profiles:            profiles,
			EditableSection:     strings.TrimSpace(os.Getenv("DOC_CONFORMANCE_EDITABLE_SECTION")),
			ProtectedSection:    strings.TrimSpace(os.Getenv("DOC_CONFORMANCE_PROTECTED_SECTION")),
			NonPatchableSection: strings.TrimSpace(os.Getenv("DOC_CONFORMANCE_NONPATCHABLE_SECTION")),
			ReadOnlyCommand:     strings.TrimSpace(os.Getenv("DOC_CONFORMANCE_READONLY_CMD")),
			ReadOnlyArgs:        roArgs,
			TimeoutSeconds:      timeout,
			External:            true,
		}, ""
	}
	profiles, err := parseConformanceProfiles(os.Getenv("DOC_CONFORMANCE_PROFILES"), true)
	if err != nil {
		t.Fatal(err)
	}
	bin := buildFixtureProvider(t)
	stateFile := writeFixtureState(t, defaultFixtureState())
	return ConformanceConfig{
		Command:             bin,
		Args:                []string{"--state", stateFile},
		DocID:               "fixture-doc-1",
		Profiles:            profiles,
		EditableSection:     "sec_editable",
		ProtectedSection:    "sec_protected",
		NonPatchableSection: "sec_rich",
		ReadOnlyCommand:     bin,
		ReadOnlyArgs:        []string{"--state", stateFile, "--read-only"},
		TimeoutSeconds:      timeout,
		External:            false,
	}, bin
}

// TestDocProviderConformance is the tiered black-box conformance harness for
// CommandDocProvider adapters.
//
// Certification tiers:
//   - core-read (required): doc_meta, doc_outline, doc_read_section
//   - batch-read (optional): doc_read_snapshot
//   - write (capability-gated): doc_patch (CAS + persistent opaque operation_id replay)
//
// doc_move is intentionally NOT part of conformance certification because it is
// not in DocProvider and has no kernel call site.
func TestDocProviderConformance(t *testing.T) {
	cc, fixtureBin := loadConformanceConfig(t)
	ctx := context.Background()

	newProvider := func(cmd string, args ...string) *CommandDocProvider {
		return NewCommandDocProvider(config.CommandProviderConfig{
			Command:        cmd,
			Args:           args,
			TimeoutSeconds: cc.TimeoutSeconds,
		})
	}

	t.Run("tier_core_read", func(t *testing.T) {
		prov := newProvider(cc.Command, cc.Args...)
		meta, err := prov.Meta(ctx, cc.DocID)
		if err != nil {
			t.Fatalf("doc_meta failed: %v", err)
		}
		if meta.DocID != cc.DocID || strings.TrimSpace(meta.Revision) == "" {
			t.Fatalf("doc_meta invalid identity/revision: %+v", meta)
		}

		outline, err := prov.outlineAt(ctx, cc.DocID, meta.Revision)
		if err != nil {
			t.Fatalf("doc_outline failed: %v", err)
		}
		if len(outline) == 0 {
			t.Fatal("doc_outline returned empty outline")
		}
		seenIDs := map[string]bool{}
		for _, node := range outline {
			if strings.TrimSpace(node.SectionID) == "" || seenIDs[node.SectionID] || node.Level < 1 {
				t.Fatalf("doc_outline violated section identity/level invariant: %+v", node)
			}
			seenIDs[node.SectionID] = true
		}

		if _, err := prov.outlineAt(ctx, cc.DocID, "__conformance_stale_rev__"); !errors.Is(err, errBaseChanged) {
			t.Fatalf("doc_outline must reject stale expected_revision with DOC_BASE_CHANGED, got %v", err)
		}

		for _, node := range outline {
			snap, err := prov.snapshot(ctx, cc.DocID, node.SectionID, meta.Revision)
			if err != nil {
				t.Fatalf("doc_read_section(%s) failed validSnapshot: %v", node.SectionID, err)
			}
			if snap.SourceBytes == nil || *snap.SourceBytes != len(snap.Content) {
				t.Fatalf("section %s source_bytes invariant failed", node.SectionID)
			}
		}

		if _, err := prov.snapshot(ctx, cc.DocID, outline[0].SectionID, "__conformance_stale_rev__"); !errors.Is(err, errBaseChanged) {
			t.Fatalf("doc_read_section must reject stale expected_revision with DOC_BASE_CHANGED, got %v", err)
		}
		if _, err := prov.snapshot(ctx, cc.DocID, "__conformance_missing_sec__", meta.Revision); !errors.Is(err, errIdentity) {
			t.Fatalf("doc_read_section must reject unknown section ID with DOC_SECTION_NOT_FOUND/DOC_BLOCK_IDENTITY_INVALID, got %v", err)
		}

		k := New(config.Default(), prov, nil)
		ws, err := k.ExportWorkspace(ctx, cc.DocID)
		if err != nil {
			t.Fatalf("ExportWorkspace failed: %v", err)
		}
		if ws.DocID != cc.DocID || ws.Revision != meta.Revision || len(ws.Sections) != len(outline) {
			t.Fatalf("ExportWorkspace mismatch: got doc=%s rev=%s sections=%d", ws.DocID, ws.Revision, len(ws.Sections))
		}
	})

	t.Run("tier_batch_read", func(t *testing.T) {
		if !cc.Profiles["batch-read"] {
			t.Skip("batch-read tier not requested in DOC_CONFORMANCE_PROFILES")
		}
		prov := newProvider(cc.Command, cc.Args...)
		meta, err := prov.Meta(ctx, cc.DocID)
		if err != nil {
			t.Fatalf("doc_meta failed: %v", err)
		}
		outline, err := prov.outlineAt(ctx, cc.DocID, meta.Revision)
		if err != nil {
			t.Fatalf("doc_outline failed: %v", err)
		}
		all, err := prov.snapshotAll(ctx, cc.DocID, meta.Revision)
		if err != nil {
			t.Fatalf("doc_read_snapshot failed: %v", err)
		}
		if len(all) < len(outline) {
			t.Fatalf("doc_read_snapshot returned %d sections, outline has %d", len(all), len(outline))
		}
		for _, node := range outline {
			batchSnap, ok := all[node.SectionID]
			if !ok {
				t.Fatalf("doc_read_snapshot missing outline section %s", node.SectionID)
			}
			singleSnap, err := prov.snapshot(ctx, cc.DocID, node.SectionID, meta.Revision)
			if err != nil {
				t.Fatalf("doc_read_section(%s) failed: %v", node.SectionID, err)
			}
			if batchSnap.Content != singleSnap.Content {
				t.Fatalf("batch content differs from per-section content for %s", node.SectionID)
			}
			if !sameTriStateBool(batchSnap.CanPatch, singleSnap.CanPatch) {
				t.Fatalf("batch can_patch differs from per-section can_patch for %s", node.SectionID)
			}
		}
		if _, err := prov.snapshotAll(ctx, cc.DocID, "__conformance_stale_rev__"); !errors.Is(err, errBaseChanged) {
			t.Fatalf("doc_read_snapshot must reject stale expected_revision with DOC_BASE_CHANGED, got %v", err)
		}

		// Verify unified ProviderReadCalls counts exactly 1 batch read on ExportWorkspace.
		k := New(config.Default(), newProvider(cc.Command, cc.Args...), nil)
		if _, err := k.ExportWorkspace(ctx, cc.DocID); err != nil {
			t.Fatalf("ExportWorkspace with batch read failed: %v", err)
		}
		if got := k.ProviderReadCalls(); got != 1 {
			t.Fatalf("expected ProviderReadCalls=1 for batch ExportWorkspace, got %d", got)
		}
	})

	t.Run("tier_write", func(t *testing.T) {
		if !cc.Profiles["write"] {
			t.Skip("write tier not requested in DOC_CONFORMANCE_PROFILES")
		}
		prov := newProvider(cc.Command, cc.Args...)
		meta, err := prov.Meta(ctx, cc.DocID)
		if err != nil {
			t.Fatalf("doc_meta failed: %v", err)
		}
		if !meta.ConditionalWrite {
			t.Fatalf("write-tier certification requires conditional_write=true in doc_meta, got %+v", meta)
		}
		k := New(config.Default(), prov, nil)
		ws, err := k.ExportWorkspace(ctx, cc.DocID)
		if err != nil {
			t.Fatalf("ExportWorkspace failed: %v", err)
		}

		// Select editable, protected, and non-patchable targets.
		eff := ws.WithEffectiveProtection()
		editableID := cc.EditableSection
		var origContent string
		foundEditable := false
		for _, sec := range eff.Sections {
			if editableID == "" && !sec.Protected && !canPatchExplicitFalse(sec.CanPatch) {
				editableID = sec.SectionID
			}
			if sec.SectionID == editableID {
				if sec.Protected {
					t.Fatalf("DOC_CONFORMANCE_EDITABLE_SECTION %q is protected", editableID)
				}
				if canPatchExplicitFalse(sec.CanPatch) {
					t.Fatalf("DOC_CONFORMANCE_EDITABLE_SECTION %q has can_patch=false", editableID)
				}
				origContent = sec.Content
				foundEditable = true
			}
		}
		if editableID == "" || !foundEditable {
			t.Fatalf("write-tier conformance requires an existing editable section (got %q)", editableID)
		}

		// 1) Stale revision rejected with DOC_BASE_CHANGED.
		staleRes, staleErr := prov.Patch(ctx, PatchRequest{
			DocID: cc.DocID, SectionID: editableID, ExpectedRevision: "__conformance_stale_rev__",
			OperationID: randomOpaqueOpID(t, "1"), Mode: "replace", Content: origContent + "\nstale",
		})
		if staleErr == nil && (staleRes.Applied || !isRevisionConflict(staleRes.ErrorCode)) {
			t.Fatalf("stale expected_revision must be rejected, got res=%+v err=%v", staleRes, staleErr)
		}
		if staleErr != nil && !errors.Is(staleErr, errBaseChanged) {
			t.Fatalf("stale expected_revision envelope error must be DOC_BASE_CHANGED, got %v", staleErr)
		}

		// 2) > 64 KiB rejected with DOC_PATCH_TOO_LARGE (no mutation).
		oversize := strings.Repeat("x", HardMaxDocPatchBytes+1)
		if _, err := k.PreviewWorkspaceUpdates(ctx, ws, map[string]string{editableID: oversize}, 0); err == nil || !strings.HasPrefix(err.Error(), CodePatchTooLarge) {
			t.Fatalf("expected DOC_PATCH_TOO_LARGE for >64 KiB update, got %v", err)
		}
		oversizeRes, oversizeErr := prov.Patch(ctx, PatchRequest{
			DocID: cc.DocID, SectionID: editableID, ExpectedRevision: ws.Revision,
			OperationID: randomOpaqueOpID(t, "1"),
			Mode:        "replace", Content: oversize,
		})
		if oversizeErr == nil {
			if oversizeRes.Applied || oversizeRes.ErrorCode != CodePatchTooLarge {
				t.Fatalf("adapter must reject >64 KiB patch with DOC_PATCH_TOO_LARGE, got %+v", oversizeRes)
			}
		} else if !errors.Is(oversizeErr, errPatchTooLarge) {
			t.Fatalf("adapter >64 KiB envelope error must be DOC_PATCH_TOO_LARGE, got %v", oversizeErr)
		}

		// 3) Provider-protected section rejected with DOC_SECTION_PROTECTED / DOC_PROTECTED_SECTION_DENIED.
		if cc.ProtectedSection != "" {
			if _, err := k.PreviewWorkspaceUpdates(ctx, ws, map[string]string{cc.ProtectedSection: "tamper"}, 0); err == nil || !strings.HasPrefix(err.Error(), "DOC_PROTECTED_SECTION_DENIED") {
				t.Fatalf("expected DOC_PROTECTED_SECTION_DENIED for %s, got %v", cc.ProtectedSection, err)
			}
			protRes, protErr := prov.Patch(ctx, PatchRequest{
				DocID: cc.DocID, SectionID: cc.ProtectedSection, ExpectedRevision: ws.Revision,
				OperationID: randomOpaqueOpID(t, "1"),
				Mode:        "replace", Content: "tamper",
			})
			if protErr == nil {
				if protRes.Applied || (protRes.ErrorCode != "DOC_SECTION_PROTECTED" && protRes.ErrorCode != "DOC_PROTECTED_SECTION_DENIED") {
					t.Fatalf("adapter must reject protected section %s with DOC_SECTION_PROTECTED/DOC_PROTECTED_SECTION_DENIED, got %+v", cc.ProtectedSection, protRes)
				}
			} else if !strings.HasPrefix(protErr.Error(), "DOC_SECTION_PROTECTED") && !strings.HasPrefix(protErr.Error(), "DOC_PROTECTED_SECTION_DENIED") {
				t.Fatalf("adapter protected-section envelope error must be DOC_SECTION_PROTECTED/DOC_PROTECTED_SECTION_DENIED, got %v", protErr)
			}
		}

		// 4) Non-patchable section (can_patch: false) rejected with DOC_BLOCK_UNSUPPORTED.
		if cc.NonPatchableSection != "" {
			if _, err := k.PreviewWorkspaceUpdates(ctx, ws, map[string]string{cc.NonPatchableSection: "tamper"}, 0); err == nil || !strings.HasPrefix(err.Error(), CodeBlockUnsupported) {
				t.Fatalf("expected DOC_BLOCK_UNSUPPORTED for %s, got %v", cc.NonPatchableSection, err)
			}
			npRes, npErr := prov.Patch(ctx, PatchRequest{
				DocID: cc.DocID, SectionID: cc.NonPatchableSection, ExpectedRevision: ws.Revision,
				OperationID: randomOpaqueOpID(t, "1"),
				Mode:        "replace", Content: "tamper",
			})
			if npErr == nil {
				if npRes.Applied || npRes.ErrorCode != CodeBlockUnsupported {
					t.Fatalf("adapter must reject can_patch:false section with DOC_BLOCK_UNSUPPORTED, got %+v", npRes)
				}
			} else if !errors.Is(npErr, errBlockUnsupported) {
				t.Fatalf("adapter can_patch:false envelope error must be DOC_BLOCK_UNSUPPORTED, got %v", npErr)
			}
		}

		// Verify all negative write probes left the live revision untouched.
		afterProbes, err := prov.Meta(ctx, cc.DocID)
		if err != nil || afterProbes.Revision != ws.Revision {
			t.Fatalf("negative write probes must not advance revision (want %s, got %+v, err=%v)", ws.Revision, afterProbes, err)
		}

		// 5) Opaque operation_id write + persistent idempotent replay + conflict.
		// Use a per-run random <32hex>-0 opaque key (executeWrites shape) so
		// adapters cannot depend on a single SHA-256 formula AND repeated runs
		// against a persistent external adapter never collide on old keys.
		newContent := origContent + "\nConformance marker line."
		opaqueOpID := randomOpaqueOpID(t, "0")
		firstAck, err := prov.Patch(ctx, PatchRequest{
			DocID: cc.DocID, SectionID: editableID, ExpectedRevision: ws.Revision,
			OperationID: opaqueOpID, Mode: "replace", Content: newContent,
		})
		if err != nil || !firstAck.Applied || firstAck.OperationID != opaqueOpID || firstAck.Revision == "" || firstAck.Revision == ws.Revision {
			t.Fatalf("first opaque-key patch failed: res=%+v err=%v", firstAck, err)
		}
		restored := false
		t.Cleanup(func() {
			if restored {
				return
			}
			live, mErr := prov.Meta(context.Background(), cc.DocID)
			if mErr != nil || strings.TrimSpace(live.Revision) == "" {
				return
			}
			_, _ = prov.Patch(context.Background(), PatchRequest{
				DocID: cc.DocID, SectionID: editableID, ExpectedRevision: live.Revision,
				OperationID: randomOpaqueOpID(t, "9"), Mode: "replace", Content: origContent,
			})
		})

		// Same operation_id + identical payload MUST replay the original ack without advancing revision.
		replayAck, err := prov.Patch(ctx, PatchRequest{
			DocID: cc.DocID, SectionID: editableID, ExpectedRevision: ws.Revision,
			OperationID: opaqueOpID, Mode: "replace", Content: newContent,
		})
		if err != nil || !replayAck.Applied || replayAck.OperationID != opaqueOpID || replayAck.Revision != firstAck.Revision {
			t.Fatalf("idempotent replay must return original ack (rev=%s), got res=%+v err=%v", firstAck.Revision, replayAck, err)
		}

		// Same operation_id + different payload MUST NOT apply and should return DOC_OPERATION_CONFLICT.
		conflictAck, conflictErr := prov.Patch(ctx, PatchRequest{
			DocID: cc.DocID, SectionID: editableID, ExpectedRevision: ws.Revision,
			OperationID: opaqueOpID, Mode: "replace", Content: newContent + " DIFFERENT",
		})
		if conflictErr == nil {
			if conflictAck.Applied || conflictAck.ErrorCode != CodeOperationConflict {
				t.Fatalf("same operation_id with different payload must return DOC_OPERATION_CONFLICT, got %+v", conflictAck)
			}
		} else if !errors.Is(conflictErr, errOperationConflict) {
			t.Fatalf("same operation_id with different payload envelope error must be DOC_OPERATION_CONFLICT, got %v", conflictErr)
		}

		// Verify authoritative readback matches committed content.
		readBack, err := prov.snapshot(ctx, cc.DocID, editableID, firstAck.Revision)
		if err != nil || readBack.Content != newContent {
			t.Fatalf("readback after write mismatch: got=%q err=%v", readBack.Content, err)
		}

		// Full CommitWorkspaceUpdates round-trip (workspace <32hex>-1 operation_id shape)
		// restoring original content (clean hygiene for external SUTs too!).
		wsAfter, err := k.ExportWorkspace(ctx, cc.DocID)
		if err != nil {
			t.Fatalf("post-write ExportWorkspace failed: %v", err)
		}
		commitRes, err := k.CommitWorkspaceUpdates(ctx, cc.DocID, wsAfter, map[string]string{
			editableID: origContent,
		}, 0)
		if err != nil || !commitRes.Passed || !commitRes.ReadbackOK || !commitRes.ProtectedIntact {
			t.Fatalf("CommitWorkspaceUpdates restore failed: res=%+v err=%v", commitRes, err)
		}
		restored = true
	})

	t.Run("readonly_write_disabled", func(t *testing.T) {
		if cc.ReadOnlyCommand == "" {
			t.Skip("DOC_CONFORMANCE_READONLY_CMD not set")
		}
		roProv := newProvider(cc.ReadOnlyCommand, cc.ReadOnlyArgs...)
		meta, err := roProv.Meta(ctx, cc.DocID)
		if err != nil {
			t.Fatalf("read-only doc_meta failed: %v", err)
		}
		if meta.ConditionalWrite || meta.RevisionCheckedWrite {
			t.Fatalf("read-only adapter must advertise conditional_write=false and revision_checked_write=false, got %+v", meta)
		}
		k := New(config.Default(), roProv, nil)
		ws, err := k.ExportWorkspace(ctx, cc.DocID)
		if err != nil {
			t.Fatalf("read-only ExportWorkspace failed: %v", err)
		}
		targetID := cc.EditableSection
		if targetID == "" {
			for _, sec := range ws.WithEffectiveProtection().Sections {
				if !sec.Protected && !canPatchExplicitFalse(sec.CanPatch) {
					targetID = sec.SectionID
					break
				}
			}
		}
		if targetID == "" {
			t.Skip("no non-protected section available for read-only check")
		}
		// Workspace commit preflight stops at conditional_write_required with 0 writes.
		res, err := k.CommitWorkspaceUpdates(ctx, cc.DocID, ws, map[string]string{targetID: "ro-attempt"}, 0)
		if err == nil || res.FailureStage != "conditional_write_required" || res.ReconcileRequired {
			t.Fatalf("read-only workspace commit must stop at conditional_write_required: res=%+v err=%v", res, err)
		}
		// Direct doc_patch on read-only adapter returns standardized DOC_WRITE_DISABLED.
		patchRes, patchErr := roProv.Patch(ctx, PatchRequest{
			DocID: cc.DocID, SectionID: targetID, ExpectedRevision: ws.Revision,
			OperationID: randomOpaqueOpID(t, "1"), Mode: "replace", Content: "ro-attempt",
		})
		if patchErr == nil {
			if patchRes.Applied || patchRes.ErrorCode != CodeWriteDisabled {
				t.Fatalf("read-only doc_patch must return DOC_WRITE_DISABLED, got %+v", patchRes)
			}
		} else if !errors.Is(patchErr, errWriteDisabled) {
			t.Fatalf("read-only doc_patch envelope error must be DOC_WRITE_DISABLED, got %v", patchErr)
		}
	})

	// Negative / fail-closed conformance checks run automatically against the
	// deterministic fixture binary with fault injection.
	if cc.External {
		return
	}

	t.Run("negative_fail_closed_fixture", func(t *testing.T) {
		stateFile := writeFixtureState(t, defaultFixtureState())

		t.Run("malformed_or_truncated_reads_rejected", func(t *testing.T) {
			for _, fault := range []string{
				"excerpt_section",
				"complete_truncated_section",
				"has_more_section",
				"source_bytes_mismatch",
				"block_id_mismatch",
				"duplicate_block_id",
			} {
				t.Run(fault, func(t *testing.T) {
					prov := newProvider(fixtureBin, "--state", stateFile, "--fault", fault)
					if _, err := prov.snapshot(ctx, "fixture-doc-1", "sec_editable", "rev-opaque-0001"); !errors.Is(err, errIncomplete) {
						t.Fatalf("fault %s: expected errIncomplete, got %v", fault, err)
					}
				})
			}
			for _, fault := range []string{"excerpt_outline", "complete_truncated_outline"} {
				t.Run(fault, func(t *testing.T) {
					prov := newProvider(fixtureBin, "--state", stateFile, "--fault", fault)
					if _, err := prov.outlineAt(ctx, "fixture-doc-1", "rev-opaque-0001"); !errors.Is(err, errIncomplete) {
						t.Fatalf("fault %s: expected errIncomplete, got %v", fault, err)
					}
				})
			}
			t.Run("duplicate_section_id_rejected_on_export", func(t *testing.T) {
				prov := newProvider(fixtureBin, "--state", stateFile, "--fault", "duplicate_section_id")
				k := New(config.Default(), prov, nil)
				if _, err := k.ExportWorkspace(ctx, "fixture-doc-1"); !errors.Is(err, errIdentity) {
					t.Fatalf("expected errIdentity for duplicate section_id, got %v", err)
				}
			})
			t.Run("level_zero_outline_rejected", func(t *testing.T) {
				prov := newProvider(fixtureBin, "--state", stateFile, "--fault", "level_zero_outline")
				if _, err := prov.outlineAt(ctx, "fixture-doc-1", "rev-opaque-0001"); !errors.Is(err, errIdentity) {
					t.Fatalf("expected errIdentity for level<1 outline node, got %v", err)
				}
				k := New(config.Default(), prov, nil)
				if _, err := k.ExportWorkspace(ctx, "fixture-doc-1"); !errors.Is(err, errIdentity) {
					t.Fatalf("expected errIdentity on ExportWorkspace for level<1 outline node, got %v", err)
				}
			})
		})

		t.Run("batch_fail_closed_and_fallback", func(t *testing.T) {
			// Outer complete:true, truncated:true fails closed, does not set noBatch,
			// and ExportWorkspace falls back to valid per-section reads.
			provTrunc := newProvider(fixtureBin, "--state", stateFile, "--fault", "complete_truncated_batch")
			if _, err := provTrunc.snapshotAll(ctx, "fixture-doc-1", "rev-opaque-0001"); !errors.Is(err, errIncomplete) {
				t.Fatalf("expected errIncomplete for truncated batch, got %v", err)
			}
			if provTrunc.noBatch.Load() {
				t.Fatal("truncated batch must not permanently disable batch reads")
			}
			kTrunc := New(config.Default(), provTrunc, nil)
			if wsTrunc, err := kTrunc.ExportWorkspace(ctx, "fixture-doc-1"); err != nil || len(wsTrunc.Sections) != 5 {
				t.Fatalf("ExportWorkspace fallback after truncated batch failed: len=%d err=%v", len(wsTrunc.Sections), err)
			}

			// Transient error must NOT permanently disable batch reads.
			provTrans := newProvider(fixtureBin, "--state", stateFile, "--fault", "batch_transient_error")
			if _, err := provTrans.snapshotAll(ctx, "fixture-doc-1", "rev-opaque-0001"); err == nil {
				t.Fatal("expected error for transient batch failure")
			}
			if provTrans.noBatch.Load() {
				t.Fatal("transient batch error must not permanently disable batch reads")
			}

			// UNSUPPORTED_ACTION permanently sets noBatch and ExportWorkspace succeeds via per-section fallback.
			provNoBatch := newProvider(fixtureBin, "--state", stateFile, "--no-batch")
			k := New(config.Default(), provNoBatch, nil)
			if _, err := k.ExportWorkspace(ctx, "fixture-doc-1"); err != nil {
				t.Fatalf("ExportWorkspace fallback failed: %v", err)
			}
			if !provNoBatch.noBatch.Load() {
				t.Fatal("UNSUPPORTED_ACTION must permanently set noBatch")
			}
			beforeSecond := k.ProviderReadCalls()
			if _, err := k.ExportWorkspace(ctx, "fixture-doc-1"); err != nil {
				t.Fatalf("second ExportWorkspace failed: %v", err)
			}
			if delta := k.ProviderReadCalls() - beforeSecond; delta != 5 {
				t.Fatalf("second ExportWorkspace should skip batch and issue 5 per-section reads, got %d", delta)
			}

			// Missing section in batch falls back cleanly to per-section reads.
			provMissing := newProvider(fixtureBin, "--state", stateFile, "--fault", "batch_missing_section")
			kMissing := New(config.Default(), provMissing, nil)
			ws, err := kMissing.ExportWorkspace(ctx, "fixture-doc-1")
			if err != nil || len(ws.Sections) != 5 {
				t.Fatalf("missing-section batch fallback failed: len=%d err=%v", len(ws.Sections), err)
			}
			if got := kMissing.ProviderReadCalls(); got != 6 {
				t.Fatalf("expected 1 batch + 5 fallback reads = 6, got %d", got)
			}
		})

		t.Run("legacy_omitted_can_patch_stays_writable_and_no_subtree_inheritance", func(t *testing.T) {
			legacyState := writeFixtureState(t, defaultFixtureState())
			prov := newProvider(fixtureBin, "--state", legacyState, "--omit-can-patch")
			k := New(config.Default(), prov, nil)
			ws, err := k.ExportWorkspace(ctx, "fixture-doc-1")
			if err != nil {
				t.Fatal(err)
			}
			for _, sec := range ws.Sections {
				if sec.CanPatch != nil {
					t.Fatalf("expected nil CanPatch when adapter omits field, got %v on %s", *sec.CanPatch, sec.SectionID)
				}
			}
			// Non-protected section with omitted can_patch remains writable.
			res, err := k.CommitWorkspaceUpdates(ctx, "fixture-doc-1", ws, map[string]string{
				"sec_editable": "# Summary\nUpdated by legacy compatibility test.",
			}, 0)
			if err != nil || !res.Passed {
				t.Fatalf("omitted can_patch must remain backward-compatible writable: res=%+v err=%v", res, err)
			}

			// Child under explicit can_patch:false parent remains writable (no subtree inheritance for can_patch).
			fullState := writeFixtureState(t, defaultFixtureState())
			provFull := newProvider(fixtureBin, "--state", fullState)
			kFull := New(config.Default(), provFull, nil)
			wsFull, err := kFull.ExportWorkspace(ctx, "fixture-doc-1")
			if err != nil {
				t.Fatal(err)
			}
			resChild, err := kFull.CommitWorkspaceUpdates(ctx, "fixture-doc-1", wsFull, map[string]string{
				"sec_rich_child": "## Caption Under Rich Parent\nUpdated child under non-patchable parent.",
			}, 0)
			if err != nil || !resChild.Passed {
				t.Fatalf("child of can_patch:false parent must remain writable: res=%+v err=%v", resChild, err)
			}
		})

		t.Run("operation_conflict_uncertain_false_forced_to_write_unknown", func(t *testing.T) {
			prov := newProvider(fixtureBin, "--state", stateFile, "--fault", "operation_conflict_uncertain_false")
			k := New(config.Default(), prov, nil)
			ws, err := k.ExportWorkspace(ctx, "fixture-doc-1")
			if err != nil {
				t.Fatal(err)
			}
			res, err := k.CommitWorkspaceUpdates(ctx, "fixture-doc-1", ws, map[string]string{
				"sec_editable": "# Summary\nTrigger conflict",
			}, 0)
			var ce *DocCommitError
			if !errors.As(err, &ce) || !res.WriteUnknown || !res.ReconcileRequired || res.CommitCode != CodeWriteUncertain || ce.ProviderCode != CodeOperationConflict {
				t.Fatalf("DOC_OPERATION_CONFLICT(uncertain=false) must force write_unknown & reconcile_required: res=%+v ce=%+v err=%v", res, ce, err)
			}
		})

		t.Run("write_disabled_at_patch_deterministic_zero_write", func(t *testing.T) {
			prov := newProvider(fixtureBin, "--state", stateFile, "--write-disabled-at-patch")
			k := New(config.Default(), prov, nil)
			ws, err := k.ExportWorkspace(ctx, "fixture-doc-1")
			if err != nil {
				t.Fatal(err)
			}
			res, err := k.CommitWorkspaceUpdates(ctx, "fixture-doc-1", ws, map[string]string{
				"sec_editable": "# Summary\nPolicy disabled at patch",
			}, 0)
			var ce *DocCommitError
			if !errors.As(err, &ce) || ce.Code != CodeWriteDisabled || res.ReconcileRequired || res.WriteUnknown || res.CommitCode != CodeWriteDisabled {
				t.Fatalf("DOC_WRITE_DISABLED at patch must be deterministic zero-write: res=%+v ce=%+v err=%v", res, ce, err)
			}
		})

		t.Run("kernel_doc_protected_sections_union_and_missing_id_fail_closed", func(t *testing.T) {
			cfg := config.Default()
			cfg.Domains.ControlledDocs = []string{"fixture-doc-1"}
			cfg.Domains.DocProtectedSections = map[string][]string{
				"fixture-doc-1": {"sec_editable"},
			}
			if err := cfg.NormalizeAndValidate(); err != nil {
				t.Fatal(err)
			}
			prov := newProvider(fixtureBin, "--state", stateFile)
			k := New(cfg, prov, nil)
			ws, err := k.ExportWorkspace(ctx, "fixture-doc-1")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := k.CommitWorkspaceUpdates(ctx, "fixture-doc-1", ws, map[string]string{
				"sec_editable": "# Summary\nBlocked by kernel config",
			}, 0); err == nil || !strings.HasPrefix(err.Error(), "DOC_PROTECTED_SECTION_DENIED") {
				t.Fatalf("kernel doc_protected_sections must deny write: %v", err)
			}

			cfgMissing := config.Default()
			cfgMissing.Domains.ControlledDocs = []string{"fixture-doc-1"}
			cfgMissing.Domains.DocProtectedSections = map[string][]string{
				"fixture-doc-1": {"sec_does_not_exist"},
			}
			if err := cfgMissing.NormalizeAndValidate(); err != nil {
				t.Fatal(err)
			}
			kMissing := New(cfgMissing, prov, nil)
			if _, err := kMissing.ExportWorkspace(ctx, "fixture-doc-1"); !errors.Is(err, errProtectedSectionMissing) {
				t.Fatalf("missing configured protected section ID must fail closed: %v", err)
			}
		})
	})
}
