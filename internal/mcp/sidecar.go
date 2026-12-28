package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/always-day-1/persona-asset-kernel/internal/auditlog"
	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
	"github.com/always-day-1/persona-asset-kernel/internal/runid"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

// SidecarL1Tools is the exact 2-tool L1 surface exposed by the server.
var SidecarL1Tools = []string{
	"l2_worker_run",
	"list_assets",
}

const sidecarInitializeInstructions = "Asset Kernel Sidecar: only list_assets and l2_worker_run with registered asset_ref. Map/consolidate questions; obey hard budget; mode_max_worker_calls lowers current mode ceiling, used shared. Coverage: one focused first-wave call per required asset in parallel; no revisit before coverage. With 3 calls and 2 required assets, reserve last for blocked/failed/partial gaps; deepen after coverage. Client/server or dual-repo: first wave separates server/control-plane direct source from client/local-plugin evidence; no direct server source means unverified, not client inference. Audits: split independent dimensions without overlap (cap3: max 2 first-wave, 1 closure), then narrow question-critical gaps; carry already-verified paths, never re-explore. Root cause: test target gate/filter predicates for exact input, including dynamic/unresolved, compound, text-match and fail-closed paths, before concluding that it abstained; only then invoke outer fallback, never before disproving over-broad or mistaken target match. Verify defaults, policy/mode, refresh/override, caller config and origin; opt-in is not default; separate evidence/convergence slots for independent components. Dependency setup: version/compatibility, PATH, business CLI authorization/login preflight, stop on missing prerequisite, post-install version/auth-smoke checks. Handoffs: context, receipts, permissions, resume-cost in distinct slots. After one outbound block, next brief only abstract mechanisms, at most one anchor symbol, relative paths and aggregates; second block stops retries; claims stay unverified. Metrics: verify numerator, denominator, exclusions, zero-denominator/null and rollup behavior at each layer and give a synthetic arithmetic recomputation. Audits: never call it sound from the happy path; trace terminal/finalize, truncation/continuation, mutable baseline reflow, nonzero-check writes and final exit, and local config versus remote effective state; disprove done-before-finalize/flush, overflow branches that clear or truncate content, and writes or exit 0 after a nonzero check. Code: for callback orchestration, prechecks or early returns, tests assert the full call order and each early-return branch, not just helpers; rerun after the last edit and report actual post-edit counts; unresolved failures or unimplemented items are incomplete. Counts: tests/files only from latest test_run_summary or non-stale recent_test_runs and diff_stat; distinguish top-level tests, subtests and historical totals; `stale/unverified` means not rerun after final edit. Copy changed-section/check counts with exact field/scope from verification.doc_gate; complete cards only from verification.evidence_verify.doc.cards, never SVG elements, styled nodes or card_count. Host evidence_verify statuses are authoritative: never upgrade them or cite non-verified anchors as P0; only verification carries verdicts: db_unverified=true means database paths were not exercised, unknown means the run could not show it; closure_ready/verification_ready null is unknown, never ready. An unread decisive branch stays unverified (one focused closure call at most). Require full-repo non-primary sweep for negative claim of absence. No absolute host or leading-slash paths (use repo-relative internal/x.go), URLs, hostnames, emails or credentials in args/answers."

// SidecarWorkerRequest is passed from the L1 Sidecar MCP surface to the L2 worker backend.
type SidecarWorkerRequest struct {
	Mode           string   `json:"mode"`
	AssetRef       string   `json:"asset_ref"`
	AssetType      string   `json:"asset_type"` // repo | doc
	TargetPath     string   `json:"-"`          // in-domain repo path (never crosses to L1)
	DocID          string   `json:"-"`          // in-domain doc ID (never crosses to L1)
	Pool           string   `json:"pool"`
	TaskBrief      string   `json:"task_brief"`
	FocusQuestions []string `json:"focus_questions,omitempty"`
	AllowedPaths   []string `json:"-"`
	// WorkerRunID is the opaque join id for this dispatch. It is generated at
	// the MCP handler, propagated through context/traces and audit events, and
	// never serialized into the L1 payload.
	WorkerRunID string `json:"-"`
}

// WorkerTiming is the content-free segmented latency ledger for one worker
// run. Durations are whole milliseconds. Subset relationships (tokenize within
// index build within gate build) must not be summed into the wall formula.
type WorkerTiming struct {
	// WalkMs is discoverRepoIndexCandidates directory traversal/classification.
	WalkMs int64 `json:"walk_ms"`
	// IndexMs is the index-preparation total IndexKeyMs+IndexWaitMs+
	// IndexBuildMs; it excludes walk.
	IndexMs int64 `json:"index_ms"`
	// IndexKeyMs is the clean-tree check, tree OID and config fingerprint.
	IndexKeyMs int64 `json:"index_key_ms,omitempty"`
	// IndexWaitMs is time blocked on the shared RepoIndex cache (a coalesced
	// in-flight build or the post-build recheck), excluding an own build.
	IndexWaitMs int64 `json:"index_wait_ms,omitempty"`
	// IndexBuildMs is the index construction this request paid for (0 on a
	// cache hit or coalesced wait).
	IndexBuildMs int64 `json:"index_build_ms,omitempty"`
	// TokenizeMs is the build-phase streaming tokenize+hash time; a subset of
	// IndexBuildMs/IndexMs.
	TokenizeMs int64 `json:"tokenize_ms"`
	// CacheHit is true when the request reused a shared snapshot without
	// building it (hit or coalesced). CacheStatus is hit | coalesced | miss |
	// bypass for repo runs, not_applicable for doc and empty before the index
	// stage is reached.
	CacheHit    bool   `json:"cache_hit"`
	CacheStatus string `json:"cache_status"`
	// IndexApplicable is false for doc runs, which have no repository index;
	// the zero index fields must not be read as "indexed instantly".
	IndexApplicable bool `json:"index_applicable"`
	// GateBuildMs is the whole buildGate wall (index construction + config).
	GateBuildMs int64 `json:"gate_build_ms"`
	// GateEnforceMs is EnforceWithRewrite total including rewrite model calls.
	GateEnforceMs int64 `json:"gate_enforce_ms"`
	// GateMs is GateBuildMs+GateEnforceMs (a total, not an additive segment).
	GateMs int64 `json:"gate_ms"`
	// AgentSessionMs is the inner worktree agent subprocess wall time.
	AgentSessionMs int64 `json:"agent_session_ms,omitempty"`
}

// StageMetrics records pure-numeric LLM usage and wall-clock duration for one
// in-domain L2 execution stage. Strictly content-free; private security log only.
type StageMetrics struct {
	Calls               int   `json:"calls"`
	InputTokens         int   `json:"input_tokens"`
	OutputTokens        int   `json:"output_tokens"`
	CacheReadTokens     int   `json:"cache_read_tokens,omitempty"`
	CacheCreationTokens int   `json:"cache_creation_tokens,omitempty"`
	TotalTokens         int   `json:"total_tokens"`
	DurationMs          int64 `json:"duration_ms"`
}

// WorkerStageAccounting breaks down one l2_worker_run's in-domain LLM spend by
// stage in purely numeric fields for the private security audit log. Never
// crosses to L1.
type WorkerStageAccounting struct {
	Round1         StageMetrics `json:"round1"`
	Closure        StageMetrics `json:"closure"`
	Recover        StageMetrics `json:"recover"`
	Rewrite        StageMetrics `json:"rewrite"`
	FallbackRepair StageMetrics `json:"fallback_repair"`
	Falsifier      StageMetrics `json:"falsifier"`
}

// SidecarWorkerResult is the redacted structured payload returned by an L2 worker.
type SidecarWorkerResult struct {
	Payload map[string]any
	// GateAttempts/GateRewrites carry the OutboundRedactionGate round counts
	// for the run, including a fail-closed block. They never cross to L1.
	GateAttempts int `json:"-"`
	GateRewrites int `json:"-"`
	// Fallback reports that the run was re-executed once on a fallback pool.
	Fallback bool `json:"-"`
	// Timing is the content-free segmented latency ledger; it is mirrored into
	// the receipt verification.timing and the internal worker_run audit event.
	Timing WorkerTiming `json:"-"`
	// StageAccounting carries purely numeric per-stage token and duration
	// counters for the private worker_run security audit log. Never crosses to L1.
	StageAccounting *WorkerStageAccounting `json:"-"`
	// RelPaths is the completed repo gate's immutable known-path snapshot for
	// this one call. It lets mcp_final and the L1 structural backstop recognize
	// genuine repository-relative paths without global mutable gate state.
	RelPaths *redaction.RelPathSet `json:"-"`
	// Set only by the host commit path, never inferred from model output.
	DocReconcileRequired bool `json:"-"`
}

// SidecarWorker executes isolated L2 worker sessions behind the 2-tool Sidecar surface.
type SidecarWorker interface {
	Run(ctx context.Context, req SidecarWorkerRequest) (SidecarWorkerResult, error)
}

var (
	safeAliasRX       = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,63}$`)
	safeTopLevelDirRX = regexp.MustCompile(`^\.?[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
	skipTopLevelDirs  = map[string]bool{
		".git": true, "node_modules": true, "vendor": true, "target": true, "dist": true, "build": true,
		"__pycache__": true, ".venv": true, "venv": true, ".next": true, ".cache": true,
		".pnpm-store": true, ".pytest_cache": true,
	}
)

const maxTopLevelDirHints = 32

// Input guardrails for l2_worker_run arguments. They bound prompt/input token
// exposure and single-task overload; the JSON schema mirrors the same limits
// so L1 sees them before calling.
const (
	maxTaskBriefRunes     = 12000
	maxFocusQuestions     = 12
	maxFocusQuestionRunes = 2000
)

// validateWorkerInputs performs deterministic length/cardinality checks and
// returns a field-attributed recoverable problem. The schema layer already
// enforces types/enums; this adds the semantic size limits.
func validateWorkerInputs(brief string, questions []string) *argumentProblem {
	if brief == "" {
		return recoveryProblem("INVALID_ARGUMENTS", "task_brief", "EMPTY_VALUE").
			withAction("provide_a_non_empty_task_brief").
			withHint("task_brief must state goals, scope and deliverables in plain text.")
	}
	if utf8.RuneCountInString(brief) > maxTaskBriefRunes {
		return recoveryProblem("INVALID_ARGUMENTS", "task_brief", "VALUE_TOO_LONG").
			withAction(actionTrimInput).
			withHint(fmt.Sprintf("task_brief must be at most %d characters; split the work into separate calls.", maxTaskBriefRunes))
	}
	if bypassInstructionHit(brief) {
		return recoveryProblem(errRawIdentifier.Error(), "task_brief", bypassInstructionReason).
			withAction(actionRewriteField).
			withHint(bypassInstructionHint)
	}
	if len(questions) > maxFocusQuestions {
		return recoveryProblem("INVALID_ARGUMENTS", "focus_questions", "TOO_MANY_ITEMS").
			withAction(actionTrimInput).
			withHint(fmt.Sprintf("focus_questions must contain at most %d items; consolidate or split into another call.", maxFocusQuestions))
	}
	for i, q := range questions {
		q = strings.TrimSpace(q)
		if q == "" {
			return recoveryProblem("INVALID_ARGUMENTS", fmt.Sprintf("focus_questions[%d]", i), "EMPTY_VALUE").
				withAction("remove_empty_questions")
		}
		if utf8.RuneCountInString(q) > maxFocusQuestionRunes {
			return recoveryProblem("INVALID_ARGUMENTS", fmt.Sprintf("focus_questions[%d]", i), "VALUE_TOO_LONG").
				withAction(actionTrimInput).
				withHint(fmt.Sprintf("each focus_questions item must be at most %d characters.", maxFocusQuestionRunes))
		}
		if bypassInstructionHit(q) {
			return recoveryProblem(errRawIdentifier.Error(), fmt.Sprintf("focus_questions[%d]", i), bypassInstructionReason).
				withAction(actionRewriteField).
				withHint(bypassInstructionHint)
		}
	}
	return nil
}

func safeProjectAlias(pathStr string) string {
	name := filepath.Base(pathStr)
	if safeAliasRX.MatchString(name) {
		return name
	}
	return "asset"
}

// safeTopLevelDirs returns sorted, sanitized immediate directory names under
// repoPath so L1 can scope initial briefs without blind exploratory hops.
// Symlinks, dependency caches, unsafe names, and any name matching the outbound
// redaction gate are silently omitted. truncated reports that more safe names
// existed than maxTopLevelDirHints and the list was capped.
func safeTopLevelDirs(repoPath string, gate *redaction.Gate) (dirs []string, truncated bool) {
	if strings.TrimSpace(repoPath) == "" {
		return nil, false
	}
	entries, err := os.ReadDir(repoPath)
	if err != nil {
		return nil, false
	}
	for _, entry := range entries {
		// entry.Type().IsDir() is true only for real directories (never symlinks).
		if !entry.Type().IsDir() {
			continue
		}
		name := entry.Name()
		if skipTopLevelDirs[name] || !safeTopLevelDirRX.MatchString(name) {
			continue
		}
		if gate != nil {
			if v := gate.InspectJSON(map[string]any{"dir": name}); !v.Passed {
				continue
			}
		}
		dirs = append(dirs, name)
	}
	sort.Strings(dirs)
	truncated = len(dirs) > maxTopLevelDirHints
	if truncated {
		dirs = dirs[:maxTopLevelDirHints]
	}
	return dirs, truncated
}

const maxBuildUnitHints = 24

// safeRepoScale returns the repository's scale tier, an order-of-magnitude
// file count and the tier of each build unit, so L1 can tell a change in a
// heavy build graph from one in a small module of the same repository. Unit
// directories pass the same name rules and outbound gate as top_level_dirs;
// exact counts and lock sizes never leave the kernel.
func safeRepoScale(repoPath string, gate *redaction.Gate) (out map[string]any, truncated bool) {
	scale := repokernel.CachedScale(repoPath)
	if scale.Files == 0 {
		return nil, false
	}
	units := make([]map[string]any, 0, min(len(scale.Units), maxBuildUnitHints))
	for _, unit := range scale.Units {
		if !safeUnitDir(unit.Dir) {
			continue
		}
		if gate != nil {
			if v := gate.InspectJSON(map[string]any{"dir": unit.Dir}); !v.Passed {
				continue
			}
		}
		units = append(units, map[string]any{"dir": unit.Dir, "tier": unit.Tier})
	}
	truncated = len(units) > maxBuildUnitHints
	if truncated {
		units = units[:maxBuildUnitHints]
	}
	out = map[string]any{"tier": scale.Tier, "files": fileCountBucket(scale.Files)}
	if len(units) > 0 {
		out["build_units"] = units
	}
	return out, truncated
}

func safeUnitDir(dir string) bool {
	if dir == "." {
		return true
	}
	parts := strings.Split(dir, "/")
	if len(parts) > 4 {
		return false
	}
	for _, part := range parts {
		if skipTopLevelDirs[part] || !safeTopLevelDirRX.MatchString(part) {
			return false
		}
	}
	return true
}

func fileCountBucket(n int) string {
	switch {
	case n < 100:
		return "<100"
	case n < 1000:
		return "100-1k"
	case n < 10000:
		return "1k-10k"
	case n < 100000:
		return "10k-100k"
	}
	return "100k+"
}

func (s *Server) sidecarMaxWorkerCalls() int {
	return s.sidecarMaxWorkerCallsForMode("")
}

func (s *Server) sidecarMaxWorkerCallsForMode(mode string) int {
	maxCalls := config.DefaultSidecarMaxWorkerCalls
	if s.cfg != nil && s.cfg.Sidecar.MaxWorkerCalls > 0 {
		maxCalls = s.cfg.Sidecar.MaxWorkerCalls
	}
	if s.cfg != nil && mode != "" {
		if override := s.cfg.Sidecar.ModeMaxWorkerCalls[mode]; override > 0 && override < maxCalls {
			maxCalls = override
		}
	}
	return maxCalls
}

func (s *Server) modeWorkerLimits() map[string]int {
	if s.cfg == nil || len(s.cfg.Sidecar.ModeMaxWorkerCalls) == 0 {
		return nil
	}
	limits := make(map[string]int, len(s.cfg.Sidecar.ModeMaxWorkerCalls))
	for mode := range s.cfg.Sidecar.ModeMaxWorkerCalls {
		limits[mode] = s.sidecarMaxWorkerCallsForMode(mode)
	}
	return limits
}

func (s *Server) registeredAssetRefs() []string {
	if s.cfg == nil {
		return nil
	}
	refs := make([]string, 0, len(s.cfg.Domains.RepoRefs)+len(s.cfg.Domains.DocRefs))
	for ref := range s.cfg.Domains.RepoRefs {
		refs = append(refs, ref)
	}
	for ref, docID := range s.cfg.Domains.DocRefs {
		if s.allowDoc(docID) {
			refs = append(refs, ref)
		}
	}
	sort.Strings(refs)
	return refs
}

func (s *Server) assetRefSchema() map[string]any {
	refs := s.registeredAssetRefs()
	desc := "Registered logical asset handle from list_assets."
	if len(refs) > 0 {
		desc = "asset_refs: " + strings.Join(refs, ", ") + ". Pass a registered handle verbatim."
	}
	prop := map[string]any{
		"type":        "string",
		"description": desc,
	}
	if len(refs) > 0 {
		prop["enum"] = refs
	}
	return prop
}

// workerRunReadOnly decides whether l2_worker_run can honestly advertise
// readOnlyHint=true. It must mirror listSidecarAssets' write policy exactly:
// every registered repo ref must be in ReadOnlyRefs (research-only), and no
// DocRef may resolve to a writable doc (one that passes allowDoc, i.e. a
// ControlledDoc). Any writable repo or doc makes the hint false so hosts do
// not relax serial/write ordering for a mixed configuration.
func (s *Server) workerRunReadOnly() bool {
	if s.cfg == nil {
		return false
	}
	for ref := range s.cfg.Domains.RepoRefs {
		if !slices.Contains(s.cfg.Domains.ReadOnlyRefs, ref) {
			return false
		}
	}
	for _, docID := range s.cfg.Domains.DocRefs {
		if s.allowDoc(docID) {
			return false
		}
	}
	return true
}

func (s *Server) listSidecarAssets(ctx context.Context) []map[string]any {
	var assets []map[string]any
	if s.cfg == nil {
		return assets
	}

	repoKeys := make([]string, 0, len(s.cfg.Domains.RepoRefs))
	for k := range s.cfg.Domains.RepoRefs {
		repoKeys = append(repoKeys, k)
	}
	sort.Strings(repoKeys)
	for _, ref := range repoKeys {
		path := s.cfg.Domains.RepoRefs[ref]
		modes := []string{"research", "code"}
		readOnly := slices.Contains(s.cfg.Domains.ReadOnlyRefs, ref)
		if readOnly {
			modes = []string{"research"}
		}
		entry := map[string]any{
			"asset_ref":     ref,
			"asset_type":    "repo",
			"project_alias": safeProjectAlias(path),
			"allowed_modes": modes,
			// read_only reflects the configured write policy. Structural
			// read-only is computed per doc section by the skeleton kernel.
			"read_only": readOnly,
		}
		if ap := s.cfg.Sidecar.RepoAllowedPaths[ref]; len(ap) > 0 {
			entry["allowed_paths"] = slices.Clone(ap)
		}
		if desc, keywords := s.safeAssetHint(ref); desc != "" || len(keywords) > 0 {
			if desc != "" {
				entry["description"] = desc
			}
			if len(keywords) > 0 {
				entry["keywords"] = keywords
			}
		}
		dirs, dirsTruncated := safeTopLevelDirs(path, s.sidecarGate)
		entry["top_level_dirs_truncated"] = dirsTruncated
		if len(dirs) > 0 {
			entry["top_level_dirs"] = dirs
		}
		scale, unitsTruncated := safeRepoScale(path, s.sidecarGate)
		entry["build_units_truncated"] = unitsTruncated
		if scale != nil {
			entry["scale"] = scale
		}
		assets = append(assets, entry)
	}

	docKeys := make([]string, 0, len(s.cfg.Domains.DocRefs))
	for k := range s.cfg.Domains.DocRefs {
		docKeys = append(docKeys, k)
	}
	sort.Strings(docKeys)
	// Build one entry per allowed doc in sorted order first; enrichment runs
	// concurrently but writes only its own entry, so the final slice stays in
	// the original order.
	docEntries := make([]map[string]any, 0, len(docKeys))
	jobs := make([]docListJob, 0, len(docKeys))
	for _, ref := range docKeys {
		docID := s.cfg.Domains.DocRefs[ref]
		if !s.allowDoc(docID) {
			continue
		}
		entry := map[string]any{
			"asset_ref":     ref,
			"asset_type":    "doc",
			"allowed_modes": []string{"doc"},
		}
		if desc, keywords := s.safeAssetHint(ref); desc != "" || len(keywords) > 0 {
			if desc != "" {
				entry["description"] = desc
			}
			if len(keywords) > 0 {
				entry["keywords"] = keywords
			}
		}
		docEntries = append(docEntries, entry)
		jobs = append(jobs, docListJob{docID: docID, entry: entry})
	}
	s.enrichDocListAssets(ctx, jobs)
	assets = append(assets, docEntries...)
	return assets
}

// docListJob is one allowed doc whose base entry is enriched concurrently.
type docListJob struct {
	docID string
	entry map[string]any
}

// maxDocListConcurrency bounds simultaneous doc Meta/Skeleton provider calls
// from one list_assets full view.
const maxDocListConcurrency = 3

// defaultDocListEnrichTimeout is the fail-soft cap for one doc's Meta+Outline
// enrichment. It is deliberately shorter than the provider's own 60s timeout so
// one slow document cannot serialize the whole asset list.
const defaultDocListEnrichTimeout = 3 * time.Second

// enrichDocListAssets fetches doc projections with bounded concurrency and a
// per-doc short timeout. Every doc fails soft: a Meta/Skeleton/timeout error
// omits the corresponding optional fields exactly as the serial path did, and
// no provider error text reaches the response.
func (s *Server) enrichDocListAssets(parent context.Context, jobs []docListJob) {
	if s.docs == nil || len(jobs) == 0 {
		// Even without a kernel the entries already carry their base fields.
		return
	}
	timeout := s.docListTimeout
	if timeout <= 0 {
		timeout = defaultDocListEnrichTimeout
	}
	sem := make(chan struct{}, maxDocListConcurrency)
	var wg sync.WaitGroup
	for _, job := range jobs {
		// Create each budget before goroutine scheduling so a delayed waiter
		// cannot restart its own 3s window after the first batch finishes.
		docCtx, cancel := context.WithTimeout(parent, timeout)
		wg.Add(1)
		go func(j docListJob, docCtx context.Context, cancel context.CancelFunc) {
			defer wg.Done()
			defer cancel()
			select {
			case sem <- struct{}{}:
				// The deadline and semaphore may become ready together. Recheck
				// after acquiring so an expired queue wait cannot enter the
				// provider merely because select chose the send case.
				if docCtx.Err() != nil {
					<-sem
					markDocProjectionUnavailable(j.entry)
					return
				}
			case <-docCtx.Done():
				markDocProjectionUnavailable(j.entry)
				return
			}
			defer func() { <-sem }()
			s.enrichOneDocListAsset(docCtx, j.entry, j.docID)
		}(job, docCtx, cancel)
	}
	wg.Wait()
}

func markDocProjectionUnavailable(entry map[string]any) {
	entry["section_count"] = 0
	entry["sections_truncated"] = false
}

func (s *Server) enrichOneDocListAsset(ctx context.Context, entry map[string]any, docID string) {
	if meta, err := s.docs.PublicMeta(ctx, docID); err == nil {
		entry["revision"] = meta.Revision
		entry["title"] = meta.Title
	}
	if nodes, _, err := s.docs.Skeleton(ctx, docID, false); err == nil {
		// Keep the kernel-computed ReadOnly (protected OR structurally
		// invalid target). Do NOT overwrite it with Protected: a
		// non-protected but structurally unwriteable section must stay
		// marked read-only.
		kept, sectionCount, outlineTruncated := dockernel.CapOutline(nodes, dockernel.MaxAssetOutlineSections)
		entry["sections"] = kept
		entry["section_count"] = sectionCount
		entry["sections_truncated"] = outlineTruncated
	} else {
		entry["section_count"] = 0
		entry["sections_truncated"] = false
	}
}

// safeAssetHint returns operator-configured description/keywords only after
// the outbound redaction gate has inspected them. A failing description is
// omitted; offending keywords are dropped individually. Hints are never
// extracted from README or document content.
func (s *Server) safeAssetHint(ref string) (string, []string) {
	hint, ok := s.cfg.Domains.AssetHints[ref]
	if !ok {
		return "", nil
	}
	desc := strings.TrimSpace(hint.Description)
	if desc != "" && s.sidecarGate != nil {
		if v := s.sidecarGate.InspectJSON(map[string]any{"description": desc}); !v.Passed {
			desc = ""
		}
	}
	keywords := make([]string, 0, len(hint.Keywords))
	for _, kw := range hint.Keywords {
		kw = strings.TrimSpace(kw)
		if kw == "" {
			continue
		}
		if s.sidecarGate != nil {
			if v := s.sidecarGate.InspectJSON(map[string]any{"keyword": kw}); !v.Passed {
				continue
			}
		}
		keywords = append(keywords, kw)
	}
	return desc, keywords
}

func (s *Server) buildSidecarTools() []toolDef {
	props := map[string]any{
		"mode": map[string]any{
			"type":        "string",
			"enum":        []string{"research", "doc", "code"},
			"description": "Execution mode: research (read-only codebase investigation), doc (sandboxed doc authoring + gate), or code (isolated worktree implementation + harvestAgent scope filter).",
		},
		"asset_ref": s.assetRefSchema(),
		"task_brief": map[string]any{
			"type":        "string",
			"minLength":   1,
			"maxLength":   maxTaskBriefRunes,
			"description": "Natural-language engineering brief describing goals, scope, and deliverables. Never include host paths, URLs, hostnames, or credentials.",
		},
		"focus_questions": map[string]any{
			"type":        "array",
			"maxItems":    maxFocusQuestions,
			"items":       map[string]any{"type": "string", "minLength": 1, "maxLength": maxFocusQuestionRunes},
			"description": "Specific sub-questions, edge cases, or verification checks the L2 worker must resolve with evidence.",
		},
		"pool": map[string]any{
			"type":        "string",
			"description": "Optional authorized L2 inner pool override (validated against sidecar pool routing policy).",
		},
	}

	return []toolDef{
		{
			name:  "list_assets",
			tiers: controlAndDomain,
			spec: spec(
				"list_assets",
				"List registered controlled assets (asset_ref handles, safe project aliases, allowed modes, sanitized top-level repo directory hints, repository scale tiers with per-build-unit tiers, and non-sensitive document section outline). Never exposes host paths. Optional view: full (default; enumerates assets and enriches docs with bounded concurrent fail-soft projection) or budget (zero-IO lightweight snapshot returning only status, max_worker_calls and worker_budget; it does NOT return assets and must not be used for asset discovery).",
				obj([]string{}, map[string]any{
					"view": map[string]any{
						"type":        "string",
						"enum":        []string{"full", "budget"},
						"description": "full (default) returns the complete asset list; budget returns only the live worker budget for cheap polling and performs no repository/doc/provider IO.",
						"default":     "full",
					},
				}),
			),
			// Listing is always a pure read; advertise it so compliant hosts
			// may dispatch independent list calls concurrently.
			annotations: func() map[string]any { return map[string]any{"readOnlyHint": true} },
			handler: func(ctx context.Context, _ tier.Tier, args json.RawMessage) (any, error) {
				var in struct {
					View string `json:"view"`
				}
				if err := decodeArgs(args, &in); err != nil {
					return nil, err
				}
				view := strings.TrimSpace(in.View)
				if view == "" {
					view = "full"
				}
				if view != "full" && view != "budget" {
					return nil, recoveryProblem("INVALID_ARGUMENTS", "view", "NOT_IN_ENUM").
						withAllowed("full", "budget").
						withAction(actionRewriteField).
						withHint("view must be one of: full, budget.")
				}
				base := map[string]any{
					"status":           "OK",
					"max_worker_calls": s.sidecarMaxWorkerCalls(),
					"worker_budget":    s.currentBudget(ctx),
				}
				if view == "budget" {
					// Deliberately no assets key and no repo/doc/provider IO:
					// budget polling must stay a mutex read + JSON assembly.
					return base, nil
				}
				base["assets"] = s.listSidecarAssets(ctx)
				return base, nil
			},
		},
		{
			name: "l2_worker_run",
			// L1-only: the L2 transport is the domain-reasoner tier and must
			// never nest-dispatch another worker run (budget attribution and
			// write serialization would collapse). An L2 caller still reaches
			// the tier check and gets -32001; the tool is also absent from its
			// tools/list.
			tiers: l1Only,
			spec: spec(
				"l2_worker_run",
				"Dispatch a natural-language engineering brief and focus questions to an isolated L2 native worker (mode: research | doc | code) on a registered asset_ref. Consolidate sub-questions into 1-2 calls per asset, dispatch independent multi-asset calls in parallel in one turn, and include already-verified paths/modules when following up on the same asset; hard session budget enforced. All outputs pass OutboundRedactionGate before returning.",
				obj([]string{"mode", "asset_ref", "task_brief"}, props),
			),
			// Dynamic: only a deployment whose every repo is read-only and
			// which has no writable doc is genuinely read-only. Mixed
			// code/doc configurations must advertise false.
			annotations: func() map[string]any {
				return map[string]any{"readOnlyHint": s.workerRunReadOnly()}
			},
			handler: func(ctx context.Context, _ tier.Tier, args json.RawMessage) (out any, retErr error) {
				var in struct {
					Mode           string   `json:"mode"`
					AssetRef       string   `json:"asset_ref"`
					TaskBrief      string   `json:"task_brief"`
					FocusQuestions []string `json:"focus_questions,omitempty"`
					Pool           string   `json:"pool,omitempty"`
				}
				if err := decodeArgs(args, &in); err != nil {
					return nil, err
				}
				in.Mode = strings.TrimSpace(in.Mode)
				in.AssetRef = strings.TrimSpace(in.AssetRef)
				in.TaskBrief = strings.TrimSpace(in.TaskBrief)
				if in.Mode != "research" && in.Mode != "doc" && in.Mode != "code" {
					return nil, recoveryProblem("INVALID_ARGUMENTS", "mode", "NOT_IN_ENUM").
						withAllowed(allowedWorkerModes...).
						withAction(actionRewriteField).
						withHint("mode must be one of: research, doc, code.")
				}
				if problem := validateWorkerInputs(in.TaskBrief, in.FocusQuestions); problem != nil {
					problem.WorkerBudget = budgetPtr(s.currentBudget(ctx))
					return nil, problem
				}

				// Per-call observability span: duration, concurrency and result
				// category are emitted as one content-free worker_run event.
				// One opaque id joins this event to every llm/client and
				// llm/agent trace line (agent/synthesis/rewrite/fallback) for
				// the whole dispatch. It never enters the L1 payload.
				workerRunID := runid.New()
				ctx = runid.WithContext(ctx, workerRunID)
				startedAt := time.Now().UTC()
				active, peak, leave := s.security.EnterRun()
				var (
					eventPool       string
					gateAttempts    int
					gateRewrites    int
					usedFallback    bool
					emittedRunEvent bool
					// reservationSeq is this call's own reserve number;
					// budgetReserved distinguishes a stop before/after the
					// budget slot was consumed.
					reservationSeq     int
					budgetReserved     bool
					budgetRefunded     bool
					runErrorStage      string
					runErrorPath       string
					runTiming          WorkerTiming
					runStageAccounting *WorkerStageAccounting
				)
				emitRun := func(resultCategory, errorCode string) {
					if emittedRunEvent || s.security == nil {
						return
					}
					emittedRunEvent = true
					fields := map[string]any{
						"event":            auditlog.EventWorkerRun,
						"worker_run_id":    workerRunID,
						"mode":             in.Mode,
						"asset_ref":        in.AssetRef,
						"pool":             eventPool,
						"result":           resultCategory,
						"error_code":       errorCode,
						"started_at":       startedAt.Format(time.RFC3339Nano),
						"duration_ms":      time.Since(startedAt).Milliseconds(),
						"concurrency":      active,
						"concurrency_peak": peak,
						"attempts":         gateAttempts,
						"rewrites":         gateRewrites,
						"fallback":         usedFallback,
						"timing":           runTiming,
					}
					if runStageAccounting != nil {
						fields["stage_accounting"] = runStageAccounting
					}
					if budgetRefunded {
						fields["budget_refunded"] = true
					}
					if runErrorStage != "" {
						fields["error_stage"] = runErrorStage
					}
					if runErrorPath != "" {
						fields["error_path"] = runErrorPath
					}
					_ = s.security.Emit(s.sanitizeWorkerRunFields(fields))
				}
				defer func() {
					// Normalize a raw context.Canceled (worker/agent/early stop)
					// to the unified typed cancellation so the audit category
					// and the outer terminal response share one code. The typed
					// marker carries reservation facts for structuredContent.
					if retErr != nil && isWorkerCancellation(retErr) {
						retErr = &requestCancelledError{
							budgetReserved: budgetReserved,
							reservationSeq: reservationSeq,
							cause:          retErr,
						}
					}
					category := workerRunCategory(retErr)
					code := ""
					if retErr != nil {
						code = workerErrorCode(retErr)
						if typed := repokernel.FindHarvestError(retErr); typed != nil {
							runErrorStage, runErrorPath = typed.Stage, typed.Path
						}
					}
					emitRun(category, code)
					leave()
				}()

				req := SidecarWorkerRequest{
					Mode:           in.Mode,
					AssetRef:       in.AssetRef,
					TaskBrief:      in.TaskBrief,
					FocusQuestions: in.FocusQuestions,
					WorkerRunID:    workerRunID,
				}

				// Resolve registered handle and verify mode permission.
				if targetPath, ok := s.cfg.Domains.RepoRefs[in.AssetRef]; ok {
					req.AssetType = "repo"
					req.TargetPath = targetPath
					allowedModes := []string{"research", "code"}
					if s.cfg.Domains.IsReadOnlyTarget(in.AssetRef, targetPath) {
						allowedModes = []string{"research"}
					}
					if in.Mode == "doc" || in.Mode == "code" && s.cfg.Domains.IsReadOnlyTarget(in.AssetRef, targetPath) {
						s.securityDecision(auditlog.DecisionModeDenied, map[string]any{"tool": "l2_worker_run", "mode": in.Mode, "asset_ref": in.AssetRef})
						return nil, s.modeDeniedProblem(in.AssetRef, allowedModes, ctx)
					}
					if ap := s.cfg.Sidecar.RepoAllowedPaths[in.AssetRef]; len(ap) > 0 {
						req.AllowedPaths = slices.Clone(ap)
					}
				} else if docID, ok := s.cfg.Domains.DocRefs[in.AssetRef]; ok && s.allowDoc(docID) {
					req.AssetType = "doc"
					req.DocID = docID
					if in.Mode != "doc" {
						s.securityDecision(auditlog.DecisionModeDenied, map[string]any{"tool": "l2_worker_run", "mode": in.Mode, "asset_ref": in.AssetRef})
						return nil, s.modeDeniedProblem(in.AssetRef, []string{"doc"}, ctx)
					}
				} else {
					s.securityDecision(auditlog.DecisionRefUnknown, map[string]any{"tool": "l2_worker_run", "asset_ref": in.AssetRef})
					return nil, recoveryProblem(errRefUnknown.Error(), "asset_ref", "UNREGISTERED_REF").
						withAllowed(s.registeredAssetRefs()...).
						withAction(actionUseListAssets).
						withHint("Use only a registered asset_ref handle from list_assets verbatim; never pass a guessed repo, directory, worktree, or document name.").
						withBudget(s.currentBudget(ctx))
				}

				// Resolve authorized L2 inner pool according to Sidecar routing policy.
				pool, err := s.cfg.ResolveSidecarPool(in.Mode, in.Pool)
				if err != nil {
					s.securityDecision(auditlog.DecisionPoolDenied, map[string]any{"tool": "l2_worker_run", "mode": in.Mode, "asset_ref": in.AssetRef, "requested_pool": in.Pool})
					return nil, recoveryProblem("INNER_LLM_POOL_DENIED", "pool", "POOL_NOT_AUTHORIZED").
						withAction(actionOmitPool).
						withHint("The requested pool override is not authorized for this mode; omit pool to use the routed default.").
						withBudget(s.currentBudget(ctx))
				}
				req.Pool = pool
				eventPool = pool

				if s.sidecarWorker == nil {
					return nil, errors.New("L2_WORKER_UNCONFIGURED")
				}

				// Circuit admission and terminal breaker accounting live in
				// Server.handleToolCall so the final leaksToL1 backstop and the
				// outer control-plane rejection are both covered exactly once.

				// Enforce the total session ceiling and the independent
				// per-mode ceiling.
				maxCalls := s.sidecarMaxWorkerCalls()
				modeMaxCalls := s.sidecarMaxWorkerCallsForMode(in.Mode)
				// Code-chain time admission runs before the slot is reserved,
				// so a refused cold start never spends a worker call.
				chainDone, chainProblem := s.allowCodeChain(ctx, in.Mode, in.AssetRef, maxCalls)
				if chainProblem != nil {
					s.securityDecision(auditlog.DecisionBudgetExceeded, map[string]any{
						"tool": "l2_worker_run", "mode": in.Mode, "asset_ref": in.AssetRef,
						"pool": pool, "max": maxCalls,
					})
					return nil, chainProblem
				}
				defer chainDone()
				used, allowed := reserveWorkerCallForMode(ctx, maxCalls, in.Mode, modeMaxCalls)
				if !allowed {
					s.securityDecision(auditlog.DecisionBudgetExceeded, map[string]any{
						"tool": "l2_worker_run", "mode": in.Mode, "asset_ref": in.AssetRef,
						"pool": pool, "max": maxCalls,
					})
					return nil, recoveryProblem("WORKER_CALL_BUDGET_EXCEEDED", "worker_budget", "BUDGET_EXHAUSTED").
						markNonRecoverable().
						withAction(actionFinishReportGaps).
						withHint("The per-session worker-call budget is exhausted; finish with the evidence and gaps already collected.").
						withBudget(s.currentBudget(ctx))
				}
				budgetReserved = true
				reservationSeq = used
				if st, ok := ctx.Value(callBudgetStateKey{}).(*callBudgetState); ok && st != nil {
					st.reserved = true
					st.seq = used
				}

				res, runErr := s.sidecarWorker.Run(ctx, req)
				gateAttempts, gateRewrites, usedFallback = res.GateAttempts, res.GateRewrites, res.Fallback
				runTiming = res.Timing
				runStageAccounting = res.StageAccounting
				if st, ok := ctx.Value(callBudgetStateKey{}).(*callBudgetState); ok && st != nil && res.RelPaths != nil {
					st.relPaths = res.RelPaths
				}
				if runErr != nil {
					if _, refunded := refundWorkerCall(ctx, in.Mode, runErr); refunded {
						budgetRefunded = true
					}
					if runErr.Error() == redaction.CodeBlocked {
						s.securityDecision(auditlog.DecisionGateBlocked, map[string]any{"tool": "l2_worker_run", "mode": in.Mode, "asset_ref": in.AssetRef, "pool": pool, "attempts": gateAttempts, "rewrites": gateRewrites})
					}
					return nil, runErr
				}
				outMap := make(map[string]any, len(res.Payload)+3)
				for k, v := range res.Payload {
					outMap[k] = v
				}
				outMap["mode"] = in.Mode
				outMap["asset_ref"] = in.AssetRef
				// Live shared snapshot at return time plus this call's own
				// reservation sequence, so concurrent completions report the
				// current used count rather than the reserve-time number.
				outMap["worker_budget"] = s.terminalBudgetForMode(ctx, used, in.Mode)
				// Deterministic question-coverage index: validate the LLM
				// self-report against request indices and findings range, then
				// compute uncovered_q. Routing hint only; status is not proof.
				normalizeFocusCoverage(outMap, in.FocusQuestions)

				// Final deterministic redaction backstop inside the tool
				// handler. The outer Server.leaksToL1 check remains the last
				// gate before bytes cross to L1; breaker accounting happens
				// after that check in handleToolCall.
				if s.sidecarGate != nil {
					finalGate := s.sidecarGate
					if res.RelPaths != nil {
						finalGate = finalGate.WithRelPathSet(res.RelPaths)
					}
					if v := finalGate.InspectJSON(withNeutralOperationID(outMap)); !v.Passed {
						summary := v.AuditSummary()
						s.securityDecision(auditlog.DecisionGateBlocked, map[string]any{
							"tool": "l2_worker_run", "mode": in.Mode, "asset_ref": in.AssetRef, "pool": pool,
							"stage": "mcp_final", "categories": summary["categories"], "rules": summary["rules"],
							"violation_count": summary["violation_count"], "payload_sha256": summary["payload_sha256"],
							"field_paths":           summary["field_paths"],
							"field_paths_truncated": summary["field_paths_truncated"],
						})
						// A doc commit that may already have written must never be
						// replayed by L1, even when only the final receipt is blocked.
						if in.Mode == "doc" && res.DocReconcileRequired {
							return nil, errors.New("DOC_RECONCILIATION_REQUIRED_DO_NOT_REPLAY")
						}
						return nil, errors.New(redaction.CodeBlocked)
					}
				}
				// The outer L1 backstop (finalizeToolResponse) replaces a blocked
				// frame with a plain control-plane error, which would drop the
				// replay lock. Run the same predicate on the same bytes here so a
				// doc commit that may already have written still answers
				// DO_NOT_REPLAY on that exit too.
				if in.Mode == "doc" && res.DocReconcileRequired {
					raw, err := json.Marshal(outMap)
					if err != nil {
						return nil, errors.New("DOC_RECONCILIATION_REQUIRED_DO_NOT_REPLAY")
					}
					if hit, blocked := s.inspectL1Payload(raw, res.RelPaths); blocked {
						s.securityDecision(auditlog.DecisionFinalLeakBlocked, map[string]any{
							"tool": "l2_worker_run", "mode": in.Mode, "asset_ref": in.AssetRef, "pool": pool,
							"stage": "mcp_l1_backstop", "reason": hit.Reason, "rule": hit.Rule, "field_path": hit.FieldPath,
							"violation_count": 1, "payload_sha256": sha256Hex(raw),
						})
						return nil, errors.New("DOC_RECONCILIATION_REQUIRED_DO_NOT_REPLAY")
					}
				}
				return outMap, nil
			},
		},
	}
}

func reserveWorkerCall(ctx context.Context, limit int) (int, bool) {
	return reserveWorkerCallForMode(ctx, limit, "", 0)
}

func reserveWorkerCallForMode(ctx context.Context, limit int, mode string, modeLimit int) (int, bool) {
	sess, ok := ctx.Value(sessionKey{}).(*session)
	if !ok || sess == nil {
		return 1, limit > 0
	}
	return sess.reserveWorkerForMode(limit, mode, modeLimit)
}

// refundWorkerCall gives a code session at most one replacement slot for a
// recognized internal harvest/path/CAS failure. It never refunds outbound
// redaction, policy, budget, cancellation or generic execution failures.
func refundWorkerCall(ctx context.Context, mode string, err error) (int, bool) {
	if mode != "code" || !repokernel.IsRefundableHarvestError(err) {
		return 0, false
	}
	sess, ok := ctx.Value(sessionKey{}).(*session)
	if !ok || sess == nil {
		return 0, false
	}
	return sess.refundCodeOnce()
}
