package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

// SidecarL1Tools is the exact 2-tool L1 surface exposed by the server.
var SidecarL1Tools = []string{
	"l2_worker_run",
	"list_assets",
}

const sidecarInitializeInstructions = "Asset Kernel Lightweight Sidecar rules: use only list_assets and l2_worker_run with registered asset_ref handles. Dispatch independent multi-asset research calls in parallel in the same turn, consolidate related questions per asset into 1-2 calls (hard session budget enforced), carry a concise summary of already-verified paths/modules on any follow-up call to avoid cold-start re-exploration, and require full-repo non-primary directory verification before accepting any negative claim that a script/config/check is absent. Never include host absolute paths, leading-slash paths (write repo-relative paths such as internal/x.go), URLs, hostnames, emails, or credentials in arguments or answers."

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
}

// SidecarWorkerResult is the redacted structured payload returned by an L2 worker.
type SidecarWorkerResult struct {
	Payload map[string]any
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
// redaction gate are silently omitted.
func safeTopLevelDirs(repoPath string, gate *redaction.Gate) []string {
	if strings.TrimSpace(repoPath) == "" {
		return nil
	}
	entries, err := os.ReadDir(repoPath)
	if err != nil {
		return nil
	}
	dirs := make([]string, 0, min(len(entries), maxTopLevelDirHints))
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
	if len(dirs) > maxTopLevelDirHints {
		dirs = dirs[:maxTopLevelDirHints]
	}
	return dirs
}

const maxBuildUnitHints = 24

// safeRepoScale returns the repository's scale tier, an order-of-magnitude
// file count and the tier of each build unit, so L1 can tell a change in a
// heavy build graph from one in a small module of the same repository. Unit
// directories pass the same name rules and outbound gate as top_level_dirs;
// exact counts and lock sizes never leave the kernel.
func safeRepoScale(repoPath string, gate *redaction.Gate) map[string]any {
	scale := repokernel.CachedScale(repoPath)
	if scale.Files == 0 {
		return nil
	}
	units := make([]map[string]any, 0, min(len(scale.Units), maxBuildUnitHints))
	for _, unit := range scale.Units {
		if len(units) == maxBuildUnitHints {
			break
		}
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
	out := map[string]any{"tier": scale.Tier, "files": fileCountBucket(scale.Files)}
	if len(units) > 0 {
		out["build_units"] = units
	}
	return out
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
	if s.cfg != nil && s.cfg.Sidecar.MaxWorkerCalls > 0 {
		return s.cfg.Sidecar.MaxWorkerCalls
	}
	return config.DefaultSidecarMaxWorkerCalls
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
		if slices.Contains(s.cfg.Domains.ReadOnlyRefs, ref) {
			modes = []string{"research"}
		}
		entry := map[string]any{
			"asset_ref":     ref,
			"asset_type":    "repo",
			"project_alias": safeProjectAlias(path),
			"allowed_modes": modes,
		}
		if ap := s.cfg.Sidecar.RepoAllowedPaths[ref]; len(ap) > 0 {
			entry["allowed_paths"] = slices.Clone(ap)
		}
		if dirs := safeTopLevelDirs(path, s.sidecarGate); len(dirs) > 0 {
			entry["top_level_dirs"] = dirs
		}
		if scale := safeRepoScale(path, s.sidecarGate); scale != nil {
			entry["scale"] = scale
		}
		assets = append(assets, entry)
	}

	docKeys := make([]string, 0, len(s.cfg.Domains.DocRefs))
	for k := range s.cfg.Domains.DocRefs {
		docKeys = append(docKeys, k)
	}
	sort.Strings(docKeys)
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
		if s.docs != nil {
			if meta, err := s.docs.PublicMeta(ctx, docID); err == nil {
				entry["revision"] = meta.Revision
				entry["title"] = meta.Title
			}
			if nodes, _, err := s.docs.Skeleton(ctx, docID, false); err == nil {
				for i := range nodes {
					nodes[i].ReadOnly = nodes[i].Protected
				}
				entry["sections"] = nodes
			}
		}
		assets = append(assets, entry)
	}
	return assets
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
			"description": "Natural-language engineering brief describing goals, scope, and deliverables. Never include host paths, URLs, hostnames, or credentials.",
		},
		"focus_questions": map[string]any{
			"type":        "array",
			"items":       strT,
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
				"List registered controlled assets (asset_ref handles, safe project aliases, allowed modes, sanitized top-level repo directory hints, repository scale tiers with per-build-unit tiers, and non-sensitive document section outline). Never exposes host paths.",
				obj([]string{}, map[string]any{}),
			),
			handler: func(ctx context.Context, _ tier.Tier, args json.RawMessage) (any, error) {
				var empty struct{}
				if err := decodeArgs(args, &empty); err != nil {
					return nil, err
				}
				return map[string]any{
					"status":           "OK",
					"assets":           s.listSidecarAssets(ctx),
					"max_worker_calls": s.sidecarMaxWorkerCalls(),
				}, nil
			},
		},
		{
			name:  "l2_worker_run",
			tiers: controlAndDomain,
			spec: spec(
				"l2_worker_run",
				"Dispatch a natural-language engineering brief and focus questions to an isolated L2 native worker (mode: research | doc | code) on a registered asset_ref. Consolidate sub-questions into 1-2 calls per asset, dispatch independent multi-asset calls in parallel in one turn, and include already-verified paths/modules when following up on the same asset; hard session budget enforced. All outputs pass OutboundRedactionGate before returning.",
				obj([]string{"mode", "asset_ref", "task_brief"}, props),
			),
			handler: func(ctx context.Context, _ tier.Tier, args json.RawMessage) (any, error) {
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
				if in.TaskBrief == "" || (in.Mode != "research" && in.Mode != "doc" && in.Mode != "code") {
					return nil, errors.New("INVALID_ARGUMENTS")
				}

				req := SidecarWorkerRequest{
					Mode:           in.Mode,
					AssetRef:       in.AssetRef,
					TaskBrief:      in.TaskBrief,
					FocusQuestions: in.FocusQuestions,
				}

				// Resolve registered handle and verify mode permission.
				if targetPath, ok := s.cfg.Domains.RepoRefs[in.AssetRef]; ok {
					req.AssetType = "repo"
					req.TargetPath = targetPath
					if in.Mode == "doc" {
						return nil, errors.New("MODE_DENIED")
					}
					if in.Mode == "code" && s.cfg.Domains.IsReadOnlyTarget(in.AssetRef, targetPath) {
						return nil, errors.New("MODE_DENIED")
					}
					if ap := s.cfg.Sidecar.RepoAllowedPaths[in.AssetRef]; len(ap) > 0 {
						req.AllowedPaths = slices.Clone(ap)
					}
				} else if docID, ok := s.cfg.Domains.DocRefs[in.AssetRef]; ok && s.allowDoc(docID) {
					req.AssetType = "doc"
					req.DocID = docID
					if in.Mode != "doc" {
						return nil, errors.New("MODE_DENIED")
					}
				} else {
					return nil, errRefUnknown
				}

				// Resolve authorized L2 inner pool according to Sidecar routing policy.
				pool, err := s.cfg.ResolveSidecarPool(in.Mode, in.Pool)
				if err != nil {
					return nil, errors.New("INNER_LLM_POOL_DENIED")
				}
				req.Pool = pool

				if s.sidecarWorker == nil {
					return nil, errors.New("L2_WORKER_UNCONFIGURED")
				}

				if !s.breaker.allow() {
					return nil, errors.New(CodeRedactionCircuitOpen)
				}

				// Enforce hard per-session max_worker_calls guardrail.
				maxCalls := s.sidecarMaxWorkerCalls()
				used, allowed := reserveWorkerCall(ctx, maxCalls)
				if !allowed {
					return nil, errors.New("WORKER_CALL_BUDGET_EXCEEDED")
				}

				res, err := s.sidecarWorker.Run(ctx, req)
				if err != nil {
					if err.Error() == redaction.CodeBlocked {
						s.breaker.record(true)
					}
					return nil, err
				}
				out := make(map[string]any, len(res.Payload)+3)
				for k, v := range res.Payload {
					out[k] = v
				}
				out["mode"] = in.Mode
				out["asset_ref"] = in.AssetRef
				out["worker_budget"] = map[string]any{
					"used":      used,
					"max":       maxCalls,
					"remaining": max(0, maxCalls-used),
				}

				// Final deterministic redaction backstop before emitting to L1.
				if s.sidecarGate != nil {
					if v := s.sidecarGate.InspectJSON(out); !v.Passed {
						s.breaker.record(true)
						if in.Mode == "doc" && res.DocReconcileRequired {
							return nil, errors.New("DOC_RECONCILIATION_REQUIRED_DO_NOT_REPLAY")
						}
						return nil, errors.New(redaction.CodeBlocked)
					}
				}
				s.breaker.record(false)
				return out, nil
			},
		},
	}
}

func reserveWorkerCall(ctx context.Context, limit int) (int, bool) {
	sess, ok := ctx.Value(sessionKey{}).(*session)
	if !ok || sess == nil {
		return 1, limit > 0
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.workerCalls >= limit {
		return sess.workerCalls, false
	}
	sess.workerCalls++
	return sess.workerCalls, true
}
