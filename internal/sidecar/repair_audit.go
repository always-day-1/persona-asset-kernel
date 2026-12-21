package sidecar

import (
	"context"
	"sync"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
)

// repairAuditRecorder accumulates content-free recovery actions for one worker
// run. It is safe for concurrent batch results, but only stable vocabulary and
// counts are recorded: no field paths, model text or original path strings.
type repairAuditRecorder struct {
	mu         sync.Mutex
	actions    []map[string]any
	rewrites   []map[string]any
	pathStats  runtimePathStats
	pathRounds int
}

func newRepairAuditRecorder() *repairAuditRecorder {
	return &repairAuditRecorder{}
}

func (r *repairAuditRecorder) recordAction(trigger, action, outcome, pool string, round, fieldCount int) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.actions = append(r.actions, map[string]any{
		"trigger":     trigger,
		"action":      action,
		"outcome":     outcome,
		"pool":        pool,
		"round":       round,
		"field_count": fieldCount,
	})
}

// recordRewrite keeps the closed scope of one model rewrite: a rewrite_mode
// enum and counts only.
func (r *repairAuditRecorder) recordRewrite(mode, pool string, round, fieldCount, missingKeys int) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rewrites = append(r.rewrites, map[string]any{
		"rewrite_mode":             mode,
		"missing_patch_keys_count": missingKeys,
		"pool":                     pool,
		"round":                    round,
		"field_count":              fieldCount,
	})
}

func (r *repairAuditRecorder) addPathStats(stats runtimePathStats) {
	if r == nil || (stats.ChangedFields == 0 && stats.AnchorUnglued == 0) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pathStats = r.pathStats.add(stats)
	r.pathRounds++
}

func (r *repairAuditRecorder) snapshot() ([]map[string]any, runtimePathStats, int) {
	if r == nil {
		return nil, runtimePathStats{}, 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	actions := make([]map[string]any, len(r.actions))
	copy(actions, r.actions)
	return actions, r.pathStats, r.pathRounds
}

func (r *repairAuditRecorder) rewriteSnapshot() []map[string]any {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	rewrites := make([]map[string]any, len(r.rewrites))
	copy(rewrites, r.rewrites)
	return rewrites
}

type repairAuditContextKey struct{}

func withRepairAuditRecorder(ctx context.Context, r *repairAuditRecorder) context.Context {
	if r == nil {
		return ctx
	}
	return context.WithValue(ctx, repairAuditContextKey{}, r)
}

func repairAuditFromContext(ctx context.Context) *repairAuditRecorder {
	r, _ := ctx.Value(repairAuditContextKey{}).(*repairAuditRecorder)
	return r
}

func recordRepairAction(ctx context.Context, trigger, outcome, pool string, round, fieldCount int) {
	if r := repairAuditFromContext(ctx); r != nil {
		r.recordAction(trigger, "whole_field_rewrite", outcome, pool, round, fieldCount)
	}
}

func recordRewriteMode(ctx context.Context, mode, pool string, round, fieldCount, missingKeys int) {
	if r := repairAuditFromContext(ctx); r != nil {
		r.recordRewrite(mode, pool, round, fieldCount, missingKeys)
	}
}

func (w *Worker) emitRepairAudit(req mcp.SidecarWorkerRequest, r *repairAuditRecorder) {
	if w == nil || w.Security == nil || !w.Security.Enabled() || r == nil {
		return
	}
	actions, pathStats, pathRounds := r.snapshot()
	rewrites := r.rewriteSnapshot()
	if len(actions) == 0 && len(rewrites) == 0 && pathStats.ChangedFields == 0 {
		return
	}
	now := w.now
	if now == nil {
		now = time.Now
	}
	decidedAt := now().UTC().Format(time.RFC3339Nano)
	base := func(event string) map[string]any {
		ev := map[string]any{
			"event":         event,
			"worker_run_id": req.WorkerRunID,
			"mode":          safeWorkerAuditMode(req.Mode),
			"decided_at":    decidedAt,
		}
		if ref := mcp.SafeAuditAssetRef(w.cfg, req.AssetRef); ref != "" {
			ev["asset_ref"] = ref
		}
		return ev
	}
	for _, action := range actions {
		ev := base("redaction_repair_action")
		for k, v := range action {
			ev[k] = v
		}
		_ = w.Security.Emit(ev)
	}
	for _, rewrite := range rewrites {
		ev := base("redaction_rewrite_mode")
		for k, v := range rewrite {
			ev[k] = v
		}
		_ = w.Security.Emit(ev)
	}
	if pathStats.ChangedFields > 0 {
		ev := base("runtime_path_normalization")
		ev["changed_fields"] = pathStats.ChangedFields
		ev["relative_replacements"] = pathStats.Relative
		ev["temp_replacements"] = pathStats.Temp
		ev["cache_replacements"] = pathStats.Cache
		ev["anchor_unglued"] = pathStats.AnchorUnglued
		if pathStats.LegacyProse > 0 {
			ev["legacy_prose_replacements"] = pathStats.LegacyProse
		}
		ev["rounds"] = pathRounds
		_ = w.Security.Emit(ev)
	}
}
