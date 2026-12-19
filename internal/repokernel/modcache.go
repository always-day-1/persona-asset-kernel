package repokernel

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

// Stable, path-free rejection categories for gates.modcache_dir candidates.
// They identify which trust gate refused a candidate, never the host path.
const (
	// modCacheReasonTrustedDir is used when config.TrustedRuntimeDir refuses the
	// configured entry: malformed/non-clean path, missing target, untrusted
	// owner/mode, or overlap with a controlled domain path.
	modCacheReasonTrustedDir = "trusted_runtime_dir_denied"
	// modCacheReasonDownload is used when the canonical cache/download tree
	// fails runtimeDir (symlink mismatch, controlled-root overlap, owner or
	// permission checks), or the download tree is absent.
	modCacheReasonDownload = "download_cache_untrusted_or_missing"
)

// modCacheWarnSink receives the single aggregated diagnostic emitted when
// every configured module-cache candidate is rejected. A nil sink writes the
// conventional persona-asset-kernel warning to stderr. It is a diagnostic seam
// so tests can assert the warning without replacing process-wide stderr.
type modCacheWarnSink func(message string)

// selectModCacheDir canonicalizes configured module-cache aliases (for example
// a /home/<user> symlink onto /data00/home/<user>) through the same
// config.TrustedRuntimeDir gate used by startup ValidateRuntimes, then
// re-validates the canonical cache/download tree with runtimeDir. The
// runtimeDir real==path guard is intentionally retained: only the already
// canonical candidate is ever mounted.
//
// It returns the canonical cache root for the first accepted candidate and a
// per-reason count of rejected candidates. The caller emits at most one
// warning; warning text never contains host paths.
func (k *Kernel) selectModCacheDir() (string, map[string]int) {
	rejected := map[string]int{}
	for _, configured := range k.cfg.Gates.ModCacheDir {
		candidate, err := config.TrustedRuntimeDir(configured, k.cfg.Domains.ControlledPaths)
		if err != nil {
			rejected[modCacheReasonTrustedDir]++
			continue
		}
		if k.runtimeDir(filepath.Join(candidate, "cache", "download")) != nil {
			rejected[modCacheReasonDownload]++
			continue
		}
		return candidate, rejected
	}
	return "", rejected
}

// warnModCacheSkipped emits one concise, path-free warning when configured
// candidates exist but none was accepted.
func (k *Kernel) warnModCacheSkipped(rejected map[string]int) {
	total := 0
	reasons := make([]string, 0, len(rejected))
	for reason, count := range rejected {
		if count <= 0 {
			continue
		}
		total += count
		reasons = append(reasons, fmt.Sprintf("%s=%d", reason, count))
	}
	if total == 0 {
		return
	}
	sort.Strings(reasons)
	message := fmt.Sprintf(
		"gates.modcache_dir: %d configured candidate(s) skipped (%s); no read-only Go module cache mounted",
		total, strings.Join(reasons, ", "),
	)
	if k.modCacheWarn != nil {
		k.modCacheWarn(message)
		return
	}
	fmt.Fprintf(os.Stderr, "persona-asset-kernel: warning: %s\n", message)
}
