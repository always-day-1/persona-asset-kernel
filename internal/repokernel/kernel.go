package repokernel

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
)

type Kernel struct {
	cfg *config.Config
	llm llm.Client

	mu                 sync.Mutex
	wtLocks            map[string]*sync.Mutex
	roots              map[string]os.FileInfo
	onWorktreeLockWait func(root string)
	// modCacheWarn, when set, receives the aggregated modcache-skip warning
	// instead of stderr (tests only).
	modCacheWarn modCacheWarnSink
}

func New(cfg *config.Config, llmClient llm.Client) *Kernel {
	roots := make(map[string]os.FileInfo)
	if cfg != nil {
		for _, path := range cfg.Domains.ControlledPaths {
			if root, err := canonicalDir(path); err == nil {
				if info, err := os.Lstat(root); err == nil && info.IsDir() {
					roots[root] = info
				}
			}
		}
	}
	return &Kernel{
		cfg:     cfg,
		llm:     llmClient,
		wtLocks: map[string]*sync.Mutex{},
		roots:   roots,
	}
}

// lockWorktree serializes mutations on one worktree root.
func (k *Kernel) lockWorktree(root string) func() {
	k.mu.Lock()
	l, ok := k.wtLocks[root]
	if !ok {
		l = &sync.Mutex{}
		k.wtLocks[root] = l
	}
	waitHook := k.onWorktreeLockWait
	k.mu.Unlock()
	if waitHook != nil {
		waitHook(root)
	}
	l.Lock()
	return l.Unlock
}

func matchesAnyGlob(globs []string, rel string) bool {
	for _, g := range globs {
		if strings.TrimSpace(g) != "" && matchGlob(g, rel) {
			return true
		}
	}
	return false
}

func hasPathPrefix(target, prefix string) bool {
	t := filepath.Clean(target)
	p := filepath.Clean(prefix)
	if t == p {
		return true
	}
	return strings.HasPrefix(t, p+string(filepath.Separator))
}

func (k *Kernel) gitTopLevel(ctx context.Context, dir string) string {
	cmd := k.gitCommand(ctx, dir, "rev-parse", "--show-toplevel")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
