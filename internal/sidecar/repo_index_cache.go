package sidecar

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"

	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// errRepoIndexStale signals that a build finished but the tree changed during
// the build (post-build recheck failed). The result must never be published.
var errRepoIndexStale = errors.New("repo index became stale during build")

// repoIndexKey identifies one immutable repository baseline. root is the
// canonical git toplevel (never a host path exposed in receipts).
type repoIndexKey struct {
	root       string
	treeOID    string
	configHash string
}

// repoIndexCall is one in-flight same-key build shared by all waiters.
type repoIndexCall struct {
	done chan struct{}
	ri   *redaction.RepoIndex
	err  error
}

// repoIndexCache is the Loop 1 minimal index reuse mechanism: in-flight
// singleflight for identical keys plus at most one most-recent clean snapshot.
// There is deliberately no multi-repo LRU, TTL or configuration knob.
type repoIndexCache struct {
	mu     sync.Mutex
	calls  map[repoIndexKey]*repoIndexCall
	latest *cachedRepoIndex

	builds    atomic.Int64
	hits      atomic.Int64
	coalesced atomic.Int64
}

type cachedRepoIndex struct {
	key repoIndexKey
	ri  *redaction.RepoIndex
}

func newRepoIndexCache() *repoIndexCache {
	return &repoIndexCache{calls: map[repoIndexKey]*repoIndexCall{}}
}

// BuildCount returns the number of actual builds started (test/measurement).
func (c *repoIndexCache) BuildCount() int64 { return c.builds.Load() }

// HitCount returns reuse hits of the latest snapshot.
func (c *repoIndexCache) HitCount() int64 { return c.hits.Load() }

// CoalescedCount returns waiters that joined an in-flight build.
func (c *repoIndexCache) CoalescedCount() int64 { return c.coalesced.Load() }

// Latest returns the most recent snapshot when its key matches.
func (c *repoIndexCache) Latest(key repoIndexKey) *redaction.RepoIndex {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.latest != nil && c.latest.key == key {
		c.hits.Add(1)
		return c.latest.ri
	}
	return nil
}

// Cache status values reported in the content-free receipt.
const (
	cacheStatusHit       = "hit"
	cacheStatusCoalesced = "coalesced"
	cacheStatusMiss      = "miss"
	cacheStatusBypass    = "bypass"
)

// getOrBuild coalesces concurrent callers with the same key. The build runs in
// a detached goroutine so cancelling the first waiter does not cancel the
// shared build or affect other waiters. A stale build result is never cached.
// The returned status is one of hit/coalesced/miss.
func (c *repoIndexCache) getOrBuild(ctx context.Context, key repoIndexKey, build func() (*redaction.RepoIndex, error)) (*redaction.RepoIndex, string, error) {
	if ri := c.Latest(key); ri != nil {
		return ri, cacheStatusHit, nil
	}

	c.mu.Lock()
	if call, ok := c.calls[key]; ok {
		c.coalesced.Add(1)
		c.mu.Unlock()
		ri, err := c.wait(ctx, call)
		return ri, cacheStatusCoalesced, err
	}
	call := &repoIndexCall{done: make(chan struct{})}
	c.calls[key] = call
	c.builds.Add(1)
	c.mu.Unlock()

	go func() {
		ri, err := build()
		c.mu.Lock()
		call.ri, call.err = ri, err
		delete(c.calls, key)
		if err == nil && ri != nil {
			c.latest = &cachedRepoIndex{key: key, ri: ri}
		}
		close(call.done)
		c.mu.Unlock()
	}()

	ri, err := c.wait(ctx, call)
	return ri, cacheStatusMiss, err
}

func (c *repoIndexCache) wait(ctx context.Context, call *repoIndexCall) (*redaction.RepoIndex, error) {
	select {
	case <-call.done:
		return call.ri, call.err
	case <-ctx.Done():
		// The shared build keeps running for other waiters; this caller leaves.
		return nil, ctx.Err()
	}
}

// invalidateRoot drops the cached snapshot for the canonical root (and any key
// rooted there). In-flight builds self-reject via their post-build recheck.
func (c *repoIndexCache) invalidateRoot(root string) {
	root = canonicalIndexRoot(root)
	if root == "" {
		return
	}
	gitRoot, _ := resolveEnclosingGit(root)
	match := func(k repoIndexKey) bool {
		return k.root == root || (gitRoot != "" && k.root == gitRoot)
	}
	c.mu.Lock()
	if c.latest != nil && match(c.latest.key) {
		c.latest = nil
	}
	c.mu.Unlock()
}
