package dockernel

import (
	"context"
	"sync"
	"sync/atomic"
)

// defaultDocReadConcurrency bounds simultaneous provider section reads. The
// real provider reloads the whole document per read, so unbounded fan-out would
// multiply work and risk provider throttling.
const defaultDocReadConcurrency = 4

func (k *Kernel) readConcurrency() int {
	if k.cfg != nil && k.cfg.Sidecar.DocReadConcurrency > 0 {
		return k.cfg.Sidecar.DocReadConcurrency
	}
	return defaultDocReadConcurrency
}

// addProviderRead records one provider read call for observability/tests.
func (k *Kernel) addProviderRead(n int64) {
	k.providerReadCalls.Add(n)
}

// ProviderReadCalls returns the cumulative number of provider section reads
// issued by this kernel. It is a safe integer count, never content.
func (k *Kernel) ProviderReadCalls() int64 {
	if k == nil {
		return 0
	}
	return k.providerReadCalls.Load()
}

// readOrdered runs fn for every id with at most limit concurrent workers and
// returns results in the original id order. The first error cancels remaining
// work and is returned; provider call counts are accumulated into calls.
func readOrdered[T any](ctx context.Context, ids []string, limit int, calls *atomic.Int64, fn func(ctx context.Context, id string) (T, error)) ([]T, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	if limit <= 0 {
		limit = defaultDocReadConcurrency
	}
	if limit > len(ids) {
		limit = len(ids)
	}
	results := make([]T, len(ids))
	parentCtx := ctx
	workCtx, cancel := context.WithCancel(parentCtx)
	defer cancel()
	var (
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)
	sem := make(chan struct{}, limit)
	for i, id := range ids {
		wg.Add(1)
		go func(i int, id string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-workCtx.Done():
				return
			}
			defer func() { <-sem }()
			if calls != nil {
				calls.Add(1)
			}
			v, err := fn(workCtx, id)
			if err != nil {
				errOnce.Do(func() { firstErr = err })
				cancel()
				return
			}
			results[i] = v
		}(i, id)
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	if err := parentCtx.Err(); err != nil {
		return nil, err
	}
	return results, nil
}
