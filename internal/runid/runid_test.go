package runid

import (
	"context"
	"regexp"
	"sync"
	"testing"
)

var idPattern = regexp.MustCompile(`^wr_[A-Za-z0-9_]{8,96}$`)

func TestNewOpaqueUniqueAndContextPropagation(t *testing.T) {
	seen := make(map[string]struct{}, 200)
	for range 200 {
		id := New()
		if !idPattern.MatchString(id) {
			t.Fatalf("id %q does not match opaque safe pattern", id)
		}
		if _, dup := seen[id]; dup {
			t.Fatalf("duplicate id %s", id)
		}
		seen[id] = struct{}{}
		ctx := WithContext(context.Background(), id)
		if got := FromContext(ctx); got != id {
			t.Fatalf("context round trip %q != %q", got, id)
		}
	}
	if FromContext(context.Background()) != "" {
		t.Fatal("empty context must yield empty id")
	}
	if FromContext(nil) != "" {
		t.Fatal("nil context must be safe")
	}
	if WithContext(nil, "x") == nil {
		t.Fatal("WithContext(nil,...) must not return nil")
	}
}

func TestNewConcurrentUnique(t *testing.T) {
	var mu sync.Mutex
	seen := make(map[string]struct{})
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				id := New()
				mu.Lock()
				if _, dup := seen[id]; dup {
					t.Errorf("duplicate concurrent id %s", id)
				}
				seen[id] = struct{}{}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
}
