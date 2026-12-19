package llm

import (
	"context"
	"errors"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

func TestWP02ParseRetryAfter(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	cases := []struct {
		header string
		want   time.Duration
	}{
		{"5", 5 * time.Second},
		{"0", 0},
		{"100000", maxRetryAfterDelay}, // capped
		{now.Add(30 * time.Second).UTC().Format(http.TimeFormat), 30 * time.Second},
		{now.Add(-10 * time.Second).UTC().Format(http.TimeFormat), 0}, // past date -> 0
		{"not-a-date", 0},
		{"", 0},
	}
	for _, tc := range cases {
		if got := parseRetryAfter(tc.header, now); got != tc.want {
			t.Errorf("parseRetryAfter(%q) = %v, want %v", tc.header, got, tc.want)
		}
	}
}

func TestWP02TransientStatusSet(t *testing.T) {
	for _, code := range []int{408, 429, 500, 502, 503, 504} {
		if !(&UpstreamHTTPError{Status: code}).Transient() {
			t.Errorf("status %d must be transient", code)
		}
	}
	for _, code := range []int{400, 401, 403, 404, 409} {
		if (&UpstreamHTTPError{Status: code}).Transient() {
			t.Errorf("status %d must not be transient", code)
		}
	}
}

func TestWP02RetryBackoffCappedAndJittered(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	// Explicit Retry-After already capped to 60s; jitter stays within band.
	for range 50 {
		d := retryBackoff(1, maxRetryAfterDelay, rng)
		if d < 45*time.Second || d > maxRetryAfterDelay {
			t.Fatalf("jittered capped backoff %v outside [45s,60s]", d)
		}
	}
	// No Retry-After: linear attempt backoff is bounded by maxRetryBackoff.
	if d := retryBackoff(100, 0, rand.New(rand.NewSource(1))); d > maxRetryBackoff {
		t.Fatalf("linear backoff %v exceeds cap", d)
	}
}

func newWP02Router(t *testing.T, handler http.HandlerFunc) (*Router, *[]time.Duration, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	var waits []time.Duration
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		handler(w, r)
	}))
	t.Cleanup(srv.Close)
	r := NewRouter(config.InnerLLMConfig{DefaultPool: "p", Pools: map[string]config.LLMPoolConfig{
		"p": {Kind: "openai_compatible", Model: "m", Endpoint: srv.URL, TimeoutSeconds: 10},
	}})
	r.now = func() time.Time { return time.Unix(1_800_000_000, 0) }
	r.rng = rand.New(rand.NewSource(42))
	r.wait = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
	return r, &waits, &hits
}

func TestWP02RateLimitedRetriesWithRetryAfter(t *testing.T) {
	r, waits, hits := newWP02Router(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "120") // exceeds the 60s cap
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":"rate limited"}`))
	})
	_, err := r.Complete(context.Background(), CompletionRequest{Pool: "p", UserPrompt: "x"})
	if err == nil {
		t.Fatal("expected terminal 429 error")
	}
	var ue *UpstreamHTTPError
	if !errors.As(err, &ue) {
		t.Fatalf("want typed UpstreamHTTPError, got %T: %v", err, err)
	}
	if ue.Status != 429 || !ue.Transient() {
		t.Fatalf("unexpected typed error %+v", ue)
	}
	if ue.RetryAfter != maxRetryAfterDelay {
		t.Fatalf("Retry-After %v must be capped at %v", ue.RetryAfter, maxRetryAfterDelay)
	}
	if got := hits.Load(); got != 3 {
		t.Fatalf("want 3 attempts, got %d", got)
	}
	if len(*waits) != 2 {
		t.Fatalf("want 2 backoff waits, got %v", *waits)
	}
	for _, d := range *waits {
		if d > maxRetryAfterDelay {
			t.Fatalf("wait %v exceeds cap", d)
		}
	}
}

func TestWP02TransientRecoversAfterRetry(t *testing.T) {
	var attempt atomic.Int32
	r, waits, hits := newWP02Router(t, func(w http.ResponseWriter, _ *http.Request) {
		if attempt.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}]}`))
	})
	resp, err := r.Complete(context.Background(), CompletionRequest{Pool: "p", UserPrompt: "x"})
	if err != nil {
		t.Fatalf("expected recovery, got %v", err)
	}
	if resp.Content != "ok" || hits.Load() != 2 {
		t.Fatalf("content=%q hits=%d", resp.Content, hits.Load())
	}
	if len(*waits) != 1 {
		t.Fatalf("want one retry wait, got %v", *waits)
	}
}

func TestWP02NonTransientStatusNotRetried(t *testing.T) {
	r, _, hits := newWP02Router(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	})
	_, err := r.Complete(context.Background(), CompletionRequest{Pool: "p", UserPrompt: "x"})
	if err == nil {
		t.Fatal("expected 400 error")
	}
	var ue *UpstreamHTTPError
	if !errors.As(err, &ue) || ue.Transient() {
		t.Fatalf("400 must be typed non-transient, got %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("400 must not be retried, hits=%d", hits.Load())
	}
}
