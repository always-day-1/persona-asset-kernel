package llm

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Transient upstream statuses the kernel retries or (for a zero-turn agent
// session) routes to a fallback pool. 408/429/500/502/503/504 per WP-02.
var transientStatuses = map[int]bool{
	http.StatusRequestTimeout:      true, // 408
	http.StatusTooManyRequests:     true, // 429
	http.StatusInternalServerError: true, // 500
	http.StatusBadGateway:          true, // 502
	http.StatusServiceUnavailable:  true, // 503
	http.StatusGatewayTimeout:      true, // 504
}

const (
	// maxRetryAfterDelay caps an upstream Retry-After so a hostile or broken
	// gateway cannot park a worker for hours.
	maxRetryAfterDelay = 60 * time.Second
	// maxRetryBackoff caps the computed exponential/fixed backoff.
	maxRetryBackoff = 30 * time.Second
	// retryJitterFraction is the ±fraction multiplicative jitter band.
	retryJitterFraction = 0.25
)

// UpstreamHTTPError is a typed non-2xx upstream response. It replaces matching
// on the substring "status 429": callers can branch on Status/Transient and
// read the parsed Retry-After without scraping the message.
type UpstreamHTTPError struct {
	Status     int
	RetryAfter time.Duration
}

func (e *UpstreamHTTPError) Error() string {
	return fmt.Sprintf("inner_llm http status %d", e.Status)
}

// Transient reports whether the status is one of 408/429/500/502/503/504.
func (e *UpstreamHTTPError) Transient() bool {
	return e != nil && transientStatuses[e.Status]
}

// asUpstreamHTTPError unwraps wrapped errors to the typed status error.
func asUpstreamHTTPError(err error) (*UpstreamHTTPError, bool) {
	var ue *UpstreamHTTPError
	if errors.As(err, &ue) {
		return ue, true
	}
	return nil, false
}

// parseRetryAfter parses an RFC 9110 Retry-After value: either delta-seconds
// or an HTTP-date. The result is clamped to [0, maxRetryAfterDelay]; invalid
// or missing values return 0.
func parseRetryAfter(header string, now time.Time) time.Duration {
	header = strings.TrimSpace(header)
	if header == "" {
		return 0
	}
	if secs, err := strconv.Atoi(header); err == nil {
		if secs < 0 {
			secs = 0
		}
		return clampDuration(time.Duration(secs)*time.Second, maxRetryAfterDelay)
	}
	if when, err := http.ParseTime(header); err == nil {
		d := when.Sub(now)
		if d < 0 {
			d = 0
		}
		return clampDuration(d, maxRetryAfterDelay)
	}
	return 0
}

func clampDuration(d, max time.Duration) time.Duration {
	if d < 0 {
		return 0
	}
	if d > max {
		return max
	}
	return d
}

// retryBackoff computes the wait before attempt (1-based). An explicit
// Retry-After wins; otherwise a linear attempt backoff is used. The result is
// perturbed by symmetric multiplicative jitter so concurrent workers do not
// synchronise retries, and then clamped to the path's hard ceiling.
func retryBackoff(attempt int, retryAfter time.Duration, rng *rand.Rand) time.Duration {
	ceiling := maxRetryBackoff
	var base time.Duration
	if retryAfter > 0 {
		base = retryAfter
		ceiling = maxRetryAfterDelay
	} else {
		if attempt < 1 {
			attempt = 1
		}
		base = time.Duration(attempt) * 2 * time.Second
		if base > maxRetryBackoff {
			base = maxRetryBackoff
		}
	}
	if rng != nil {
		factor := 1 - retryJitterFraction + rng.Float64()*(2*retryJitterFraction)
		base = time.Duration(float64(base) * factor)
	}
	return clampDuration(base, ceiling)
}

// waitBackoff sleeps for d but returns as soon as ctx is done.
func waitBackoff(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
