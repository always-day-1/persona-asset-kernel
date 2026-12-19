// Package runid generates and propagates opaque per-worker-run identifiers.
//
// The identifier is a random, URL/log-safe token with no meaning: it never
// encodes a path, asset ref, user or content. It is used solely to join the
// worker_run audit event with the llm/client and llm/agent trace lines for
// one dispatch (including synthesis, rewrite and fallback attempts). It must
// never be serialized into an L1 response or a redacted receipt.
package runid

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"sync/atomic"
	"time"
)

type ctxKey struct{}

var fallbackCounter uint64

// New returns a fresh opaque worker run id such as "wr_3f9a…". The prefix keeps
// it distinguishable from trace tags and attempt ids while remaining safe in
// JSON, TOML and structured logs.
func New() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err == nil {
		return "wr_" + hex.EncodeToString(b[:])
	}
	// crypto/rand is unavailable in pathological environments; stay unique
	// without panicking. This path is not reachable on a normal Linux host.
	n := atomic.AddUint64(&fallbackCounter, 1)
	return "wr_fb_" + time.Now().UTC().Format("20060102T150405.000000000") + "_" + hex.EncodeToString(b[:4]) + "_" + itoa(n)
}

// WithContext returns a copy of ctx carrying id.
func WithContext(ctx context.Context, id string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, ctxKey{}, id)
}

// FromContext returns the worker run id bound to ctx, or "" when absent.
func FromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(ctxKey{}).(string)
	return id
}

func itoa(n uint64) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
