// Package procenv bounds the trusted host helpers the kernel runs outside the
// agent sandbox (doc provider, command pools): they get the daemon
// environment minus credential-shaped variables, and their output is capped.
package procenv

import (
	"bytes"
	"errors"
	"regexp"
	"strings"
)

// ErrOutputLimit reports a helper that wrote more than its output cap.
var ErrOutputLimit = errors.New("PROCESS_OUTPUT_LIMIT")

// secretName matches credential-shaped environment variable names. Besides
// the historical API/TOKEN/SECRET families it covers cloud access keys
// (ACCESS_KEY_ID), DSNs and cache/database URLs named explicitly.
var secretName = regexp.MustCompile(`(?i)API_?KEY|ACCESS_?KEY|TOKEN|SECRET|PASSW(?:OR)?D|CREDENTIAL|COOKIE|PRIVATE_?KEY|AUTH|DSN|REDIS_URL|DATABASE_URL|DB_URL|MONGO(?:DB)?_URL|POSTGRES(?:QL)?_URL|MYSQL_URL`)

// embeddedCreds matches a URL carrying userinfo, e.g.
// postgres://user:pass@host/db, redis://:secret@host:6379 or a bare token
// such as https://token@host. Any variable
// whose VALUE looks like that is scrubbed even when its name is generic
// (for example a custom CONNECTION_URL).
var embeddedCreds = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s@]+@`)

// Scrubbed returns environ without variables whose name looks like a
// credential or whose value embeds userinfo. Helpers read their own
// credentials from their config files; ordinary variables such as PATH and
// HOME are always preserved.
func Scrubbed(environ []string) []string {
	out := make([]string, 0, len(environ))
	for _, kv := range environ {
		name, value, ok := strings.Cut(kv, "=")
		if !ok || name == "" {
			continue
		}
		if secretName.MatchString(name) || embeddedCreds.MatchString(value) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// LimitedBuffer keeps at most Max bytes. Writes past the cap are accepted and
// dropped so the child is not killed by a broken pipe; Exceeded reports them.
type LimitedBuffer struct {
	Max      int
	buf      bytes.Buffer
	exceeded bool
}

func (b *LimitedBuffer) Write(p []byte) (int, error) {
	if room := b.Max - b.buf.Len(); room < len(p) {
		b.exceeded = true
		if room > 0 {
			b.buf.Write(p[:room])
		}
		return len(p), nil
	}
	return b.buf.Write(p)
}

func (b *LimitedBuffer) Bytes() []byte  { return b.buf.Bytes() }
func (b *LimitedBuffer) String() string { return b.buf.String() }
func (b *LimitedBuffer) Len() int       { return b.buf.Len() }
func (b *LimitedBuffer) Exceeded() bool { return b.exceeded }
