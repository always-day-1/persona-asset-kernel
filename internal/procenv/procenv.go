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

var secretName = regexp.MustCompile(`(?i)API_?KEY|TOKEN|SECRET|PASSW(?:OR)?D|CREDENTIAL|COOKIE|PRIVATE_?KEY|AUTH`)

// Scrubbed returns environ without variables whose name looks like a
// credential. Helpers read their own credentials from their config files.
func Scrubbed(environ []string) []string {
	out := make([]string, 0, len(environ))
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		if name == "" || secretName.MatchString(name) {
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
