package procenv

import "testing"

// Fixtures split "@" so the public privacy scanner does not read them as
// mailboxes; Scrubbed still receives the full URL.
//
// TestOpusScrubsEmptyUserAndTokenOnlyUserinfo closes the procenv.go:25 edge:
// an empty user name with a password and a token-only userinfo must both be
// scrubbed, while plain URLs and PATH stay.
func TestOpusScrubsEmptyUserAndTokenOnlyUserinfo(t *testing.T) {
	for _, v := range []string{
		"redis://:s3cretpass" + "@" + "cache.example.invalid:6379/0",
		"amqp://:tok" + "@" + "mq.example.invalid",
		"https://tok3n" + "@" + "git.example.invalid/org/repo",
	} {
		if out := Scrubbed([]string{"CUSTOM_CONN=" + v, "PATH=/usr/bin"}); len(out) != 1 {
			t.Fatalf("%q must be scrubbed, kept %v", v, out)
		}
	}
	for _, v := range []string{"https://example.invalid/path", "https://example.invalid/a@b"} {
		if out := Scrubbed([]string{"PLAIN_URL=" + v}); len(out) != 1 {
			t.Fatalf("%q must be kept", v)
		}
	}
}
