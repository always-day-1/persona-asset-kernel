package procenv

import (
	"slices"
	"strings"
	"testing"
)

func TestScrubbedDropsCredentialNames(t *testing.T) {
	in := []string{
		"PATH=/usr/bin", "HOME=/home/u", "HTTPS_PROXY=http://proxy:1", "LANG=C.UTF-8",
		"LARKSUITE_CLI_PROFILE=p", "ASSET_KERNEL_DOC_JOURNAL_DIR=/j", "ASSET_KERNEL_AUDIT_WITNESS_DIR=/w",
		"ASSET_KERNEL_INNER_API_KEY=k", "ANTHROPIC_AUTH_TOKEN=t", "OPENAI_APIKEY=k", "GITHUB_TOKEN=g",
		"APP_SECRET=s", "DB_PASSWORD=p", "PGPASSWD=p", "GOOGLE_APPLICATION_CREDENTIALS=/c",
		"SESSION_COOKIE=c", "SSH_AUTH_SOCK=/s", "TLS_PRIVATE_KEY=x", "=broken",
	}
	got := Scrubbed(in)
	want := []string{
		"PATH=/usr/bin", "HOME=/home/u", "HTTPS_PROXY=http://proxy:1", "LANG=C.UTF-8",
		"LARKSUITE_CLI_PROFILE=p", "ASSET_KERNEL_DOC_JOURNAL_DIR=/j", "ASSET_KERNEL_AUDIT_WITNESS_DIR=/w",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("Scrubbed:\n got %v\nwant %v", got, want)
	}
}

func TestLimitedBufferCapsWithoutFailingWrites(t *testing.T) {
	b := LimitedBuffer{Max: 8}
	for _, chunk := range []string{"abcd", "efgh", "ijkl"} {
		if n, err := b.Write([]byte(chunk)); n != len(chunk) || err != nil {
			t.Fatalf("Write(%q) = %d, %v", chunk, n, err)
		}
	}
	if b.String() != "abcdefgh" || !b.Exceeded() {
		t.Fatalf("got %q exceeded=%v", b.String(), b.Exceeded())
	}
	small := LimitedBuffer{Max: 8}
	small.Write([]byte(strings.Repeat("x", 8)))
	if small.Exceeded() {
		t.Fatal("output exactly at the cap must not count as exceeded")
	}
}
