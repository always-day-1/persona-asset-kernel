package redaction

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

const nestedCredentialHint = `Set this field to exactly "[redacted]"; it stands under a name that marks a credential and looks like the credential itself.`

// referenceKeyWords end the names of fields that identify or fingerprint
// something, such as "integrity" in a lock file and "approval_ref".
var referenceKeyWords = map[string]bool{
	"id": true, "ids": true, "ref": true, "refs": true, "digest": true, "digests": true,
	"hash": true, "sha": true, "sha256": true, "sha512": true, "checksum": true,
	"integrity": true, "fingerprint": true, "etag": true,
}

// nestedCredentialPaths lists the string values that stand below a credential
// name without carrying it themselves: {"token": {"current": "..."}}. There
// the name only says what the subtree is about, so unlike a direct value
// ordinary words, statements and numbers ("tokens": {"input": 1200}) stay
// allowed. Only a value shaped like a secret is refused.
func nestedCredentialPaths(root any) []string {
	var paths []string
	check := func(path, key, value string) {
		words := splitKeySegments(skeletonKey(key))
		if len(words) > 0 && referenceKeyWords[words[len(words)-1]] || !opaqueSecretValue(value) {
			return
		}
		paths = append(paths, path)
	}
	// key is the nearest object key and below whether it, or one above it,
	// names a credential.
	var walk func(node any, path, key string, below bool)
	walk = func(node any, path, key string, below bool) {
		switch v := node.(type) {
		case map[string]any:
			for k, child := range v {
				named := sensitiveCredentialKey(k)
				childPath := joinStructuralPath(path, k)
				if s, ok := child.(string); !ok {
					walk(child, childPath, k, below || named)
				} else if below && !named { // a direct value has its own, stricter rule
					check(childPath, k, s)
				}
			}
		case []any:
			for i, child := range v {
				childPath := path + "[" + strconv.Itoa(i) + "]"
				if s, ok := child.(string); !ok {
					walk(child, childPath, key, below)
				} else if below {
					check(childPath, key, s)
				}
			}
		}
	}
	walk(root, "", "", false)
	slices.Sort(paths)
	return paths
}

// opaqueSecretValue reports whether the whole of v is one token that looks
// like a secret rather than a word, a name, a version or a date.
func opaqueSecretValue(v string) bool {
	v = strings.TrimSpace(canonicalLexical(v))
	if strings.ContainsFunc(v, func(r rune) bool { return unicode.IsSpace(r) || unicodeIsHan(r) }) {
		return false
	}
	return proseSecretValue(v) || slices.ContainsFunc(alnumRunRX.FindAllString(v, -1), func(run string) bool {
		return len(digitGroupRX.FindAllString(run, -1)) >= 3
	})
}

var (
	// alnumRunRX and digitGroupRX find generated keys. Letters that happen to
	// spell words inside one do not make it a name; three separate groups of
	// digits in one unbroken run do not occur in names.
	alnumRunRX   = regexp.MustCompile(`[A-Za-z0-9]{12,}`)
	digitGroupRX = regexp.MustCompile(`[A-Za-z]\d+`)
)
