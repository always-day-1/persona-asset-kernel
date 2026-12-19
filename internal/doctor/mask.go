package doctor

import "regexp"

// absolutePathRX matches a Unix-style absolute path token inside free-form
// diagnostic text. It stops at whitespace and common punctuation so error
// wrappers and JSON quoting are not swallowed.
func newAbsolutePathRX() *regexp.Regexp {
	return regexp.MustCompile(`/(?:[A-Za-z0-9_.@+-]+/)*[A-Za-z0-9_.@+-]+`)
}
