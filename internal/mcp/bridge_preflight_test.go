package mcp

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
)

// EncodePreflightPolicy encodes lowercase entries (length >= 4) using the same
// base64url salted-digest format as integrations/botmux/mcp.mjs. It is a
// test-only token minting helper; production only parses tokens via
// ParsePreflightPolicy and matches through PreflightL1ArgsField.
func EncodePreflightPolicy(entries []string, salt string) string {
	seenVals := make(map[string]struct{}, len(entries))
	seenSizes := make(map[int]struct{})
	var sizes []int
	var digests []string
	for _, entry := range entries {
		lower := strings.ToLower(entry)
		rlen := len([]rune(lower))
		if rlen < 4 {
			continue
		}
		if _, dup := seenVals[lower]; dup {
			continue
		}
		seenVals[lower] = struct{}{}
		if _, ok := seenSizes[rlen]; !ok {
			seenSizes[rlen] = struct{}{}
			sizes = append(sizes, rlen)
		}
		digests = append(digests, preflightDigest(salt, lower))
	}
	slices.Sort(sizes)
	payload, _ := json.Marshal(map[string]any{
		"salt":    salt,
		"sizes":   sizes,
		"digests": digests,
	})
	return base64.RawURLEncoding.EncodeToString(payload)
}
