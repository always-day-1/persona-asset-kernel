package redaction

import (
	"regexp"
	"strings"
)

// config_facts.go covers settings too short for any token window: one line
// such as "refund_window_days: 45" holds two tokens. The pair of a specific
// setting name and its number is the protected content, so exactly that pair is
// indexed. Name or value alone stays quotable, and so does the pair retold in
// words.

// configFactMinWords is the number of words a setting name needs; "port",
// "max_retries" and "timeout.seconds" are shared by unrelated systems.
const configFactMinWords = 3

const configFactNumber = `(-?\d+(?:\.\d+)?)`

var (
	configFactLineRX  = regexp.MustCompile(`^(?:export\s+)?([A-Za-z][A-Za-z0-9_.-]{7,79})\s*[:=]\s*["']?` + configFactNumber + `["']?\s*(?:[#;].*)?$`)
	configFactQuoteRX = regexp.MustCompile(`([A-Za-z][A-Za-z0-9_.-]{7,79})["'\x60]?\s*[:=：＝]\s*["'\x60]?` + configFactNumber)
)

// configFactLine fingerprints a YAML, properties or env line that assigns a
// number to a specific name. Quoted JSON keys are trace records more often than
// settings and are left to the token windows.
func configFactLine(raw string) (uint64, bool) {
	if len(raw) > 256 || !strings.ContainsAny(raw, ":=") {
		return 0, false
	}
	m := configFactLineRX.FindStringSubmatch(raw)
	if m == nil {
		return 0, false
	}
	return configFactHash(m[1], m[2])
}

func configFactHash(name, value string) (uint64, bool) {
	// 0 and 1 are switches; they would match by coincidence.
	if value == "0" || value == "1" || len(splitKeySegments(name)) < configFactMinWords {
		return 0, false
	}
	// The leading marker keeps facts apart from the token windows that share
	// the data fingerprint set.
	return ngramHash([]string{"\x00fact", strings.ToLower(name), value}), true
}

// quotesConfigFact reports whether s repeats an indexed setting with its value.
func (g *Gate) quotesConfigFact(s string) bool {
	if g.dataNgrams.empty() || !strings.ContainsAny(s, ":=：＝") {
		return false
	}
	for _, m := range configFactQuoteRX.FindAllStringSubmatchIndex(s, -1) {
		if end := m[5]; end < len(s) && asciiWordByte(s[end]) || end+1 < len(s) && s[end] == '.' && asciiWordByte(s[end+1]) {
			continue // 45ms, 4.5.6
		}
		if h, ok := configFactHash(s[m[2]:m[3]], s[m[4]:m[5]]); ok && g.dataNgrams.has(h) {
			return true
		}
	}
	return false
}

func asciiWordByte(b byte) bool { return b < 0x80 && asciiWord[b] }
