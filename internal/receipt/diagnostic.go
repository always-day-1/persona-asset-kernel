package receipt

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

const MaxDiagnosticBytes = 2048

var (
	diagnosticBody = regexp.MustCompile("```" + `|(?im)^(?:[ \t]*(?:diff --git |@@ -|--- [ab]/|\+\+\+ [ab]/|</?(?:document(?:_body)?|transcript|source(?:_code)?)\b|(?:def|class)[ \t]+\w+(?:\([^\n]*\))?[ \t]*:[ \t]*$|func[ \t]+[^\n]*\{[ \t]*$)|[ \t]*\d+\s*\|)|\b(?:func|def|class)\s+[^\n{}]*\{[^\n]*\}`)
	keyBlock       = regexp.MustCompile(`(?is)-----BEGIN [A-Z0-9 ]*PRIVATE\s+KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE\s+KEY-----|$)`)
	authHeader     = regexp.MustCompile(`(?im)\b(?:proxy-authorization|authorization|cookie|set-cookie):[^\r\n]*`)
	assignedSecret = regexp.MustCompile(`(?i)\b(?:[a-z0-9_-]*(?:token|password|passwd|secret|api[_-]?key|access[_-]?key|signature))["']?[ \t]*[:=][ \t]*(?:"[^"\r\n]*"|'[^'\r\n]*'|[^&\s,;]+)`)
	opaqueSecret   = regexp.MustCompile(`(?i)\b(?:bearer[ \t]+\S+|(?:sk-|gh[pousr]_|github_pat_|xox[baprs]-)[a-z0-9_./+-]{6,}|eyJ[a-z0-9_-]+\.[a-z0-9._-]+|(?:ssh-rsa|ssh-ed25519)[ \t]+\S+)`)
	userInfo       = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^/\s@]+@`)
)

func CleanDiagnostic(text string) string {
	text = keyBlock.ReplaceAllString(text, "[redacted]")
	text = authHeader.ReplaceAllString(text, "[redacted]")
	text = userInfo.ReplaceAllString(text, "${1}[redacted]@")
	text = assignedSecret.ReplaceAllString(text, "[redacted]")
	text = opaqueSecret.ReplaceAllString(text, "[redacted]")
	if diagnosticBody.MatchString(text) || strings.ContainsRune(text, 0) {
		return ""
	}
	text = strings.ToValidUTF8(text, "�")
	if len(text) > MaxDiagnosticBytes {
		text = text[:MaxDiagnosticBytes]
		for !utf8.ValidString(text) {
			text = text[:len(text)-1]
		}
	}
	return text
}
