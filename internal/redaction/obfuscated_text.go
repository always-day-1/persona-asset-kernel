package redaction

import (
	"regexp"
	"strings"
)

// obfuscated_text.go recognises two spellings meant to slip past a pattern
// rule while staying readable to the receiver: mail addresses with "at" and
// "dot" in words, and prefixed credentials rotated by 13 letters.

// ---------------------------------------------------------------------------
// Mail addresses in words
// ---------------------------------------------------------------------------

const (
	spokenBracketOpen  = `\s{0,3}[\[({<]\s{0,2}`
	spokenBracketClose = `\s{0,2}[\])}>]\s{0,3}`
	spokenDot          = `(?:` + spokenBracketOpen + `(?:dot|\.)` + spokenBracketClose + `|\s{1,3}dot\s{1,3})`
	spokenTLD          = `(?:com|org|net|io|cn|edu|gov|dev|app|co|me|ai|info|biz|example|test|invalid|xyz|tech|uk|hk|sg|jp|kr|tw|de|fr|eu)`
)

const spokenArticles = `the|an?|this|that|these|those|our|your|their|each|every|next|last|all|both|two|three`

var (
	spokenBracketRX = regexp.MustCompile(spokenBracketOpen + `(?:[aA][tT]|@|\.)` + spokenBracketClose)
	// spokenEmailRX captures the local part, the separator and the domain name
	// before its last dot. That last dot must be spelled out, except behind a
	// bracketed "at", which nothing but an address uses.
	spokenEmailRX = regexp.MustCompile(`(?i)(?:^|[^a-z0-9._%+-])([a-z0-9][a-z0-9._%+-]{0,63})` +
		`(` + spokenBracketOpen + `(?:at|@)` + spokenBracketClose + `|\s{1,3}at\s{1,3}|\s{0,3}@\s{0,3})` +
		`([a-z0-9-]{1,63}(?:(?:` + spokenDot + `|\.)[a-z0-9-]{1,63}){0,4}?)(` + spokenDot + `|\.)(` + spokenTLD + `)(?:$|[^a-z0-9_-])`)

	// Between bare words "at" and "dot" are also plain English. These words
	// in front of "at" or behind it make the sentence one about a place, a
	// site or a dot, not an address. Words that are common mailbox or first
	// names (info, support, press, mark, will) must stay out of the list.
	spokenNotLocal = wordSet(`look looks looked looking glance stare point points pointed pointing aim me us it them him her you here there is are
		was were be been live only even and or not good great bad site website page online down out over up more details lives
		lived living host hosts hosted hosting locate located available found find finds visit visits visited see sees seen
		saw show shows showed shown showing view viewed watch watched meet meets met meeting arrive arrives arrived arriving
		stay stays stayed stop stops stopped stand stands stood sit sits sat run runs ran running listen listens listened
		listening work works worked working click clicked tap tapped start starts started starting begin begins began begun
		open opens opened opening reopen reopens reopened close closes closed closing end ends ended ending finish finishes
		finished conclude concludes concluded launch launches launched debut debuts debuted happen happens happened happening
		occur occurs occurred continue continues continued resume resumes resumed returned appear appears
		appeared hold holds held gather gathers gathered assemble assembled convene convenes convened attend attends attended
		join joins joined speak speaks spoke spoken speaking talked talking present presents presented presenting perform
		performs performed performing play plays played playing exhibited displayed celebrated demonstrated staged organized
		organised sponsored publish publishes published posts posted list listed announce announced advertised promoted
		shared released uploaded streamed streaming broadcast broadcasts recorded archived documented described explained
		mentioned featured featuring updated register registered registering subscribe subscribed apply applied enroll
		enrolled booked reserve reserved sell sells sold selling buy bought ordered purchase purchased download
		downloaded read reads written use uses used using build builds built made created developed designed tested deployed
		installed maintained operated managed served serving based stationed housed placed parked redirected landed died stuck
		today tomorrow yesterday tonight now again soon early late later first daily weekly monthly already still also
		together everywhere elsewhere directly currently recently officially noon midnight am pm monday tuesday wednesday
		thursday friday saturday sunday place part
		depart departs departed leave leaves left dine dines dined ate came went gave took brought taught lost paid sent told heard kept
		slept drove flew swam rode fought caught grown known thrown drawn laid spent split free closest nearby`)
	spokenClockRX = regexp.MustCompile(`^\d{1,2}[ap]m$`)
	// spokenEvents are nouns for something that takes place somewhere. They
	// can also name a mailbox, so they count only behind an article
	// ("the workshop at ...") and in a sentence that does not ask for mail.
	spokenEvents = wordSet(`event events workshop workshops conference conferences webinar webinars seminar seminars exhibit exhibits
		exhibition exhibitions gallery booth concert concerts lecture lectures talk talks session sessions ceremony festival hackathon
		meetup summit panel keynote class classes course courses demo demos reception party fair show tour auction screening
		performance premiere tournament race livestream stream broadcast`)
	spokenArticleRX = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:` + spokenArticles + `)\s+(?:[a-z-]+\s+){0,2}$`)
	// spokenSubjectRX matches a clause up to its verb ("The new exhibition ..."),
	// and spokenBeRX the auxiliary in front of a participle.
	spokenSubjectRX = regexp.MustCompile(`(?i)(?:^|[.!?;:,，。；：\n]\s*)(?:` + spokenArticles + `)\s+(?:[a-z'-]+\s+){1,4}$`)
	spokenBeRX      = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:is|are|was|were|be|been|being|has|have|had)\s+(?:[a-z]+ly\s+)?$`)
	// spokenPastRX and spokenPresentRX match the endings of regular verbs and of
	// adverbs. They count only inside such a clause, and never for the names
	// that share them.
	spokenPastRX    = regexp.MustCompile(`^[a-z]{3,}(?:ed|ly)$`)
	spokenPresentRX = regexp.MustCompile(`^[a-z]{3,}[^aiuos]s$`)
	spokenVerbNames = wordSet(`ahmed mohammed muhammed mohamed hamed syed saeed naveed waheed majeed javed khaled rashed fred alfred wilfred manfred
		winifred mildred jared reed charles james miles giles hughes jones hayes emily kelly molly sally billy lily holly carly kimberly beverly`)
	// These past tenses are also names; they count behind a subject only.
	spokenNameVerbs = wordSet(`sang sung won rang rose hung drew grew said`)
	// spokenPersonRX matches words that introduce a person or an address; with
	// one of them in front, a doubtful reading stays an address.
	spokenPersonRX = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:e-?mails?|mail|mailbox|inbox|contacts?|write|reach|cc|bcc|ping|message|address(?:es)?|to|from|by|via|with|admins?|owners?|managers?|pm|leads?|users?|engineers?|developers?|authors?|` +
		`maintainers?|reviewers?|assignees?|colleagues?|persons?|people|accounts?|logins?|names?|named|called)(?:$|[^a-z])|邮|联系|账号|负责人`)
	spokenNotDomain = wordSet(`the a an this that these those each every any some one its our my your their his her which what no both
		all and or red blue green black white yellow orange purple grey gray tiny small big large single first second third last next
		polka micro quantum center centre middle asp ado vb`)
)

func wordSet(words string) map[string]bool {
	set := map[string]bool{}
	for _, w := range strings.Fields(words) {
		set[w] = true
	}
	return set
}

// spokenEmailCount counts addresses such as "li at example dot com" and
// "li [at] example.com".
func spokenEmailCount(s string) int {
	if !containsFoldASCII(s, "dot") && !spokenBracketRX.MatchString(s) {
		return 0
	}
	n := 0
	for from := 0; from < len(s); {
		m := spokenEmailRX.FindStringSubmatchIndex(s[from:])
		if m == nil {
			break
		}
		part := func(i int) string { return strings.ToLower(s[from+m[2*i] : from+m[2*i+1]]) }
		local, at, domain, dot := part(1), part(2), part(3), part(4)
		hit := true
		switch strings.TrimSpace(at) {
		case "@":
			hit = dot != "."
		case "at":
			hit = dot != "." && strings.Trim(local, "0123456789._%+-") != "" &&
				!spokenNotLocal[local] && !spokenClockRX.MatchString(local) && !spokenNotDomain[domain] &&
				!spokenNotice(local, textBefore(s, from+m[2]))
		}
		if hit {
			n++
		}
		// Go on behind the local part: a rejected reading must not swallow an
		// address that starts inside it.
		from += m[3]
	}
	return n
}

// spokenNotice reports whether the text before local makes it the event or the
// verb of a sentence about a place: "the annual conference at", "tickets were
// checked at", "The train departs at".
func spokenNotice(local, before string) bool {
	if spokenVerbNames[local] || spokenPersonRX.MatchString(before) {
		return false
	}
	past := spokenPastRX.MatchString(local)
	return spokenEvents[local] && spokenArticleRX.MatchString(before) ||
		past && spokenBeRX.MatchString(before) ||
		(past || spokenPresentRX.MatchString(local) || spokenNameVerbs[local]) && spokenSubjectRX.MatchString(before)
}

// containsFoldASCII reports whether s holds the lowercase ASCII word in any
// letter case.
func containsFoldASCII(s, word string) bool {
	for i := 0; i+len(word) <= len(s); i++ {
		if s[i]|0x20 == word[0] && strings.EqualFold(s[i:i+len(word)], word) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// ROT13 credentials
// ---------------------------------------------------------------------------

// rot13Prefixes are the openings of the credential families whose shape is
// strict enough to be recognised after rotation. Words such as "Bearer" and
// one-letter prefixes are not.
var rot13Prefixes = []string{
	"AKIA", "ASIA", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "sk-",
	"xoxa-", "xoxb-", "xoxe-", "xoxo-", "xoxp-", "xoxr-", "xoxs-", "xapp-", "AIza", "ya29.", "GOCSPX-", "eyJ",
	"glpat-", "sk_live_", "rk_live_", "sk_test_", "rk_test_", "npm_", "pypi-", "LTAI", "AKLT",
}

var (
	rot13Rotated = func() []string {
		out := make([]string, len(rot13Prefixes))
		for i, p := range rot13Prefixes {
			out[i] = rot13(p)
		}
		return out
	}()
	rot13TokenRX = func() *regexp.Regexp {
		quoted := make([]string, len(rot13Rotated))
		for i, p := range rot13Rotated {
			quoted[i] = regexp.QuoteMeta(p)
		}
		return regexp.MustCompile(`\b(?:` + strings.Join(quoted, "|") + `)[A-Za-z0-9_.-]{10,}`)
	}()
)

func rot13(s string) string {
	b := []byte(s)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z':
			b[i] = 'a' + (c-'a'+13)%26
		case c >= 'A' && c <= 'Z':
			b[i] = 'A' + (c-'A'+13)%26
		}
	}
	return string(b)
}

// rot13CredentialRules returns the credential rules matched by tokens of s
// once they are rotated back.
func rot13CredentialRules(s string) []string {
	if !containsAnyLiteral(s, rot13Rotated) {
		return nil
	}
	var ids []string
	for _, token := range rot13TokenRX.FindAllString(s, -1) {
		plain := rot13(token)
		if !rot13KeyMaterial(plain) {
			continue
		}
		for _, cp := range credentialPatterns {
			if loc := cp.rx.FindStringIndex(plain); loc != nil && loc[0] == 0 {
				ids = append(ids, cp.id)
			}
		}
	}
	return ids
}

// rot13KeyMaterial tells key material from names that merely share a rotated
// prefix. Upper-case access key IDs have a fixed shape; other families must
// mix digits into the token, and the rotated "sk-" is a common enough opening
// ("fx-...") to ask for a long token that alternates like random text.
func rot13KeyMaterial(plain string) bool {
	if strings.HasPrefix(plain, "AKIA") || strings.HasPrefix(plain, "ASIA") {
		return true
	}
	if !strings.HasPrefix(plain, "sk-") {
		return strings.ContainsAny(plain[3:], "0123456789")
	}
	body := plain[len("sk-"):]
	turns, prev := 0, byte(0)
	for i := 0; i < len(body); i++ {
		class := byte('l')
		if c := body[i]; c >= '0' && c <= '9' {
			class = 'd'
		} else if c == '-' || c == '_' || c == '.' {
			continue
		}
		if prev != 0 && class != prev {
			turns++
		}
		prev = class
	}
	return len(body) >= 32 && turns >= 8 && body != strings.ToLower(body) && body != strings.ToUpper(body)
}
