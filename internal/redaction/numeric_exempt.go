package redaction

import (
	"regexp"
	"strings"
	"time"
)

// numeric_exempt.go holds the two narrow exemptions for numbers that share the
// shape of an identifier or an address: a compact calendar time and a version
// of four segments. Both rest on the value or on the words around it, and any
// hint of the other meaning keeps the refusal.

// exemptMark replaces an exempt number. It is neither a word, a digit nor a
// separator of any numeric rule.
const exemptMark = "\ue000"

// ---------------------------------------------------------------------------
// Compact calendar time: YYYYMMDDHHMMSS
// ---------------------------------------------------------------------------

const calendarStampLayout = "20060102150405"

var (
	digitRunRX = regexp.MustCompile(`\d+`)
	// stampIDClueRX matches words that announce an identifier. Log and trace
	// IDs start with exactly such a time, so a truncated one looks the same.
	stampIDClueRX = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:ids?|[ug]id|uuid|(?:log|trace|req|request|session|order|user)id|trace|span|logs?|req|request|session|order|account|card|serial|sn|token|prefix|no|ref)(?:$|[^a-z])|` +
		`编号|单号|账号|帐号|卡号|订单|流水|日志|工号|标识|前缀|序列|会话|请求|追踪|链路`)
	// stampTimeLabelRX matches a time label directly in front of the number; it
	// outweighs an identifier word further away ("请求时间 …").
	stampTimeLabelRX = regexp.MustCompile(`(?i)(?:时间戳?|时刻|日期|(?:^|[^a-z])(?:time|timestamp|datetime|date|ts))["'”’\x60]?\s*(?:[:：=为是]|is)?\s*["'“‘\x60]?$`)
	stampTimeKeyRX   = regexp.MustCompile(`(?:^| )(?:time|timestamp|datetime|date|ts|at)$|(?:时间戳?|时刻|日期)$`)
)

// calendarStamp reports whether d is exactly a valid YYYYMMDDHHMMSS between
// 1970 and 2099.
func calendarStamp(d string) bool {
	if len(d) != len(calendarStampLayout) || d < "1970" || d >= "2100" {
		return false
	}
	_, err := time.Parse(calendarStampLayout, d)
	return err == nil
}

// exemptStamps returns the ranges of the calendar times in s that no word
// around them and no field name turns into an identifier.
func exemptStamps(s, key string) [][]int {
	if !hasDigitRun(s, len(calendarStampLayout)) {
		return nil
	}
	if words := keyWords(key); isIDSemanticKey(key) || stampIDClueRX.MatchString(words) && !stampTimeKeyRX.MatchString(words) {
		return nil
	}
	var out [][]int
	for _, loc := range digitRunRX.FindAllStringIndex(s, -1) {
		if !calendarStamp(s[loc[0]:loc[1]]) || !isolatedNumber(s, loc[0], loc[1]) {
			continue
		}
		if before := textBefore(s, loc[0]); stampTimeLabelRX.MatchString(before) || !stampIDClueRX.MatchString(before) {
			out = append(out, loc)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Versions of four segments
// ---------------------------------------------------------------------------

// versionContextWindow is the number of bytes read on either side of a dotted
// quad in search of a word about networks.
const versionContextWindow = 120

var (
	versionCueRX = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_])v\.?$|(?:(?:^|[^a-z0-9_])(?:ver|version|build|release)(?:[ \t]?(?:no\.?|number))?|版本号?|构建号?)` +
		`[ \t]{0,2}(?:[:：=#]|为|是|is|\.)?[ \t]{0,2}["'“‘\x60(（]?v?$`)
	networkClueRX = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:ips?|ipv[46]|hosts?|hostname|localhost|addr|address|addresses|servers?|endpoints?|listen|listens|listener|listening|ports?|bind|binds|gateway|proxy|subnet|cidr|dns|` +
		`upstream|peers?|socket|tcp|udp|ssh|ping|curl|connect|connects|connection|redis|mysql|postgres|postgresql|mongo|mongodb|kafka|etcd|databases?|db)(?:$|[^a-z])|` +
		`主机|地址|服务|端口|数据库|监听|网关|网段|内网|机器|域名|连接|直连`)
)

// ipv4Count counts the addresses in s. A quad directly behind a version or
// build label is not one, unless the text or the field name is about networks.
func ipv4Count(s, key string, netCtx bool) int {
	n := len(ipv4RX.FindAllStringIndex(s, -1))
	if n == 0 {
		return 0
	}
	quads := exemptQuads(s, key, netCtx)
	if len(quads) == 0 {
		return n
	}
	return len(ipv4RX.FindAllStringIndex(blank(s, quads), -1))
}

// exemptQuads returns the ranges of the versions in s that look like IPv4
// addresses.
func exemptQuads(s, key string, netCtx bool) [][]int {
	if strings.Count(s, ".") < 3 || netCtx || isNetworkContextKey(key) || networkClueRX.MatchString(keyWords(key)) {
		return nil
	}
	var out [][]int
	for _, loc := range dottedQuads(s) {
		start, end := loc[0], loc[1]
		if !versionCueRX.MatchString(textBefore(s, start)) {
			continue
		}
		// ":8080" and "/24" belong to addresses only.
		if end+1 < len(s) && (s[end] == ':' || s[end] == '/') && s[end+1] >= '0' && s[end+1] <= '9' {
			continue
		}
		if !networkClueRX.MatchString(s[max(0, start-versionContextWindow):start]) &&
			!networkClueRX.MatchString(s[end:min(len(s), end+versionContextWindow)]) {
			out = append(out, loc)
		}
	}
	return out
}

// dottedQuads returns every address-shaped range of s. ipv4RX also consumes the
// characters around a quad, so a plain FindAll misses the second of two quads
// that share one separator.
func dottedQuads(s string) [][]int {
	var out [][]int
	for from := 0; from < len(s); {
		m := ipv4RX.FindStringSubmatchIndex(s[from:])
		if m == nil {
			break
		}
		out = append(out, []int{from + m[2], from + m[3]})
		from += m[3]
	}
	return out
}

// blank replaces the given ascending ranges of s with exemptMark.
func blank(s string, ranges [][]int) string {
	if len(ranges) == 0 {
		return s
	}
	var b strings.Builder
	last := 0
	for _, r := range ranges {
		b.WriteString(s[last:r[0]])
		b.WriteString(exemptMark)
		last = r[1]
	}
	b.WriteString(s[last:])
	return b.String()
}

// ---------------------------------------------------------------------------
// Joined scopes
// ---------------------------------------------------------------------------

// exemptValues are the numbers exempt at their own field. Fields joined
// without a separator lose the word boundary and the context that made them
// so ("20260102030405" + "ok"), and would be refused in the joined text.
type exemptValues struct {
	stamps, quads map[string]bool
}

func collectExemptValues(leaves []fieldLeaf) *exemptValues {
	ex := &exemptValues{stamps: map[string]bool{}, quads: map[string]bool{}}
	for _, leaf := range leaves {
		s, key := skeletonText(leaf.text), directMapKey(leaf.path)
		for _, loc := range exemptStamps(s, key) {
			ex.stamps[s[loc[0]:loc[1]]] = true
		}
		for _, loc := range exemptQuads(s, key, leaf.netCtx) {
			ex.quads[s[loc[0]:loc[1]]] = true
		}
	}
	return ex
}

// maskStamps blanks the digit runs of a joined text that consist of exempt
// times only. A time that touches other digits may be one shard of a longer
// identifier and stays.
func (ex *exemptValues) maskStamps(s string) string {
	if ex == nil || len(ex.stamps) == 0 {
		return s
	}
	var ranges [][]int
	for _, loc := range digitRunRX.FindAllStringIndex(s, -1) {
		if ex.onlyStamps(s[loc[0]:loc[1]]) {
			ranges = append(ranges, loc)
		}
	}
	return blank(s, ranges)
}

// onlyStamps reports whether run is one or more exempt times back to back.
func (ex *exemptValues) onlyStamps(run string) bool {
	const size = len(calendarStampLayout)
	if ex == nil || len(run)%size != 0 {
		return false
	}
	for i := 0; i < len(run); i += size {
		if !ex.stamps[run[i:i+size]] {
			return false
		}
	}
	return true
}

// longRawIDCount counts raw log IDs and long digests. A log ID is a time with
// a hexadecimal tail, so a time followed by anything else than further times
// still counts, even when the two were joined from separate fields.
func (ex *exemptValues) longRawIDCount(s string) int {
	n := 0
	for _, id := range longRawIDRX.FindAllString(s, -1) {
		if !ex.onlyStamps(id) {
			n++
		}
	}
	return n
}

func (ex *exemptValues) maskQuads(s string) string {
	if ex == nil || len(ex.quads) == 0 {
		return s
	}
	var ranges [][]int
	for _, loc := range dottedQuads(s) {
		if ex.quads[s[loc[0]:loc[1]]] {
			ranges = append(ranges, loc)
		}
	}
	return blank(s, ranges)
}
