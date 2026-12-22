package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// ValidateEndpoint checks that a model endpoint URL uses http or https, has a
// non-empty host with no embedded userinfo, and satisfies the host policy:
//
//   - allowedHosts not empty: the host must match one of its entries. The list
//     decides alone, so requirePrivate neither widens nor narrows it: a listed
//     public host is accepted and an unlisted private address is refused;
//   - allowedHosts empty, requirePrivate true: the host must be localhost or a
//     loopback, private or link-local address literal;
//   - neither set: any well-formed http(s) endpoint is accepted.
func ValidateEndpoint(raw string, requirePrivate bool, allowedHosts []string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid endpoint URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("endpoint scheme %q is not allowed (must be http or https)", u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("endpoint must not contain embedded userinfo")
	}
	host := canonicalHost(u.Hostname())
	if host == "" {
		return fmt.Errorf("endpoint missing host")
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[scheme]
	}

	if len(allowedHosts) > 0 {
		for _, entry := range allowedHosts {
			if allowed, err := parseAllowedHost(entry); err == nil && allowed.matches(host, port) {
				return nil
			}
		}
		return fmt.Errorf("endpoint host %q is not in allowed_endpoint_hosts", host)
	}
	if requirePrivate && !isPrivateOrLoopbackHost(host) {
		return fmt.Errorf("endpoint host %q is not a private or loopback address (require_private_endpoint enabled)", host)
	}
	return nil
}

// allowedHost is one parsed allowed_endpoint_hosts entry. An empty port allows
// every port.
type allowedHost struct {
	host string // canonicalHost form, or a leading-dot suffix
	port string
}

// parseAllowedHost parses "host", ".suffix", an IPv4 or IPv6 literal (with or
// without brackets), each optionally followed by ":port". An IPv6 literal needs
// brackets to carry a port; without them every group belongs to the address.
func parseAllowedHost(entry string) (allowedHost, error) {
	invalid := func(why string) (allowedHost, error) {
		return allowedHost{}, fmt.Errorf("%q %s", entry, why)
	}
	host, port := strings.TrimSpace(entry), ""
	if rest, ok := strings.CutPrefix(host, "["); ok {
		addr, tail, closed := strings.Cut(rest, "]")
		if !closed {
			return invalid("has an unclosed bracket")
		}
		if tail != "" {
			if port, ok = strings.CutPrefix(tail, ":"); !ok || port == "" {
				return invalid("has text after the bracket that is not a port")
			}
		}
		if ip, err := netip.ParseAddr(addr); err != nil || !ip.Is6() {
			return invalid("has brackets around something that is not an IPv6 address")
		}
		host = addr
	} else if strings.Count(host, ":") == 1 {
		host, port, _ = strings.Cut(host, ":")
		if port == "" {
			return invalid("has an empty port")
		}
	}
	if port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return invalid("has an invalid port")
		}
		port = strconv.FormatUint(n, 10)
	}
	host = canonicalHost(host)
	if _, err := netip.ParseAddr(host); err != nil &&
		(strings.Trim(host, ".") == "" || strings.ContainsAny(host, " \t\r\n/\\:@[]?#%*")) {
		return invalid("must be a bare host, .suffix or IP literal, with an optional port")
	}
	return allowedHost{host: host, port: port}, nil
}

// String returns the normalized entry; parsing it again gives the same value.
func (a allowedHost) String() string {
	host := a.host
	if a.port == "" {
		return host
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return host + ":" + a.port
}

func (a allowedHost) matches(host, port string) bool {
	if a.port != "" && a.port != port {
		return false
	}
	if strings.HasPrefix(a.host, ".") {
		return strings.HasSuffix(host, a.host) && len(host) > len(a.host)
	}
	return host == a.host
}

// canonicalHost lower-cases a host name and drops its trailing dot, and gives
// every spelling of one IP address the same text: IPv6 zero compression and
// case are unified and an IPv4-mapped IPv6 address becomes plain IPv4.
func canonicalHost(host string) string {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().String()
	}
	return host
}

func isPrivateOrLoopbackHost(host string) bool {
	host = canonicalHost(host)
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && (addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast())
}
