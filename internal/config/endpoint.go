package config

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// ValidateEndpoint checks that a model endpoint URL uses http or https, has a
// non-empty host with no embedded userinfo, and—when requirePrivate or
// allowedHosts is configured—satisfies the private-network or host allowlist
// policy. When both requirePrivate is false and allowedHosts is empty, any
// well-formed http(s) endpoint is accepted for backward compatibility.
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
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return fmt.Errorf("endpoint missing host")
	}

	if len(allowedHosts) > 0 {
		if !endpointMatchesAllowlist(host, allowedHosts) {
			return fmt.Errorf("endpoint host %q is not in allowed_endpoint_hosts", host)
		}
		return nil
	}
	if requirePrivate {
		if !isPrivateOrLoopbackHost(host) {
			return fmt.Errorf("endpoint host %q is not a private or loopback address (require_private_endpoint enabled)", host)
		}
	}
	return nil
}

func endpointMatchesAllowlist(host string, allowed []string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	for _, entry := range allowed {
		pattern := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(entry)), ".")
		if pattern == "" {
			continue
		}
		if strings.HasPrefix(pattern, ".") {
			if strings.HasSuffix(host, pattern) && len(host) > len(pattern) {
				return true
			}
			continue
		}
		if host == pattern {
			return true
		}
	}
	return false
}

func isPrivateOrLoopbackHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}
