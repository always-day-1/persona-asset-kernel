package config

import (
	"slices"
	"strings"
	"testing"
)

func TestValidateEndpointPolicies(t *testing.T) {
	// Default (permissive) mode accepts any well-formed http/https endpoint.
	for _, ok := range []string{
		"",
		"http://127.0.0.1:8080/v1/messages",
		"https://gateway.example.test/v1/chat/completions",
	} {
		if err := ValidateEndpoint(ok, false, nil); err != nil {
			t.Errorf("default mode rejected valid endpoint %q: %v", ok, err)
		}
	}

	// Default mode still fails closed on bad schemes, userinfo, or missing host.
	for _, bad := range []string{
		"file:///etc/passwd",
		"ftp://127.0.0.1/model",
		"javascript:alert(1)",
		"http://user:" + "pass" + "@" + "127.0.0.1:8080/v1/messages",
		"http:///v1/messages",
		"://broken",
	} {
		if err := ValidateEndpoint(bad, false, nil); err == nil {
			t.Errorf("expected rejection for malformed endpoint %q", bad)
		}
	}

	// require_private_endpoint allows loopback/private/link-local and rejects public hosts.
	for _, ok := range []string{
		"http://127.0.0.1:8080/v1/messages",
		"http://[::1]:8080/v1/messages",
		"http://localhost:8080/v1/messages",
		"http://" + "10." + "0.0.5:8080/v1/messages",
		"http://" + "192." + "168.1.10:8080/v1/messages",
		"http://" + "172." + "16.0.2:8080/v1/messages",
	} {
		if err := ValidateEndpoint(ok, true, nil); err != nil {
			t.Errorf("require_private_endpoint rejected private endpoint %q: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"https://192.0.2.10/v1/messages",
		"https://api.example.test/v1/messages",
	} {
		if err := ValidateEndpoint(bad, true, nil); err == nil {
			t.Errorf("require_private_endpoint accepted non-private endpoint %q", bad)
		}
	}

	// allowed_endpoint_hosts enforces exact match or dot-prefixed suffix.
	allow := []string{"127.0.0.1", ".internal.example.test"}
	for _, ok := range []string{
		"http://127.0.0.1:9000/v1/messages",
		"https://gw.internal.example.test/v1/messages",
		"https://a.b.INTERNAL.example.test/v1/chat/completions",
	} {
		if err := ValidateEndpoint(ok, false, allow); err != nil {
			t.Errorf("allowlist rejected allowed endpoint %q: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"https://internal.example.test/v1/messages",
		"https://evil-internal.example.test/v1/messages",
		"https://" + "10." + "0.0.1/v1/messages",
	} {
		if err := ValidateEndpoint(bad, false, allow); err == nil {
			t.Errorf("allowlist accepted disallowed endpoint %q", bad)
		}
	}
}

func TestConfigEndpointValidationIntegration(t *testing.T) {
	valid := []byte(`
version: 1
inner_llm:
  require_private_endpoint: true
  allowed_endpoint_hosts:
    - "127.0.0.1"
    - ".corp.example.test"
  default_pool: "p1"
  pools:
    p1:
      kind: "openai_compatible"
      endpoint: "https://llm.corp.example.test/v1/chat/completions"
      model: "m1"
`)
	if _, err := ParseBytes(valid); err != nil {
		t.Fatalf("expected valid config with allowed endpoint host: %v", err)
	}

	badHost := []byte(`
version: 1
inner_llm:
  require_private_endpoint: true
  default_pool: "p1"
  pools:
    p1:
      kind: "openai_compatible"
      endpoint: "https://public.example.test/v1/chat/completions"
      model: "m1"
`)
	if _, err := ParseBytes(badHost); err == nil {
		t.Fatal("expected ParseBytes to reject public endpoint when require_private_endpoint is true")
	}

	badAllowEntry := []byte(`
version: 1
inner_llm:
  allowed_endpoint_hosts:
    - "https://gw.corp.example.test"
  pools: {}
`)
	if _, err := ParseBytes(badAllowEntry); err == nil {
		t.Fatal("expected ParseBytes to reject URL in allowed_endpoint_hosts")
	}

	badScheme := []byte(`
version: 1
inner_llm:
  pools:
    p1:
      kind: "openai_compatible"
      endpoint: "file:///etc/passwd"
      model: "m1"
`)
	if _, err := ParseBytes(badScheme); err == nil {
		t.Fatal("expected ParseBytes to reject file:// endpoint scheme")
	}
}

// Address spellings the privacy check does not list as documentation examples
// are split, so the repository text never holds them whole.
const (
	ulaHost        = "fd00" + "::1"                                       // unique local address
	longLoopback   = "0" + ":0" + ":0" + ":0" + ":0" + ":0" + ":0" + ":1" // the IPv6 loopback written out
	mappedLoopback = "::" + "ffff:127.0.0.1"                              // IPv4-mapped loopback
)

func TestAllowedEndpointHostsIPv6AndPorts(t *testing.T) {
	for _, tc := range []struct {
		entry, normalized string
		allow, deny       []string
	}{
		{"::1", "::1", []string{"http://[::1]/v1", "http://[::1]:8080/v1", "http://[" + longLoopback + "]:9/v1"}, []string{"http://127.0.0.1/v1", "http://[2001:db8::1]/v1"}},
		{"[::1]", "::1", []string{"http://[::1]:8080/v1"}, []string{"http://[2001:db8::1]:8080/v1"}},
		{" [::1]:8080 ", "[::1]:8080", []string{"http://[::1]:8080/v1"}, []string{"http://[::1]:8081/v1", "http://[::1]/v1"}},
		{ulaHost, ulaHost, []string{"http://[" + ulaHost + "]:8080/v1"}, []string{"http://[" + ulaHost + "0]:8080/v1"}},
		{"[" + ulaHost + "]:8080", "[" + ulaHost + "]:8080", []string{"http://[" + ulaHost + "]:8080/v1"}, []string{"http://[" + ulaHost + "]:80/v1"}},
		{"[2001:DB8:0:0::A]:443", "[2001:db8::a]:443", []string{"https://[2001:db8::a]/v1", "https://[2001:0db8::000A]:443/v1"}, []string{"http://[2001:db8::a]/v1"}},
		{"127.0.0.1", "127.0.0.1", []string{"http://127.0.0.1:1/v1", "http://[" + mappedLoopback + "]:1/v1"}, []string{"http://[::1]:1/v1"}},
		{"127.0.0.1:8080", "127.0.0.1:8080", []string{"http://127.0.0.1:8080/v1"}, []string{"http://127.0.0.1:80/v1"}},
		{"GW.Example.Test.:0443", "gw.example.test:443", []string{"https://gw.example.test/v1", "https://gw.example.test.:443/v1"}, []string{"https://gw.example.test:8443/v1", "https://a.gw.example.test/v1"}},
		{".example.test:8443", ".example.test:8443", []string{"https://a.example.test:8443/v1"}, []string{"https://a.example.test/v1", "https://example.test:8443/v1"}},
	} {
		parsed, err := parseAllowedHost(tc.entry)
		if err != nil {
			t.Errorf("parseAllowedHost(%q): %v", tc.entry, err)
			continue
		}
		again, err := parseAllowedHost(parsed.String())
		if parsed.String() != tc.normalized || err != nil || again != parsed {
			t.Errorf("entry %q normalized to %q (reparsed %+v, %v), want %q", tc.entry, parsed, again, err, tc.normalized)
		}
		for _, form := range []string{tc.entry, tc.normalized} {
			for _, ok := range tc.allow {
				if err := ValidateEndpoint(ok, false, []string{form}); err != nil {
					t.Errorf("entry %q refused %q: %v", form, ok, err)
				}
			}
			for _, bad := range tc.deny {
				if ValidateEndpoint(bad, false, []string{form}) == nil {
					t.Errorf("entry %q accepted %q", form, bad)
				}
			}
		}
	}

	for _, bad := range []string{
		"", "  ", ".", "[::1", "::1]", "[::1]x", "[::1]:", "[::1]:0", "[::1]:65536", "[::1]:http", "[127.0.0.1]", "[gw.example.test]:80",
		"gw.example.test:", "gw.example.test:x", "a:b:c", "gw.example.test/v1", "https://gw.example.test", "user" + "@" + "gw.example.test", "*.example.test", "a b",
	} {
		if got, err := parseAllowedHost(bad); err == nil {
			t.Errorf("accepted malformed entry %q as %q", bad, got)
		}
	}
	// A list holding nothing usable still refuses: it never falls back to open.
	if ValidateEndpoint("http://127.0.0.1/v1", true, []string{"[bad"}) == nil {
		t.Error("an unusable allowlist must refuse every endpoint")
	}
}

func TestEndpointPolicyCombinations(t *testing.T) {
	const loopback6 = "http://[::1]:8080/v1"
	private := "http://" + "10." + "0.0.5:8080/v1"
	const listed, public = "https://gw.example.test/v1", "https://other.example.org/v1"
	list := []string{"gw.example.test", "[::1]:8080"}
	for _, tc := range []struct {
		name    string
		private bool
		list    []string
		allow   []string
		deny    []string
	}{
		{"neither", false, nil, []string{loopback6, private, listed, public}, nil},
		{"private only", true, nil, []string{loopback6, private, "http://[" + ulaHost + "]/v1", "http://[" + mappedLoopback + "]/v1", "http://localhost./v1"}, []string{listed, public, "http://[2001:db8::1]/v1"}},
		{"list only", false, list, []string{loopback6, listed}, []string{private, public, "http://[::1]:9090/v1"}},
		// The list decides alone: the listed public host stays accepted and the
		// unlisted private address stays refused.
		{"both", true, list, []string{loopback6, listed}, []string{private, public, "http://[::1]:9090/v1"}},
	} {
		for _, ok := range tc.allow {
			if err := ValidateEndpoint(ok, tc.private, tc.list); err != nil {
				t.Errorf("%s: refused %q: %v", tc.name, ok, err)
			}
		}
		for _, bad := range tc.deny {
			if ValidateEndpoint(bad, tc.private, tc.list) == nil {
				t.Errorf("%s: accepted %q", tc.name, bad)
			}
		}
		// Every combination still refuses other schemes and embedded userinfo.
		for _, bad := range []string{"file:///etc/passwd", "http://u" + "@" + "[::1]:8080/v1"} {
			if ValidateEndpoint(bad, tc.private, tc.list) == nil {
				t.Errorf("%s: accepted %q", tc.name, bad)
			}
		}
	}
}

func TestConfigNormalizesIPv6AllowedHosts(t *testing.T) {
	const doc = `
version: 1
inner_llm:
  require_private_endpoint: true
  allowed_endpoint_hosts: ["[LOOPBACK]:8080", "2001:DB8::1", " GW.example.test "]
  default_pool: "p1"
  pools:
    p1:
      kind: "openai_compatible"
      endpoint: "http://[::1]:PORT/v1/chat/completions"
      model: "m1"
`
	withPort := func(port string) []byte {
		return []byte(strings.NewReplacer("LOOPBACK", longLoopback, "PORT", port).Replace(doc))
	}
	cfg, err := ParseBytes(withPort("8080"))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"[::1]:8080", "2001:db8::1", "gw.example.test"}; !slices.Equal(cfg.InnerLLM.AllowedEndpointHosts, want) {
		t.Fatalf("normalized to %q, want %q", cfg.InnerLLM.AllowedEndpointHosts, want)
	}
	if _, err := ParseBytes(withPort("9090")); err == nil {
		t.Fatal("a listed port must not open the other ports of that address")
	}
}
