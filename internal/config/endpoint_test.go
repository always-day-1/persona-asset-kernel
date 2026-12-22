package config

import "testing"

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
