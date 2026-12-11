package main

import (
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

func TestResolveBindings(t *testing.T) {
	env := map[string]string{"RUNTIME_DIR": "/run/ak"}
	get := func(k string) string { return env[k] }

	b, err := resolveBindings(serveFlags{}, get)
	if err != nil || len(b) != 0 {
		t.Fatalf("no flags must mean stdio, got %v %v", b, err)
	}
	b, err = resolveBindings(serveFlags{dualSocket: true}, get)
	if err != nil || len(b) != 2 || b[0] != (socketBinding{tier.L1, "/run/ak/l1.sock"}) || b[1] != (socketBinding{tier.L2, "/run/ak/l2.sock"}) {
		t.Fatalf("dual socket from $RUNTIME_DIR: %v %v", b, err)
	}
	b, err = resolveBindings(serveFlags{runtimeDir: "/x", l2Socket: "/y/custom.sock"}, get)
	if err != nil || b[0].path != "/x/l1.sock" || b[1].path != "/y/custom.sock" {
		t.Fatalf("explicit socket overrides runtime dir: %v %v", b, err)
	}
	b, err = resolveBindings(serveFlags{socket: "/x/legacy.sock"}, get)
	if err != nil || len(b) != 1 || b[0].tier != tier.L1 {
		t.Fatalf("legacy --socket binds L1 only: %v %v", b, err)
	}
	if _, err := resolveBindings(serveFlags{l1Socket: "/a.sock", l2Socket: "/a.sock"}, get); err == nil {
		t.Fatalf("same path for both tiers must fail")
	}
	if _, err := resolveBindings(serveFlags{dualSocket: true}, func(string) string { return "" }); err == nil {
		t.Fatalf("--dual-socket without RUNTIME_DIR must fail")
	}
	if _, err := tier.ParseOperatorFlag("L3"); err == nil {
		t.Fatalf("L3 is not an operator-bindable tier")
	}
}
