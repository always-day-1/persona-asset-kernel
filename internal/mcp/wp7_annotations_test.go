package mcp

import (
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

func annotationReadOnly(t *testing.T, spec map[string]any) bool {
	t.Helper()
	ann, ok := spec["annotations"].(map[string]any)
	if !ok {
		t.Fatalf("tool %q missing annotations object: %#v", spec["name"], spec)
	}
	v, ok := ann["readOnlyHint"].(bool)
	if !ok {
		t.Fatalf("tool %q annotations.readOnlyHint must be bool: %#v", spec["name"], ann)
	}
	return v
}

func wp7AnnotationServer(t *testing.T, mutate func(*config.Config)) *Server {
	t.Helper()
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{"/srv/ws"}
	cfg.Domains.RepoRefs = map[string]string{}
	cfg.Domains.ReadOnlyRefs = nil
	cfg.Domains.DocRefs = map[string]string{}
	cfg.Domains.ControlledDocs = nil
	if mutate != nil {
		mutate(cfg)
	}
	return NewServer(cfg, nil, nil, &stubSidecarWorker{})
}

func wp7SpecByName(t *testing.T, srv *Server, name string) map[string]any {
	t.Helper()
	for _, sp := range srv.ToolSpecs(tier.L1) {
		if sp["name"] == name {
			return sp
		}
	}
	t.Fatalf("tool %q not advertised on L1", name)
	return nil
}

func TestWP7ToolsListAnnotationsAndExactlyTwoTools(t *testing.T) {
	// Default fixture: one writable repo + one writable doc -> mixed -> false.
	srv := NewServer(newSidecarTestConfig(), nil, nil, &stubSidecarWorker{})
	specs := srv.ToolSpecs(tier.L1)
	if len(specs) != 2 {
		t.Fatalf("L1 must expose exactly 2 tools, got %d", len(specs))
	}
	list := wp7SpecByName(t, srv, "list_assets")
	run := wp7SpecByName(t, srv, "l2_worker_run")
	if !annotationReadOnly(t, list) {
		t.Fatal("list_assets must always advertise readOnlyHint=true")
	}
	if annotationReadOnly(t, run) {
		t.Fatal("mixed writable repo/doc config must advertise readOnlyHint=false")
	}

	// list_assets is also visible on the L2 transport and stays read-only.
	l2Specs := srv.ToolSpecs(tier.L2)
	if len(l2Specs) != 1 || l2Specs[0]["name"] != "list_assets" {
		t.Fatalf("L2 must see only list_assets, got %#v", l2Specs)
	}
	if !annotationReadOnly(t, l2Specs[0]) {
		t.Fatal("list_assets readOnlyHint must hold on L2 too")
	}
}

func TestWP7WorkerRunReadOnlyDynamicPolicy(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*config.Config)
		want bool
	}{
		{
			name: "all repos read-only and no docs",
			mut: func(c *config.Config) {
				c.Domains.RepoRefs = map[string]string{"ro1": "/srv/a", "ro2": "/srv/b"}
				c.Domains.ReadOnlyRefs = []string{"ro1", "ro2"}
			},
			want: true,
		},
		{
			name: "all repos read-only with a doc ref that is not ControlledDoc",
			mut: func(c *config.Config) {
				c.Domains.RepoRefs = map[string]string{"ro1": "/srv/a"}
				c.Domains.ReadOnlyRefs = []string{"ro1"}
				c.Domains.DocRefs = map[string]string{"d1": "doc-not-controlled"}
			},
			want: true,
		},
		{
			name: "all repos read-only but a writable controlled doc exists",
			mut: func(c *config.Config) {
				c.Domains.RepoRefs = map[string]string{"ro1": "/srv/a"}
				c.Domains.ReadOnlyRefs = []string{"ro1"}
				c.Domains.DocRefs = map[string]string{"d1": "doc-1"}
				c.Domains.ControlledDocs = []string{"doc-1"}
			},
			want: false,
		},
		{
			name: "one writable repo among read-only repos",
			mut: func(c *config.Config) {
				c.Domains.RepoRefs = map[string]string{"ro1": "/srv/a", "rw1": "/srv/b"}
				c.Domains.ReadOnlyRefs = []string{"ro1"}
			},
			want: false,
		},
		{
			name: "no repos but a writable doc",
			mut: func(c *config.Config) {
				c.Domains.DocRefs = map[string]string{"d1": "doc-1"}
				c.Domains.ControlledDocs = []string{"doc-1"}
			},
			want: false,
		},
		{
			name: "empty deployment is read-only vacuously",
			mut:  func(*config.Config) {},
			want: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := wp7AnnotationServer(t, tc.mut)
			run := wp7SpecByName(t, srv, "l2_worker_run")
			if got := annotationReadOnly(t, run); got != tc.want {
				t.Fatalf("readOnlyHint=%v want %v", got, tc.want)
			}
			if srv.workerRunReadOnly() != tc.want {
				t.Fatalf("helper mismatch want %v", tc.want)
			}
		})
	}
}

func TestWP7ToolSpecsAnnotationsDoNotMutateSharedSpec(t *testing.T) {
	srv := NewServer(newSidecarTestConfig(), nil, nil, &stubSidecarWorker{})
	first := srv.ToolSpecs(tier.L1)
	first[0]["annotations"].(map[string]any)["readOnlyHint"] = "MUTATED"
	second := srv.ToolSpecs(tier.L1)
	for _, sp := range second {
		ann := sp["annotations"].(map[string]any)
		if _, ok := ann["readOnlyHint"].(bool); !ok {
			t.Fatalf("shared spec leaked mutation: %#v", ann)
		}
	}
}
