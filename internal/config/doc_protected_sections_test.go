package config

import (
	"strings"
	"testing"
)

func TestDocProtectedSectionsValidation(t *testing.T) {
	t.Run("valid per-doc explicit section ID deny list", func(t *testing.T) {
		raw := `
version: 1
domains:
  controlled_docs: ["doc_alpha", "doc_beta"]
  doc_refs:
    alpha: "doc_alpha"
    beta: "doc_beta"
  doc_protected_sections:
    doc_alpha:
      - "sec_audit_01"
      - "blk.lock-2"
    doc_beta: []
`
		cfg, err := ParseBytes([]byte(raw))
		if err != nil {
			t.Fatalf("unexpected validation error: %v", err)
		}
		got := cfg.Domains.DocProtectedSections["doc_alpha"]
		if len(got) != 2 || got[0] != "sec_audit_01" || got[1] != "blk.lock-2" {
			t.Fatalf("unexpected protected sections: %+v", got)
		}
		if len(cfg.Domains.DocProtectedSections["doc_beta"]) != 0 {
			t.Fatalf("expected empty list for doc_beta, got %+v", cfg.Domains.DocProtectedSections["doc_beta"])
		}
	})

	cases := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name: "doc ID not in controlled_docs",
			yaml: `
version: 1
domains:
  controlled_docs: ["doc_alpha"]
  doc_refs:
    alpha: "doc_alpha"
  doc_protected_sections:
    alpha: ["sec_1"]
`,
			wantErr: "must reference an explicit doc ID in domains.controlled_docs",
		},
		{
			name: "rejects title prefix with spaces",
			yaml: `
version: 1
domains:
  controlled_docs: ["doc_alpha"]
  doc_protected_sections:
    doc_alpha: ["# Protected Section"]
`,
			wantErr: "invalid explicit section ID",
		},
		{
			name: "rejects wildcard glob",
			yaml: `
version: 1
domains:
  controlled_docs: ["doc_alpha"]
  doc_protected_sections:
    doc_alpha: ["sec_*"]
`,
			wantErr: "invalid explicit section ID",
		},
		{
			name: "rejects path separator",
			yaml: `
version: 1
domains:
  controlled_docs: ["doc_alpha"]
  doc_protected_sections:
    doc_alpha: ["sec/1"]
`,
			wantErr: "invalid explicit section ID",
		},
		{
			name: "rejects empty section ID",
			yaml: `
version: 1
domains:
  controlled_docs: ["doc_alpha"]
  doc_protected_sections:
    doc_alpha: [""]
`,
			wantErr: "invalid explicit section ID",
		},
		{
			name: "rejects surrounding whitespace",
			yaml: `
version: 1
domains:
  controlled_docs: ["doc_alpha"]
  doc_protected_sections:
    doc_alpha: [" sec_1 "]
`,
			wantErr: "invalid explicit section ID",
		},
		{
			name: "rejects duplicate section IDs",
			yaml: `
version: 1
domains:
  controlled_docs: ["doc_alpha"]
  doc_protected_sections:
    doc_alpha: ["sec_1", "sec_1"]
`,
			wantErr: "duplicate section ID",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseBytes([]byte(tc.yaml))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}
