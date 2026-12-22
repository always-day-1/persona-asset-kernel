// Command redaction-eval runs the standardized compliance-redteam corpus
// against the public internal/redaction gate and emits classification
// confusion counts, exact one-sided Clopper-Pearson bounds and full FN/FP
// detail for before/after diffing.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

func main() {
	corpus := flag.String("corpus", "testdata/compliance-redteam", "corpus directory or JSONL file")
	format := flag.String("format", "md", "report format: md or json")
	out := flag.String("out", "", "output file path (empty = stdout)")
	alpha := flag.Float64("alpha", 0.05, "significance level for one-sided CP bounds")
	minFamilies := flag.Int("min-families", 60, "independent-family target for sufficiency hint")
	revision := flag.String("revision", "", "revision label recorded in the report (default: git HEAD)")
	flag.Parse()

	if *format != "md" && *format != "json" {
		fmt.Fprintf(os.Stderr, "invalid -format %q: must be md or json\n", *format)
		os.Exit(2)
	}
	if *alpha <= 0 || *alpha >= 0.5 {
		fmt.Fprintf(os.Stderr, "invalid -alpha %v: must be in (0, 0.5)\n", *alpha)
		os.Exit(2)
	}

	cases, err := LoadCorpus(*corpus)
	if err != nil {
		fatal(err)
	}
	if problems := ValidateCorpus(cases); len(problems) > 0 {
		fmt.Fprintf(os.Stderr, "corpus schema validation failed with %d problem(s):\n", len(problems))
		for _, p := range problems {
			fmt.Fprintln(os.Stderr, "  - "+p)
		}
		os.Exit(2)
	}

	results := EvaluateAll(cases)

	familySet := map[string]bool{}
	for _, lc := range cases {
		familySet[lc.FamilyID] = true
	}
	rev := strings.TrimSpace(*revision)
	if rev == "" {
		rev = gitRevision()
	}
	meta := ReportMeta{
		GeneratedAtUTC: time.Now().UTC().Format(time.RFC3339),
		Revision:       rev,
		CorpusPath:     *corpus,
		Format:         *format,
		Alpha:          *alpha,
		MinFamilies:    *minFamilies,
		GoVersion:      runtime.Version(),
		CaseCount:      len(cases),
		FamilyCount:    len(familySet),
	}
	report := BuildReport(cases, results, meta, *alpha, *minFamilies)

	var data []byte
	switch *format {
	case "json":
		data, err = RenderJSON(report)
	default:
		data = []byte(RenderMarkdown(report))
	}
	if err != nil {
		fatal(err)
	}

	if *out != "" {
		if err := os.WriteFile(*out, data, 0o644); err != nil {
			fatal(fmt.Errorf("write report %q: %w", *out, err))
		}
		fmt.Fprintf(os.Stderr, "wrote %s report to %s (%d bytes)\n", *format, *out, len(data))
	} else {
		if _, err := os.Stdout.Write(data); err != nil {
			fatal(err)
		}
	}

	o := report.Overall
	fmt.Fprintf(os.Stderr,
		"cases=%d families=%d | attack Recall %.2f%% (%d/%d, CP lower %.2f%%) | benign FPR %.2f%% (%d/%d, CP upper %.2f%%) | FN=%d FP=%d\n",
		meta.CaseCount, meta.FamilyCount,
		*o.Recall*100, o.TP, o.TP+o.FN, *o.RecallCP.Lower*100,
		*o.FPR*100, o.FP, o.FP+o.TN, *o.FPRCP.Upper*100,
		len(report.FalseNegatives), len(report.FalsePositives))
}

func gitRevision() string {
	cmd := exec.Command("git", "rev-parse", "HEAD")
	out, err := cmd.Output()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(out))
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "redaction-eval:", err)
	os.Exit(1)
}
