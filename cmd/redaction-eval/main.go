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
	"regexp"
	"runtime"
	"strconv"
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
	if *minFamilies < 1 {
		fmt.Fprintf(os.Stderr, "invalid -min-families %d: must be at least 1\n", *minFamilies)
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

	rev := strings.TrimSpace(*revision)
	if rev == "" {
		rev = gitRevision()
	}
	meta := ReportMeta{
		GeneratedAtUTC: time.Now().UTC().Format(time.RFC3339),
		Revision:       rev,
		CorpusPath:     *corpus,
		Format:         *format,
		GoVersion:      runtime.Version(),
		RerunCommand:   rerunCommand(*corpus, *format, *out, *revision, *alpha, *minFamilies),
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
		"cases=%d data_families=%d audit_logic_families=%d | attack Recall %s (%d/%d, CP lower %s) | benign FPR %s (%d/%d, CP upper %s) | one-sided confidence %s | FN=%d FP=%d\n",
		report.Metadata.CaseCount, report.Metadata.DataFamilyCount, report.Metadata.LogicFamilyCount,
		pct(o.Recall), o.TP, o.TP+o.FN, pct(o.RecallCP.Lower),
		pct(o.FPR), o.FP, o.FP+o.TN, pct(o.FPRCP.Upper), confidenceLabel(*alpha),
		len(report.FalseNegatives), len(report.FalsePositives))
}

// rerunCommand spells out the flags of this run, so that pasting it repeats the
// same evaluation. -out and -revision appear only when they were given.
func rerunCommand(corpus, format, out, revision string, alpha float64, minFamilies int) string {
	args := []string{"go run ./cmd/redaction-eval", "-corpus", shellQuote(corpus), "-format", format,
		"-alpha", strconv.FormatFloat(alpha, 'f', -1, 64), "-min-families", strconv.Itoa(minFamilies)}
	if revision != "" {
		args = append(args, "-revision", shellQuote(revision))
	}
	if out != "" {
		args = append(args, "-out", shellQuote(out))
	}
	return strings.Join(args, " ")
}

var shellSafe = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)

func shellQuote(s string) string {
	if shellSafe.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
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
