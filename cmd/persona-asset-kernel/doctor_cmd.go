package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/always-day-1/persona-asset-kernel/internal/doctor"
)

// doctorExitCode maps a runDoctor result to the documented process exit code:
// 0 healthy (warnings alone still exit 0), 1 one or more FAIL checks,
// 2 parameter/flag or internal runtime error.
func doctorExitCode(err error) int {
	if err == nil {
		return 0
	}
	if errors.Is(err, doctor.ErrUnhealthy) {
		return 1
	}
	return 2
}

func runDoctor(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgPath := fs.String("config", "", "path to config yaml/json (default: ASSET_KERNEL_CONFIG or ~/.config/persona-asset-kernel/config.yaml)")
	asJSON := fs.Bool("json", false, "emit machine-readable JSON")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return nil
		}
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	rep, err := doctor.Run(*cfgPath)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return err
		}
	} else {
		renderDoctorHuman(out, rep)
	}
	if !rep.OK {
		return doctor.ErrUnhealthy
	}
	return nil
}

func renderDoctorHuman(out io.Writer, rep *doctor.Report) {
	fmt.Fprintf(out, "persona-asset-kernel doctor %s\n", rep.Version)
	fmt.Fprintf(out, "config: %s\n", rep.ConfigPath)
	for _, w := range rep.Warnings {
		fmt.Fprintf(out, "WARN  %s\n", w)
	}
	for _, c := range rep.Checks {
		label := c.Status
		switch c.Status {
		case doctor.StatusPass:
			label = "PASS"
		case doctor.StatusWarn:
			label = "WARN"
		case doctor.StatusFail:
			label = "FAIL"
		}
		fmt.Fprintf(out, "%-4s  %s", label, c.Name)
		if c.Detail != "" {
			fmt.Fprintf(out, " — %s", c.Detail)
		}
		fmt.Fprintln(out)
		if c.Hint != "" {
			fmt.Fprintf(out, "      fix: %s\n", c.Hint)
		}
	}
	if rep.OK {
		fmt.Fprintf(out, "OK (%d check(s), %d warning(s))\n", len(rep.Checks), rep.WarningsN)
	} else {
		fmt.Fprintf(out, "UNHEALTHY: %d failure(s), %d warning(s)\n", rep.Failures, rep.WarningsN)
	}
}
