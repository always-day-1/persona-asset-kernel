package main

import (
	"bytes"
	"errors"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/doctor"
)

func TestWP6DoctorExitCodeMapping(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"healthy or warn-only", nil, 0},
		{"failures", doctor.ErrUnhealthy, 1},
		{"bad flag/param", errors.New("flag provided but not defined: -nope"), 2},
	}
	for _, tc := range cases {
		if got := doctorExitCode(tc.err); got != tc.want {
			t.Fatalf("%s: doctorExitCode=%d want %d", tc.name, got, tc.want)
		}
	}
}

// TestWP6DoctorBadArgumentsExitTwo ensures a parameter error is not collapsed
// into the FAIL exit code 1.
func TestWP6DoctorBadArgumentsReturnedAsOtherError(t *testing.T) {
	var out bytes.Buffer
	err := runDoctor([]string{"--no-such-flag"}, &out)
	if err == nil {
		t.Fatal("unknown flag must error")
	}
	if errors.Is(err, doctor.ErrUnhealthy) {
		t.Fatalf("bad flag must not be ErrUnhealthy: %v", err)
	}
	if code := doctorExitCode(err); code != 2 {
		t.Fatalf("bad flag exit code=%d want 2", code)
	}
}
