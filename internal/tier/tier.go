// Package tier defines the caller tiers of the asset kernel.
//
// A caller tier is never read from request payloads. It is bound by the server
// to the transport a session arrived on (one Unix socket per tier, or the
// operator-chosen tier for stdio) and passed down to kernels as a typed value.
package tier

import (
	"fmt"
	"strings"
)

type Tier string

const (
	// L1 is the outermost control plane. It only receives structured receipts.
	L1 Tier = "L1"
	// L2 is the optional in-domain reasoner. It may request raw source slices.
	L2 Tier = "L2"
	// L3 is the kernel itself (in-process callers such as execution packets).
	L3 Tier = "L3"
)

// ParseOperatorFlag parses a tier chosen by the operator on the command line.
// Only L1 and L2 can be bound to an external transport.
func ParseOperatorFlag(s string) (Tier, error) {
	switch Tier(strings.ToUpper(strings.TrimSpace(s))) {
	case L1:
		return L1, nil
	case L2:
		return L2, nil
	default:
		return "", fmt.Errorf("unsupported transport tier %q (expected L1 or L2)", s)
	}
}

// MaySliceSource reports whether the tier may read raw source slices.
func (t Tier) MaySliceSource() bool {
	return t == L2 || t == L3
}
