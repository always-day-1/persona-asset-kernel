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
	// L1 is the external commander. It orchestrates through the 2-tool
	// lightweight Sidecar surface (`list_assets` + `l2_worker_run`).
	L1 Tier = "L1"
	// L2 is the in-domain worker tier: native sandboxed repository and
	// document operations behind OutboundRedactionGate.
	L2 Tier = "L2"
)

// ParseOperatorFlag parses a tier chosen by the operator on the command line.
// L1 and L2 are the only tiers.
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
