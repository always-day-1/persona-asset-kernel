//go:build !((linux || darwin) && (amd64 || arm64))

package llm

import "errors"

// ApplySandboxResourceLimits fails closed on unsupported OS/arch targets.
func ApplySandboxResourceLimits() error {
	return errors.New("SANDBOX_FAILED: sandbox resource limits unsupported on this platform")
}
