//go:build !linux && !darwin

package llm

import "errors"

// ApplySandboxResourceLimits fails closed on unsupported OS/arch targets.
func ApplySandboxResourceLimits() error {
	return errors.New("SANDBOX_FAILED: sandbox resource limits unsupported on this platform")
}
