//go:build !((linux || darwin) && (amd64 || arm64))

package llm

// ApplySandboxResourceLimits is a no-op on unsupported OS/arch targets.
func ApplySandboxResourceLimits() {}
