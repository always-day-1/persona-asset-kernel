// Package version is the single source of truth for the persona-asset-kernel
// release version. Release commits bump only this constant; the MCP
// serverInfo, bridge clientInfo and persona-extension.json are checked to
// match by tests.
package version

// Version is the semantic version reported by the kernel and its bridge.
const Version = "0.3.15"
