package mcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

var (
	botmuxAllowBlockRe = regexp.MustCompile(`(?s)export\s+const\s+ALLOWED_L1_TOOLS\s*=\s*Object\.freeze\(\s*\[(.*?)\]\s*\)`)
	jsQuotedItemRe     = regexp.MustCompile(`'([^']+)'|"([^"]+)"`)
)

func parseBotMuxAllowedTools(t *testing.T, src []byte) []string {
	t.Helper()
	block := botmuxAllowBlockRe.FindSubmatch(src)
	if len(block) != 2 {
		t.Fatalf("ALLOWED_L1_TOOLS array not found in integrations/botmux/mcp.mjs")
	}
	matches := jsQuotedItemRe.FindAllSubmatch(block[1], -1)
	if len(matches) == 0 {
		t.Fatalf("ALLOWED_L1_TOOLS array is empty in integrations/botmux/mcp.mjs")
	}
	tools := make([]string, 0, len(matches))
	seen := make(map[string]bool, len(matches))
	for _, m := range matches {
		name := string(m[1])
		if name == "" {
			name = string(m[2])
		}
		if seen[name] {
			t.Fatalf("duplicate tool %q in integrations/botmux/mcp.mjs", name)
		}
		seen[name] = true
		tools = append(tools, name)
	}
	return tools
}

func TestBotMuxPluginMatchesServerL1Tools(t *testing.T) {
	pluginDir := filepath.Join("..", "..", "integrations", "botmux")
	mcpSrc, err := os.ReadFile(filepath.Join(pluginDir, "mcp.mjs"))
	if err != nil {
		t.Fatalf("read integrations/botmux/mcp.mjs: %v", err)
	}
	pluginTools := parseBotMuxAllowedTools(t, mcpSrc)
	if !slices.IsSorted(pluginTools) {
		t.Fatalf("ALLOWED_L1_TOOLS in integrations/botmux/mcp.mjs must stay sorted: %v", pluginTools)
	}

	server := newTestServer()
	specs := server.ToolSpecs(tier.L1)
	serverTools := make([]string, 0, len(specs))
	for _, spec := range specs {
		serverTools = append(serverTools, spec["name"].(string))
	}
	slices.Sort(serverTools)

	if !slices.Equal(pluginTools, serverTools) {
		t.Fatalf("BotMux plugin L1 tool list drifted from MCP server L1 tools:\n  plugin: %v\n  server: %v", pluginTools, serverTools)
	}

	// The example config carries the runtime keys and the declarative
	// controlled boundary the plugin reads.
	cfgBytes, err := os.ReadFile(filepath.Join(pluginDir, "config.example.json"))
	if err != nil {
		t.Fatalf("read config.example.json: %v", err)
	}
	var example map[string]json.RawMessage
	if err := json.Unmarshal(cfgBytes, &example); err != nil {
		t.Fatalf("parse config.example.json: %v", err)
	}
	var socket, bwrap string
	if json.Unmarshal(example["socket"], &socket) != nil || filepath.Base(socket) != "l1.sock" || json.Unmarshal(example["bwrap"], &bwrap) != nil || bwrap == "" {
		t.Fatalf("config.example.json needs socket (l1.sock) and bwrap: %s", cfgBytes)
	}
	for _, key := range []string{"controlled_paths", "controlled_credential_paths", "controlled_env_keys", "controlled_domains", "enforce_levels"} {
		var entries []any
		if json.Unmarshal(example[key], &entries) != nil || len(entries) == 0 {
			t.Fatalf("config.example.json missing %s", key)
		}
	}
	for _, stale := range []string{"executables", "node"} {
		if _, ok := example[stale]; ok {
			t.Fatalf("config.example.json still declares %s", stale)
		}
	}
}
