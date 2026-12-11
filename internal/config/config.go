package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	EnvConfigPath    = "ASSET_KERNEL_CONFIG"
	DefaultRelConfig = ".config/persona-asset-kernel/config.yaml"
	HardMaxTurns     = 3
)

type Config struct {
	Version          int  `json:"version"`
	ControlPlaneMode bool `json:"control_plane_mode"`
	DefaultMaxTurns  int  `json:"default_max_turns"`
	MaxSliceBytes    int  `json:"max_slice_bytes"`
	// MaxSymbolSliceBytes is the budget for symbol/const/callers slices so a
	// complete definition is returned instead of being cut mid-body.
	MaxSymbolSliceBytes int             `json:"max_symbol_slice_bytes"`
	MaxDiffLines        int             `json:"max_diff_lines"`
	Domains             DomainsConfig   `json:"domains"`
	Providers           ProvidersConfig `json:"providers"`
	InnerLLM            InnerLLMConfig  `json:"inner_llm"`
	Gates               GatesConfig     `json:"gates"`
	Receipt             ReceiptConfig   `json:"receipt"`
}

type ReceiptConfig struct {
	// AllowedArtifactHosts restricts receipt artifact URL hosts when non-empty.
	AllowedArtifactHosts []string `json:"allowed_artifact_hosts"`
}

type DomainsConfig struct {
	ControlledHosts []string `json:"controlled_hosts"`
	ControlledPaths []string `json:"controlled_paths"`
	OpenHosts       []string `json:"open_hosts"`
}

type ProvidersConfig struct {
	Doc CommandProviderConfig `json:"doc"`
	VCS CommandProviderConfig `json:"vcs"`
}

type CommandProviderConfig struct {
	Type           string   `json:"type"`
	Command        string   `json:"command"`
	Args           []string `json:"args"`
	TimeoutSeconds int      `json:"timeout_seconds"`
}

type InnerLLMConfig struct {
	DefaultPool   string                   `json:"default_pool"`
	ReasoningPool string                   `json:"reasoning_pool"`
	Pools         map[string]LLMPoolConfig `json:"pools"`
}

type LLMPoolConfig struct {
	Kind           string   `json:"kind"` // openai_compatible | command | mock
	Endpoint       string   `json:"endpoint"`
	Model          string   `json:"model"`
	APIKeyEnv      string   `json:"api_key_env"`
	Command        string   `json:"command"`
	Args           []string `json:"args"`
	MaxTokens      int      `json:"max_tokens"`
	TimeoutSeconds int      `json:"timeout_seconds"`
}

type GatesConfig struct {
	AllowedCommands []string          `json:"allowed_commands"`
	Presets         map[string]string `json:"presets"`
	// ByproductGlobs are cache/build outputs every gate may create; they are
	// removed after each run and never count as packet changes.
	ByproductGlobs []string `json:"byproduct_globs"`
}

// DefaultByproductGlobs covers common interpreter, test and coverage caches.
var DefaultByproductGlobs = []string{
	"__pycache__", "*.pyc", "*.pyo", ".pytest_cache", ".mypy_cache", ".ruff_cache",
	".coverage", ".coverage.*", "coverage.out", "coverage.xml", "htmlcov", "*.test", "*.prof",
}

// Default returns a safe generic baseline configuration with no private endpoints.
func Default() *Config {
	return &Config{
		Version:             1,
		ControlPlaneMode:    true,
		DefaultMaxTurns:     HardMaxTurns,
		MaxSliceBytes:       16384,
		MaxSymbolSliceBytes: 65536,
		MaxDiffLines:        300,
		Domains: DomainsConfig{
			OpenHosts: []string{"github.com"},
		},
		Gates: GatesConfig{
			AllowedCommands: []string{"go", "pytest", "python3", "npm", "make", "sh"},
			Presets:         map[string]string{},
			ByproductGlobs:  append([]string(nil), DefaultByproductGlobs...),
		},
		InnerLLM: InnerLLMConfig{
			Pools: map[string]LLMPoolConfig{},
		},
	}
}

// ResolvePath returns the configured path from explicit argument, ASSET_KERNEL_CONFIG,
// or ~/.config/persona-asset-kernel/config.yaml.
func ResolvePath(explicit string) string {
	if strings.TrimSpace(explicit) != "" {
		return expandHome(explicit)
	}
	if env := strings.TrimSpace(os.Getenv(EnvConfigPath)); env != "" {
		return expandHome(env)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return DefaultRelConfig
	}
	return filepath.Join(home, DefaultRelConfig)
}

// Load reads and validates a YAML or JSON configuration file.
// If explicit is empty and the default path does not exist, it returns Default().
func Load(explicit string) (*Config, string, error) {
	path := ResolvePath(explicit)
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) && strings.TrimSpace(explicit) == "" && strings.TrimSpace(os.Getenv(EnvConfigPath)) == "" {
			return Default(), path, nil
		}
		return nil, path, fmt.Errorf("read config %s: %w", path, err)
	}
	cfg, err := ParseBytes(data)
	if err != nil {
		return nil, path, fmt.Errorf("parse config %s: %w", path, err)
	}
	return cfg, path, nil
}

// ParseBytes parses YAML or JSON config bytes and applies safe defaults and validation.
func ParseBytes(data []byte) (*Config, error) {
	rawMap, err := ParseYAMLToMap(data)
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(rawMap)
	if err != nil {
		return nil, err
	}
	cfg := Default()
	if err := json.Unmarshal(encoded, cfg); err != nil {
		return nil, fmt.Errorf("decode config structure: %w", err)
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *Config) NormalizeAndValidate() error {
	if c.Version == 0 {
		c.Version = 1
	}
	if c.Version != 1 {
		return fmt.Errorf("unsupported config version %d (expected 1)", c.Version)
	}
	if c.DefaultMaxTurns <= 0 || c.DefaultMaxTurns > HardMaxTurns {
		c.DefaultMaxTurns = HardMaxTurns
	}
	if c.MaxSliceBytes <= 0 {
		c.MaxSliceBytes = 16384
	}
	if c.MaxSymbolSliceBytes < c.MaxSliceBytes {
		c.MaxSymbolSliceBytes = max(c.MaxSliceBytes, 65536)
	}
	for i, h := range c.Receipt.AllowedArtifactHosts {
		c.Receipt.AllowedArtifactHosts[i] = strings.ToLower(strings.TrimSpace(h))
	}
	if c.MaxDiffLines <= 0 {
		c.MaxDiffLines = 300
	}
	for i, h := range c.Domains.ControlledHosts {
		c.Domains.ControlledHosts[i] = strings.ToLower(strings.TrimSpace(h))
	}
	for i, h := range c.Domains.OpenHosts {
		c.Domains.OpenHosts[i] = strings.ToLower(strings.TrimSpace(h))
	}
	for i, p := range c.Domains.ControlledPaths {
		c.Domains.ControlledPaths[i] = filepath.Clean(expandHome(strings.TrimSpace(p)))
	}
	if c.Providers.Doc.Command != "" {
		c.Providers.Doc.Command = expandHome(c.Providers.Doc.Command)
	}
	if c.Providers.VCS.Command != "" {
		c.Providers.VCS.Command = expandHome(c.Providers.VCS.Command)
	}
	if c.Providers.Doc.TimeoutSeconds <= 0 {
		c.Providers.Doc.TimeoutSeconds = 60
	}
	if c.Providers.VCS.TimeoutSeconds <= 0 {
		c.Providers.VCS.TimeoutSeconds = 60
	}
	if c.InnerLLM.Pools == nil {
		c.InnerLLM.Pools = map[string]LLMPoolConfig{}
	}
	for name, pool := range c.InnerLLM.Pools {
		if pool.TimeoutSeconds <= 0 {
			pool.TimeoutSeconds = 120
		}
		if pool.MaxTokens <= 0 {
			pool.MaxTokens = 4096
		}
		if pool.Command != "" {
			pool.Command = expandHome(pool.Command)
		}
		c.InnerLLM.Pools[name] = pool
	}
	if c.InnerLLM.DefaultPool != "" {
		if _, ok := c.InnerLLM.Pools[c.InnerLLM.DefaultPool]; !ok {
			return fmt.Errorf("inner_llm.default_pool %q not found in inner_llm.pools", c.InnerLLM.DefaultPool)
		}
	}
	if c.InnerLLM.ReasoningPool != "" {
		if _, ok := c.InnerLLM.Pools[c.InnerLLM.ReasoningPool]; !ok {
			return fmt.Errorf("inner_llm.reasoning_pool %q not found in inner_llm.pools", c.InnerLLM.ReasoningPool)
		}
	}
	if len(c.Gates.AllowedCommands) == 0 {
		c.Gates.AllowedCommands = []string{"go", "pytest", "python3", "npm", "make", "sh"}
	}
	if c.Gates.Presets == nil {
		c.Gates.Presets = map[string]string{}
	}
	return nil
}

func expandHome(p string) string {
	if p == "~" {
		if h, err := os.UserHomeDir(); err == nil {
			return h
		}
	}
	if strings.HasPrefix(p, "~/") {
		if h, err := os.UserHomeDir(); err == nil {
			return filepath.Join(h, p[2:])
		}
	}
	return p
}
