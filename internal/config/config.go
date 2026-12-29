package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
)

const (
	EnvConfigPath    = "ASSET_KERNEL_CONFIG"
	DefaultRelConfig = ".config/persona-asset-kernel/config.yaml"

	DefaultSidecarMaxWorkerCalls      = 5
	HardSidecarMaxWorkerCalls         = 20
	DefaultSidecarMaxRedactionRetries = 2
	HardSidecarMaxRedactionRetries    = 3
	DefaultSidecarRewriteMaxTokens    = 8192

	// The outbound redaction breaker refuses l2_worker_run for a cooldown
	// after this many OUTBOUND_REDACTION_BLOCKED results inside the rolling
	// window across every L1 connection; -1 turns it off. The default stays 5
	// for parity with the v0.3.12 CIS hardening posture.
	DefaultSidecarRedactionBreakerThreshold       = 5
	HardSidecarRedactionBreakerThreshold          = 100
	DefaultSidecarRedactionBreakerCooldownSeconds = 300
	MinSidecarRedactionBreakerCooldownSeconds     = 30
	MaxSidecarRedactionBreakerCooldownSeconds     = 3600
	// Block counts are evaluated inside a rolling window instead of a
	// consecutive streak, so one delivered result can no longer erase earlier
	// attacks.
	DefaultSidecarRedactionBreakerWindowSeconds = 600
	MinSidecarRedactionBreakerWindowSeconds     = 30
	MaxSidecarRedactionBreakerWindowSeconds     = 3600

	// Global L2 worker concurrency cap across every connection/session. The
	// per-session 16 slots only bound one socket; this bounds total model
	// sessions, memory and upstream processes of the daemon.
	DefaultSidecarMaxConcurrentWorkers      = 32
	HardSidecarMaxConcurrentWorkers         = 512
	DefaultSidecarWorkerQueueTimeoutSeconds = 60
	MinSidecarWorkerQueueTimeoutSeconds     = 1
	MaxSidecarWorkerQueueTimeoutSeconds     = 600

	// Shared wall-clock budget for the whole model phase of one worker call:
	// agent session + trajectory synthesis + redaction rewrites + fallback.
	// Harvest and commit each start their own bounded window at phase entry
	// (derived from the original request), so an expired model budget can
	// never swallow recovered work or pre-spend the commit budget.
	DefaultSidecarModelPhaseBudgetSeconds = 2400
	MinSidecarModelPhaseBudgetSeconds     = 60
	MaxSidecarModelPhaseBudgetSeconds     = 7200
	DefaultSidecarCleanupTimeoutSeconds   = 300
	MinSidecarCleanupTimeoutSeconds       = 10
	MaxSidecarCleanupTimeoutSeconds       = 1800

	// DefaultCodeSessionTimeoutSeconds is the floor for one mode=code worker
	// session when sidecar.mode_timeout_seconds.code is unset. A full eval
	// round hit the 480 s pool limit on 52 code sessions running race tests and
	// multi-file refactors; explicit mode values may lower or raise it.
	DefaultCodeSessionTimeoutSeconds = 900
	MinModeTimeoutSeconds            = 60
	MaxModeTimeoutSeconds            = 3600

	MinModeMaxTurns = 4
	MaxModeMaxTurns = 100

	// Agent session limits in the default idle mode. A session that keeps
	// making progress runs until the CLI's own max_turns; it is stopped only
	// after DefaultAgentIdleTimeoutSeconds without model traffic or stream
	// output, or at the DefaultAgentMaxSessionSeconds safety limit. The fixed
	// 300 s pool wall clock truncated 17 of 50 deep research sessions in the
	// 48 h CSA replay.
	AgentTimeoutModeIdle             = "idle"
	AgentTimeoutModeWall             = "wall"
	DefaultAgentIdleTimeoutSeconds   = 300
	DefaultAgentMaxSessionSeconds    = 1800
	DefaultResearchMaxSessionSeconds = 600
	MinAgentIdleTimeoutSeconds       = 60
	MaxAgentIdleTimeoutSeconds       = 1800
	MinAgentMaxSessionSeconds        = 300
	MaxAgentMaxSessionSeconds        = 7200
)

var customRuleID = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,47}$`)

// DefaultDependencyByproductDirs lists dependency and build-cache directories
// stripped during worktree agent harvesting unless explicitly allowed.
var DefaultDependencyByproductDirs = []string{
	"node_modules", ".pnpm-store", ".npm", ".yarn", ".vite", ".next", ".cache",
	"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
}

// DefaultScratchProbeGlobs names throwaway probe files and directories a
// worker leaves behind while exploring. New ones are stripped during
// harvesting; files the base snapshot already holds are kept.
var DefaultScratchProbeGlobs = []string{"zz_scratch*", ".tmp_*"}

type Config struct {
	Version   int             `json:"version"`
	Domains   DomainsConfig   `json:"domains"`
	Providers ProvidersConfig `json:"providers"`
	InnerLLM  InnerLLMConfig  `json:"inner_llm"`
	Gates     GatesConfig     `json:"gates"`
	Audit     AuditConfig     `json:"audit,omitempty"`
	Sidecar   SidecarConfig   `json:"sidecar,omitempty"`
}

// AuditConfig configures private operational/security event logging.
type AuditConfig struct {
	// SecurityLog is the 0600 private JSONL path receiving sanitized
	// worker-run, redaction-verdict and security-decision events. It can
	// also be supplied via ASSET_KERNEL_SECURITY_LOG.
	SecurityLog string `json:"security_log,omitempty"`
}

// SidecarConfig configures the 2-tool lightweight Sidecar L1 surface
// (`list_assets` + `l2_worker_run`) and its L2 native worker guardrails.
type SidecarConfig struct {
	MaxWorkerCalls      int            `json:"max_worker_calls,omitempty"`
	ModeMaxWorkerCalls  map[string]int `json:"mode_max_worker_calls,omitempty"`
	MaxRedactionRetries int            `json:"max_redaction_retries,omitempty"`
	RewriteMaxTokens    int            `json:"rewrite_max_tokens,omitempty"`
	// RedactionBreakerThreshold counts OUTBOUND_REDACTION_BLOCKED results
	// inside RedactionBreakerWindowSeconds across all L1 connections before
	// l2_worker_run fails closed for RedactionBreakerCooldownSeconds. It
	// defaults to 5 (v0.3.12 parity); -1 explicitly disables the shared breaker.
	// Opt out only for deliberately isolated single-tenant deployments.
	RedactionBreakerThreshold       int `json:"redaction_breaker_threshold,omitempty"`
	RedactionBreakerCooldownSeconds int `json:"redaction_breaker_cooldown_seconds,omitempty"`
	RedactionBreakerWindowSeconds   int `json:"redaction_breaker_window_seconds,omitempty"`
	// MaxConcurrentWorkers bounds simultaneous L2 worker runs (including
	// their fallback and rewrite phases) daemon-wide. 0 uses the default.
	MaxConcurrentWorkers int `json:"max_concurrent_workers,omitempty"`
	// WorkerQueueTimeoutSeconds bounds waiting for a global worker slot;
	// expiry fails the call closed with SERVER_BUSY instead of piling up.
	WorkerQueueTimeoutSeconds int `json:"worker_queue_timeout_seconds,omitempty"`
	// ModelPhaseBudgetSeconds is the shared deadline for agent + synthesis +
	// rewrites + fallback of one l2_worker_run call.
	ModelPhaseBudgetSeconds int `json:"model_phase_budget_seconds,omitempty"`
	// CleanupTimeoutSeconds is the per-phase bounded window for harvest and
	// doc/code commit. Each harvest and the single write/commit phase creates
	// its own context at entry from the original request context, so a long
	// model phase never pre-spends this budget; the write deadline is shared by
	// internal revision retries and readback and is never reset.
	CleanupTimeoutSeconds int               `json:"cleanup_timeout_seconds,omitempty"`
	DefaultPool           string            `json:"default_pool,omitempty"`
	DocPool               string            `json:"doc_pool,omitempty"`
	ModePools             map[string]string `json:"mode_pools,omitempty"`
	AllowedPools          []string          `json:"allowed_pools,omitempty"`
	// ModeAllowedPools narrows explicit pool overrides per mode. When a mode has
	// a non-empty list, it is the only authority for that mode: allowed_pools,
	// default_pool and doc_pool no longer allow other pools.
	ModeAllowedPools map[string][]string `json:"mode_allowed_pools,omitempty"`
	// ModeFallbackPools names the pool a mode retries on once when a run fails
	// closed with OUTBOUND_REDACTION_BLOCKED.
	ModeFallbackPools       map[string]string   `json:"mode_fallback_pools,omitempty"`
	RepoAllowedPaths        map[string][]string `json:"repo_allowed_paths,omitempty"`
	DependencyByproductDirs []string            `json:"dependency_byproduct_dirs,omitempty"`
	// CodePublish controls whether mode=code publishes harvested in-scope edits
	// back to the target writable worktree (default true). Set false to run in
	// zero-mutation isolated-copy mode where the target worktree is never modified.
	CodePublish *bool `json:"code_publish,omitempty"`
	// StrictLegacySlash enables dual-check compatibility with legacy non-CJK-aware
	// slash rules so outputs also pass unmodified legacy wire auditors.
	StrictLegacySlash bool `json:"strict_legacy_slash,omitempty"`
	// StrictIndexCoverage makes a truncated file, exhausted index budget or
	// unreadable indexed file a hard worker failure instead of receipt-only
	// coverage metadata. Default false preserves the compatible behavior.
	StrictIndexCoverage bool `json:"strict_index_coverage,omitempty"`
	// MinDocCards sets the minimum self-contained visual cards required by doc mode.
	MinDocCards int `json:"min_doc_cards,omitempty"`
	// DocCraftEnforce turns doc-craft aesthetic lint (first-screen conclusion,
	// heading depth, table 12x6, fluff phrases, whiteboard/external-link
	// avoidance and the card minimum) into a hard commit gate. Default false:
	// these checks are non-blocking advisory warnings so local edits are not
	// rejected for pre-existing style issues in untouched sections. Integrity
	// gates (protected hashes, revision CAS, conflict retry, post-commit
	// readback, size/path bounds) always block.
	DocCraftEnforce bool `json:"doc_craft_enforce,omitempty"`
	// DocReadConcurrency bounds concurrent per-section provider reads during
	// export and skeleton slot collection (1..8). Default 4.
	DocReadConcurrency int `json:"doc_read_concurrency,omitempty"`
	// DocReferenceFiles maps a doc_ref to read-only reference files mounted under
	// /work/fixtures/ inside the isolated doc worker sandbox.
	DocReferenceFiles map[string][]string `json:"doc_reference_files,omitempty"`
	// ModeTimeoutSeconds sets the wall-clock limit of one worker session per
	// mode, replacing the pool's agent_timeout_seconds for that mode. When code
	// is unset it runs for max(pool limit, DefaultCodeSessionTimeoutSeconds).
	ModeTimeoutSeconds map[string]int `json:"mode_timeout_seconds,omitempty"`
	// ModeMaxSessionSeconds sets the idle-mode safety cap of one worker session
	// per mode (keys: research | doc | code, 300..7200), overriding the pool's
	// agent_max_session_seconds for that mode. When research is unset it
	// defaults to min(DefaultResearchMaxSessionSeconds, pool safety cap).
	ModeMaxSessionSeconds map[string]int `json:"mode_max_session_seconds,omitempty"`
	// ModeMaxTurns optionally overrides the default L2 turn cap per mode
	// (keys: research | doc | code, 4..100). Pool agent_max_turns still acts as
	// an upper bound when lower.
	ModeMaxTurns map[string]int `json:"mode_max_turns,omitempty"`
	// CustomRedactionPatterns maps a rule ID to a Go regular expression the
	// OutboundRedactionGate refuses in every L2->L1 field, for business IDs,
	// internal service or tool names and codenames the built-in rules cannot
	// know. Write patterns in single quotes so backslashes stay literal.
	CustomRedactionPatterns map[string]string `json:"custom_redaction_patterns,omitempty"`
	// TempRoot is the dedicated private 0700 directory for temporary L2 code
	// copies, document workspaces, and agent scratch directories (isolated from
	// same-UID L1 sessions). Defaults to <socketDir>/l2-tmp when serving Unix
	// sockets, $ASSET_KERNEL_L2_TEMP_ROOT when set, or ~/.cache/persona-asset-kernel/l2-tmp.
	TempRoot string `json:"temp_root,omitempty"`
}

// ShouldPublishCode reports whether mode=code should publish harvested edits
// back to the target writable worktree (defaults to true when unset).
func (s SidecarConfig) ShouldPublishCode() bool {
	if s.CodePublish == nil {
		return true
	}
	return *s.CodePublish
}

type DomainsConfig struct {
	ControlledDocs  []string `json:"controlled_docs"`
	AllowedFolders  []string `json:"allowed_folders"`
	ControlledHosts []string `json:"controlled_hosts"`
	ControlledPaths []string `json:"controlled_paths"`
	OpenHosts       []string `json:"open_hosts"`
	// RepoRefs and DocRefs register the logical handles L1 uses instead of
	// absolute paths and raw document tokens.
	RepoRefs     map[string]string `json:"repo_refs,omitempty"`
	DocRefs      map[string]string `json:"doc_refs,omitempty"`
	ReadOnlyRefs []string          `json:"read_only_refs,omitempty"`
	// AssetHints carries optional, operator-authored selection guidance per
	// registered ref: a one-line description (<=160 runes) and short keywords.
	// It is emitted through list_assets only after the outbound redaction gate
	// and never scraped from README or any other content.
	AssetHints map[string]AssetHint `json:"asset_hints,omitempty"`
	// DocumentHosts are cloud-document host suffixes whose bare mention never
	// crosses to L1; URLs of any scheme are refused regardless.
	DocumentHosts []string `json:"document_hosts,omitempty"`
	// DocProtectedSections maps an explicit controlled_docs ID to an explicit
	// list of section IDs that the kernel always treats as protected (unioned
	// with provider-reported outline protected flags, with subtree inheritance).
	// Title prefixes and allowlists are intentionally unsupported; any configured
	// section ID absent from a document's outline fails closed at runtime.
	DocProtectedSections map[string][]string `json:"doc_protected_sections,omitempty"`
}

// AssetHint is the safe, operator-provided selection card for one asset_ref.
type AssetHint struct {
	Description string   `json:"description,omitempty"`
	Keywords    []string `json:"keywords,omitempty"`
}

const (
	MaxAssetHintDescriptionRunes = 160
	MaxAssetHintKeywordRunes     = 40
	MaxAssetHintKeywords         = 12
)

type ProvidersConfig struct {
	Doc CommandProviderConfig `json:"doc"`
}

type CommandProviderConfig struct {
	Type           string   `json:"type"`
	Command        string   `json:"command"`
	Args           []string `json:"args"`
	TimeoutSeconds int      `json:"timeout_seconds"`
}

type InnerLLMConfig struct {
	RequireAudit           bool                     `json:"require_audit"`
	DefaultPool            string                   `json:"default_pool"`
	ReasoningPool          string                   `json:"reasoning_pool"`
	RequirePrivateEndpoint bool                     `json:"require_private_endpoint,omitempty"`
	AllowedEndpointHosts   []string                 `json:"allowed_endpoint_hosts,omitempty"`
	Pools                  map[string]LLMPoolConfig `json:"pools"`
}

// minAgentToolResultMaxChars is the smallest positive tool_result budget. It
// mirrors llm.MinToolResultMaxChars (kept local to avoid an import cycle: llm
// imports config). The truncation marker is roughly 280 runes, so 1024 leaves
// a usable head/tail window and guarantees the cap is real.
const minAgentToolResultMaxChars = 1024

type LLMPoolConfig struct {
	ControlledPaths []string `json:"-"`
	// Mode is "http" (default) or "worktree_agent". A worktree_agent pool
	// serves single calls over HTTP and runs code-change packets as a
	// multi-turn Claude Code session inside an isolated worktree copy.
	Mode           string   `json:"mode,omitempty"`
	CLIBinary      string   `json:"cli_binary,omitempty"`
	Kind           string   `json:"kind"` // openai_compatible | anthropic_messages | command
	Endpoint       string   `json:"endpoint"`
	Model          string   `json:"model"`
	APIKeyEnv      string   `json:"api_key_env"`
	Command        string   `json:"command"`
	Args           []string `json:"args"`
	MaxTokens      int      `json:"max_tokens"`
	TimeoutSeconds int      `json:"timeout_seconds"`
	// AllowedModels is the agent model whitelist; empty means only Model.
	AllowedModels []string `json:"allowed_models,omitempty"`
	// AgentMaxTurns bounds one agent session. AgentTimeoutSeconds is the
	// fixed wall clock of one session, enforced only when AgentTimeoutMode is
	// "wall"; the default "idle" mode ends a session only after
	// AgentIdleTimeoutSeconds without activity or at AgentMaxSessionSeconds.
	AgentMaxTurns           int    `json:"agent_max_turns,omitempty"`
	AgentTimeoutSeconds     int    `json:"agent_timeout_seconds,omitempty"`
	AgentTimeoutMode        string `json:"agent_timeout_mode,omitempty"`
	AgentIdleTimeoutSeconds int    `json:"agent_idle_timeout_seconds,omitempty"`
	AgentMaxSessionSeconds  int    `json:"agent_max_session_seconds,omitempty"`
	// AgentSettings is an optional compliance settings file mounted read-only
	// into the agent sandbox; host settings are never inherited.
	AgentSettings string `json:"agent_settings,omitempty"`
	// Thinking is sent as the request "thinking" object, for example
	// {type: disabled} or {type: enabled, budget_tokens: 2048}, so reasoning
	// models cannot spend the whole output budget before writing an answer.
	// Unset keeps the provider default and the request unchanged.
	Thinking map[string]any `json:"thinking,omitempty"`
	// ReasoningEffort is sent as "reasoning_effort" by openai_compatible pools.
	ReasoningEffort string `json:"reasoning_effort,omitempty"`
	// AgentToolResultMaxChars enables deterministic line-aligned head/tail
	// budgeting of oversized tool_result text on Anthropic /v1/messages bodies
	// forwarded by the per-session relay. 0 (default) disables the pass and
	// preserves the exact request bytes. A positive value must be >=
	// llm.MinToolResultMaxChars (1024) so the truncation marker itself fits.
	AgentToolResultMaxChars int `json:"agent_tool_result_max_chars,omitempty"`
	// BlockHostedTools, when true, configures the per-session relay to deny
	// requests carrying hosted web_search/web_fetch tools, mcp_toolset, or
	// remote mcp_servers declarations. Defaults to false to preserve full L2
	// domain capability (v0.3.14 contract).
	BlockHostedTools bool `json:"block_hosted_tools,omitempty"`
}

// ThinkingBudget returns the configured thinking budget_tokens, or 0.
func (pool LLMPoolConfig) ThinkingBudget() int {
	switch v := pool.Thinking["budget_tokens"].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case int64:
		return int(v)
	}
	return 0
}

// ThinkingDisabled reports whether the pool turns thinking off.
func (pool LLMPoolConfig) ThinkingDisabled() bool {
	t, _ := pool.Thinking["type"].(string)
	return t == "disabled"
}

func (pool LLMPoolConfig) validateThinking(name string) error {
	if pool.Thinking != nil {
		for key := range pool.Thinking {
			if key != "type" && key != "budget_tokens" {
				return fmt.Errorf("pool %q: thinking supports only type and budget_tokens, got %q", name, key)
			}
		}
		kind, _ := pool.Thinking["type"].(string)
		switch kind {
		case "enabled", "disabled", "auto":
		default:
			return fmt.Errorf("pool %q: thinking.type must be enabled, disabled or auto", name)
		}
		if raw, ok := pool.Thinking["budget_tokens"]; ok {
			budget := pool.ThinkingBudget()
			if f, isFloat := raw.(float64); isFloat && f != float64(int(f)) || budget <= 0 {
				return fmt.Errorf("pool %q: thinking.budget_tokens must be a positive integer", name)
			}
			if kind != "enabled" {
				return fmt.Errorf("pool %q: thinking.budget_tokens requires thinking.type enabled", name)
			}
			if budget >= pool.MaxTokens {
				return fmt.Errorf("pool %q: thinking.budget_tokens must be below max_tokens", name)
			}
		}
	}
	switch pool.ReasoningEffort {
	case "", "none", "minimal", "low", "medium", "high":
	default:
		return fmt.Errorf("pool %q: reasoning_effort must be none, minimal, low, medium or high", name)
	}
	return nil
}

// WallClockAgentTimeout reports whether the pool keeps the fixed per-session
// wall clock (agent_timeout_mode: wall) instead of the idle watchdog.
func (pool LLMPoolConfig) WallClockAgentTimeout() bool {
	return pool.AgentTimeoutMode == AgentTimeoutModeWall
}

// AgentIdleTimeout returns the no-activity limit of one agent session.
func (pool LLMPoolConfig) AgentIdleTimeout() int {
	if pool.AgentIdleTimeoutSeconds > 0 {
		return pool.AgentIdleTimeoutSeconds
	}
	return DefaultAgentIdleTimeoutSeconds
}

// AgentSessionCap returns the safety limit of one agent session in idle mode.
func (pool LLMPoolConfig) AgentSessionCap() int {
	if pool.AgentMaxSessionSeconds > 0 {
		return pool.AgentMaxSessionSeconds
	}
	return DefaultAgentMaxSessionSeconds
}

func (pool LLMPoolConfig) validateAgentTimeouts(name string) error {
	switch pool.AgentTimeoutMode {
	case "", AgentTimeoutModeIdle, AgentTimeoutModeWall:
	default:
		return fmt.Errorf("pool %q: agent_timeout_mode must be idle or wall", name)
	}
	if s := pool.AgentIdleTimeoutSeconds; s != 0 && (s < MinAgentIdleTimeoutSeconds || s > MaxAgentIdleTimeoutSeconds) {
		return fmt.Errorf("pool %q: agent_idle_timeout_seconds must be between %d and %d", name, MinAgentIdleTimeoutSeconds, MaxAgentIdleTimeoutSeconds)
	}
	if s := pool.AgentMaxSessionSeconds; s != 0 && (s < MinAgentMaxSessionSeconds || s > MaxAgentMaxSessionSeconds) {
		return fmt.Errorf("pool %q: agent_max_session_seconds must be between %d and %d", name, MinAgentMaxSessionSeconds, MaxAgentMaxSessionSeconds)
	}
	if pool.AgentIdleTimeout() >= pool.AgentSessionCap() {
		return fmt.Errorf("pool %q: agent_idle_timeout_seconds must be below agent_max_session_seconds", name)
	}
	return nil
}

// AgentModels returns the model whitelist of a worktree_agent pool.
func (pool LLMPoolConfig) AgentModels() []string {
	if len(pool.AllowedModels) > 0 {
		return pool.AllowedModels
	}
	if pool.Model == "" {
		return nil
	}
	return []string{pool.Model}
}

type GatesConfig struct {
	AllowedCommands []string          `json:"allowed_commands"`
	Presets         map[string]string `json:"presets"`
	// PresetDirs runs a preset in a repository subdirectory, e.g. a nested
	// Go module. Directories are server configuration, never caller input.
	PresetDirs   map[string]string `json:"preset_dirs,omitempty"`
	ToolPaths    map[string]string `json:"tool_paths,omitempty"`
	ModCacheDir  []string          `json:"modcache_dir,omitempty"`
	GoToolchains map[string]string `json:"go_toolchains,omitempty"`
	// CargoHome is the host CARGO_HOME. Only its registry and git source
	// caches are mounted read-only into L2 sandboxes; credentials and config
	// never are. RustToolchain names a toolchain directory (holding bin/cargo
	// and bin/rustc) directly; RustupHome resolves its default toolchain when
	// RustToolchain is unset.
	CargoHome      string `json:"cargo_home,omitempty"`
	RustToolchain  string `json:"rust_toolchain,omitempty"`
	RustupHome     string `json:"rustup_home,omitempty"`
	PythonHome     string `json:"python_home,omitempty"`
	PytestPackages string `json:"pytest_packages,omitempty"`
	// PythonVenv names a host offline Python virtualenv directory holding
	// bin/python3 (and optional pyvenv.cfg). Writable L2 sandboxes mount it
	// read-only (plus any non-/usr base interpreter prefix) with offline pip
	// and user-site isolation environment variables set.
	PythonVenv string `json:"python_venv,omitempty"`
	// BrowserBinary is an optional host headless browser executable whose parent
	// directory is mounted read-only at /browser (with CHROME set) inside L2 sandboxes.
	BrowserBinary string `json:"browser_binary,omitempty"`
	// ExtraROMounts maps sandbox mount target -> host source path for optional
	// read-only runtime mounts (strictly validated against workspaces and sensitive paths).
	ExtraROMounts map[string]string `json:"extra_ro_mounts,omitempty"`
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
		Version: 1,
		Gates: GatesConfig{
			ByproductGlobs: append([]string(nil), DefaultByproductGlobs...),
		},
		InnerLLM: InnerLLMConfig{
			Pools: map[string]LLMPoolConfig{},
		},
		Sidecar: SidecarConfig{
			MaxWorkerCalls:                  DefaultSidecarMaxWorkerCalls,
			MaxRedactionRetries:             DefaultSidecarMaxRedactionRetries,
			RewriteMaxTokens:                DefaultSidecarRewriteMaxTokens,
			RedactionBreakerThreshold:       DefaultSidecarRedactionBreakerThreshold,
			RedactionBreakerCooldownSeconds: DefaultSidecarRedactionBreakerCooldownSeconds,
			RedactionBreakerWindowSeconds:   DefaultSidecarRedactionBreakerWindowSeconds,
			MaxConcurrentWorkers:            DefaultSidecarMaxConcurrentWorkers,
			WorkerQueueTimeoutSeconds:       DefaultSidecarWorkerQueueTimeoutSeconds,
			ModelPhaseBudgetSeconds:         DefaultSidecarModelPhaseBudgetSeconds,
			CleanupTimeoutSeconds:           DefaultSidecarCleanupTimeoutSeconds,
			DependencyByproductDirs:         append([]string(nil), DefaultDependencyByproductDirs...),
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

// LoadDetailed reads and validates a YAML or JSON configuration file and
// returns deprecation warnings. If explicit is empty and the default path does
// not exist, it returns Default(). The returned config may be non-nil together
// with a validation error so diagnostic commands can inspect the decoded
// (partially normalized) document.
func LoadDetailed(explicit string) (*Config, string, []string, error) {
	path := ResolvePath(explicit)
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) && strings.TrimSpace(explicit) == "" && strings.TrimSpace(os.Getenv(EnvConfigPath)) == "" {
			return Default(), path, nil, nil
		}
		return nil, path, nil, fmt.Errorf("read config %s: %w", path, err)
	}
	cfg, warnings, err := ParseBytesDetailed(data)
	if err != nil {
		return cfg, path, warnings, fmt.Errorf("parse config %s: %w", path, err)
	}
	return cfg, path, warnings, nil
}

// ParseBytes parses YAML or JSON config bytes and applies safe defaults and validation.
func ParseBytes(data []byte) (*Config, error) {
	cfg, _, err := ParseBytesDetailed(data)
	return cfg, err
}

// DeprecatedConfigField documents a removed execution field that is still
// accepted for one compatibility release but ignored.
type DeprecatedConfigField struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// DeprecatedFields is the compatibility table for dead configuration layers.
// Entries stay accepted by the strict decoder so existing deployments keep
// starting; operators receive a warning and the fields have no effect.
var DeprecatedFields = []DeprecatedConfigField{
	{"inner_llm.reasoning_pool", "unused; pool routing is governed by sidecar.default_pool/mode_pools/allowed_pools"},
	{"domains.open_hosts", "unused; outbound network policy is enforced by the sandbox and host controls"},
	{"gates.allowed_commands", "unused; L2 agents run under the sandbox with their own Bash permissions and are not constrained by this list"},
	{"gates.presets", "unused; the old Recipe/preset execution layer was removed"},
	{"gates.preset_dirs", "unused together with gates.presets"},
	{"gates.python_home", "unused; use gates.python_venv to mount a read-only offline Python virtualenv into writable sandboxes"},
	{"gates.pytest_packages", "unused; test commands are produced by the worker and deterministic receipts"},
}

// DeprecationWarnings inspects a raw parsed document for deprecated fields
// (including explicitly null values) and returns one warning per present key.
func DeprecationWarnings(rawMap map[string]any) []string {
	var warnings []string
	for _, field := range DeprecatedFields {
		section, key, ok := strings.Cut(field.Path, ".")
		if !ok {
			continue
		}
		sectionMap, ok := rawMap[section].(map[string]any)
		if !ok {
			continue
		}
		if _, present := sectionMap[key]; present {
			warnings = append(warnings, fmt.Sprintf(
				"config field %q is deprecated and ignored (%s); remove it from the config",
				field.Path, field.Reason))
		}
	}
	return warnings
}

// ParseBytesDetailed parses YAML or JSON config bytes, applies safe defaults
// and validation, and returns deprecation warnings. On validation failure the
// partially normalized config is returned alongside the error.
func ParseBytesDetailed(data []byte) (*Config, []string, error) {
	rawMap, err := ParseYAMLToMap(data)
	if err != nil {
		return nil, nil, err
	}
	warnings := DeprecationWarnings(rawMap)
	if err := checkConfigKeys(rawMap, reflect.TypeOf(Config{}), "config"); err != nil {
		return nil, warnings, err
	}
	encoded, err := json.Marshal(rawMap)
	if err != nil {
		return nil, warnings, err
	}
	cfg := Default()
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(cfg); err != nil {
		return nil, warnings, fmt.Errorf("decode config structure: %w", err)
	}
	if cfg.Version == 0 {
		return cfg, warnings, fmt.Errorf("unsupported config version 0 (expected 1)")
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		return cfg, warnings, err
	}
	return cfg, warnings, nil
}

func checkConfigKeys(value any, target reflect.Type, path string) error {
	switch node := value.(type) {
	case nil:
		return fmt.Errorf("%s: null is not allowed", path)
	case map[string]any:
		for key, child := range node {
			if strings.TrimSpace(key) == "" {
				return fmt.Errorf("%s: empty key", path)
			}
			var fieldType reflect.Type
			switch target.Kind() {
			case reflect.Map:
				fieldType = target.Elem()
			case reflect.Struct:
				for index := 0; index < target.NumField(); index++ {
					field := target.Field(index)
					name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
					if name == key {
						fieldType = field.Type
						break
					}
				}
			}
			if fieldType == nil {
				return fmt.Errorf("%s: unknown field %q", path, key)
			}
			if err := checkConfigKeys(child, fieldType, path+"."+key); err != nil {
				return err
			}
		}
	case []any:
		for index, child := range node {
			if child == nil {
				return fmt.Errorf("%s[%d]: null is not allowed", path, index)
			}
		}
	}
	return nil
}

func (c *Config) NormalizeAndValidate() error {
	if c.Version == 0 {
		c.Version = 1
	}
	if c.Version != 1 {
		return fmt.Errorf("unsupported config version %d (expected 1)", c.Version)
	}
	for i, h := range c.Domains.ControlledHosts {
		c.Domains.ControlledHosts[i] = strings.ToLower(strings.TrimSpace(h))
	}
	// domains.open_hosts is a deprecated no-op field: accepted for
	// compatibility but never normalized or enforced.
	for i, p := range c.Domains.ControlledPaths {
		root := filepath.Clean(expandHome(strings.TrimSpace(p)))
		if !filepath.IsAbs(root) || root == string(filepath.Separator) {
			return fmt.Errorf("domains.controlled_paths[%d] must name an absolute non-root directory", i)
		}
		c.Domains.ControlledPaths[i] = root
	}
	for _, values := range [][]string{c.Domains.ControlledDocs, c.Domains.AllowedFolders} {
		for _, value := range values {
			if value == "" || value != strings.TrimSpace(value) || strings.ContainsAny(value, "\x00\r\n*") {
				return fmt.Errorf("document and folder IDs must be explicit")
			}
		}
	}
	if err := c.Domains.validateRefs(); err != nil {
		return err
	}
	if c.Gates.BrowserBinary != "" {
		c.Gates.BrowserBinary = filepath.Clean(expandHome(strings.TrimSpace(c.Gates.BrowserBinary)))
	}
	for _, dir := range []*string{&c.Gates.CargoHome, &c.Gates.RustToolchain, &c.Gates.RustupHome, &c.Gates.PythonVenv} {
		if strings.TrimSpace(*dir) != "" {
			*dir = filepath.Clean(expandHome(strings.TrimSpace(*dir)))
		}
	}
	if len(c.Gates.ExtraROMounts) > 0 {
		cleaned := make(map[string]string, len(c.Gates.ExtraROMounts))
		for target, src := range c.Gates.ExtraROMounts {
			cleaned[filepath.Clean(strings.TrimSpace(target))] = filepath.Clean(expandHome(strings.TrimSpace(src)))
		}
		c.Gates.ExtraROMounts = cleaned
	}
	// gates.allowed_commands/presets/preset_dirs/python_home/pytest_packages
	// are deprecated no-op fields: decoded for compatibility and warned about
	// by ParseBytesDetailed, but never validated or executed. Runtime trust
	// checks below cover the fields that still mount or execute host tools.
	if err := c.Gates.ValidateRuntimes(c.Domains.ControlledPaths); err != nil {
		return err
	}
	for name := range c.Gates.ToolPaths {
		if _, err := c.Gates.ConfiguredTool(name, c.Domains.ControlledPaths); err != nil {
			return err
		}
	}
	if c.Providers.Doc.Command != "" {
		c.Providers.Doc.Command = expandHome(c.Providers.Doc.Command)
	}
	if strings.TrimSpace(c.Audit.SecurityLog) != "" {
		c.Audit.SecurityLog = filepath.Clean(expandHome(strings.TrimSpace(c.Audit.SecurityLog)))
	}
	if c.Providers.Doc.TimeoutSeconds <= 0 {
		c.Providers.Doc.TimeoutSeconds = 60
	}
	if c.InnerLLM.Pools == nil {
		c.InnerLLM.Pools = map[string]LLMPoolConfig{}
	}
	for i, h := range c.InnerLLM.AllowedEndpointHosts {
		allowed, err := parseAllowedHost(h)
		if err != nil {
			return fmt.Errorf("inner_llm.allowed_endpoint_hosts[%d]: %w", i, err)
		}
		c.InnerLLM.AllowedEndpointHosts[i] = allowed.String()
	}
	for name, pool := range c.InnerLLM.Pools {
		if pool.TimeoutSeconds <= 0 {
			pool.TimeoutSeconds = 600
		}
		if strings.TrimSpace(pool.Endpoint) != "" {
			if err := ValidateEndpoint(pool.Endpoint, c.InnerLLM.RequirePrivateEndpoint, c.InnerLLM.AllowedEndpointHosts); err != nil {
				return fmt.Errorf("pool %q: %w", name, err)
			}
		}
		switch pool.Mode {
		case "", "http":
		case "worktree_agent":
			if strings.TrimSpace(pool.Model) == "" || pool.Kind != "anthropic_messages" || pool.Endpoint == "" {
				return fmt.Errorf("pool %q: worktree_agent requires model, endpoint and kind anthropic_messages", name)
			}
			pool.CLIBinary = expandHome(pool.CLIBinary)
			pool.ControlledPaths = c.Domains.ControlledPaths
			if !filepath.IsAbs(pool.CLIBinary) {
				return fmt.Errorf("pool %q requires an absolute cli_binary", name)
			}
			for _, model := range pool.AgentModels() {
				if strings.TrimSpace(model) == "" || strings.ContainsAny(model, " \t\r\n\"") {
					return fmt.Errorf("pool %q: invalid allowed_models entry", name)
				}
			}
			if pool.AllowedModels != nil && !slices.Contains(pool.AllowedModels, pool.Model) {
				return fmt.Errorf("pool %q: model must be in allowed_models", name)
			}
			if pool.AgentMaxTurns <= 0 {
				pool.AgentMaxTurns = 60
			}
			if pool.AgentTimeoutSeconds <= 0 {
				// Sessions that completed in round 03 reached a p90 of 425 s
				// and a maximum of 479.4 s against a 480 s limit, so the old
				// default truncated ordinary work.
				pool.AgentTimeoutSeconds = 900
			}
			if err := pool.validateAgentTimeouts(name); err != nil {
				return err
			}
			if pool.AgentSettings != "" {
				pool.AgentSettings = expandHome(pool.AgentSettings)
				if !filepath.IsAbs(pool.AgentSettings) {
					return fmt.Errorf("pool %q: agent_settings must be absolute", name)
				}
			}
		case "claude_cli":
			return fmt.Errorf("pool %q: mode claude_cli was removed; use http or worktree_agent", name)
		default:
			return fmt.Errorf("unsupported pool mode %q", pool.Mode)
		}
		if pool.MaxTokens <= 0 {
			pool.MaxTokens = 4096
		}
		if err := pool.validateThinking(name); err != nil {
			return err
		}
		if pool.AgentToolResultMaxChars != 0 && pool.AgentToolResultMaxChars < minAgentToolResultMaxChars {
			return fmt.Errorf("pool %q: agent_tool_result_max_chars must be 0 (disabled) or >= %d", name, minAgentToolResultMaxChars)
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
	// inner_llm.reasoning_pool is deprecated and ignored; pool routing lives
	// in sidecar.default_pool/mode_pools/mode_fallback_pools.
	if c.Gates.Presets == nil {
		c.Gates.Presets = map[string]string{}
	}
	if err := c.normalizeAndValidateSidecar(); err != nil {
		return err
	}
	return nil
}

// sidecarModes is the closed set of execution modes accepted in mode-keyed
// sidecar maps.
var sidecarModes = map[string]struct{}{"research": {}, "doc": {}, "code": {}}

// validateSidecarMode rejects a mode key outside the closed set with the
// map-specific historical error text.
func validateSidecarMode(mapKey, mode string) error {
	if _, ok := sidecarModes[mode]; !ok {
		return fmt.Errorf("sidecar.%s has unsupported mode %q", mapKey, mode)
	}
	return nil
}

// normalizeBoundedSidecarInt applies the zero-means-default rule and then
// enforces an inclusive [min,max] range, preserving the historical error text.
func normalizeBoundedSidecarInt(field string, value *int, def, min, max int) error {
	if *value == 0 {
		*value = def
	}
	if *value < min || *value > max {
		return fmt.Errorf("sidecar.%s must be between %d and %d", field, min, max)
	}
	return nil
}

// normalizeHardCappedSidecarInt validates a count whose raw accepted range is
// [0, hard] (negative rejected) and substitutes def when the value is zero.
// lowerLabel keeps the nominal lower bound shown in the original message
// ("1" for worker/concurrency counts, "0" for retries).
func normalizeHardCappedSidecarInt(field string, value *int, def, hard, lowerLabel int) error {
	if *value < 0 || *value > hard {
		return fmt.Errorf("sidecar.%s must be between %d and %d", field, lowerLabel, hard)
	}
	if *value == 0 {
		*value = def
	}
	return nil
}

func (c *Config) normalizeAndValidateSidecar() error {
	sc := &c.Sidecar
	if err := normalizeHardCappedSidecarInt("max_worker_calls", &sc.MaxWorkerCalls, DefaultSidecarMaxWorkerCalls, HardSidecarMaxWorkerCalls, 1); err != nil {
		return err
	}
	for mode, value := range sc.ModeMaxWorkerCalls {
		if mode != "code" && mode != "doc" && mode != "research" {
			return fmt.Errorf("sidecar.mode_max_worker_calls has unsupported mode %q", mode)
		}
		if value < 1 || value > HardSidecarMaxWorkerCalls {
			return fmt.Errorf("sidecar.mode_max_worker_calls[%s] must be between 1 and %d", mode, HardSidecarMaxWorkerCalls)
		}
	}
	if err := normalizeHardCappedSidecarInt("max_redaction_retries", &sc.MaxRedactionRetries, DefaultSidecarMaxRedactionRetries, HardSidecarMaxRedactionRetries, 0); err != nil {
		return err
	}
	if sc.RewriteMaxTokens < 0 {
		return fmt.Errorf("sidecar.rewrite_max_tokens must be positive")
	}
	if sc.RewriteMaxTokens == 0 {
		sc.RewriteMaxTokens = DefaultSidecarRewriteMaxTokens
	}
	if sc.RedactionBreakerThreshold < -1 || sc.RedactionBreakerThreshold > HardSidecarRedactionBreakerThreshold {
		return fmt.Errorf("sidecar.redaction_breaker_threshold must be -1 (off) or between 1 and %d", HardSidecarRedactionBreakerThreshold)
	}
	if sc.RedactionBreakerThreshold == 0 {
		sc.RedactionBreakerThreshold = DefaultSidecarRedactionBreakerThreshold
	}
	if err := normalizeBoundedSidecarInt("redaction_breaker_cooldown_seconds", &sc.RedactionBreakerCooldownSeconds, DefaultSidecarRedactionBreakerCooldownSeconds, MinSidecarRedactionBreakerCooldownSeconds, MaxSidecarRedactionBreakerCooldownSeconds); err != nil {
		return err
	}
	if err := normalizeBoundedSidecarInt("redaction_breaker_window_seconds", &sc.RedactionBreakerWindowSeconds, DefaultSidecarRedactionBreakerWindowSeconds, MinSidecarRedactionBreakerWindowSeconds, MaxSidecarRedactionBreakerWindowSeconds); err != nil {
		return err
	}
	if err := normalizeHardCappedSidecarInt("max_concurrent_workers", &sc.MaxConcurrentWorkers, DefaultSidecarMaxConcurrentWorkers, HardSidecarMaxConcurrentWorkers, 1); err != nil {
		return err
	}
	if err := normalizeBoundedSidecarInt("worker_queue_timeout_seconds", &sc.WorkerQueueTimeoutSeconds, DefaultSidecarWorkerQueueTimeoutSeconds, MinSidecarWorkerQueueTimeoutSeconds, MaxSidecarWorkerQueueTimeoutSeconds); err != nil {
		return err
	}
	if err := normalizeBoundedSidecarInt("model_phase_budget_seconds", &sc.ModelPhaseBudgetSeconds, DefaultSidecarModelPhaseBudgetSeconds, MinSidecarModelPhaseBudgetSeconds, MaxSidecarModelPhaseBudgetSeconds); err != nil {
		return err
	}
	if err := normalizeBoundedSidecarInt("cleanup_timeout_seconds", &sc.CleanupTimeoutSeconds, DefaultSidecarCleanupTimeoutSeconds, MinSidecarCleanupTimeoutSeconds, MaxSidecarCleanupTimeoutSeconds); err != nil {
		return err
	}
	if len(sc.DependencyByproductDirs) == 0 {
		sc.DependencyByproductDirs = append([]string(nil), DefaultDependencyByproductDirs...)
	} else {
		cleaned := make([]string, 0, len(sc.DependencyByproductDirs))
		for _, d := range sc.DependencyByproductDirs {
			d = strings.TrimSpace(d)
			if d == "" || strings.ContainsAny(d, "/\\\x00\r\n") || d == "." || d == ".." {
				return fmt.Errorf("sidecar.dependency_byproduct_dirs contains invalid dir name %q", d)
			}
			cleaned = append(cleaned, d)
		}
		sc.DependencyByproductDirs = cleaned
	}
	if sc.DefaultPool != "" {
		if _, ok := c.InnerLLM.Pools[sc.DefaultPool]; !ok {
			return fmt.Errorf("sidecar.default_pool %q not found in inner_llm.pools", sc.DefaultPool)
		}
	}
	if sc.DocPool != "" {
		if _, ok := c.InnerLLM.Pools[sc.DocPool]; !ok {
			return fmt.Errorf("sidecar.doc_pool %q not found in inner_llm.pools", sc.DocPool)
		}
	}
	if strings.TrimSpace(sc.TempRoot) != "" {
		cleanTemp := filepath.Clean(expandHome(strings.TrimSpace(sc.TempRoot)))
		if !filepath.IsAbs(cleanTemp) || cleanTemp == string(filepath.Separator) || strings.ContainsAny(cleanTemp, "\x00\r\n") {
			return fmt.Errorf("sidecar.temp_root must be a non-root absolute path")
		}
		for _, ctrl := range c.Domains.ControlledPaths {
			if overlap, err := pathsOverlapCheck(cleanTemp, ctrl); err != nil || overlap {
				return fmt.Errorf("sidecar.temp_root must stay outside domains.controlled_paths")
			}
		}
		sc.TempRoot = cleanTemp
	}
	for mode, pool := range sc.ModePools {
		if err := validateSidecarMode("mode_pools", mode); err != nil {
			return err
		}
		if _, ok := c.InnerLLM.Pools[pool]; !ok {
			return fmt.Errorf("sidecar.mode_pools[%q] %q not found in inner_llm.pools", mode, pool)
		}
	}
	for _, pool := range sc.AllowedPools {
		if _, ok := c.InnerLLM.Pools[pool]; !ok {
			return fmt.Errorf("sidecar.allowed_pools entry %q not found in inner_llm.pools", pool)
		}
	}
	for mode, pools := range sc.ModeAllowedPools {
		if err := validateSidecarMode("mode_allowed_pools", mode); err != nil {
			return err
		}
		for _, pool := range pools {
			if _, ok := c.InnerLLM.Pools[pool]; !ok {
				return fmt.Errorf("sidecar.mode_allowed_pools[%q] entry %q not found in inner_llm.pools", mode, pool)
			}
		}
		if def := c.defaultSidecarPool(mode); len(pools) > 0 && def != "" && !slices.Contains(pools, def) {
			return fmt.Errorf("sidecar.mode_allowed_pools[%q] must include the mode default pool %q", mode, def)
		}
	}
	for mode, pool := range sc.ModeFallbackPools {
		if err := validateSidecarMode("mode_fallback_pools", mode); err != nil {
			return err
		}
		if _, ok := c.InnerLLM.Pools[pool]; !ok {
			return fmt.Errorf("sidecar.mode_fallback_pools[%q] %q not found in inner_llm.pools", mode, pool)
		}
		if allowed := sc.ModeAllowedPools[mode]; len(allowed) > 0 && !slices.Contains(allowed, pool) {
			return fmt.Errorf("sidecar.mode_fallback_pools[%q] %q must be listed in sidecar.mode_allowed_pools[%q]", mode, pool, mode)
		}
	}
	// The three numeric per-mode maps share mode-key validation and an
	// inclusive range check; only the field name and bounds differ.
	modeIntRanges := []struct {
		field  string
		values map[string]int
		min    int
		max    int
	}{
		{"mode_timeout_seconds", sc.ModeTimeoutSeconds, MinModeTimeoutSeconds, MaxModeTimeoutSeconds},
		{"mode_max_session_seconds", sc.ModeMaxSessionSeconds, MinAgentMaxSessionSeconds, MaxAgentMaxSessionSeconds},
		{"mode_max_turns", sc.ModeMaxTurns, MinModeMaxTurns, MaxModeMaxTurns},
	}
	for _, r := range modeIntRanges {
		for mode, value := range r.values {
			if err := validateSidecarMode(r.field, mode); err != nil {
				return err
			}
			if value < r.min || value > r.max {
				return fmt.Errorf("sidecar.%s[%q] must be between %d and %d", r.field, mode, r.min, r.max)
			}
		}
	}
	for id, pattern := range sc.CustomRedactionPatterns {
		if !customRuleID.MatchString(id) {
			return fmt.Errorf("sidecar.custom_redaction_patterns: rule id %q must match %s", id, customRuleID)
		}
		if strings.TrimSpace(pattern) == "" || len(pattern) > 512 {
			return fmt.Errorf("sidecar.custom_redaction_patterns[%q] must be a non-empty pattern of at most 512 bytes", id)
		}
		rx, err := regexp.Compile(pattern)
		if err != nil {
			return fmt.Errorf("sidecar.custom_redaction_patterns[%q]: %v", id, err)
		}
		if rx.MatchString("") {
			return fmt.Errorf("sidecar.custom_redaction_patterns[%q] matches the empty string", id)
		}
	}
	if sc.MinDocCards < 0 || sc.MinDocCards > 20 {
		return fmt.Errorf("sidecar.min_doc_cards must be between 0 and 20")
	}
	if sc.DocReadConcurrency < 0 || sc.DocReadConcurrency > 8 {
		return fmt.Errorf("sidecar.doc_read_concurrency must be between 0 and 8")
	}
	for ref, files := range sc.DocReferenceFiles {
		if strings.TrimSpace(ref) == "" {
			return fmt.Errorf("sidecar.doc_reference_files contains empty doc_ref")
		}
		seenNames := map[string]bool{}
		cleaned := make([]string, 0, len(files))
		for _, rawPath := range files {
			p := filepath.Clean(expandHome(strings.TrimSpace(rawPath)))
			if p == "" || !filepath.IsAbs(p) || p == string(filepath.Separator) || strings.ContainsAny(p, "\x00\r\n") {
				return fmt.Errorf("sidecar.doc_reference_files[%q] contains invalid path %q", ref, rawPath)
			}
			if isSensitiveHostPath(p) {
				return fmt.Errorf("sidecar.doc_reference_files[%q] references sensitive host path", ref)
			}
			base := filepath.Base(p)
			if base == "" || base == "." || base == ".." || seenNames[base] {
				return fmt.Errorf("sidecar.doc_reference_files[%q] contains duplicate or invalid filename %q", ref, base)
			}
			seenNames[base] = true
			cleaned = append(cleaned, p)
		}
		sc.DocReferenceFiles[ref] = cleaned
	}
	for ref, paths := range sc.RepoAllowedPaths {
		if strings.TrimSpace(ref) == "" {
			return fmt.Errorf("sidecar.repo_allowed_paths contains empty repo_ref")
		}
		for _, p := range paths {
			trimmed := strings.TrimSpace(p)
			if trimmed == "" || strings.HasPrefix(trimmed, "/") || strings.Contains(trimmed, "..") || strings.ContainsAny(trimmed, "\\\x00\r\n") {
				return fmt.Errorf("sidecar.repo_allowed_paths[%q] contains invalid path %q", ref, p)
			}
		}
	}
	return nil
}

// defaultSidecarPool returns the pool a Sidecar mode uses when L1 names none:
// mode_pools[mode], then doc_pool for doc, then sidecar.default_pool, then
// inner_llm.default_pool.
func (c *Config) defaultSidecarPool(mode string) string {
	sc := c.Sidecar
	if pool := sc.ModePools[mode]; pool != "" {
		return pool
	}
	if mode == "doc" && sc.DocPool != "" {
		return sc.DocPool
	}
	if sc.DefaultPool != "" {
		return sc.DefaultPool
	}
	return c.InnerLLM.DefaultPool
}

// SidecarSessionTimeout returns the session limit in seconds for a worker
// running mode on pool, or 0 to keep the pool's agent_timeout_seconds.
func (c *Config) SidecarSessionTimeout(mode, pool string) int {
	if seconds := c.Sidecar.ModeTimeoutSeconds[mode]; seconds > 0 {
		return seconds
	}
	if mode != "code" {
		return 0
	}
	return max(DefaultCodeSessionTimeoutSeconds, c.InnerLLM.Pools[pool].AgentTimeoutSeconds)
}

// SidecarMaxSessionSeconds returns the idle-mode safety cap in seconds for a
// worker running mode on pool, or 0 to keep the pool's agent_max_session_seconds.
func (c *Config) SidecarMaxSessionSeconds(mode, pool string) int {
	if seconds := c.Sidecar.ModeMaxSessionSeconds[mode]; seconds > 0 {
		return seconds
	}
	if mode != "research" {
		return 0
	}
	if p, ok := c.InnerLLM.Pools[pool]; ok {
		return min(DefaultResearchMaxSessionSeconds, p.AgentSessionCap())
	}
	return DefaultResearchMaxSessionSeconds
}

// SidecarModeMaxTurns returns the configured per-mode L2 turn cap, or 0 to use
// the worker's built-in mode default.
func (c *Config) SidecarModeMaxTurns(mode string) int {
	return c.Sidecar.ModeMaxTurns[mode]
}

// ResolveSidecarPool selects the authorized inner LLM pool for a Sidecar L2 worker call.
// When mode_allowed_pools[mode] is non-empty, an explicit override must be in that
// list. Otherwise overrides are accepted only when listed in AllowedPools or matching
// a configured default/mode pool. Anything else returns INNER_LLM_POOL_DENIED.
func (c *Config) ResolveSidecarPool(mode, requested string) (string, error) {
	sc := c.Sidecar
	defaultPool := sc.DefaultPool
	if defaultPool == "" {
		defaultPool = c.InnerLLM.DefaultPool
	}
	modePool := c.defaultSidecarPool(mode)
	req := strings.TrimSpace(requested)
	if req == "" {
		return modePool, nil
	}
	authorized := req == defaultPool || req == modePool || (sc.DocPool != "" && req == sc.DocPool) || slices.Contains(sc.AllowedPools, req)
	if allowed := sc.ModeAllowedPools[mode]; len(allowed) > 0 {
		authorized = slices.Contains(allowed, req)
	}
	if !authorized {
		return "", fmt.Errorf("INNER_LLM_POOL_DENIED: pool %q is not authorized for sidecar mode %q", req, mode)
	}
	if _, ok := c.InnerLLM.Pools[req]; !ok && len(c.InnerLLM.Pools) > 0 {
		return "", fmt.Errorf("INNER_LLM_POOL_DENIED: pool %q not configured", req)
	}
	return req, nil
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
