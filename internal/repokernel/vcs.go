package repokernel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

type DraftPRRequest struct {
	Worktree    string `json:"worktree"`
	RepoSlug    string `json:"repo_slug,omitempty"`
	BaseBranch  string `json:"base_branch"`
	HeadBranch  string `json:"head_branch"`
	Title       string `json:"title"`
	Description string `json:"description,omitempty"`
	Draft       bool   `json:"draft"`
}

type DraftPRResult struct {
	URL    string `json:"url"`
	Number string `json:"number,omitempty"`
	Draft  bool   `json:"draft"`
}

// VCSProvider is the pluggable backend for opening draft pull/merge requests.
type VCSProvider interface {
	CreateDraftPR(ctx context.Context, req DraftPRRequest) (DraftPRResult, error)
}

// CommandVCSProvider invokes an external CLI JSON adapter for VCS mutations.
type CommandVCSProvider struct {
	cfg config.CommandProviderConfig
}

func NewCommandVCSProvider(cfg config.CommandProviderConfig) *CommandVCSProvider {
	return &CommandVCSProvider{cfg: cfg}
}

func (p *CommandVCSProvider) CreateDraftPR(ctx context.Context, req DraftPRRequest) (DraftPRResult, error) {
	if strings.TrimSpace(p.cfg.Command) == "" {
		return DraftPRResult{}, errors.New("VCS_PROVIDER_UNCONFIGURED: no vcs provider command configured")
	}
	timeout := time.Duration(p.cfg.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(callCtx, p.cfg.Command, p.cfg.Args...)
	inBytes, err := json.Marshal(map[string]any{
		"action": "repo_draft_pr",
		"params": req,
	})
	if err != nil {
		return DraftPRResult{}, err
	}
	cmd.Stdin = bytes.NewReader(inBytes)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return DraftPRResult{}, fmt.Errorf("vcs provider failed: %w", err)
	}
	var env struct {
		OK        bool          `json:"ok"`
		ErrorCode string        `json:"error_code,omitempty"`
		Error     string        `json:"error,omitempty"`
		Data      DraftPRResult `json:"data"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &env); err != nil {
		return DraftPRResult{}, fmt.Errorf("vcs provider returned invalid json: %w", err)
	}
	if !env.OK {
		if env.ErrorCode != "" {
			return DraftPRResult{}, fmt.Errorf("%s: %s", env.ErrorCode, env.Error)
		}
		return DraftPRResult{}, fmt.Errorf("vcs provider error: %s", env.Error)
	}
	return env.Data, nil
}
