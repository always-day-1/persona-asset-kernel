//go:build !linux && !darwin

package repokernel

import (
	"context"
	"errors"
	"os/exec"

	"github.com/always-day-1/persona-asset-kernel/internal/llm"
)

func (k *Kernel) agentLauncherWithMode(_, _ string, _ bool) func(context.Context, []llm.AgentMount, []string, []string) (*exec.Cmd, error) {
	return func(context.Context, []llm.AgentMount, []string, []string) (*exec.Cmd, error) {
		return nil, errors.New("SANDBOX_FAILED: isolated agent sandbox requires Linux or macOS")
	}
}
