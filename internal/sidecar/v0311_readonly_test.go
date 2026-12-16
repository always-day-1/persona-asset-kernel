package sidecar

import (
	"context"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
)

type refusingExecutor struct{ t *testing.T }

func (e refusingExecutor) Execute(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
	e.t.Fatal("worker must not execute code on a read-only handle")
	return SessionOutput{}, nil
}

func TestWorkerRefusesCodeOnReadOnlyRef(t *testing.T) {
	cfg := config.Default()
	cfg.Domains.ReadOnlyRefs = []string{"kb"}
	w := NewWorker(cfg, nil, nil, nil, refusingExecutor{t})
	_, err := w.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "code", AssetRef: "kb", AssetType: "repo", TargetPath: t.TempDir(), TaskBrief: "edit",
	})
	if err == nil || err.Error() != "MODE_DENIED" {
		t.Fatalf("want MODE_DENIED, got %v", err)
	}
}
