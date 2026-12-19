package sidecar

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
)

func TestResearchSuccessReturnsRelPathsAndDocDoesNot(t *testing.T) {
	parent, repo := initReceiptRepo(t)
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{parent}
	w := NewWorker(cfg, nil, nil, nil, funcExecutor{
		fn: func(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
			return SessionOutput{Payload: map[string]any{"status": "OK", "summary": "已核实脚本入口。"}}, nil
		},
	})
	w.AuditLog = nil
	res, err := w.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "research", AssetRef: "repo_main", TargetPath: repo, TaskBrief: "inspect",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.RelPaths == nil {
		t.Fatal("research success must return the immutable known-path snapshot")
	}

	docWorker, _ := docFixture(t, func(mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		return SessionOutput{
			Payload:    map[string]any{"status": "OK", "summary": "已完成。"},
			DocUpdates: map[string]string{"blk_001": goodDocBody},
		}, nil
	})
	docWorker.cfg.Sidecar.ModeFallbackPools = nil
	docRes, err := docWorker.Run(context.Background(), docRequest(primaryPool))
	if err != nil {
		t.Fatal(err)
	}
	if docRes.RelPaths != nil {
		t.Fatal("doc success has no repository index and must return nil RelPaths")
	}
}

func TestNormalizeRunErrorDeadlineAndDocTimeoutPrecedence(t *testing.T) {
	lc := newRunLifecycle(context.Background(), time.Second)
	bare := lc.normalizeRunError(context.DeadlineExceeded)
	var phase *PhaseError
	if !errors.As(bare, &phase) || phase.Code != dockernel.CodeDeadlineExceeded {
		t.Fatalf("bare deadline => %#v want PhaseError %s", bare, dockernel.CodeDeadlineExceeded)
	}
	if again := lc.normalizeRunError(bare); again != bare {
		t.Fatalf("normalization must be idempotent, got %v then %v", bare, again)
	}

	inner := &dockernel.DocCommitError{Code: dockernel.CodeCommitTimeout, Phase: "doc_commit", Cause: context.DeadlineExceeded}
	wrapped := fmt.Errorf("run once: %w", inner)
	got := lc.normalizeRunError(wrapped)
	if got != wrapped {
		t.Fatalf("terminal doc envelope must not be rewrapped: %v", got)
	}
	var dce *dockernel.DocCommitError
	if !errors.As(got, &dce) || dce.Code != dockernel.CodeCommitTimeout {
		t.Fatalf("doc commit timeout must survive as %s: %v", dockernel.CodeCommitTimeout, got)
	}
}
