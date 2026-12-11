package dockernel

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

type OutlineNode struct {
	SectionID string `json:"section_id"`
	Level     int    `json:"level"`
	Heading   string `json:"heading"`
	Anchor    string `json:"anchor,omitempty"`
}

type DocMeta struct {
	DocID    string `json:"doc_id"`
	Title    string `json:"title"`
	DocType  string `json:"doc_type"`
	FolderID string `json:"folder_id,omitempty"`
	Revision string `json:"revision,omitempty"`
	URL      string `json:"url,omitempty"`
}

type MoveResult struct {
	DocID        string `json:"doc_id"`
	TargetFolder string `json:"target_folder"`
	Moved        bool   `json:"moved"`
	URL          string `json:"url,omitempty"`
}

type PatchRequest struct {
	DocID     string `json:"doc_id"`
	SectionID string `json:"section_id"`
	Mode      string `json:"mode"` // replace | append
	Content   string `json:"content"`
}

type PatchResult struct {
	DocID     string `json:"doc_id"`
	SectionID string `json:"section_id"`
	Revision  string `json:"revision,omitempty"`
	Applied   bool   `json:"applied"`
	URL       string `json:"url,omitempty"`
}

// DocProvider is the pluggable backend for cloud/local document operations.
type DocProvider interface {
	Outline(ctx context.Context, docID string) ([]OutlineNode, error)
	Meta(ctx context.Context, docID string) (DocMeta, error)
	Move(ctx context.Context, docID, targetFolder string) (MoveResult, error)
	Patch(ctx context.Context, req PatchRequest) (PatchResult, error)
	ReadSection(ctx context.Context, docID, sectionID string) (string, error)
}

// CommandDocProvider bridges to an external executable via stdin/stdout JSON.
type CommandDocProvider struct {
	cfg config.CommandProviderConfig
}

func NewCommandDocProvider(cfg config.CommandProviderConfig) *CommandDocProvider {
	return &CommandDocProvider{cfg: cfg}
}

func (p *CommandDocProvider) call(ctx context.Context, action string, params map[string]any, dst any) error {
	if strings.TrimSpace(p.cfg.Command) == "" {
		return errors.New("DOC_PROVIDER_UNCONFIGURED: no doc provider command configured")
	}
	timeout := time.Duration(p.cfg.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(callCtx, p.cfg.Command, p.cfg.Args...)
	reqBytes, err := json.Marshal(map[string]any{
		"action": action,
		"params": params,
	})
	if err != nil {
		return err
	}
	cmd.Stdin = bytes.NewReader(reqBytes)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("doc provider %s failed: %w", action, err)
	}
	var env struct {
		OK        bool            `json:"ok"`
		ErrorCode string          `json:"error_code,omitempty"`
		Error     string          `json:"error,omitempty"`
		Data      json.RawMessage `json:"data,omitempty"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &env); err != nil {
		return fmt.Errorf("doc provider %s returned invalid json: %w", action, err)
	}
	if !env.OK {
		if env.ErrorCode != "" {
			return fmt.Errorf("%s: %s", env.ErrorCode, env.Error)
		}
		return fmt.Errorf("doc provider %s failed: %s", action, env.Error)
	}
	if dst != nil && len(env.Data) > 0 {
		if err := json.Unmarshal(env.Data, dst); err != nil {
			return fmt.Errorf("decode doc provider %s data: %w", action, err)
		}
	}
	return nil
}

func (p *CommandDocProvider) Outline(ctx context.Context, docID string) ([]OutlineNode, error) {
	var out struct {
		Outline []OutlineNode `json:"outline"`
	}
	if err := p.call(ctx, "doc_outline", map[string]any{"doc_id": docID}, &out); err != nil {
		return nil, err
	}
	return out.Outline, nil
}

func (p *CommandDocProvider) Meta(ctx context.Context, docID string) (DocMeta, error) {
	var out DocMeta
	if err := p.call(ctx, "doc_meta", map[string]any{"doc_id": docID}, &out); err != nil {
		return DocMeta{}, err
	}
	return out, nil
}

func (p *CommandDocProvider) Move(ctx context.Context, docID, targetFolder string) (MoveResult, error) {
	var out MoveResult
	if err := p.call(ctx, "doc_move", map[string]any{
		"doc_id":        docID,
		"target_folder": targetFolder,
	}, &out); err != nil {
		return MoveResult{}, err
	}
	return out, nil
}

func (p *CommandDocProvider) Patch(ctx context.Context, req PatchRequest) (PatchResult, error) {
	var out PatchResult
	if err := p.call(ctx, "doc_patch", map[string]any{
		"doc_id":     req.DocID,
		"section_id": req.SectionID,
		"mode":       req.Mode,
		"content":    req.Content,
	}, &out); err != nil {
		return PatchResult{}, err
	}
	return out, nil
}

func (p *CommandDocProvider) ReadSection(ctx context.Context, docID, sectionID string) (string, error) {
	var out struct {
		Content string `json:"content"`
	}
	if err := p.call(ctx, "doc_read_section", map[string]any{
		"doc_id":     docID,
		"section_id": sectionID,
	}, &out); err != nil {
		return "", err
	}
	return out.Content, nil
}
