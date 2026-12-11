package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

// CompletionRequest is a single stateless bounded call to an inner_llm pool.
type CompletionRequest struct {
	Pool         string `json:"pool"`
	SystemPrompt string `json:"system_prompt"`
	UserPrompt   string `json:"user_prompt"`
	MaxTokens    int    `json:"max_tokens,omitempty"`
}

// CompletionResponse is returned by an inner_llm pool.
type CompletionResponse struct {
	Pool    string `json:"pool"`
	Model   string `json:"model"`
	Content string `json:"content"`
}

// Client invokes ONLY whitelisted inner_llm pools declared in config.
type Client interface {
	Complete(ctx context.Context, req CompletionRequest) (CompletionResponse, error)
}

// Router dispatches completion requests exclusively to whitelisted pools.
type Router struct {
	cfg        config.InnerLLMConfig
	httpClient *http.Client
}

func NewRouter(cfg config.InnerLLMConfig) *Router {
	return &Router{
		cfg:        cfg,
		httpClient: &http.Client{},
	}
}

func (r *Router) Complete(ctx context.Context, req CompletionRequest) (CompletionResponse, error) {
	poolName := strings.TrimSpace(req.Pool)
	if poolName == "" {
		poolName = r.cfg.DefaultPool
	}
	if poolName == "" {
		return CompletionResponse{}, errors.New("POLICY_DENIED: no whitelisted inner_llm pool configured")
	}
	pool, ok := r.cfg.Pools[poolName]
	if !ok {
		return CompletionResponse{}, fmt.Errorf("POLICY_DENIED: pool %q is not in inner_llm whitelist", poolName)
	}

	timeout := time.Duration(pool.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	maxTokens := req.MaxTokens
	if maxTokens <= 0 || (pool.MaxTokens > 0 && maxTokens > pool.MaxTokens) {
		maxTokens = pool.MaxTokens
	}
	if maxTokens <= 0 {
		maxTokens = 2048
	}

	switch pool.Kind {
	case "openai_compatible":
		return r.callOpenAICompatible(callCtx, poolName, pool, req, maxTokens)
	case "command":
		return r.callCommand(callCtx, poolName, pool, req, maxTokens)
	default:
		return CompletionResponse{}, fmt.Errorf("unsupported inner_llm pool kind %q", pool.Kind)
	}
}

func (r *Router) callOpenAICompatible(ctx context.Context, poolName string, pool config.LLMPoolConfig, req CompletionRequest, maxTokens int) (CompletionResponse, error) {
	if strings.TrimSpace(pool.Endpoint) == "" {
		return CompletionResponse{}, fmt.Errorf("pool %q missing endpoint", poolName)
	}
	bodyObj := map[string]any{
		"model":      pool.Model,
		"max_tokens": maxTokens,
		"messages": []map[string]string{
			{"role": "system", "content": req.SystemPrompt},
			{"role": "user", "content": req.UserPrompt},
		},
	}
	payload, err := json.Marshal(bodyObj)
	if err != nil {
		return CompletionResponse{}, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, pool.Endpoint, bytes.NewReader(payload))
	if err != nil {
		return CompletionResponse{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if pool.APIKeyEnv != "" {
		if key := strings.TrimSpace(os.Getenv(pool.APIKeyEnv)); key != "" {
			httpReq.Header.Set("Authorization", "Bearer "+key)
		}
	}

	resp, err := r.httpClient.Do(httpReq)
	if err != nil {
		return CompletionResponse{}, fmt.Errorf("inner_llm http call failed: %w", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return CompletionResponse{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return CompletionResponse{}, fmt.Errorf("inner_llm http status %d", resp.StatusCode)
	}

	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return CompletionResponse{}, fmt.Errorf("decode inner_llm response: %w", err)
	}
	if len(parsed.Choices) == 0 {
		return CompletionResponse{}, errors.New("inner_llm returned zero choices")
	}
	return CompletionResponse{
		Pool:    poolName,
		Model:   pool.Model,
		Content: parsed.Choices[0].Message.Content,
	}, nil
}

func (r *Router) callCommand(ctx context.Context, poolName string, pool config.LLMPoolConfig, req CompletionRequest, maxTokens int) (CompletionResponse, error) {
	if strings.TrimSpace(pool.Command) == "" {
		return CompletionResponse{}, fmt.Errorf("pool %q missing command", poolName)
	}
	cmd := exec.CommandContext(ctx, pool.Command, pool.Args...)
	inBytes, err := json.Marshal(map[string]any{
		"pool":          poolName,
		"model":         pool.Model,
		"system_prompt": req.SystemPrompt,
		"user_prompt":   req.UserPrompt,
		"max_tokens":    maxTokens,
	})
	if err != nil {
		return CompletionResponse{}, err
	}
	cmd.Stdin = bytes.NewReader(inBytes)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return CompletionResponse{}, fmt.Errorf("inner_llm command failed: %w", err)
	}
	var out struct {
		Content string `json:"content"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		return CompletionResponse{}, fmt.Errorf("decode inner_llm command output: %w", err)
	}
	return CompletionResponse{
		Pool:    poolName,
		Model:   pool.Model,
		Content: out.Content,
	}, nil
}
