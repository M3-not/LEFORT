package agent

import (
	"context"

	"github.com/Autumn-27/norma/llm"
)

// LLMGateway is a thin completer over the configured provider. synthesize and
// other offline generators use it instead of importing the agent loop.
type LLMGateway struct {
	Provider llm.Provider
}

// NewLLMGatewayFromEnv builds a gateway from the environment provider config.
// It returns nil when no provider is configured, so callers fall back to
// deterministic output.
func NewLLMGatewayFromEnv() *LLMGateway {
	cfg, ok := FromEnv()
	if !ok {
		return nil
	}
	prov, err := cfg.NewProvider()
	if err != nil {
		return nil
	}
	return &LLMGateway{Provider: prov}
}

// Complete implements synthesize.Completer.
func (g *LLMGateway) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return g.Provider.Complete(ctx, req)
}
