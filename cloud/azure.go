package cloud

import (
	"context"
	"fmt"
	"strings"
)

// Azure enumerates Azure assets when credentials are configured. This build
// keeps the entry point so the provider matrix is complete; an unconfigured
// provider is a no-op, and a configured one reports that enumeration is not
// available rather than silently returning nothing.
func (e *Enumerator) Azure(ctx context.Context) ([]Asset, error) {
	if e == nil {
		return nil, nil
	}
	if strings.TrimSpace(e.Config.AzureTenant) == "" ||
		strings.TrimSpace(e.Config.AzureClient) == "" ||
		strings.TrimSpace(e.Config.AzureSecret) == "" {
		return nil, nil
	}
	return nil, fmt.Errorf("cloud: azure enumeration is not available in this build")
}
