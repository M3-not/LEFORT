package cloud

import (
	"context"
	"fmt"
	"strings"
)

// GCP enumerates GCP assets when a project/token is configured. See Azure for
// the unconfigured-provider contract.
func (e *Enumerator) GCP(ctx context.Context) ([]Asset, error) {
	if e == nil {
		return nil, nil
	}
	if strings.TrimSpace(e.Config.GCPProject) == "" && strings.TrimSpace(e.Config.GCPToken) == "" {
		return nil, nil
	}
	return nil, fmt.Errorf("cloud: gcp enumeration is not available in this build")
}
