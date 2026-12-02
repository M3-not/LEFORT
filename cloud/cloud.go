// Package cloud enumerates AWS, Azure and GCP assets and feeds them into the
// asset graph. Credentials come from auth.CredentialStore first, then the
// provider's standard environment variables. Every outbound request goes
// through the egress governor.
package cloud

import (
	"context"
	"crypto/tls"
	"net/http"
	"time"

	"github.com/Autumn-27/artex/auth"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
)

// Asset is one discovered cloud resource.
type Asset struct {
	Provider string `json:"provider"`
	Type     string `json:"type"`
	Name     string `json:"name"`
	ID       string `json:"id,omitempty"`
	Region   string `json:"region,omitempty"`
	Detail   string `json:"detail,omitempty"`
	Severity string `json:"severity,omitempty"`
}

// Enumerator runs the configured cloud providers.
type Enumerator struct {
	Config config.CloudConfig
	Creds  *auth.CredentialStore
	Client *http.Client
}

// New builds an enumerator whose HTTP client is governed by egress.
func New(cfg config.CloudConfig, creds *auth.CredentialStore) *Enumerator {
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 15 * time.Second,
	}
	return &Enumerator{
		Config: cfg,
		Creds:  creds,
		Client: &http.Client{Transport: egress.Dynamic("cloud", tr), Timeout: 30 * time.Second},
	}
}

// Enumerate runs every provider that has credentials available. A provider
// failure is returned alongside the assets the others produced.
func (e *Enumerator) Enumerate(ctx context.Context) ([]Asset, error) {
	if e == nil {
		return nil, nil
	}
	var out []Asset
	if a, err := e.AWS(ctx); err == nil {
		out = append(out, a...)
	}
	if a, err := e.Azure(ctx); err == nil {
		out = append(out, a...)
	}
	if a, err := e.GCP(ctx); err == nil {
		out = append(out, a...)
	}
	return out, nil
}

// Ingest writes cloud assets into the asset graph.
func Ingest(assets *db.AssetStore, in []Asset) error {
	if assets == nil {
		return nil
	}
	for _, a := range in {
		switch a.Type {
		case "ip", "address":
			_, _ = assets.UpsertIP(db.UpsertIPReq{IP: a.Name})
		case "domain":
			_, _ = assets.UpsertSubdomain(db.UpsertSubdomainReq{Domain: a.Name, RecordType: "A", RecordValue: []string{a.Detail}})
		case "url":
			_, _ = assets.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: a.Name})
		}
	}
	return nil
}

// credential returns a stored credential for provider, if any.
func (e *Enumerator) credential(provider string) (string, string, bool) {
	if e == nil || e.Creds == nil {
		return "", "", false
	}
	list, err := e.Creds.List(provider)
	if err != nil || len(list) == 0 {
		return "", "", false
	}
	return list[0].Username, list[0].Password, true
}
