// Package oauth analyzes OAuth 2.0 and OIDC flows: grant-type detection, state
// CSRF/fixation, redirect_uri validation, token leakage, PKCE downgrade, token
// reuse, and OIDC id_token/nonce/iss/aud checks. Provider fingerprints tailor
// the checks. Every finding names the RFC/OIDC clause it violates.
package oauth

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/egress"
)

// ATTACK techniques reported with OAuth findings.
const (
	ATTACKValidAccounts = "T1078"
	ATTACKStealToken    = "T1528"
)

// Provider is a recognized identity provider.
type Provider string

const (
	ProviderUnknown  Provider = ""
	ProviderKeycloak Provider = "keycloak"
	ProviderOkta     Provider = "okta"
	ProviderAzureAD  Provider = "azure_ad"
	ProviderAuth0    Provider = "auth0"
	ProviderCognito  Provider = "cognito"
)

// Discovery is the subset of the OIDC discovery document we use.
type Discovery struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	JWKSUri               string   `json:"jwks_uri"`
	GrantTypes            []string `json:"grant_types_supported"`
	ResponseTypes         []string `json:"response_types_supported"`
	CodeChallengeMethods  []string `json:"code_challenge_methods_supported"`
	Scopes                []string `json:"scopes_supported"`
}

// Fingerprint identifies the provider from the discovery document.
func Fingerprint(d Discovery) Provider {
	iss := strings.ToLower(d.Issuer)
	all := strings.ToLower(strings.Join([]string{d.Issuer, d.AuthorizationEndpoint, d.TokenEndpoint, d.JWKSUri}, " "))
	switch {
	case strings.Contains(all, "keycloak"), strings.Contains(all, "/realms/"):
		return ProviderKeycloak
	case strings.Contains(all, "okta"), strings.Contains(all, "oktapreview"):
		return ProviderOkta
	case strings.Contains(all, "login.microsoftonline"), strings.Contains(all, "windows.net"), strings.Contains(all, "microsoft"):
		return ProviderAzureAD
	case strings.Contains(all, "auth0"):
		return ProviderAuth0
	case strings.Contains(all, "cognito"), strings.Contains(all, "amazonaws.com"):
		return ProviderCognito
	}
	_ = iss
	return ProviderUnknown
}

// Flow describes an observed authorization request.
type Flow struct {
	AuthorizationURL    string `json:"authorization_url"`
	ResponseType        string `json:"response_type"`
	RedirectURI         string `json:"redirect_uri"`
	State               string `json:"state"`
	Nonce               string `json:"nonce"`
	CodeChallenge       string `json:"code_challenge"`
	CodeChallengeMethod string `json:"code_challenge_method"`
	ClientID            string `json:"client_id"`
	Scope               string `json:"scope"`
	TokenEndpoint       string `json:"token_endpoint"`
}

// Finding is one OAuth/OIDC weakness with the clause it violates.
type Finding struct {
	Check    string   `json:"check"`
	Severity string   `json:"severity"`
	Summary  string   `json:"summary"`
	Clause   string   `json:"clause"`
	Evidence string   `json:"evidence,omitempty"`
	ATTACK   []string `json:"attack"`
}

// GrantTypes returns the grant types implied by the response types.
func GrantTypes(d Discovery) []string {
	out := append([]string(nil), d.GrantTypes...)
	for _, rt := range d.ResponseTypes {
		switch strings.ToLower(rt) {
		case "code":
			out = append(out, "authorization_code")
		case "token", "id_token token", "id_token":
			out = append(out, "implicit")
		}
	}
	if len(d.CodeChallengeMethods) > 0 {
		out = append(out, "pkce")
	}
	return dedupe(out)
}

// AnalyzeFlow runs the protocol checks on one observed flow.
func AnalyzeFlow(f Flow) []Finding {
	attack := []string{ATTACKValidAccounts, ATTACKStealToken}
	var out []Finding
	if strings.TrimSpace(f.State) == "" {
		out = append(out, Finding{Check: "missing_state", Severity: "high", Summary: "Authorization request has no state parameter (CSRF).", Clause: "RFC 6749 §10.12", ATTACK: attack})
	}
	if strings.EqualFold(f.ResponseType, "token") || strings.Contains(strings.ToLower(f.ResponseType), "id_token token") {
		out = append(out, Finding{Check: "implicit_flow", Severity: "medium", Summary: "Implicit grant exposes tokens in the URL fragment.", Clause: "RFC 6749 §4.2", ATTACK: attack})
	}
	if strings.Contains(strings.ToLower(f.Scope), "openid") && strings.TrimSpace(f.Nonce) == "" {
		out = append(out, Finding{Check: "missing_nonce", Severity: "medium", Summary: "OIDC request has no nonce; id_token replay is possible.", Clause: "OIDC Core §3.1.2.1", ATTACK: attack})
	}
	if strings.TrimSpace(f.CodeChallenge) == "" && strings.Contains(strings.ToLower(f.ResponseType), "code") {
		out = append(out, Finding{Check: "pkce_absent", Severity: "low", Summary: "Authorization code flow without PKCE.", Clause: "RFC 7636 §1", ATTACK: attack})
	}
	if strings.EqualFold(f.CodeChallengeMethod, "plain") {
		out = append(out, Finding{Check: "pkce_plain", Severity: "medium", Summary: "PKCE uses the plain method.", Clause: "RFC 7636 §4.2", ATTACK: attack})
	}
	if strings.TrimSpace(f.RedirectURI) == "" {
		out = append(out, Finding{Check: "missing_redirect_uri", Severity: "high", Summary: "No redirect_uri; the server may accept an attacker-controlled one.", Clause: "RFC 6749 §3.1.2", ATTACK: attack})
	}
	return out
}

// RedirectBypasses returns candidate redirect_uri values that test validation.
func RedirectBypasses(redirect string) []string {
	if redirect == "" {
		return nil
	}
	base := strings.TrimRight(redirect, "/")
	return []string{
		base + ".evil.example",
		base + "@evil.example",
		base + "/../evil",
		base + "%2f..%2fevil",
		base + "?next=https://evil.example",
		"https://evil.example" + redirect,
	}
}

// Analyzer fetches discovery documents through egress.
type Analyzer struct {
	Client *http.Client
}

// New builds an analyzer whose client routes through egress.
func New() *Analyzer {
	base := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &Analyzer{Client: &http.Client{Transport: egress.Dynamic("oauth", base), Timeout: 20 * time.Second}}
}

// Discover fetches and parses the OIDC discovery document.
func (a *Analyzer) Discover(ctx context.Context, discoveryURL string) (Discovery, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL, nil)
	if err != nil {
		return Discovery{}, err
	}
	resp, err := a.Client.Do(req)
	if err != nil {
		return Discovery{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Discovery{}, fmt.Errorf("oauth: discovery status %d", resp.StatusCode)
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var d Discovery
	if err := json.Unmarshal(b, &d); err != nil {
		return Discovery{}, fmt.Errorf("oauth: discovery json: %w", err)
	}
	return d, nil
}

// AnalyzeDiscovery checks provider-level configuration gaps.
func AnalyzeDiscovery(d Discovery) []Finding {
	attack := []string{ATTACKValidAccounts, ATTACKStealToken}
	var out []Finding
	for _, m := range d.CodeChallengeMethods {
		if strings.EqualFold(m, "plain") {
			out = append(out, Finding{Check: "pkce_plain_supported", Severity: "low", Summary: "Provider accepts PKCE plain.", Clause: "RFC 7636 §4.2", ATTACK: attack})
		}
	}
	for _, rt := range d.ResponseTypes {
		if strings.EqualFold(rt, "token") {
			out = append(out, Finding{Check: "implicit_supported", Severity: "medium", Summary: "Provider supports implicit grant.", Clause: "RFC 6749 §4.2", ATTACK: attack})
		}
	}
	return out
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
