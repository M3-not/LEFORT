package oauth

import "testing"

func TestFingerprintProviders(t *testing.T) {
	cases := map[string]Provider{
		"https://keycloak.example.com/realms/master":    ProviderKeycloak,
		"https://dev-123.okta.com/oauth2/default":       ProviderOkta,
		"https://login.microsoftonline.com/tenant":      ProviderAzureAD,
		"https://tenant.auth0.com/":                     ProviderAuth0,
		"https://cognito-idp.us-east-1.amazonaws.com/x": ProviderCognito,
	}
	for issuer, want := range cases {
		if got := Fingerprint(Discovery{Issuer: issuer}); got != want {
			t.Errorf("issuer %q: got %q, want %q", issuer, got, want)
		}
	}
}

func TestAnalyzeFlowMissingState(t *testing.T) {
	fs := AnalyzeFlow(Flow{ResponseType: "code", RedirectURI: "https://app/cb"})
	found := false
	for _, f := range fs {
		if f.Check == "missing_state" {
			found = true
			if f.Clause == "" {
				t.Fatal("missing RFC clause")
			}
		}
	}
	if !found {
		t.Fatal("missing_state not reported")
	}
}

func TestGrantTypes(t *testing.T) {
	g := GrantTypes(Discovery{ResponseTypes: []string{"code", "token"}, CodeChallengeMethods: []string{"S256"}})
	want := map[string]bool{"authorization_code": false, "implicit": false, "pkce": false}
	for _, x := range g {
		if _, ok := want[x]; ok {
			want[x] = true
		}
	}
	for k, v := range want {
		if !v {
			t.Errorf("grant %q not detected in %v", k, g)
		}
	}
}

func TestRedirectBypasses(t *testing.T) {
	if len(RedirectBypasses("https://app.example/cb")) != 6 {
		t.Fatal("expected six bypass candidates")
	}
}
