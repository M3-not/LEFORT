package meta

import (
	"strings"
	"testing"
)

func TestIMDSURLConstruction(t *testing.T) {
	cases := map[Provider]string{
		AWS:          "169.254.169.254",
		GCP:          "metadata.google.internal",
		Azure:        "169.254.169.254",
		DigitalOcean: "169.254.169.254",
		Oracle:       "169.254.169.254",
	}
	for _, e := range AllEndpoints() {
		want, ok := cases[e.Provider]
		if !ok {
			t.Fatalf("unexpected provider %q", e.Provider)
		}
		if !strings.Contains(e.URL, want) {
			t.Errorf("%s/%s: URL %q missing host %q", e.Provider, e.Name, e.URL, want)
		}
		if e.Method == "" {
			t.Errorf("%s/%s: empty method", e.Provider, e.Name)
		}
	}
}

func TestAWSV2Token(t *testing.T) {
	e := AWSV2TokenEndpoint()
	if e.Method != "PUT" {
		t.Fatalf("IMDSv2 token method = %q, want PUT", e.Method)
	}
	if e.Headers["X-aws-ec2-metadata-token-ttl-seconds"] == "" {
		t.Fatal("missing TTL header")
	}
}

func TestEndpointsForSSRF(t *testing.T) {
	eps := EndpointsForSSRF("https://target/fetch?url=")
	if len(eps) != len(AllEndpoints()) {
		t.Fatalf("got %d endpoints", len(eps))
	}
	for _, e := range eps {
		if !strings.HasPrefix(e.URL, "https://target/fetch?url=") {
			t.Fatalf("not wrapped: %q", e.URL)
		}
	}
}

func TestRedact(t *testing.T) {
	secret := "AKIAIOSFODNN7EXAMPLE"
	got := Redact("key=" + secret)
	if strings.Contains(got, secret) {
		t.Fatalf("secret not redacted: %q", got)
	}
}
