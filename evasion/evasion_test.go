package evasion

import (
	"net/http"
	"strings"
	"testing"
)

func TestFingerprintDetectsVendors(t *testing.T) {
	fp := DefaultFingerprints()
	cases := []struct {
		name   string
		status int
		hdr    http.Header
		body   string
		want   Vendor
	}{
		{"cloudflare", 403, http.Header{"Cf-Ray": []string{"abc"}}, "Attention Required! | Cloudflare", VendorCloudflare},
		{"akamai", 403, http.Header{"X-Akamai-Transformed": []string{"9"}}, "Reference #18.abc", VendorAkamai},
		{"modsecurity", 406, http.Header{}, "Not Acceptable! ModSecurity", VendorModSec},
		{"imperva", 403, http.Header{"X-Iinfo": []string{"1-2"}}, "Incapsula incident ID", VendorImperva},
		{"sucuri", 403, http.Header{"X-Sucuri-ID": []string{"1"}}, "Access Denied - Sucuri Website Firewall", VendorSucuri},
		{"f5", 403, http.Header{}, "The requested URL was rejected. Big-IP", VendorF5},
		{"awswaf", 403, http.Header{"X-Amzn-Requestid": []string{"x"}}, "AWS WAF request blocked", VendorAWSWAF},
	}
	for _, c := range cases {
		got, score := fp.Detect(c.status, c.hdr, []byte(c.body))
		if got != c.want || score == 0 {
			t.Errorf("%s: got %q score %d, want %q", c.name, got, score, c.want)
		}
	}
}

func TestFingerprintUnknown(t *testing.T) {
	v, score := DefaultFingerprints().Detect(200, http.Header{}, []byte("ok"))
	if v != VendorUnknown || score != 0 {
		t.Fatalf("got %q/%d, want unknown/0", v, score)
	}
}

func TestStrategyWrap(t *testing.T) {
	st := DefaultStrategies().For(VendorCloudflare)
	v := st.Wrap("SELECT * FROM users WHERE id=1")
	if !strings.Contains(v.Payload, "/**/") {
		t.Fatalf("expected SQL comment insertion, got %q", v.Payload)
	}
	if v.TransferEncoding != "chunked" {
		t.Fatalf("expected chunked encoding, got %q", v.TransferEncoding)
	}
	if len(v.Applied) == 0 {
		t.Fatal("expected applied strategies")
	}
}

func TestLoadStrategiesMissingFileUsesDefaults(t *testing.T) {
	s, err := LoadStrategies("/nonexistent/strategies.yaml")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(s.Strategies) != len(Vendors) {
		t.Fatalf("got %d strategies, want %d", len(s.Strategies), len(Vendors))
	}
}
