// Package evasion fingerprints the WAF/IDS/CDN in front of a target and applies
// configurable per-vendor bypass strategies to payloads and requests. Every
// target-bound request goes through the egress governor; nothing here bypasses
// the proxy or pacing.
package evasion

import (
	"net/http"
	"strings"
)

// Vendor identifies a WAF/IDS/CDN product.
type Vendor string

const (
	VendorUnknown    Vendor = ""
	VendorCloudflare Vendor = "cloudflare"
	VendorAkamai     Vendor = "akamai"
	VendorAWSWAF     Vendor = "aws_waf"
	VendorF5         Vendor = "f5_bigip"
	VendorModSec     Vendor = "modsecurity"
	VendorImperva    Vendor = "imperva"
	VendorSucuri     Vendor = "sucuri"
)

// Vendors lists every vendor the fingerprint table covers.
var Vendors = []Vendor{
	VendorCloudflare, VendorAkamai, VendorAWSWAF, VendorF5,
	VendorModSec, VendorImperva, VendorSucuri,
}

// Signature is one observable marker. Headers match by key presence and, when
// Value is non-empty, a case-insensitive substring of the value. BodyContains
// and StatusCodes are alternatives; any match scores Weight.
type Signature struct {
	Vendor       Vendor
	Headers      map[string]string
	BodyContains []string
	StatusCodes  []int
	Weight       int
}

// Fingerprint is an ordered signature table. Detect returns the highest-scoring
// vendor; ties resolve to the first signature.
type Fingerprint struct {
	Signatures []Signature
}

// DefaultFingerprints returns the built-in table for the major WAFs.
func DefaultFingerprints() *Fingerprint {
	return &Fingerprint{Signatures: []Signature{
		{Vendor: VendorCloudflare, Headers: map[string]string{"cf-ray": "", "cf-cache-status": ""}, BodyContains: []string{"cloudflare", "attention required! | cloudflare"}, StatusCodes: []int{1020, 1010, 1015}, Weight: 5},
		{Vendor: VendorAkamai, Headers: map[string]string{"x-akamai-transformed": "", "akamai-grn": ""}, BodyContains: []string{"akamai", "reference #18."}, Weight: 5},
		{Vendor: VendorAWSWAF, Headers: map[string]string{"x-amzn-requestid": "", "x-amz-cf-id": ""}, BodyContains: []string{"aws waf", "request blocked"}, Weight: 3},
		{Vendor: VendorF5, Headers: map[string]string{"x-wa-info": "", "x-cnection": ""}, BodyContains: []string{"big-ip", "the requested url was rejected"}, Weight: 4},
		{Vendor: VendorModSec, Headers: map[string]string{"x-modsecurity": ""}, BodyContains: []string{"modsecurity", "not acceptable!", "mod_security"}, StatusCodes: []int{406}, Weight: 4},
		{Vendor: VendorImperva, Headers: map[string]string{"x-iinfo": "", "x-cdn": "incapsula"}, BodyContains: []string{"incapsula", "incident id"}, Weight: 5},
		{Vendor: VendorSucuri, Headers: map[string]string{"x-sucuri-id": "", "x-sucuri-cache": ""}, BodyContains: []string{"sucuri", "access denied - sucuri website firewall"}, Weight: 5},
	}}
}

// Detect scores status, headers and body against the table and returns the
// winning vendor and its score (0 = unknown).
func (f *Fingerprint) Detect(status int, h http.Header, body []byte) (Vendor, int) {
	if f == nil {
		return VendorUnknown, 0
	}
	lower := strings.ToLower(string(body))
	best, bestScore := VendorUnknown, 0
	for _, sig := range f.Signatures {
		score := 0
		for key, val := range sig.Headers {
			if hv := h.Get(key); hv != "" || headerPresent(h, key) {
				if val == "" || strings.Contains(strings.ToLower(hv), strings.ToLower(val)) {
					score += sig.Weight
				}
			}
		}
		for _, needle := range sig.BodyContains {
			if strings.Contains(lower, strings.ToLower(needle)) {
				score += sig.Weight
			}
		}
		for _, code := range sig.StatusCodes {
			if status == code {
				score += sig.Weight
			}
		}
		if score > bestScore {
			best, bestScore = sig.Vendor, score
		}
	}
	return best, bestScore
}

func headerPresent(h http.Header, key string) bool {
	for k := range h {
		if strings.EqualFold(k, key) {
			return true
		}
	}
	return false
}
