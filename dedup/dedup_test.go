package dedup

import "testing"

func TestFingerprintNormalizesPath(t *testing.T) {
	opts := DefaultOptions()
	a := Finding{Scheme: "https", Host: "example.test", Path: "/user/123/profile", VulnClass: "xss", Param: "q"}
	b := Finding{Scheme: "https", Host: "example.test", Path: "/user/456/profile?x=1", VulnClass: "XSS", Param: "q"}
	if Fingerprint(a, opts) != Fingerprint(b, opts) {
		t.Fatalf("numeric path segments should collapse: %s != %s", Fingerprint(a, opts), Fingerprint(b, opts))
	}
	c := Finding{Scheme: "https", Host: "other.test", Path: "/user/123/profile", VulnClass: "xss", Param: "q"}
	if Fingerprint(a, opts) == Fingerprint(c, opts) {
		t.Fatal("different hosts must not collide")
	}
}

func TestFingerprintPathTemplateOff(t *testing.T) {
	opts := Options{PathTemplate: false}
	a := Finding{Scheme: "https", Host: "example.test", Path: "/user/123", VulnClass: "xss"}
	b := Finding{Scheme: "https", Host: "example.test", Path: "/user/456", VulnClass: "xss"}
	if Fingerprint(a, opts) == Fingerprint(b, opts) {
		t.Fatal("with path templating off, distinct numeric paths must differ")
	}
}

func TestSimilar(t *testing.T) {
	a := Finding{VulnClass: "xss", Name: "Reflected cross-site scripting in search", Summary: "The q parameter reflects unescaped HTML"}
	b := Finding{VulnClass: "xss", Name: "Reflected cross-site scripting in search", Summary: "The q parameter reflects unescaped HTML input"}
	if !Similar(a, b, 0.85) {
		t.Fatal("near-duplicate titles should match")
	}
	c := Finding{VulnClass: "sqli", Name: "SQL injection", Summary: "id parameter"}
	if Similar(a, c, 0.85) {
		t.Fatal("different vulnerability classes must not match")
	}
}

func TestClusterKeepsHighestSeverity(t *testing.T) {
	opts := DefaultOptions()
	fs := []Finding{
		{ID: 1, Scheme: "https", Host: "example.test", Path: "/a", VulnClass: "xss", Severity: "medium", Name: "XSS", Summary: "reflected"},
		{ID: 2, Scheme: "https", Host: "example.test", Path: "/a", VulnClass: "xss", Severity: "high", Name: "XSS", Summary: "reflected"},
	}
	clusters := Cluster(fs, opts)
	if len(clusters) != 1 {
		t.Fatalf("got %d clusters, want 1", len(clusters))
	}
	if clusters[0].Keep.ID != 2 || clusters[0].Keep.Severity != "high" {
		t.Fatalf("kept %+v, want high-severity finding 2", clusters[0].Keep)
	}
	if len(clusters[0].MergedIDs) != 1 || clusters[0].MergedIDs[0] != 1 {
		t.Fatalf("merged ids = %v, want [1]", clusters[0].MergedIDs)
	}
}

func TestClusterMergesNearDuplicates(t *testing.T) {
	opts := DefaultOptions()
	fs := []Finding{
		{ID: 1, Scheme: "https", Host: "example.test", Path: "/search", VulnClass: "xss", Severity: "medium", Name: "Reflected XSS in search", Summary: "q parameter reflects HTML"},
		{ID: 2, Scheme: "https", Host: "example.test", Path: "/find", VulnClass: "xss", Severity: "high", Name: "Reflected XSS in search", Summary: "q parameter reflects HTML input"},
	}
	clusters := Cluster(fs, opts)
	if len(clusters) != 1 {
		t.Fatalf("got %d clusters, want 1 merged cluster", len(clusters))
	}
	if clusters[0].Keep.ID != 2 {
		t.Fatalf("kept %d, want 2", clusters[0].Keep.ID)
	}
}
