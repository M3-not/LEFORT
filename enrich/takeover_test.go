package enrich

import "testing"

func TestMatchTakeoverCNAME(t *testing.T) {
	cases := []struct {
		cname   string
		service string
		ok      bool
	}{
		{"victim.github.io", "GitHub Pages", true},
		{"foo.herokuapp.com", "Heroku", true},
		{"bar.myshopify.com", "Shopify", true},
		{"baz.s3.amazonaws.com", "AWS S3", true},
		{"x.trafficmanager.net", "Azure Traffic Manager", true},
		{"normal.example.com", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		fp, ok := MatchTakeoverCNAME(c.cname)
		if ok != c.ok {
			t.Errorf("MatchTakeoverCNAME(%q) ok = %v, want %v", c.cname, ok, c.ok)
			continue
		}
		if ok && fp.Service != c.service {
			t.Errorf("MatchTakeoverCNAME(%q) service = %q, want %q", c.cname, fp.Service, c.service)
		}
	}
}

func TestMatchTakeoverBody(t *testing.T) {
	fp, ok := MatchTakeoverCNAME("victim.github.io")
	if !ok {
		t.Fatal("expected GitHub Pages fingerprint")
	}
	if !MatchTakeoverBody(fp, "There isn't a GitHub Pages site here.") {
		t.Fatal("expected body marker to match")
	}
	if MatchTakeoverBody(fp, "<html>welcome</html>") {
		t.Fatal("unexpected body marker match")
	}
}
