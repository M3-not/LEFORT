package logic

import "testing"

func TestModelAndClassify(t *testing.T) {
	records := []Record{
		{Method: "POST", URL: "https://shop.example/checkout/start", Params: map[string]string{"cart": "1"}},
		{Method: "POST", URL: "https://shop.example/checkout/apply-coupon", Params: map[string]string{"discount": "10"}},
		{Method: "POST", URL: "https://shop.example/checkout/pay", Params: map[string]string{"amount": "100"}, Tokens: []string{"tok"}},
	}
	flows := Model(records)
	if len(flows) != 1 {
		t.Fatalf("got %d flows, want 1", len(flows))
	}
	if len(flows[0].Steps) != 3 {
		t.Fatalf("got %d steps, want 3", len(flows[0].Steps))
	}
	if !flows[0].HighPriority {
		t.Fatal("checkout flow should be high priority")
	}
}

func TestTestFindings(t *testing.T) {
	f := Flow{Name: "checkout", Steps: []Step{
		{Index: 0, Path: "/checkout/start"},
		{Index: 1, Path: "/checkout/apply", Params: []string{"discount"}},
		{Index: 2, Path: "/checkout/pay", Params: []string{"amount"}, Tokens: []string{"t"}},
	}}
	fs := Test(f)
	kinds := map[string]bool{}
	for _, x := range fs {
		kinds[x.Check] = true
		if len(x.ATTACK) == 0 {
			t.Fatalf("finding %s missing ATT&CK tags", x.Check)
		}
	}
	for _, want := range []string{"step_skipping", "forced_browsing", "negative_quantity", "token_replay", "parameter_tampering"} {
		if !kinds[want] {
			t.Errorf("missing check %q", want)
		}
	}
}

func TestClassifyNegative(t *testing.T) {
	if Classify(Flow{Name: "search", Steps: []Step{{Path: "/search"}}}) {
		t.Fatal("search flow should not be high priority")
	}
}
