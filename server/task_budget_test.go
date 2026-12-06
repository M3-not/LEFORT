package server

import "testing"

func TestBudgetViewPerDimension(t *testing.T) {
	t.Setenv("MARVIA_BUDGET_TOKENS", "0")
	t.Setenv("MARVIA_BUDGET_REQUESTS", "100")
	t.Setenv("MARVIA_INTENT_BUDGET_TOKENS", "0")
	t.Setenv("MARVIA_INTENT_BUDGET_REQUESTS", "10")
	e := &Engine{}
	v := e.BudgetView("task-1")
	if !v.TokensUnlimited || v.TokensLimit != 0 {
		t.Fatalf("tokens = %+v, want unlimited", v)
	}
	if v.RequestsUnlimited || v.RequestsLimit != 100 {
		t.Fatalf("requests = %+v, want limit 100", v)
	}
}

func TestBudgetViewFullyUnlimited(t *testing.T) {
	t.Setenv("MARVIA_BUDGET_TOKENS", "0")
	t.Setenv("MARVIA_BUDGET_REQUESTS", "0")
	e := &Engine{}
	v := e.BudgetView("task-2")
	if !v.TokensUnlimited || !v.RequestsUnlimited {
		t.Fatalf("view = %+v, want both unlimited", v)
	}
}
