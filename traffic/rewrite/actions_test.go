package rewrite

import (
	"net/http"
	"testing"
)

func TestRedirectAction(t *testing.T) {
	s := compile(t, Options{}, rule(1, PhaseResponse, 0, Matchers{},
		Action{Type: ActionRedirect, Value: "https://example.org/login"}))
	res := s.Apply(PhaseResponse, Input{Request: request("GET", "http://target/", nil, ""), Response: response(200, nil, "ok")})
	if !res.Changed || res.Response.Status != http.StatusFound {
		t.Fatalf("redirect = %+v", res)
	}
	if got := res.Response.Header.Get("Location"); got != "https://example.org/login" {
		t.Fatalf("Location = %q", got)
	}
}

func TestInjectAction(t *testing.T) {
	s := compile(t, Options{}, rule(1, PhaseRequest, 0, Matchers{},
		Action{Type: ActionInject, Value: "-INJECTED"}))
	res := s.Apply(PhaseRequest, Input{Request: request("POST", "http://target/", nil, "body")})
	if string(res.Request.Body) != "body-INJECTED" {
		t.Fatalf("body = %q", res.Request.Body)
	}
}

func TestDropAction(t *testing.T) {
	s := compile(t, Options{}, rule(1, PhaseRequest, 0, Matchers{},
		Action{Type: ActionDrop}))
	res := s.Apply(PhaseRequest, Input{Request: request("GET", "http://target/", nil, "")})
	if !res.Drop {
		t.Fatalf("drop not reported: %+v", res)
	}
}

func TestDelayAction(t *testing.T) {
	s := compile(t, Options{}, rule(1, PhaseRequest, 0, Matchers{},
		Action{Type: ActionDelay, Value: "1ms"}))
	res := s.Apply(PhaseRequest, Input{Request: request("GET", "http://target/", nil, "")})
	if len(res.Lines) != 1 || res.Lines[0].Action != ActionDelay {
		t.Fatalf("delay trace = %+v", res.Lines)
	}
}

func TestNewActionValidation(t *testing.T) {
	bad := []Rule{
		rule(1, PhaseResponse, 0, Matchers{}, Action{Type: ActionRedirect, Value: "/relative"}),
		rule(2, PhaseResponse, 0, Matchers{}, Action{Type: ActionDrop}),
		rule(3, PhaseRequest, 0, Matchers{}, Action{Type: ActionDelay, Value: "31s"}),
		rule(4, PhaseRequest, 0, Matchers{}, Action{Type: ActionInject, Value: ""}),
	}
	for _, r := range bad {
		if err := Validate(r); err == nil {
			t.Errorf("rule %d (%s) unexpectedly valid", r.ID, r.Actions[0].Type)
		}
	}
}
