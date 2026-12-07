package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"github.com/M3-not/marvia/auth/jwt"
	"github.com/M3-not/marvia/oob"
)

// startOOB boots a real OOB callback listener on loopback and returns the
// server plus its base URL. It fails (rather than skips) if the socket cannot
// bind, so the integration guarantee is never silently dropped.
func startOOB(t *testing.T) (*oob.CallbackServer, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("bind OOB listener: %v", err)
	}
	base := "http://" + ln.Addr().String()
	srv := oob.New(oob.Config{BaseURL: base, APIToken: "secret"})
	httpSrv := &http.Server{Handler: srv.Handler()}
	go func() { _ = httpSrv.Serve(ln) }()
	t.Cleanup(func() { _ = httpSrv.Close() })
	return srv, base
}

// hitCallback simulates a target fetching a callback URL. It returns the
// captured status code.
func hitCallback(t *testing.T, url string) int {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("target fetch %s: %v", url, err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func decodeToolJSON(t *testing.T, res interface{ Flatten() string }) map[string]any {
	t.Helper()
	out := map[string]any{}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("tool output is not JSON: %v\n%s", err, res.Flatten())
	}
	return out
}

// TestOOBJWTJKUCorrelation is the end-to-end path for JWT jku/x5u OOB: the tool
// embeds a per-test callback URL in the forged header, a simulated target
// fetches it, the hit is captured and attributed to the originating task, and
// an explicit Attribute call links it to a Finding.
func TestOOBJWTJKUCorrelation(t *testing.T) {
	srv, _ := startOOB(t)
	ts := &ToolSet{taskID: 4242, redteam: &RedteamDeps{OOB: srv}}

	h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	c := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"1","exp":9999999999}`))
	s := base64.RawURLEncoding.EncodeToString([]byte("sig"))
	token := h + "." + c + "." + s

	raw, _ := json.Marshal(map[string]string{"token": token})
	res, err := ts.jwtAttack().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("jwt_attack call: %v", err)
	}
	out := decodeToolJSON(t, res)
	forged, _ := out["jku_x5u"].(string)
	if forged == "" {
		t.Fatalf("no jku_x5u variant: %v", out)
	}
	parsed, err := jwt.Parse(forged)
	if err != nil {
		t.Fatalf("parse forged jwt: %v", err)
	}
	jku, _ := parsed.Header["jku"].(string)
	if !strings.HasPrefix(jku, srv.Config().BaseURL+"/c/") {
		t.Fatalf("jku %q does not point at the OOB listener", jku)
	}
	tok := strings.TrimPrefix(jku, srv.Config().BaseURL+"/c/")

	if code := hitCallback(t, jku); code != http.StatusOK {
		t.Fatalf("callback status = %d", code)
	}
	if !srv.Received(tok) {
		t.Fatal("OOB hit not captured")
	}
	hits := srv.Hits(tok)
	if len(hits) != 1 {
		t.Fatalf("hits = %d", len(hits))
	}
	if hits[0].TestID != "4242" || hits[0].Purpose != "jwt-jku" {
		t.Fatalf("attribution lost: %+v", hits[0])
	}
	if !srv.Attribute(tok, "finding-77") {
		t.Fatal("Attribute failed")
	}
	if got := srv.Hits(tok)[0].FindingID; got != "finding-77" {
		t.Fatalf("finding link = %q", got)
	}
}

// TestOOBDeserializationCorrelation is the end-to-end path for the
// deserialization module: a per-test callback URL is embedded in the generated
// gadget, a simulated target triggers it, and the hit is attributed to the task.
func TestOOBDeserializationCorrelation(t *testing.T) {
	srv, _ := startOOB(t)
	ts := &ToolSet{taskID: 5150, redteam: &RedteamDeps{OOB: srv}}

	raw, _ := json.Marshal(map[string]string{
		"content_type": "application/x-java-serialized-object",
		"body":         "\u00ac\u00ed\u0000\u0005",
	})
	res, err := ts.deserScan().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("deser_scan call: %v", err)
	}
	out := decodeToolJSON(t, res)
	gadgets, _ := out["gadgets"].(map[string]any)
	if len(gadgets) == 0 {
		t.Fatalf("no OOB gadgets generated: %v", out)
	}

	var reg oob.Registration
	for _, r := range srv.Registrations() {
		if r.Purpose == "deserialization" {
			reg = r
		}
	}
	if reg.Token == "" {
		t.Fatal("deserialization callback was not registered")
	}
	cb := srv.URL(reg.Token)
	if !strings.Contains(gadgets["java"].(string), cb) {
		t.Fatalf("gadget does not embed the callback URL %q", cb)
	}

	if code := hitCallback(t, cb); code != http.StatusOK {
		t.Fatalf("callback status = %d", code)
	}
	if !srv.Received(reg.Token) {
		t.Fatal("deserialization OOB hit not captured")
	}
	if got := srv.Hits(reg.Token)[0].TestID; got != "5150" {
		t.Fatalf("attribution = %q", got)
	}
}

// startH2C boots a cleartext HTTP/2 server for the gRPC probe to dial.
func startH2C(t *testing.T, h http.Handler) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("bind h2c listener: %v", err)
	}
	srv := &http.Server{Handler: h2c.NewHandler(h, &http2.Server{})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

// TestOOBGRPCReflectionAndCallback exercises the gRPC OOB module three ways: a
// reflecting target yields a hit, a silent target yields "no OOB evidence"
// (zero false positives), and a target that calls the OOB URL back yields a hit.
func TestOOBGRPCReflectionAndCallback(t *testing.T) {
	srv, _ := startOOB(t)
	ts := &ToolSet{taskID: 6060, redteam: &RedteamDeps{OOB: srv}}

	t.Run("reflected", func(t *testing.T) {
		addr := startH2C(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/grpc")
			w.Header().Set("x-echo-id", r.Header.Get("x-marvia-correlation-id"))
			w.WriteHeader(http.StatusOK)
		}))
		raw, _ := json.Marshal(map[string]string{"target": "http://" + addr})
		res, err := ts.grpcOOB().Call(context.Background(), raw, nil)
		if err != nil {
			t.Fatalf("grpc_oob call: %v", err)
		}
		out := decodeToolJSON(t, res)
		if hit, _ := out["hit"].(bool); !hit {
			t.Fatalf("reflected target not marked as hit: %v", out)
		}
	})

	t.Run("no_evidence", func(t *testing.T) {
		addr := startH2C(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/grpc")
			w.WriteHeader(http.StatusOK)
		}))
		raw, _ := json.Marshal(map[string]string{"target": "http://" + addr})
		res, err := ts.grpcOOB().Call(context.Background(), raw, nil)
		if err != nil {
			t.Fatalf("grpc_oob call: %v", err)
		}
		out := decodeToolJSON(t, res)
		if hit, _ := out["hit"].(bool); hit {
			t.Fatalf("silent target produced a false positive: %v", out)
		}
		if note, _ := out["note"].(string); !strings.Contains(note, "no OOB evidence") {
			t.Fatalf("missing no-evidence note: %v", out)
		}
	})

	t.Run("callback", func(t *testing.T) {
		addr := startH2C(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/grpc")
			if cb := r.Header.Get("x-marvia-oob-url"); cb != "" {
				go func() {
					c := &http.Client{Timeout: 2 * time.Second}
					if resp, err := c.Get(cb); err == nil {
						resp.Body.Close()
					}
				}()
			}
			w.WriteHeader(http.StatusOK)
		}))
		raw, _ := json.Marshal(map[string]string{"target": "http://" + addr})
		res, err := ts.grpcOOB().Call(context.Background(), raw, nil)
		if err != nil {
			t.Fatalf("grpc_oob call: %v", err)
		}
		out := decodeToolJSON(t, res)
		if hit, _ := out["hit"].(bool); !hit {
			t.Fatalf("callback target not marked as hit: %v", out)
		}
	})
}

// TestOOBFailClosedWithoutBaseURL verifies every OOB-dependent module fails
// closed with an operator-facing message when no callback URL is configured.
func TestOOBFailClosedWithoutBaseURL(t *testing.T) {
	ts := &ToolSet{taskID: 1, redteam: &RedteamDeps{OOB: nil}}

	h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	c := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"1"}`))
	token := h + "." + c + "." + base64.RawURLEncoding.EncodeToString([]byte("s"))

	raw, _ := json.Marshal(map[string]string{"token": token})
	res, _ := ts.jwtAttack().Call(context.Background(), raw, nil)
	if out := decodeToolJSON(t, res); out["oob_blocked"] == nil {
		t.Fatalf("jwt_attack did not fail closed: %v", out)
	}

	raw, _ = json.Marshal(map[string]string{"content_type": "application/x-java-serialized-object", "body": "\u00ac\u00ed\u0000\u0005"})
	res, _ = ts.deserScan().Call(context.Background(), raw, nil)
	if out := decodeToolJSON(t, res); out["oob_blocked"] == nil {
		t.Fatalf("deser_scan did not fail closed: %v", out)
	}

	raw, _ = json.Marshal(map[string]string{"target": "http://127.0.0.1:1"})
	res, _ = ts.grpcOOB().Call(context.Background(), raw, nil)
	if !res.IsError {
		t.Fatalf("grpc_oob did not fail closed: %s", res.Flatten())
	}
}
