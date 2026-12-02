// Package ws intercepts WebSocket frames and fuzzes them. The interceptor is a
// hook the proxy pipeline can call; the fuzzer dials a socket and reports
// reflected payloads and unauthenticated access.
package ws

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/egress"
	"github.com/gorilla/websocket"
)

// Frame is one captured WebSocket frame.
type Frame struct {
	Direction string    `json:"direction"` // client or server
	Opcode    int       `json:"opcode"`
	Payload   string    `json:"payload"`
	At        time.Time `json:"at"`
}

// Interceptor records frames for the proxy pipeline.
type Interceptor struct {
	mu     sync.Mutex
	frames []Frame
	max    int
}

// NewInterceptor keeps at most max frames (default 1000).
func NewInterceptor(max int) *Interceptor {
	if max <= 0 {
		max = 1000
	}
	return &Interceptor{max: max}
}

// Capture appends one frame.
func (i *Interceptor) Capture(direction string, opcode int, payload []byte) {
	if i == nil {
		return
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.frames = append(i.frames, Frame{Direction: direction, Opcode: opcode, Payload: string(payload), At: time.Now().UTC()})
	if len(i.frames) > i.max {
		i.frames = i.frames[len(i.frames)-i.max:]
	}
}

// Frames returns a snapshot.
func (i *Interceptor) Frames() []Frame {
	if i == nil {
		return nil
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	return append([]Frame(nil), i.frames...)
}

// Result is one fuzz outcome.
type Result struct {
	Name       string `json:"name"`
	Payload    string `json:"payload,omitempty"`
	Vulnerable bool   `json:"vulnerable"`
	Detail     string `json:"detail,omitempty"`
}

// Fuzzer dials a WebSocket endpoint.
type Fuzzer struct {
	Header http.Header
}

// Fuzz sends each payload and flags reflection.
func (f *Fuzzer) Fuzz(ctx context.Context, endpoint string, payloads []string) []Result {
	conn, err := f.dial(ctx, endpoint)
	if err != nil {
		return []Result{{Name: "connect", Detail: err.Error()}}
	}
	defer conn.Close()
	var out []Result
	for _, p := range payloads {
		if err := conn.WriteMessage(websocket.TextMessage, []byte(p)); err != nil {
			out = append(out, Result{Name: "send", Payload: p, Detail: err.Error()})
			continue
		}
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, msg, err := conn.ReadMessage()
		if err != nil {
			out = append(out, Result{Name: "read", Payload: p, Detail: err.Error()})
			continue
		}
		out = append(out, Result{Name: "frame_fuzz", Payload: p, Vulnerable: strings.Contains(string(msg), p), Detail: string(msg)})
	}
	return out
}

// AuthBypassCheck connects without credentials and sends a benign frame.
func (f *Fuzzer) AuthBypassCheck(ctx context.Context, endpoint string) Result {
	conn, err := f.dial(ctx, endpoint)
	if err != nil {
		return Result{Name: "auth_bypass", Detail: err.Error()}
	}
	defer conn.Close()
	if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"action":"ping"}`)); err != nil {
		return Result{Name: "auth_bypass", Detail: err.Error()}
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, msg, err := conn.ReadMessage(); err == nil {
		return Result{Name: "auth_bypass", Vulnerable: true, Detail: "unauthenticated frame accepted: " + string(msg)}
	}
	return Result{Name: "auth_bypass", Detail: "connection closed without a reply"}
}

func (f *Fuzzer) dial(ctx context.Context, endpoint string) (*websocket.Conn, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}
	if err := egress.Wait(ctx, egress.HostKey(u)); err != nil {
		return nil, err
	}
	d := websocket.Dialer{
		HandshakeTimeout: 10 * time.Second,
		TLSClientConfig:  &tls.Config{InsecureSkipVerify: true},
		Proxy:            http.ProxyFromEnvironment,
	}
	conn, _, err := d.DialContext(ctx, endpoint, f.Header)
	if err != nil {
		return nil, fmt.Errorf("ws: dial: %w", err)
	}
	return conn, nil
}
