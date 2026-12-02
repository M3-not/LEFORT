package proxy

import (
	"context"
	"errors"
	"net/http"
	"sync"
)

// ErrQUICUnavailable is returned when no QUIC implementation has been registered.
// The build does not force a quic-go dependency; a host that wants HTTP/3 calls
// RegisterQUICClient with a quic-go-backed implementation.
var ErrQUICUnavailable = errors.New("proxy: HTTP/3/QUIC client is not available (register one with RegisterQUICClient)")

// QUICClient is the minimal HTTP/3 client surface the proxy needs.
type QUICClient interface {
	RoundTrip(ctx context.Context, req *http.Request) (*http.Response, error)
}

// H3Config controls HTTP/3 behaviour.
type H3Config struct {
	Enabled bool
	ZeroRTT bool
}

var (
	quicMu     sync.RWMutex
	quicClient QUICClient
)

// RegisterQUICClient installs the process-wide HTTP/3 client.
func RegisterQUICClient(c QUICClient) {
	quicMu.Lock()
	defer quicMu.Unlock()
	quicClient = c
}

// NewH3Client returns the registered client or ErrQUICUnavailable.
func NewH3Client() (QUICClient, error) {
	quicMu.RLock()
	defer quicMu.RUnlock()
	if quicClient == nil {
		return nil, ErrQUICUnavailable
	}
	return quicClient, nil
}

// ZeroRTTReplaySignal reports whether a response indicates a 0-RTT request was
// accepted (Early-Data: 1 or a replayable state change). Detection only.
func ZeroRTTReplaySignal(h http.Header) bool {
	return h.Get("Early-Data") == "1"
}
