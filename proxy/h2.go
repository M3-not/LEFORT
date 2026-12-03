// Package proxy extends the MITM proxy's protocol coverage: HTTP/2 (ALPN, h2c
// upgrade, pseudo-header control, stream multiplexing and h2-specific smuggling
// primitives) and HTTP/3/QUIC behind a pluggable client. It does not replace the
// recording proxy in traffic/; it supplies the wire-level builders workers and
// the fuzzer use to send h2-native requests.
package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/url"

	"golang.org/x/net/http2/hpack"
)

// H2Config controls h2 negotiation.
type H2Config struct {
	ALPN     []string
	AllowH2C bool
}

// ALPNProtos returns the protocol list to offer for h2.
func ALPNProtos() []string { return []string{"h2", "http/1.1"} }

// H2CUpgradeRequest marks req as an h2c upgrade (RFC 7540 §3.2).
func H2CUpgradeRequest(req *http.Request) (*http.Request, error) {
	if req == nil {
		return nil, fmt.Errorf("proxy: nil request")
	}
	// A non-empty SETTINGS payload (MAX_CONCURRENT_STREAMS=100); an empty value
	// would be dropped by net/http and the upgrade would be malformed.
	settings := base64.RawURLEncoding.EncodeToString([]byte{0x00, 0x03, 0x00, 0x00, 0x00, 0x64})
	out := req.Clone(req.Context())
	out.Header.Set("Connection", "Upgrade, HTTP2-Settings")
	out.Header.Set("Upgrade", "h2c")
	out.Header.Set("HTTP2-Settings", settings)
	return out, nil
}

// PseudoHeaderRequest builds a request whose pseudo-header values are explicit,
// so the caller controls :method, :scheme, :authority and :path independently
// (useful for authority/path confusion tests).
func PseudoHeaderRequest(method, scheme, authority, path string, headers http.Header) (*http.Request, error) {
	u, err := url.Parse(scheme + "://" + authority + path)
	if err != nil {
		return nil, fmt.Errorf("proxy: bad pseudo target: %w", err)
	}
	req, err := http.NewRequest(method, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Host = authority
	for k, vs := range headers {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	return req, nil
}

// Frame type constants.
const (
	frameHeaders      = 0x1
	framePriority     = 0x2
	frameContinuation = 0x9
	flagEndStream     = 0x1
	flagEndHeaders    = 0x4
)

// BuildHeaderSmugglingFrames encodes fields as one HEADERS frame followed by
// CONTINUATION frames, splitting the HPACK block so a header can straddle frame
// boundaries (HEADERS+CONTINUATION smuggling).
func BuildHeaderSmugglingFrames(streamID uint32, fields []hpack.HeaderField) ([]byte, error) {
	if len(fields) == 0 {
		return nil, fmt.Errorf("proxy: no header fields")
	}
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	for _, f := range fields {
		if err := enc.WriteField(f); err != nil {
			return nil, err
		}
	}
	raw := block.Bytes()
	if len(raw) < 4 {
		return nil, fmt.Errorf("proxy: hpack block too small")
	}
	mid := len(raw) / 2
	var out bytes.Buffer
	// HEADERS without END_HEADERS, then CONTINUATION with END_HEADERS.
	writeFrame(&out, frameHeaders, 0, streamID, raw[:mid])
	writeFrame(&out, frameContinuation, flagEndHeaders, streamID, raw[mid:])
	return out.Bytes(), nil
}

// PriorityFrame builds a PRIORITY frame for priority-inversion tests.
func PriorityFrame(streamID, dependsOn uint32, weight uint8, exclusive bool) []byte {
	var payload [5]byte
	dep := dependsOn
	if exclusive {
		dep |= 1 << 31
	}
	binary.BigEndian.PutUint32(payload[:4], dep)
	payload[4] = weight
	var out bytes.Buffer
	writeFrame(&out, framePriority, 0, streamID, payload[:])
	return out.Bytes()
}

// HPACKTableInjection returns header fields that push large dynamic-table entries
// into the peer's HPACK table.
func HPACKTableInjection(prefix string, n int) []hpack.HeaderField {
	out := make([]hpack.HeaderField, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, hpack.HeaderField{Name: fmt.Sprintf("x-lefort-%s-%d", prefix, i), Value: string(bytes.Repeat([]byte("A"), 256))})
	}
	return out
}

func writeFrame(buf *bytes.Buffer, typ, flags byte, streamID uint32, payload []byte) {
	var h [9]byte
	h[0] = byte(len(payload) >> 16)
	h[1] = byte(len(payload) >> 8)
	h[2] = byte(len(payload))
	h[3] = typ
	h[4] = flags
	binary.BigEndian.PutUint32(h[5:], streamID&0x7fffffff)
	buf.Write(h[:])
	buf.Write(payload)
}
