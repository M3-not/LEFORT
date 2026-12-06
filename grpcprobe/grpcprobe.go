// Package grpcprobe performs a small, dependency-free gRPC probe over HTTP/2.
//
// It is deliberately not a general gRPC client. It invokes the standard health
// service (and optionally one reflection round) carrying a unique correlation
// ID in metadata. A hit requires the target to reflect that ID back (headers,
// trailers or body) or to call the supplied OOB URL. A target that answers
// normally without reflecting the ID yields "no OOB evidence", never a false
// finding.
package grpcprobe

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/http2"
)

// Result is what one probe observed.
type Result struct {
	Attempted     bool                `json:"attempted"`
	Target        string              `json:"target"`
	Scheme        string              `json:"scheme"`
	Method        string              `json:"method"`
	CorrelationID string              `json:"correlation_id"`
	StatusCode    int                 `json:"status_code,omitempty"`
	GRPCStatus    string              `json:"grpc_status,omitempty"`
	Headers       map[string][]string `json:"headers,omitempty"`
	Trailers      map[string][]string `json:"trailers,omitempty"`
	Body          []byte              `json:"body,omitempty"`
	BodyTruncated bool                `json:"body_truncated,omitempty"`
	Reflected     bool                `json:"reflected"`
	Error         string              `json:"error,omitempty"`
}

// Options tune one probe.
type Options struct {
	// Service is the health-check service name (empty = overall server health).
	Service string
	// OOBURL, when set, is sent as x-marvia-oob-url metadata so a reflecting
	// target can call it back.
	OOBURL string
	// Timeout bounds the whole probe (default 8s).
	Timeout time.Duration
	// MaxBody caps the response body kept (default 64 KiB).
	MaxBody int64
}

// Probe dials target and performs a gRPC health check over HTTP/2.
//
// Interaction attempted:
//   - POST /grpc.health.v1.Health/Check with a length-prefixed empty
//     HealthCheckRequest and metadata x-marvia-correlation-id (plus the OOB URL
//     when provided).
//   - If that transport succeeds, one reflection list-services request is sent
//     to /grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo.
//
// A hit is reported only when the correlation ID appears in the response
// headers, trailers or body, or when the caller later observes the OOB URL.
func Probe(ctx context.Context, target, correlationID string, opt Options) Result {
	res := Result{Target: target, CorrelationID: correlationID}
	if opt.Timeout <= 0 {
		opt.Timeout = 8 * time.Second
	}
	if opt.MaxBody <= 0 {
		opt.MaxBody = 64 << 10
	}
	scheme, addr, err := parseTarget(target)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.Scheme = scheme
	pctx, cancel := context.WithTimeout(ctx, opt.Timeout)
	defer cancel()
	client := &http.Client{Transport: transport(scheme), CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}

	// Health check: HealthCheckRequest{service: opt.Service}.
	msg := marshalStringField(1, opt.Service)
	res.Method = "/grpc.health.v1.Health/Check"
	rr := call(pctx, client, scheme, addr, res.Method, msg, correlationID, opt)
	merge(&res, rr)
	if res.Error == "" {
		// One reflection round: ServerReflectionRequest{list_services: ""}.
		msg = marshalStringField(7, "")
		res.Method = "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo"
		rr2 := call(pctx, client, scheme, addr, res.Method, msg, correlationID, opt)
		if rr2.Error == "" {
			merge(&res, rr2)
		}
	}
	res.Reflected = res.Reflected || containsID(res, correlationID)
	return res
}

func merge(dst *Result, src Result) {
	dst.Attempted = dst.Attempted || src.Attempted
	if src.StatusCode != 0 {
		dst.StatusCode = src.StatusCode
	}
	if src.GRPCStatus != "" {
		dst.GRPCStatus = src.GRPCStatus
	}
	if len(src.Headers) > 0 {
		dst.Headers = src.Headers
	}
	if len(src.Trailers) > 0 {
		dst.Trailers = src.Trailers
	}
	if len(src.Body) > 0 {
		dst.Body = src.Body
		dst.BodyTruncated = src.BodyTruncated
	}
	if src.Error != "" {
		dst.Error = src.Error
	}
	dst.Reflected = dst.Reflected || src.Reflected
}

func call(ctx context.Context, client *http.Client, scheme, addr, method string, msg []byte, correlationID string, opt Options) Result {
	res := Result{Attempted: true, CorrelationID: correlationID}
	body := frame(msg)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, scheme+"://"+addr+method, bytes.NewReader(body))
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")
	req.Header.Set("User-Agent", "marvia-oob-probe/1")
	req.Header.Set("grpc-timeout", "5S")
	req.Header.Set("x-marvia-correlation-id", correlationID)
	if opt.OOBURL != "" {
		req.Header.Set("x-marvia-oob-url", opt.OOBURL)
	}
	resp, err := client.Do(req)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close()
	res.StatusCode = resp.StatusCode
	res.Headers = cloneHeader(resp.Header)
	res.Trailers = cloneHeader(resp.Trailer)
	res.GRPCStatus = resp.Header.Get("Grpc-Status")
	if res.GRPCStatus == "" {
		res.GRPCStatus = resp.Trailer.Get("Grpc-Status")
	}
	data, _ := io.ReadAll(io.LimitReader(resp.Body, opt.MaxBody+1))
	if int64(len(data)) > opt.MaxBody {
		data = data[:opt.MaxBody]
		res.BodyTruncated = true
	}
	res.Body = data
	return res
}

func containsID(res Result, id string) bool {
	if id == "" {
		return false
	}
	check := func(h map[string][]string) bool {
		for k, vals := range h {
			if strings.Contains(strings.ToLower(k), strings.ToLower(id)) {
				return true
			}
			for _, v := range vals {
				if strings.Contains(v, id) {
					return true
				}
			}
		}
		return false
	}
	return check(res.Headers) || check(res.Trailers) || bytes.Contains(res.Body, []byte(id))
}

func frame(msg []byte) []byte {
	out := make([]byte, 5+len(msg))
	binary.BigEndian.PutUint32(out[1:5], uint32(len(msg)))
	copy(out[5:], msg)
	return out
}

// marshalStringField encodes a protobuf length-delimited string field.
func marshalStringField(field int, s string) []byte {
	tag := byte(field<<3 | 2)
	out := []byte{tag}
	out = append(out, uvarint(uint64(len(s)))...)
	return append(out, s...)
}

func uvarint(v uint64) []byte {
	var b []byte
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func parseTarget(raw string) (scheme, addr string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", fmt.Errorf("grpcprobe: target is required")
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", "", fmt.Errorf("grpcprobe: invalid target %q", raw)
	}
	switch u.Scheme {
	case "http", "h2c":
		return "http", u.Host, nil
	case "https", "grpcs":
		return "https", u.Host, nil
	default:
		return "", "", fmt.Errorf("grpcprobe: unsupported scheme %q", u.Scheme)
	}
}

func transport(scheme string) *http2.Transport {
	tr := &http2.Transport{
		AllowHTTP: scheme == "http",
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2"},
		},
	}
	if scheme == "http" {
		tr.DialTLSContext = func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}
	}
	return tr
}

func cloneHeader(h http.Header) map[string][]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string][]string, len(h))
	for k, v := range h {
		out[k] = append([]string(nil), v...)
	}
	return out
}
