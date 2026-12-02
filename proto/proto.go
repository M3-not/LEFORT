// Package proto discovers gRPC endpoints (gRPC-Web, server reflection, .proto
// files in JS bundles) and fuzzes each RPC with raw Protobuf: type confusion,
// required-field omission, deep nesting, large repeated fields, field number 0
// and reserved-field injection. When reflection is unavailable it falls back to
// gray-box encoding with random field numbers and wire types.
package proto

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/artex/egress"
)

// ATTACK techniques reported with gRPC findings.
const (
	ATTACKExploitPublic = "T1190"
	ATTACKEndpointDoS   = "T1499"
)

// WireType is a Protobuf wire type.
type WireType int

const (
	Varint      WireType = 0
	Fixed64     WireType = 1
	LengthDelim WireType = 2
	Fixed32     WireType = 5
)

// Field is one encoded Protobuf field.
type Field struct {
	Number int
	Wire   WireType
	Value  any
}

// AppendVarint appends a base-128 varint.
func AppendVarint(dst []byte, v uint64) []byte {
	for v >= 0x80 {
		dst = append(dst, byte(v)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

// AppendTag appends a field tag.
func AppendTag(dst []byte, field int, wt WireType) []byte {
	return AppendVarint(dst, uint64(field)<<3|uint64(wt))
}

// AppendString appends a length-delimited string field.
func AppendString(dst []byte, field int, s string) []byte {
	dst = AppendTag(dst, field, LengthDelim)
	dst = AppendVarint(dst, uint64(len(s)))
	return append(dst, s...)
}

// AppendBytes appends a length-delimited bytes field.
func AppendBytes(dst []byte, field int, b []byte) []byte {
	dst = AppendTag(dst, field, LengthDelim)
	dst = AppendVarint(dst, uint64(len(b)))
	return append(dst, b...)
}

// AppendInt appends a varint field.
func AppendInt(dst []byte, field int, v uint64) []byte {
	dst = AppendTag(dst, field, Varint)
	return AppendVarint(dst, v)
}

// AppendFixed32 appends a fixed32 field.
func AppendFixed32(dst []byte, field int, v uint32) []byte {
	dst = AppendTag(dst, field, Fixed32)
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return append(dst, b[:]...)
}

// AppendFixed64 appends a fixed64 field.
func AppendFixed64(dst []byte, field int, v uint64) []byte {
	dst = AppendTag(dst, field, Fixed64)
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	return append(dst, b[:]...)
}

// Encode serialises fields in order.
func Encode(fields []Field) []byte {
	var out []byte
	for _, f := range fields {
		switch f.Wire {
		case Varint:
			out = AppendInt(out, f.Number, toUint(f.Value))
		case Fixed32:
			out = AppendFixed32(out, f.Number, uint32(toUint(f.Value)))
		case Fixed64:
			out = AppendFixed64(out, f.Number, toUint(f.Value))
		case LengthDelim:
			switch v := f.Value.(type) {
			case string:
				out = AppendString(out, f.Number, v)
			case []byte:
				out = AppendBytes(out, f.Number, v)
			default:
				b, _ := json.Marshal(v)
				out = AppendBytes(out, f.Number, b)
			}
		}
	}
	return out
}

// EncodeMessage encodes a map of field number to value, inferring wire types.
func EncodeMessage(m map[int]any) []byte {
	var out []byte
	for n, v := range m {
		switch x := v.(type) {
		case string:
			out = AppendString(out, n, x)
		case []byte:
			out = AppendBytes(out, n, x)
		case bool:
			if x {
				out = AppendInt(out, n, 1)
			} else {
				out = AppendInt(out, n, 0)
			}
		case int:
			out = AppendInt(out, n, uint64(x))
		case int64:
			out = AppendInt(out, n, uint64(x))
		case uint64:
			out = AppendInt(out, n, x)
		case float64:
			out = AppendFixed64(out, n, math.Float64bits(x))
		default:
			b, _ := json.Marshal(v)
			out = AppendBytes(out, n, b)
		}
	}
	return out
}

func toUint(v any) uint64 {
	switch x := v.(type) {
	case int:
		return uint64(x)
	case int64:
		return uint64(x)
	case uint64:
		return x
	case uint32:
		return uint64(x)
	case bool:
		if x {
			return 1
		}
	}
	return 0
}

// ParseFields decodes a Protobuf message into fields (test/inspection helper).
func ParseFields(data []byte) ([]Field, error) {
	var out []Field
	for len(data) > 0 {
		tag, n := binary.Uvarint(data)
		if n <= 0 {
			return nil, fmt.Errorf("proto: bad tag")
		}
		data = data[n:]
		num := int(tag >> 3)
		wt := WireType(tag & 7)
		switch wt {
		case Varint:
			v, n := binary.Uvarint(data)
			if n <= 0 {
				return nil, fmt.Errorf("proto: bad varint")
			}
			data = data[n:]
			out = append(out, Field{Number: num, Wire: wt, Value: v})
		case Fixed32:
			if len(data) < 4 {
				return nil, io.ErrUnexpectedEOF
			}
			out = append(out, Field{Number: num, Wire: wt, Value: binary.LittleEndian.Uint32(data)})
			data = data[4:]
		case Fixed64:
			if len(data) < 8 {
				return nil, io.ErrUnexpectedEOF
			}
			out = append(out, Field{Number: num, Wire: wt, Value: binary.LittleEndian.Uint64(data)})
			data = data[8:]
		case LengthDelim:
			l, n := binary.Uvarint(data)
			if n <= 0 || int(l) > len(data)-n {
				return nil, fmt.Errorf("proto: bad length")
			}
			data = data[n:]
			out = append(out, Field{Number: num, Wire: wt, Value: string(data[:l])})
			data = data[l:]
		default:
			return nil, fmt.Errorf("proto: unsupported wire type %d", wt)
		}
	}
	return out, nil
}

// FuzzCase is one generated RPC probe.
type FuzzCase struct {
	Name    string `json:"name"`
	Payload []byte `json:"-"`
	Note    string `json:"note"`
}

// FuzzCases builds the standard mutation set. maxRepeated bounds the DoS probe.
func FuzzCases(maxRepeated int) []FuzzCase {
	if maxRepeated <= 0 {
		maxRepeated = 1000
	}
	deep := []byte("x")
	for i := 0; i < 64; i++ {
		var b []byte
		b = AppendTag(b, 1, LengthDelim)
		b = AppendVarint(b, uint64(len(deep)))
		deep = append(b, deep...)
	}
	var repeated []byte
	for i := 0; i < maxRepeated; i++ {
		repeated = AppendString(repeated, 1, "A")
	}
	return []FuzzCase{
		{Name: "type_confusion", Payload: AppendString(nil, 1, "not-an-int"), Note: "string sent where an int is expected"},
		{Name: "required_omitted", Payload: []byte{}, Note: "empty message omits required fields"},
		{Name: "deep_nesting", Payload: deep, Note: "64-level nested message (stack pressure)"},
		{Name: "large_repeated", Payload: repeated, Note: fmt.Sprintf("%d repeated values (bounded DoS probe)", maxRepeated)},
		{Name: "field_zero", Payload: AppendTag(nil, 0, Varint), Note: "field number 0 is invalid"},
		{Name: "reserved_field", Payload: AppendInt(nil, 19000, 1), Note: "reserved field number 19000"},
	}
}

// Service is a discovered gRPC service.
type Service struct {
	Name    string   `json:"name"`
	Methods []string `json:"methods"`
}

// Finding is one gRPC fuzz anomaly.
type Finding struct {
	Method    string   `json:"method"`
	FieldPath string   `json:"field_path,omitempty"`
	Anomaly   string   `json:"anomaly"`
	Severity  string   `json:"severity"`
	ATTACK    []string `json:"attack"`
}

// Discovery probes a gRPC/gRPC-Web endpoint.
type Discovery struct {
	Client *http.Client
}

// NewDiscovery builds a discovery client routed through egress.
func NewDiscovery() *Discovery {
	base := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &Discovery{Client: &http.Client{Transport: egress.Dynamic("proto", base), Timeout: 20 * time.Second}}
}

var protoRef = regexp.MustCompile(`([A-Za-z0-9_.]+)/([A-Za-z0-9_]+)`)

// Discover checks for gRPC-Web and scans a JS bundle for service/method names.
func (d *Discovery) Discover(ctx context.Context, baseURL string) ([]Service, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL, bytes.NewReader([]byte{0, 0, 0, 0, 0}))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/grpc-web+proto")
	resp, err := d.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if !strings.Contains(resp.Header.Get("Content-Type"), "grpc") && resp.Header.Get("Grpc-Status") == "" {
		return nil, fmt.Errorf("proto: %s does not look like a gRPC endpoint", baseURL)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	seen := map[string]*Service{}
	for _, m := range protoRef.FindAllStringSubmatch(string(body), -1) {
		svc := m[1]
		if !strings.Contains(svc, ".") {
			continue
		}
		s := seen[svc]
		if s == nil {
			s = &Service{Name: svc}
			seen[svc] = s
		}
		s.Methods = append(s.Methods, m[2])
	}
	var out []Service
	for _, s := range seen {
		out = append(out, *s)
	}
	return out, nil
}
