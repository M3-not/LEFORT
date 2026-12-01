package intel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Endpoint is one operation from an OpenAPI 3.x or Swagger 2.0 document,
// flattened into what a test plan needs.
type Endpoint struct {
	Method      string   `json:"method"`       // GET, POST, ...
	Path        string   `json:"path"`         // /users/{id}
	OperationID string   `json:"operation_id"` // getUser
	Summary     string   `json:"summary"`
	Tags        []string `json:"tags,omitempty"`
	Params      []Param  `json:"params,omitempty"`
	Auth        []string `json:"auth,omitempty"`         // security scheme names that apply
	ContentType []string `json:"content_type,omitempty"` // request body media types
	SpecPath    string   `json:"spec_path"`              // JSON pointer to the operation
	RiskNotes   []string `json:"risk_notes,omitempty"`   // classes worth testing on this endpoint
}

// Param is one path/query/header/cookie parameter.
type Param struct {
	Name     string `json:"name"`
	In       string `json:"in"` // path | query | header | cookie | body
	Required bool   `json:"required"`
	Type     string `json:"type,omitempty"`
	Format   string `json:"format,omitempty"`
}

// AuthScheme is one declared security scheme.
type AuthScheme struct {
	Name         string `json:"name"`
	Type         string `json:"type"` // apiKey | http | oauth2 | openIdConnect | basic
	In           string `json:"in,omitempty"`
	ParamName    string `json:"param_name,omitempty"`
	Scheme       string `json:"scheme,omitempty"`
	BearerFormat string `json:"bearer_format,omitempty"`
}

// Spec is a parsed API document.
type Spec struct {
	Title     string       `json:"title"`
	Version   string       `json:"version"`
	Format    string       `json:"format"` // openapi-3 | swagger-2
	BaseURL   string       `json:"base_url,omitempty"`
	Endpoints []Endpoint   `json:"endpoints"`
	Auth      []AuthScheme `json:"auth,omitempty"`
	Source    string       `json:"source,omitempty"`
}

// openAPIDoc is the union of the OpenAPI 3.x and Swagger 2.0 shapes we read.
type openAPIDoc struct {
	OpenAPI string `json:"openapi"`
	Swagger string `json:"swagger"`
	Info    struct {
		Title   string `json:"title"`
		Version string `json:"version"`
	} `json:"info"`
	Servers []struct {
		URL string `json:"url"`
	} `json:"servers"`
	Host       string              `json:"host"`
	BasePath   string              `json:"basePath"`
	Schemes    []string            `json:"schemes"`
	Paths      map[string]pathItem `json:"paths"`
	Components struct {
		SecuritySchemes map[string]securityScheme `json:"securitySchemes"`
	} `json:"components"`
	SecurityDefinitions map[string]securityScheme `json:"securityDefinitions"`
	Security            []map[string][]string     `json:"security"`
}

type pathItem struct {
	Parameters []parameter `json:"parameters"`
	Get        *operation  `json:"get"`
	Put        *operation  `json:"put"`
	Post       *operation  `json:"post"`
	Delete     *operation  `json:"delete"`
	Options    *operation  `json:"options"`
	Head       *operation  `json:"head"`
	Patch      *operation  `json:"patch"`
	Trace      *operation  `json:"trace"`
}

func (p pathItem) operations() map[string]*operation {
	return map[string]*operation{
		"GET": p.Get, "PUT": p.Put, "POST": p.Post, "DELETE": p.Delete,
		"OPTIONS": p.Options, "HEAD": p.Head, "PATCH": p.Patch, "TRACE": p.Trace,
	}
}

type operation struct {
	OperationID string       `json:"operationId"`
	Summary     string       `json:"summary"`
	Description string       `json:"description"`
	Tags        []string     `json:"tags"`
	Deprecated  bool         `json:"deprecated"`
	Parameters  []parameter  `json:"parameters"`
	RequestBody *requestBody `json:"requestBody"`
	// Security is raw so an explicit "security": [] (no auth) is
	// distinguishable from an absent key (inherit the document default).
	Security json.RawMessage `json:"security"`
}

type requestBody struct {
	Required bool                       `json:"required"`
	Content  map[string]json.RawMessage `json:"content"`
}

type parameter struct {
	Name     string `json:"name"`
	In       string `json:"in"`
	Required bool   `json:"required"`
	Type     string `json:"type"`   // Swagger 2.0
	Format   string `json:"format"` // Swagger 2.0
	Schema   struct {
		Type   string `json:"type"`
		Format string `json:"format"`
	} `json:"schema"`
}

type securityScheme struct {
	Type         string `json:"type"`
	Name         string `json:"name"`
	In           string `json:"in"`
	Scheme       string `json:"scheme"`
	BearerFormat string `json:"bearerFormat"`
}

// ParseSpec parses an OpenAPI 3.x or Swagger 2.0 document in JSON or YAML.
func ParseSpec(data []byte) (*Spec, error) {
	jsonData, err := toJSON(data)
	if err != nil {
		return nil, err
	}
	var doc openAPIDoc
	if err := json.Unmarshal(jsonData, &doc); err != nil {
		return nil, fmt.Errorf("openapi: parse: %w", err)
	}
	spec := &Spec{Title: doc.Info.Title, Version: doc.Info.Version}
	switch {
	case strings.HasPrefix(doc.OpenAPI, "3."):
		spec.Format = "openapi-3"
	case doc.Swagger == "2.0":
		spec.Format = "swagger-2"
	default:
		return nil, errors.New("openapi: document is neither OpenAPI 3.x nor Swagger 2.0")
	}
	spec.BaseURL = baseURL(doc)

	schemes := doc.Components.SecuritySchemes
	if len(schemes) == 0 {
		schemes = doc.SecurityDefinitions
	}
	names := make([]string, 0, len(schemes))
	for name := range schemes {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		s := schemes[name]
		spec.Auth = append(spec.Auth, AuthScheme{
			Name: name, Type: s.Type, In: s.In, ParamName: s.Name,
			Scheme: s.Scheme, BearerFormat: s.BearerFormat,
		})
	}

	paths := make([]string, 0, len(doc.Paths))
	for p := range doc.Paths {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		item := doc.Paths[p]
		ops := item.operations()
		methods := make([]string, 0, len(ops))
		for m := range ops {
			methods = append(methods, m)
		}
		sort.Strings(methods)
		for _, method := range methods {
			op := ops[method]
			if op == nil {
				continue
			}
			ep := Endpoint{
				Method: method, Path: p, OperationID: op.OperationID,
				Summary:  firstNonEmpty(op.Summary, op.Description),
				Tags:     op.Tags,
				SpecPath: fmt.Sprintf("/paths/%s/%s", escapePointer(p), strings.ToLower(method)),
			}
			params := append(append([]parameter(nil), item.Parameters...), op.Parameters...)
			for _, prm := range params {
				typ, format := prm.Type, prm.Format
				if typ == "" {
					typ, format = prm.Schema.Type, prm.Schema.Format
				}
				ep.Params = append(ep.Params, Param{Name: prm.Name, In: prm.In, Required: prm.Required, Type: typ, Format: format})
			}
			if op.RequestBody != nil {
				for ct := range op.RequestBody.Content {
					ep.ContentType = append(ep.ContentType, ct)
				}
				sort.Strings(ep.ContentType)
			}
			ep.Auth = securityNames(op.Security, doc.Security)
			ep.RiskNotes = riskNotes(ep)
			spec.Endpoints = append(spec.Endpoints, ep)
		}
	}
	if len(spec.Endpoints) == 0 {
		return nil, errors.New("openapi: document declares no operations")
	}
	return spec, nil
}

// LoadSpec reads a spec from a file path or an http(s) URL.
func LoadSpec(ctx context.Context, source string) (*Spec, error) {
	var (
		data []byte
		err  error
	)
	if u, perr := url.Parse(source); perr == nil && (u.Scheme == "http" || u.Scheme == "https") {
		req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
		if rerr != nil {
			return nil, rerr
		}
		client := &http.Client{Timeout: 30 * time.Second}
		resp, derr := client.Do(req)
		if derr != nil {
			return nil, fmt.Errorf("openapi: fetch %s: %w", source, derr)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("openapi: fetch %s: HTTP %d", source, resp.StatusCode)
		}
		data, err = io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	} else {
		data, err = os.ReadFile(source)
	}
	if err != nil {
		return nil, fmt.Errorf("openapi: read %s: %w", source, err)
	}
	spec, err := ParseSpec(data)
	if err != nil {
		return nil, err
	}
	spec.Source = source
	return spec, nil
}

// toJSON accepts JSON as-is and converts YAML to JSON.
func toJSON(data []byte) ([]byte, error) {
	trimmed := strings.TrimSpace(string(data))
	if strings.HasPrefix(trimmed, "{") {
		return data, nil
	}
	var v any
	if err := yaml.Unmarshal(data, &v); err != nil {
		return nil, fmt.Errorf("openapi: yaml: %w", err)
	}
	v = normalizeYAML(v)
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("openapi: convert yaml: %w", err)
	}
	return b, nil
}

// normalizeYAML turns the map[any]any nodes yaml.v3 can produce into
// map[string]any so json.Marshal accepts them.
func normalizeYAML(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			t[k] = normalizeYAML(val)
		}
		return t
	case map[any]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[fmt.Sprint(k)] = normalizeYAML(val)
		}
		return out
	case []any:
		for i := range t {
			t[i] = normalizeYAML(t[i])
		}
		return t
	}
	return v
}

// baseURL resolves the server root the spec declares.
func baseURL(doc openAPIDoc) string {
	if len(doc.Servers) > 0 && doc.Servers[0].URL != "" {
		return strings.TrimRight(doc.Servers[0].URL, "/")
	}
	if doc.Host != "" {
		scheme := "https"
		if len(doc.Schemes) > 0 {
			scheme = doc.Schemes[0]
		}
		return scheme + "://" + doc.Host + strings.TrimRight(doc.BasePath, "/")
	}
	return strings.TrimRight(doc.BasePath, "/")
}

// securityNames merges operation-level and document-level security
// requirements. An empty operation-level list means "inherit"; an explicit
// empty requirement object means "no auth".
func securityNames(opRaw json.RawMessage, doc []map[string][]string) []string {
	reqs := doc
	if len(opRaw) > 0 {
		var op []map[string][]string
		if err := json.Unmarshal(opRaw, &op); err == nil {
			reqs = op // an explicit [] means "this operation needs no auth"
		}
	}
	seen := map[string]struct{}{}
	var out []string
	for _, req := range reqs {
		for name := range req {
			if _, ok := seen[name]; ok {
				continue
			}
			seen[name] = struct{}{}
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// riskNotes lists the vulnerability classes worth testing on an endpoint. It
// is guidance for the operator's test plan, derived from the endpoint's shape
// (object identifiers, request bodies, authentication), not an exploit.
func riskNotes(ep Endpoint) []string {
	var notes []string
	hasPathID := false
	for _, p := range ep.Params {
		if p.In == "path" && (strings.Contains(strings.ToLower(p.Name), "id") || p.Type == "integer") {
			hasPathID = true
		}
	}
	if hasPathID {
		notes = append(notes, "object identifier in the path: check IDOR/BOLA by substituting another tenant's id")
	}
	if len(ep.Params) > 0 {
		notes = append(notes, "parameters: check injection (SQL/NoSQL/command) and type confusion")
	}
	if len(ep.ContentType) > 0 {
		notes = append(notes, "request body: check mass assignment of privileged fields and excessive data in the response")
	}
	if len(ep.Auth) == 0 {
		notes = append(notes, "no security scheme declared: check whether authentication is actually enforced")
	} else {
		notes = append(notes, "authenticated operation: check for auth bypass and horizontal/vertical privilege escalation")
	}
	if ep.Method == "GET" {
		notes = append(notes, "read operation: compare the response against the documented schema for excessive data exposure")
	}
	return notes
}

// escapePointer escapes a path for a JSON pointer (RFC 6901).
func escapePointer(p string) string {
	return strings.ReplaceAll(strings.ReplaceAll(p, "~", "~0"), "/", "~1")
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// Targets renders the endpoints as "METHOD URL" lines under the spec's base
// URL. The caller decides what to do with them; this package never sends a
// request to a target.
func (s *Spec) Targets() []string {
	out := make([]string, 0, len(s.Endpoints))
	for _, ep := range s.Endpoints {
		line := ep.Method + " " + ep.Path
		if s.BaseURL != "" {
			line = ep.Method + " " + s.BaseURL + ep.Path
		}
		out = append(out, line)
	}
	return out
}
