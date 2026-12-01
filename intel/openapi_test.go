package intel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const openapi3Fixture = `{
  "openapi": "3.0.3",
  "info": {"title": "Shop API", "version": "1.2.0"},
  "servers": [{"url": "https://api.shop.test/v1"}],
  "components": {"securitySchemes": {
    "bearer": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"},
    "apiKey": {"type": "apiKey", "in": "header", "name": "X-API-Key"}
  }},
  "security": [{"bearer": []}],
  "paths": {
    "/users/{id}": {
      "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "integer"}}],
      "get": {
        "operationId": "getUser",
        "summary": "Read a user",
        "tags": ["users"],
        "parameters": [{"name": "expand", "in": "query", "schema": {"type": "string"}}]
      },
      "patch": {
        "operationId": "updateUser",
        "requestBody": {"required": true, "content": {"application/json": {}}}
      }
    },
    "/public/health": {"get": {"operationId": "health", "security": []}}
  }
}`

const swagger2Fixture = `swagger: "2.0"
info:
  title: Legacy API
  version: "0.9"
host: legacy.test
basePath: /api
schemes: [https]
securityDefinitions:
  basicAuth:
    type: basic
paths:
  /orders/{orderId}:
    get:
      operationId: getOrder
      parameters:
        - name: orderId
          in: path
          required: true
          type: string
`

func TestParseSpecOpenAPI3(t *testing.T) {
	spec, err := ParseSpec([]byte(openapi3Fixture))
	if err != nil {
		t.Fatal(err)
	}
	if spec.Format != "openapi-3" || spec.Title != "Shop API" || spec.BaseURL != "https://api.shop.test/v1" {
		t.Fatalf("spec = %+v", spec)
	}
	if len(spec.Endpoints) != 3 {
		t.Fatalf("endpoints = %d, want 3", len(spec.Endpoints))
	}
	if len(spec.Auth) != 2 || spec.Auth[0].Name != "apiKey" || spec.Auth[1].Name != "bearer" {
		t.Errorf("auth = %+v, want apiKey and bearer sorted by name", spec.Auth)
	}
	var getUser, updateUser, health *Endpoint
	for i := range spec.Endpoints {
		switch spec.Endpoints[i].OperationID {
		case "getUser":
			getUser = &spec.Endpoints[i]
		case "updateUser":
			updateUser = &spec.Endpoints[i]
		case "health":
			health = &spec.Endpoints[i]
		}
	}
	if getUser == nil || updateUser == nil || health == nil {
		t.Fatalf("missing operations: %+v", spec.Endpoints)
	}
	if getUser.Method != "GET" || getUser.Path != "/users/{id}" {
		t.Errorf("getUser = %+v", getUser)
	}
	if len(getUser.Params) != 2 { // path-level + operation-level
		t.Errorf("getUser params = %+v, want the path and query parameters", getUser.Params)
	}
	if len(getUser.Auth) != 1 || getUser.Auth[0] != "bearer" {
		t.Errorf("getUser auth = %v, want the document-level bearer requirement", getUser.Auth)
	}
	if len(getUser.RiskNotes) == 0 {
		t.Error("expected risk notes for an endpoint with a path id")
	}
	if len(updateUser.ContentType) != 1 || updateUser.ContentType[0] != "application/json" {
		t.Errorf("updateUser content types = %v", updateUser.ContentType)
	}
	if len(health.Auth) != 0 {
		t.Errorf("health auth = %v, want none (explicit empty requirement)", health.Auth)
	}
	if !anyContains(health.RiskNotes, "no security scheme") {
		t.Errorf("health risk notes = %v", health.RiskNotes)
	}
	if !strings.HasPrefix(getUser.SpecPath, "/paths/~1users~1{id}/") {
		t.Errorf("spec path = %q, want an escaped JSON pointer", getUser.SpecPath)
	}
}

func TestParseSpecSwagger2YAML(t *testing.T) {
	spec, err := ParseSpec([]byte(swagger2Fixture))
	if err != nil {
		t.Fatal(err)
	}
	if spec.Format != "swagger-2" || spec.BaseURL != "https://legacy.test/api" {
		t.Fatalf("spec = %+v", spec)
	}
	if len(spec.Endpoints) != 1 {
		t.Fatalf("endpoints = %+v", spec.Endpoints)
	}
	ep := spec.Endpoints[0]
	if ep.Method != "GET" || ep.OperationID != "getOrder" || len(ep.Params) != 1 || ep.Params[0].Type != "string" {
		t.Errorf("endpoint = %+v", ep)
	}
	if len(spec.Auth) != 1 || spec.Auth[0].Type != "basic" {
		t.Errorf("auth = %+v", spec.Auth)
	}
	if got := spec.Targets(); len(got) != 1 || got[0] != "GET https://legacy.test/api/orders/{orderId}" {
		t.Errorf("targets = %v", got)
	}
}

func TestParseSpecRejectsNonAPIDocument(t *testing.T) {
	for _, body := range []string{`{"openapi":"","swagger":""}`, `{"paths":{}}`, `not: [valid`} {
		if _, err := ParseSpec([]byte(body)); err == nil {
			t.Errorf("ParseSpec(%q) accepted a non-API document", body)
		}
	}
}

func TestLoadSpecFromFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "openapi.json")
	if err := os.WriteFile(path, []byte(openapi3Fixture), 0o600); err != nil {
		t.Fatal(err)
	}
	spec, err := LoadSpec(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Source != path || len(spec.Endpoints) != 3 {
		t.Errorf("spec = %+v", spec)
	}
	if _, err := LoadSpec(t.Context(), filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("expected an error for a missing file")
	}
}

// anyContains reports whether any note contains want.
func anyContains(notes []string, want string) bool {
	for _, n := range notes {
		if strings.Contains(n, want) {
			return true
		}
	}
	return false
}
