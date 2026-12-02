package synthesize

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestGenerateFallbackTemplates(t *testing.T) {
	dir := t.TempDir()
	g := New(dir, nil)
	spec := []byte(`{"openapi":"3.0.0","info":{"title":"t","version":"1"},"paths":{"/users":{"get":{"summary":"list users","responses":{"200":{"description":"ok"}}}}}}`)
	paths, err := g.GenerateTemplates(context.Background(), spec, "inline")
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 1 {
		t.Fatalf("paths = %v", paths)
	}
	body, err := os.ReadFile(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateTemplate(body); err != nil {
		t.Fatalf("generated template invalid: %v\n%s", err, body)
	}
	if filepath.Dir(paths[0]) != filepath.Join(dir, "templates", "generated") {
		t.Fatalf("wrong output dir: %s", paths[0])
	}
}

func TestValidateTemplateRejectsEmpty(t *testing.T) {
	if err := ValidateTemplate([]byte("id: x")); err == nil {
		t.Fatal("invalid template accepted")
	}
}
