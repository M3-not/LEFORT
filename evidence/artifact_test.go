package evidence

import (
	"bytes"
	"testing"
)

func TestPutGetArtifact(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	data := []byte("super-secret-value")
	hash, err := s.PutArtifact(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(hash) != 64 {
		t.Fatalf("hash = %q, want 64 hex chars", hash)
	}
	got, err := s.GetArtifact(hash)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("artifact round-trip mismatch: %q", got)
	}
}
