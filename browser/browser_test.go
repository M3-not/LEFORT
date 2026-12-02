package browser

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"testing"
)

func makePNG(t *testing.T, pattern bool) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 32, 32))
	for y := 0; y < 32; y++ {
		for x := 0; x < 32; x++ {
			if pattern && x%2 == 0 {
				img.Set(x, y, color.RGBA{R: 255, A: 255})
			} else {
				img.Set(x, y, color.RGBA{R: 20, G: 20, B: 20, A: 255})
			}
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func decode(t *testing.T, data []byte) image.Image {
	t.Helper()
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	return img
}

func TestDHash(t *testing.T) {
	a := decode(t, makePNG(t, true))
	b := decode(t, makePNG(t, false))
	if DHash(a, 8) != DHash(a, 8) {
		t.Fatal("DHash is not deterministic")
	}
	if Hamming(DHash(a, 8), DHash(b, 8)) == 0 {
		t.Fatal("different images produced the same dHash")
	}
}

func TestPHash(t *testing.T) {
	a := decode(t, makePNG(t, true))
	b := decode(t, makePNG(t, false))
	if PHash(a, 8) != PHash(a, 8) {
		t.Fatal("PHash is not deterministic")
	}
	if Hamming(PHash(a, 8), PHash(b, 8)) == 0 {
		t.Fatal("different images produced the same pHash")
	}
}

func TestCompareThreshold(t *testing.T) {
	a := Result{PHash: 0}
	b := Result{PHash: 0b1111}
	if ch := Compare(a, b, 8); ch.Changed {
		t.Fatalf("distance 4 should not exceed threshold 8: %+v", ch)
	}
	if ch := Compare(a, b, 2); !ch.Changed {
		t.Fatalf("distance 4 should exceed threshold 2: %+v", ch)
	}
}

func TestDiffOverlay(t *testing.T) {
	out, err := DiffOverlay(makePNG(t, true), makePNG(t, false))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := image.Decode(bytes.NewReader(out)); err != nil {
		t.Fatalf("overlay is not a valid image: %v", err)
	}
}

type fakeShot struct{ data []byte }

func (f fakeShot) Capture(context.Context, string, Options) ([]byte, error) { return f.data, nil }

type memStore struct{ m map[string][]byte }

func (s *memStore) PutArtifact(data []byte) (string, error) {
	if s.m == nil {
		s.m = map[string][]byte{}
	}
	h := "h" + string(rune('a'+len(s.m)))
	s.m[h] = data
	return h, nil
}

func (s *memStore) GetArtifact(hash string) ([]byte, error) { return s.m[hash], nil }

func TestCapturer(t *testing.T) {
	store := &memStore{}
	c := &Capturer{Shot: fakeShot{data: makePNG(t, true)}, Store: store}
	res, err := c.Capture(context.Background(), "https://example.test", Options{FullPage: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Width != 32 || res.Height != 32 || res.ArtifactHash == "" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if _, ok := store.m[res.ArtifactHash]; !ok {
		t.Fatal("screenshot was not stored")
	}
}

type fakeCDP struct{ png []byte }

func (f fakeCDP) Call(_ context.Context, _ string, method string, _ any) (json.RawMessage, error) {
	switch method {
	case "Page.navigate":
		return json.RawMessage(`{}`), nil
	case "Page.captureScreenshot":
		return json.Marshal(map[string]string{"data": base64.StdEncoding.EncodeToString(f.png)})
	default:
		return json.RawMessage(`{}`), nil
	}
}

func TestCDPScreenshotter(t *testing.T) {
	shot := &CDPScreenshotter{Caller: fakeCDP{png: makePNG(t, true)}, SessionID: "s"}
	data, err := shot.Capture(context.Background(), "https://example.test", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(data) == 0 {
		t.Fatal("empty screenshot")
	}
}
