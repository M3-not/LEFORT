package browser

import (
	"bytes"
	"context"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"time"

	_ "image/jpeg" // register JPEG decoder for screenshots

	"github.com/Autumn-27/artex/scan"
)

// Options controls one capture.
type Options struct {
	FullPage       bool
	ViewportWidth  int
	ViewportHeight int
}

// Screenshotter renders one URL to PNG bytes. The CDP adapter and the shared
// browser tool both satisfy it.
type Screenshotter interface {
	Capture(ctx context.Context, url string, opts Options) ([]byte, error)
}

// Store persists screenshot bytes in the evidence store.
type Store interface {
	PutArtifact(data []byte) (hash string, err error)
	GetArtifact(hash string) ([]byte, error)
}

// Result is one captured screenshot.
type Result struct {
	URL          string    `json:"url"`
	Timestamp    time.Time `json:"timestamp"`
	DHash        uint64    `json:"dhash"`
	PHash        uint64    `json:"phash"`
	ArtifactHash string    `json:"artifact_hash,omitempty"`
	Width        int       `json:"width"`
	Height       int       `json:"height"`
}

// Capturer captures and fingerprints screenshots.
type Capturer struct {
	Shot      Screenshotter
	Store     Store
	Threshold int // pHash distance above which an asset is "changed" (default 8)
}

// DefaultThreshold is the default pHash distance.
const DefaultThreshold = 8

// Capture renders url, stores the PNG, and returns its perceptual hashes.
func (c *Capturer) Capture(ctx context.Context, rawURL string, opts Options) (*Result, error) {
	if c == nil || c.Shot == nil {
		return nil, fmt.Errorf("browser: no screenshotter configured")
	}
	data, err := c.Shot.Capture(ctx, rawURL, opts)
	if err != nil {
		return nil, err
	}
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("browser: decode screenshot: %w", err)
	}
	res := &Result{
		URL:       rawURL,
		Timestamp: time.Now().UTC(),
		DHash:     DHash(img, 8),
		PHash:     PHash(img, 8),
		Width:     img.Bounds().Dx(),
		Height:    img.Bounds().Dy(),
	}
	if c.Store != nil {
		if h, err := c.Store.PutArtifact(data); err == nil {
			res.ArtifactHash = h
		}
	}
	return res, nil
}

// Change is the comparison of two captures of the same asset.
type Change struct {
	Changed   bool   `json:"changed"`
	Distance  int    `json:"distance"`
	Threshold int    `json:"threshold"`
	Overlay   []byte `json:"-"`
}

// Compare flags a change when the pHash distance exceeds threshold (0 uses
// DefaultThreshold).
func Compare(prev, cur Result, threshold int) Change {
	if threshold <= 0 {
		threshold = DefaultThreshold
	}
	d := Hamming(prev.PHash, cur.PHash)
	return Change{Changed: d > threshold, Distance: d, Threshold: threshold}
}

// DiffOverlay renders a PNG highlighting pixels that differ between two
// screenshots. It is best-effort: a decode failure is returned to the caller.
func DiffOverlay(prevPNG, curPNG []byte) ([]byte, error) {
	prev, _, err := image.Decode(bytes.NewReader(prevPNG))
	if err != nil {
		return nil, fmt.Errorf("browser: decode previous screenshot: %w", err)
	}
	cur, _, err := image.Decode(bytes.NewReader(curPNG))
	if err != nil {
		return nil, fmt.Errorf("browser: decode current screenshot: %w", err)
	}
	w := min(prev.Bounds().Dx(), cur.Bounds().Dx())
	h := min(prev.Bounds().Dy(), cur.Bounds().Dy())
	out := image.NewRGBA(image.Rect(0, 0, w, h))
	pb, cb := prev.Bounds(), cur.Bounds()
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			pr, pg, pbl, _ := prev.At(pb.Min.X+x, pb.Min.Y+y).RGBA()
			cr, cg, cbl, _ := cur.At(cb.Min.X+x, cb.Min.Y+y).RGBA()
			diff := absDiff(pr, cr) + absDiff(pg, cg) + absDiff(pbl, cbl)
			if diff > 32*3 {
				out.Set(x, y, color.RGBA{R: 255, A: 255})
			} else {
				out.Set(x, y, color.RGBA{R: uint8(cr >> 8), G: uint8(cg >> 8), B: uint8(cbl >> 8), A: 255})
			}
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, out); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func absDiff(a, b uint32) uint32 {
	if a > b {
		return a - b
	}
	return b - a
}

// ChangeFinding converts a detected change into the shared scanner finding
// shape, so it flows through the same dedup and reporting pipeline.
func (r Result) ChangeFinding(prev Result, ch Change) scan.Finding {
	return scan.Finding{
		Source:      "browser",
		TemplateID:  "asset-content-changed",
		Name:        "Asset content changed",
		Severity:    "low",
		Description: fmt.Sprintf("Visual fingerprint changed (pHash distance %d > %d) since the previous capture", ch.Distance, ch.Threshold),
		Tags:        []string{"screenshot", "content-change"},
		MatchedAt:   r.URL,
		Host:        hostOf(r.URL),
		Timestamp:   r.Timestamp.Format(time.RFC3339),
		Metadata: map[string]string{
			"previous_phash": fmt.Sprintf("%016x", prev.PHash),
			"current_phash":  fmt.Sprintf("%016x", r.PHash),
			"artifact_hash":  r.ArtifactHash,
		},
	}
}
