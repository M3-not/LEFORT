// Package browser captures screenshots of enumerated web assets, stores them in
// the evidence store, and computes perceptual hashes so a changed asset can be
// detected across runs.
package browser

import (
	"image"
	"math"
	"sort"
)

// DHash returns a difference hash of img. size is the width in pixels (8 gives a
// 64-bit hash).
func DHash(img image.Image, size int) uint64 {
	if size <= 0 {
		size = 8
	}
	gray := resizeGray(img, size+1, size)
	var h uint64
	bit := 0
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			if gray[y*(size+1)+x] > gray[y*(size+1)+x+1] {
				h |= 1 << bit
			}
			bit++
		}
	}
	return h
}

// PHash returns a DCT-based perceptual hash. size is the low-frequency grid
// (8 gives a 64-bit hash).
func PHash(img image.Image, size int) uint64 {
	if size <= 0 {
		size = 8
	}
	const n = 32
	gray := resizeGray(img, n, n)
	// Precompute the DCT-II cosine table.
	var cos [n][n]float64
	for i := 0; i < n; i++ {
		for x := 0; x < n; x++ {
			cos[i][x] = math.Cos(float64((2*x+1)*i) * math.Pi / (2 * n))
		}
	}
	var dct [n][n]float64
	for u := 0; u < size; u++ {
		for v := 0; v < size; v++ {
			var sum float64
			for x := 0; x < n; x++ {
				for y := 0; y < n; y++ {
					sum += float64(gray[x*n+y]) * cos[u][x] * cos[v][y]
				}
			}
			dct[u][v] = sum
		}
	}
	var vals []float64
	for u := 0; u < size; u++ {
		for v := 0; v < size; v++ {
			if u == 0 && v == 0 {
				continue
			}
			vals = append(vals, dct[u][v])
		}
	}
	median := medianFloat(vals)
	var h uint64
	bit := 0
	for u := 0; u < size; u++ {
		for v := 0; v < size; v++ {
			if u == 0 && v == 0 {
				continue
			}
			if dct[u][v] > median {
				h |= 1 << bit
			}
			bit++
		}
	}
	return h
}

// Hamming returns the number of differing bits between two hashes.
func Hamming(a, b uint64) int {
	x := a ^ b
	n := 0
	for x != 0 {
		n += int(x & 1)
		x >>= 1
	}
	return n
}

func resizeGray(img image.Image, w, h int) []uint8 {
	out := make([]uint8, w*h)
	b := img.Bounds()
	sw, sh := b.Dx(), b.Dy()
	if sw == 0 || sh == 0 {
		return out
	}
	for y := 0; y < h; y++ {
		sy := b.Min.Y + y*sh/h
		for x := 0; x < w; x++ {
			sx := b.Min.X + x*sw/w
			r, g, bl, _ := img.At(sx, sy).RGBA()
			// Rec. 601 luma.
			out[y*w+x] = uint8((299*int(r>>8) + 587*int(g>>8) + 114*int(bl>>8)) / 1000)
		}
	}
	return out
}

func medianFloat(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	cp := append([]float64(nil), v...)
	sort.Float64s(cp)
	return cp[len(cp)/2]
}
