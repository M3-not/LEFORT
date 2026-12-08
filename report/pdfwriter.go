package report

import (
	"bytes"
	"fmt"
	"strings"
)

// A minimal PDF 1.4 writer for text reports.
//
// The repository had no PDF dependency, and the maintained pure-Go option
// (github.com/go-pdf/fpdf) self-retracts its latest release. Rather than pin a
// retracted module or an archived fork, this file emits the small subset of
// PDF a report needs: pages, the three standard Helvetica/Courier fonts, text,
// rules and filled table cells. It uses only the standard 14 fonts, so nothing
// is embedded and the output opens in any viewer.
//
// Text is written in WinAnsiEncoding, which covers Latin-1. Runes outside that
// range become '?': a report that renders the wrong glyph is worse than one
// that admits it cannot show a character.

const (
	pdfPageWidth  = 595.28 // A4, points
	pdfPageHeight = 841.89
	pdfMargin     = 46.0
	pdfBottom     = 60.0
)

// Helvetica advance widths (1/1000 em) for ASCII 32..126. Bold uses the same
// table: the small difference only affects wrapping, never correctness.
var helveticaWidths = [95]int{
	278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
	556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
	1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
	667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
	333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556,
	556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
}

// pdfDoc accumulates pages of content-stream operators.
type pdfDoc struct {
	pages  [][]byte
	cur    *bytes.Buffer
	y      float64 // distance from the top of the page
	title  string
	header string
}

func newPDFDoc(title, header string) *pdfDoc {
	d := &pdfDoc{title: title, header: header}
	d.addPage()
	return d
}

// addPage starts a new page and draws the running header.
func (d *pdfDoc) addPage() {
	if d.cur != nil {
		d.pages = append(d.pages, d.cur.Bytes())
	}
	d.cur = &bytes.Buffer{}
	d.y = pdfMargin
	if len(d.pages) > 0 && d.header != "" {
		d.textAt(pdfMargin, d.y, 8, false, "F1", 0.45, d.header)
		d.y += 12
		d.rule(pdfMargin, d.y, pdfPageWidth-2*pdfMargin, 0.4, 0.8)
		d.y += 10
	}
}

// finish closes the current page.
func (d *pdfDoc) finish() {
	if d.cur != nil {
		d.pages = append(d.pages, d.cur.Bytes())
		d.cur = nil
	}
}

// need ensures h points of vertical space remain, adding a page otherwise.
func (d *pdfDoc) need(h float64) {
	if d.y+h > pdfPageHeight-pdfBottom {
		d.addPage()
	}
}

// textAt writes one line at absolute coordinates (top-left origin).
func (d *pdfDoc) textAt(x, y, size float64, bold bool, font string, gray float64, text string) {
	if font == "" {
		font = "F1"
		if bold {
			font = "F2"
		}
	}
	fmt.Fprintf(d.cur, "BT /%s %.2f Tf %.3f g 1 0 0 1 %.2f %.2f Tm (%s) Tj ET\n",
		font, size, gray, x, pdfPageHeight-y-size, escapePDF(text))
}

// rule draws a horizontal line.
func (d *pdfDoc) rule(x, y, w, thickness, gray float64) {
	fmt.Fprintf(d.cur, "%.3f g %.2f w %.2f %.2f m %.2f %.2f l S\n",
		gray, thickness, x, pdfPageHeight-y, x+w, pdfPageHeight-y)
}

// fill draws a filled rectangle (used for severity badges and table headers).
func (d *pdfDoc) fill(x, y, w, h float64, gray float64) {
	fmt.Fprintf(d.cur, "%.3f g %.2f %.2f %.2f %.2f re f\n", gray, x, pdfPageHeight-y-h, w, h)
}

// textWidth returns the rendered width of s at size points.
func textWidth(s string, size float64) float64 {
	total := 0
	for _, r := range s {
		if r >= 32 && r <= 126 {
			total += helveticaWidths[int(r)-32]
		} else {
			total += 556
		}
	}
	return float64(total) * size / 1000
}

// wrap breaks s into lines no wider than maxWidth points. Explicit newlines
// are honoured, and a single word longer than the line is hard-split so a URL
// cannot run off the page.
func wrap(s string, size, maxWidth float64) []string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		para = strings.TrimRight(para, " \t\r")
		if para == "" {
			out = append(out, "")
			continue
		}
		words := strings.Fields(para)
		line := ""
		for _, w := range words {
			cand := w
			if line != "" {
				cand = line + " " + w
			}
			if textWidth(cand, size) <= maxWidth {
				line = cand
				continue
			}
			if line != "" {
				out = append(out, line)
			}
			// Hard-split a word that is wider than the whole line.
			for textWidth(w, size) > maxWidth {
				cut := 1
				for cut < len(w) && textWidth(w[:cut+1], size) <= maxWidth {
					cut++
				}
				out = append(out, w[:cut])
				w = w[cut:]
			}
			line = w
		}
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

// heading writes a section heading.
func (d *pdfDoc) heading(text string, level int) {
	size := 15.0
	if level > 1 {
		size = 11.5
	}
	d.need(size + 22)
	if d.y > pdfMargin+60 {
		d.y += 8
	}
	d.textAt(pdfMargin, d.y, size, true, "F2", 0.05, text)
	d.y += size + 6
	d.rule(pdfMargin, d.y, pdfPageWidth-2*pdfMargin, 0.8, 0.55)
	d.y += 10
}

// paragraph writes wrapped body text.
func (d *pdfDoc) paragraph(text string) {
	if strings.TrimSpace(text) == "" {
		return
	}
	const size = 9.5
	lines := wrap(text, size, pdfPageWidth-2*pdfMargin)
	for _, line := range lines {
		d.need(size + 4)
		d.textAt(pdfMargin, d.y, size, false, "F1", 0.1, line)
		d.y += size + 3.2
	}
	d.y += 3
}

// bullet writes one bullet line (with wrapped continuation).
func (d *pdfDoc) bullet(text string) {
	const size = 9.5
	indent := 12.0
	lines := wrap(text, size, pdfPageWidth-2*pdfMargin-indent)
	for i, line := range lines {
		d.need(size + 4)
		if i == 0 {
			d.textAt(pdfMargin, d.y, size, false, "F1", 0.1, "•")
		}
		d.textAt(pdfMargin+indent, d.y, size, false, "F1", 0.1, line)
		d.y += size + 3.2
	}
}

// keyValue writes a bold label followed by its value on one wrapped block.
func (d *pdfDoc) keyValue(label, value string) {
	if strings.TrimSpace(value) == "" {
		return
	}
	const size = 9.5
	labelW := textWidth(label+": ", size)
	lines := wrap(value, size, pdfPageWidth-2*pdfMargin-labelW)
	if len(lines) == 0 {
		return
	}
	d.need(size + 4)
	d.textAt(pdfMargin, d.y, size, true, "F2", 0.15, label+":")
	for i, line := range lines {
		if i > 0 {
			d.need(size + 4)
			d.y += size + 3.2
		}
		d.textAt(pdfMargin+labelW, d.y, size, false, "F1", 0.1, line)
	}
	d.y += size + 4
}

// mono writes preformatted text in Courier, preserving indentation.
func (d *pdfDoc) mono(text string) {
	const size = 7.5
	for _, raw := range strings.Split(text, "\n") {
		line := raw
		for textWidth(line, size) > pdfPageWidth-2*pdfMargin && len(line) > 1 {
			cut := len(line) - 1
			for cut > 1 && textWidth(line[:cut], size) > pdfPageWidth-2*pdfMargin {
				cut--
			}
			d.need(size + 3)
			d.textAt(pdfMargin, d.y, size, false, "F3", 0.2, line[:cut])
			d.y += size + 2.6
			line = line[cut:]
		}
		d.need(size + 3)
		d.textAt(pdfMargin, d.y, size, false, "F3", 0.2, line)
		d.y += size + 2.6
	}
	d.y += 4
}

// table draws a header row and its rows, wrapping cells to their column
// widths and repeating the header when a table crosses a page.
func (d *pdfDoc) table(headers []string, widths []float64, rows [][]string) {
	const size = 8.5
	const pad = 4.0
	rowH := func(cells []string) float64 {
		lines := 1
		for i, c := range cells {
			if i >= len(widths) {
				break
			}
			if n := len(wrap(c, size, widths[i]-2*pad)); n > lines {
				lines = n
			}
		}
		return float64(lines)*(size+2.4) + 2*pad - 2
	}
	drawHeader := func() {
		d.need(size + 2*pad + 6)
		d.fill(pdfMargin, d.y, sum(widths), size+2*pad, 0.88)
		x := pdfMargin
		for i, h := range headers {
			if i >= len(widths) {
				break
			}
			d.textAt(x+pad, d.y+pad-1, size, true, "F2", 0.1, h)
			x += widths[i]
		}
		d.y += size + 2*pad
	}
	drawHeader()
	for _, row := range rows {
		h := rowH(row)
		if d.y+h > pdfPageHeight-pdfBottom {
			d.addPage()
			drawHeader()
			h = rowH(row)
		}
		x := pdfMargin
		for i, cell := range row {
			if i >= len(widths) {
				break
			}
			lines := wrap(cell, size, widths[i]-2*pad)
			for j, line := range lines {
				d.textAt(x+pad, d.y+pad+float64(j)*(size+2.4), size, false, "F1", 0.12, line)
			}
			x += widths[i]
		}
		d.y += h
		d.rule(pdfMargin, d.y, sum(widths), 0.3, 0.82)
		d.y += 2
	}
	d.y += 6
}

func sum(v []float64) float64 {
	t := 0.0
	for _, x := range v {
		t += x
	}
	return t
}

// escapePDF escapes a string for a PDF literal and transliterates runes the
// standard fonts cannot render.
func escapePDF(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '(' || r == ')' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r < 32:
			b.WriteByte(' ')
		case r > 255:
			b.WriteByte('?')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// bytes assembles the PDF file.
func (d *pdfDoc) bytes() []byte {
	d.finish()
	var out bytes.Buffer
	offsets := map[int]int{}
	obj := func(n int, body string) {
		offsets[n] = out.Len()
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", n, body)
	}

	out.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	const (
		catalogObj = 1
		pagesObj   = 2
		fontF1     = 3
		fontF2     = 4
		fontF3     = 5
		firstPage  = 6
	)
	pageObjs := make([]int, len(d.pages))
	for i := range d.pages {
		pageObjs[i] = firstPage + i
	}
	contentObj := func(i int) int { return firstPage + len(d.pages) + i }

	var kids strings.Builder
	for _, n := range pageObjs {
		fmt.Fprintf(&kids, "%d 0 R ", n)
	}
	obj(catalogObj, fmt.Sprintf("<< /Type /Catalog /Pages %d 0 R >>", pagesObj))
	obj(pagesObj, fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.TrimSpace(kids.String()), len(d.pages)))
	obj(fontF1, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
	obj(fontF2, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
	obj(fontF3, "<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")

	for i, page := range d.pages {
		obj(pageObjs[i], fmt.Sprintf(
			"<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %.2f %.2f] /Resources << /Font << /F1 %d 0 R /F2 %d 0 R /F3 %d 0 R >> >> /Contents %d 0 R >>",
			pagesObj, pdfPageWidth, pdfPageHeight, fontF1, fontF2, fontF3, contentObj(i)))
		body := page
		obj(contentObj(i), fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(body), body))
	}

	xref := out.Len()
	total := firstPage + 2*len(d.pages)
	fmt.Fprintf(&out, "xref\n0 %d\n", total)
	out.WriteString("0000000000 65535 f \n")
	for n := 1; n < total; n++ {
		fmt.Fprintf(&out, "%010d 00000 n \n", offsets[n])
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root %d 0 R /Info << /Title (%s) /Producer (MARVIA) >> >>\nstartxref\n%d\n%%%%EOF\n",
		total, catalogObj, escapePDF(d.title), xref)
	return out.Bytes()
}
