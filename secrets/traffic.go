package secrets

import (
	"context"
	"io"
	"strings"

	"github.com/Autumn-27/artex/traffic"
)

// ArtifactStore persists the full secret value in the local evidence store.
// evidence.Store satisfies it through PutArtifact.
type ArtifactStore interface {
	PutArtifact(data []byte) (hash string, err error)
}

// FindingSink receives one match and the artifact hash holding its full value
// ("" when no artifact store was supplied).
type FindingSink func(Match, string)

// DefaultMaxBody caps how much of one response body is scanned.
const DefaultMaxBody = 1 << 20

// ScanTraffic walks the captured exchanges and scans every textual response
// body plus the request URL (for basic-auth credentials). The full secret is
// written to artifacts; sink only ever receives the redacted Match.
func (s *Scanner) ScanTraffic(ctx context.Context, tr *traffic.Traffic, artifacts ArtifactStore, maxBody int64, sink FindingSink) error {
	if tr == nil {
		return nil
	}
	if maxBody <= 0 {
		maxBody = DefaultMaxBody
	}
	const pageSize = 200
	for page := 0; ; page++ {
		rows, total, err := tr.Page(traffic.PageQuery{}, page, pageSize)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return nil
		}
		var ids []string
		for _, m := range rows {
			if m.RespLen > 0 || m.URL != "" {
				ids = append(ids, m.ID)
			}
		}
		if len(ids) > 0 {
			err := tr.ReadEvidence(ctx, ids, func(e traffic.EvidenceExchange) error {
				s.scanExchange(e, artifacts, maxBody, sink)
				return nil
			})
			if err != nil {
				return err
			}
		}
		if (page+1)*pageSize >= total {
			return nil
		}
	}
}

func (s *Scanner) scanExchange(e traffic.EvidenceExchange, artifacts ArtifactStore, maxBody int64, sink FindingSink) {
	if sink == nil {
		return
	}
	emit := func(m Match) {
		hash := ""
		if artifacts != nil && m.Value != "" {
			if h, err := artifacts.PutArtifact([]byte(m.Value)); err == nil {
				hash = h
			}
		}
		sink(m, hash)
	}
	// URL-level credentials (basic auth).
	for _, m := range s.ScanText(e.URL, "url", e.URL) {
		emit(m)
	}
	if e.Response == nil {
		return
	}
	body, err := io.ReadAll(io.LimitReader(e.Response, maxBody))
	if err != nil || len(body) == 0 {
		return
	}
	if !textual(e.ContentType, body) {
		return
	}
	for _, m := range s.ScanText(e.URL, "body", string(body)) {
		emit(m)
	}
}

func textual(contentType string, body []byte) bool {
	ct := strings.ToLower(contentType)
	for _, want := range []string{"text/", "javascript", "json", "xml", "html", "ecmascript"} {
		if strings.Contains(ct, want) {
			return true
		}
	}
	if ct != "" {
		return false
	}
	// No content type: accept if the first bytes look like text.
	for _, b := range body {
		if b == 0 {
			return false
		}
	}
	return true
}
