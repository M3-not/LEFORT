package server

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"

	"github.com/M3-not/marvia/db"
	"github.com/M3-not/marvia/oob"
)

// wireOOBFindings installs the OOB hit observer: every callback that arrives for
// a token tied to a task becomes (or appends to) a candidate finding.
func (s *Server) wireOOBFindings() {
	if s == nil || s.m == nil || s.m.OOB() == nil {
		return
	}
	s.m.OOB().SetHitObserver(s.handleOOBHit)
}

// handleOOBHit turns one captured callback into a candidate finding. It is
// idempotent by correlation token: the first hit creates a pending finding, and
// later hits for the same token append evidence to it. A hit whose registration
// carries no task id is ignored (it cannot be linked to a run).
func (s *Server) handleOOBHit(reg oob.Registration, hit oob.Hit) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	taskID, err := strconv.ParseInt(strings.TrimSpace(reg.TestID), 10, 64)
	if err != nil || taskID <= 0 {
		return
	}
	purpose := strings.TrimSpace(reg.Purpose)
	if purpose == "" {
		purpose = "callback"
	}
	summary := fmt.Sprintf("Out-of-band callback received (%s)", purpose)
	name := "OOB callback: " + purpose
	evidence := formatOOBEvidence(reg, hit)
	severity := oobSeverity(purpose)

	id, created, err := s.m.pg.AddOrAppendOOBFinding(
		taskID, reg.Token, "oob-callback", name, severity, summary, evidence, "oob", nil)
	if err != nil {
		log.Printf("[oob] auto-candidate finding for token %s: %v", reg.Token, err)
		return
	}

	t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok || t == nil || t.Store == nil {
		return
	}
	kind := "oob_hit"
	if created {
		kind = "finding_created"
	}
	meta, _ := json.Marshal(map[string]any{
		"oob_token":  reg.Token,
		"finding_id": id,
		"source_ip":  hit.SourceIP,
		"method":     hit.Method,
		"path":       hit.Path,
		"purpose":    purpose,
	})
	a := db.Activity{Worker: "oob", Kind: kind, Summary: summary, Detail: evidence, Metadata: meta}
	if aid, aerr := t.Store.AppendActivity(a); aerr == nil {
		a.ID = aid
		s.engine.Broadcaster().Publish(t.ID, a)
		s.engine.touch(t.ID)
	}
}

// oobSeverity picks a conservative severity for the candidate. An
// out-of-band callback proves the target reached an attacker-controlled
// endpoint, which is medium by default and high for the classes where that is
// usually direct impact.
func oobSeverity(purpose string) string {
	p := strings.ToLower(purpose)
	for _, high := range []string{"deser", "grpc", "jku", "x5u", "ssrf", "rce", "ssti"} {
		if strings.Contains(p, high) {
			return db.SeverityHigh
		}
	}
	return db.SeverityMedium
}

// formatOOBEvidence renders a human-readable evidence block for the finding.
func formatOOBEvidence(reg oob.Registration, hit oob.Hit) string {
	var b strings.Builder
	fmt.Fprintf(&b, "**Out-of-band callback**\n\n")
	fmt.Fprintf(&b, "- Token: `%s`\n", reg.Token)
	if reg.Purpose != "" {
		fmt.Fprintf(&b, "- Purpose: %s\n", reg.Purpose)
	}
	fmt.Fprintf(&b, "- Received: %s\n", hit.ReceivedAt.UTC().Format("2006-01-02T15:04:05Z"))
	fmt.Fprintf(&b, "- Source IP: %s\n", hit.SourceIP)
	fmt.Fprintf(&b, "- Request: %s %s", hit.Method, hit.Path)
	if hit.Query != "" {
		fmt.Fprintf(&b, "?%s", hit.Query)
	}
	b.WriteString("\n")
	if len(hit.Headers) > 0 {
		b.WriteString("- Headers:\n")
		for k, vs := range hit.Headers {
			fmt.Fprintf(&b, "  - %s: %s\n", k, strings.Join(vs, ", "))
		}
	}
	if len(hit.Body) > 0 {
		body := strings.ToValidUTF8(string(hit.Body), "\uFFFD")
		if len(body) > 2048 {
			body = body[:2048] + "…"
		}
		fmt.Fprintf(&b, "- Body:\n```\n%s\n```\n", body)
		if hit.BodyTruncated {
			b.WriteString("- (body truncated at capture)\n")
		}
	}
	return b.String()
}
