package server

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"time"

	"github.com/M3-not/marvia/db"
	"github.com/M3-not/marvia/oob"
	"github.com/M3-not/marvia/traffic"
)

// Demo engagement seeding. Everything it creates is tagged so DELETE can remove
// exactly the demo records and never touch operator data:
//   - task descriptions and names start with "[DEMO]";
//   - the company is named "[DEMO] Acme Corporation";
//   - rewrite rules are named "[DEMO] ...";
//   - RSI lessons use a "[DEMO] ..." cue and a demo- prefixed dedupe key;
//   - sample traffic is recorded against demo.marvia.local.
//
// Seeding makes zero outbound network connections: the OOB "hit" is simulated
// in-process against the callback handler, and traffic is recorded locally.

const (
	demoTag         = "[DEMO]"
	demoCompanyName = "[DEMO] Acme Corporation"
	demoHost        = "demo.marvia.local"
)

// demoSeed creates the idempotent demo engagement.
func (s *Server) demoSeed(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	tasks, err := pg.ListTasks()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var existing []string
	for _, t := range tasks {
		if isDemoTask(t.Description) {
			existing = append(existing, strconv.FormatInt(t.ID, 10))
		}
	}
	if len(existing) > 0 {
		writeJSON(w, 200, map[string]any{"seeded": true, "already": true, "task_ids": existing})
		return
	}

	companyID, _, err := pg.Companies().UpsertCompany(demoCompanyName, "")
	if err != nil {
		writeErr(w, 500, "create demo company: "+err.Error())
		return
	}

	initial, err := pg.CreateTaskWithOptions(demoTag+" Initial Assessment", "Assess the demo web application for common web vulnerabilities.", db.TaskCreateOptions{
		Name:       demoTag + " Initial Assessment",
		CompanyIDs: []int64{companyID},
	})
	if err != nil {
		writeErr(w, 500, "create demo task: "+err.Error())
		return
	}
	retest, err := pg.CreateTaskWithOptions(demoTag+" Retest Verification", "Re-test the demo findings after remediation.", db.TaskCreateOptions{
		Name:       demoTag + " Retest Verification",
		CompanyIDs: []int64{companyID},
	})
	if err != nil {
		writeErr(w, 500, "create demo retest task: "+err.Error())
		return
	}

	if err := s.seedDemoGraph(pg, initial); err != nil {
		log.Printf("[demo] graph: %v", err)
	}
	if err := s.seedDemoGraph(pg, retest); err != nil {
		log.Printf("[demo] graph: %v", err)
	}

	// Initial run: SQLi (critical), XSS (high), headers (medium), errors (low).
	// Each finding is written both as an exploration finding node (so the task
	// Findings tab and the task Report show it) and as a standalone findings row
	// (so the global Findings page, Run Diff and exports show it).
	sqli := s.seedDemoFinding(pg, initial, "sql-injection", "SQL injection in login form", db.SeverityCritical,
		"The login endpoint concatenates the username into the SQL query.", "POST /login username=admin' OR '1'='1 returns a session.")
	xss := s.seedDemoFinding(pg, initial, "xss", "Reflected XSS in search", db.SeverityHigh,
		"The q parameter is reflected without encoding.", "GET /search?q=<script>alert(1)</script>")
	_ = s.seedDemoFinding(pg, initial, "security-headers", "Missing security headers", db.SeverityMedium,
		"Content-Security-Policy and X-Frame-Options are absent.", "Response headers inspected.")
	_ = s.seedDemoFinding(pg, initial, "info-disclosure", "Verbose error pages", db.SeverityLow,
		"Stack traces are returned on malformed input.", "GET /api/items/abc returns a stack trace.")

	// Retest run: XSS persists, SQLi is fixed (absent), plus one new finding.
	xss2 := s.seedDemoFinding(pg, retest, "xss", "Reflected XSS in search", db.SeverityHigh,
		"The q parameter is still reflected without encoding after remediation.", "GET /search?q=<script>alert(1)</script> still executes.")
	_ = s.seedDemoFinding(pg, retest, "open-redirect", "Open redirect on /out", db.SeverityMedium,
		"The next parameter allows an arbitrary redirect target.", "GET /out?next=https://evil.example redirects off-site.")

	ctx := r.Context()
	if sqli > 0 {
		_ = pg.UpsertFindingEnrichment(ctx, db.FindingEnrichment{
			FindingID: sqli, CVEID: "CVE-2024-0001", CVSSScore: 9.8, CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			Severity: db.SeverityCritical, CWE: "CWE-89", AttackTactic: "Initial Access", AttackTacticID: "TA0001",
			AttackTechnique: "Exploit Public-Facing Application", AttackTechniqueID: "T1190", KillChainStage: "exploitation",
			Confidence: "high", State: "heuristic", NVDStatus: "ok", Description: "SQL injection in the login form.",
		})
	}
	if xss > 0 {
		_ = pg.UpsertFindingEnrichment(ctx, db.FindingEnrichment{
			FindingID: xss, CVEID: "CVE-2024-0002", CVSSScore: 6.1, CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
			Severity: db.SeverityHigh, CWE: "CWE-79", AttackTactic: "Execution", AttackTacticID: "TA0002",
			AttackTechnique: "User Execution", AttackTechniqueID: "T1204", KillChainStage: "exploitation",
			Confidence: "high", State: "heuristic", NVDStatus: "ok", Description: "Reflected cross-site scripting.",
		})
	}
	// One retested finding with a reproduced verdict.
	if xss2 > 0 {
		_, _ = pg.Exec(`INSERT INTO finding_retests
			(finding_id, status, verdict, notes, snapshot, summary, evidence, finished_at)
			VALUES ($1, 'completed', 'reproduced', $2, '{}'::jsonb, $3, $4, now())`,
			xss2, "demo retest", "Still reproducible after remediation.",
			"Re-ran GET /search?q=<script>alert(1)</script>; the payload executed.")
	}

	s.seedDemoActivity(pg, initial)
	s.seedDemoActivity(pg, retest)
	s.seedDemoTraffic()
	s.seedDemoRewriteRule(pg)
	s.seedDemoLesson(pg, companyID)

	// Demo runs are finished; mark them terminal so the scheduler never runs them.
	_ = pg.SetStatus(initial.ID, "done")
	_ = pg.SetStatus(retest.ID, "done")

	// Register them in memory so the task list and detail views show them.
	s.m.LoadExisting()

	// Simulate two OOB callbacks for the initial task: the first creates the
	// candidate finding, the second must append evidence to the same finding.
	s.seedDemoOOBHit(initial.ID)

	writeJSON(w, 200, map[string]any{
		"seeded":         true,
		"already":        false,
		"company_id":     companyID,
		"initial_task":   initial.ID,
		"retest_task":    retest.ID,
		"task_ids":       []string{strconv.FormatInt(initial.ID, 10), strconv.FormatInt(retest.ID, 10)},
		"findings_count": 6,
	})
}

// demoClear removes only the [DEMO]-tagged records.
func (s *Server) demoClear(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	tasks, err := pg.ListTasks()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var deletedTasks int
	for _, t := range tasks {
		if !isDemoTask(t.Description) {
			continue
		}
		if _, err := pg.DeleteTaskCascade(t.ID, false, true); err != nil {
			log.Printf("[demo] delete task %d: %v", t.ID, err)
			continue
		}
		s.m.forgetTask(strconv.FormatInt(t.ID, 10), t.ID)
		deletedTasks++
	}
	if c, err := pg.Companies().GetCompanyByName(demoCompanyName); err == nil && c != nil {
		_ = pg.Companies().DeleteCompany(c.ID)
	}
	if rules, err := pg.ListTrafficRewriteRules(); err == nil {
		for _, rule := range rules {
			if strings.HasPrefix(rule.Name, demoTag) {
				_ = pg.DeleteTrafficRewriteRule(rule.ID)
			}
		}
	}
	_, _ = pg.Exec(`DELETE FROM rsi_lessons WHERE dedupe_key LIKE 'demo-%'`)
	if tr := s.m.Traffic(); tr != nil {
		_, _ = tr.DeleteHost(demoHost)
	}
	writeJSON(w, 200, map[string]any{"cleared": true, "tasks_deleted": deletedTasks})
}

func isDemoTask(description string) bool {
	return strings.HasPrefix(strings.TrimSpace(description), demoTag)
}

// seedDemoGraph writes a small goals/intents/facts graph for a demo task.
func (s *Server) seedDemoGraph(pg *db.DB, task *db.Task) error {
	store := pg.Exploration(task.ExplorationID)
	if store == nil {
		return fmt.Errorf("no exploration for task %d", task.ID)
	}
	if _, err := store.AddGoal(map[string]any{"goal": "Map the demo application surface", "status": "achieved"}, "planner"); err != nil {
		return err
	}
	if _, err := store.AddGoal(map[string]any{"goal": "Find and confirm exploitable vulnerabilities", "status": "achieved"}, "planner"); err != nil {
		return err
	}
	if _, err := store.AddIntent(map[string]any{"summary": "Enumerate endpoints and parameters", "state": "done"}, 5, nil, "planner"); err != nil {
		return err
	}
	if _, err := store.AddIntent(map[string]any{"summary": "Probe login and search for injection", "state": "done"}, 5, nil, "planner"); err != nil {
		return err
	}
	for _, fact := range []string{
		"The application exposes /login, /search and /api/items.",
		"The login form is vulnerable to SQL injection.",
		"The search parameter reflects unencoded input.",
	} {
		if _, err := store.AddNode("fact", map[string]any{"summary": fact}, 5, "confirmed", "worker", nil); err != nil {
			return err
		}
	}
	return nil
}

// seedDemoFinding writes one demo finding as both an exploration finding node
// (task Findings tab + task Report) and a standalone findings row (global
// Findings page, Run Diff, exports). It returns the findings-row id.
func (s *Server) seedDemoFinding(pg *db.DB, task *db.Task, vulnclass, name, severity, summary, evidence string) int64 {
	var nodeID int64
	if store := pg.Exploration(task.ExplorationID); store != nil {
		payload := map[string]any{
			"vulnclass": vulnclass, "name": name, "severity": severity, "summary": summary,
			"evidence": map[string]any{"by": "worker", "poc": evidence},
		}
		if id, err := store.AddNode("finding", payload, 8, "confirmed", "worker", nil); err == nil {
			nodeID = id
		} else {
			log.Printf("[demo] finding node %q: %v", name, err)
		}
	}
	id, err := pg.AddFinding(task.ID, nodeID, vulnclass, name, severity, summary, evidence, "worker", nil)
	if err != nil {
		log.Printf("[demo] finding %q: %v", name, err)
		return 0
	}
	return id
}

// seedDemoActivity writes a few timeline rows, including a token-usage result
// row so the budget/outcome cards show realistic numbers.
func (s *Server) seedDemoActivity(pg *db.DB, task *db.Task) {
	store := pg.Exploration(task.ExplorationID)
	if store == nil {
		return
	}
	_, _ = store.AppendActivity(db.Activity{Worker: "planner", Kind: "text", Summary: "Planner round: emitted 2 intents"})
	_, _ = store.AppendActivity(db.Activity{Worker: "worker", Kind: "tool_use", Tool: "http_request", Summary: "GET /login"})
	in, out := 1200, 350
	_, _ = store.AppendActivity(db.Activity{Worker: "worker", Kind: "result", Summary: "Intent completed: login injection confirmed", InputTokens: &in, OutputTokens: &out})
}

func (s *Server) seedDemoTraffic() {
	tr := s.m.Traffic()
	if tr == nil {
		return
	}
	for _, ex := range []traffic.ExternalExchange{
		{Method: "GET", URL: "https://" + demoHost + "/login", Status: 200,
			ResponseHeaders: map[string]string{"content-type": "text/html"}, ResponseBody: "<form action=/login method=post>"},
		{Method: "POST", URL: "https://" + demoHost + "/login", Status: 302,
			RequestHeaders: map[string]string{"content-type": "application/x-www-form-urlencoded"},
			RequestBody:    "username=admin'%20OR%20'1'='1&password=x", ResponseHeaders: map[string]string{"location": "/dashboard"}},
		{Method: "GET", URL: "https://" + demoHost + "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", Status: 200,
			ResponseHeaders: map[string]string{"content-type": "text/html"}, ResponseBody: "<script>alert(1)</script>"},
	} {
		if err := tr.RecordExternal(ex); err != nil {
			log.Printf("[demo] traffic: %v", err)
		}
	}
}

func (s *Server) seedDemoRewriteRule(pg *db.DB) {
	matchers, _ := json.Marshal(map[string]any{"host": demoHost, "methods": []string{"GET"}})
	actions, _ := json.Marshal([]map[string]any{{"type": "set_header", "name": "X-Demo", "value": "1"}})
	_, err := pg.CreateTrafficRewriteRule(db.TrafficRewriteRule{
		Name: demoTag + " Add demo header", Enabled: false, Phase: "request", Priority: 10,
		Matchers: matchers, Actions: actions, Note: demoTag + " disabled sample rule (never alters real traffic)",
	})
	if err != nil {
		log.Printf("[demo] rewrite rule: %v", err)
	}
}

func (s *Server) seedDemoLesson(pg *db.DB, companyID int64) {
	_, err := pg.Exec(`INSERT INTO rsi_lessons (dedupe_key, kind, cue, action, company_id, status)
		VALUES ('demo-sqli-login', 'positive', $1, $2, $3, 'adopted')
		ON CONFLICT (dedupe_key) DO NOTHING`,
		demoTag+" Login forms backed by a SQL database", "Test the username field with a boolean-based payload before deeper injection.", companyID)
	if err != nil {
		log.Printf("[demo] lesson: %v", err)
	}
}

// seedDemoOOBHit registers a callback token for the task and simulates two
// in-process hits. The first creates the candidate finding; the second appends
// evidence to it (idempotent by token). No socket is opened.
func (s *Server) seedDemoOOBHit(taskID int64) {
	srv := s.m.OOB()
	if srv == nil {
		return
	}
	token := fmt.Sprintf("demo-oob-%d", time.Now().UnixNano())
	if _, err := srv.Register(oob.Registration{Token: token, TestID: strconv.FormatInt(taskID, 10), Purpose: "demo-jku"}); err != nil {
		log.Printf("[demo] oob register: %v", err)
		return
	}
	h := srv.Handler()
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, "/c/"+token+"/callback?cid=demo", nil)
		req.Header.Set("User-Agent", "demo-target/1.0")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
	}
}
