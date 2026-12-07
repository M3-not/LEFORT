// Command marvia-intel is the offline intelligence CLI for MARVIA findings.
//
// It reads and analyses data MARVIA already recorded. It never contacts a
// target: the only network access is the NVD API (for CVE/CVSS/CWE lookups),
// and every subcommand works offline by falling back to the local heuristic
// scorer and the cached NVD answers.
//
// Subcommands:
//
//	marvia-intel enrich  --cve CVE-2021-44228 [--class rce] [--title ...] [--offline]
//	marvia-intel openapi --spec openapi.yaml [--json]
//	marvia-intel nuclei  --input nuclei.jsonl [--json]
//	marvia-intel memory  --session eng-1 [--kind vulnerability] [--db path]
//	marvia-intel diff    --baseline base.json --current head.json [--json|--sarif path]
//
// Use against systems you own or are engaged to assess.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/M3-not/marvia/config"
	"github.com/M3-not/marvia/db"
	"github.com/M3-not/marvia/dedup"
	"github.com/M3-not/marvia/diff"
	"github.com/M3-not/marvia/intel"
	"github.com/M3-not/marvia/internal/envcompat"
	"github.com/M3-not/marvia/memory"
	"github.com/M3-not/marvia/report"
)

const usage = `marvia-intel — offline analysis for MARVIA findings

Usage:
  marvia-intel <command> [flags]

Commands:
  enrich    Look up a CVE (or score a finding heuristically) and print the
            CVSS/CWE/ATT&CK classification.
  openapi   Parse an OpenAPI 3.x / Swagger 2.0 document and print its endpoints.
  nuclei    Parse a Nuclei JSONL export and print the findings it contains.
  memory    Query the cross-run engagement memory.
  diff      Compare two finding exports (JSON arrays of dedup.Finding) and
            classify each finding as new, fixed, regressed or unchanged.
  prune-targets
            Drop target-memory entries older than N days (default 90).

Run "marvia-intel <command> -h" for the flags of one command.

AUTHORIZED TESTING ONLY: use MARVIA solely against systems you own or are
engaged to assess.
`

func main() {
	envcompat.Promote()
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run is main without the process exit, so tests can call it.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	case "enrich":
		return runEnrich(args[1:], stdout, stderr)
	case "openapi":
		return runOpenAPI(args[1:], stdout, stderr)
	case "nuclei":
		return runNuclei(args[1:], stdout, stderr)
	case "memory":
		return runMemory(args[1:], stdout, stderr)
	case "diff":
		return runDiff(args[1:], stdout, stderr)
	case "prune-targets":
		return runPruneTargets(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

func runEnrich(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("enrich", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cve := fs.String("cve", "", "CVE id to look up (e.g. CVE-2021-44228)")
	class := fs.String("class", "", "vulnerability class, used for the heuristic score and ATT&CK mapping")
	title := fs.String("title", "", "finding title")
	summary := fs.String("summary", "", "finding summary")
	evidence := fs.String("evidence", "", "finding evidence")
	keyword := fs.String("keyword", "", "NVD keyword search when no CVE is known")
	offline := fs.Bool("offline", false, "do not contact NVD; use the cache and the heuristic only")
	cache := fs.String("cache", "", "NVD cache path (default: data/intel/nvd-cache.sqlite)")
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, _ := config.Load()
	apiKey := cfg.IntelAPIKey()
	path := *cache
	if path == "" {
		path = cfg.IntelCachePath()
	}
	enr, err := intel.NewEnricher(apiKey, path, *offline || cfg.IntelOffline())
	if err != nil {
		fmt.Fprintf(stderr, "open cache: %v\n", err)
		return 1
	}
	defer enr.Close()
	out := enr.Enrich(context.Background(), intel.FindingInput{
		VulnClass: *class, Name: *title, Summary: *summary, Evidence: *evidence,
		CVE: *cve, Keyword: *keyword,
	})
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return 0
	}
	w := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintf(w, "state\t%s\n", out.State)
	fmt.Fprintf(w, "nvd\t%s\n", out.NVDStatus)
	if out.CVEID != "" {
		fmt.Fprintf(w, "cve\t%s\n", out.CVEID)
	}
	fmt.Fprintf(w, "cvss\t%s\n", intel.FormatScore(out.CVSSScore, out.Severity))
	fmt.Fprintf(w, "vector\t%s\n", out.CVSSVector)
	if out.CWE != "" {
		fmt.Fprintf(w, "cwe\tCWE-%s\n", out.CWE)
	}
	if out.AttackTechniqueID != "" {
		fmt.Fprintf(w, "attack\t%s %s (%s)\n", out.AttackTechniqueID, out.AttackTechnique, out.AttackTactic)
	}
	if out.Confidence != "" {
		fmt.Fprintf(w, "confidence\t%s\n", out.Confidence)
	}
	if out.Note != "" {
		fmt.Fprintf(w, "note\t%s\n", out.Note)
	}
	return flush(w, stderr)
}

func runOpenAPI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("openapi", flag.ContinueOnError)
	fs.SetOutput(stderr)
	specPath := fs.String("spec", "", "OpenAPI 3.x / Swagger 2.0 file path or URL")
	asJSON := fs.Bool("json", false, "print the parsed document as JSON")
	notes := fs.Bool("notes", false, "print the per-endpoint test notes")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*specPath) == "" {
		fmt.Fprintln(stderr, "openapi: --spec is required")
		return 2
	}
	spec, err := intel.LoadSpec(context.Background(), *specPath)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(spec)
		return 0
	}
	fmt.Fprintf(stdout, "%s %s (%s)\n", spec.Title, spec.Version, spec.Format)
	if spec.BaseURL != "" {
		fmt.Fprintf(stdout, "base URL: %s\n", spec.BaseURL)
	}
	fmt.Fprintf(stdout, "endpoints: %d\n\n", len(spec.Endpoints))
	w := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "METHOD\tPATH\tOPERATION\tPARAMS\tAUTH")
	for _, ep := range spec.Endpoints {
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\n", ep.Method, ep.Path, ep.OperationID, len(ep.Params), strings.Join(ep.Auth, ","))
	}
	if code := flush(w, stderr); code != 0 {
		return code
	}
	if *notes {
		for _, ep := range spec.Endpoints {
			fmt.Fprintf(stdout, "\n%s %s\n", ep.Method, ep.Path)
			for _, n := range ep.RiskNotes {
				fmt.Fprintf(stdout, "  - %s\n", n)
			}
		}
	}
	return 0
}

func runNuclei(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("nuclei", flag.ContinueOnError)
	fs.SetOutput(stderr)
	input := fs.String("input", "", "Nuclei JSONL export (default: stdin)")
	asJSON := fs.Bool("json", false, "print the parsed findings as JSON")
	sarifOut := fs.String("sarif", "", "write a SARIF 2.1.0 report to this path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	var r io.Reader = os.Stdin
	if strings.TrimSpace(*input) != "" && *input != "-" {
		f, err := os.Open(*input)
		if err != nil {
			fmt.Fprintf(stderr, "%v\n", err)
			return 1
		}
		defer f.Close()
		r = f
	}
	hits, err := intel.ParseNucleiJSON(r)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	if strings.TrimSpace(*sarifOut) != "" {
		fsRows := make([]*db.DBFinding, 0, len(hits))
		for i, h := range hits {
			fsRows = append(fsRows, &db.DBFinding{
				ID:        int64(i + 1),
				VulnClass: intel.VulnClassForNuclei(h),
				Name:      h.Name,
				Severity:  intel.LEFORTSeverity(h.Severity),
				Summary:   h.Description,
				Evidence:  intel.EvidenceForNuclei(h),
			})
		}
		data, err := report.SARIF(fsRows, nil)
		if err != nil {
			fmt.Fprintf(stderr, "%v\n", err)
			return 1
		}
		if err := report.ValidateSARIF(data); err != nil {
			fmt.Fprintf(stderr, "invalid SARIF: %v\n", err)
			return 1
		}
		if err := os.WriteFile(*sarifOut, data, 0o644); err != nil {
			fmt.Fprintf(stderr, "%v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "wrote %d finding(s) to %s\n", len(fsRows), *sarifOut)
		return 0
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(hits)
		return 0
	}
	w := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "SEVERITY\tTEMPLATE\tCVE\tMATCHED-AT")
	for _, h := range hits {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", h.Severity, h.TemplateID, nz(h.CVE, "-"), h.MatchedAt)
	}
	fmt.Fprintf(stdout, "\n%d finding(s)\n", len(hits))
	return flush(w, stderr)
}

// runDiff compares two finding exports and classifies each finding against the
// baseline. Inputs are JSON arrays of dedup.Finding; no target is contacted.
func runDiff(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	baselinePath := fs.String("baseline", "", "baseline finding export (JSON array)")
	currentPath := fs.String("current", "", "current finding export (JSON array)")
	asJSON := fs.Bool("json", false, "print the diff as JSON")
	sarifOut := fs.String("sarif", "", "write a SARIF 2.1.0 report to this path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*baselinePath) == "" || strings.TrimSpace(*currentPath) == "" {
		fmt.Fprintln(stderr, "diff: --baseline and --current are required")
		return 2
	}
	load := func(path string) ([]dedup.Finding, error) {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var findings []dedup.Finding
		if err := json.Unmarshal(data, &findings); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return findings, nil
	}
	baseline, err := load(*baselinePath)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	current, err := load(*currentPath)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	rep := diff.Compare(baseline, current, dedup.DefaultOptions(), nil)
	rep.Baseline = *baselinePath
	rep.Current = *currentPath
	if strings.TrimSpace(*sarifOut) != "" {
		data, err := diff.SARIF(rep)
		if err != nil {
			fmt.Fprintf(stderr, "%v\n", err)
			return 1
		}
		if err := os.WriteFile(*sarifOut, data, 0o644); err != nil {
			fmt.Fprintf(stderr, "%v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "wrote diff of %d finding(s) to %s\n", len(rep.Results), *sarifOut)
		return 0
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		return 0
	}
	fmt.Fprint(stdout, diff.Markdown(rep))
	return 0
}

func runMemory(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("memory", flag.ContinueOnError)
	fs.SetOutput(stderr)
	session := fs.String("session", "", "engagement session id")
	kind := fs.String("kind", "", "subdomain | port | credential | vulnerability | attempt")
	dbPath := fs.String("db", "", "memory database path (default: data/intel/engagement-memory.sqlite)")
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, _ := config.Load()
	path := *dbPath
	if path == "" {
		path = cfg.IntelMemoryPath()
	}
	mem, err := intel.OpenMemory(path)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	defer mem.Close()
	ctx := context.Background()
	if strings.TrimSpace(*session) == "" {
		sessions, err := mem.Sessions(ctx)
		if err != nil {
			fmt.Fprintf(stderr, "%v\n", err)
			return 1
		}
		if *asJSON {
			_ = json.NewEncoder(stdout).Encode(map[string]any{"sessions": sessions})
			return 0
		}
		for _, s := range sessions {
			fmt.Fprintln(stdout, s)
		}
		return 0
	}
	entries, err := mem.List(ctx, *session, *kind)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(entries)
		return 0
	}
	w := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "KIND\tKEY\tVALUE\tUPDATED")
	for _, e := range entries {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", e.Kind, e.Key, e.Value, e.UpdatedAt.Format("2006-01-02 15:04"))
	}
	return flush(w, stderr)
}

func flush(w *tabwriter.Writer, stderr io.Writer) int {
	if err := w.Flush(); err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	return 0
}

func nz(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

// runPruneTargets drops target-memory entries older than --days.
func runPruneTargets(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("prune-targets", flag.ContinueOnError)
	fs.SetOutput(stderr)
	days := fs.Int("days", 0, "retention window in days (default: memory.prune_days or 90)")
	dbPath := fs.String("db", "", "target-memory BoltDB path (default: memory.bolt_path)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, _ := config.Load()
	path := *dbPath
	if path == "" {
		path = cfg.MemoryBoltPath()
	}
	n := *days
	if n <= 0 {
		n = cfg.MemoryPruneDays()
	}
	store, err := memory.Open(path)
	if err != nil {
		fmt.Fprintf(stderr, "open target memory: %v\n", err)
		return 1
	}
	defer store.Close()
	removed, err := store.Prune(n)
	if err != nil {
		fmt.Fprintf(stderr, "prune target memory: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "removed %d target(s) older than %d days\n", removed, n)
	return 0
}
