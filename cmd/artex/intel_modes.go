package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/intel"
)

// runOpenAPIMode parses an OpenAPI 3.x / Swagger 2.0 document and prints its
// endpoint inventory. It is a one-shot analysis mode: it never starts the
// server, never touches the database, and never contacts a target. The only
// network access is fetching a spec URL the operator passed explicitly.
func runOpenAPIMode(ctx context.Context, source string, asJSON bool, stdout, stderr io.Writer) int {
	spec, err := intel.LoadSpec(ctx, source)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	if asJSON {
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
	if err := w.Flush(); err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	if targets := spec.Targets(); len(targets) > 0 {
		fmt.Fprintln(stdout, "\nStructured targets:")
		for _, t := range targets {
			fmt.Fprintf(stdout, "  %s\n", t)
		}
	}
	return 0
}

// runResumeMode prints the engagement memory stored for a session. It is
// read-only and analysis-only: it does not resume a live task or re-run any
// tool. The server exposes the same data at GET /api/intel/memory.
func runResumeMode(ctx context.Context, session, kind, dbPath string, asJSON bool, stdout, stderr io.Writer) int {
	if strings.TrimSpace(dbPath) == "" {
		cfg, _ := config.Load()
		dbPath = cfg.IntelMemoryPath()
	}
	mem, err := intel.OpenMemory(dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	defer mem.Close()
	entries, err := mem.List(ctx, session, kind)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	if asJSON {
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
	if err := w.Flush(); err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "\n%d memory entr(y/ies) for session %q\n", len(entries), session)
	return 0
}
