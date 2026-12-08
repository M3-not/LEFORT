# AGENTS.md — working in the MARVIA repository

This file is for coding agents (and humans) who need to change MARVIA without
re-learning the whole tree. Read it before editing. It describes the layout,
how to run the checks, the agent loop, and the safety boundary the code assumes.

## What this repository is

MARVIA is an LLM-driven autonomous penetration-testing platform. The backend is
Go (`go.mod` module `github.com/M3-not/marvia`), the UI is a Next.js app under
`web/` that is embedded into the binary with `go:embed`, and PostgreSQL is the
system of record. Agent capabilities come from the `norma` SDK
(`agentcore` / `tool` / `permission` / `harness` / `memory` / `transcript`).

The core design is a **dual-graph architecture**: an *exploration graph* records
what the agent has tried and learned, and an *asset graph* records the target
surface (domains, subdomains, services, endpoints). A planner turns goals into
intents on the exploration graph; workers claim intents and execute them.

## Safety boundary (read this first)

MARVIA is for **authorized testing only**. The startup banner says so, and the
scope/target gates exist to keep work inside an approved engagement. Do not add
features that scan or attack a target without the operator's explicit action and
the existing scope gate.

The `intel/` layer (CVE/CVSS/ATT&CK enrichment, OpenAPI and Nuclei import, PDF
reports, engagement memory) is deliberately **analysis-only**. It works on
findings MARVIA already recorded or on exports the operator supplies. It never
contacts a target; the only outbound request is the NVD API, which degrades to a
local heuristic when offline.

## Running the checks

The canonical local check is the fast CI set:

```bash
./scripts/verify.sh            # gofmt, build, vet, go test, web type-check/unit, shell checks
./scripts/verify.sh --full     # also `go test -race` and the static web build
./scripts/verify.sh --security # also govulncheck (requires it in PATH)
./scripts/verify.sh --go-only  # skip the web checks
```

Plain Go commands also work:

```bash
go test ./...                  # all Go tests
go test ./intel/ ./report/ ./config/ ./db/   # the intelligence/reporting packages
go test ./server/ -run TestEnrichFindings    # one handler
go build ./...
go vet ./...
```

Notes:

- Some pre-existing server tests call `httptest.NewServer` or `net.Listen` and
  therefore need permission to bind a localhost socket. In a restricted sandbox
  they fail with `socket: operation not permitted`; run those in a normal
  environment or filter them with `-skip`.
- `db` tests that need PostgreSQL skip themselves when no database is reachable.
- New behavior belongs in a `_test.go` file next to the code. Keep tests
  hermetic: use temp directories, and inject an HTTP transport instead of
  binding a socket where possible.
- Format with `gofmt`; `scripts/verify.sh` fails on unformatted files.

## Folder map

| Path | Responsibility |
| --- | --- |
| `cmd/marvia` | Main server binary (HTTP API + embedded UI + traffic proxy). |
| `cmd/marvia-intel` | Offline CLI: `enrich`, `openapi`, `nuclei`, `memory`. |
| `cmd/marvia-archive-check` | Task-archive integrity checker. |
| `server/` | `net/http` routes, JWT auth, SSE, `Manager`, and the engine loop (`engine.go`). Intelligence handlers live in `server/intel.go`. |
| `agent/` | Goals, planner, worker, main agent, tool assembly, coverage, budgets, compaction, guards. |
| `db/` | PostgreSQL access (pgx), embedded schema, numbered migrations in `db/migrations/`. |
| `intel/` | Offline intelligence: NVD client + cache, CVSS v3.1 scorer, ATT&CK/kill-chain mapping, OWASP/CWE compliance, OpenAPI and Nuclei parsers, SQLite engagement memory. |
| `report/` | Markdown, CSV and PDF reports; `report/pdf.go` + `report/pdfwriter.go` are the PDF generator and its dependency-free writer. |
| `config/` | Config file + environment precedence. `config/intel.go` holds the optional `intel` block. |
| `guard/`, `intercept/` | Tool approval and interception gates. |
| `traffic/` | Recording MITM proxy, HAR import/export, tamper/rewrite hooks. |
| `egress/`, `egress-guard/` | Outbound request pacing/noise profiles and destination guard. |
| `enrich/` | Async DNS/HTTP asset enrichment (unrelated to the `intel/` CVE layer). |
| `evidence/` | Encrypted traffic/evidence store and finding proof binding. |
| `notify/` | Notification channels (email, chat). |
| `llmpool/`, `llmrec/` | LLM provider profiles, failover, usage records. |
| `web/` | Next.js UI, embedded at release time. |
| `docs/` | Architecture, operations and feature guides. |
| `scripts/` | `verify.sh`, backups, release helpers. |

## How the agent loop works

1. A task is created with goals and a scope. Goals are decomposed and the scope
   is extracted into `task_scope` rows in the asset graph.
2. `server/engine.go` runs one planner loop and N worker goroutines per task.
   The loop wakes on asset/exploration-graph changes (debounced).
3. The **planner** (`agent/planner.go`) reads the route, queries assets, judges
   the goals, and emits intents onto the exploration graph. It is the sole intent
   generator.
4. **Workers** (`agent/worker.go`) claim intents and execute them with the
   available tools (Bash, HTTP, browser, MCP, skills). Tool calls can be gated by
   `guard/` and `intercept/`; target requests can be paced by `egress/`.
5. Results write back to the exploration and asset graphs. Findings, traffic and
   evidence are persisted in PostgreSQL and the evidence store.
6. Budgets (`LEFORT_TASK_BUDGET_*`, `LEFORT_INTENT_BUDGET_*`) can force a wrap-up;
   pause/drain/delete transitions are serialized by the engine.

The **main agent** (`agent/mainagent.go`) is the human-in-the-loop path used by
the UI chat. The `intel/` layer sits outside this loop: it is called by the
server on demand and by the `marvia-intel` CLI.

## Findings → enrichment → report

1. A finding is stored by `db.AddFinding` and read back as `db.DBFinding`.
2. `POST /api/exploration/findings/enrich` (or the CLI) builds an
   `intel.FindingInput` and calls `intel.Enricher.Enrich`. The enricher tries
   NVD (or the SQLite cache), then falls back to `intel.ScoreFinding`. ATT&CK
   mapping is always local.
3. The result is stored 1:1 in `finding_enrichment` (migration `0020`) and
   exposed on `FindingDTO.Enrichment`.
4. `GET /api/exploration/findings/export?format=pdf` and
   `GET /api/report?format=pdf` read the enrichment and render a PDF with
   `report.PDF` / `report.PDFFindings`. Markdown export uses the same data.

## Conventions

- Match the existing style: small packages, doc comments on exported
  identifiers, `fmt.Errorf("pkg: ...: %w", err)` wrapping, table-driven tests.
- New database changes go in a new numbered file under `db/migrations/`; the
  directory is embedded and applied at startup.
- New configuration keys are additive with a sensible default. A config file
  without the new key must keep loading exactly as before. Environment variables
  win over the file.
- Keep the `intel/` package free of imports from `server/` or `agent/` so the
  CLI and tests can use it without the full server.
- Do not add a PDF or YAML dependency casually; `report/pdfwriter.go` is
  dependency-free, and `gopkg.in/yaml.v3` is already a direct dependency.

## Where to add things

- New enrichment source: add a client in `intel/`, cache it in the same SQLite
  cache, and keep the `Enrichment.State` contract (`enriched` / `heuristic` /
  `unenriched`).
- New report section: extend `report/pdf.go` and add a test in
  `report/pdf_test.go` that checks the rendered text and PDF structure.
- New API route: register it in `server/server.go` and put the handler in a
  focused file (`server/intel.go` for intelligence routes).
- New offline command: add a subcommand to `cmd/marvia-intel/main.go` and a test
  in `cmd/marvia-intel/main_test.go` that calls `run()` with a temp file.
