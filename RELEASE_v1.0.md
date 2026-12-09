# MARVIA v1.0 — Release Notes

**Status:** release-ready on branch `feature/phase-3` (merge target `main`, tag `v1.0.0`).
**Build:** `1.0.0`, static `linux/amd64`, embedded Next.js console.
**System of record:** PostgreSQL (embedded PostgreSQL 18 in Portable Mode).

MARVIA is an LLM-driven, autonomous penetration-testing platform for **authorized
engagements only**. A planner explores a target surface, workers run real tools, and every
finding stays bound to the assets and HTTP traffic that prove it. This document summarizes
what v1.0 delivers, how to run it, the security posture, the verification performed, and
what is deliberately deferred to v2.0.

---

## 1. What v1.0 delivers

### Core agent loop

- **Dual-graph model.** An *exploration graph* (goals, intents, facts, findings, hints,
  activity) records what the agent tried and learned; an *asset graph* records domains,
  subdomains, services, endpoints and scope. PostgreSQL is the system of record, with an
  embedded schema and 22 numbered migrations applied at startup.
- **Planner + workers.** One planner loop per task emits intents; N worker goroutines claim
  and execute them. The loop wakes on graph changes (debounced).
- **Goals and proof.** Goals are decomposed and judged by the planner against recorded
  evidence; a coverage ledger tracks what has been tested.
- **Budgets and lifecycle.** Per-task and per-intent token/turn budgets, pause/drain/delete
  transitions serialized by the engine, and a forced wrap-up path.
- **Human-in-the-loop chat.** A main agent serves the UI chat over SSE with steering, hints
  and live worker output; a rule-based fallback runs with no LLM configured.
- **Tool catalog.** Built-in domain tools seeded into a DB-overridable catalog. Every tool
  declares an **explicit, mandatory target classification** (target-bearing or local-only);
  the build fails if any registered tool is unclassified.
- **Multi-provider LLM pool.** Provider profiles, failover, rotation and usage records.

### Capability modules

- **Recon/enrichment:** DNS/HTTP asset enrichment, subdomain enumeration, bbot import, nmap
  XML import.
- **Scanning:** Nuclei runner, YAML template engine, secret scanning, screenshot capture.
- **OSINT:** passive Shodan/Censys/FOFA lookups (no target contact).
- **Offensive testing:** WAF/IDS fingerprinting and payload wrapping, timing profiles,
  OAuth/JWT/SAML analysis, HTTP/2 request builders, gRPC/Protobuf fuzzing, race testing,
  business-logic analysis, cloud metadata (IMDS) probes, Kubernetes scanning, GraphQL
  auditing, WebSocket fuzzing, deserialization and parameter-pollution checks, attack-path
  scoring, hash cracking, and post-exploitation mapping.
- **Traffic:** recording MITM proxy, HAR import/export, tamper/rewrite hooks, SOCKS5 (TCP and
  UDP), transparent TCP proxying, and WebSocket capture.
- **Evidence:** traffic/evidence store with finding-proof binding and SHA-256 integrity
  checking on disk.
- **Dedup and diff:** finding deduplication plus run-to-run differential reports (Markdown,
  CSV, SARIF) through `marvia-intel diff` and the Web UI.
- **Cloud and post-ex:** S3 task archives, EC2/IAM enumeration, Sliver session import, and
  reverse-shell command rendering.

### Egress and evasion

- **Noise profiles** (`off`, `quiet`, `balanced`, `aggressive`) with jitter, 429/503 backoff
  and identical-GET coalescing.
- **Egress guard:** an optional Linux sidecar enforcing a DNS-driven allowlist with firewall
  rules.
- **Proxy paths:** SOCKS5 (TCP/UDP) and a transparent TCP proxy, all paced by the egress
  layer.
- **Target gate:** every target-bearing tool declares its target; unknown tools are scanned
  by default (fail-closed).

### Reporting and intelligence

- **Reports:** Markdown, CSV and PDF (with **Executive** and **Technical** presets), plus
  SARIF and differential reports. The CLI and Web UI share one generator.
- **Intel enrichment:** NVD/CVSS v3.1 scoring, ATT&CK/kill-chain mapping, OWASP/CWE
  compliance, an offline heuristic fallback, a SQLite NVD cache, and cross-run engagement
  memory. The `intel/` layer is analysis-only and never contacts a target.
- **RSI lessons:** evidence-gated lessons extracted from closed tasks, with a status page
  (`/system/rsi`). `off` and `shadow` are measurement-only; `inject` is the only mode that
  appends lessons to planner/worker prompts, and each injection is recorded on the timeline.
- **Notifications:** email and chat channels.

### v1.0 additions closed in this release

- **Structural safety fix (WS2):** `agent/toolclassification.go` — target classification is a
  mandatory property of every registered tool (70 tools, 23 target-bearing); a strict test
  enumerates the catalog and fails on any missing/misclassified tool.
- **OOB hit → auto-candidate finding (WS3.1):** a registered callback token that receives a
  hit idempotently creates a `source=oob` candidate finding (deduplicated by token), appends
  evidence on repeat hits, and broadcasts an SSE event. Confirm/Dismiss in one click from the
  OOB Evidence page and the Task Findings tab. Migration `0022_oob_findings.sql`.
- **Finding retest/verification (WS3.2):** one-click retest dispatches a bounded verification
  run (target gate + egress governor + conservative budget), records a `reproduced` /
  `fixed` / `inconclusive` verdict with fresh evidence, and feeds eligible outcomes into RSI
  lessons. With no LLM it returns a clean `503` with an operator-facing message.
- **System → Health dashboard (WS4.1):** authenticated `GET /api/health/detailed` reporting
  DB (mode, ping, migrations), MITM proxy, OOB server (fail-closed state, tokens, hits), LLM
  pool, and runtime (version, uptime, tasks, workers, RSI mode). `GET /api/health` stays
  fast and backward-compatible.
- **Mission Control timeline (WS4.2):** a unified, filterable task timeline over SSE +
  activity/exploration/finding/approval/budget APIs, with a live budget-burn summary bar.
- **Run-to-run diff + export presets (WS4.3):** `GET /api/tasks/diff?base=&compare=` reusing
  the `diff/` engine; SARIF wired into the server report endpoint; one-click Executive PDF,
  Technical PDF, Markdown, CSV and SARIF presets in the UI.
- **One-Click Demo Engagement (WS5):** `POST/DELETE /api/demo/seed` idempotently seeds a
  tagged `[DEMO]` engagement (two runs for diff, graphs, traffic, findings with intel, an
  OOB-backed candidate, a retested finding, RSI lessons, budget metrics) with **zero outbound
  network connections**, and cleanly removes only `[DEMO]` records.
- **Truth-in-docs + branding (WS1):** honest encryption-at-rest and Portable Mode docs;
  `LEFORT`/`ARTEX` → `MARVIA` sweep across docs, CLI help, banners and UI strings, keeping
  only labeled legacy-compatibility references.

---

## 2. Quick start

### Docker Compose (recommended)

```bash
git clone https://github.com/M3-not/MARVIA.git
cd MARVIA
cp .env.example .env
# edit .env: set POSTGRES_PASSWORD and, optionally, an LLM API key
docker compose up -d --build
docker compose logs marvia | grep "Setup token"
```

Open <http://localhost:8787>, paste the setup token, and choose the console password.

### Installed (native binary + operator-managed PostgreSQL)

```bash
# PostgreSQL reachable at the DSN in config.json (see config.example.json)
./build.sh
./dist/marvia-linux-amd64/marvia
```

### Portable Mode (one folder, embedded PostgreSQL 18)

```bash
./dist/marvia-linux-amd64/marvia --portable
```

Portable Mode keeps config, keys, skills, logs and data under one directory next to the
executable (auto-detected when a `data/` directory or a `PORTABLE` marker sits beside a
distributed binary). On first run it downloads PostgreSQL binaries into
`<portable>/data/pg-cache` (reused afterwards); the cluster lives in `<portable>/data/pgdata`.
An operator-supplied `LEFORT_PG_DSN` or config file wins and the embedded instance is not
started. Everything the server writes stays inside the portable folder.

### One-Click Demo

Dashboard → **Load Demo Engagement** (or `POST /api/demo/seed`). It seeds a tagged `[DEMO]`
engagement locally with no outbound connections; remove it with **Clear Demo Data**
(`DELETE /api/demo/seed`).

---

## 3. Architecture and security posture

- **Safety gates are always on.** Target-scope gating, block rules, target pins, the egress
  governor, budget enforcement, and untrusted-output framing are never bypassed or stubbed.
- **Explicit target classification.** Every tool declares whether it is target-bearing; the
  catalog test fails the build on an unclassified or misclassified tool.
- **OOB fail-closed.** With `MARVIA_OOB_BASE_URL` unset, OOB-dependent tests are blocked and
  the health dashboard reports `fail_closed: true`.
- **Encryption at rest — precise scope:**
  - **Sealed (AES-256-GCM, `db/secrets.go`):** API keys and provider credentials, proxy
    credentials, MCP environment values, task credentials, captured authentication headers,
    and sealed traffic rewrite/tamper rule bodies. Fresh nonce per value; AAD `table.column`;
    key from `LEFORT_SECRET_KEY` or the generated `secret.key`.
  - **Integrity-checked (SHA-256), not encrypted:** captured traffic and evidence body blobs
    on disk. Tampering is detectable, but anyone with filesystem access can read them —
    protect the data directory with host permissions and full-disk encryption.
  - **Server-side encryption (optional):** S3 task archives use SSE
    (`LEFORT_ARCHIVE_S3_SSE`, `AES256` or `aws:kms`) when enabled.
- **RSI Loop B.** Lessons are extracted from closed tasks, gated on evidence, and — only in
  `inject` mode — appended to prompts with every injection recorded on the timeline.
- **Backward compatibility.** Deprecated `LEFORT_*` env aliases (`internal/envcompat`), the
  `lefort_pgdata` volume, `lefort` DB user defaults, and the legacy `LEFORT` login alias are
  preserved and labeled as legacy compatibility.

---

## 4. Verification matrix (run live)

All checks below were executed on the release build. Commands and representative results:

| Check | Command | Result |
| --- | --- | --- |
| Go formatting | `gofmt -l $(git ls-files '*.go')` | empty (exit 0) |
| Go vet | `go vet ./...` | pass |
| Go build | `go build ./...` | pass |
| Static build | `CGO_ENABLED=0 go build ./...` | pass |
| Go tests | `go test -count=1 ./...` | all packages pass, 0 DB skips (Portable PG) |
| Race (sensitive pkgs) | `go test -race -count=1 ./oob/ ./traffic/rewrite/ ./internal/envcompat/ ./grpcprobe/ ./diff/ ./report/` | pass |
| Race (agent/server) | `go test -race -count=1 ./agent/ ./server/` | pass |
| TypeScript | `./node_modules/.bin/tsc --noEmit` | pass |
| Web unit suites | `npm run test:i18n / test:auth / test:navigation / ...` | 12 suites pass |
| Static export | `npm run build:static` | succeeds (all routes incl. `/system/health`, `/function/diff`) |
| Release build | `./build.sh` | `dist/marvia-linux-amd64/marvia`, static, stripped, UI embedded |

### Live Portable Mode smoke (release binary)

Boot `dist/marvia-linux-amd64/marvia --portable` in a fresh temp dir, then:

| Step | Result |
| --- | --- |
| `GET /api/health` | `{"ok":true}` |
| `GET /api/health/detailed` | `db.mode=portable-embedded connected=true migrations=22`, `proxy.running=true`, `oob.fail_closed=true`, `rsi=off`, `version=1.0.0` |
| `POST /api/demo/seed` | `seeded=true`, 6 findings, two runs |
| `POST /api/demo/seed` again | `already=true` (idempotent) |
| `GET /api/tasks/diff?base=&compare=` | `class=new` and `class=fixed` present |
| Executive PDF | starts with `%PDF` |
| Technical PDF | starts with `%PDF` |
| Markdown report | contains "SQL injection" |
| CSV report | contains the SQLi finding |
| SARIF | valid JSON with `$schema` and `runs` |
| OOB candidate → confirm | `source=oob` candidate finding; `PATCH .../findings/{id}` → `status=confirmed` |
| Retest (no LLM) | `503 {"error":"No LLM configured yet: go to System → LLM Profiles to add one"}` |
| `DELETE /api/demo/seed` | `cleared=true`; no `[DEMO]` tasks remain |
| `SIGTERM` | graceful exit 0; all state inside the portable folder |

---

## 5. Known limitations & v2.0 roadmap backlog

Deferred deliberately to keep v1.0 stable and focused:

- **SQLite storage dialect.** v1.0 is PostgreSQL-only (JSONB, array columns, `= ANY(...)`,
  `DISTINCT ON`). A SQLite dialect is a v2.0 item.
- **`server/` modularization.** The server remains a single package; splitting it into
  separate services/packages is a v2.0 refactor.
- **RSI Loop C.** Autonomous prompt/harness self-rewriting is not implemented (Loop B —
  evidence-gated lesson injection — is).
- **Multi-tenant RBAC.** Single-operator auth only in v1.0.
- **Third-party plugin SDK.** Not provided in v1.0.

### Honest host notes

- No Docker daemon was available on the build host, so the Docker path was validated
  statically (`Dockerfile`, `docker-compose.yml`, `.dockerignore`, `.env.example`
  consistency) rather than by a full `docker compose up`.
- No external PostgreSQL server existed on the host; the full Go test suite and the live
  end-to-end smoke ran against the **embedded PostgreSQL 18** in Portable Mode (real
  database, real migrations, 22 applied).
- The Next.js 16 static export was produced successfully; `tsc --noEmit` passes separately.

---

## 6. Upgrade / compatibility

- Migrations are additive and numbered (`db/migrations/`, latest `0022`); existing databases
  upgrade in place at startup.
- Deprecated `LEFORT_*` environment variables continue to work via `internal/envcompat`; new
  deployments should prefer `MARVIA_*`.
- The `lefort_pgdata` volume name is preserved for existing Docker deployments.
