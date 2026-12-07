# MARVIA Phase 3 — Completion Report

Branch: `feature/phase-3` (from `main`). This report records what changed, how
each item was verified, the Docker-volume backup/migration evidence, and the
known limitations.

## Environment and baseline

- Repository: `/home/lewis/LEFORT`, Go module `github.com/M3-not/marvia`.
- Build environment: Go 1.26.8, module/build cache redirected into the
  workspace (`GOCACHE=$PWD/.cache/gocache`, `GOMODCACHE=$PWD/.cache/gomodcache`,
  `GOPROXY=off`). No network, no Docker, no `psql`/`pg_dump`, no Node/npm in the
  sandbox.
- Baseline before any change: `go build ./...` and `go vet ./...` pass.
  `go test ./...` fails only in packages whose tests bind a localhost socket
  (`httptest: failed to listen on a port: socket: operation not permitted`),
  which is the documented sandbox limitation in `AGENTS.md`.

## Commits

```
abdcd17 feat(oob): auth-protected evidence viewer page
faab98c feat(portable): folder-contained launcher and state routing
d7747e2 feat(rsi): status API and page, task overview lessons card, inject timeline event
8faea47 feat(llm): add GapGPT as an OpenAI-compatible provider with UI and adapter test
0817274 feat(rewrite): redirect/drop/delay/inject actions, preview/duplicate/reorder API, UI page
8547d9c feat(budget): independent token/request dimensions, MARVIA env, live API and UI
535ef62 feat(oob): real callback server with auth, retention, rate limits, gRPC probe
```

## Task 1 — OOB callback server

What changed:

- `oob/oob.go`: real `CallbackServer` with per-test 256-bit random tokens,
  correlation metadata (`test_id`, `scan_id`, `finding_id`, `purpose`), body
  capture with a configurable limit, `Now` test seam, `Purge`, `Delete`, `Hits`,
  `AllHits`, `Registrations`, `Received`, `Attribute`. Empty `BaseURL` makes
  `URL()` return `""` so OOB-dependent tests fail closed.
- `oob/server.go`: open capture endpoint `GET/POST /c/{token}/...` (any path and
  body); authenticated `GET /api/hits`, `GET/DELETE /api/hits/{token}`,
  `GET /api/registrations`, `GET /api/health`. Bearer or `X-OOB-Token`,
  constant-time compare, 410 for expired, 404 unknown, 429 rate-limited,
  content-sniffed bodies, `Serve(addr)`.
- `oob/env.go`: `MARVIA_OOB_*` config (with `LEFORT_*` aliases).
- `grpcprobe/`: dependency-free gRPC-over-HTTP/2 probe (health + reflection)
  carrying `x-marvia-correlation-id`; `Reflected` only when the ID is echoed.
- `server/oob.go` + route registration: JWT-protected evidence API.
- `agent/redteam_offensive_tools.go`: JWT `jku`/`x5u` and deserialization now
  register real per-test callbacks; new `grpc_oob` tool reports `hit` or
  "no OOB evidence" (never a false finding).
- `web/src/app/(main)/system/oob/page.tsx`: auth-protected evidence viewer.

Verification:

```
$ go test ./oob/ ./grpcprobe/ -count=1
ok  github.com/M3-not/marvia/oob        0.004s
ok  github.com/M3-not/marvia/grpcprobe  0.005s
```

The tests cover capture + attribution, auth on evidence retrieval, expiration,
retention purge, rate limiting, unknown token, and empty base URL.

## Task 2 — Budget logic and docs

What changed:

- `agent/budget.go`: per-dimension checks `TokensUnlimited()`, `TurnsUnlimited()`,
  `Unlimited()`. `BudgetsFromEnv()` reads `MARVIA_BUDGET_TOKENS` /
  `MARVIA_BUDGET_REQUESTS` (and intent variants) with `0` = unlimited for that
  dimension only; unset = finite default; invalid/negative = default. Deprecated
  `LEFORT_*` aliases accepted.
- `server/engine_budget.go` + `server/task_budget.go`: `GET /api/tasks/{id}/budget`.
- UI: live budget card on the task overview tab (tokens/requests used/limit,
  "unlimited" label when 0), polling every 3 s.

Verification:

```
$ go test ./agent/ -run 'TestBudget|TestBudgets' -count=1
ok  github.com/M3-not/marvia/agent  0.016s
$ go test ./server/ -run 'TestTaskBudget|TestBudgetView' -count=1
ok  github.com/M3-not/marvia/server 0.059s
```

Tests cover all four token/request combinations plus exact-exhaustion and
over-limit-mid-request boundaries.

## Task 3 — Rewrite rules API + UI

What changed:

- `traffic/rewrite/rule.go` + `engine.go`: new actions `redirect`, `drop`,
  `delay` (0–30 s), `inject`; `Result.Drop`; validation.
- `traffic/rewrite_flow.go`: a dropped request gets a local 403 and the target is
  never contacted.
- `db/traffic_rewrite.go`: `ReorderTrafficRewriteRules`.
- `server/traffic_rewrite.go` + routes: get, duplicate, reorder, and `/test`
  preview (unsaved rule, never touches the proxy or DB).
- UI: `/function/traffic/rewrite` page — list with enable toggles, priority
  up/down, duplicate, delete, editor form, and a live preview against a sample
  request/response.

Verification:

```
$ go test ./traffic/rewrite/ -count=1
ok  github.com/M3-not/marvia/traffic/rewrite 0.327s
$ go test ./server/ -run 'TestRewrite' -count=1
ok  github.com/M3-not/marvia/server 0.059s
```

## Task 4 — GapGPT provider

What changed:

- `agent/provider.go`: `gapgpt` provider key, `DefaultGapGPTBaseURL`
  (`https://api.gapgpt.app/v1`), OpenAI-compatible request building, `GAPGPT_API_KEY`
  env (fallback `MARVIA_LLM_API_KEY`), injectable HTTP client for tests.
- `server/server_mgmt.go`: model listing for `gapgpt`.
- UI: GapGPT selectable in **System → LLM** with key/base/model fields.
- Token accounting flows through the existing `llmrec`/budget ledger.

Verification:

```
$ go test ./agent/ -run 'TestGapGPT|TestProviderGapGPT' -count=1
ok  github.com/M3-not/marvia/agent  0.016s
```

The adapter test drives a mocked OpenAI-compatible endpoint and asserts path,
Bearer auth, model, and usage parsing.

## Task 5 — RSI status page and closed loop

What changed:

- `db/lessons.go`: `RSIStats`, `ListLessons`, `RecentLessonUsage`.
- `server/rsi.go` + route: `GET /api/rsi/status` returns the mode, aggregate
  counts, recent lessons and usage history, plus a verbatim description of what
  the current mode does.
- `server/lessons.go`: in `inject` mode only, each injection is also recorded on
  the task activity stream (`kind=lesson`) so the planning adjustment is visible
  in the scan timeline.
- UI: `/system/rsi` page (mode, metrics, library, usage history) and an "RSI
  lessons" card on the task overview tab.
- Docs: `RSI.md` and `README.md` state clearly that `off`/`shadow` are
  measurement-only and `inject` is the only mode that changes planning.

Verification:

```
$ go test ./db/ -run 'TestRSIStatusQueries|TestRenderLessons' -count=1
ok  github.com/M3-not/marvia/db  0.008s
```

## Task 6 — Portable run mode (partial)

What changed:

- `internal/portable/portable.go`: `Detect` (explicit `--portable`, or auto-detect
  a `data/` directory / `PORTABLE` marker next to a distributed binary),
  `Resolve` (all paths derived from the executable directory), `Apply` (sets
  `LEFORT_CONFIG`, `LEFORT_JWT_KEY_DIR`, `LEFORT_SKILL_DIR` only when unset, and
  creates the directories).
- `cmd/marvia/main.go`: `--portable` flag wired before any path is read.

Verification:

```
$ go test ./internal/portable/ -count=1
ok  github.com/M3-not/marvia/internal/portable  0.002s

$ cp lefort /tmp/marvia-portable-test/ && cd /tmp/marvia-portable-test && ./lefort -portable -addr 127.0.0.1:0
INFO [portable] folder-contained mode root=/tmp/marvia-portable-test data=/tmp/marvia-portable-test/data env_set="[LEFORT_CONFIG LEFORT_JWT_KEY_DIR LEFORT_SKILL_DIR]"
... config snapshot shows config_file, data_dir, skill_dir, key_dir all under the portable root ...
```

**Not done — SQLite backend.** The server hard-requires PostgreSQL
(`server.NewManager`: "PostgreSQL is required (it is the single data source)").
The `db` package is ~47k lines across 70 files and relies pervasively on
PostgreSQL-only SQL: `::jsonb` (62), `now()` (101), `FILTER (WHERE ...)` (52),
`= ANY($1::bigint[])` (50), `DISTINCT ON` (8), `jsonb_agg`, array columns,
`BIGSERIAL`, triggers and `DO $$` blocks in `db/schema.sql`. A correct SQLite
port needs a separate dialect-aware migration track and query layer; it cannot
be done by adding `IF NOT EXISTS`. This is **not implemented**, and portable
mode therefore currently routes filesystem state but still needs PostgreSQL for
storage. See "Known limitations" for the concrete next step.

## Task 7 — Branding rename (deferred)

Not started. Two hard blockers:

1. Rule 0.1.3 requires a verified `pg_dump` backup (and a restore test) before
   any Compose service/volume rename. This sandbox has no `psql`, `pg_dump`,
   Docker, or running database, so the backup cannot be taken or verified.
2. Order of execution says not to start the rename until the OOB server and the
   rewrite UI are verified working end-to-end through a real stack; that
   end-to-end run is blocked here (no Docker/Postgres/Node).

The safe path for the operator: take and verify the `lefort_pgdata` backup, then
do the code rename (module path, binaries, banner, UI title, env prefix with
`LEFORT_*` accepted as deprecated aliases) and, separately, rename the Compose
service while keeping the volume name unchanged (option 0.1.3(a)).

## Task 8 — Full-stack verification (partial)

Passing in this environment:

```
$ go build ./...        # pass
$ go vet ./...          # pass
$ go test ./... -count=1
46 packages ok
10 packages fail with: httptest: failed to listen on a port: socket: operation not permitted
```

The 10 socket-bind failures are the documented sandbox limitation, not
regressions: `agent`, `archivestore`, `chatbridge`, `egress`, `enrich`,
`intercept`, `mcphttp`, `notify`, `server`, `traffic`.

Blocked in this environment: Docker Compose build/run, portable SQLite scan,
browser-driven UI exercise, and `npm run build:static` / TypeScript type-check
(no Node/npm). The frontend changes were written to match existing component and
type conventions but could not be compiled here.

## Docker volume backup / migration evidence

None performed. The `lefort_pgdata` volume was **not** touched, renamed, or
migrated, because the required `pg_dump` backup and restore verification could
not be executed in this sandbox (no database, `pg_dump`, or Docker). Per rule
0.1.3, the volume rename must not proceed until that evidence exists.

## Known limitations

- **SQLite / true portable storage:** not implemented (see Task 6). Next step is
  a `db/sqlite` package with its own schema (JSONB→TEXT, `BIGSERIAL`→
  `INTEGER PRIMARY KEY AUTOINCREMENT`, `now()`→`CURRENT_TIMESTAMP`, arrays→JSON,
  custom functions for `gen_random_uuid`/`date_trunc`) plus a dialect-aware
  query layer; then route `server.NewManager` through an interface.
- **Rename:** deferred pending a verified database backup.
- **End-to-end UI/Docker verification:** blocked by the sandbox; run
  `./scripts/verify.sh --full` and a Compose smoke scan on a machine with Docker,
  PostgreSQL and Node.
- **Frontend type-check:** not run here.

## Reproduce the checks

```bash
export GOCACHE=$PWD/.cache/gocache GOMODCACHE=$PWD/.cache/gomodcache GOPROXY=off
go build ./...
go vet ./...
go test ./oob/ ./grpcprobe/ ./traffic/rewrite/ ./db/ ./internal/portable/ -count=1
go test ./agent/ -run 'TestBudget|TestGapGPT' -count=1
go test ./server/ -run 'TestRewrite|TestTaskBudget' -count=1
```
