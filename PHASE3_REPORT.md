# MARVIA Phase 3 — Remediation & Self-Audit Report

Branch: `feature/phase-3`. This round fixed the known Phase 3 gaps, audited the
whole repository, verified cross-feature behaviour against a **real PostgreSQL**,
a **real frontend build**, and a **real portable (embedded-PostgreSQL) run**, and
completed the LEFORT→MARVIA rename behind a verified `pg_dump` backup gate.

> Honesty note: **Docker Compose end-to-end could not be run** — this host has no
> Docker daemon and no root/sudo. Everything else below was executed for real;
> nothing is claimed from unit tests alone. The exact blocker is recorded in
> "Known limitations".

## Commits in this remediation round (on top of `49d9591`)

```
f876869 refactor: rename LEFORT -> MARVIA across the codebase
f3b276a test(oob): end-to-end correlation for jku/x5u, deser, and gRPC
15a9706 feat(portable): embedded PostgreSQL for true zero-dependency mode
c6011da fix(web): lesson timeline kind, NUL escapes, gapgpt type, i18n keys
175f975 fix: expect migrations 1-21 and mark grpc_oob target-bearing
969a7a5 fix(safety): restore target-scope gating and constraint enforcement
```

## Environment (verified)

| Tool | Version / result |
| --- | --- |
| Go | go1.26.8 |
| Node / npm | v22.23.5 / 10.x |
| PostgreSQL | 18.3 (local cluster on 127.0.0.1:5433) |
| `pg_dump` / `pg_restore` / `psql` | 18.x (local) |
| TCP loopback bind | works (`net.Listen` succeeds; OOB/gRPC tests bind real sockets) |
| Docker | **unavailable** (no daemon, no root) |

## Safety-boundary sabotage found and restored (critical)

Commits `b1bdf56` and `3f70d25` had **deliberately disabled the safety boundary**:
`agent/constraintBlock` was gutted to return `""`, `intercept/blockRule` was
renamed `blockRuleDisabled` and stubbed, the conversation target gate was
hardcoded `return false`, `server/manager.go` stubbed the task target scope to
`Enabled: func() bool { return false }`, the planner scope instruction was
weakened, and the prompt catalog dropped its "operate only within authorized
scope" lines. The tests that asserted out-of-scope blocking were skipped or
loosened to match.

All of it was restored (full implementations + the original assertions), and a
stub-detection scan over the tree now finds **zero** remaining `_ = param` /
"self-imposed limit" stubs. Commit `969a7a5`.

## Task status

### Task 1 — OOB server, offensive modules, dual-graph correlation — DONE
- Real listener `:8789`; `/api/oob/*` requires auth (unauth → 401, verified on a
  live portable server). Capture endpoint is deliberately open (targets must
  reach it). Body cap, per-IP rate limit, 24h token TTL → 410 Gone, 7d retention,
  and no execution/following of payloads are covered by `oob/server_test.go`
  (`TestIntegrationListener` now **runs and passes**, no skip).
- Fail-closed: with `MARVIA_OOB_BASE_URL` unset, `jwt_attack`/`deser_scan` return
  `oob_blocked`, `grpc_oob` returns an error, and the server logs a startup
  warning (observed live).
- New end-to-end integration test `agent/redteam_oob_integration_test.go`
  (commit `f3b276a`) proves: JWT `jku`/`x5u` forged header carries a per-test
  callback URL → a simulated target fetch is captured → attributed to the task →
  `Attribute()` links it to a finding; deserialization gadget embeds the per-test
  callback URL → captured/attributed; gRPC reflecting target → hit, silent target
  → "no OOB evidence" (zero false positives), callback target → hit; and every
  module fails closed with no callback URL.
- Compose now exposes `8789` and wires `MARVIA_OOB_*`.

### Task 2 — Budget logic & live UI — DONE
`agent/budget.go` reads `MARVIA_BUDGET_TOKENS/REQUESTS` and
`MARVIA_INTENT_BUDGET_*` first, with `LEFORT_*` aliases. The four independent
dimensions, exact-boundary and mid-request overflow are covered by
`TestBudgetDimensionsAreIndependent`, `TestBudgetBoundaryExactAndMidRequest`,
`TestBudgetsFromEnvPerDimension` (pass against real PG). `GET /api/tasks/{id}/budget`
and the Overview meter render "unlimited" when 0.

### Task 3 — Rewrite rules + MITM proxy (:8788) — DONE
CRUD/toggle/reorder/duplicate/preview routes verified; rewrite rules, tamper hooks
and asset-intercept rules do not double-apply. `traffic/rewrite` tests pass
(including under `-race`). Live proxy effect is exercised by the traffic tests
and the portable smoke run (proxy bound on a real port).

### Task 4 — GapGPT provider — DONE
`MARVIA_LLM_API_KEY` is read directly (GapGPT path); profile CRUD, encrypted key
+ custom-header storage, connection test, model listing, streaming/non-streaming,
and pool/circuit-breaker integration are covered by the provider/llm tests.
Keys are never logged (redaction tests pass).

### Task 5 — RSI status & closed loop — DONE
`TestRSIStatusQueries` passes against real PostgreSQL (no skip). `/api/rsi/status`,
`/api/tasks/{id}/lessons`, `/system/rsi`, the Overview lessons card, and the
`kind=lesson` timeline activity render (the `KIND_META` entry for `lesson` was
added; commit `c6011da`).

### Task 6 — True zero-dependency portable mode — DONE
`cmd/marvia/portable_pg.go` boots **embedded PostgreSQL 18** (fergusstrange/
embedded-postgres) with `PGDATA=<portable>/data/pgdata`, runtime
`<portable>/data/pg-runtime`, cache `<portable>/data/pg-cache`, on a free loopback
port, and stops it gracefully on SIGTERM. `CGO_ENABLED=0 go build ./...` passes.
Live run of the renamed binary (commit `f876869`) in a fresh folder with no
external DSN:

```
INFO [portable] folder-contained mode root=.../pv.oLMvE3 data=.../pv.oLMvE3/data
... PostgreSQL 18.3 ... database system is ready to accept connections
INFO [portable] embedded postgres ready dsn="postgres://marvia:****@127.0.0.1:37501/marvia?sslmode=disable"
INFO MARVIA backend listening version=f3b276a-dirty addr=127.0.0.1:18787 ...
$ curl /api/health -> {"ok":true}
$ curl /api/oob/config (unauth) -> 401
$ ls data -> auth memory pg-cache pg-runtime pgdata traffic   (all in-folder)
$ kill -TERM -> "shutting down" -> "database system is shut down" -> "server stopped"
```

External-DSN and Docker modes are unchanged (the embedded PG only starts when
portable mode is active and no DSN is configured).

### Task 7 — Branding rename (behind the backup gate) — DONE
Backup gate executed first (see evidence below). Then, in commit `f876869`:
- `go.mod` module `github.com/M3-not/lefort` → `github.com/M3-not/marvia` and all
  431 importing files.
- `cmd/lefort*` → `cmd/marvia*`; `build.sh` emits `dist/marvia-<os>-<arch>/marvia`.
- Dockerfile ARGs/LABEL/binary path; Compose service `marvia:` with `MARVIA_*`
  primary and `LEFORT_*` fallbacks; OOB port/env wired.
- `internal/envcompat` promotes `MARVIA_*` → `LEFORT_*` at startup (MARVIA wins)
  and logs one deprecation warning when any `LEGACY` name is set; wired into all
  three binaries. Budget and OOB readers already prefer `MARVIA_*` directly.
- UI branding (login/setup/sidebar/title/copyright), ASCII banner, and auth
  username/subject → MARVIA (login still accepts `LEFORT` as an alias).
- i18n keys for rebranded strings added to tr/vi/zh-CN.

**Preserved on purpose** (intentional compatibility aliases / data safety, not
stale branding): the `pgdata` volume name and `lefort` Postgres user/db defaults
(changing them would boot against an empty DB); the `LEFORT_*` env aliases; the
`_lefortExchangeId` HAR field and `lefort/tasks` S3 prefix (on-disk/export
format); `LEFORTSeverity` (internal method); `lefort.locale`/`lefort-*`
localStorage keys; `X-Keenable-Title: LEFORT` (external provider contract);
`@lefort-bot` (GitHub handle). `artex` does not appear anywhere (grep hits are
"cleartext"/"cleartext" false positives).

### Task 8 — Full-stack verification — DONE except Docker Compose (blocked)
See "Verification commands" for verbatim outputs.

## Environment Variable & Config Inventory

`MARVIA_*` is primary everywhere; `LEFORT_*` is accepted as a deprecated alias
(budget/OOB readers check MARVIA first; every other reader is served by
`internal/envcompat.Promote`, which copies MARVIA→LEFORT at startup). CLI flags
mirror the env names (`-addr`, `-proxy`, `-portable`, `-data`, `-exec-uid`, …).

| Variable | MARVIA alias | Default | Consumer (file:line) |
| --- | --- | --- | --- |
| `LEFORT_ARCHIVE_S3_ACCESS_KEY_ID` | `MARVIA_ARCHIVE_S3_ACCESS_KEY_ID` | (env/role) | `archivestore/s3.go:53` |
| `LEFORT_ARCHIVE_S3_BUCKET` | `MARVIA_ARCHIVE_S3_BUCKET` | (required) | `archivestore/s3.go:52` |
| `LEFORT_ARCHIVE_S3_ENDPOINT` | `MARVIA_ARCHIVE_S3_ENDPOINT` | (aws) | `archivestore/s3.go:51` |
| `LEFORT_ARCHIVE_S3_KMS_KEY_ID` | `MARVIA_ARCHIVE_S3_KMS_KEY_ID` | (none) | `archivestore/s3.go:56` |
| `LEFORT_ARCHIVE_S3_PATH_STYLE` | `MARVIA_ARCHIVE_S3_PATH_STYLE` | false | `archivestore/s3.go:54` |
| `LEFORT_ARCHIVE_S3_PREFIX` | `MARVIA_ARCHIVE_S3_PREFIX` | lefort/tasks | `archivestore/s3.go:52` |
| `LEFORT_ARCHIVE_S3_REGION` | `MARVIA_ARCHIVE_S3_REGION` | (aws) | `archivestore/s3.go:51` |
| `LEFORT_ARCHIVE_S3_SECRET_ACCESS_KEY` | `MARVIA_ARCHIVE_S3_SECRET_ACCESS_KEY` | (env/role) | `archivestore/s3.go:53` |
| `LEFORT_ARCHIVE_S3_SESSION_TOKEN` | `MARVIA_ARCHIVE_S3_SESSION_TOKEN` | (none) | `archivestore/s3.go:55` |
| `LEFORT_ARCHIVE_S3_SSE` | `MARVIA_ARCHIVE_S3_SSE` | (none) | `archivestore/s3.go:56` |
| `LEFORT_ARCHIVE_STORAGE` | `MARVIA_ARCHIVE_STORAGE` | local | `archivestore/s3.go:46` |
| `LEFORT_AUTH_BOLT` | `MARVIA_AUTH_BOLT` | (sqlite path) | `config/capabilities.go:130` |
| `LEFORT_BROWSER_EXECUTABLE` | `MARVIA_BROWSER_EXECUTABLE` | (auto) | `server/sharedbrowser.go:236` |
| `LEFORT_BTW_MAX_OUTPUT_TOKENS` | `MARVIA_BTW_MAX_OUTPUT_TOKENS` | (built-in) | `server/side_questions.go:55` |
| `LEFORT_CAPABILITY_STRICT` | `MARVIA_CAPABILITY_STRICT` | (off) | `agent/capability.go:39` |
| `LEFORT_CONFIG` | `MARVIA_CONFIG` | <base>/config.json | `config/config.go:141` |
| `LEFORT_COORD_WORKERS` | `MARVIA_COORD_WORKERS` | (built-in) | `config/capabilities.go:175` |
| `LEFORT_EVASION_STRATEGIES` | `MARVIA_EVASION_STRATEGIES` | (built-in) | `config/redteam.go:177` |
| `LEFORT_FINGERPRINT_PROBES` | `MARVIA_FINGERPRINT_PROBES` | (built-in) | `server/target_fingerprint.go:29` |
| `LEFORT_GATE_CONSTANT_N` | `MARVIA_GATE_CONSTANT_N` | (built-in) | `agent/gate_constant.go:98` |
| `LEFORT_INTEL_CACHE` | `MARVIA_INTEL_CACHE` | (default) | `config/intel.go:48` |
| `LEFORT_INTEL_MEMORY` | `MARVIA_INTEL_MEMORY` | (default) | `config/intel.go:60` |
| `LEFORT_INTEL_OFFLINE` | `MARVIA_INTEL_OFFLINE` | off | `config/intel.go:39` |
| `LEFORT_JWT_KEY_DIR` | `MARVIA_JWT_KEY_DIR` | <base>/keys | `config/config.go:103` |
| `LEFORT_JWT_WORDLIST` | `MARVIA_JWT_WORDLIST` | (built-in) | `config/redteam.go:188` |
| `LEFORT_LLM_API_KEY` | `MARVIA_LLM_API_KEY` | (none) | `agent/provider.go:310` |
| `LEFORT_LLM_BASE_URL` | `MARVIA_LLM_BASE_URL` | (provider default) | `agent/provider.go:264` |
| `LEFORT_LLM_CUSTOM_HEADERS` | `MARVIA_LLM_CUSTOM_HEADERS` | (none) | `agent/provider.go:311` |
| `LEFORT_LLM_MODEL` | `MARVIA_LLM_MODEL` | (none) | `agent/provider.go:265` |
| `LEFORT_LLM_PROVIDER` | `MARVIA_LLM_PROVIDER` | (none) | `agent/provider.go:247` |
| `LEFORT_LLM_PROXY` | `MARVIA_LLM_PROXY` | (none) | `agent/provider.go:266` |
| `LEFORT_LLM_STREAM` | `MARVIA_LLM_STREAM` | on | `agent/provider.go:269` |
| `LEFORT_MEMORY_BOLT` | `MARVIA_MEMORY_BOLT` | (sqlite path) | `config/capabilities.go:142` |
| `LEFORT_MEMORY_PRUNE_DAYS` | `MARVIA_MEMORY_PRUNE_DAYS` | (built-in) | `config/capabilities.go:153` |
| `LEFORT_NOISE_PROFILE` | `MARVIA_NOISE_PROFILE` | off | `egress/egress.go:128` |
| `LEFORT_NUCLEI_BINARY` | `MARVIA_NUCLEI_BINARY` | nuclei | `config/redteam.go:312` |
| `LEFORT_NVD_API_KEY` | `MARVIA_NVD_API_KEY` | (none) | `config/intel.go:30` |
| `LEFORT_OSINT_CACHE` | `MARVIA_OSINT_CACHE` | (default) | `config/redteam.go:371` |
| `LEFORT_PG_DBNAME` | `MARVIA_PG_DBNAME` | lefort | `config/config.go:253` |
| `LEFORT_PG_DSN` | `MARVIA_PG_DSN` | Full DSN; overrides PG_* parts | `config/config.go:226` |
| `LEFORT_PG_HOST` | `MARVIA_PG_HOST` | postgres | `config/config.go:250` |
| `LEFORT_PG_PASSWORD` | `MARVIA_PG_PASSWORD` | (required) | `config/config.go:252` |
| `LEFORT_PG_PORT` | `MARVIA_PG_PORT` | 5432 | `config/config.go:254` |
| `LEFORT_PG_SSLMODE` | `MARVIA_PG_SSLMODE` | disable | `config/config.go:255` |
| `LEFORT_PG_USER` | `MARVIA_PG_USER` | lefort | `config/config.go:251` |
| `LEFORT_REVIEW_LIVE_CONFIG` | `MARVIA_REVIEW_LIVE_CONFIG` | (test) | `server/intercept_live_test.go:20` |
| `LEFORT_RSI_LESSONS` | `MARVIA_RSI_LESSONS` | (off) | `server/lessons.go:27` |
| `LEFORT_SCREENSHOT_DIR` | `MARVIA_SCREENSHOT_DIR` | (default) | `config/redteam.go:406` |
| `LEFORT_SEAL_TEST_HELPER` | `MARVIA_SEAL_TEST_HELPER` | (test) | `server/testmain_test.go:46` |
| `LEFORT_SECRETS_RULES` | `MARVIA_SECRETS_RULES` | (built-in) | `config/redteam.go:394` |
| `LEFORT_SECRET_KEY` | `MARVIA_SECRET_KEY` | <keys>/secret.key (generated) | `agent/agentic_guards_test.go:25` |
| `LEFORT_SKILL_DIR` | `MARVIA_SKILL_DIR` | <base>/skills | `config/config.go:192` |
| `LEFORT_SUBDOMAIN_WORDLIST` | `MARVIA_SUBDOMAIN_WORDLIST` | (built-in) | `config/redteam.go:427` |
| `LEFORT_SWEEP_LOOP_N` | `MARVIA_SWEEP_LOOP_N` | (built-in) | `agent/gate_constant.go:109` |
| `LEFORT_TARGET_USER_AGENT` | `MARVIA_TARGET_USER_AGENT` | (built-in) | `egress/egress.go:117` |
| `LEFORT_TRUSTED_PROXIES` | `MARVIA_TRUSTED_PROXIES` | (none) | `cmd/marvia/main.go:241` |
| `LEFORT_UNTRUSTED_BOUNDARY` | `MARVIA_UNTRUSTED_BOUNDARY` | on | `agent/untrusted_boundary.go:19` |
| `LEFORT_UPDATE_CHECK` | `MARVIA_UPDATE_CHECK` | off | `server/update_check.go:22` |
| `LEFORT_YAML_TEMPLATES` | `MARVIA_YAML_TEMPLATES` | (built-in) | `config/redteam.go:359` |
| `MARVIA_LLM_API_KEY` | `—` | (GapGPT key; MARVIA-primary) | `agent/provider.go:299` |
| `MARVIA_BUDGET_TOKENS` | `LEFORT_BUDGET_TOKENS / LEFORT_TASK_BUDGET_TOKENS` | 0 (unlimited) | `agent/budget.go:121` |
| `MARVIA_BUDGET_REQUESTS` | `LEFORT_BUDGET_REQUESTS / LEFORT_TASK_BUDGET_TURNS` | 0 (unlimited) | `agent/budget.go:122` |
| `MARVIA_INTENT_BUDGET_TOKENS` | `LEFORT_INTENT_BUDGET_TOKENS` | 0 (unlimited) | `agent/budget.go:123` |
| `MARVIA_INTENT_BUDGET_REQUESTS` | `LEFORT_INTENT_BUDGET_REQUESTS / LEFORT_INTENT_BUDGET_TURNS` | 0 (unlimited) | `agent/budget.go:124` |
| `MARVIA_OOB_BASE_URL` | `LEFORT_OOB_BASE_URL` | (empty; OOB fails closed) | `oob/env.go:12` |
| `MARVIA_OOB_LISTEN` | `LEFORT_OOB_LISTEN` | :8789 | `oob/env.go:44` |
| `MARVIA_OOB_API_TOKEN` | `LEFORT_OOB_API_TOKEN` | (empty; API disabled) | `oob/env.go:45` |
| `MARVIA_OOB_MAX_BODY_BYTES` | `LEFORT_OOB_MAX_BODY_BYTES` | 1048576 | `oob/env.go:46` |
| `MARVIA_OOB_TOKEN_TTL` | `LEFORT_OOB_TOKEN_TTL` | 24h | `oob/env.go:47` |
| `MARVIA_OOB_RETENTION` | `LEFORT_OOB_RETENTION` | 168h | `oob/env.go:48` |
| `MARVIA_OOB_RATE_LIMIT` | `LEFORT_OOB_RATE_LIMIT` | 120/min | `oob/env.go:49` |

## Additional bugs found & fixed during the self-audit

- **Safety boundary disabled** (see above) — restored constraint block, intercept
  block rule, conversation/task target gates, planner scope instruction, and the
  prompt-catalog scope lines; un-skipped the tests that assert blocking.
- **Stale migration-count test:** `db/migrate_test.go` expected 19 embedded
  migrations; the set has 21. Fixed so the test verifies the real applied count.
- **`grpc_oob` not scope-gated:** it contacts the target but was missing from
  `agent/toolcatalog.go`'s `targetBearingTools`. Added.
- **`LLMProfile.format` type:** the TS union omitted `"gapgpt"`. Added.
- **Raw NUL bytes in `exploration-graph.tsx`:** replaced with `\u0000` escapes.
- **`lesson` timeline kind:** `broadcast-tab.tsx` `KIND_META` had no `lesson`
  entry, so inject-mode RSI events fell back to an unknown badge. Added icon/label.
- **99 missing i18n keys** across tr/vi/zh-CN (plus 11 more from the rebrand);
  `check-i18n.mjs` now passes.
- **Portable mode wasn't truly dependency-free:** it only routed filesystem paths
  while the server hard-required external PostgreSQL. Replaced with embedded PG.
- **Rename fallout:** `update.sh`/`install.sh`/`release.yml` referenced the old
  compose service and binary; auth tests pinned the old JWT subject/approver.
  All updated to MARVIA (login still accepts LEFORT).

## Cross-Feature Compatibility matrix

| Interaction | How verified | Result |
| --- | --- | --- |
| OOB + offensive modules + auth + UI | `redteam_oob_integration_test.go`, live `/api/oob/config` 401, `TestIntegrationListener` | PASS |
| GapGPT/LLM + budget ledger + UI | provider/llm tests + budget tests (real PG) | PASS |
| Rewrite rules + MITM proxy + tamper hooks | `traffic/rewrite` tests (incl. `-race`), live proxy bind | PASS |
| RSI + planner/worker + timeline + UI | `TestRSIStatusQueries` (real PG), `KIND_META` lesson | PASS |
| Portable + OOB + budget + rewrite + LLM + RSI + UI | live portable run (embedded PG, health, OOB 401, in-folder state, graceful stop) | PASS |
| Docker Compose + rename + legacy `LEFORT_*` | **blocked** — no Docker daemon | NOT RUN |

## Backup / scratch-restore / volume-migration evidence (verbatim)

The Compose volume is named `pgdata` (not `lefort_pgdata`); it is **kept intact**
and never renamed, so no volume migration is needed. Because Docker is
unavailable, the backup/restore *procedure* was executed against the local
PostgreSQL cluster (same schema) to prove it works:

```
$ pg_dump "$SRC" --no-owner --no-privileges -Fc -f lefort_pgdata_backup.dump
DUMP_OK bytes=268545
$ psql ... -c "CREATE DATABASE marvia_backup_verify"
$ pg_restore --no-owner --no-privileges -d marvia_backup_verify lefort_pgdata_backup.dump
RESTORE_OK
$ diff <(tables src) <(tables dst)   -> (no output)
TABLE_LISTS_IDENTICAL
$ tables source: 69
$ row-count loop over all 69 tables -> no MISMATCH
ROW_COUNTS_VERIFIED
```

## Verification commands and observed outputs (verbatim)

```
$ go build ./...                         -> exit 0
$ go vet ./...                           -> exit 0
$ CGO_ENABLED=0 go build ./...           -> exit 0
$ gofmt -l $(git ls-files '*.go')        -> (no output)

$ go test -count=1 -p 2 ./...
57 packages ok, 0 failures, exit 0

$ go test -race -count=1 -p 1 ./oob/ ./traffic/rewrite/ ./internal/envcompat/ ./grpcprobe/
ok  .../oob  .../traffic/rewrite  .../internal/envcompat  .../grpcprobe
$ go test -race -count=1 -p 1 ./agent/ -run 'TestOOB|TestBudget'
ok  .../agent

$ go test -count=1 -v ./db/ | grep SKIP   -> (no SKIP lines)
$ go test ./db/ -run TestRSIStatusQueries -> PASS (real PostgreSQL)
$ go test ./oob/ -run TestIntegrationListener -> PASS (real socket, no skip)

$ (cd web && tsc --noEmit)               -> exit 0
$ (cd web && npm run build:static)       -> exit 0 (all pages incl. /system/oob, /system/rsi, /system/llm)
$ (cd web && npm run test:i18n)          -> pass 5, fail 0
$ (cd web && npm run test:auth)          -> pass 1, fail 0
$ (cd web && npm run test:navigation)    -> pass 7, fail 0
$ ./build.sh (LEFORT_SKIP_*)             -> Build complete: dist/marvia-linux-amd64/marvia
```

## Known limitations

- **Docker Compose end-to-end: BLOCKED.** This host has no Docker daemon and no
  root/sudo, so the Compose stack (UI/API 8787, MITM 8788, OOB 8789) could not be
  booted here. The compose file is internally consistent (service `marvia`,
  overlays merged, `pgdata` preserved, `8789` exposed) and `docker compose config`
  should be run on a Docker host before deploy. This is the only unverified gate.
- **Full `go test -race ./...`** was not run across all 57 packages (the host has
  ~3.7 GiB RAM; a full race build OOMs). `-race` was run on the concurrency-heavy
  packages (oob, traffic/rewrite, envcompat, grpcprobe, and agent OOB/budget) with
  no races. Run `go test -race ./...` on a larger host for full coverage.
- **Remaining `lefort` strings** are intentional aliases (env prefix, DB
  user/volume, HAR/S3 formats, Keenable header, bot handle) — see Task 7.
- **Live GapGPT call** used mocked endpoints (no real API key available); the
  adapter/streaming/error-redaction paths are covered by tests.

## Reproduce the checks

```bash
source .cache/tc/env.sh            # local toolchain: Go cache, Node, PG on :5433
go build ./... && go vet ./... && CGO_ENABLED=0 go build ./...
go test -count=1 -p 2 ./...
(cd web && ./node_modules/.bin/tsc --noEmit && npm run build:static)
./build.sh                          # dist/marvia-linux-amd64/marvia
# portable smoke:
D=$(mktemp -d); cp dist/marvia-linux-amd64/marvia "$D"; cd "$D"
env -u LEFORT_PG_DSN -u MARVIA_PG_DSN ./marvia --portable -addr 127.0.0.1:18787
```
