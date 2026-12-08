# MARVIA

**Autonomous, LLM-driven penetration testing that keeps its receipts.**

MARVIA is a self-hosted multi-agent offensive-security platform. A planner explores a
target surface, workers run real tools, and every finding stays bound to the assets and
HTTP traffic that prove it. It is built for authorized engagements only.

[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-6b34db)](LICENSE)
[![Go](https://img.shields.io/github/go-mod/go-version/M3-not/MARVIA?color=6b34db)](go.mod)
[![CI](https://github.com/M3-not/MARVIA/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/M3-not/MARVIA/actions/workflows/ci.yml)

See [INSTALL.md](INSTALL.md) for the detailed install guide, [SECURITY.md](SECURITY.md) for the
security policy, and [docs/](docs/) for architecture and operations notes.

**v1.0 release:** see [RELEASE_v1.0.md](RELEASE_v1.0.md) for the feature map, verification
matrix and roadmap. To explore MARVIA without a live target or LLM credits, use the
**One-Click Demo**: Dashboard → *Load Demo Engagement* (or `POST /api/demo/seed`). It seeds a
tagged `[DEMO]` engagement locally, makes zero outbound connections, and can be removed with
*Clear Demo Data*.

## What it does

MARVIA is a complete, working system: the backend, the embedded Next.js console, the recording
proxy, and the offline intelligence CLI all build from this checkout.

### Core agent loop

- **Dual-graph model.** An *exploration graph* records what the agent tried and learned; an
  *asset graph* records domains, subdomains, services, endpoints and scope. PostgreSQL is the
  system of record, with embedded schema and numbered migrations applied at startup.
- **Planner + workers.** One planner loop per task emits intents; N worker goroutines claim and
  execute them. The loop wakes on graph changes (debounced).
- **Goals and proof.** Goals are decomposed, judged by the planner, and proved against recorded
  evidence. A coverage ledger tracks what has been tested.
- **Budgets and lifecycle.** Per-task and per-intent token/turn budgets, pause/drain/delete
  transitions, and a forced wrap-up path.
- **Human-in-the-loop chat.** A main agent serves the UI chat over SSE, with steering, hints and
  live worker output.
- **Tool catalog.** Built-in domain tools are seeded into a DB-overridable catalog; descriptions,
  schemas and per-agent bindings can be edited in the UI while handlers stay in code.
- **Safety gates.** Scope/target extraction, a stateful per-host mutation-lease guard, tool
  approval/interception, and an untrusted-output boundary that frames tool results as data.
- **Multi-provider LLM pool.** Provider profiles, failover, rotation and usage records.

### Capability modules

- **Recon and enrichment:** DNS/HTTP asset enrichment, subdomain enumeration, bbot import, nmap
  XML import.
- **Scanning:** Nuclei runner, YAML template engine, secret scanning, screenshot capture.
- **OSINT:** passive Shodan/Censys/FOFA lookups (no target contact).
- **Offensive testing:** WAF/IDS fingerprinting and payload wrapping, timing profiles, OAuth/JWT/
  SAML analysis, HTTP/2 request builders, gRPC/Protobuf fuzzing, race testing,
  business-logic analysis, cloud metadata (IMDS) probes, Kubernetes scanning, GraphQL auditing,
  WebSocket fuzzing, deserialization and parameter-pollution checks, attack-path scoring, hash
  cracking, and post-exploitation mapping.
- **Traffic:** recording MITM proxy, HAR import/export, tamper/rewrite hooks, SOCKS5 (TCP and
  UDP), transparent TCP proxying, and WebSocket capture.
- **Evidence:** traffic/evidence store with finding-proof binding. Captured body blobs are
  integrity-checked on disk (SHA-256), not encrypted at rest; see
  [Encryption at rest](#encryption-at-rest) for exactly what is sealed.
- **Dedup and diff:** finding deduplication plus run-to-run differential reports (Markdown and
  SARIF) through `marvia-intel diff`.
- **Cloud and post-ex:** S3 task archives, EC2/IAM enumeration, Sliver session import, and
  reverse-shell command rendering.

### Egress and evasion

- **Noise profiles** (`off`, `quiet`, `balanced`, `aggressive`) with jitter, 429/503 backoff and
  identical-GET coalescing.
- **Egress guard:** an optional Linux sidecar that enforces a DNS-driven allowlist with firewall
  rules.
- **Proxy paths:** SOCKS5 (TCP/UDP) and a transparent TCP proxy, all paced by the egress layer.
- **Target gate:** every tool that can reach a target declares its target; unknown tools are
  scanned by default.

### Reporting and intelligence

- **Reports:** Markdown, CSV and PDF, plus SARIF and differential reports.
- **Intel enrichment:** NVD/CVSS v3.1 scoring, ATT&CK/kill-chain mapping, OWASP/CWE compliance,
  an offline heuristic fallback, a SQLite NVD cache, and cross-run engagement memory. The
  `intel/` layer is analysis-only and never contacts a target.
- **RSI lessons:** evidence-gated lessons extracted from closed tasks, with a status page
  (`/system/rsi`) showing the current mode, the library, and the usage history. `off` and
  `shadow` are measurement-only; `inject` is the only mode that appends lessons to planner and
  worker prompts, and each injection is recorded on the scan timeline.
- **Notifications:** email and chat channels.

## Requirements

| Component | Version |
| --- | --- |
| Go | 1.26.8 (see `go.mod`) |
| Node.js | 22 LTS (Next.js 16 requires >= 20.9) |
| PostgreSQL | 16 (Docker Compose starts it) |
| Docker | Engine 24+ / Desktop, Compose v2, buildx (for the Docker path) |
| Ports | `8787` (console) and `8788` (recording proxy) |

Optional host tools enable specific capabilities: `nuclei`, `bbot`, `nmap`, `sqlmap`, and a
Chromium/Playwright browser. Each capability reports a clear "missing dependency" error when its
tool is absent.

## Quick start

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

### Local build

```bash
git clone https://github.com/M3-not/MARVIA.git
cd MARVIA

# 1. PostgreSQL on 127.0.0.1:5433 (matches config.example.json)
docker run -d --name marvia-pg -p 127.0.0.1:5433:5432 \
  -e POSTGRES_USER=lefort -e POSTGRES_PASSWORD=lefort -e POSTGRES_DB=lefort \
  postgres:16-alpine

# 2. Configuration
cp config.example.json config.json
# set database.password to "lefort" (the example ships an empty password)

# 3. Frontend static export, embedded into the binary
cd web && npm install && npm run build:static && cd ..
mkdir -p server/webui/dist
cp -r web/out/. server/webui/dist/

# 4. Binary
CGO_ENABLED=0 go build -tags embedui -o marvia ./cmd/marvia

# 5. Run
./marvia
```

Open <http://localhost:8787>. `./build.sh` performs steps 3 and 4 in one command.

> `npm run build` alone produces a server-rendered `.next` build and is not what the embedded
> binary uses. Use `npm run build:static`, which exports `web/out` for `go:embed`.

## Configuration

Configuration comes from a JSON file (`LEFORT_CONFIG`, else `./config.json`, else `config.json`
next to the binary) and from environment variables. Environment variables win over the file.
`config.example.json` documents every block. The Docker path reads `.env` through Compose; the
Go binary itself does not read `.env`.

> **Env prefix:** `MARVIA_*` is the primary prefix. The historical `LEFORT_*` names are still
> accepted as deprecated aliases (MARVIA wins when both are set; one deprecation warning is
> logged at startup). The tables below keep the legacy spelling for continuity; prefix a name
> with `MARVIA_` instead of `LEFORT_` to use the primary form. The full inventory is in
> [PHASE3_REPORT.md](PHASE3_REPORT.md#environment-variable--config-inventory).

### Database

| Variable | Type | Default | Description |
| --- | --- | --- | --- |
| `LEFORT_PG_DSN` | URL | — | Full PostgreSQL DSN; overrides the component variables and the file. |
| `LEFORT_PG_HOST` | string | — | Database host. |
| `LEFORT_PG_PORT` | int | `5432` | Database port. |
| `LEFORT_PG_USER` | string | — | Database user. |
| `LEFORT_PG_PASSWORD` | string | — | Database password (percent-encoded when assembled). |
| `LEFORT_PG_DBNAME` | string | — | Database name. |
| `LEFORT_PG_SSLMODE` | string | `disable` | libpq SSL mode. |

There is no built-in database fallback: startup fails with a message naming the config path it
inspected when no database is configured.

### Portable mode

`--portable` runs the binary folder-contained: config, JWT/secret keys, skills, logs and the data
directory all resolve under one directory next to the executable. It is auto-detected when a
`data/` directory or a `PORTABLE` marker sits beside a distributed binary. An environment
variable the operator sets explicitly still wins, so an override is never silently replaced.
No path in configuration needs to be absolute.

Portable Mode embeds PostgreSQL 18 (`cmd/marvia/portable_pg.go`, via
`fergusstrange/embedded-postgres`). On first run it downloads the PostgreSQL binaries for the
host platform into `<portable>/data/pg-cache`; later runs reuse them. The cluster lives in
`<portable>/data/pgdata`, runtime files in `<portable>/data/pg-runtime`, and the server binds a
free loopback port. If an operator supplies `LEFORT_PG_DSN` (or a config file), that external
database wins and the embedded instance is not started. Everything the server writes stays
inside the portable folder, so a Portable deployment can be moved or deleted as a unit.

Choose the deployment that fits:

- **Docker Compose** — the supported multi-container path with a managed PostgreSQL service;
  best for a shared host and upgrades via `./update.sh`.
- **Installed** — a native binary plus an operator-managed PostgreSQL; best for systemd hosts.
- **Portable** — one folder and one process with an embedded PostgreSQL; best for evaluation,
  demos and air-gapped copies. The first run needs network access to fetch the PostgreSQL
  binaries unless the cache is pre-populated.

> Storage is PostgreSQL in every mode. A SQLite dialect is a v2.0 item; the query layer relies on
> JSONB, array columns, `= ANY(...)`, `DISTINCT ON` and other PostgreSQL-only SQL.

### Encryption at rest

MARVIA is precise about what is encrypted versus what is integrity-checked:

- **Sealed (AES-256-GCM, `db/secrets.go`):** API keys and provider credentials, proxy
  credentials, MCP environment values, task credentials, captured authentication headers, and
  the sealed traffic rewrite/tamper rule bodies. Each value uses a fresh nonce and an AAD of
  `table.column`; the key is `LEFORT_SECRET_KEY` or the generated `secret.key`.
- **Integrity-checked (SHA-256), not encrypted:** captured traffic and evidence body blobs on
  disk. They are hashed so tampering is detectable, but anyone with filesystem access can read
  them. Protect the data directory with host permissions and full-disk encryption.
- **Server-side encryption (optional):** S3 task archives use SSE (`LEFORT_ARCHIVE_S3_SSE`,
  `AES256` or `aws:kms`) when enabled.

### Core server

| Variable | Type | Default | Description |
| --- | --- | --- | --- |
| `LEFORT_CONFIG` | path | `./config.json` | Config file override. |
| `LEFORT_SKILL_DIR` | path | `<base>/skills` | Skill root (one `SKILL.md` per subdirectory). |
| `LEFORT_JWT_KEY_DIR` | path | `<base>` | Directory holding `jwt.key` and `secret.key`. |
| `LEFORT_SECRET_KEY` | base64/hex | generated file | Master key for sealed database secrets. |
| `LEFORT_TRUSTED_PROXIES` | CSV CIDRs | empty | Reverse proxies whose `X-Forwarded-For` is trusted. |
| `LEFORT_UNTRUSTED_BOUNDARY` | bool | on | Frame tool output in nonce-tagged markers. |
| `LEFORT_UPDATE_CHECK` | bool | off | Check GitHub releases for a newer version. |
| `LEFORT_RSI_LESSONS` | `off`/`shadow`/`inject` | `off` | RSI lesson selection mode. |
| `LEFORT_CONTEXT_TELEMETRY` | bool | off | Per-call LLM context-size telemetry. |
| `LEFORT_CAPABILITY_STRICT` | bool | off | Fail closed on capability mismatches. |
| `LEFORT_CTF_STRICT` | bool | off | Strict CTF-mode gating. |
| `LEFORT_STATEFUL_GUARD` | bool | off | Enable per-host mutation leases. |
| `LEFORT_STATEFUL_LEASE_TTL_S` | int | `900` | Mutation-lease TTL in seconds. |
| `LEFORT_COORD_ENABLED` | bool | off | Enable cross-worker coordination. |
| `LEFORT_COORD_WORKERS` | int | `4` | Coordination worker count. |
| `LEFORT_TOOL_RAG` | bool | off | Enable tool retrieval. |
| `LEFORT_TOOL_RAG_TOPK` | int | `12` | Retrieved tool count. |
| `LEFORT_GATE_CONSTANT_N` | int | `5` | Constant-gate sweep size (2–100). |
| `LEFORT_GATE_CONSTANT_STRICT` | bool | off | Strict constant-gate mode. |
| `LEFORT_SWEEP_LOOP_N` | int | `8` | Sweep-loop bound. |
| `LEFORT_CACHE_PREFIX` | bool | off | Enable the worker system-prompt cache-prefix split. |
| `LEFORT_BTW_MAX_OUTPUT_TOKENS` | int | `8192` | Max output tokens for side questions (256–32768). |
| `LEFORT_MCP_ALLOW_LOCAL` | bool | off | Allow local MCP endpoints. |
| `LEFORT_NOTIFY_ALLOW_LOCAL` | bool | off | Allow local notification endpoints. |
| `LEFORT_BROWSER_EXECUTABLE` | path | auto | Chromium/Chrome executable for the browser tools. |
| `LEFORT_SHARED_BROWSER` | bool | off | Share one browser across tasks. |
| `LEFORT_SHARED_BROWSER_LOCK_TIMEOUT` | duration | — | Shared-browser lock timeout. |
| `LEFORT_EXEC_UID` | int | `10001` | UID for agent processes (`-1` disables the drop). |
| `LEFORT_EXEC_GID` | int | `10001` | GID for agent processes. |
| `LEFORT_EXEC_BASH` | path | `/bin/bash` | Shell used for Bash tools. |
| `LEFORT_EXEC_HOME` | path | — | HOME for agent processes. |
| `LEFORT_EXEC_KEEP` | bool | off | Keep the executor environment. |

### LLM

| Variable | Type | Default | Description |
| --- | --- | --- | --- |
| `LEFORT_LLM_PROVIDER` | string | auto | Provider (`anthropic`, `openai`, `openai-responses`, `ollama`, `gapgpt`, `bedrock-gateway`). |
| `LEFORT_LLM_MODEL` | string | — | Default model. |
| `LEFORT_LLM_BASE_URL` | URL | — | OpenAI-compatible base URL. |
| `LEFORT_LLM_API_KEY` | string | — | API key (also `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` / `GAPGPT_API_KEY`). |
| `LEFORT_LLM_PROXY` | URL | — | Outbound proxy for LLM calls. |
| `LEFORT_LLM_STREAM` | bool | on | Stream completions. |
| `LEFORT_LLM_CUSTOM_HEADERS` | JSON | — | Extra request headers. |
| `LEFORT_LLM_PRIVATE_ENDPOINTS` | CSV `host:port` | — | Private addresses the model-list fetch may reach. |

**GapGPT** is a first-class OpenAI-compatible provider alongside OpenAI, Anthropic, Ollama and
Bedrock-gateway. Select it in **System → LLM**, set the API key (and optionally a base URL and
model; the default base is `https://api.gapgpt.app/v1`), and use the connection test. Its token
usage flows through the same metering ledger that feeds the budget display.

### Budgets

| Variable | Type | Default | Description |
| --- | --- | --- | --- |
| `MARVIA_BUDGET_TOKENS` | int | `2000000` | Whole-task token cap. `0` = unlimited tokens (independent of the request cap). |
| `MARVIA_BUDGET_REQUESTS` | int | `1000` | Whole-task request (turn) cap. `0` = unlimited requests. |
| `MARVIA_INTENT_BUDGET_TOKENS` | int | `500000` | Per-worker token cap. `0` = unlimited. |
| `MARVIA_INTENT_BUDGET_REQUESTS` | int | `100` | Per-worker request cap. `0` = unlimited. |

Unset variables use the finite defaults above; an explicit `0` disables that
dimension only (tokens `0` + requests `1000` means unlimited tokens but 1000
requests). Both `0` means fully unlimited and no ledger is created. The
deprecated `LEFORT_BUDGET_*`, `LEFORT_TASK_BUDGET_*` and
`LEFORT_INTENT_BUDGET_*` aliases are still accepted.

### Egress and evasion

| Variable | Type | Default | Description |
| --- | --- | --- | --- |
| `LEFORT_NOISE_PROFILE` | `off`/`quiet`/`balanced`/`aggressive` | `off` | Request pacing profile. |
| `LEFORT_TARGET_USER_AGENT` | string | — | User-Agent applied to target requests under a profile. |
| `LEFORT_EGRESS_STEALTH` | bool | off | Stealth egress mode. |
| `LEFORT_SOCKS5_ENABLED` | bool | false | Start the SOCKS5 listener. |
| `LEFORT_SOCKS5_ADDR` | addr | `127.0.0.1:1080` | SOCKS5 listen address. |
| `LEFORT_SOCKS5_UDP_ENABLED` | bool | false | Enable SOCKS5 UDP associate. |
| `LEFORT_TRANSPARENT_TCP_ENABLED` | bool | false | Start the transparent TCP proxy. |
| `LEFORT_TRANSPARENT_TCP_ADDR` | addr | — | Transparent proxy listen address. |
| `LEFORT_TRANSPARENT_REDIRECT_CHILD` | bool | false | Run the redirect helper as a child. |
| `LEFORT_TAMPER_HOOKS_ENABLED` | bool | false | Enable traffic tamper hooks. |
| `LEFORT_FINGERPRINT_PROBES` | bool | off | Enable target fingerprint probes. |

### Intelligence

| Variable | Type | Default | Description |
| --- | --- | --- | --- |
| `LEFORT_NVD_API_KEY` | string | — | NVD API key (higher rate limit). |
| `LEFORT_INTEL_OFFLINE` | bool | false | Disable NVD access; use the local heuristic. |
| `LEFORT_INTEL_CACHE` | path | `data/intel/nvd-cache.sqlite` | NVD cache. |
| `LEFORT_INTEL_MEMORY` | path | `data/intel/engagement-memory.sqlite` | Engagement memory. |

### Red-team capabilities

| Variable | Type | Default | Description |
| --- | --- | --- | --- |
| `LEFORT_NUCLEI_BINARY` | path | `nuclei` | Nuclei executable. |
| `LEFORT_NUCLEI_RATE` | int | `50` | Nuclei rate limit. |
| `LEFORT_NUCLEI_CONCURRENCY` | int | `25` | Nuclei concurrency. |
| `LEFORT_NUCLEI_TIMEOUT_SECONDS` | int | `900` | Nuclei timeout. |
| `LEFORT_YAML_TEMPLATES` | path | `data/yamltpl` | YAML template directory. |
| `LEFORT_OSINT_CACHE` | path | `data/osint/cache.sqlite` | OSINT cache. |
| `LEFORT_OSINT_TIMEOUT_SECONDS` | int | `30` | OSINT request timeout. |
| `LEFORT_SECRETS_RULES` | path | `data/secrets/rules.yaml` | Secret-scanning rules. |
| `LEFORT_SCREENSHOT_DIR` | path | `data/screenshots` | Screenshot output directory. |
| `LEFORT_SUBDOMAIN_WORDLIST` | path | — | Subdomain wordlist. |
| `LEFORT_SUBDOMAIN_CONCURRENCY` | int | — | Subdomain enumeration concurrency. |
| `LEFORT_SUBDOMAIN_MAX_WORDS` | int | — | Subdomain word cap. |
| `LEFORT_EVASION_STRATEGIES` | path | `data/evasion/strategies.yaml` | Evasion strategy file. |
| `LEFORT_JWT_WORDLIST` | path | `data/wordlists/jwt-secrets.txt` | JWT secret wordlist. |

### Out-of-band callbacks (OOB)

The OOB receiver confirms blind/out-of-band vulnerabilities (JWT `jku`/`x5u`, gRPC reflection,
deserialization). The capture listener is open by design so a target can reach it; **retrieving
and deleting captured evidence requires the normal API token**. Bodies are size-limited,
content-sniffed, and never executed or followed. Tokens are cryptographically random (256-bit)
and expire.

| Variable | Type | Default | Description |
| --- | --- | --- | --- |
| `MARVIA_OOB_BASE_URL` | URL | — | **Externally reachable** callback base URL. Required for any target outside the local Docker network; when unset, OOB-dependent tests fail closed and the UI warns. Never auto-detected. |
| `MARVIA_OOB_LISTEN` | addr | `:8789` | Capture listener address (expose this port in Compose). |
| `MARVIA_OOB_API_TOKEN` | string | — | Optional bearer for the capture API (the main API JWT also works). |
| `MARVIA_OOB_MAX_BODY_BYTES` | int | `1048576` | Maximum captured body size (1 MiB). |
| `MARVIA_OOB_TOKEN_TTL` | duration | `24h` | Callback-token lifetime. |
| `MARVIA_OOB_RETENTION` | duration | `168h` | Auto-purge captured hits after this window (7 days). |
| `MARVIA_OOB_RATE_LIMIT` | int | `120` | Hits per source IP per minute. |

Evidence is viewable in the UI under **System → OOB Evidence** (`/system/oob`).

### Rewrite rules

Rules rewrite proxied requests and responses on the MITM proxy (port 8788) and take effect
immediately after save. Match on method, host, path/body regex, header, content-type and status;
act by replacing body/headers/status, redirecting, dropping, delaying, or injecting. Manage them
at **Functions → Rewrite Rules** (`/function/traffic/rewrite`); the API lives under
`/api/traffic/rewrite-rules` and includes a `/test` preview, `/reorder`, and `/{id}/duplicate`.

### Task archive (S3)

| Variable | Type | Default | Description |
| --- | --- | --- | --- |
| `LEFORT_ARCHIVE_STORAGE` | `local`/`s3` | `local` | Archive backend. |
| `LEFORT_ARCHIVE_S3_ENDPOINT` | URL | — | S3 endpoint. |
| `LEFORT_ARCHIVE_S3_REGION` | string | — | S3 region. |
| `LEFORT_ARCHIVE_S3_BUCKET` | string | — | S3 bucket. |
| `LEFORT_ARCHIVE_S3_PREFIX` | string | — | Key prefix. |
| `LEFORT_ARCHIVE_S3_ACCESS_KEY_ID` | string | — | Access key. |
| `LEFORT_ARCHIVE_S3_SECRET_ACCESS_KEY` | string | — | Secret key. |
| `LEFORT_ARCHIVE_S3_SESSION_TOKEN` | string | — | Session token. |
| `LEFORT_ARCHIVE_S3_PATH_STYLE` | bool | false | Use path-style addressing. |
| `LEFORT_ARCHIVE_S3_SSE` | string | — | Server-side encryption mode. |
| `LEFORT_ARCHIVE_S3_KMS_KEY_ID` | string | — | KMS key ID. |

### Memory and auth stores

| Variable | Type | Default | Description |
| --- | --- | --- | --- |
| `LEFORT_AUTH_BOLT` | path | `<data>/auth.db` | Auth BoltDB path. |
| `LEFORT_MEMORY_BOLT` | path | `<data>/memory.db` | Memory BoltDB path. |
| `LEFORT_MEMORY_PRUNE_DAYS` | int | `90` | Memory retention. |

Internal test-only hooks (for example `LEFORT_SEAL_TEST_HELPER`) are intentionally not listed.

## Architecture

MARVIA is a Go backend with an embedded Next.js console and PostgreSQL as the system of record.
Each task owns an exploration graph and contributes to a shared asset graph. A single planner
loop reads the route, queries assets, judges goals and emits intents onto the exploration graph;
worker goroutines claim intents, run tools, and write results back. Findings, traffic and evidence
are persisted in PostgreSQL and the evidence store, and every finding can be bound to the HTTP
traffic that proves it.

Capabilities are ordinary tools assembled per agent role. The tool catalog is seeded from code
into the database so operators can edit descriptions, schemas and per-agent bindings without
changing handlers. Tool calls pass through the guard/interception gates; target-bearing calls are
extracted and scope-checked, and outbound requests are paced by the egress layer. The recording
proxy (default `127.0.0.1:8788`) captures HTTP/WebSocket traffic for evidence.

The `intel/` layer sits outside the agent loop. It enriches findings with CVE/CVSS/ATT&CK/CWE data,
imports OpenAPI and Nuclei exports, stores engagement memory in SQLite, and renders reports. It is
analysis-only: the only outbound request is the NVD API, which degrades to a local heuristic when
offline. The `marvia-intel` CLI exposes the same functionality without the server.

## Development

Run the backend and the frontend dev server together:

```bash
cd web && npm run dev &
go run ./cmd/marvia
```

The dev server proxies `/api/*` to `http://localhost:8787`; override with `LEFORT_API`.

Run the canonical checks:

```bash
./scripts/verify.sh            # gofmt, build, vet, go test, web type-check/unit, shell checks
./scripts/verify.sh --full     # also go test -race and the static web build
./scripts/verify.sh --go-only  # skip the web checks
```

Plain Go commands also work: `go build ./...`, `go test ./...`, `go vet ./...`.

## Docker

```bash
docker compose up -d --build
```

The base file maps `8787` and `8788` to localhost and starts PostgreSQL 16. On Docker Desktop
(Windows/macOS), layer the desktop overlay so agent isolation uses named volumes:

```bash
docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d --build
```

To run the published image instead of building, use `docker-compose.ghcr.yml`. To add the Linux
egress allowlist, use `docker-compose.egress.yml`. See [docs/OPS.md](docs/OPS.md) for backups,
updates and systemd deployment.

## Contributing

Issues and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first. Keep changes
focused, add tests next to the code, and run `./scripts/verify.sh` before opening a PR.

## License

MARVIA is released under the GNU Affero General Public License v3.0. See [LICENSE](LICENSE).

> **Authorized testing only.** Use MARVIA solely against systems you own or are explicitly
> engaged to assess. The scope and target gates exist to keep work inside an approved engagement.
