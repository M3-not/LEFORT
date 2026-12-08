# Red-team expansion

This document describes the twelve capabilities added on the
`feature/redteam-expansion` branch, how they integrate with the existing MARVIA
infrastructure, and the configuration keys that control them. Everything here
is for **authorized testing only** and stays inside the existing scope gate.

## Active execution and scanning

- `nuclei/` — native Nuclei runner. Locates the binary (`nuclei.binary` /
  `LEFORT_NUCLEI_BINARY` / `PATH`), builds controlled arguments, streams JSONL,
  and emits `scan.Finding`. A missing binary returns `nuclei.ErrCapabilityMissing`.
  The process runs in its own process group and is killed on the task deadline.
- `yamltpl/` — dependency-free YAML template engine (HTTP + DNS matchers,
  extractors, severity/CVSS metadata) with embedded starter templates. It uses
  the same `scan.Finding` shape as the Nuclei runner.
- `enrich/` — wordlist subdomain enumeration and a takeover detector with a
  fingerprint table. Verdicts are written to the subdomain asset's `extra` JSONB.

## Intelligence and enrichment

- `intel/` — CVE→PoC reference mapper. It queries cached/local mappings, the
  GitHub advisory API, `nomi-sec/PoC-in-GitHub`, and produces an ExploitDB search
  link. References are links and metadata only; no PoC is downloaded or run.
- `osint/` — Shodan/Censys/Fofa passive recon. Requests go through `egress`,
  responses are cached, quota/429 responses back off and then return
  `osint.ErrQuotaExhausted`. Results are ingested into the asset graph before
  any direct contact.
- `secrets/` — regex + entropy credential scanner over captured responses, JS
  and HTML. Reports only a redacted preview; the full value is stored in the
  local evidence store via `evidence.Store.PutArtifact`.

## Reporting and analysis

- `report/sarif.go` — SARIF 2.1.0 export with rule ids from type+check, severity
  mapping, URL locations, and CWE/CVE tags. `ValidateSARIF` checks structure.
- `diff/` — new/fixed/regressed/unchanged classification over two runs, after
  deduplication. Emits Markdown and SARIF (`baselineState` + `suppressions`).
- `dedup/` — canonical fingerprint (scheme+host+port, path template, type,
  parameter/template id) plus near-duplicate title/description similarity.
  Clusters keep the highest-severity instance and record merge provenance.

## Infrastructure and stealth

- `egress/` — SOCKS5/Tor dialer. `socks5://host:port` or `tor` (127.0.0.1:9050).
  DNS goes through the proxy by default; an unreachable endpoint fails closed.
- `egress/uapool/` — standalone UA rotation (per-request, per-host-session,
  weighted, sticky) decoupled from the egress off switch.
- `browser/` — screenshot capture, dHash/pHash fingerprints, change detection,
  diff overlays, and a change finding. A CDP adapter drives the shared browser.

## Configuration

All keys are optional and additive; see `config.example.json`. Environment
variables override the file. Secrets (OSINT keys) may live in the credential
store instead of the config file.

## Tool registration

The host injects `agent.RedteamDeps` (proxy, traffic, evidence, screenshotter,
config). The tools `scan_nuclei`, `scan_yaml_templates`, `osint_lookup`,
`scan_secrets` and `capture_screenshot` are registered for workers and the main
agent. A missing dependency produces a clear capability-missing error.
