# Offensive expansion (Groups 1-6)

This document covers the fourteen capabilities added on top of the previous
red-team batch. Everything is for **authorized testing only** and stays inside
the existing scope gate. All target-bound traffic goes through the egress
governor; nothing bypasses the proxy or pacing.

## Group 1 — Evasion and anti-detection

- `evasion/` — WAF/IDS/CDN fingerprinting with controlled benign probes and a
  signature table for Cloudflare, Akamai, AWS WAF, F5 BIG-IP, ModSecurity,
  Imperva and Sucuri. Per-vendor strategies are loaded from YAML at runtime
  (`evasion.strategy_file` / `LEFORT_EVASION_STRATEGIES`) and cover case
  variation, chunked/multipart encoding, SQL/XSS comment insertion and header
  order. The `evasion_wrap` tool returns wrapped payloads for the HTTP tool.
- `egress/timing/` — standalone jitter engine (uniform, gaussian, exponential),
  per-host token pacing with burst limits, low-and-slow batch planning over a
  configured window, and a decoy-traffic mixer. Independent of the egress off
  switch.

## Group 2 — Authentication and session depth

- `auth/oauth/` — discovery fetch, provider fingerprint (Keycloak, Okta, Azure
  AD, Auth0, Cognito), grant-type detection, state/CSRF, redirect_uri bypasses,
  PKCE downgrade, nonce and implicit-flow checks. Every finding names its RFC
  6749 / RFC 7636 / OIDC Core clause.
- `auth/jwt/` — alg:none, RS256→HS256 key confusion, kid injection, jku/x5u OOB,
  exp/nbf skew, weak-secret brute force and embedded JWK. Tokens are extracted
  from Authorization headers, cookies and URL parameters.
- `auth/saml/` — base64+deflate/gzip decoding, signature checks, replay/XXE
  checks and eight XSW variants.

## Group 3 — Protocol and transport depth

- `proxy/` — HTTP/2 ALPN, h2c upgrade, pseudo-header control, HEADERS+
  CONTINUATION smuggling frames, PRIORITY inversion and HPACK table injection.
  HTTP/3 is behind a pluggable `QUICClient` (`RegisterQUICClient`) so the build
  does not force a quic-go dependency; 0-RTT replay is detected from
  `Early-Data: 1`.
- `proto/` — gRPC/gRPC-Web discovery, a raw Protobuf encoder/decoder and fuzz
  cases for type confusion, omitted required fields, deep nesting, large
  repeated fields, field 0 and reserved fields.

## Group 4 — Logic and race conditions

- `race/` — concurrent bursts (2-50) with last-byte-sync and TOCTOU detection
  (inconsistent state, duplicate creation, counter anomalies, partial writes,
  divergent content).
- `logic/` — multi-step flow modelling and checks for step skipping, forced
  browsing, parameter tampering, negative quantity and token replay. Payment,
  privilege and account flows are tagged high priority.

## Group 5 — Cloud-native and infrastructure

- `cloud/meta/` — IMDSv1/v2, GCP, Azure, DigitalOcean and Oracle probing through
  an SSRF vector. Credentials are sealed with the instance secret key (AES-256-GCM,
  `db/secrets.go`) and redacted in findings. AWS credentials are validated with
  `sts:GetCallerIdentity` only and never used further.
- `cloud/k8s/` — discovery of API/kubelet/etcd/dashboard surfaces and checks for
  unauthenticated access, anonymous binding, privileged RBAC, SA-token automount,
  hostPath mounts and privileged containers, plus container-escape indicators.

## Group 6 — Intelligence and prioritization

- `planner/` — autonomous attack-path scorer. It sends assets, CVSS findings,
  confirmed ATT&CK techniques and unexplored surface to the LLM gateway and
  persists a ranked live-plan artifact. `max_llm_calls_per_round`, a minimum
  confidence threshold and a manual-mode disable flag are configurable.
- `fuzz/` — JavaScript prototype pollution (`__proto__`, `constructor.prototype`,
  `__proto__[x]`) for JSON, query and GraphQL, plus mass-assignment comparison.
- `fuzz/deser/` — Java/PHP/Python/Ruby/.NET detection and confirm-only OOB
  gadget payloads. A received callback confirms deserialization without
  triggering RCE.

## OOB dependency

The JWT jku/x5u, gRPC and deserialization checks use the `oob.Server` interface.
Install the concrete callback server with `oob.SetServer`. Until it is merged,
`oob.NewStub` records issued tokens locally so the callers compile and tests
stay hermetic.

## Tools

`evasion_fingerprint`, `evasion_wrap`, `timing_profile`, `oauth_analyze`,
`jwt_attack`, `saml_analyze`, `h2_request`, `proto_fuzz`, `race_test`,
`logic_analyze`, `imds_probe`, `k8s_scan`, `attack_path_score`,
`pollution_scan` and `deser_scan` are registered for workers and the main agent.
Findings are returned in the same shape as the prior batch and flow through
`report_finding` (finding model, dedup engine, Markdown/CSV/PDF/SARIF exporters).
