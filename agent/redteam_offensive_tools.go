package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/M3-not/marvia/auth/jwt"
	"github.com/M3-not/marvia/auth/oauth"
	"github.com/M3-not/marvia/auth/saml"
	"github.com/M3-not/marvia/cloud/k8s"
	"github.com/M3-not/marvia/cloud/meta"
	"github.com/M3-not/marvia/egress/timing"
	"github.com/M3-not/marvia/evasion"
	"github.com/M3-not/marvia/fuzz"
	"github.com/M3-not/marvia/fuzz/deser"
	"github.com/M3-not/marvia/grpcprobe"
	"github.com/M3-not/marvia/logic"
	"github.com/M3-not/marvia/oob"
	"github.com/M3-not/marvia/planner"
	"github.com/M3-not/marvia/proto"
	"github.com/M3-not/marvia/proxy"
	"github.com/M3-not/marvia/race"
)

// offensiveTools returns the Group 1-6 tools. They are additive to the prior
// batch's red-team tools and share the same dependency bundle.
func (t *ToolSet) offensiveTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.evasionFingerprint(), t.evasionWrap(),
		t.timingProfile(),
		t.oauthAnalyze(), t.jwtAttack(), t.samlAnalyze(),
		t.h2Request(), t.protoFuzz(),
		t.raceTest(), t.logicAnalyze(),
		t.imdsProbe(), t.k8sScan(),
		t.attackPathScore(),
		t.pollutionScan(), t.deserScan(), t.grpcOOB(),
	}
}

func (t *ToolSet) evasionFingerprint() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "evasion_fingerprint",
		Description: "Fingerprint the WAF/IDS/CDN in front of a target with controlled benign probes (status, headers, body signatures, block patterns). " +
			"Returns the detected vendor and score. Requests go through egress. Report a confirmed finding with report_finding.",
		Schema:      obj(map[string]any{"target": str("base URL of the target")}, "target"),
		Permissions: allowedPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var req struct {
				Target string `json:"target"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if strings.TrimSpace(req.Target) == "" {
				return actool.Errorf("target is required"), nil
			}
			res, err := evasion.New().Detect(ctx, req.Target)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(res)
		},
	})
}

func (t *ToolSet) evasionWrap() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "evasion_wrap",
		Description: "Wrap a payload with the configured per-vendor evasion strategy (case variation, chunked/multipart encoding, SQL/XSS comment insertion, header order). " +
			"Returns the transformed payload and transport hints; the caller sends it through the HTTP tool so egress pacing still applies.",
		Schema: obj(map[string]any{
			"payload": str("payload to wrap"),
			"vendor":  str("vendor: cloudflare|akamai|aws_waf|f5_bigip|modsecurity|imperva|sucuri"),
		}, "payload"),
		Permissions: allowedPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var req struct {
				Payload string `json:"payload"`
				Vendor  string `json:"vendor"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			path := ""
			if d := t.redteamDeps(); d != nil {
				path = d.Config.EvasionStrategyFile()
			}
			set, err := evasion.LoadStrategies(path)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			v := set.For(evasion.Vendor(strings.ToLower(strings.TrimSpace(req.Vendor)))).Wrap(req.Payload)
			return jsonResult(v)
		},
	})
}

func (t *ToolSet) timingProfile() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "timing_profile",
		Description: "Describe the standalone request-timing plan: jitter distribution/bounds, per-host pacing, low-and-slow batches and decoy rate. " +
			"Use it to plan a paced scan; the actual sends still go through egress.",
		Schema: obj(map[string]any{
			"host":  str("host to pace"),
			"total": intp("total requests to spread (low-and-slow)"),
		}),
		Permissions: allowedPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var req struct {
				Host  string `json:"host"`
				Total int    `json:"total"`
			}
			_ = json.Unmarshal(in, &req)
			cfg := timing.Config{Distribution: timing.Uniform}
			if d := t.redteamDeps(); d != nil {
				c := d.Config
				cfg = timing.Config{
					Distribution: timing.Distribution(c.TimingDistribution()),
					Min:          c.TimingMin(), Max: c.TimingMax(),
					PerHostRPS: c.Timing.PerHostRPS, Burst: c.Timing.Burst,
					LowAndSlow: c.Timing.LowAndSlow, Window: c.TimingWindow(),
					BatchSize: c.Timing.BatchSize, DecoyRate: c.Timing.DecoyRate,
					DecoyPaths: c.Timing.DecoyPaths,
				}
			}
			e := timing.New(cfg)
			return jsonResult(map[string]any{
				"config":  e.Config(),
				"batches": e.PlanBatches(req.Total),
				"decoy":   e.DecoyPath(),
			})
		},
	})
}

func (t *ToolSet) oauthAnalyze() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "oauth_analyze",
		Description: "Analyze an OAuth 2.0/OIDC deployment: fetch the discovery document, fingerprint the provider, and check grant types, state, PKCE, redirect_uri, nonce and implicit flow. " +
			"Each finding names the RFC 6749/7636 or OIDC Core clause it violates. Report confirmed issues with report_finding.",
		Schema: obj(map[string]any{
			"discovery_url":     str("OIDC discovery URL (.well-known/openid-configuration)"),
			"authorization_url": str("optional observed authorization URL"),
		}),
		Permissions: allowedPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var req struct {
				DiscoveryURL     string `json:"discovery_url"`
				AuthorizationURL string `json:"authorization_url"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			out := map[string]any{}
			a := oauth.New()
			if req.DiscoveryURL != "" {
				d, err := a.Discover(ctx, req.DiscoveryURL)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				out["provider"] = oauth.Fingerprint(d)
				out["grant_types"] = oauth.GrantTypes(d)
				out["findings"] = oauth.AnalyzeDiscovery(d)
			}
			if req.AuthorizationURL != "" {
				out["flow_findings"] = oauth.AnalyzeFlow(flowFromURL(req.AuthorizationURL))
			}
			return jsonResult(out)
		},
	})
}

func flowFromURL(raw string) oauth.Flow {
	f := oauth.Flow{AuthorizationURL: raw}
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		for _, kv := range strings.Split(raw[i+1:], "&") {
			k, v, _ := strings.Cut(kv, "=")
			switch k {
			case "response_type":
				f.ResponseType = v
			case "redirect_uri":
				f.RedirectURI = v
			case "state":
				f.State = v
			case "nonce":
				f.Nonce = v
			case "code_challenge":
				f.CodeChallenge = v
			case "code_challenge_method":
				f.CodeChallengeMethod = v
			case "client_id":
				f.ClientID = v
			case "scope":
				f.Scope = v
			}
		}
	}
	return f
}

func (t *ToolSet) jwtAttack() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "jwt_attack",
		Description: "Test a JWT: alg:none detection, RS256→HS256 key confusion, kid injection, jku/x5u OOB, exp/nbf skew, weak-secret brute force and embedded JWK. " +
			"Accepts a token or a URL/header source. Returns findings and forged variants. Report confirmed issues with report_finding.",
		Schema: obj(map[string]any{
			"token": str("compact JWT"),
			"url":   str("optional URL containing the token"),
		}),
		Permissions: allowedPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var req struct {
				Token string `json:"token"`
				URL   string `json:"url"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			tokens := jwt.ExtractTokens(http.Header{}, nil, req.URL)
			if req.Token != "" {
				tokens = append([]string{req.Token}, tokens...)
			}
			if len(tokens) == 0 {
				return actool.Errorf("token or url with a JWT is required"), nil
			}
			out := map[string]any{}
			var findings []jwt.Finding
			for _, raw := range tokens {
				findings = append(findings, jwt.Analyze(raw)...)
				if tok, err := jwt.Parse(raw); err == nil {
					if forged, err := jwt.ForgeAlgNone(tok); err == nil {
						out["alg_none"] = forged
					}
					if kids, err := jwt.KidInjection(tok); err == nil {
						out["kid_variants"] = kids
					}
					if cb := oobURL(t, "jwt-jku"); cb != "" {
						if jku, err := jwt.JKUX5U(tok, cb); err == nil {
							out["jku_x5u"] = jku
						}
					} else {
						out["oob_blocked"] = "jku/x5u OOB test skipped: MARVIA_OOB_BASE_URL is not configured with an externally reachable callback URL"
					}
				}
			}
			out["findings"] = findings
			return jsonResult(out)
		},
	})
}

func (t *ToolSet) samlAnalyze() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "saml_analyze",
		Description: "Decode a SAMLRequest/SAMLResponse (base64+deflate/gzip), check signatures, replay IDs/timestamps and XXE, and generate eight XSW variants for replay through the HTTP tool. " +
			"Report confirmed issues with report_finding.",
		Schema:      obj(map[string]any{"message": str("SAMLRequest or SAMLResponse value")}, "message"),
		Permissions: allowedPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var req struct {
				Message string `json:"message"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			doc, err := saml.Decode(req.Message)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			findings := saml.Checks(doc)
			variants, _ := saml.XSWVariants(doc)
			return jsonResult(map[string]any{"findings": findings, "xsw_variants": len(variants), "decoded_bytes": len(doc)})
		},
	})
}

func (t *ToolSet) h2Request() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "h2_request",
		Description: "Build an HTTP/2-native request description: ALPN protocols, h2c upgrade headers, pseudo-header values and HEADERS+CONTINUATION smuggling frame size. " +
			"Use it to drive h2-aware workers/fuzzers; the send still goes through the proxy.",
		Schema: obj(map[string]any{
			"url":    str("target URL"),
			"method": str("HTTP method (default GET)"),
		}, "url"),
		Permissions: allowedPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var req struct {
				URL    string `json:"url"`
				Method string `json:"method"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			method := req.Method
			if method == "" {
				method = http.MethodGet
			}
			r, err := http.NewRequest(method, req.URL, nil)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			upgraded, err := proxy.H2CUpgradeRequest(r)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			pseudo, err := proxy.PseudoHeaderRequest(method, r.URL.Scheme, r.URL.Host, r.URL.RequestURI(), nil)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"alpn": proxy.ALPNProtos(),
				"h2c": map[string]string{
					"Connection":     upgraded.Header.Get("Connection"),
					"Upgrade":        upgraded.Header.Get("Upgrade"),
					"HTTP2-Settings": upgraded.Header.Get("HTTP2-Settings"),
				},
				"pseudo":  map[string]string{":method": pseudo.Method, ":authority": pseudo.Host, ":path": pseudo.URL.RequestURI(), ":scheme": pseudo.URL.Scheme},
				"streams": true,
			})
		},
	})
}

func (t *ToolSet) protoFuzz() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "proto_fuzz",
		Description: "Discover gRPC/gRPC-Web endpoints and generate raw Protobuf fuzz cases (type confusion, omitted required fields, deep nesting, large repeated fields, field 0, reserved fields). " +
			"Report anomalies with report_finding.",
		Schema:      obj(map[string]any{"target": str("gRPC endpoint URL")}, "target"),
		Permissions: allowedPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var req struct {
				Target string `json:"target"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			maxRep := 1000
			if d := t.redteamDeps(); d != nil && d.Config.Proto.MaxRepeated > 0 {
				maxRep = d.Config.Proto.MaxRepeated
			}
			cases := proto.FuzzCases(maxRep)
			out := map[string]any{"cases": len(cases)}
			if services, err := proto.NewDiscovery().Discover(ctx, req.Target); err == nil {
				out["services"] = services
			} else {
				out["discovery_error"] = err.Error()
			}
			return jsonResult(out)
		},
	})
}

func (t *ToolSet) raceTest() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "race_test",
		Description: "Send a concurrent burst of identical requests using last-byte-sync (2-50 concurrency) and report TOCTOU signals: inconsistent state, duplicate creation, counter anomalies, partial writes and divergent content. " +
			"Requests go through egress. Report confirmed issues with report_finding.",
		Schema: obj(map[string]any{
			"url":         str("target URL"),
			"method":      str("HTTP method (default POST)"),
			"body":        str("request body"),
			"concurrency": intp("2-50"),
		}, "url"),
		Permissions: allowedPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			d := t.redteamDeps()
			if d == nil {
				return actool.Errorf("race_test: red-team dependencies are not configured"), nil
			}
			var req struct {
				URL         string `json:"url"`
				Method      string `json:"method"`
				Body        string `json:"body"`
				Concurrency int    `json:"concurrency"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			method := req.Method
			if method == "" {
				method = http.MethodPost
			}
			conc := req.Concurrency
			if conc == 0 {
				conc = d.Config.Race.Concurrency
			}
			burst, err := race.BuildBurst(method, req.URL, http.Header{}, []byte(req.Body), conc)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			client, err := redteamHTTPClient(d, "race")
			if err != nil {
				return actool.Errorf("http client: " + err.Error()), nil
			}
			var mu sync.Mutex
			var results []race.Response
			var wg sync.WaitGroup
			for _, r := range burst.Requests {
				wg.Add(1)
				go func(r *http.Request) {
					defer wg.Done()
					resp, err := client.Do(r)
					if err != nil {
						return
					}
					defer resp.Body.Close()
					buf := make([]byte, 4096)
					n, _ := resp.Body.Read(buf)
					mu.Lock()
					results = append(results, race.Response{Status: resp.StatusCode, Body: string(buf[:n])})
					mu.Unlock()
				}(r)
			}
			burst.Barrier.Release()
			wg.Wait()
			return jsonResult(map[string]any{"responses": len(results), "signals": race.Detect(results)})
		},
	})
}

func (t *ToolSet) logicAnalyze() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "logic_analyze",
		Description: "Model multi-step business flows from captured request records and derive checks: step skipping, forced browsing, parameter tampering, negative quantity and token replay. " +
			"Payment/privilege/account flows are tagged high priority. Report confirmed issues with report_finding.",
		Schema: obj(map[string]any{
			"records": map[string]any{"type": "array", "description": "array of {method,url,status,params,tokens}", "items": map[string]any{"type": "object"}},
		}, "records"),
		Permissions: allowedPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var req struct {
				Records []logic.Record `json:"records"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			flows := logic.Model(req.Records)
			var findings []logic.Finding
			for _, f := range flows {
				findings = append(findings, logic.Test(f)...)
			}
			return jsonResult(map[string]any{"flows": flows, "findings": findings})
		},
	})
}

func (t *ToolSet) imdsProbe() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "imds_probe",
		Description: "When SSRF is confirmed or suspected, probe cloud metadata (AWS IMDSv1/v2, GCP, Azure, DigitalOcean, Oracle) through the SSRF vector. " +
			"Credentials are stored in the encrypted evidence store and redacted in the result. AWS credentials are validated with sts:GetCallerIdentity only.",
		Schema: obj(map[string]any{
			"ssrf_vector": str("injectable URL prefix, e.g. https://target/fetch?url="),
			"provider":    str("optional: aws|gcp|azure|digitalocean|oracle"),
		}, "ssrf_vector"),
		Permissions: allowedPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var req struct {
				SSRFVector string `json:"ssrf_vector"`
				Provider   string `json:"provider"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			var sink meta.CredentialSink
			if d := t.redteamDeps(); d != nil && d.Evidence != nil {
				sink = evidenceSink{d.Evidence}
			}
			p := meta.New(sink)
			var out []meta.Result
			for _, e := range meta.EndpointsForSSRF(req.SSRFVector) {
				if req.Provider != "" && string(e.Provider) != strings.ToLower(req.Provider) {
					continue
				}
				r, err := p.Probe(ctx, e)
				if err == nil {
					out = append(out, r)
				}
			}
			return jsonResult(out)
		},
	})
}

func (t *ToolSet) k8sScan() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "k8s_scan",
		Description: "Discover exposed Kubernetes API/kubelet/etcd/dashboard endpoints and check for unauthenticated access, anonymous binding, privileged RBAC, SA-token automount, hostPath mounts and privileged containers. " +
			"Returns CVSS and ATT&CK-tagged findings.",
		Schema:      obj(map[string]any{"host": str("target host or IP")}, "host"),
		Permissions: allowedPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var req struct {
				Host string `json:"host"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			s := k8s.New()
			if d := t.redteamDeps(); d != nil && len(d.Config.K8s.Ports) > 0 {
				s.Ports = d.Config.K8s.Ports
			}
			return jsonResult(map[string]any{
				"results": s.Scan(ctx, req.Host),
				"checks":  k8s.Checks(),
				"escape":  k8s.ContainerEscapeIndicators(),
			})
		},
	})
}

func (t *ToolSet) attackPathScore() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "attack_path_score",
		Description: "Rank the next attack paths with the LLM gateway from discovered assets, CVSS findings, confirmed ATT&CK techniques and unexplored surface. " +
			"Returns exploitability×impact×reachability ordering; low-confidence paths are marked needs_review. Idle workers may self-select the top path.",
		Schema: obj(map[string]any{
			"assets":     map[string]any{"type": "array", "items": str("asset")},
			"findings":   map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
			"techniques": map[string]any{"type": "array", "items": str("ATT&CK id")},
			"unexplored": map[string]any{"type": "array", "items": str("surface")},
		}),
		Permissions: allowedPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			d := t.redteamDeps()
			if d == nil || d.LLM == nil {
				return actool.Errorf("attack_path_score: LLM gateway is not configured"), nil
			}
			var req planner.Input
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			s := planner.New(plannerLLM{d.LLM}, d.Config.Planner.MaxLLMCallsPerRound, d.Config.Planner.MinConfidence)
			s.Disabled = d.Config.Planner.Manual || !d.Config.Planner.Enabled
			paths, err := s.Rank(ctx, req)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(paths)
		},
	})
}

func (t *ToolSet) pollutionScan() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "pollution_scan",
		Description: "Generate JavaScript prototype-pollution payloads for a JSON body, URL query and GraphQL variables (__proto__, constructor.prototype, __proto__[x]) and compare documented vs accepted parameters for mass assignment. " +
			"Send the variants through the HTTP tool and report divergence or OOB callbacks with report_finding.",
		Schema: obj(map[string]any{
			"json_body":         str("JSON request body"),
			"url":               str("URL to inject query keys into"),
			"documented_params": map[string]any{"type": "array", "items": str("param")},
			"accepted_params":   map[string]any{"type": "array", "items": str("param")},
		}),
		Permissions: allowedPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var req struct {
				JSONBody         string   `json:"json_body"`
				URL              string   `json:"url"`
				DocumentedParams []string `json:"documented_params"`
				AcceptedParams   []string `json:"accepted_params"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			out := map[string]any{}
			if req.JSONBody != "" {
				out["json_variants"] = len(fuzz.InjectJSON([]byte(req.JSONBody), ""))
			}
			if req.URL != "" {
				out["query_variants"] = len(fuzz.InjectQuery(req.URL, ""))
			}
			if len(req.DocumentedParams) > 0 {
				out["undocumented"] = fuzz.MassAssignment{Documented: req.DocumentedParams}.Undocumented(req.AcceptedParams)
			}
			return jsonResult(out)
		},
	})
}

func (t *ToolSet) deserScan() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "deser_scan",
		Description: "Detect Java/PHP/Python/Ruby/.NET deserialization endpoints from Content-Type, magic bytes and base64 blobs, and generate confirm-only OOB payloads (DNS/HTTP callback). " +
			"A received OOB callback confirms the vulnerability without triggering RCE.",
		Schema: obj(map[string]any{
			"content_type": str("response/request Content-Type"),
			"body":         str("body or base64 blob"),
		}),
		Permissions: allowedPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var req struct {
				ContentType string `json:"content_type"`
				Body        string `json:"body"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			langs := deser.Detect(req.ContentType, []byte(req.Body))
			cb := ""
			if d := t.redteamDeps(); d != nil {
				cb = d.Config.Deser.CallbackURL
			}
			if cb == "" {
				cb = oobURL(t, "deserialization")
			}
			out := map[string]any{"languages": langs}
			if cb != "" {
				gadgets := map[string]string{}
				for _, l := range langs {
					gadgets[string(l)] = string(deser.EncodeOOB(l, cb))
				}
				out["gadgets"] = gadgets
			} else {
				out["oob_blocked"] = "deserialization OOB payloads skipped: MARVIA_OOB_BASE_URL is not configured with an externally reachable callback URL"
			}
			return jsonResult(out)
		},
	})
}

// oobURL issues a callback token tied to the current task and returns its URL.
// An empty result means OOB is not configured; callers must fail closed rather
// than silently running an OOB-dependent test without a callback.
func oobURL(t *ToolSet, purpose string) string {
	d := t.redteamDeps()
	if d == nil || d.OOB == nil {
		return ""
	}
	if reg, ok := d.OOB.(oob.Registrar); ok {
		r, err := reg.Register(oob.Registration{TestID: taskIDString(t), Purpose: purpose})
		if err != nil {
			return ""
		}
		return d.OOB.URL(r.Token)
	}
	return d.OOB.URL(oob.NewToken())
}

func taskIDString(t *ToolSet) string {
	if t == nil || t.taskID == 0 {
		return ""
	}
	return strconv.FormatInt(t.taskID, 10)
}

// oobRegistration issues a token and returns both the token and its URL.
func oobRegistration(t *ToolSet, purpose string) (token, cbURL string) {
	d := t.redteamDeps()
	if d == nil || d.OOB == nil {
		return "", ""
	}
	if reg, ok := d.OOB.(oob.Registrar); ok {
		r, err := reg.Register(oob.Registration{TestID: taskIDString(t), Purpose: purpose})
		if err != nil {
			return "", ""
		}
		return r.Token, d.OOB.URL(r.Token)
	}
	token = oob.NewToken()
	return token, d.OOB.URL(token)
}

// grpcOOB probes a gRPC endpoint over HTTP/2 and correlates the unique ID it
// sends in metadata with either a reflected response or an OOB callback.
func (t *ToolSet) grpcOOB() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "grpc_oob",
		Description: "Probe a gRPC endpoint over HTTP/2 with the standard health check and one reflection round, carrying a unique correlation ID in metadata. " +
			"A hit requires the target to reflect that ID back or to call the supplied OOB URL; a normal gRPC answer without reflection is reported as no OOB evidence.",
		Schema: obj(map[string]any{
			"target":  str("gRPC endpoint: host:port, http://host:port (h2c) or https://host:port"),
			"service": str("optional health-check service name"),
		}, "target"),
		Permissions: allowedPerm,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var req struct {
				Target  string `json:"target"`
				Service string `json:"service"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if strings.TrimSpace(req.Target) == "" {
				return actool.Errorf("target is required"), nil
			}
			token, cbURL := oobRegistration(t, "grpc-oob")
			if cbURL == "" {
				return actool.Errorf("OOB callback not configured: set MARVIA_OOB_BASE_URL to an externally reachable URL before running gRPC OOB tests"), nil
			}
			res := grpcprobe.Probe(ctx, req.Target, token, grpcprobe.Options{Service: req.Service, OOBURL: cbURL})
			// Give a reflecting target a moment to call back.
			received := false
			if d := t.redteamDeps(); d != nil && d.OOB != nil {
				deadline := time.Now().Add(2 * time.Second)
				for time.Now().Before(deadline) {
					if d.OOB.Received(token) {
						received = true
						break
					}
					select {
					case <-ctx.Done():
						deadline = time.Now()
					case <-time.After(100 * time.Millisecond):
					}
				}
			}
			out := map[string]any{
				"probe":          res,
				"correlation_id": token,
				"callback_url":   cbURL,
				"oob_received":   received,
				"hit":            res.Reflected || received,
			}
			if !res.Reflected && !received {
				out["note"] = "no OOB evidence: the target answered without reflecting the correlation ID and did not call back"
			}
			return jsonResult(out)
		},
	})
}

type evidenceSink struct {
	store interface {
		PutArtifact([]byte) (string, error)
	}
}

func (e evidenceSink) PutArtifact(data []byte) (string, error) {
	return e.store.PutArtifact(data)
}

type plannerLLM struct {
	fn func(ctx context.Context, system, prompt string) (string, error)
}

func (p plannerLLM) Complete(ctx context.Context, system, prompt string) (string, error) {
	return p.fn(ctx, system, prompt)
}
