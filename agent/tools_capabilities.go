package agent

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/Autumn-27/artex/cloud"
	"github.com/Autumn-27/artex/graphql"
	"github.com/Autumn-27/artex/memory"
	"github.com/Autumn-27/artex/postex"
	actool "github.com/Autumn-27/norma/tool"
)

// findAttackPaths exposes chain.FindAttackPaths as an MCP tool.
func (t *ToolSet) findAttackPaths() actool.CoreTool {
	return readTool("find_attack_paths",
		"Analyze the attack-path graph (assets, CVEs, ATT&CK techniques, credentials, findings) and return the highest-scoring paths from an asset to a goal (domain-admin, root shell, exfil). Call this at the end of a run before writing the final report.",
		obj(map[string]any{
			"from": str("optional starting node id (asset:<id>); omit to try every asset"),
			"goal": str("optional goal node id or label; omit to match domain-admin/root/exfil nodes"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				From string `json:"from"`
				Goal string `json:"goal"`
			}
			_ = json.Unmarshal(in, &a)
			c := t.capabilities()
			if c == nil || c.Chain == nil {
				return actool.Errorf("find_attack_paths is not enabled: chain builder is not initialized"), nil
			}
			return jsonResult(map[string]any{"paths": c.Chain.FindAttackPaths(a.From, a.Goal)})
		})
}

// generateTemplates exposes synthesize.GenerateTemplates as an MCP tool.
func (t *ToolSet) generateTemplates() actool.CoreTool {
	return writeTool("generate_templates",
		"Generate Nuclei YAML templates from an OpenAPI document or HAR capture. The templates are written to workRoot/templates/generated/ where the existing Nuclei runner already scans. Call this automatically when recon discovers an OpenAPI spec.",
		obj(map[string]any{
			"source": str("path or URL of the OpenAPI document, or a HAR file path"),
			"format": str("openapi (default) or har"),
			"spec":   str("optional inline OpenAPI/HAR document instead of source"),
		}, "source"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Source string `json:"source"`
				Format string `json:"format"`
				Spec   string `json:"spec"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			c := t.capabilities()
			if c == nil || c.Synth == nil {
				return actool.Errorf("generate_templates is not enabled: synthesizer is not initialized"), nil
			}
			body := []byte(a.Spec)
			if len(body) == 0 {
				var err error
				body, err = c.Synth.ReadSpec(ctx, a.Source)
				if err != nil {
					return actool.Errorf("read spec: " + err.Error()), nil
				}
			}
			var paths []string
			var err error
			if strings.EqualFold(a.Format, "har") {
				paths, err = c.Synth.GenerateFromHAR(ctx, body)
			} else {
				paths, err = c.Synth.GenerateTemplates(ctx, body, a.Source)
			}
			if err != nil {
				return actool.Errorf("generate templates: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"written": paths})
		})
}

// graphqlAudit exposes the GraphQL auditor.
func (t *ToolSet) graphqlAudit() actool.CoreTool {
	return writeTool("graphql_audit",
		"Audit a GraphQL endpoint: introspection, depth DoS, IDOR, broken object authorization, and mutation injection with SQLi/XSS/SSRF payloads. Use it when recon finds /graphql or an application/graphql response.",
		obj(map[string]any{
			"endpoint": str("GraphQL endpoint URL"),
			"mode":     str("introspect | batch | inject (default batch)"),
			"template": str("optional mutation template containing {{payload}} for inject mode"),
		}, "endpoint"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Endpoint string `json:"endpoint"`
				Mode     string `json:"mode"`
				Template string `json:"template"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if a.Endpoint == "" {
				return actool.Errorf("endpoint is required"), nil
			}
			aud := graphql.New(0)
			if c := t.capabilities(); c != nil && c.GraphQL != nil {
				aud = c.GraphQL
			}
			switch strings.ToLower(a.Mode) {
			case "introspect":
				out, err := aud.Introspect(ctx, a.Endpoint)
				if err != nil {
					return actool.Errorf("introspect: " + err.Error()), nil
				}
				return jsonResult(out)
			case "inject":
				return jsonResult(map[string]any{"results": aud.InjectMutation(ctx, a.Endpoint, a.Template)})
			default:
				return jsonResult(map[string]any{"results": aud.FuzzBatch(ctx, a.Endpoint)})
			}
		})
}

// wsFuzz exposes the WebSocket fuzzer.
func (t *ToolSet) wsFuzz() actool.CoreTool {
	return writeTool("ws_fuzz",
		"Fuzz a WebSocket endpoint with frame payloads and check whether unauthenticated frames are accepted. Use it on WebSocket endpoints discovered during recon.",
		obj(map[string]any{
			"endpoint":    str("ws:// or wss:// endpoint"),
			"payloads":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "optional payload list"},
			"auth_bypass": map[string]any{"type": "boolean", "description": "also test unauthenticated access"},
		}, "endpoint"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Endpoint   string   `json:"endpoint"`
				Payloads   []string `json:"payloads"`
				AuthBypass bool     `json:"auth_bypass"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if a.Endpoint == "" {
				return actool.Errorf("endpoint is required"), nil
			}
			f := t.capabilities()
			var results any
			if f != nil && f.WS != nil {
				results = f.WS.Fuzz(ctx, a.Endpoint, a.Payloads)
			}
			out := map[string]any{"results": results}
			if a.AuthBypass {
				if f != nil && f.WS != nil {
					out["auth_bypass"] = f.WS.AuthBypassCheck(ctx, a.Endpoint)
				}
			}
			return jsonResult(out)
		})
}

// recallTarget exposes target memory.
func (t *ToolSet) recallTarget() actool.CoreTool {
	return readTool("recall_target",
		"Recall what earlier sessions learned about a target (last exploit method, successful credentials, confirmed vulnerabilities, failed payloads, notes). Use it at the start of work on a host.",
		obj(map[string]any{"target": str("target hostname or IP")}, "target"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Target string `json:"target"`
			}
			_ = json.Unmarshal(in, &a)
			m := t.memoryStore()
			if m == nil {
				return jsonResult(map[string]any{"target": a.Target, "found": false})
			}
			rec, ok, err := m.Recall(a.Target)
			if err != nil {
				return actool.Errorf("recall_target: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"target": a.Target, "found": ok, "memory": rec})
		})
}

// updateTargetMemory exposes target memory writes.
func (t *ToolSet) updateTargetMemory() actool.CoreTool {
	return writeTool("update_target_memory",
		"Record a fact about a target for future sessions. field is one of last_exploit_method, successful_creds, confirmed_vulns, failed_payloads, notes.",
		obj(map[string]any{
			"target": str("target hostname or IP"),
			"field":  str("last_exploit_method | successful_creds | confirmed_vulns | failed_payloads | notes"),
			"value":  str("value to store"),
		}, "target", "field", "value"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Target string `json:"target"`
				Field  string `json:"field"`
				Value  string `json:"value"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			m := t.memoryStore()
			if m == nil {
				return actool.Errorf("update_target_memory is not enabled: memory store is not initialized"), nil
			}
			if err := m.Update(a.Target, a.Field, a.Value); err != nil {
				return actool.Errorf("update_target_memory: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"ok": true})
		})
}

// hashCrack exposes the external hashcat/john socket.
func (t *ToolSet) hashCrack() actool.CoreTool {
	return writeTool("hash_crack",
		"Submit a hash to the configured external hashcat/john socket and return the recovered plaintext. Fails cleanly when no socket is configured.",
		obj(map[string]any{
			"hash":      str("hash value"),
			"algorithm": str("optional algorithm hint (e.g. bcrypt, ntlm)"),
		}, "hash"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Hash      string `json:"hash"`
				Algorithm string `json:"algorithm"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			c := t.capabilities()
			if c == nil || c.Hash == nil {
				return actool.Errorf("hash_crack is not enabled: no cracker configured"), nil
			}
			plain, err := c.Hash.Crack(ctx, a.Hash, a.Algorithm)
			if err != nil {
				return actool.Errorf("hash_crack: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"plaintext": plain})
		})
}

// cloudEnumerate exposes the cloud enumerators.
func (t *ToolSet) cloudEnumerate() actool.CoreTool {
	return writeTool("cloud_enumerate",
		"Enumerate AWS/Azure/GCP assets (identity, IAM privilege-escalation paths, S3 ACLs, open security groups, ARM resources, GCP IAM bindings) and add them to the asset graph.",
		obj(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			c := t.capabilities()
			if c == nil || c.Cloud == nil {
				return actool.Errorf("cloud_enumerate is not enabled: cloud enumerator is not initialized"), nil
			}
			assets, err := c.Cloud.Enumerate(ctx)
			if err != nil {
				return actool.Errorf("cloud_enumerate: " + err.Error()), nil
			}
			_ = cloud.Ingest(c.Assets, assets)
			if c.Chain != nil {
				c.Chain.IngestCloud(assets)
			}
			return jsonResult(map[string]any{"assets": assets})
		})
}

// postexAttackMap exposes the local ATT&CK mapper.
func (t *ToolSet) postexAttackMap() actool.CoreTool {
	return writeTool("postex_attack_map",
		"Enumerate local users, shares and scheduled tasks on a host and tag each observation with an ATT&CK technique. Findings feed the attack-path graph and target memory.",
		obj(map[string]any{"target": str("target hostname or IP")}, "target"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Target string `json:"target"`
			}
			_ = json.Unmarshal(in, &a)
			c := t.capabilities()
			if c == nil || c.Postex == nil {
				return actool.Errorf("postex_attack_map is not enabled: mapper is not initialized"), nil
			}
			findings, err := c.Postex.Map(ctx, a.Target)
			if err != nil {
				return actool.Errorf("postex_attack_map: " + err.Error()), nil
			}
			if c.Chain != nil {
				c.Chain.IngestAttackFindings(a.Target, findings)
			}
			return jsonResult(map[string]any{"findings": findings})
		})
}

// coordNextAsset pulls one asset from the coordinated queue.
func (t *ToolSet) coordNextAsset() actool.CoreTool {
	return readTool("coord_next_asset",
		"Pop the next asset from the coordinated asset queue (deduplicated; a claimed asset is never handed out twice). Use it when coord is enabled instead of iterating assets sequentially.",
		obj(map[string]any{
			"timeout_seconds": intp("how long to wait for an asset (default 5)"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TimeoutSeconds int `json:"timeout_seconds"`
			}
			_ = json.Unmarshal(in, &a)
			c := t.capabilities()
			if c == nil || c.Coord == nil {
				return actool.Errorf("coord_next_asset is not enabled: coord is off"), nil
			}
			wait := time.Duration(a.TimeoutSeconds) * time.Second
			if wait <= 0 {
				wait = 5 * time.Second
			}
			cctx, cancel := context.WithTimeout(ctx, wait)
			defer cancel()
			asset, ok := c.Coord.Queue.Pop(cctx)
			if !ok {
				return jsonResult(map[string]any{"asset": nil, "empty": true})
			}
			c.Coord.Board.Set(asset.ID, "claimed")
			return jsonResult(map[string]any{"asset": asset})
		})
}

// sliverSessions lists Sliver teamserver sessions and imports them as assets.
func (t *ToolSet) sliverSessions() actool.CoreTool {
	return writeTool("sliver_sessions",
		"List Sliver teamserver sessions and import each remote host as an asset plus an evidence finding. Requires postex.sliver_addr in the config.",
		obj(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			c := t.capabilities()
			if c == nil || c.Sliver == nil {
				return actool.Errorf("sliver_sessions is not enabled: no teamserver configured"), nil
			}
			sessions, err := c.Sliver.Sessions(ctx)
			if err != nil {
				return actool.Errorf("sliver_sessions: " + err.Error()), nil
			}
			if err := postex.PublishSessions(ctx, sessions, c.Assets, c.Evidence); err != nil {
				return actool.Errorf("sliver_sessions: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"sessions": sessions})
		})
}

// lightAgentCommand renders the TLS reverse-shell drop command.
func (t *ToolSet) lightAgentCommand() actool.CoreTool {
	return readTool("light_agent_command",
		"Return the TLS reverse-shell one-liner for the configured light agent listener. Drop it with the bash tool on an authorized target.",
		obj(map[string]any{"callback_host": str("optional callback host to use instead of the listener address")}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				CallbackHost string `json:"callback_host"`
			}
			_ = json.Unmarshal(in, &a)
			c := t.capabilities()
			if c == nil || c.Light == nil || c.Light.Addr == "" {
				return actool.Errorf("light_agent_command is not enabled: no listener configured"), nil
			}
			return jsonResult(map[string]any{"command": c.Light.DropCommand(a.CallbackHost)})
		})
}

// listStoredCredentials lists credentials from the shared store.
func (t *ToolSet) listStoredCredentials() actool.CoreTool {
	return readTool("list_stored_credentials",
		"List credentials discovered earlier in this session from the shared credential store. Use them before re-authenticating.",
		obj(map[string]any{"target": str("optional target filter")}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Target string `json:"target"`
			}
			_ = json.Unmarshal(in, &a)
			c := t.capabilities()
			if c == nil || c.Auth == nil {
				return jsonResult(map[string]any{"credentials": []any{}})
			}
			var list any
			if a.Target != "" {
				list, _ = c.Auth.List(a.Target)
			} else {
				list, _ = c.Auth.All()
			}
			return jsonResult(map[string]any{"credentials": list})
		})
}

func (t *ToolSet) memoryStore() *memory.Store {
	if c := t.capabilities(); c != nil && c.Memory != nil {
		return c.Memory
	}
	return memory.Default()
}
