package agent

// This file is the single, explicit source of truth for how every built-in tool
// is classified with respect to the target gate.
//
// The gate itself (intercept) is deny-by-default: any tool name it does not
// recognise as target-free has its input scanned for network targets. That
// keeps an unknown tool safe, but it does not tell us whether a tool that was
// added to an agent's base set is *supposed* to reach the target. This registry
// makes that decision explicit and mandatory:
//
//   - every tool that appears in any execution agent's base tool set must have
//     an entry here (enforced by TestToolClassificationIsComplete);
//   - a target-bearing tool must declare TargetBearing: true and must NOT be in
//     the gate's target-free set (enforced by TestTargetBearingToolsAreGated);
//   - a local-only tool must be in the gate's target-free set so its input is
//     never mistaken for a connection (enforced by the same test).
//
// BuiltinToolSeeds consults isTargetBearing to keep target-bearing tools out of
// the DB-backed domain-tool catalog; the target gate consults intercept's own
// target-free set. The two are cross-checked in tests so they cannot drift.

// ToolClass classifies one built-in tool.
type ToolClass struct {
	// TargetBearing is true when the tool contacts the network target directly.
	// Such tools stay in the execution agents' base tool set so the target gate
	// scans their input, but they are never seeded as domain tools.
	TargetBearing bool
	// TargetFields documents the input fields that carry a target, for reviewers.
	// It is descriptive only: the gate reads every string of a target-bearing
	// tool's input, so a field added later is still scanned.
	TargetFields []string
}

// toolClassification enumerates every built-in tool in an execution agent's
// base tool set. Adding a tool to a base set without adding it here fails the
// build (see TestToolClassificationIsComplete).
var toolClassification = map[string]ToolClass{
	// --- target-bearing: contact the target directly -----------------------
	"scan_nuclei":         {TargetBearing: true, TargetFields: []string{"target", "url"}},
	"scan_yaml_templates": {TargetBearing: true, TargetFields: []string{"target", "url"}},
	"osint_lookup":        {TargetBearing: true, TargetFields: []string{"domain", "target"}},
	"scan_secrets":        {TargetBearing: true, TargetFields: []string{"target", "url"}},
	"capture_screenshot":  {TargetBearing: true, TargetFields: []string{"url"}},
	"evasion_fingerprint": {TargetBearing: true, TargetFields: []string{"target", "url"}},
	"evasion_wrap":        {TargetBearing: true, TargetFields: []string{"target", "url"}},
	"timing_profile":      {TargetBearing: true, TargetFields: []string{"target", "url"}},
	"oauth_analyze":       {TargetBearing: true, TargetFields: []string{"target", "url"}},
	"jwt_attack":          {TargetBearing: true, TargetFields: []string{"target", "url"}},
	"saml_analyze":        {TargetBearing: true, TargetFields: []string{"target", "url"}},
	"h2_request":          {TargetBearing: true, TargetFields: []string{"url"}},
	"proto_fuzz":          {TargetBearing: true, TargetFields: []string{"target", "host"}},
	"race_test":           {TargetBearing: true, TargetFields: []string{"target", "url"}},
	"logic_analyze":       {TargetBearing: true, TargetFields: []string{"target", "url"}},
	"imds_probe":          {TargetBearing: true, TargetFields: []string{"target", "url"}},
	"k8s_scan":            {TargetBearing: true, TargetFields: []string{"target", "url"}},
	"attack_path_score":   {TargetBearing: true, TargetFields: []string{"target"}},
	"pollution_scan":      {TargetBearing: true, TargetFields: []string{"target", "url"}},
	"deser_scan":          {TargetBearing: true, TargetFields: []string{"target", "url"}},
	"graphql_audit":       {TargetBearing: true, TargetFields: []string{"target", "url"}},
	"ws_fuzz":             {TargetBearing: true, TargetFields: []string{"target", "url"}},
	"grpc_oob":            {TargetBearing: true, TargetFields: []string{"target", "host"}},

	// --- local-only: read and write the platform's own records -------------
	"add_company_scope":        {TargetBearing: false},
	"add_hint":                 {TargetBearing: false},
	"add_intent":               {TargetBearing: false},
	"add_task_scope":           {TargetBearing: false},
	"cloud_enumerate":          {TargetBearing: false},
	"coord_next_asset":         {TargetBearing: false},
	"expand_digest":            {TargetBearing: false},
	"find_attack_paths":        {TargetBearing: false},
	"generate_templates":       {TargetBearing: false},
	"get_worker_output":        {TargetBearing: false},
	"get_worker_trace":         {TargetBearing: false},
	"goal_met":                 {TargetBearing: false},
	"graph_overview":           {TargetBearing: false},
	"hash_crack":               {TargetBearing: false},
	"ingest_bbot":              {TargetBearing: false},
	"ingest_scan_output":       {TargetBearing: false},
	"insert_assets":            {TargetBearing: false},
	"kill_work":                {TargetBearing: false},
	"knowledge_lookup":         {TargetBearing: false},
	"lease_status":             {TargetBearing: false},
	"light_agent_command":      {TargetBearing: false},
	"list_assets":              {TargetBearing: false},
	"list_companies":           {TargetBearing: false},
	"list_facts":               {TargetBearing: false},
	"list_findings":            {TargetBearing: false},
	"list_goals":               {TargetBearing: false},
	"list_stored_credentials":  {TargetBearing: false},
	"list_task_credentials":    {TargetBearing: false},
	"list_untested_assets":     {TargetBearing: false},
	"node_detail":              {TargetBearing: false},
	"postex_attack_map":        {TargetBearing: false},
	"prove_goal":               {TargetBearing: false},
	"recall_target":            {TargetBearing: false},
	"record_capability":        {TargetBearing: false},
	"record_coverage":          {TargetBearing: false},
	"record_fact":              {TargetBearing: false},
	"report_finding":           {TargetBearing: false},
	"save_task_credential":     {TargetBearing: false},
	"search_all_worker_traces": {TargetBearing: false},
	"set_constraints":          {TargetBearing: false},
	"set_goals":                {TargetBearing: false},
	"sliver_sessions":          {TargetBearing: false},
	"steer_work":               {TargetBearing: false},
	"task_brief":               {TargetBearing: false},
	"update_target_memory":     {TargetBearing: false},
	"upsert_hypothesis":        {TargetBearing: false},
	"wait_for_lease":           {TargetBearing: false},
}

// isTargetBearing reports whether name is a registered target-bearing tool.
// An unregistered name is treated as target-bearing so a tool added without a
// classification is still gated (fail closed); the completeness test catches
// the omission before release.
func isTargetBearing(name string) bool {
	c, ok := toolClassification[name]
	if !ok {
		return true
	}
	return c.TargetBearing
}
