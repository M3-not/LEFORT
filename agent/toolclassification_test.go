package agent

import (
	"sort"
	"testing"

	"github.com/M3-not/marvia/intercept"
)

// baseToolNames returns every tool name that appears in any execution agent's
// base tool set, deduplicated and sorted.
func baseToolNames() []string {
	seen := map[string]bool{}
	for _, tools := range builtinToolsByAgent() {
		for _, tl := range tools {
			seen[tl.Name()] = true
		}
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// TestToolClassificationIsComplete fails the build when a tool is added to an
// execution agent's base set without an explicit target classification. This is
// the "mandatory property of tool registration" the safety model relies on.
func TestToolClassificationIsComplete(t *testing.T) {
	for _, name := range baseToolNames() {
		if _, ok := toolClassification[name]; !ok {
			t.Errorf("tool %q is registered in a base tool set but has no entry in toolClassification; declare TargetBearing true or false", name)
		}
	}
}

// TestTargetBearingToolsAreGated cross-checks the explicit classification
// against the gate's target-free set:
//   - a target-bearing tool must be scanned by the gate (not in the target-free set);
//   - a local-only tool in a base set must be in the target-free set;
//   - a target-bearing tool must actually yield a declared target for a sample
//     input, proving the gate would see it.
func TestTargetBearingToolsAreGated(t *testing.T) {
	base := map[string]bool{}
	for _, name := range baseToolNames() {
		base[name] = true
	}
	sample := []byte(`{"target":"https://203.0.113.10/","url":"http://203.0.113.10:8443/x","host":"203.0.113.10"}`)
	for name, class := range toolClassification {
		if class.TargetBearing {
			if intercept.NoTargetTool(name) {
				t.Errorf("target-bearing tool %q is in the gate's target-free set; its calls would not be scanned", name)
			}
			if len(class.TargetFields) == 0 {
				t.Errorf("target-bearing tool %q must document at least one TargetField", name)
			}
			if targets := intercept.ExtractTargets(name, sample); len(targets) == 0 {
				t.Errorf("target-bearing tool %q declared no target for a sample input; the gate would miss it", name)
			}
		} else if base[name] {
			if !intercept.NoTargetTool(name) {
				t.Errorf("local-only tool %q is not in the gate's target-free set; its input would be scanned for targets", name)
			}
		}
	}
}

// TestTargetBearingToolsAreRegistered guards against a classification that
// names a tool no agent actually receives.
func TestTargetBearingToolsAreRegistered(t *testing.T) {
	base := map[string]bool{}
	for _, name := range baseToolNames() {
		base[name] = true
	}
	for name, class := range toolClassification {
		if class.TargetBearing && !base[name] {
			t.Errorf("target-bearing tool %q is classified but is not in any base tool set", name)
		}
	}
}

// TestKnownNetworkToolsStayTargetBearing pins the tools that reach the network
// so a future edit cannot quietly reclassify one as local-only.
func TestKnownNetworkToolsStayTargetBearing(t *testing.T) {
	for _, name := range []string{
		"scan_nuclei", "scan_yaml_templates", "osint_lookup", "scan_secrets",
		"capture_screenshot", "evasion_fingerprint", "evasion_wrap", "timing_profile",
		"oauth_analyze", "jwt_attack", "saml_analyze", "h2_request", "proto_fuzz",
		"race_test", "logic_analyze", "imds_probe", "k8s_scan", "attack_path_score",
		"pollution_scan", "deser_scan", "graphql_audit", "ws_fuzz", "grpc_oob",
	} {
		class, ok := toolClassification[name]
		if !ok || !class.TargetBearing {
			t.Errorf("network tool %q must be classified TargetBearing: true", name)
		}
	}
}
