package k8s

import "testing"

func TestDefaultPorts(t *testing.T) {
	ports := DefaultPorts()
	want := map[int]bool{6443: false, 8443: false, 8080: false, 10250: false, 10255: false, 2379: false}
	for _, p := range ports {
		if _, ok := want[p]; ok {
			want[p] = true
		}
	}
	for p, seen := range want {
		if !seen {
			t.Errorf("missing port %d", p)
		}
	}
}

func TestChecksHaveAttackAndCVSS(t *testing.T) {
	for _, c := range append(Checks(), ContainerEscapeIndicators()...) {
		if len(c.ATTACK) == 0 {
			t.Errorf("check %s missing ATT&CK tags", c.Name)
		}
		if c.CVSS <= 0 {
			t.Errorf("check %s missing CVSS", c.Name)
		}
	}
}

func TestPodChecks(t *testing.T) {
	body := []byte(`{"items":[{"spec":{"containers":[{"securityContext":{"privileged":true}}],"volumes":[{"hostPath":{"path":"/var/run/docker.sock"}}]}}]}`)
	rs := podChecks("https://k8s:6443", 6443, body)
	kinds := map[string]bool{}
	for _, r := range rs {
		kinds[r.Check] = true
	}
	for _, want := range []string{"privileged_container", "hostpath_mount", "sa_token_automount"} {
		if !kinds[want] {
			t.Errorf("missing %q", want)
		}
	}
}
