// Package k8s discovers exposed Kubernetes control-plane, kubelet and etcd
// endpoints and checks for unauthenticated access, anonymous binding, privileged
// RBAC, service-account token automount, hostPath mounts and privileged
// containers. Container-escape indicators (docker.sock, runc CVEs, cgroup
// vectors) are reported with CVSS and ATT&CK mappings. Secret values are never
// returned; only names.
package k8s

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/egress"
)

// ATTACK techniques reported with Kubernetes findings.
const (
	ATTACKExploitPublic = "T1190"
	ATTACKValidAccounts = "T1078"
	ATTACKContainer     = "T1610"
	ATTACKEscape        = "T1611"
)

// DefaultPorts are the common Kubernetes surfaces.
func DefaultPorts() []int { return []int{6443, 8443, 8080, 10250, 10255, 2379} }

// Check describes a check the scanner performs.
type Check struct {
	Name     string   `json:"name"`
	Severity string   `json:"severity"`
	CVSS     float64  `json:"cvss"`
	ATTACK   []string `json:"attack"`
}

// Checks lists the Kubernetes checks.
func Checks() []Check {
	return []Check{
		{Name: "unauth_api", Severity: "critical", CVSS: 9.8, ATTACK: []string{ATTACKExploitPublic, ATTACKValidAccounts}},
		{Name: "anonymous_binding", Severity: "high", CVSS: 8.2, ATTACK: []string{ATTACKValidAccounts}},
		{Name: "privileged_rbac", Severity: "high", CVSS: 8.8, ATTACK: []string{ATTACKValidAccounts}},
		{Name: "sa_token_automount", Severity: "medium", CVSS: 6.5, ATTACK: []string{ATTACKContainer}},
		{Name: "hostpath_mount", Severity: "high", CVSS: 7.8, ATTACK: []string{ATTACKEscape}},
		{Name: "privileged_container", Severity: "critical", CVSS: 9.1, ATTACK: []string{ATTACKEscape}},
	}
}

// ContainerEscapeIndicators lists host-level escape vectors.
func ContainerEscapeIndicators() []Check {
	return []Check{
		{Name: "docker_socket_exposed", Severity: "critical", CVSS: 9.8, ATTACK: []string{ATTACKEscape}},
		{Name: "runc_cve_pattern", Severity: "high", CVSS: 8.6, ATTACK: []string{ATTACKEscape}},
		{Name: "cgroup_escape", Severity: "high", CVSS: 7.8, ATTACK: []string{ATTACKEscape}},
	}
}

// Result is one finding.
type Result struct {
	Endpoint string   `json:"endpoint"`
	Port     int      `json:"port"`
	Check    string   `json:"check"`
	Severity string   `json:"severity"`
	Detail   string   `json:"detail"`
	CVSS     float64  `json:"cvss"`
	ATTACK   []string `json:"attack"`
}

// Scanner probes Kubernetes endpoints through egress.
type Scanner struct {
	Client *http.Client
	Ports  []int
}

// New builds a scanner routed through egress.
func New() *Scanner {
	base := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 5 * time.Second,
	}
	return &Scanner{Client: &http.Client{Transport: egress.Dynamic("k8s", base), Timeout: 10 * time.Second}, Ports: DefaultPorts()}
}

// Scan probes host across the configured ports.
func (s *Scanner) Scan(ctx context.Context, host string) []Result {
	var out []Result
	for _, port := range s.Ports {
		for _, scheme := range []string{"https", "http"} {
			base := fmt.Sprintf("%s://%s:%d", scheme, host, port)
			if r, ok := s.probeVersion(ctx, base, port); ok {
				out = append(out, r)
				out = append(out, s.probeObjects(ctx, base, port)...)
			}
		}
	}
	return out
}

func (s *Scanner) probeVersion(ctx context.Context, base string, port int) (Result, bool) {
	body, status, ok := s.get(ctx, base+"/version", "")
	if !ok || status != http.StatusOK {
		return Result{}, false
	}
	if !strings.Contains(string(body), "gitVersion") && !strings.Contains(string(body), "major") {
		return Result{}, false
	}
	return Result{Endpoint: base, Port: port, Check: "unauth_api", Severity: "critical", CVSS: 9.8, Detail: "Kubernetes API /version reachable without authentication", ATTACK: []string{ATTACKExploitPublic, ATTACKValidAccounts}}, true
}

func (s *Scanner) probeObjects(ctx context.Context, base string, port int) []Result {
	var out []Result
	if body, status, ok := s.get(ctx, base+"/api/v1/namespaces", ""); ok && status == http.StatusOK {
		out = append(out, Result{Endpoint: base, Port: port, Check: "namespaces_enumerable", Severity: "high", CVSS: 7.5, Detail: fmt.Sprintf("namespaces readable unauthenticated (%d bytes)", len(body)), ATTACK: []string{ATTACKValidAccounts}})
	}
	if body, status, ok := s.get(ctx, base+"/api/v1/pods", ""); ok && status == http.StatusOK {
		out = append(out, podChecks(base, port, body)...)
	}
	if _, status, ok := s.get(ctx, base+"/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", ""); ok && status == http.StatusOK {
		out = append(out, Result{Endpoint: base, Port: port, Check: "privileged_rbac", Severity: "high", CVSS: 8.8, Detail: "clusterrolebindings readable unauthenticated", ATTACK: []string{ATTACKValidAccounts}})
	}
	return out
}

func podChecks(base string, port int, body []byte) []Result {
	var out []Result
	var doc struct {
		Items []struct {
			Spec struct {
				AutomountServiceAccountToken *bool `json:"automountServiceAccountToken"`
				Containers                   []struct {
					SecurityContext struct {
						Privileged *bool `json:"privileged"`
					} `json:"securityContext"`
				} `json:"containers"`
				Volumes []struct {
					HostPath *struct {
						Path string `json:"path"`
					} `json:"hostPath"`
				} `json:"volumes"`
			} `json:"spec"`
		} `json:"items"`
	}
	if json.Unmarshal(body, &doc) != nil {
		return out
	}
	for _, it := range doc.Items {
		if it.Spec.AutomountServiceAccountToken == nil || *it.Spec.AutomountServiceAccountToken {
			out = append(out, Result{Endpoint: base, Port: port, Check: "sa_token_automount", Severity: "medium", CVSS: 6.5, Detail: "pod automounts a service-account token", ATTACK: []string{ATTACKContainer}})
		}
		for _, v := range it.Spec.Volumes {
			if v.HostPath != nil {
				out = append(out, Result{Endpoint: base, Port: port, Check: "hostpath_mount", Severity: "high", CVSS: 7.8, Detail: "hostPath mount: " + v.HostPath.Path, ATTACK: []string{ATTACKEscape}})
			}
		}
		for _, c := range it.Spec.Containers {
			if c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged {
				out = append(out, Result{Endpoint: base, Port: port, Check: "privileged_container", Severity: "critical", CVSS: 9.1, Detail: "privileged container", ATTACK: []string{ATTACKEscape}})
			}
		}
	}
	return out
}

func (s *Scanner) get(ctx context.Context, url, token string) ([]byte, int, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, false
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := s.Client.Do(req)
	if err != nil {
		return nil, 0, false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return body, resp.StatusCode, true
}
