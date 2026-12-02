package postex

import (
	"bufio"
	"context"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/memory"
)

// ATTACKFinding is one local observation tagged with an ATT&CK technique.
type ATTACKFinding struct {
	Target      string `json:"target"`
	TechniqueID string `json:"technique_id"`
	Name        string `json:"name"`
	Detail      string `json:"detail"`
	Severity    string `json:"severity"`
}

// ATTACKMapper enumerates local users, shares and scheduled tasks and tags each
// observation with an ATT&CK technique ID.
type ATTACKMapper struct {
	Memory *memory.Store
}

// Map enumerates the local host. target names the target in the output.
func (m *ATTACKMapper) Map(ctx context.Context, target string) ([]ATTACKFinding, error) {
	if target == "" {
		target = "localhost"
	}
	var out []ATTACKFinding
	out = append(out, m.users(target)...)
	out = append(out, m.shares(target)...)
	out = append(out, m.tasks(target)...)
	if m.Memory != nil {
		for _, f := range out {
			_ = m.Memory.RecordTechnique(target, f.TechniqueID)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TechniqueID != out[j].TechniqueID {
			return out[i].TechniqueID < out[j].TechniqueID
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// T1087 Account Discovery.
func (m *ATTACKMapper) users(target string) []ATTACKFinding {
	var names []string
	if u, err := user.Current(); err == nil {
		names = append(names, u.Username)
	}
	if f, err := os.Open("/etc/passwd"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if name, _, ok := strings.Cut(line, ":"); ok {
				names = append(names, name)
			}
		}
		f.Close()
	}
	names = uniqStrings(names)
	if len(names) == 0 {
		return nil
	}
	return []ATTACKFinding{{
		Target: target, TechniqueID: "T1087", Name: "Account Discovery",
		Detail: "local accounts: " + strings.Join(names, ", "), Severity: "low",
	}}
}

// T1135 Network Share Discovery.
func (m *ATTACKMapper) shares(target string) []ATTACKFinding {
	var shares []string
	for _, path := range []string{"/etc/fstab", "/proc/mounts"} {
		if f, err := os.Open(path); err == nil {
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				fields := strings.Fields(sc.Text())
				if len(fields) > 1 && (strings.HasPrefix(fields[1], "/mnt") || strings.HasPrefix(fields[1], "/media") || strings.Contains(fields[0], "//")) {
					shares = append(shares, fields[1])
				}
			}
			f.Close()
		}
	}
	shares = uniqStrings(shares)
	if len(shares) == 0 {
		return nil
	}
	return []ATTACKFinding{{
		Target: target, TechniqueID: "T1135", Name: "Network Share Discovery",
		Detail: "mounted shares: " + strings.Join(shares, ", "), Severity: "low",
	}}
}

// T1053 Scheduled Task/Job.
func (m *ATTACKMapper) tasks(target string) []ATTACKFinding {
	var jobs []string
	paths := []string{"/etc/crontab"}
	if entries, err := os.ReadDir("/etc/cron.d"); err == nil {
		for _, e := range entries {
			paths = append(paths, filepath.Join("/etc/cron.d", e.Name()))
		}
	}
	for _, p := range paths {
		if f, err := os.Open(p); err == nil {
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				jobs = append(jobs, line)
			}
			f.Close()
		}
	}
	if len(jobs) == 0 {
		return nil
	}
	if len(jobs) > 20 {
		jobs = jobs[:20]
	}
	return []ATTACKFinding{{
		Target: target, TechniqueID: "T1053", Name: "Scheduled Task/Job",
		Detail: "scheduled jobs: " + strings.Join(jobs, " | "), Severity: "medium",
	}}
}

func uniqStrings(in []string) []string {
	seen := map[string]struct{}{}
	out := in[:0]
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
