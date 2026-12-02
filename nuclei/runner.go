// Package nuclei runs the Nuclei scanner as a supervised child process and
// streams its JSONL output into ARTEX's shared finding model. It complements
// the existing JSONL importer in intel/: that path analyses an export an
// operator supplies, this path drives the scanner itself.
//
// Lifecycle is supervised: the process runs in its own process group, a task
// deadline cancels it, and the whole group is killed so no orphan scanner
// survives the run. Target traffic is routed through the recording/egress proxy
// the caller supplies and paced by Nuclei's own rate limit, which the runner
// derives from the active egress profile by default.
package nuclei

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/intel"
	"github.com/Autumn-27/artex/scan"
)

// ErrCapabilityMissing is returned when no Nuclei binary can be located. The
// caller must surface it: a scan that cannot run is never silently skipped.
var ErrCapabilityMissing = errors.New("nuclei: scanner binary not found")

// Config is the runner configuration. Zero values fall back to safe defaults.
type Config struct {
	Binary      string        // path or name; empty = "nuclei" in PATH
	TemplateDir string        // -t
	Severities  []string      // -severity
	RateLimit   int           // -rate-limit
	Concurrency int           // -concurrency
	Timeout     time.Duration // overall deadline; 0 = 15m
	Proxy       string        // -proxy (recording/egress proxy)
	UserAgent   string        // -H "User-Agent: ..."
	ExtraArgs   []string      // appended verbatim
}

// Runner drives one Nuclei binary.
type Runner struct {
	cfg      Config
	lookPath func(string) (string, error)
}

// New builds a runner. The lookPath seam lets tests avoid a real PATH lookup.
func New(cfg Config) *Runner {
	return &Runner{cfg: cfg, lookPath: exec.LookPath}
}

// Locate resolves the scanner binary, returning ErrCapabilityMissing when it is
// absent. A configured path that does not exist is an error too, never a silent
// fallback to PATH.
func (r *Runner) Locate() (string, error) {
	bin := strings.TrimSpace(r.cfg.Binary)
	if bin == "" {
		bin = "nuclei"
	}
	if strings.ContainsRune(bin, os.PathSeparator) || strings.Contains(bin, "/") {
		info, err := os.Stat(bin)
		if err != nil || info.IsDir() {
			return "", fmt.Errorf("%w: configured path %q is not an executable file", ErrCapabilityMissing, bin)
		}
		return bin, nil
	}
	path, err := r.lookPath(bin)
	if err != nil {
		return "", fmt.Errorf("%w: %q is not in PATH; install Nuclei or set nuclei.binary / ARTEX_NUCLEI_BINARY", ErrCapabilityMissing, bin)
	}
	return path, nil
}

// BuildArgs returns the controlled argument list. targetsFile is the path the
// runner wrote the target list to.
func (r *Runner) BuildArgs(targetsFile string) []string {
	args := []string{"-jsonl", "-silent", "-no-color", "-duc", "-disable-update-check"}
	if r.cfg.TemplateDir != "" {
		args = append(args, "-t", r.cfg.TemplateDir)
	}
	if targetsFile != "" {
		args = append(args, "-l", targetsFile)
	}
	if len(r.cfg.Severities) > 0 {
		args = append(args, "-severity", strings.Join(r.cfg.Severities, ","))
	}
	if r.cfg.RateLimit > 0 {
		args = append(args, "-rate-limit", fmt.Sprint(r.cfg.RateLimit))
	}
	if r.cfg.Concurrency > 0 {
		args = append(args, "-concurrency", fmt.Sprint(r.cfg.Concurrency))
	}
	if r.cfg.Proxy != "" {
		args = append(args, "-proxy", r.cfg.Proxy)
	}
	if r.cfg.UserAgent != "" {
		args = append(args, "-H", "User-Agent: "+r.cfg.UserAgent)
	}
	args = append(args, r.cfg.ExtraArgs...)
	return args
}

// Run scans targets and returns every finding. It is RunStream with a nil
// callback.
func (r *Runner) Run(ctx context.Context, targets []string) ([]scan.Finding, error) {
	var out []scan.Finding
	err := r.RunStream(ctx, targets, func(f scan.Finding) { out = append(out, f) })
	return out, err
}

// RunStream scans targets, invoking onFinding for each hit as it is parsed.
// The returned error is non-nil when the scanner could not start, exited
// unsuccessfully, or the deadline expired; findings parsed before that are
// still returned through the callback.
func (r *Runner) RunStream(ctx context.Context, targets []string, onFinding func(scan.Finding)) error {
	if len(targets) == 0 {
		return nil
	}
	bin, err := r.Locate()
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "artex-nuclei-")
	if err != nil {
		return fmt.Errorf("nuclei: temp dir: %w", err)
	}
	defer os.RemoveAll(dir)
	targetsFile := filepath.Join(dir, "targets.txt")
	if err := os.WriteFile(targetsFile, []byte(strings.Join(targets, "\n")+"\n"), 0o600); err != nil {
		return fmt.Errorf("nuclei: write targets: %w", err)
	}

	timeout := r.cfg.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Minute
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, bin, r.BuildArgs(targetsFile)...)
	configureProcessGroup(cmd)
	var stderr limitedBuffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("nuclei: stdout pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("nuclei: start: %w", err)
	}
	// Kill the whole group when the deadline fires, not just the leader.
	stopKill := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		select {
		case <-runCtx.Done():
			killProcessGroup(cmd)
		case <-stopKill:
		}
	}()

	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 0, 64<<10), 16<<20)
	var parseErrs int
	for sc.Scan() {
		f, ok, perr := intel.ParseNucleiLine(sc.Bytes())
		if perr != nil {
			parseErrs++
			continue
		}
		if ok && onFinding != nil {
			onFinding(scan.FromNuclei(f))
		}
	}
	scanErr := sc.Err()
	waitErr := cmd.Wait()
	close(stopKill)
	wg.Wait()

	if runCtx.Err() == context.DeadlineExceeded {
		return fmt.Errorf("nuclei: scan deadline exceeded after %s", timeout)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if scanErr != nil {
		return fmt.Errorf("nuclei: read output: %w", scanErr)
	}
	if waitErr != nil {
		return fmt.Errorf("nuclei: exited unsuccessfully: %w: %s", waitErr, strings.TrimSpace(stderr.String()))
	}
	if parseErrs > 0 {
		return fmt.Errorf("nuclei: %d output lines could not be parsed", parseErrs)
	}
	return nil
}

// limitedBuffer keeps at most 16 KiB of stderr for the error message.
type limitedBuffer struct {
	buf bytes.Buffer
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if remain := 16<<10 - b.buf.Len(); remain > 0 {
		if len(p) > remain {
			b.buf.Write(p[:remain])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string { return b.buf.String() }
