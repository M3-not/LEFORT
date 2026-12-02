package enrich

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/miekg/dns"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
)

// SubdomainConfig controls one wordlist-based enumeration run.
type SubdomainConfig struct {
	WordlistPath  string   // one word per line; "#" comments and blanks are skipped
	MaxWords      int      // cap on entries used (0 = 5000)
	Resolvers     []string // optional resolver override
	Concurrency   int      // parallel lookups (0 = 20)
	CheckTakeover bool     // run the takeover detector on CNAME hits
}

// SubdomainHit is one discovered subdomain and its DNS records.
type SubdomainHit struct {
	Host  string   `json:"host"`
	A     []string `json:"a,omitempty"`
	AAAA  []string `json:"aaaa,omitempty"`
	CNAME []string `json:"cname,omitempty"`
}

// BruteForce enumerates subdomains of root from a wordlist, writes each hit to
// the asset graph, and returns the hits. DNS lookups are not target-bound HTTP
// traffic, but they use the same resolver configuration the enrich engine uses.
func (e *Engine) BruteForce(ctx context.Context, root string, cfg SubdomainConfig) ([]SubdomainHit, error) {
	root = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(root)), ".")
	if root == "" {
		return nil, fmt.Errorf("enrich: root domain is required")
	}
	maxWords := cfg.MaxWords
	if maxWords <= 0 {
		maxWords = 5000
	}
	words, err := readWordlist(cfg.WordlistPath, maxWords)
	if err != nil {
		return nil, err
	}
	if len(words) == 0 {
		return nil, fmt.Errorf("enrich: wordlist %s is empty", cfg.WordlistPath)
	}
	resolv := e.resolv
	if len(cfg.Resolvers) > 0 {
		resolv, err = dnsx.New(dnsx.Options{
			BaseResolvers: cfg.Resolvers,
			MaxRetries:    2,
			QuestionTypes: []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME},
			Timeout:       4 * time.Second,
		})
		if err != nil {
			return nil, fmt.Errorf("enrich: resolver: %w", err)
		}
	}
	if resolv == nil {
		return nil, fmt.Errorf("enrich: DNS resolver unavailable")
	}
	conc := cfg.Concurrency
	if conc <= 0 {
		conc = 20
	}
	sem := make(chan struct{}, conc)
	var (
		mu   sync.Mutex
		hits []SubdomainHit
		wg   sync.WaitGroup
	)
	for _, word := range words {
		select {
		case <-ctx.Done():
			wg.Wait()
			return hits, ctx.Err()
		case sem <- struct{}{}:
		}
		host := word + "." + root
		wg.Add(1)
		go func(host string) {
			defer wg.Done()
			defer func() { <-sem }()
			data, err := resolv.QueryMultiple(host)
			if err != nil || data == nil {
				return
			}
			if len(data.A) == 0 && len(data.AAAA) == 0 && len(data.CNAME) == 0 {
				return
			}
			hit := SubdomainHit{Host: host, A: uniq(data.A), AAAA: uniq(data.AAAA), CNAME: uniq(data.CNAME)}
			e.recordHit(root, hit)
			if cfg.CheckTakeover && len(hit.CNAME) > 0 {
				_, _ = e.DetectTakeover(ctx, host)
			}
			mu.Lock()
			hits = append(hits, hit)
			mu.Unlock()
		}(host)
	}
	wg.Wait()
	return hits, ctx.Err()
}

func (e *Engine) recordHit(root string, hit SubdomainHit) {
	if e == nil || e.as == nil {
		return
	}
	if len(hit.A) > 0 {
		_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: hit.Host, RecordType: "A", RecordValue: hit.A})
	}
	if len(hit.AAAA) > 0 {
		_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: hit.Host, RecordType: "AAAA", RecordValue: hit.AAAA})
	}
	if len(hit.CNAME) > 0 {
		_, _ = e.as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: hit.Host, RecordType: "CNAME", RecordValue: hit.CNAME})
	}
}

func readWordlist(path string, max int) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("enrich: open wordlist: %w", err)
	}
	defer f.Close()
	seen := map[string]struct{}{}
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		w := strings.ToLower(strings.TrimSpace(sc.Text()))
		if w == "" || strings.HasPrefix(w, "#") {
			continue
		}
		if _, ok := seen[w]; ok {
			continue
		}
		seen[w] = struct{}{}
		out = append(out, w)
		if len(out) >= max {
			break
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("enrich: read wordlist: %w", err)
	}
	return out, nil
}
