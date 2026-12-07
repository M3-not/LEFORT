package server

import (
	"context"
	"log"
	"net/http"
	"path/filepath"

	"github.com/M3-not/marvia/agent"
	"github.com/M3-not/marvia/auth"
	"github.com/M3-not/marvia/chain"
	"github.com/M3-not/marvia/cloud"
	"github.com/M3-not/marvia/config"
	"github.com/M3-not/marvia/coord"
	"github.com/M3-not/marvia/egress"
	"github.com/M3-not/marvia/enrich"
	"github.com/M3-not/marvia/evidence"
	"github.com/M3-not/marvia/graphql"
	"github.com/M3-not/marvia/memory"
	"github.com/M3-not/marvia/postex"
	"github.com/M3-not/marvia/synthesize"
	"github.com/M3-not/marvia/ws"
)

// wireCapabilities opens the extended capability stores and publishes them to
// the agent package. A store that cannot open is logged and left nil; the
// corresponding MCP tools then report "not enabled" instead of crashing.
func (m *Manager) wireCapabilities(cfg config.Config) {
	if m == nil {
		return
	}
	ev := evidence.New(m.pg, m.traffic, filepath.Join(m.dir, "evidence"))

	authStore, err := auth.Open(cfg.AuthBoltPath())
	if err != nil {
		log.Printf("[auth] credential store unavailable: %v", err)
	}
	memStore, err := memory.Open(cfg.MemoryBoltPath())
	if err != nil {
		log.Printf("[memory] target memory unavailable: %v", err)
	}
	if authStore != nil && memStore != nil {
		authStore.SetMemory(memStore)
	}
	auth.SetDefault(authStore)
	memory.SetDefault(memStore)

	if cfg.CoordEnabled() {
		m.coord = coord.New(ev, cfg.CoordWorkers())
		log.Printf("[coord] enabled with %d workers", cfg.CoordWorkers())
	}
	m.chainB = chain.NewBuilder()
	m.chainB.Memory = memStore
	if cfg.Chain.Decay > 0 {
		m.chainB.Decay = cfg.Chain.Decay
	}

	synth := synthesize.New(m.dir, agent.NewLLMGatewayFromEnv())
	aud := graphql.New(cfg.GraphQL.MaxDepth)
	fuzzer := &ws.Fuzzer{}
	cloudEnum := cloud.New(cfg.Cloud, authStore)
	mapper := &postex.ATTACKMapper{Memory: memStore}
	sliver := &postex.SliverClient{Addr: cfg.Postex.SliverAddr, Token: cfg.Postex.SliverToken}
	light := &postex.LightAgent{Addr: cfg.Postex.LightAgent, CertFile: cfg.Postex.CertFile, KeyFile: cfg.Postex.KeyFile}
	hash := &auth.HashCracker{Addr: cfg.Auth.HashcatAddr}
	sessions := auth.NewSessionFixation()

	m.authS, m.memS = authStore, memStore
	m.caps = &agent.Capabilities{
		Auth: authStore, Memory: memStore, Chain: m.chainB, Synth: synth,
		GraphQL: aud, WS: fuzzer, Cloud: cloudEnum, Postex: mapper,
		Sliver: sliver, Light: light,
		Coord: m.coord, Assets: m.assets, Evidence: ev, Sessions: sessions, Hash: hash,
	}
	agent.SetDefaultCapabilities(m.caps)

	if m.enrich != nil {
		if m.coord != nil {
			m.enrich.SetCoordinator(m.coord.Queue)
		}
		m.enrich.SetGraphQLQueue(func(url string) {
			if m.coord != nil {
				m.coord.PushAsset(coord.Asset{ID: "graphql:" + url, Kind: "graphql", Value: url})
			}
		})
		m.enrich.SetFindingSink(func(host, name, severity, detail string) {
			if m.coord != nil {
				m.coord.Bus.Publish(context.Background(), coord.Finding{
					Key: host + "|" + name, Name: name, Severity: severity, Summary: detail, Target: host,
				})
			}
		})
		m.enrich.SetEnrichers(enrich.Enrichers{
			SubdomainTakeover: cfg.Enrich.SubdomainTakeover || !cfg.EnrichConfigured(),
			CertTransparency:  cfg.Enrich.CertTransparency || !cfg.EnrichConfigured(),
			ASNPivot:          cfg.Enrich.ASNPivot || !cfg.EnrichConfigured(),
		})
	}
	if cfg.EgressStealth() {
		egress.ApplyConfig(cfg.Egress)
	}
}

// Coord returns the coordinated pool, or nil when coord is off.
func (m *Manager) Coord() *coord.Coordinator { return m.coord }

// ChainBuilder returns the attack-path builder, or nil.
func (m *Manager) ChainBuilder() *chain.Builder { return m.chainB }

// coordStatus exposes the coordinated pool's progress board at /coord/status.
func (s *Server) coordStatus(w http.ResponseWriter, _ *http.Request) {
	if s == nil || s.m == nil || s.m.Coord() == nil {
		writeJSON(w, 200, map[string]any{"enabled": false})
		return
	}
	writeJSON(w, 200, s.m.Coord().Status())
}
