package agent

import (
	"regexp"
	"sync/atomic"

	"github.com/M3-not/lefort/auth"
	"github.com/M3-not/lefort/chain"
	"github.com/M3-not/lefort/cloud"
	"github.com/M3-not/lefort/coord"
	"github.com/M3-not/lefort/db"
	"github.com/M3-not/lefort/evidence"
	"github.com/M3-not/lefort/graphql"
	"github.com/M3-not/lefort/memory"
	"github.com/M3-not/lefort/postex"
	"github.com/M3-not/lefort/synthesize"
	"github.com/M3-not/lefort/ws"
)

// Capabilities bundles the optional cross-package services the new MCP tools
// use. The server builds one at startup and publishes it; ToolSets fall back to
// it when no per-run capabilities are set.
type Capabilities struct {
	Auth     *auth.CredentialStore
	Memory   *memory.Store
	Chain    *chain.Builder
	Synth    *synthesize.Generator
	GraphQL  *graphql.Auditor
	WS       *ws.Fuzzer
	Cloud    *cloud.Enumerator
	Postex   *postex.ATTACKMapper
	Sliver   *postex.SliverClient
	Light    *postex.LightAgent
	Coord    *coord.Coordinator
	Assets   *db.AssetStore
	Evidence *evidence.Store
	Sessions *auth.SessionFixation
	Hash     *auth.HashCracker
}

var defaultCaps atomic.Pointer[Capabilities]

// SetDefaultCapabilities publishes the process-wide capabilities.
func SetDefaultCapabilities(c *Capabilities) { defaultCaps.Store(c) }

// DefaultCapabilities returns the process-wide capabilities, or nil.
func DefaultCapabilities() *Capabilities { return defaultCaps.Load() }

// SetCapabilities attaches per-run capabilities to this ToolSet.
func (t *ToolSet) SetCapabilities(c *Capabilities) { t.caps = c }

func (t *ToolSet) capabilities() *Capabilities {
	if t.caps != nil {
		return t.caps
	}
	return DefaultCapabilities()
}

var targetHostRE = regexp.MustCompile(`(?i)\b(?:https?://)?([a-z0-9][a-z0-9.-]*\.[a-z]{2,}|(?:\d{1,3}\.){3}\d{1,3})\b`)

// priorContextBlock renders the target-memory block injected into the planner's
// system prompt. It extracts the first host-like token from the task text.
func priorContextBlock(text string) string {
	c := DefaultCapabilities()
	if c == nil || c.Memory == nil {
		return ""
	}
	m := targetHostRE.FindStringSubmatch(text)
	if m == nil {
		return ""
	}
	return c.Memory.PriorContext(m[1])
}
