package egress

import (
	"testing"
	"time"

	"github.com/Autumn-27/artex/config"
)

func TestFromConfigStealthOffIsPassthrough(t *testing.T) {
	p := FromConfig(config.EgressProfile{StealthMode: false, RequestsPerSecond: 10})
	if p.Name != "off" || !New(p).off() {
		t.Fatalf("stealth off should be a passthrough: %+v", p)
	}
}

func TestFromConfigStealthOnAppliesRateAndUA(t *testing.T) {
	p := FromConfig(config.EgressProfile{
		StealthMode: true, Profile: "quiet", RequestsPerSecond: 7, BurstSize: 3,
		UARotation: true, NoiseJitter: 50 * time.Millisecond,
	})
	if p.RPS != 7 || p.Burst != 3 || len(p.UserAgents) == 0 {
		t.Fatalf("config not applied: %+v", p)
	}
	if New(p).off() {
		t.Fatal("stealth on should enable the governor")
	}
}
