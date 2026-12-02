package config

import (
	"testing"
	"time"
)

func TestValidateRedteamDefaults(t *testing.T) {
	if err := (Config{}).validateRedteam(); err != nil {
		t.Fatalf("zero config should be valid: %v", err)
	}
}

func TestValidateRedteamRejectsBadValues(t *testing.T) {
	cases := []Config{
		{Nuclei: NucleiConfig{Severities: []string{"urgent"}}},
		{Dedup: DedupConfig{SimilarityThreshold: 1.5}},
		{UAPool: UAPoolConfig{Strategy: "random"}},
		{Secrets: SecretsConfig{MinEntropy: -1}},
		{Timing: TimingConfig{Distribution: "pareto"}},
		{Timing: TimingConfig{DecoyRate: 2}},
		{Race: RaceConfig{Concurrency: 99}},
		{Planner: PlannerConfig{MinConfidence: 2}},
	}
	for i, c := range cases {
		if err := c.validateRedteam(); err == nil {
			t.Errorf("case %d: expected validation error", i)
		}
	}
}

func TestExpansionDefaults(t *testing.T) {
	c := Config{}
	if c.TimingDistribution() != "uniform" {
		t.Fatalf("distribution = %q", c.TimingDistribution())
	}
	if c.TimingMin() != 100*time.Millisecond || c.TimingMax() != 2*time.Second {
		t.Fatalf("timing bounds = %v/%v", c.TimingMin(), c.TimingMax())
	}
	if c.TimingWindow() != 2*time.Hour {
		t.Fatalf("window = %v", c.TimingWindow())
	}
}
