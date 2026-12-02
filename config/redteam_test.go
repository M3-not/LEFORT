package config

import "testing"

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
	}
	for i, c := range cases {
		if err := c.validateRedteam(); err == nil {
			t.Errorf("case %d: expected validation error", i)
		}
	}
}
