package intel

import "testing"

func TestMapAttackByClass(t *testing.T) {
	for _, tc := range []struct {
		class     string
		technique string
		stage     string
	}{
		{"sql_injection", "T1190", StageInitialAccess},
		{"xss", "T1059.007", StageExecution},
		{"idor", "T1548", StagePrivilegeEscalation},
		{"command-injection", "T1059", StageExecution},
		{"ssrf", "T1090", StageLateralMovement},
		{"excessive-data-exposure", "T1213", StageExfiltration},
		{"default-credentials", "T1078", StageInitialAccess},
		{"privilege-escalation", "T1068", StagePrivilegeEscalation},
	} {
		m := MapAttack(tc.class, "", "", "")
		if m.TechniqueID != tc.technique {
			t.Errorf("class %q: technique = %q, want %q", tc.class, m.TechniqueID, tc.technique)
		}
		if m.Stage != tc.stage {
			t.Errorf("class %q: stage = %q, want %q", tc.class, m.Stage, tc.stage)
		}
		if m.Tactic == "" || m.TacticID == "" {
			t.Errorf("class %q: incomplete mapping %+v", tc.class, m)
		}
	}
}

func TestMapAttackByText(t *testing.T) {
	m := MapAttack("", "Reflected XSS in the search box",
		"A crafted link executes script in the victim's browser.", "")
	if m.TechniqueID != "T1059.007" {
		t.Errorf("technique = %q, want T1059.007", m.TechniqueID)
	}
}

func TestMapAttackUnknownIsEmpty(t *testing.T) {
	if m := MapAttack("", "Something odd", "No recognisable pattern here", ""); m.TechniqueID != "" {
		t.Errorf("unmatched finding mapped to %+v, want empty", m)
	}
}

func TestKillChainStagesOrder(t *testing.T) {
	want := []string{"initial-access", "execution", "persistence", "privilege-escalation", "lateral-movement", "exfiltration"}
	if len(KillChainStages) != len(want) {
		t.Fatalf("stages = %v", KillChainStages)
	}
	for i := range want {
		if KillChainStages[i] != want[i] {
			t.Errorf("stage %d = %q, want %q", i, KillChainStages[i], want[i])
		}
		if StageLabel(want[i]) == "" {
			t.Errorf("stage %q has no label", want[i])
		}
	}
}

func TestLoadSTIXBytes(t *testing.T) {
	defer ResetAttackTable()
	bundle := []byte(`{"type":"bundle","objects":[
		{"type":"attack-pattern","name":"Exploitation of Remote Services",
		 "kill_chain_phases":[{"kill_chain_name":"mitre-attack","phase_name":"lateral-movement"}],
		 "external_references":[{"source_name":"mitre-attack","external_id":"T1210"}]},
		{"type":"attack-pattern","name":"No External Id",
		 "kill_chain_phases":[{"phase_name":"execution"}],
		 "external_references":[]}
	]}`)
	if err := LoadSTIXBytes(bundle); err != nil {
		t.Fatal(err)
	}
	m := MapAttack("", "Exploitation of Remote Services", "", "")
	if m.TechniqueID != "T1210" {
		t.Errorf("technique = %q, want T1210 from STIX", m.TechniqueID)
	}
	if m.Tactic != "Lateral Movement" || m.Stage != StageLateralMovement {
		t.Errorf("mapping = %+v", m)
	}
	// Built-in rows still work after a load.
	if MapAttack("sqli", "", "", "").TechniqueID != "T1190" {
		t.Error("built-in table lost after LoadSTIX")
	}
}

func TestLoadSTIXRejectsEmptyBundle(t *testing.T) {
	defer ResetAttackTable()
	if err := LoadSTIXBytes([]byte(`{"objects":[]}`)); err == nil {
		t.Error("expected an error for a bundle with no techniques")
	}
	if err := LoadSTIXBytes([]byte(`not json`)); err == nil {
		t.Error("expected a parse error")
	}
}
