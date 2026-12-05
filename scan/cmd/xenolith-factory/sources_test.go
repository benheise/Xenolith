package main

import (
	"encoding/json"
	"os"
	"testing"
)

func TestUpstreamVersion(t *testing.T) {
	for _, tc := range []struct{ source, pkg, want string }{
		{"debian", "1:1.2.13.dfsg-1", "1.2.13"},
		{"debian", "2:2.10-12+deb12u3", "2.10"},
		{"debian", "1.3.dfsg+really1.3.1-1", "1.3.1"},
		{"debian", "9.2p1-2+deb12u3", "9.2p1"},
		{"debian", "3.0.15-1~deb12u1", "3.0.15"},
		{"alpine", "9.6_p1-r0", "9.6p1"},
		{"alpine", "1.36.1-r29", "1.36.1"},
		{"alpine", "3.45.3_git20240101-r0", "3.45.3"},
		{"openwrt", "2.28.9-r1", "2.28.9"},
		{"openwrt", "4.2.8_p18-r1", "4.2.8p18"},
		{"openwrt", "1.1.37-2", "1.1.37"},
		{"openwrt", "0.9_rc5-r1", "0.9-rc5"},
		{"alpine", "0.9_rc2-r0", "0.9-rc2"},
	} {
		if got := upstream(tc.source, tc.pkg); got != tc.want {
			t.Errorf("upstream(%s, %s) = %q, want %q", tc.source, tc.pkg, got, tc.want)
		}
	}
}

// The factory configuration must parse and name only components the pack has.
func TestFactoryConfig(t *testing.T) {
	c, err := loadConfig("../../../catalog/factory.yaml")
	if err != nil {
		t.Fatal(err)
	}
	pack, err := loadPack("../../../catalog/fingerprints.yaml")
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, fp := range pack.Components {
		ids[fp.ID] = true
	}
	for id := range c.Components {
		if !ids[id] {
			t.Errorf("factory.yaml names %q, which the pack does not have", id)
		}
	}
}

// Every pack component marked checked by the factory has a passing record in
// catalog/fingerprint_checks.json, so "checked: [factory]" stays true.
func TestFactoryChecksRecorded(t *testing.T) {
	pack, err := loadPack("../../../catalog/fingerprints.yaml")
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("../../../catalog/fingerprint_checks.json")
	if err != nil {
		t.Fatal(err)
	}
	var cf ChecksFile
	if err := json.Unmarshal(b, &cf); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig("../../../catalog/factory.yaml")
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]int{}
	for id, checks := range cf.Checks {
		for _, ch := range checks {
			// presence-only components (version not in the binary) pass on presence
			if ch.Result == "found" || (ch.Result == "presence" && cfg.Components[id] != nil && cfg.Components[id].Unversioned) {
				found[id]++
			}
		}
	}
	for _, fp := range pack.Components {
		for _, c := range fp.Checked {
			if c == "factory" && found[fp.ID] == 0 {
				t.Errorf("%s: checked: [factory] but no passing check in fingerprint_checks.json", fp.ID)
			}
		}
	}
}
