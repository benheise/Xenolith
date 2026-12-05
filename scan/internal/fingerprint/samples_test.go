package fingerprint

import (
	"bytes"
	"strings"
	"testing"
)

// sampleData wraps a pack test's text the way the file class sees it: an ELF header
// in front for exec samples (so the string rules run; the ELF parse that follows
// fails harmlessly), padding for blobs, and nothing for scripts.
func sampleData(class, text string) []byte {
	var b bytes.Buffer
	switch class {
	case InExec:
		b.Write([]byte{0x7f, 'E', 'L', 'F'})
		b.Write(make([]byte, 60))
	case InBlob:
		b.Write(make([]byte, 64))
	}
	b.WriteString(text)
	if class != InScript {
		b.Write(make([]byte, 16))
	}
	return b.Bytes()
}

// TestPackSamples runs every sample in the pack's tests: blocks. A positive sample
// must give the component at the stated version; a negative one must not give it.
func TestPackSamples(t *testing.T) {
	pack, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, fp := range pack.Components {
		for i, tc := range fp.Tests {
			class := tc.In
			if class == "" {
				class = InExec
			}
			s := New(pack)
			s.Data(sampleData(class, tc.Text), class, "sample")
			var got []Finding
			for _, f := range s.Findings {
				if f.Component == fp.ID {
					got = append(got, f)
				}
			}
			n++
			switch {
			case tc.None && len(got) > 0:
				t.Errorf("%s test %d: expected no finding, got %q (%s)", fp.ID, i, got[0].Version, got[0].Evidence)
			case !tc.None && len(got) == 0:
				t.Errorf("%s test %d: no finding for %q", fp.ID, i, tc.Text)
			case !tc.None:
				ok := false
				for _, f := range got {
					if f.Version == tc.Version {
						ok = true
					}
				}
				if !ok {
					t.Errorf("%s test %d: want version %q, got %q", fp.ID, i, tc.Version, got[0].Version)
				}
			}
		}
	}
	t.Logf("%d pack samples", n)
}

// Every component added from pack v2 on carries at least one positive sample and the
// builds its rules were checked against.
func TestPackProvenance(t *testing.T) {
	pack, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	if pack.Version < 2 {
		return
	}
	for _, fp := range pack.Components {
		if fp.Source == "" {
			continue // written before pack v2; covered by the older tests
		}
		pos := 0
		for _, tc := range fp.Tests {
			if !tc.None {
				pos++
			}
		}
		if pos == 0 && (len(fp.Strings) > 0 || len(fp.Markers) > 0) {
			t.Errorf("%s: string rules without a positive sample in tests", fp.ID)
		}
		if len(fp.Checked) == 0 {
			t.Errorf("%s: no checked builds recorded", fp.ID)
		}
	}
}

func TestMatcherFindsEveryLiteral(t *testing.T) {
	pats := [][]byte{[]byte("he"), []byte("she"), []byte("his"), []byte("hers"), []byte("\x00\xff"), []byte("e")}
	m := newMatcher(pats)
	data := []byte("ushers\x00\xff his")
	h := m.scan(data, []bool{true, true, true, true, true, true})
	for id, p := range pats {
		want := bytes.Count(data, p)
		if len(h.ends[id]) != want || !h.present[id] {
			t.Errorf("%q: %d hits, want %d", p, len(h.ends[id]), want)
		}
		for _, e := range h.ends[id] {
			if !bytes.Equal(data[e-len(p):e], p) {
				t.Errorf("%q: bad end %d", p, e)
			}
		}
	}
}

func TestWindowsMerge(t *testing.T) {
	got := windows([]int{10, 20, 2000}, 4, 100, 2050)
	want := [][2]int{{0, 120}, {1896, 2050}}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %v want %v", got, want)
	}
}

func FuzzMatcher(f *testing.F) {
	f.Add([]byte("OpenSSL 3.0.13 30 Jan 2024"), []byte("SSL"), []byte("30"))
	f.Fuzz(func(t *testing.T, data, a, b []byte) {
		m := newMatcher([][]byte{a, b})
		h := m.scan(data, []bool{true, true})
		for id, p := range [][]byte{a, b} {
			if len(p) == 0 {
				continue
			}
			if h.present[id] != bytes.Contains(data, p) {
				t.Fatalf("%q in %q: present=%v", p, data, h.present[id])
			}
		}
	})
}

func TestLiteralInPattern(t *testing.T) {
	for _, c := range []struct {
		pat, lit string
		want     bool
	}{
		{`OpenSSL (?P<v>\d+\.\d+\.\d+[a-z]{0,2})`, "OpenSSL ", true},
		{`(?:de|in)flate (?P<v>1\.\d+\.\d+) Copyright 1995-\d{4}`, " Copyright 1995-", true},
		{`\x00(?P<v>5\.\d{1,2}(?:\.\d{1,2}){1,2})\x00`, "NET-SNMP version: %s", false},
		{`(?<![\w.-])libcurl/(?P<v>\d+\.\d+\.\d+)`, "libcurl/", true},
		{`(?i)busybox v(?P<v>\d)`, "busybox v", false},
	} {
		if got := literalInPattern(c.pat, c.lit); got != c.want {
			t.Errorf("%s / %q: got %v", c.pat, c.lit, got)
		}
	}
}

// TestPackSamplesFollowTheBytes mutates the version inside every positive sample and
// expects the rule to report the mutated version: a rule must read the version from
// the file, never carry it.
func TestPackSamplesFollowTheBytes(t *testing.T) {
	pack, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, fp := range pack.Components {
		for i, tc := range fp.Tests {
			if tc.None || tc.Version == "" || !strings.Contains(tc.Text, tc.Version) {
				continue
			}
			mutated := bumpLast(tc.Version)
			text := strings.Replace(tc.Text, tc.Version, mutated, 1)
			if strings.Count(tc.Text, tc.Version) > 1 {
				text = strings.ReplaceAll(tc.Text, tc.Version, mutated)
			}
			class := tc.In
			if class == "" {
				class = InExec
			}
			s := New(pack)
			s.Data(sampleData(class, text), class, "mutant")
			ok := false
			for _, f := range s.Findings {
				if f.Component == fp.ID && f.Version == mutated {
					ok = true
				}
			}
			n++
			if !ok {
				t.Errorf("%s test %d: version %s mutated to %s was not followed", fp.ID, i, tc.Version, mutated)
			}
		}
	}
	t.Logf("%d mutants", n)
}

// bumpLast changes the last digit of a version (1.36.1 -> 1.36.2, 2.1.9 -> 2.1.8).
func bumpLast(v string) string {
	b := []byte(v)
	for i := len(b) - 1; i >= 0; i-- {
		if b[i] >= '0' && b[i] <= '9' {
			if b[i] == '9' {
				b[i] = '8'
			} else {
				b[i]++
			}
			break
		}
	}
	return string(b)
}
