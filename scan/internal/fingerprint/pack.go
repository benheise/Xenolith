// Package fingerprint detects Xenolith's watchlist components in files: version
// strings, static data markers, defined ELF symbols, the constants returned by
// version functions, and package-metadata paths. It is the Go port of
// xenolith/fingerprint.py and reads the same catalog/fingerprints.yaml.
package fingerprint

import (
	_ "embed"
	"fmt"
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// PackYAML is the fingerprint pack pinned into the binary at build time. It is a
// copy of catalog/fingerprints.yaml; `make sync` refreshes it and a test checks it.
//
//go:embed pack.yaml
var PackYAML []byte

// Pack is a parsed fingerprint file.
type Pack struct {
	Version    int
	Components []*Fingerprint
}

// Fingerprint is the detection recipe for one watchlist component.
type Fingerprint struct {
	ID        string
	Name      string
	Group     string
	PURL      string
	Watchlist bool // false for detect-only entries (reported, but not census watchlist components)
	Strings   []StringRule
	Symbols   []string
	Probes    []Probe
	Markers   []Marker
	Paths     []PathRule
	Pointers  []PointerRule
	// SBAT lists the component names this entry reads from the .sbat section of UEFI
	// executables (shim, GRUB, systemd-boot): a CSV the producer writes for Secure
	// Boot revocation, with the upstream version in its fifth field.
	SBAT []string
	// Provenance (pack v2): where the rules came from and what real builds they were
	// checked against. Not used for detection; kept so every rule can be traced.
	Source  string
	Checked []string
	Tests   []PackTest
}

// PackTest is a synthetic sample a component's rules must (or must not) match. The Go
// tests run every sample in the pack, so a rule cannot regress silently.
type PackTest struct {
	In      string `yaml:"in"`      // exec (default), blob or script
	Text    string `yaml:"text"`    // the bytes around the evidence, as YAML text (\x escapes allowed)
	Version string `yaml:"version"` // the version the component must be reported with ("" = presence)
	None    bool   `yaml:"none"`    // the component must not be reported at all
}

// File classes a rule can apply to. exec: ELF, PE and Mach-O files (the default);
// blob: any other file that is not a known text or media type (raw firmware, boot
// loaders, decompressed kernels); script: JavaScript files (.js, .mjs, .cjs).
const (
	InExec   = "exec"
	InBlob   = "blob"
	InScript = "script"
)

func classesOf(in []string) []string {
	if len(in) == 0 {
		return []string{InExec}
	}
	return in
}

func appliesTo(in []string, class string) bool {
	for _, c := range classesOf(in) {
		if c == class {
			return true
		}
	}
	return false
}

// StringRule finds a version string in an executable.
type StringRule struct {
	Contains    []byte
	Regex       *regexp.Regexp
	RequiresAny [][]byte
	UnlessAny   [][]byte
	Name        string
	Confidence  float64
	In          []string // file classes (exec when empty)
	Decode      string   // decimal_10000: "21108" means 2.11.8 (libxml2, libxslt)
	Window      int      // bytes read on each side of the literal (default 512; 0 = whole file)
}

// Probe reads the constant a version function returns.
type Probe struct {
	Symbol string
	Decode string
	// Stripped (string probes): literals of the component's own code. When the
	// symbol is gone (a stripped, statically linked copy) and one of these is in the
	// file, the probe looks for the one function whose shape is `return "x.y.z";`.
	Stripped []string `yaml:"stripped_requires"`
	// Pointer: the symbol is a data object holding a pointer to the version string
	// (libxml2's xmlParserVersion); Decode then applies to that string ("string" or
	// "decimal_10000"). ELF only.
	Pointer bool `yaml:"pointer"`
}

// Marker is a byte sequence only the component's own code contains.
type Marker struct {
	Bytes []byte
	Note  string
	In    []string
}

// PathRule matches a file path inside a tree or archive.
type PathRule struct {
	Regex         *regexp.Regexp
	Version       string         // "", pom, manifest, package_json, content
	ContentRegex  *regexp.Regexp // version: content reads group v from the file's own text
	Confidence    float64
	Note          string
	ManifestTitle *regexp.Regexp
	Sibling       *Sibling
}

// Sibling reads the version from another file near the matched one when the matched
// file carries none (Next.js strips "version" from the React packages it vendors).
// Path is relative to the matched file's directory; {group} is replaced by that named
// capture of the path rule.
type Sibling struct {
	Path       string
	Regex      *regexp.Regexp
	Confidence float64
	Note       string
	Rewrite    *regexp.Regexp // replaced by To in the version read (publishing conventions)
	To         string
}

type rawPack struct {
	Version    int                 `yaml:"version"`
	Components map[string]rawEntry `yaml:"components"`
}

type rawEntry struct {
	Name     string       `yaml:"name"`
	Group    string       `yaml:"group"`
	PURL     string       `yaml:"purl"`
	Strings  []rawString  `yaml:"strings"`
	Symbols  []string     `yaml:"symbols"`
	Probes   []Probe      `yaml:"probes"`
	Markers  []rawMarker  `yaml:"markers"`
	Paths    []rawPath    `yaml:"paths"`
	Pointers []rawPointer `yaml:"pointers"`
	// Watchlist is a pointer so that a missing key means true.
	Watchlist *bool      `yaml:"watchlist"`
	SBAT      []string   `yaml:"sbat"`
	Source    string     `yaml:"source"`
	Checked   []string   `yaml:"checked"`
	Tests     []PackTest `yaml:"tests"`
}

type rawString struct {
	Contains    string   `yaml:"contains"`
	Regex       string   `yaml:"regex"`
	RequiresAny []string `yaml:"requires_any"`
	UnlessAny   []string `yaml:"unless_any"`
	Name        string   `yaml:"name"`
	Confidence  float64  `yaml:"confidence"`
	In          []string `yaml:"in"`
	Window      int      `yaml:"window"`
	Decode      string   `yaml:"decode"`
}

type rawMarker struct {
	Bytes string   `yaml:"bytes"`
	Note  string   `yaml:"note"`
	In    []string `yaml:"in"`
}

type rawPath struct {
	Regex         string  `yaml:"regex"`
	Version       string  `yaml:"version"`
	Confidence    float64 `yaml:"confidence"`
	Note          string  `yaml:"note"`
	ManifestTitle string  `yaml:"manifest_title"`
	ContentRegex  string  `yaml:"content_regex"`
	Sibling       *struct {
		Path       string  `yaml:"path"`
		Regex      string  `yaml:"regex"`
		Confidence float64 `yaml:"confidence"`
		Note       string  `yaml:"note"`
		Rewrite    *struct {
			Regex string `yaml:"regex"`
			To    string `yaml:"to"`
		} `yaml:"rewrite"`
	} `yaml:"sibling"`
}

// Load parses a fingerprint pack. Python's (?P<name>...) and Go's RE2 syntax agree
// for everything the pack uses except lookbehind, which is rewritten here.
func Load(data []byte) (*Pack, error) {
	var raw rawPack
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("fingerprints: %w", err)
	}
	pack := &Pack{Version: raw.Version}
	ids := make([]string, 0, len(raw.Components))
	for id := range raw.Components {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		e := raw.Components[id]
		fp := &Fingerprint{ID: id, Name: e.Name, Group: e.Group, PURL: e.PURL, Symbols: e.Symbols, Probes: e.Probes,
			Watchlist: e.Watchlist == nil || *e.Watchlist, Source: e.Source, Checked: e.Checked, Tests: e.Tests, SBAT: e.SBAT}
		if fp.Name == "" {
			fp.Name = id
		}
		for _, s := range e.Strings {
			re, err := compile(s.Regex)
			if err != nil {
				return nil, fmt.Errorf("fingerprints: %s: %w", id, err)
			}
			if err := checkClasses(s.In); err != nil {
				return nil, fmt.Errorf("fingerprints: %s: %w", id, err)
			}
			if re.SubexpIndex("v") < 0 {
				return nil, fmt.Errorf("fingerprints: %s: string regex needs a (?P<v>...) group", id)
			}
			if s.Decode != "" && s.Decode != "decimal_10000" {
				return nil, fmt.Errorf("fingerprints: %s: unknown string decode %q", id, s.Decode)
			}
			rule := StringRule{Contains: []byte(s.Contains), Regex: re, Name: s.Name, Confidence: s.Confidence, In: s.In, Window: s.Window, Decode: s.Decode}
			switch {
			case s.Window > 0: // the version sits within this many bytes of the literal
			case s.Window < 0 || !literalInPattern(s.Regex, s.Contains):
				// the version is read somewhere else in the file (rsync, net-snmp keep a
				// bare version string apart from the text that identifies them)
				rule.Window = 0
			default:
				rule.Window = 512
			}
			if rule.Confidence == 0 {
				rule.Confidence = 0.9
			}
			for _, r := range s.RequiresAny {
				rule.RequiresAny = append(rule.RequiresAny, []byte(r))
			}
			for _, r := range s.UnlessAny {
				rule.UnlessAny = append(rule.UnlessAny, []byte(r))
			}
			fp.Strings = append(fp.Strings, rule)
		}
		for _, m := range e.Markers {
			if err := checkClasses(m.In); err != nil {
				return nil, fmt.Errorf("fingerprints: %s: %w", id, err)
			}
			if m.Bytes == "" {
				return nil, fmt.Errorf("fingerprints: %s: empty marker", id)
			}
			fp.Markers = append(fp.Markers, Marker{Bytes: []byte(m.Bytes), Note: m.Note, In: m.In})
		}
		for _, p := range e.Paths {
			re, err := compile(p.Regex)
			if err != nil {
				return nil, fmt.Errorf("fingerprints: %s: %w", id, err)
			}
			rule := PathRule{Regex: re, Version: p.Version, Confidence: p.Confidence, Note: p.Note}
			if rule.Confidence == 0 {
				rule.Confidence = 0.6
			}
			if p.Version == "content" {
				cre, err := compile(p.ContentRegex)
				if err != nil || cre.SubexpIndex("v") < 0 {
					return nil, fmt.Errorf("fingerprints: %s: version: content needs content_regex with a (?P<v>...) group", id)
				}
				rule.ContentRegex = cre
			}
			if p.ManifestTitle != "" {
				mt, err := compile(p.ManifestTitle)
				if err != nil {
					return nil, fmt.Errorf("fingerprints: %s: %w", id, err)
				}
				rule.ManifestTitle = mt
			}
			if sb := p.Sibling; sb != nil {
				sre, err := compile(sb.Regex)
				if err != nil {
					return nil, fmt.Errorf("fingerprints: %s: sibling: %w", id, err)
				}
				if sb.Path == "" || sre.SubexpIndex("v") < 0 {
					return nil, fmt.Errorf("fingerprints: %s: sibling needs a path and a (?P<v>...) group", id)
				}
				rule.Sibling = &Sibling{Path: sb.Path, Regex: sre, Confidence: sb.Confidence, Note: sb.Note}
				if rule.Sibling.Confidence == 0 {
					rule.Sibling.Confidence = rule.Confidence
				}
				if rw := sb.Rewrite; rw != nil {
					rre, err := compile(rw.Regex)
					if err != nil {
						return nil, fmt.Errorf("fingerprints: %s: sibling rewrite: %w", id, err)
					}
					rule.Sibling.Rewrite, rule.Sibling.To = rre, rw.To
				}
			}
			fp.Paths = append(fp.Paths, rule)
		}
		for _, pr := range e.Pointers {
			re, err := compile(pr.Regex)
			if err != nil {
				return nil, fmt.Errorf("fingerprints: %s: pointer: %w", id, err)
			}
			if pr.Anchor == "" || re.SubexpIndex("v") < 0 {
				return nil, fmt.Errorf("fingerprints: %s: a pointer rule needs an anchor and a (?P<v>...) group", id)
			}
			if pr.Field != "" && pr.Field != "int32" {
				return nil, fmt.Errorf("fingerprints: %s: pointer field %q (int32 or none)", id, pr.Field)
			}
			if pr.Decode != "" && pr.Decode != "decimal_10000" {
				return nil, fmt.Errorf("fingerprints: %s: pointer decode %q (decimal_10000 or none)", id, pr.Decode)
			}
			rule := PointerRule{Anchor: []byte(pr.Anchor), Regex: re, Confidence: pr.Confidence, Note: pr.Note, Field: pr.Field, Decode: pr.Decode}
			if rule.Confidence == 0 {
				rule.Confidence = 0.8
			}
			fp.Pointers = append(fp.Pointers, rule)
		}
		for _, pr := range fp.Probes {
			if pr.Decode == "stores" || pr.Decode == "info_hex" {
				continue
			}
			if pr.Pointer && pr.Decode != "string" && pr.Decode != "decimal_10000" {
				return nil, fmt.Errorf("fingerprints: %s: a pointer probe decodes a string (string or decimal_10000)", id)
			}
		}
		pack.Components = append(pack.Components, fp)
	}
	return pack, nil
}

func checkClasses(in []string) error {
	for _, c := range in {
		if c != InExec && c != InBlob && c != InScript {
			return fmt.Errorf("unknown file class %q (exec, blob or script)", c)
		}
	}
	return nil
}

// LoadEmbedded returns the pack built into the binary.
func LoadEmbedded() (*Pack, error) { return Load(PackYAML) }

// lookbehind rewrites the two Python-only constructs the pack uses, (?<![...]) at the
// start of a pattern, into an RE2 equivalent: a capture of one preceding character
// that is then checked by the caller (see matchString).
var lookbehind = regexp.MustCompile(`^\(\?<!\[([^\]]+)\]\)`)

// compile turns a pack regex into RE2. A leading negative lookbehind on a character
// class becomes an optional leading character group named "pre"; matchString rejects
// matches whose "pre" character is in the forbidden class.
func compile(pattern string) (*regexp.Regexp, error) {
	if m := lookbehind.FindStringSubmatch(pattern); m != nil {
		pattern = `(?P<pre>[` + m[1] + `])?` + pattern[len(m[0]):]
	}
	return regexp.Compile(pattern)
}

// Wanted returns every symbol name the pack reads from ELF symbol tables.
func (p *Pack) Wanted() [][]byte {
	seen := map[string]bool{}
	var out [][]byte
	for _, fp := range p.Components {
		for _, s := range fp.Symbols {
			if !seen[s] {
				seen[s] = true
				out = append(out, []byte(s))
			}
		}
		for _, pr := range fp.Probes {
			if !seen[pr.Symbol] {
				seen[pr.Symbol] = true
				out = append(out, []byte(pr.Symbol))
			}
		}
	}
	return out
}

func (p *Pack) strippedLiterals() [][]byte {
	seen := map[string]bool{}
	var out [][]byte
	for _, fp := range p.Components {
		for _, pr := range fp.Probes {
			for _, l := range pr.Stripped {
				if l != "" && !seen[l] {
					seen[l] = true
					out = append(out, []byte(l))
				}
			}
		}
	}
	return out
}

// PURLFor fills the component's purl template.
func (fp *Fingerprint) PURLFor(name, version string) string {
	if fp.PURL == "" || version == "" {
		return ""
	}
	purl := strings.ReplaceAll(fp.PURL, "{version}", version)
	if fp.ID == "react-server-components" {
		purl = strings.ReplaceAll(purl, "react-server-dom-webpack", name)
	}
	return purl
}

// literalInPattern reports whether every match of pattern contains lit: lit is part
// of a run of literal text in the pattern's top-level sequence. Only then can the
// regex be run on the bytes around each occurrence of lit instead of the whole file.
func literalInPattern(pattern, lit string) bool {
	if lit == "" {
		return false
	}
	if m := lookbehind.FindStringSubmatch(pattern); m != nil {
		pattern = pattern[len(m[0]):]
	}
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return false
	}
	re = re.Simplify()
	subs := []*syntax.Regexp{re}
	if re.Op == syntax.OpConcat {
		subs = re.Sub
	}
	var run []rune
	check := func() bool {
		ok := strings.Contains(string(run), lit)
		run = run[:0]
		return ok
	}
	for _, sub := range subs {
		if sub.Op == syntax.OpLiteral && sub.Flags&syntax.FoldCase == 0 {
			run = append(run, sub.Rune...)
			continue
		}
		if check() {
			return true
		}
	}
	return check()
}
