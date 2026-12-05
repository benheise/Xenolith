package fingerprint

import (
	"bytes"
	"debug/elf"
	"debug/pe"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Finding is one detection of a component in one file.
type Finding struct {
	Component  string  `json:"component"` // watchlist id
	Name       string  `json:"name"`      // reported component name
	Group      string  `json:"group,omitempty"`
	Version    string  `json:"version"`
	Technique  string  `json:"technique"`  // binary-analysis, manifest-analysis, filename
	Confidence float64 `json:"confidence"` // 0-1
	Location   string  `json:"location"`   // logical path (archive!/member)
	Evidence   string  `json:"evidence,omitempty"`
	Note       string  `json:"note,omitempty"`
	PURL       string  `json:"purl,omitempty"`
	Watchlist  bool    `json:"watchlist"` // false for detect-only fingerprints
}

// Scanner applies a pack to files.
type Scanner struct {
	Pack     *Pack
	Findings []Finding
	Skipped  []string
	Files    []FileInfo // loader facts and hardening of every ELF file (local report only)
	wanted   [][]byte
	stripped [][]byte // literals that let probes run on files without symbols
	// MaxBinaryBytes caps how much of an executable or blob is read for string rules.
	MaxBinaryBytes int64
	// MaxScriptBytes caps how much of a JavaScript file is read.
	MaxScriptBytes int64
	index          map[string]*litIndex
}

// litIndex is the automaton for one file class, over every literal the rules of
// that class use, with the literal ids looked up by text.
type litIndex struct {
	m       *matcher
	id      map[string]int
	wantPos []bool
}

func (ix *litIndex) lookup(b []byte) int {
	if id, ok := ix.id[string(b)]; ok {
		return id
	}
	return -1
}

func (ix *litIndex) anyOfStrings(h *hits, list []string) bool {
	for _, b := range list {
		if h.has(ix.lookup([]byte(b))) {
			return true
		}
	}
	return false
}

func (ix *litIndex) anyOf(h *hits, list [][]byte) bool {
	for _, b := range list {
		if h.has(ix.lookup(b)) {
			return true
		}
	}
	return false
}

// New returns a scanner for a pack.
func New(p *Pack) *Scanner {
	s := &Scanner{Pack: p, wanted: p.Wanted(), stripped: p.strippedLiterals(), MaxBinaryBytes: 512 << 20, MaxScriptBytes: 32 << 20, index: map[string]*litIndex{}}
	for _, class := range []string{InExec, InBlob, InScript} {
		ix := &litIndex{id: map[string]int{}}
		var pats [][]byte
		add := func(b []byte, pos bool) {
			if len(b) == 0 {
				return
			}
			id, ok := ix.id[string(b)]
			if !ok {
				id = len(pats)
				ix.id[string(b)] = id
				pats = append(pats, b)
				ix.wantPos = append(ix.wantPos, false)
			}
			if pos {
				ix.wantPos[id] = true
			}
		}
		for _, fp := range p.Components {
			for _, r := range fp.Strings {
				if !appliesTo(r.In, class) {
					continue
				}
				add(r.Contains, true)
				for _, b := range r.RequiresAny {
					add(b, false)
				}
				for _, b := range r.UnlessAny {
					add(b, false)
				}
			}
			for _, mk := range fp.Markers {
				if appliesTo(mk.In, class) {
					add(mk.Bytes, false)
				}
			}
			if class == InExec {
				for _, pr := range fp.Pointers {
					add(pr.Anchor, true)
				}
			}
		}
		if class == InExec {
			for _, w := range s.wanted {
				add(w, false)
			}
			for _, w := range s.stripped {
				add(w, false)
			}
			add(sbatMarker, false)
			add(rustCrateLit, true)
			add(vcpkgLit, true)
		}
		if len(pats) > 0 {
			ix.m = newMatcher(pats)
			s.index[class] = ix
		}
	}
	return s
}

var execMagic = [][]byte{
	{0x7f, 'E', 'L', 'F'}, {'M', 'Z'},
	{0xfe, 0xed, 0xfa, 0xce}, {0xfe, 0xed, 0xfa, 0xcf}, {0xce, 0xfa, 0xed, 0xfe}, {0xcf, 0xfa, 0xed, 0xfe},
	{0xca, 0xfe, 0xba, 0xbe},
}

var notBinary = []string{".class", ".properties", ".xml", ".html", ".htm", ".js", ".mjs", ".css", ".txt", ".md",
	".json", ".yaml", ".yml", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ttf", ".woff", ".woff2", ".pdf", ".po", ".mo"}

// IsExecutable reports whether the file header looks like a native executable.
func IsExecutable(head []byte) bool {
	for _, m := range execMagic {
		if bytes.HasPrefix(head, m) {
			return true
		}
	}
	return false
}

// ScanTree walks an extracted tree. locate maps an on-disk path to the logical
// location shown in reports (so files from nested archives read as a!/b!/c).
func (s *Scanner) ScanTree(root string, locate func(string) string) {
	if locate == nil {
		locate = func(p string) string { rel, _ := filepath.Rel(root, p); return filepath.ToSlash(rel) }
	}
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			s.Skipped = append(s.Skipped, locate(path)+": "+err.Error())
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil
		}
		s.ScanFile(path, locate(path))
		return nil
	})
}

// ScanFile applies the path rules and, for executables, the binary rules to one file.
func (s *Scanner) ScanFile(path, location string) {
	info, err := os.Stat(path)
	if err != nil || info.Size() == 0 {
		return
	}
	var content []byte
	read := func() []byte {
		if content == nil {
			if info.Size() < 4<<20 {
				content, _ = os.ReadFile(path)
			}
			if content == nil {
				content = []byte{}
			}
		}
		return content
	}
	dir := filepath.Dir(path)
	sibling := func(rel string) []byte {
		target := filepath.Join(dir, filepath.FromSlash(rel))
		if st, err := os.Stat(target); err != nil || !st.Mode().IsRegular() || st.Size() > 8<<20 {
			return nil
		}
		data, _ := os.ReadFile(target)
		return data
	}
	s.paths(location, read, sibling)
	lower := strings.ToLower(location)
	if isScript(lower) {
		if s.index[InScript] == nil || info.Size() > s.MaxScriptBytes {
			return
		}
		if data, err := os.ReadFile(path); err == nil {
			s.Data(data, InScript, location)
		}
		return
	}
	for _, ext := range notBinary {
		if strings.HasSuffix(lower, ext) {
			return
		}
	}
	f, err := os.Open(path)
	if err != nil {
		s.Skipped = append(s.Skipped, location+": "+err.Error())
		return
	}
	defer f.Close()
	head := make([]byte, 4)
	n, _ := f.Read(head)
	class := InExec
	if !IsExecutable(head[:n]) {
		if s.index[InBlob] == nil {
			return
		}
		class = InBlob
	}
	if info.Size() > s.MaxBinaryBytes {
		if class == InExec {
			s.Skipped = append(s.Skipped, location+": executable larger than the string-scan limit")
		}
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		s.Skipped = append(s.Skipped, location+": "+err.Error())
		return
	}
	s.Data(data, class, location)
}

func isScript(lower string) bool {
	return strings.HasSuffix(lower, ".js") || strings.HasSuffix(lower, ".mjs") || strings.HasSuffix(lower, ".cjs")
}

// paths applies the path rules (package metadata, class files, file names). sibling
// reads a file relative to the matched one's directory (nil when unavailable).
func (s *Scanner) paths(location string, read func() []byte, sibling func(string) []byte) {
	for _, fp := range s.Pack.Components {
		for _, rule := range fp.Paths {
			m := rule.Regex.FindStringSubmatch(location)
			if m == nil {
				continue
			}
			groups := named(rule.Regex, m)
			version, how := groups["v"], rule.Version
			if how == "pom" || how == "manifest" || how == "package_json" || how == "content" {
				v, ok := metadataVersion(how, read(), rule)
				if !ok {
					continue // a manifest of some other jar
				}
				version = v
			}
			confidence, note := rule.Confidence, rule.Note
			if version == "" && rule.Sibling != nil && sibling != nil {
				if v := siblingVersion(rule.Sibling, groups, sibling); v != "" {
					version = v
					confidence = min(confidence, rule.Sibling.Confidence)
					if note != "" && rule.Sibling.Note != "" {
						note += "; "
					}
					note += rule.Sibling.Note
				}
			}
			name := groups["name"]
			if name == "" {
				name = fp.Name
			}
			technique := "binary-analysis"
			if how != "" {
				technique = "manifest-analysis"
			} else if groups["v"] != "" {
				technique = "filename"
			}
			base := location[strings.LastIndex(location, "/")+1:]
			s.add(fp, name, version, technique, confidence, location, base, note)
		}
	}
}

var siblingGroup = regexp.MustCompile(`\{(\w+)\}`)

func siblingVersion(sb *Sibling, groups map[string]string, read func(string) []byte) string {
	rel := siblingGroup.ReplaceAllStringFunc(sb.Path, func(g string) string { return groups[g[1:len(g)-1]] })
	data := read(rel)
	if data == nil {
		return ""
	}
	m := sb.Regex.FindSubmatch(data)
	if m == nil {
		return ""
	}
	v := string(m[sb.Regex.SubexpIndex("v")])
	if sb.Rewrite != nil {
		v = sb.Rewrite.ReplaceAllLiteralString(v, sb.To)
	}
	return v
}

func named(re *regexp.Regexp, m []string) map[string]string {
	out := map[string]string{}
	for i, n := range re.SubexpNames() {
		if n != "" && i < len(m) {
			out[n] = m[i]
		}
	}
	return out
}

var (
	pomVersion   = regexp.MustCompile(`(?m)^version\s*[=:]\s*(\S+)`)
	manifestLine = regexp.MustCompile(`(?m)^([\w-]+):\s*(.+?)\s*$`)
)

func metadataVersion(how string, content []byte, rule PathRule) (string, bool) {
	text := string(content)
	switch how {
	case "pom":
		if m := pomVersion.FindStringSubmatch(text); m != nil {
			return m[1], true
		}
		return "", true
	case "manifest":
		fields := map[string]string{}
		for _, m := range manifestLine.FindAllStringSubmatch(text, -1) {
			fields[m[1]] = m[2]
		}
		if rule.ManifestTitle != nil && !rule.ManifestTitle.MatchString(fields["Implementation-Title"]) {
			return "", false
		}
		if v := fields["Implementation-Version"]; v != "" {
			return v, true
		}
		return fields["Bundle-Version"], true
	case "content":
		if m := rule.ContentRegex.FindStringSubmatch(text); m != nil {
			return m[rule.ContentRegex.SubexpIndex("v")], true
		}
		return "", false // not the file the rule means
	case "package_json":
		var doc struct {
			Version any `json:"version"`
		}
		if json.Unmarshal(content, &doc) == nil && doc.Version != nil {
			if v, ok := doc.Version.(string); ok {
				return v, true
			}
		}
		return "", true
	}
	return "", true
}

// Binary applies string, marker, symbol and probe rules to executable content. A
// panic in a parser (debug/elf on a malformed file) is recorded, not propagated.
func (s *Scanner) Binary(data []byte, location string) { s.Data(data, InExec, location) }

// Data applies the rules of one file class (exec, blob or script) to a file's content.
func (s *Scanner) Data(data []byte, class, location string) {
	defer func() {
		if rec := recover(); rec != nil {
			s.Skipped = append(s.Skipped, fmt.Sprintf("%s: binary parser crashed (please report): %v", location, rec))
		}
	}()
	s.binary(data, class, location)
}

func (s *Scanner) binary(data []byte, class, location string) {
	ix := s.index[class]
	if ix == nil {
		return
	}
	h := ix.m.scan(data, ix.wantPos)
	for _, fp := range s.Pack.Components {
		for _, rule := range fp.Strings {
			if !appliesTo(rule.In, class) {
				continue
			}
			var wins [][2]int
			if len(rule.Contains) > 0 {
				id := ix.lookup(rule.Contains)
				if !h.has(id) {
					continue
				}
				if rule.Window > 0 {
					wins = windows(h.ends[id], len(rule.Contains), rule.Window, len(data))
				}
			}
			if len(rule.RequiresAny) > 0 && !ix.anyOf(h, rule.RequiresAny) {
				continue
			}
			if len(rule.UnlessAny) > 0 && ix.anyOf(h, rule.UnlessAny) {
				continue
			}
			if m, v := matchString(rule, data, wins); m != nil {
				if rule.Decode == "decimal_10000" {
					v = decimal10000(v)
				}
				name := rule.Name
				if name == "" {
					name = fp.Name
				}
				s.add(fp, name, v, "binary-analysis", rule.Confidence, location, printable(m), "")
			}
		}
		for _, mk := range fp.Markers {
			if appliesTo(mk.In, class) && h.has(ix.lookup(mk.Bytes)) {
				s.add(fp, fp.Name, "", "binary-analysis", 0.6, location, "static data marker", mk.Note)
			}
		}
	}
	if class == InExec && h.has(ix.lookup(sbatMarker)) && bytes.HasPrefix(data, []byte("MZ")) {
		s.sbat(data, location)
	}
	if class == InExec {
		if id := ix.lookup(rustCrateLit); h.has(id) && isRustBinary(data) {
			s.addRustCrates(data, h.ends[id], location)
		}
		if id := ix.lookup(vcpkgLit); h.has(id) {
			s.addVcpkgPorts(data, h.ends[id], location)
		}
		if bytes.HasPrefix(data, []byte{0x7f, 'E', 'L', 'F'}) {
			if f, err := elf.NewFile(bytes.NewReader(data)); err == nil {
				s.Files = append(s.Files, elfFacts(f, location))
				s.pointerRules(f, data, h, ix, location)
				f.Close()
			}
		}
	}
	if class != InExec || !(ix.anyOf(h, s.wanted) || ix.anyOf(h, s.stripped)) {
		return
	}
	type image struct {
		defined map[string]uint64
		cc      codeCtx
		verb    string
		exec    [][2]uint64 // executable address ranges, for probes on stripped code
	}
	var images []image
	switch {
	case bytes.HasPrefix(data, []byte{0x7f, 'E', 'L', 'F'}):
		f, err := elf.NewFile(bytes.NewReader(data))
		if err != nil {
			s.Skipped = append(s.Skipped, location+": ELF parse: "+err.Error())
			return
		}
		defer f.Close()
		defined, err := definedSymbols(f, s.wanted)
		if err != nil {
			s.Skipped = append(s.Skipped, location+": ELF symbols: "+err.Error())
			return
		}
		images = append(images, image{defined, elfCode(f), "defines", elfExecRanges(f)})
	case bytes.HasPrefix(data, []byte("MZ")):
		img, err := openPE(data, s.wanted)
		if err != nil {
			return // a DOS stub or something else starting with MZ
		}
		defined := map[string]uint64{}
		for name, rva := range img.exports {
			defined[name] = uint64(rva)
		}
		cc := codeCtx{arch: img.arch, order: binary.LittleEndian, read: func(addr uint64, n int) []byte { return img.read(uint32(addr), n) },
			ptr64: img.f.Machine == pe.IMAGE_FILE_MACHINE_AMD64 || img.f.Machine == pe.IMAGE_FILE_MACHINE_ARM64}
		images = append(images, image{defined, cc, "exports", img.execRanges()})
	default:
		for _, sl := range machoSlices(data, s.wanted) {
			images = append(images, image{sl.defined, sl.cc, "defines", sl.exec})
		}
	}
	for _, im := range images {
		s.probes(im.defined, im.cc, im.verb, im.exec, h, ix, location)
	}
}

// probes applies the probe and symbol rules to one image (an ELF or PE file, or one
// architecture of a Mach-O universal binary).
func (s *Scanner) probes(defined map[string]uint64, cc codeCtx, verb string, exec [][2]uint64, h *hits, ix *litIndex, location string) {
	for _, fp := range s.Pack.Components {
		version := ""
		for _, probe := range fp.Probes {
			addr, ok := defined[probe.Symbol]
			if !ok {
				if probe.Decode == "string" && len(probe.Stripped) > 0 && ix.anyOfStrings(h, probe.Stripped) && version == "" {
					if v, at, ok := s.strippedStringProbe(cc, exec); ok {
						version = v
						s.add(fp, fp.Name, v, "binary-analysis", 0.7, location,
							fmt.Sprintf(`a function at 0x%x returns "%s"`, at, v),
							"no symbols: the version function was found by its shape (the only one in the file) next to "+fp.Name+"'s own strings")
					}
				}
				continue
			}
			if probe.Pointer {
				if cc.ptr == nil {
					continue
				}
				target, ok := cc.ptr(addr)
				if !ok || target == 0 {
					continue
				}
				raw := cc.read(target, 65)
				if i := bytes.IndexByte(raw, 0); i >= 0 {
					raw = raw[:i]
				}
				v := versionIn(raw)
				if probe.Decode == "decimal_10000" {
					v = decimal10000(string(raw))
				}
				if versionShape.MatchString(v) {
					version = v
					s.add(fp, fp.Name, v, "binary-analysis", 0.8, location, probe.Symbol+` points to "`+printable(raw)+`"`, "")
					break
				}
				continue
			}
			if probe.Decode == "stores" {
				if cc.arch == "x86" {
					raw := decodeStores(cc.read(addr, 64))
					if v := versionIn(raw); versionShape.MatchString(v) {
						version = v
						s.add(fp, fp.Name, v, "binary-analysis", 0.8, location, probe.Symbol+`() writes "`+v+`"`, "")
						break
					}
				}
				continue
			}
			if probe.Decode == "info_hex" {
				// nghttp2_version(), nghttp3_version(): return &(struct){int age; int
				// version_num; const char *version_str}, version_num being 0xMMmmpp
				target, ok := cc.returnAddress(addr)
				if !ok && cc.arch == "x86" && cc.ptr64 {
					// `xor edx, edx; lea rax, [rip+info]; cmp ecx, NUM; cmovg rax, rdx; ret`:
					// the function checks the caller's least_version first
					target, ok = firstRIPLea(cc.read(addr, 32), addr)
				}
				if !ok {
					continue
				}
				if b := cc.read(target, 8); len(b) == 8 {
					num := cc.order.Uint32(b[4:])
					if v := decodeVersion("webp_hex", num); num != 0 && num < 1<<24 && versionShape.MatchString(v) {
						version = v
						s.add(fp, fp.Name, v, "binary-analysis", 0.8, location,
							fmt.Sprintf("%s() returns an info struct with version_num 0x%06x", probe.Symbol, num), "")
						break
					}
				}
				continue
			}
			if probe.Decode == "string" {
				target, ok := cc.returnAddress(addr)
				if !ok {
					continue
				}
				if v := versionIn(cc.read(target, 65)); versionShape.MatchString(v) {
					version = v
					s.add(fp, fp.Name, v, "binary-analysis", 0.8, location, probe.Symbol+`() returns "`+v+`"`, "")
					break
				}
				continue
			}
			if value, ok := cc.returnValue(addr); ok && value != 0 {
				if v := decodeVersion(probe.Decode, value); versionShape.MatchString(v) {
					version = v
					s.add(fp, fp.Name, v, "binary-analysis", 0.8, location,
						probe.Symbol+"() returns 0x"+strings.ToLower(hex32(value)), "")
					break
				}
			}
		}
		if len(fp.Symbols) > 0 && version == "" {
			all := true
			for _, sym := range fp.Symbols {
				if _, ok := defined[sym]; !ok {
					all = false
					break
				}
			}
			if all {
				s.add(fp, fp.Name, "", "binary-analysis", 0.7, location, verb+" "+strings.Join(fp.Symbols, ", "), "")
			}
		}
	}
}

var versionShape = regexp.MustCompile(`^\d{1,2}\.\d{1,4}(?:\.\d{1,4})?$`)

func hex32(v uint32) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 8)
	for shift := 28; shift >= 0; shift -= 4 {
		d := (v >> uint(shift)) & 0xF
		if len(out) == 0 && d == 0 && shift > 0 {
			continue
		}
		out = append(out, digits[d])
	}
	return string(out)
}

func anyContains(data []byte, needles [][]byte) bool {
	for _, n := range needles {
		if bytes.Contains(data, n) {
			return true
		}
	}
	return false
}

// matchString picks the best match of a string rule. A binary often holds several:
// OpenSSH keeps the bare SSH_VERSION ("OpenSSH_9.2") next to the full release
// ("OpenSSH_9.2p1 Debian-2+deb12u9"), and its compatibility table lists patterns
// ("OpenSSH_7.0*"). Matches followed by '*' are patterns, not versions, and are
// skipped; of the rest the most specific (longest) version wins, then the first.
// The rewritten lookbehind is honoured: a match whose optional "pre" group caught
// a forbidden character is not a match.
func matchString(rule StringRule, data []byte, wins [][2]int) ([]byte, string) {
	names := rule.Regex.SubexpNames()
	pre, v := -1, -1
	for i, n := range names {
		switch n {
		case "pre":
			pre = i
		case "v":
			v = i
		}
	}
	if wins == nil {
		wins = [][2]int{{0, len(data)}}
	}
	var best []byte
	bestV := ""
	seen := 0
	for _, w := range wins {
		win := data[:w[1]]
		start := w[0]
		for start < len(win) && seen < 10000 {
			loc := rule.Regex.FindSubmatchIndex(win[start:])
			if loc == nil {
				break
			}
			seen++
			next := loc[1]
			if next <= 0 {
				next = 1
			}
			ok := v >= 0 && loc[2*v] >= 0 && !(pre >= 0 && loc[2*pre] >= 0)
			if ok && start+loc[1] < len(data) && data[start+loc[1]] == '*' {
				ok = false
			}
			if ok {
				ver := string(data[start+loc[2*v] : start+loc[2*v+1]])
				if len(ver) > len(bestV) {
					from := loc[0]
					if pre >= 0 && loc[2*pre] >= 0 {
						from = loc[2*pre+1]
					}
					best, bestV = data[start+from:start+loc[1]], ver
				}
			}
			start += next
		}
	}
	if best == nil {
		return nil, ""
	}
	return best, bestV
}

func printable(b []byte) string {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c >= 0x20 && c < 0x7f {
			out = append(out, c)
		} else {
			out = append(out, '?')
		}
	}
	if len(out) > 200 {
		out = out[:200]
	}
	return string(out)
}

func (s *Scanner) add(fp *Fingerprint, name, version, technique string, confidence float64, location, evidence, note string) {
	version = strings.TrimSpace(version)
	s.Findings = append(s.Findings, Finding{
		Component: fp.ID, Name: name, Group: fp.Group, Version: version, Technique: technique,
		Confidence: confidence, Location: location, Evidence: evidence, Note: note, PURL: fp.PURLFor(name, version),
		Watchlist: fp.Watchlist,
	})
}

// Group is one line of the summary: a component at a version, with every place it was seen.
type Group struct {
	Component  string   `json:"component"`
	Name       string   `json:"name"`
	Group      string   `json:"group,omitempty"`
	Version    string   `json:"version"`
	PURL       string   `json:"purl,omitempty"`
	Confidence float64  `json:"confidence"`
	Techniques []string `json:"techniques"`
	Locations  []string `json:"locations"`
	Evidence   []string `json:"evidence"`
	Notes      []string `json:"notes,omitempty"`
	Watchlist  bool     `json:"watchlist"`
}

// Summarize merges findings into one entry per (component, name, version). Unversioned
// presence is dropped when the same container already gave a version for the component.
func Summarize(findings []Finding) []Group {
	container := func(loc string) string {
		if i := strings.LastIndex(loc, "!/"); i >= 0 {
			return loc[:i]
		}
		if i := strings.LastIndex(loc, "/"); i >= 0 {
			return loc[:i]
		}
		return ""
	}
	versioned := map[[2]string]bool{}
	for _, f := range findings {
		if f.Version != "" {
			versioned[[2]string{f.Component, container(f.Location)}] = true
		}
	}
	groups := map[[4]string]*Group{}
	var order [][4]string
	for _, f := range findings {
		if f.Version == "" && versioned[[2]string{f.Component, container(f.Location)}] {
			continue
		}
		key := [4]string{f.Component, f.Group, f.Name, f.Version}
		g, ok := groups[key]
		if !ok {
			g = &Group{Component: f.Component, Name: f.Name, Group: f.Group, Version: f.Version, PURL: f.PURL, Watchlist: f.Watchlist}
			groups[key] = g
			order = append(order, key)
		}
		if f.Confidence > g.Confidence {
			g.Confidence = f.Confidence
		}
		g.Techniques = appendUnique(g.Techniques, f.Technique)
		g.Locations = appendUnique(g.Locations, f.Location)
		if f.Evidence != "" {
			g.Evidence = appendUnique(g.Evidence, f.Evidence)
		}
		if f.Note != "" {
			g.Notes = appendUnique(g.Notes, f.Note)
		}
	}
	out := make([]Group, 0, len(order))
	for _, k := range order {
		g := groups[k]
		sort.Strings(g.Techniques)
		sort.Strings(g.Notes)
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Component != out[j].Component {
			return out[i].Component < out[j].Component
		}
		return out[i].Version < out[j].Version
	})
	return out
}

func appendUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

// sbatMarker is the first record every .sbat section starts with.
var sbatMarker = []byte("sbat,1,")

// sbat reads the .sbat section of a UEFI executable: one CSV record per component
// (component_name,generation,vendor_name,vendor_package_name,vendor_version,url).
// Upstream records carry the upstream version; distribution records (grub.debian,
// shim.redhat) carry the package version and are kept as notes.
func (s *Scanner) sbat(data []byte, location string) {
	f, err := pe.NewFile(bytes.NewReader(data))
	if err != nil {
		return
	}
	sec := f.Section(".sbat")
	if sec == nil {
		return
	}
	b, err := sec.Data()
	if err != nil {
		return
	}
	if len(b) > 64<<10 {
		b = b[:64<<10]
	}
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	var distro []string
	distroVersion := map[string]string{} // vendor package name -> distribution's version
	type rec struct{ name, pkg, version, line string }
	var recs []rec
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Split(strings.TrimSpace(line), ",")
		if len(fields) < 5 || fields[0] == "sbat" {
			continue
		}
		if strings.Contains(fields[0], ".") {
			distro = append(distro, fields[0]+" "+fields[4])
			if _, ok := distroVersion[fields[3]]; !ok {
				distroVersion[fields[3]] = fields[4]
			}
			continue
		}
		recs = append(recs, rec{fields[0], fields[3], fields[4], strings.TrimSpace(line)})
	}
	// shim's upstream record carries "1" (its SBAT generation scheme), not a release;
	// the distribution's record for the same package has the version that shipped
	for i, r := range recs {
		if !strings.Contains(r.version, ".") {
			if dv, ok := distroVersion[r.pkg]; ok && strings.Contains(dv, ".") {
				if j := strings.IndexAny(dv, "-~+"); j > 0 {
					dv = dv[:j]
				}
				recs[i].version = dv
			}
		}
	}
	note := ""
	if len(distro) > 0 {
		note = "distribution SBAT records: " + strings.Join(distro, ", ")
	}
	for _, r := range recs {
		for _, fp := range s.Pack.Components {
			for _, n := range fp.SBAT {
				if n == r.name && versionish.MatchString(r.version) {
					s.add(fp, fp.Name, r.version, "binary-analysis", 0.9, location, "SBAT: "+printable([]byte(r.line)), note)
				}
			}
		}
	}
}

var versionish = regexp.MustCompile(`^\d+(?:\.\d+){0,3}[0-9A-Za-z.~+-]*$`)

// decimal10000 turns a LIBXML_VERSION-style number (major*10000 + minor*100 + patch,
// "21108") into its dotted form ("2.11.8").
func decimal10000(v string) string {
	n := 0
	for _, c := range v {
		if c < '0' || c > '9' {
			return v
		}
		n = n*10 + int(c-'0')
	}
	return fmt.Sprintf("%d.%d.%d", n/10000, n/100%100, n%100)
}
