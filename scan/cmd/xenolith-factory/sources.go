package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ulikunitz/xz"
	"gopkg.in/yaml.v3"
)

// Config is catalog/factory.yaml.
type Config struct {
	Sources struct {
		Debian struct {
			Mirror string   `yaml:"mirror"`
			Suites []string `yaml:"suites"`
			Arches []string `yaml:"arches"`
		} `yaml:"debian"`
		Alpine struct {
			Mirror   string   `yaml:"mirror"`
			Branches []string `yaml:"branches"`
			Repos    []string `yaml:"repos"`
			Arches   []string `yaml:"arches"`
		} `yaml:"alpine"`
		OpenWrt struct {
			Mirror   string   `yaml:"mirror"`
			Releases []string `yaml:"releases"`
			Feeds    []string `yaml:"feeds"`
			Arches   []string `yaml:"arches"`
		} `yaml:"openwrt"`
		Npm struct {
			Registry string `yaml:"registry"`
		} `yaml:"npm"`
	} `yaml:"sources"`
	MaxBuilds  int                   `yaml:"max_builds"`
	Components map[string]*Component `yaml:"components"`
	Negative   struct {
		Debian  []string `yaml:"debian"`
		Alpine  []string `yaml:"alpine"`
		OpenWrt []string `yaml:"openwrt"`
	} `yaml:"negative"`
}

// Component lists where real builds of one pack component come from.
type Component struct {
	Debian  []string `yaml:"debian"`
	Alpine  []string `yaml:"alpine"`
	OpenWrt []string `yaml:"openwrt"`
	Npm     []struct {
		Package  string   `yaml:"package"`
		Versions []string `yaml:"versions"`
		Files    string   `yaml:"files"`
	} `yaml:"npm"`
	// Version rewrites the package's upstream version into the form the component
	// reports (Debian's ntp 4.2.8p15 stays, Alpine's 9.6_p1 becomes 9.6p1, ...).
	Version []struct {
		Regex string `yaml:"regex"`
		To    string `yaml:"to"`
	} `yaml:"version"`
	// Also: other pack components a package legitimately contains (a statically
	// linked library), so the negative check does not count them.
	Also      []string `yaml:"also"`
	MaxBuilds int      `yaml:"max_builds"`
	// Unversioned: the component's rules report presence only, so a finding
	// without a version is a pass.
	Unversioned bool `yaml:"unversioned"`
	// Prefix: the package version omits a part the binary carries (Debian's bash
	// 5.1 is upstream 5.1 patch level 4, "5.1.4"), so a finding that extends the
	// expected version at a dot passes.
	Prefix bool `yaml:"prefix"`
	// PackageVersion rewrites the raw package version before it is read as an
	// upstream version (Debian's signed GRUB packages are "1+2.06+13").
	PackageVersion []struct {
		Regex string `yaml:"regex"`
		To    string `yaml:"to"`
	} `yaml:"package_version"`
	// Accept: package versions whose binaries state another version, checked by
	// hand (a distribution patch that bumps the version text).
	Accept map[string]string `yaml:"accept"`
}

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := yaml.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if c.MaxBuilds == 0 {
		c.MaxBuilds = 8
	}
	return &c, nil
}

// Build is one downloadable package of a component.
type Build struct {
	Source  string `json:"source"` // debian, alpine, openwrt, npm
	Dist    string `json:"dist"`   // suite, branch or release
	Arch    string `json:"arch"`
	Package string `json:"package"`
	Version string `json:"package_version"`
	URL     string `json:"-"`
	Files   string `json:"-"` // npm: which files of the tarball to keep
}

// ---------------------------------------------------------------- download cache

type fetcher struct {
	cache  string
	client *http.Client
	mu     sync.Mutex
	locks  map[string]*sync.Mutex
}

func newFetcher(cache string) *fetcher {
	_ = os.MkdirAll(cache, 0o755)
	return &fetcher{cache: cache, client: &http.Client{Timeout: 10 * time.Minute}, locks: map[string]*sync.Mutex{}}
}

func (f *fetcher) lock(key string) *sync.Mutex {
	f.mu.Lock()
	defer f.mu.Unlock()
	l, ok := f.locks[key]
	if !ok {
		l = &sync.Mutex{}
		f.locks[key] = l
	}
	return l
}

// get returns the path of a cached copy of url, downloading it once. Indexes are
// refreshed after maxAge; packages never change once published.
func (f *fetcher) get(url string, maxAge time.Duration) (string, error) {
	sum := sha256.Sum256([]byte(url))
	name := hex.EncodeToString(sum[:8]) + "-" + filepath.Base(strings.SplitN(url, "?", 2)[0])
	path := filepath.Join(f.cache, name)
	l := f.lock(path)
	l.Lock()
	defer l.Unlock()
	if st, err := os.Stat(path); err == nil && (maxAge == 0 || time.Since(st.ModTime()) < maxAge) {
		return path, nil
	}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt*3) * time.Second)
		}
		resp, err := f.client.Get(url)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode != 200 {
			resp.Body.Close()
			lastErr = fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
			if resp.StatusCode == 404 {
				return "", lastErr
			}
			continue
		}
		tmp := path + ".part"
		out, err := os.Create(tmp)
		if err != nil {
			resp.Body.Close()
			return "", err
		}
		_, err = io.Copy(out, resp.Body)
		resp.Body.Close()
		out.Close()
		if err != nil {
			lastErr = err
			continue
		}
		return path, os.Rename(tmp, path)
	}
	return "", lastErr
}

const indexAge = 7 * 24 * time.Hour

// ---------------------------------------------------------------- indexes

// pkgIndex maps a package name to its newest (version, url) in one dist/arch.
type pkgIndex map[string][2]string

var (
	indexMu    sync.Mutex
	indexCache = map[string]pkgIndex{}
)

func cachedIndex(key string, load func() (pkgIndex, error)) (pkgIndex, error) {
	indexMu.Lock()
	if ix, ok := indexCache[key]; ok {
		indexMu.Unlock()
		return ix, nil
	}
	indexMu.Unlock()
	ix, err := load()
	if err != nil {
		return nil, err
	}
	indexMu.Lock()
	indexCache[key] = ix
	indexMu.Unlock()
	return ix, nil
}

// parseStanzas reads Debian-style "Field: value" stanzas (Debian and OpenWrt indexes).
func parseStanzas(r io.Reader, each func(map[string]string)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	cur := map[string]string{}
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			if len(cur) > 0 {
				each(cur)
			}
			cur = map[string]string{}
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue
		}
		if i := strings.IndexByte(line, ':'); i > 0 {
			cur[line[:i]] = strings.TrimSpace(line[i+1:])
		}
	}
	if len(cur) > 0 {
		each(cur)
	}
	return sc.Err()
}

func (f *fetcher) debianIndex(mirror, suite, arch string) (pkgIndex, error) {
	return cachedIndex("debian/"+suite+"/"+arch, func() (pkgIndex, error) {
		p, err := f.get(fmt.Sprintf("%s/dists/%s/main/binary-%s/Packages.xz", mirror, suite, arch), indexAge)
		if err != nil {
			return nil, err
		}
		fh, err := os.Open(p)
		if err != nil {
			return nil, err
		}
		defer fh.Close()
		zr, err := xz.NewReader(bufio.NewReader(fh))
		if err != nil {
			return nil, err
		}
		ix := pkgIndex{}
		err = parseStanzas(zr, func(st map[string]string) {
			if st["Package"] != "" && st["Filename"] != "" {
				ix[st["Package"]] = [2]string{st["Version"], mirror + "/" + st["Filename"]}
			}
		})
		return ix, err
	})
}

func (f *fetcher) openwrtIndex(mirror, release, arch, feed string) (pkgIndex, error) {
	return cachedIndex("openwrt/"+release+"/"+arch+"/"+feed, func() (pkgIndex, error) {
		base := fmt.Sprintf("%s/%s/packages/%s/%s", mirror, release, arch, feed)
		p, err := f.get(base+"/Packages.gz", indexAge)
		if err != nil {
			return nil, err
		}
		fh, err := os.Open(p)
		if err != nil {
			return nil, err
		}
		defer fh.Close()
		zr, err := gzip.NewReader(fh)
		if err != nil {
			return nil, err
		}
		ix := pkgIndex{}
		err = parseStanzas(zr, func(st map[string]string) {
			if st["Package"] != "" && st["Filename"] != "" {
				ix[st["Package"]] = [2]string{st["Version"], base + "/" + st["Filename"]}
			}
		})
		return ix, err
	})
}

func (f *fetcher) alpineIndex(mirror, branch, repo, arch string) (pkgIndex, error) {
	return cachedIndex("alpine/"+branch+"/"+repo+"/"+arch, func() (pkgIndex, error) {
		base := fmt.Sprintf("%s/%s/%s/%s", mirror, branch, repo, arch)
		p, err := f.get(base+"/APKINDEX.tar.gz", indexAge)
		if err != nil {
			return nil, err
		}
		fh, err := os.Open(p)
		if err != nil {
			return nil, err
		}
		defer fh.Close()
		zr, err := gzip.NewReader(fh)
		if err != nil {
			return nil, err
		}
		tr := tar.NewReader(zr)
		ix := pkgIndex{}
		for {
			h, err := tr.Next()
			if err != nil {
				break
			}
			if h.Name != "APKINDEX" {
				continue
			}
			sc := bufio.NewScanner(tr)
			sc.Buffer(make([]byte, 1<<20), 16<<20)
			name, ver := "", ""
			flush := func() {
				if name != "" && ver != "" {
					ix[name] = [2]string{ver, fmt.Sprintf("%s/%s-%s.apk", base, name, ver)}
				}
				name, ver = "", ""
			}
			for sc.Scan() {
				line := sc.Text()
				switch {
				case line == "":
					flush()
				case strings.HasPrefix(line, "P:"):
					name = line[2:]
				case strings.HasPrefix(line, "V:"):
					ver = line[2:]
				}
			}
			flush()
		}
		return ix, nil
	})
}

// lookup finds a package by name; a trailing * matches by prefix (ABI-versioned
// names such as OpenWrt's libwolfssl5.6.6.e624513f), keeping the longest-named match.
func (ix pkgIndex) lookup(name string) (string, [2]string, bool) {
	if !strings.HasSuffix(name, "*") {
		e, ok := ix[name]
		return name, e, ok
	}
	prefix, best := strings.TrimSuffix(name, "*"), ""
	for k := range ix {
		if strings.HasPrefix(k, prefix) && (best == "" || k > best) {
			best = k
		}
	}
	if best == "" {
		return "", [2]string{}, false
	}
	return best, ix[best], true
}

// builds lists the packages of one component across every configured dist and arch,
// then keeps at most max of them, covering distinct versions first, then arches.
func (f *fetcher) builds(cfg *Config, id string, c *Component) []Build {
	var all []Build
	src := cfg.Sources
	for _, suite := range src.Debian.Suites {
		for _, arch := range src.Debian.Arches {
			if len(c.Debian) == 0 {
				break
			}
			ix, err := f.debianIndex(src.Debian.Mirror, suite, arch)
			if err != nil {
				fmt.Fprintf(os.Stderr, "debian %s/%s: %v\n", suite, arch, err)
				continue
			}
			for _, name := range c.Debian {
				if pn, e, ok := ix.lookup(name); ok {
					all = append(all, Build{Source: "debian", Dist: suite, Arch: arch, Package: pn, Version: e[0], URL: e[1]})
				}
			}
		}
	}
	for _, branch := range src.Alpine.Branches {
		for _, arch := range src.Alpine.Arches {
			if len(c.Alpine) == 0 {
				break
			}
			for _, repo := range src.Alpine.Repos {
				ix, err := f.alpineIndex(src.Alpine.Mirror, branch, repo, arch)
				if err != nil {
					continue
				}
				for _, name := range c.Alpine {
					if pn, e, ok := ix.lookup(name); ok {
						all = append(all, Build{Source: "alpine", Dist: branch, Arch: arch, Package: pn, Version: e[0], URL: e[1]})
					}
				}
			}
		}
	}
	for _, rel := range src.OpenWrt.Releases {
		for _, arch := range src.OpenWrt.Arches {
			if len(c.OpenWrt) == 0 {
				break
			}
			for _, feed := range src.OpenWrt.Feeds {
				ix, err := f.openwrtIndex(src.OpenWrt.Mirror, rel, arch, feed)
				if err != nil {
					continue
				}
				for _, name := range c.OpenWrt {
					if pn, e, ok := ix.lookup(name); ok {
						all = append(all, Build{Source: "openwrt", Dist: rel, Arch: arch, Package: pn, Version: e[0], URL: e[1]})
					}
				}
			}
		}
	}
	for _, n := range c.Npm {
		for _, v := range n.Versions {
			short := n.Package
			if i := strings.LastIndex(short, "/"); i >= 0 {
				short = short[i+1:]
			}
			all = append(all, Build{Source: "npm", Dist: "npm", Arch: "js", Package: n.Package, Version: v,
				URL: fmt.Sprintf("%s/%s/-/%s-%s.tgz", src.Npm.Registry, n.Package, short, v), Files: n.Files})
		}
	}
	max := c.MaxBuilds
	if max == 0 {
		max = cfg.MaxBuilds
	}
	return pick(all, max)
}

// pick keeps up to max builds: one per distinct upstream version first (newest dist
// order as configured), then further arches of those versions.
func pick(all []Build, max int) []Build {
	seen := map[string]bool{}
	var uniq []Build
	for _, b := range all {
		k := b.Source + "|" + b.Version + "|" + b.Arch
		if !seen[k] {
			seen[k] = true
			uniq = append(uniq, b)
		}
	}
	var out []Build
	used := map[int]bool{}
	pass := func(key func(Build) string) {
		have := map[string]bool{}
		for _, b := range out {
			have[key(b)] = true
		}
		for i, b := range uniq {
			if len(out) >= max {
				return
			}
			if used[i] || have[key(b)] {
				continue
			}
			used[i] = true
			have[key(b)] = true
			out = append(out, b)
		}
	}
	pass(func(b Build) string { return upstream(b.Source, b.Version) })
	pass(func(b Build) string { return b.Arch })
	pass(func(b Build) string { return b.Source + b.Dist + b.Arch })
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Source != out[j].Source {
			return out[i].Source < out[j].Source
		}
		return out[i].Dist < out[j].Dist
	})
	return out
}

var (
	debEpoch    = regexp.MustCompile(`^\d+:`)
	debReally   = regexp.MustCompile(`^.*[+~.]really`)
	debRepack   = regexp.MustCompile(`[.+~](?:dfsg|ds|repack|debian|nmu|is)\b.*$`)
	alpineRel   = regexp.MustCompile(`-r\d+$`)
	openwrtRel  = regexp.MustCompile(`-r?\d+(?:\.\d+)?$`) // 1.0.2-2.1, 5.9.5-13.2
	gitSnapshot = regexp.MustCompile(`\.git-.*$`)         // 2.4.9.git-2021-01-04: a snapshot of 2.4.9
	tildeSuffix = regexp.MustCompile(`[~+].*$`)
	// pre-releases: Alpine and OpenWrt write 0.9_rc5 for upstream's 0.9-rc5
	preRelease = regexp.MustCompile(`_((?:rc|alpha|beta|pre)\d*)`)
)

// upstream turns a package version into the upstream version it packages.
func upstream(source, v string) string {
	switch source {
	case "debian":
		v = debEpoch.ReplaceAllString(v, "")
		if i := strings.LastIndex(v, "-"); i > 0 {
			v = v[:i]
		}
		v = debReally.ReplaceAllString(v, "") // 1.3.dfsg+really1.3.1 packages 1.3.1
		v = debRepack.ReplaceAllString(v, "")
		v = tildeSuffix.ReplaceAllString(v, "")
	case "alpine":
		v = alpineRel.ReplaceAllString(v, "")
		v = preRelease.ReplaceAllString(v, "-$1")
		v = strings.Replace(v, "_p", "p", 1)
		if i := strings.Index(v, "_"); i > 0 {
			v = v[:i]
		}
	case "openwrt":
		v = openwrtRel.ReplaceAllString(v, "")
		v = preRelease.ReplaceAllString(v, "-$1")
		v = gitSnapshot.ReplaceAllString(v, "")
		v = tildeSuffix.ReplaceAllString(v, "")
		v = strings.Replace(v, "_p", "p", 1) // 9.9_p2, 4.2.8_p18
	}
	return v
}

func (c *Component) expected(source, pkgVersion string) string {
	if a, ok := c.Accept[pkgVersion]; ok {
		return a
	}
	for _, rw := range c.PackageVersion {
		if re, err := regexp.Compile(rw.Regex); err == nil {
			pkgVersion = re.ReplaceAllString(pkgVersion, rw.To)
		}
	}
	v := upstream(source, pkgVersion)
	for _, rw := range c.Version {
		if re, err := regexp.Compile(rw.Regex); err == nil {
			v = re.ReplaceAllString(v, rw.To)
		}
	}
	return v
}

func writeJSON(path string, v any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", " ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}
