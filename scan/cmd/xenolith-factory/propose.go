package main

import (
	"bytes"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/benheise/Xenolith/scan/internal/fingerprint"
	"github.com/benheise/Xenolith/scan/internal/unpack"
)

// propose looks at every build of one component and prints candidates for rules:
//
//   - version templates: text around the build's own version that is the same in
//     every build ("BusyBox v{V} (", "SSH-2.0-dropbear_{V}"), each with the regex
//     it would become;
//   - identifying strings: text present in every build and in none of the sampled
//     negative packages, for requires_any and markers.
//
// Nothing is written to the pack: a person reads the candidates against the
// component's own source and writes the rule, then validate checks it.
func cmdPropose(args []string) error {
	fs := flag.NewFlagSet("propose", flag.ContinueOnError)
	var c common
	c.register(fs)
	id := fs.String("component", "", "component id in the factory config")
	negN := fs.Int("negatives", 25, "negative packages to sample for the uniqueness check")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := loadConfig(c.config)
	if err != nil {
		return err
	}
	comp, ok := cfg.Components[*id]
	if !ok {
		return fmt.Errorf("no factory entry for %q", *id)
	}
	f := newFetcher(c.cache)
	builds := f.builds(cfg, *id, comp)
	if len(builds) == 0 {
		return fmt.Errorf("%s: no builds found", *id)
	}
	templates := map[string]int{}
	common := map[string]int{}
	used := 0
	for _, b := range builds {
		p, err := f.get(b.URL, 0)
		if err != nil {
			continue
		}
		strs, err := packageStrings(p)
		if err != nil || len(strs) == 0 {
			continue
		}
		used++
		want := comp.expected(b.Source, b.Version)
		seenT := map[string]bool{}
		for s := range strs {
			common[s]++
			if want != "" && strings.Contains(s, want) {
				t := strings.ReplaceAll(s, want, "{V}")
				if len(t) <= 120 && !seenT[t] {
					seenT[t] = true
					templates[t]++
				}
			}
		}
		fmt.Printf("build %s %s/%s %s %s: %d strings\n", b.Source, b.Dist, b.Arch, b.Package, b.Version, len(strs))
	}
	if used == 0 {
		return fmt.Errorf("%s: no build could be read", *id)
	}
	// strings of unrelated packages, for uniqueness
	neg := map[string]bool{}
	negs := f.builds(cfg, "negative", &Component{Debian: cfg.Negative.Debian, MaxBuilds: *negN})
	for _, b := range negs {
		if p, err := f.get(b.URL, 0); err == nil {
			if strs, err := packageStrings(p); err == nil {
				for s := range strs {
					neg[s] = true
				}
			}
		}
	}
	fmt.Printf("\nversion templates present in every build (%d):\n", used)
	var ts []string
	for t, n := range templates {
		if n == used {
			ts = append(ts, t)
		}
	}
	sort.Slice(ts, func(i, j int) bool { return len(ts[i]) > len(ts[j]) })
	for i, t := range ts {
		if i == 15 {
			break
		}
		fmt.Printf("  %-60q  regex: '%s'\n", t, templateRegex(t))
	}
	fmt.Printf("\nidentifying strings in every build and in none of %d negative packages:\n", len(negs))
	var ids []string
	for s, n := range common {
		if n == used && !neg[s] && len(s) >= 10 && len(s) <= 80 && !versionish.MatchString(s) {
			ids = append(ids, s)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return len(ids[i]) > len(ids[j]) })
	for i, s := range ids {
		if i == 20 {
			break
		}
		fmt.Printf("  %q\n", s)
	}
	return nil
}

var versionish = regexp.MustCompile(`^\d+(?:\.\d+)+`)

func templateRegex(t string) string {
	parts := strings.Split(t, "{V}")
	for i := range parts {
		parts[i] = regexp.QuoteMeta(parts[i])
	}
	return strings.Join(parts, `(?P<v>\d+\.\d+(?:\.\d+)?)`)
}

// packageStrings unpacks a package and returns the printable strings (6+ bytes) of
// its executables.
func packageStrings(path string) (map[string]bool, error) {
	root, err := os.MkdirTemp("", "xenolith-propose-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(root)
	res, err := unpack.Run(path, unpack.Options{Helpers: "none", Root: root, MaxDepth: 6})
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, tree := range res.Trees {
		_ = filepath.WalkDir(tree, func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return nil
			}
			data, err := os.ReadFile(p)
			if err != nil || len(data) < 4 || !fingerprint.IsExecutable(data[:4]) {
				return nil
			}
			for _, s := range printableRuns(data, 6) {
				if len(out) > 400000 {
					break
				}
				out[s] = true
			}
			return nil
		})
	}
	return out, nil
}

func printableRuns(data []byte, min int) []string {
	var out []string
	start := -1
	for i, c := range data {
		if c >= 0x20 && c < 0x7f || c == '\t' {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && i-start >= min {
			out = append(out, string(bytes.TrimSpace(data[start:i])))
		}
		start = -1
	}
	return out
}
