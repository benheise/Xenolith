package main

import (
	"flag"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/benheise/Xenolith/scan/internal/fingerprint"
)

// NegativeFile is catalog/fingerprint_negative.json: the pack run over packages that
// contain none of its components. Every finding at or above the submission line
// (0.7) is a false positive; the file keeps them so a rule change that adds one is
// visible in review.
type NegativeFile struct {
	Generated string          `json:"generated"`
	Pack      int             `json:"pack_version"`
	Packages  int             `json:"packages"`
	Files     int             `json:"files_scanned"`
	Positives []NegativeMatch `json:"false_positives"`
	Leads     int             `json:"below_line"` // findings under 0.7 (markers, file names)
}

type NegativeMatch struct {
	Build
	Component  string  `json:"component"`
	Version    string  `json:"version"`
	Confidence float64 `json:"confidence"`
	Evidence   string  `json:"evidence"`
}

func cmdNegative(args []string) error {
	fs := flag.NewFlagSet("negative", flag.ContinueOnError)
	var c common
	c.register(fs)
	out := fs.String("out", "../catalog/fingerprint_negative.json", "where to write the results")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := loadConfig(c.config)
	if err != nil {
		return err
	}
	pack, err := loadPack(c.pack)
	if err != nil {
		return err
	}
	f := newFetcher(c.cache)
	neg := &Component{Debian: cfg.Negative.Debian, Alpine: cfg.Negative.Alpine, OpenWrt: cfg.Negative.OpenWrt}
	var builds []Build
	// every listed package, once per source: breadth, not depth
	all := f.builds(cfg, "negative", &Component{Debian: neg.Debian, Alpine: neg.Alpine, OpenWrt: neg.OpenWrt, MaxBuilds: 100000})
	seen := map[string]bool{}
	for _, b := range all {
		k := b.Source + "/" + b.Package
		if !seen[k] {
			seen[k] = true
			builds = append(builds, b)
		}
	}
	file := NegativeFile{Generated: time.Now().UTC().Format("2006-01-02"), Pack: pack.Version, Packages: len(builds)}
	runBuilds(f, pack, builds, c.jobs, func(b Build, findings []fingerprint.Finding, err error) Check {
		if err != nil {
			fmt.Printf("error %s %s: %v\n", b.Source, b.Package, err)
			return Check{}
		}
		file.Files++
		for _, fd := range findings {
			if fd.Confidence < 0.7 {
				file.Leads++
				continue
			}
			file.Positives = append(file.Positives, NegativeMatch{Build: b, Component: fd.Component, Version: fd.Version, Confidence: fd.Confidence, Evidence: fd.Evidence})
		}
		return Check{}
	})
	sort.Slice(file.Positives, func(i, j int) bool {
		a, b := file.Positives[i], file.Positives[j]
		if a.Component != b.Component {
			return a.Component < b.Component
		}
		return a.Package < b.Package
	})
	by := map[string]int{}
	for _, p := range file.Positives {
		by[p.Component]++
	}
	fmt.Printf("negative corpus: %d packages, %d findings at or above 0.7, %d leads below\n", file.Packages, len(file.Positives), file.Leads)
	var keys []string
	for k := range by {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		var where []string
		for _, p := range file.Positives {
			if p.Component == k {
				where = append(where, p.Source+"/"+p.Package)
			}
		}
		fmt.Printf("  %-20s %3d  %s\n", k, by[k], strings.Join(where, ", "))
	}
	return writeJSON(*out, file)
}

// cmdFetch downloads one build per component (the first one validate would pick)
// and unpacks it under -dir, for writing rules by hand.
func cmdFetch(args []string) error {
	fs := flag.NewFlagSet("fetch", flag.ContinueOnError)
	var c common
	c.register(fs)
	only := fs.String("only", "", "component ids")
	dir := fs.String("dir", "factory-fetch", "where to unpack")
	all := fs.Bool("all", false, "every build, not only the first")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := loadConfig(c.config)
	if err != nil {
		return err
	}
	f := newFetcher(c.cache)
	for _, id := range selectIDs(cfg, *only) {
		builds := f.builds(cfg, id, cfg.Components[id])
		if !*all && len(builds) > 1 {
			builds = builds[:1]
		}
		for _, b := range builds {
			p, err := f.get(b.URL, 0)
			if err != nil {
				fmt.Printf("%s: %v\n", id, err)
				continue
			}
			dest := fmt.Sprintf("%s/%s/%s-%s-%s-%s", *dir, id, b.Source, b.Dist, b.Arch, strings.ReplaceAll(b.Version, ":", "_"))
			if err := unpackTo(p, dest); err != nil {
				fmt.Printf("%s: %v\n", id, err)
				continue
			}
			fmt.Printf("%s: %s %s %s -> %s\n", id, b.Package, b.Version, b.Arch, dest)
		}
	}
	return nil
}
