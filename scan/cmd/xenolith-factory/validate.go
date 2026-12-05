package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/benheise/Xenolith/scan/internal/fingerprint"
	"github.com/benheise/Xenolith/scan/internal/unpack"
)

// Check is the result of one component's rules on one real build.
type Check struct {
	Build
	Expected  string   `json:"expected"`
	Found     []string `json:"found,omitempty"` // versions reported for the component ("" = presence)
	Result    string   `json:"result"`          // found, presence, wrong, missed, error
	AlsoFound []string `json:"also_found,omitempty"`
	Error     string   `json:"error,omitempty"`
}

// ChecksFile is catalog/fingerprint_checks.json.
type ChecksFile struct {
	Generated string             `json:"generated"`
	Pack      int                `json:"pack_version"`
	Checks    map[string][]Check `json:"checks"`
}

func loadPack(path string) (*fingerprint.Pack, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return fingerprint.Load(b)
}

func cmdValidate(args []string) error {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	var c common
	c.register(fs)
	only := fs.String("only", "", "comma-separated component ids (default: every component in the config)")
	out := fs.String("out", "../catalog/fingerprint_checks.json", "where to write the results")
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
	ids := selectIDs(cfg, *only)
	f := newFetcher(c.cache)
	file := ChecksFile{Checks: map[string][]Check{}}
	if b, err := os.ReadFile(*out); err == nil {
		_ = json.Unmarshal(b, &file)
		if file.Checks == nil {
			file.Checks = map[string][]Check{}
		}
	}
	// results for components no longer in the configuration are dropped, so the
	// file only ever describes rules that exist
	for id := range file.Checks {
		if cfg.Components[id] == nil {
			delete(file.Checks, id)
		}
	}
	file.Generated = time.Now().UTC().Format("2006-01-02")
	file.Pack = pack.Version
	total := map[string]int{}
	for _, id := range ids {
		comp := cfg.Components[id]
		builds := f.builds(cfg, id, comp)
		checks := runBuilds(f, pack, builds, c.jobs, func(b Build, findings []fingerprint.Finding, err error) Check {
			ch := Check{Build: b, Expected: comp.expected(b.Source, b.Version)}
			if err == errEmpty {
				ch.Result = "empty" // a transitional or data-only package: nothing to identify
				return ch
			}
			if err != nil {
				ch.Result, ch.Error = "error", err.Error()
				return ch
			}
			others := map[string]bool{}
			for _, fd := range findings {
				if fd.Component == id {
					ch.Found = appendUnique(ch.Found, fd.Version)
				} else if fd.Confidence >= 0.7 {
					others[fd.Component+"@"+fd.Version] = true
				}
			}
			for k := range others {
				ch.AlsoFound = append(ch.AlsoFound, k)
			}
			sort.Strings(ch.AlsoFound)
			sort.Strings(ch.Found)
			switch {
			case contains(ch.Found, ch.Expected), comp.Prefix && hasPrefixVersion(ch.Found, ch.Expected):
				ch.Result = "found"
			case comp.Unversioned && len(ch.Found) > 0:
				ch.Result = "presence"
			case len(ch.Found) > 0:
				ch.Result = "wrong"
			default:
				ch.Result = "missed"
			}
			return ch
		})
		file.Checks[id] = checks
		line := map[string]int{}
		for _, ch := range checks {
			line[ch.Result]++
			total[ch.Result]++
		}
		fmt.Printf("%-24s %2d builds  found %2d  presence %2d  wrong %2d  missed %2d  error %2d\n", id, len(checks),
			line["found"], line["presence"], line["wrong"], line["missed"], line["error"])
		for _, ch := range checks {
			if ch.Result == "wrong" || ch.Result == "missed" || ch.Result == "error" {
				fmt.Printf("    %-7s %s %s/%s %s %s: want %q, got %v %s\n", ch.Result, ch.Source, ch.Dist, ch.Arch, ch.Package, ch.Version, ch.Expected, ch.Found, ch.Error)
			}
		}
	}
	fmt.Printf("\ntotal: found %d, presence %d, wrong %d, missed %d, error %d\n", total["found"], total["presence"], total["wrong"], total["missed"], total["error"])
	// per architecture, over every component in the file (the probe decoders differ by architecture)
	type tally struct{ ok, wrong, missed int }
	byArch := map[string]*tally{}
	for _, checks := range file.Checks {
		for _, ch := range checks {
			t := byArch[ch.Arch]
			if t == nil {
				t = &tally{}
				byArch[ch.Arch] = t
			}
			switch ch.Result {
			case "found", "presence":
				t.ok++
			case "wrong":
				t.wrong++
			case "missed":
				t.missed++
			}
		}
	}
	var arches []string
	for a := range byArch {
		arches = append(arches, a)
	}
	sort.Strings(arches)
	fmt.Println("\nby architecture (all components in the file):")
	for _, a := range arches {
		t := byArch[a]
		fmt.Printf("  %-26s found %3d  wrong %2d  missed %2d\n", a, t.ok, t.wrong, t.missed)
	}
	return writeJSON(*out, file)
}

func selectIDs(cfg *Config, only string) []string {
	var ids []string
	if only != "" {
		for _, id := range strings.Split(only, ",") {
			if _, ok := cfg.Components[strings.TrimSpace(id)]; ok {
				ids = append(ids, strings.TrimSpace(id))
			} else {
				fmt.Fprintf(os.Stderr, "no factory entry for %q\n", id)
			}
		}
	} else {
		for id := range cfg.Components {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

// runBuilds downloads builds in parallel, then unpacks and scans each one.
func runBuilds(f *fetcher, pack *fingerprint.Pack, builds []Build, jobs int, judge func(Build, []fingerprint.Finding, error) Check) []Check {
	paths := make([]string, len(builds))
	errs := make([]error, len(builds))
	var wg sync.WaitGroup
	sem := make(chan struct{}, jobs)
	for i, b := range builds {
		wg.Add(1)
		go func(i int, b Build) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			paths[i], errs[i] = f.get(b.URL, 0)
		}(i, b)
	}
	wg.Wait()
	out := make([]Check, len(builds))
	for i, b := range builds {
		if errs[i] != nil {
			out[i] = judge(b, nil, errs[i])
			continue
		}
		findings, err := scanPackage(pack, paths[i], b.Files)
		out[i] = judge(b, findings, err)
	}
	return out
}

// scanPackage unpacks a package with the scanner's unpacker and runs the pack over
// it (the fingerprint layer only: no Syft, no notices files). files, when set, keeps
// only matching paths (npm tarballs ship sources and tests next to the dist files).
func scanPackage(pack *fingerprint.Pack, path, files string) ([]fingerprint.Finding, error) {
	root, err := os.MkdirTemp("", "xenolith-factory-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(root)
	res, err := unpack.Run(path, unpack.Options{Helpers: "none", Root: root, MaxDepth: 6})
	if err != nil {
		return nil, err
	}
	var keep *regexp.Regexp
	if files != "" {
		if keep, err = regexp.Compile(files); err != nil {
			return nil, err
		}
	}
	s := fingerprint.New(pack)
	scanned := 0
	for _, tree := range res.Trees {
		_ = filepath.WalkDir(tree, func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return nil
			}
			loc := res.Locate(p)
			if keep != nil && !keep.MatchString(loc) {
				return nil
			}
			if isCode(p, loc) {
				scanned++
			}
			s.ScanFile(p, loc)
			return nil
		})
	}
	if scanned == 0 {
		return nil, errEmpty
	}
	return s.Findings, nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func appendUnique(list []string, v string) []string {
	if contains(list, v) {
		return list
	}
	return append(list, v)
}

func hasPrefixVersion(found []string, want string) bool {
	for _, f := range found {
		if strings.HasPrefix(f, want+".") {
			return true
		}
	}
	return false
}

var errEmpty = errors.New("no executables or scripts in the package")

// isCode: an executable (ELF, PE, Mach-O), a script or a file the pack reads by path.
func isCode(p, loc string) bool {
	l := strings.ToLower(loc)
	if strings.HasSuffix(l, ".js") || strings.HasSuffix(l, ".mjs") || strings.HasSuffix(l, ".efi") || strings.HasSuffix(l, ".signed") ||
		strings.Contains(l, "/releases/") || strings.Contains(l, "u-boot") {
		return true
	}
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	head := make([]byte, 4)
	n, _ := f.Read(head)
	return fingerprint.IsExecutable(head[:n])
}
