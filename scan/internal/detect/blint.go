package detect

// blint deep mode (--blint). blint (OWASP, github.com/owasp-dep-scan/blint) reads
// what binaries carry about their own dependencies: Android apps' per-library
// .version files and dex code, Go build info, Rust audit data, .NET dependency
// manifests. It is optional and opt-in: a Python tool found on PATH, run once over
// the unpacked trees inside the same sandbox as the unpacking helpers (no network,
// read-only host), with no symbol database (blintdb is a downloaded dataset and is
// never used). Its components are merged like any other layer's, at a confidence
// mapped from blint's own: what blint read from build metadata is 0.8, its
// guesses are leads.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/benheise/Xenolith/scan/internal/unpack"
)

const blintTimeout = 30 * time.Minute

type blintBOM struct {
	Metadata struct {
		Tools struct {
			Components []struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"components"`
		} `json:"tools"`
	} `json:"metadata"`
	Components []blintComponent `json:"components"`
}

type blintComponent struct {
	Group      string           `json:"group"`
	Name       string           `json:"name"`
	Version    string           `json:"version"`
	PURL       string           `json:"purl"`
	Components []blintComponent `json:"components"`
	Properties []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"properties"`
	Evidence struct {
		Identity json.RawMessage `json:"identity"`
	} `json:"evidence"`
}

// identityConfidence reads evidence.identity.confidence, which CycloneDX 1.5 writes
// as an object and 1.6 allows as an array of objects.
func (c blintComponent) identityConfidence() float64 {
	var one struct {
		Confidence float64 `json:"confidence"`
	}
	if json.Unmarshal(c.Evidence.Identity, &one) == nil && one.Confidence > 0 {
		return one.Confidence
	}
	var many []struct {
		Confidence float64 `json:"confidence"`
	}
	best := 0.0
	if json.Unmarshal(c.Evidence.Identity, &many) == nil {
		for _, m := range many {
			best = max(best, m.Confidence)
		}
	}
	return best
}

// runBlint runs `blint sbom` over the trees and converts its components.
func runBlint(ctx context.Context, res *unpack.Result, bin string, log func(string)) ([]Component, *Engine, error) {
	work, err := os.MkdirTemp("", "xenolith-blint-")
	if err != nil {
		return nil, nil, err
	}
	defer os.RemoveAll(work)
	out := filepath.Join(work, "blint.cdx.json")
	args := []string{"sbom", "-q", "--no-error", "--sbom-spec-version", "1.6", "-o", out, "-i"}
	args = append(args, res.Trees...)
	ctx, cancel := context.WithTimeout(ctx, blintTimeout)
	defer cancel()
	cmd := res.HelperCommand(ctx, work, res.Trees, bin, args...)
	start := time.Now()
	msg, runErr := cmd.CombinedOutput()
	raw, readErr := os.ReadFile(out)
	if readErr != nil {
		if runErr == nil {
			runErr = readErr
		}
		return nil, nil, fmt.Errorf("blint: %v %s", runErr, firstLine(string(msg)))
	}
	var bom blintBOM
	if err := json.Unmarshal(raw, &bom); err != nil {
		return nil, nil, fmt.Errorf("blint output: %w", err)
	}
	eng := &Engine{Name: "blint", Version: "unknown"}
	for _, t := range bom.Metadata.Tools.Components {
		if t.Name == "blint" && t.Version != "" {
			eng.Version = t.Version
		}
	}
	byBase := map[string][]string{}
	for _, e := range res.Entries {
		b := strings.ToLower(filepath.Base(e.Path))
		byBase[b] = append(byBase[b], e.Location)
	}
	var comps []Component
	var walk func([]blintComponent)
	walk = func(list []blintComponent) {
		for _, c := range list {
			walk(c.Components)
			if comp, ok := fromBlint(c, res, byBase); ok {
				comps = append(comps, comp)
			}
		}
	}
	walk(bom.Components)
	log(fmt.Sprintf("blint %s: %d components with versions in %s", eng.Version, len(comps), time.Since(start).Round(time.Second)))
	return comps, eng, nil
}

func fromBlint(c blintComponent, res *unpack.Result, byBase map[string][]string) (Component, bool) {
	typ := ""
	if strings.HasPrefix(c.PURL, "pkg:") {
		typ = strings.SplitN(strings.TrimPrefix(c.PURL, "pkg:"), "/", 2)[0]
	}
	v := strings.TrimSpace(c.Version)
	// imported library names (pkg:file) and native libraries without a version say
	// what a binary loads, not what ships
	if typ == "file" || typ == "android" || v == "" || v == "dynamic" || strings.EqualFold(v, "unknown") {
		return Component{}, false
	}
	conf := c.identityConfidence()
	switch {
	case conf >= 0.9:
		conf = 0.8
	case conf >= 0.6:
		conf = 0.6
	default:
		return Component{}, false
	}
	loc := artifactLocation(res)
	for _, p := range c.Properties {
		if p.Name == "internal:srcFile" {
			if locs := byBase[strings.ToLower(filepath.Base(p.Value))]; len(locs) == 1 {
				loc = locs[0]
			}
		}
	}
	purl := c.PURL
	if i := strings.IndexByte(purl, '?'); i > 0 {
		purl = purl[:i]
	}
	return Component{Name: c.Name, Group: c.Group, Version: v, Type: "library", PURL: purl,
		Confidence: conf, Techniques: []string{"binary-analysis"}, FoundBy: []string{"blint"},
		Locations: []string{loc}}, true
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i > 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// FindBlint returns blint's path on PATH, or "".
func FindBlint() string {
	p, err := exec.LookPath("blint")
	if err != nil {
		return ""
	}
	return p
}

// artifactLocation names the scanned artifact: the outermost container, or the
// input directory.
func artifactLocation(res *unpack.Result) string {
	for _, c := range res.Containers {
		if c.Depth == 0 {
			return c.Location
		}
	}
	if len(res.Trees) > 0 {
		return filepath.Base(res.Trees[0])
	}
	return ""
}
