package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/benheise/Xenolith/scan/internal/detect"
	"github.com/benheise/Xenolith/scan/internal/fingerprint"
)

func TestSubmissionShape(t *testing.T) {
	f := false
	s := &Scan{Tool: "xenolith-scan", ToolVersion: "test", Artifact: "acme.bin", ArtifactSHA256: "AB" + strings.Repeat("0", 62),
		ArtifactKind: "file", Supplier: "Acme", Product: "Firewall", Version: "7.2.9", ProductType: "firmware", Attest: true,
		Engines: []detect.Engine{{Name: "syft", Version: "v1"}},
		Components: []detect.Component{
			{Name: "openssl", Version: "3.0.13", Type: "library", PURL: "pkg:generic/openssl@3.0.13", Watchlist: "openssl", Confidence: 0.9,
				Techniques: []string{"binary-analysis"}, FoundBy: []string{"xenolith-fingerprint"}, Locations: []string{"a!/b/libcrypto.so"}, Evidence: []string{"OpenSSL 3.0.13 30 Jan 2024"}},
			{Name: "log4j-core", Group: "org.apache.logging.log4j", Type: "library", Confidence: 0.5, Techniques: []string{"filename"}, FoundBy: []string{"xenolith-fingerprint"}},
			{Name: "dropped", Version: "1", Type: "library", Confidence: 0.95, Keep: &f},
		}}
	dir := t.TempDir()
	if err := Write(dir, s); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "submission.cdx.json"))
	text := string(b)
	if strings.Contains(text, "libcrypto.so") || strings.Contains(text, "30 Jan 2024") {
		t.Fatal("submission must not carry locations or evidence strings")
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	comps := doc["components"].([]any)
	if len(comps) != 1 {
		t.Fatalf("only the high-confidence, not-dropped component belongs in the submission: %d", len(comps))
	}
	c := comps[0].(map[string]any)
	if c["name"] != "openssl" || c["purl"] != "pkg:generic/openssl@3.0.13" {
		t.Fatalf("component: %v", c)
	}
	meta := doc["metadata"].(map[string]any)
	props := map[string]string{}
	for _, p := range meta["properties"].([]any) {
		m := p.(map[string]any)
		props[m["name"].(string)] = m["value"].(string)
	}
	if props["xenolith:artifact_sha256"] != "ab"+strings.Repeat("0", 62) || props["xenolith:attestation"] != "yes" || props["xenolith:evidence"] != "binary-scan" {
		t.Fatalf("properties: %v", props)
	}
	if strings.Index(text, `"bomFormat"`) > strings.Index(text, `"metadata"`) {
		t.Fatal("document should start with bomFormat")
	}
	// the local report keeps everything
	html, _ := os.ReadFile(filepath.Join(dir, "report.html"))
	if !strings.Contains(string(html), "libcrypto.so") || !strings.Contains(string(html), "log4j-core") {
		t.Fatal("report.html should show locations and low-confidence findings")
	}
	loaded, err := Load(dir)
	if err != nil || len(loaded.Components) != 3 {
		t.Fatalf("Load: %v %d", err, len(loaded.Components))
	}
}

func TestStandardsOutputs(t *testing.T) {
	s := &Scan{Tool: "xenolith-scan", ToolVersion: "0.2.0", Artifact: "fw.bin", ArtifactSHA256: "ABCD", Supplier: "Acme",
		Product: "Router", Version: "1.0", ProductType: "firmware",
		Components: []detect.Component{
			{Name: "busybox", Version: "1.36.1", PURL: "pkg:generic/busybox@1.36.1", Type: "library", Confidence: 0.9, Techniques: []string{"binary-analysis"}, Locations: []string{"/secret/path"}},
			{Name: "Zlib", Version: "1.3", Type: "library", Confidence: 0.75, Techniques: []string{"manifest-analysis"}},
		}}
	sub := Submission(s)
	if sub.SpecVersion != "1.6" || len(sub.Metadata.Lifecycles) != 1 || sub.Metadata.Lifecycles[0].Phase != "post-build" {
		t.Fatalf("spec/lifecycle: %+v", sub.Metadata)
	}
	if len(sub.Metadata.Component.Hashes) != 1 || sub.Metadata.Component.Hashes[0].Content != "abcd" {
		t.Fatalf("product hash: %+v", sub.Metadata.Component)
	}
	if len(sub.Dependencies) != 1 || len(sub.Dependencies[0].DependsOn) != 2 {
		t.Fatalf("dependencies: %+v", sub.Dependencies)
	}
	if sub.Components[1].PURL != "pkg:generic/zlib@1.3" {
		t.Fatalf("generic purl: %q", sub.Components[1].PURL)
	}
	s.Spec = "1.7"
	if Submission(s).SpecVersion != "1.7" {
		t.Fatal("1.7 not honoured")
	}
	b, _ := json.Marshal(SPDX(s))
	doc := string(b)
	for _, want := range []string{`"specVersion":"3.0.1"`, `"relationshipType":"contains"`, `"completeness":"incomplete"`, `"hashValue":"abcd"`, `"software_packageUrl":"pkg:generic/busybox@1.36.1"`} {
		if !strings.Contains(doc, want) {
			t.Errorf("SPDX lacks %s", want)
		}
	}
	if strings.Contains(doc, "/secret/path") {
		t.Error("SPDX output carries a file path")
	}
}

func TestHintSections(t *testing.T) {
	s := &Scan{
		Components: []detect.Component{
			{Name: "openssl", Version: "3.0.13", Locations: []string{"fw!/usr/lib/libcrypto.so.3"}},
			{Name: "dropbear", Version: "2022.83", Locations: []string{"fw!/usr/sbin/dropbear"}},
		},
		Files: []fingerprint.FileInfo{
			{Location: "fw!/usr/lib/libcrypto.so.3", Soname: "libcrypto.so.3", NX: true, RELRO: "full"},
			{Location: "fw!/usr/sbin/uhttpd", Exec: true, Needed: []string{"libcrypto.so.3", "libc.so"}, PIE: true, NX: true, RELRO: "full", Canary: true},
			{Location: "fw!/usr/bin/openssl", Exec: true, Needed: []string{"libcrypto.so.3"}, NX: true, RELRO: "partial"},
			{Location: "fw!/usr/sbin/dropbear", Exec: true, NX: true, RELRO: "none"},
		},
		Services: map[string]string{"/usr/sbin/uhttpd": "fw!/etc/init.d/uhttpd", "/usr/sbin/dropbear": "fw!/etc/init.d/dropbear"},
	}
	out := hintSections(s)
	for _, want := range []string{
		"Where components load", "shared library libcrypto.so.3", "openssl, uhttpd", "uhttpd (uhttpd)",
		"built into the program", "dropbear (dropbear)",
		"Program hardening", "<td>Position-independent (PIE)</td><td>1 of 3</td>", "PIE, full RELRO, canary",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("hints missing %q", want)
		}
	}
	if strings.Contains(out, "<code>fw!/usr/sbin/uhttpd</code><td>") {
		t.Error("a fully hardened service should not be listed as weak")
	}
	if hintSections(&Scan{}) != "" {
		t.Error("no file facts should render nothing")
	}
}
