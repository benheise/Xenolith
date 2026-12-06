package unpack

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/blakesmith/ar"
	"github.com/cavaliergopher/cpio"
)

func zipBytes(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		f, err := w.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		f.Write([]byte(files[n]))
	}
	w.Close()
	return buf.Bytes()
}

func tarGz(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(files[n])), Typeflag: tar.TypeReg})
		tw.Write(files[n])
	}
	tw.WriteHeader(&tar.Header{Name: "evil", Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func locations(r *Result) []string {
	out := make([]string, 0, len(r.Entries))
	for _, e := range r.Entries {
		out = append(out, e.Location)
	}
	sort.Strings(out)
	return out
}

func TestNestedArchives(t *testing.T) {
	jar := zipBytes(t, map[string]string{
		"META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties": "version=2.14.1\n",
		"org/apache/logging/log4j/core/lookup/JndiLookup.class":             "\xca\xfe\xba\xbe",
	})
	inner := tarGz(t, map[string][]byte{
		"opt/app/lib/log4j-core-2.14.1.jar": jar,
		"usr/lib/libcrypto.so.3":            append([]byte{0x7f, 'E', 'L', 'F'}, []byte("OpenSSL 3.0.13 30 Jan 2024 OPENSSLDIR: \"/x\"")...),
		"../escape.txt":                     []byte("nope"),
	})
	dir := t.TempDir()
	artifact := filepath.Join(dir, "acme-fw-7.2.9.tar.gz")
	if err := os.WriteFile(artifact, inner, 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := Run(artifact, Options{Root: filepath.Join(dir, "out")})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Cleanup()
	got := locations(r)
	want := []string{
		"acme-fw-7.2.9.tar.gz!/acme-fw-7.2.9.tar",
		"acme-fw-7.2.9.tar.gz!/acme-fw-7.2.9.tar!/opt/app/lib/log4j-core-2.14.1.jar",
		"acme-fw-7.2.9.tar.gz!/acme-fw-7.2.9.tar!/opt/app/lib/log4j-core-2.14.1.jar!/META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties",
		"acme-fw-7.2.9.tar.gz!/acme-fw-7.2.9.tar!/opt/app/lib/log4j-core-2.14.1.jar!/org/apache/logging/log4j/core/lookup/JndiLookup.class",
		"acme-fw-7.2.9.tar.gz!/acme-fw-7.2.9.tar!/usr/lib/libcrypto.so.3",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("locations:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if len(r.Containers) != 3 || r.Formats["gzip"] != 1 || r.Formats["tar"] != 1 || r.Formats["zip"] != 1 {
		t.Errorf("containers: %+v formats %v", r.Containers, r.Formats)
	}
	foundEscape := false
	for _, n := range r.NotInspected {
		if strings.Contains(n, "escape.txt") && strings.Contains(n, "unsafe") {
			foundEscape = true
		}
	}
	if !foundEscape {
		t.Errorf("path traversal member should be reported: %v", r.NotInspected)
	}
	// Locate maps the on-disk path of the pom back to its logical location.
	for _, e := range r.Entries {
		if strings.HasSuffix(e.Location, "pom.properties") && r.Locate(e.Path) != e.Location {
			t.Errorf("Locate(%s) = %s, want %s", e.Path, r.Locate(e.Path), e.Location)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "out")); err == nil {
		t.Log("root kept until Cleanup")
	}
}

func TestDebAndCpio(t *testing.T) {
	// A .deb is an ar archive holding control.tar.gz and data.tar.gz.
	data := tarGz(t, map[string][]byte{"usr/bin/tool": []byte("MZ\x00libcurl/8.5.0 curl_easy_init")})
	var deb bytes.Buffer
	w := ar.NewWriter(&deb)
	w.WriteGlobalHeader()
	for _, m := range []struct {
		name string
		body []byte
	}{{"debian-binary", []byte("2.0\n")}, {"data.tar.gz", data}} {
		if err := w.WriteHeader(&ar.Header{Name: m.name, Mode: 0o644, Size: int64(len(m.body))}); err != nil {
			t.Fatal(err)
		}
		w.Write(m.body)
	}
	var cp bytes.Buffer
	cw := cpio.NewWriter(&cp)
	cw.WriteHeader(&cpio.Header{Name: "etc/os-release", Mode: 0o644, Size: int64(len("ID=acme\n"))})
	cw.Write([]byte("ID=acme\n"))
	cw.Close()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "tool_1.0_amd64.deb"), deb.Bytes(), 0o644)
	os.WriteFile(filepath.Join(dir, "initrd.cpio"), cp.Bytes(), 0o644)
	r, err := Run(dir, Options{Root: filepath.Join(t.TempDir(), "out"), Helpers: "none"})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Cleanup()
	got := strings.Join(locations(r), "\n")
	for _, want := range []string{"tool_1.0_amd64.deb!/data.tar.gz!/data.tar!/usr/bin/tool", "initrd.cpio!/etc/os-release"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in:\n%s", want, got)
		}
	}
	if len(r.Trees) != 2 || r.Trees[0] != filepath.Clean(dir) {
		t.Errorf("directory input should be scanned alongside the extraction root: %v", r.Trees)
	}
}

func TestLimits(t *testing.T) {
	big := zipBytes(t, map[string]string{"a.txt": strings.Repeat("x", 3000), "b.txt": strings.Repeat("y", 3000)})
	dir := t.TempDir()
	artifact := filepath.Join(dir, "big.zip")
	os.WriteFile(artifact, big, 0o644)
	r, err := Run(artifact, Options{Root: filepath.Join(dir, "out"), MaxBytes: 4000})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Cleanup()
	if len(r.Entries) != 1 {
		t.Fatalf("the byte limit should stop extraction after the first member: %+v", r.Entries)
	}
	if len(r.NotInspected) == 0 || !strings.Contains(r.NotInspected[0], "limit") {
		t.Fatalf("the limit should be reported: %v", r.NotInspected)
	}
}

func TestSniffHelperFormats(t *testing.T) {
	dir := t.TempDir()
	msi := filepath.Join(dir, "setup.msi")
	os.WriteFile(msi, append([]byte{0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1}, make([]byte, 600)...), 0o644)
	kind, helper := sniff(msi, "setup.msi", 608)
	if kind != "msi" || helper != "7z" {
		t.Errorf("msi sniff: %s %s", kind, helper)
	}
	r, _ := Run(msi, Options{Root: filepath.Join(dir, "out"), Helpers: "none"})
	defer r.Cleanup()
	if len(r.NotInspected) != 1 || !strings.Contains(r.NotInspected[0], "needs 7z") {
		t.Errorf("a missing helper must be reported, got %v", r.NotInspected)
	}
}

func TestSniffCompressedDMG(t *testing.T) {
	// A bzip2-compressed (UDBZ) image starts with its first chunk's "BZh9"; the
	// "koly" trailer says what it is, with or without a .dmg name.
	dir := t.TempDir()
	body := append([]byte("BZh91AY&SY"), make([]byte, 2000)...)
	trailer := append([]byte("koly"), make([]byte, 508)...)
	for _, name := range []string{"Typora-1.14.18.dmg", "download"} {
		p := filepath.Join(dir, name)
		os.WriteFile(p, append(append([]byte{}, body...), trailer...), 0o644)
		if kind, helper := sniff(p, name, int64(len(body)+len(trailer))); kind != "dmg" || helper != "7z" {
			t.Errorf("%s: sniffed %q %q, want dmg 7z", name, kind, helper)
		}
	}
}

func TestStaticLibInsideWheel(t *testing.T) {
	// numpy ships GNU-format static libraries; they used to crash the ar reader.
	whl := zipBytes(t, map[string]string{"numpy/core/lib/libnpymath.a": string(gnuStaticLib()), "numpy/__init__.py": ""})
	dir := t.TempDir()
	p := filepath.Join(dir, "numpy-1.26.4-cp311-cp311-manylinux_2_17_x86_64.whl")
	os.WriteFile(p, whl, 0o644)
	r, err := Run(p, Options{Root: filepath.Join(dir, "out")})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Cleanup()
	got := strings.Join(locations(r), "\n")
	if !strings.Contains(got, "libnpymath.a!/npy_math_complex_long_name.o") {
		t.Fatalf("static library members should be extracted:\n%s\n%v", got, r.NotInspected)
	}
}

func TestPrependedZipAndInputPlacement(t *testing.T) {
	// Spring Boot "fully executable" jar: a launch script, then the zip.
	jar := append([]byte("#!/bin/bash\n# launch script\nexec java -jar \"$0\" \"$@\"\nexit 0\n"),
		zipBytes(t, map[string]string{"BOOT-INF/lib/log4j-core-2.13.3.jar": string(zipBytes(t, map[string]string{
			"META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties": "version=2.13.3\n"}))})...)
	dir := t.TempDir()
	p := filepath.Join(dir, "zipkin-server-2.23.8-exec.jar")
	os.WriteFile(p, jar, 0o644)
	r, err := Run(p, Options{Root: filepath.Join(dir, "out")})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Cleanup()
	got := strings.Join(locations(r), "\n")
	if !strings.Contains(got, "zipkin-server-2.23.8-exec.jar!/BOOT-INF/lib/log4j-core-2.13.3.jar!/META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties") {
		t.Fatalf("prepended-data jar not unpacked:\n%s\n%v", got, r.NotInspected)
	}
	// The input file itself is in the scanned tree, located by its own name.
	in := filepath.Join(r.Root, "input", "zipkin-server-2.23.8-exec.jar")
	if _, err := os.Stat(in); err != nil {
		t.Fatalf("input not placed in the tree: %v", err)
	}
	if r.Locate(in) != "zipkin-server-2.23.8-exec.jar" {
		t.Fatalf("Locate(input) = %q", r.Locate(in))
	}
}

func TestGzipTrailingData(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	gz.Write([]byte(strings.Repeat("firmware", 1000)))
	gz.Close()
	data := append(buf.Bytes(), make([]byte, 4096)...) // OpenWrt pads .img.gz after the stream
	copy(data[buf.Len():], "garbage-not-a-gzip-header")
	dir := t.TempDir()
	p := filepath.Join(dir, "openwrt-x86-64-combined.img.gz")
	os.WriteFile(p, data, 0o644)
	r, err := Run(p, Options{Root: filepath.Join(dir, "out")})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Cleanup()
	if len(r.Entries) != 1 || r.Entries[0].Size != 8000 {
		t.Fatalf("the stream before the padding should be kept: %+v %v", r.Entries, r.NotInspected)
	}
	if len(r.NotInspected) != 1 || !strings.Contains(r.NotInspected[0], "trailing data") {
		t.Fatalf("trailing data should be noted: %v", r.NotInspected)
	}
}

func TestPEArchiveProbe(t *testing.T) {
	// An installer whose payload is an archive appended to the program (a Squirrel
	// or Burn bundle, say) is opened through 7-Zip; a plain program is left alone.
	if findHelpers("auto")["7z"] == "" {
		t.Skip("7-Zip not installed")
	}
	stub := append([]byte("MZ"), make([]byte, 1<<20)...)
	dir := t.TempDir()
	setup := filepath.Join(dir, "Setup.exe")
	os.WriteFile(setup, append(append([]byte{}, stub...), zipBytes(t, map[string]string{"App-1.2.3-full.nupkg/lib/app.txt": "hello"})...), 0o644)
	r, err := Run(setup, Options{Root: filepath.Join(dir, "out")})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Cleanup()
	if r.Formats["pe-archive"] != 1 || len(r.Entries) != 1 || r.Entries[0].Location != "Setup.exe!/App-1.2.3-full.nupkg/lib/app.txt" {
		t.Errorf("payload not opened: formats %v, entries %v, not inspected %v", r.Formats, r.Entries, r.NotInspected)
	}
	plain := filepath.Join(dir, "tool.exe")
	os.WriteFile(plain, stub, 0o644)
	r2, err := Run(plain, Options{Root: filepath.Join(dir, "out2")})
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Cleanup()
	if len(r2.Formats) != 0 || len(r2.NotInspected) != 0 {
		t.Errorf("a plain program must not be reported: formats %v, not inspected %v", r2.Formats, r2.NotInspected)
	}
}

func TestHelperVersions(t *testing.T) {
	for _, c := range []struct {
		out, version string
		warn         bool
	}{
		{"\n7-Zip 23.01 (x64) : Copyright (c) 1999-2023 Igor Pavlov : 2023-06-20\n 64-bit locale=C.UTF-8", "23.01", true},
		{"\n7-Zip (z) 26.00 (x64) : Copyright (c) 1999-2026 Igor Pavlov : 2026-02-12", "26.00", false},
		{"\n7-Zip [64] 16.02 : Copyright (c) 1999-2016 Igor Pavlov : 2016-05-21\np7zip Version 16.02", "16.02", true},
		{"\n7-Zip (a) 24.01 (x64) : Copyright (c) 1999-2024 Igor Pavlov : 2024-01-31", "24.01", false},
		{"usage: something else", "", false},
	} {
		got := check7z(c.out)
		if got.Version != c.version || (got.Warning != "") != c.warn {
			t.Errorf("7z %q: got %+v, want version %q warning %v", c.out, got, c.version, c.warn)
		}
	}
	old := checkInnoextract("innoextract 1.9\nExtracts installers created by Inno Setup 1.2.10 to 6.0.5\n")
	if old.Version != "1.9" || old.Reads != "6.0.5" || !strings.Contains(old.Warning, "up to 6.0.5") {
		t.Errorf("innoextract 1.9: %+v", old)
	}
	dev := checkInnoextract("innoextract 1.10-dev + 6e9e34e\nExtracts installers created by Inno Setup 1.2.10 to 6.3.3\n")
	if dev.Version != "1.10-dev" || dev.Reads != "6.3.3" || dev.Warning != "" {
		t.Errorf("innoextract 1.10-dev: %+v", dev)
	}
	if got := CheckHelper("unblob", "/usr/bin/unblob"); got != (HelperCheck{}) {
		t.Errorf("unblob is not checked: %+v", got)
	}
}

func TestPEArchiveWithoutSevenZip(t *testing.T) {
	// Without 7-Zip every large program would otherwise be reported as needing it.
	dir := t.TempDir()
	p := filepath.Join(dir, "tool.exe")
	os.WriteFile(p, append([]byte("MZ"), make([]byte, 1<<20)...), 0o644)
	r, err := Run(p, Options{Root: filepath.Join(dir, "out"), Helpers: "none"})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Cleanup()
	if len(r.Formats) != 0 || len(r.NotInspected) != 0 {
		t.Errorf("formats %v, not inspected %v", r.Formats, r.NotInspected)
	}
}
