package fingerprint

import (
	"bytes"
	"debug/elf"
	"regexp"
	"sort"
	"strings"
)

// FileInfo is what the local report needs about one ELF file: what it is called by
// the loader (soname), which libraries it loads, and how it was hardened. It never
// goes into a submission.
type FileInfo struct {
	Location string   `json:"location"`
	Soname   string   `json:"soname,omitempty"`
	Needed   []string `json:"needed,omitempty"`
	Exec     bool     `json:"executable"` // has a program interpreter (a dynamically linked program)
	PIE      bool     `json:"pie"`
	RELRO    string   `json:"relro"` // none, partial, full
	NX       bool     `json:"nx"`
	Canary   bool     `json:"canary"`
	Fortify  bool     `json:"fortify"`
	Static   bool     `json:"static,omitempty"`
}

// elfFacts reads the loader facts and hardening flags from an ELF file's headers
// and dynamic section (checksec's checks, done with debug/elf).
func elfFacts(f *elf.File, location string) FileInfo {
	fi := FileInfo{Location: location, RELRO: "none", NX: true}
	hasInterp, hasDynamic := false, false
	for _, p := range f.Progs {
		switch p.Type {
		case elf.PT_INTERP:
			hasInterp = true
		case elf.PT_DYNAMIC:
			hasDynamic = true
		case elf.PT_GNU_STACK:
			fi.NX = p.Flags&elf.PF_X == 0
		case elf.PT_GNU_RELRO:
			fi.RELRO = "partial"
		}
	}
	fi.Exec = hasInterp || f.Type == elf.ET_EXEC
	fi.PIE = f.Type == elf.ET_DYN && hasInterp
	fi.Static = !hasDynamic && f.Type == elf.ET_EXEC
	if libs, err := f.ImportedLibraries(); err == nil {
		fi.Needed = libs
	}
	if so, err := f.DynString(elf.DT_SONAME); err == nil && len(so) > 0 {
		fi.Soname = so[0]
	}
	if fi.RELRO == "partial" {
		if flags, err := f.DynValue(elf.DT_FLAGS); err == nil && len(flags) > 0 && flags[0]&uint64(elf.DF_BIND_NOW) != 0 {
			fi.RELRO = "full"
		} else if flags, err := f.DynValue(elf.DT_FLAGS_1); err == nil && len(flags) > 0 && flags[0]&uint64(elf.DF_1_NOW) != 0 {
			fi.RELRO = "full"
		}
	}
	if syms, err := f.ImportedSymbols(); err == nil {
		for _, s := range syms {
			switch {
			case s.Name == "__stack_chk_fail" || s.Name == "__stack_chk_guard":
				fi.Canary = true
			case strings.HasPrefix(s.Name, "__") && strings.HasSuffix(s.Name, "_chk"):
				fi.Fortify = true
			}
		}
	}
	return fi
}

// ---------------------------------------------------------------- Rust crates

var rustCrateLit = []byte("/registry/src/")

// rustCratePath matches the source paths rustc compiles into panic locations:
// .../.cargo/registry/src/index.crates.io-6f17d22bba15001f/serde_json-1.0.108/src/de.rs
var rustCratePath = regexp.MustCompile(`registry/src/[^/\x00]{1,80}/([A-Za-z0-9_][A-Za-z0-9_-]{0,63})-(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)/`)

// rustCrates lists the crates (name, version) whose registry source paths a Rust
// binary carries. A binary built with cargo-auditable has an exact list that Syft
// reads; this reads the rest, from the paths panics would print.
func rustCrates(data []byte, ends []int) [][2]string {
	seen := map[[2]string]bool{}
	for _, w := range windows(ends, len(rustCrateLit), 200, len(data)) {
		for _, m := range rustCratePath.FindAllSubmatch(data[w[0]:w[1]], -1) {
			seen[[2]string{string(m[1]), string(m[2])}] = true
		}
	}
	out := make([][2]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i][0]+out[i][1] < out[j][0]+out[j][1] })
	return out
}

func (s *Scanner) addRustCrates(data []byte, ends []int, location string) {
	for _, c := range rustCrates(data, ends) {
		fp := &Fingerprint{ID: "cargo:" + c[0], Name: c[0], PURL: "pkg:cargo/" + c[0] + "@{version}"}
		s.add(fp, c[0], c[1], "binary-analysis", 0.7, location, "registry/src/.../"+c[0]+"-"+c[1]+"/",
			"Rust crate source path compiled into the binary (panic locations)")
	}
}

// isRustBinary: rustc leaves its own markers in every binary it links.
func isRustBinary(data []byte) bool {
	return bytes.Contains(data, []byte("rust_panic")) || bytes.Contains(data, []byte("/rustc/"))
}

// ---------------------------------------------------------------- vcpkg build paths

var vcpkgLit = []byte("buildtrees")

// vcpkgPath matches the source directory vcpkg extracts a port into, which the
// library's assert() and __FILE__ uses compile into the binary:
// C:\vcpkg\buildtrees\nghttp3\src\v0.14.0-0d7978b4ef.clean\lib\nghttp3_conn.c
// The directory is named after the source archive's tag or version and a hash of
// the port's patches; ports that track a commit (glib's "glib-2-…") carry no version.
var vcpkgPath = regexp.MustCompile(`buildtrees[\\/]([a-z0-9][a-z0-9.+-]{0,63})[\\/]src[\\/](?:v|[A-Za-z][\w.+]*?[-_])?(\d+(?:\.\d+){1,3})-[0-9a-f]{10}\.clean[\\/]`)

func vcpkgPorts(data []byte, ends []int) [][2]string {
	seen := map[[2]string]bool{}
	for _, w := range windows(ends, len(vcpkgLit), 200, len(data)) {
		for _, m := range vcpkgPath.FindAllSubmatch(data[w[0]:w[1]], -1) {
			seen[[2]string{string(m[1]), string(m[2])}] = true
		}
	}
	out := make([][2]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i][0]+out[i][1] < out[j][0]+out[j][1] })
	return out
}

func (s *Scanner) addVcpkgPorts(data []byte, ends []int, location string) {
	for _, c := range vcpkgPorts(data, ends) {
		fp := &Fingerprint{ID: "vcpkg:" + c[0], Name: c[0], PURL: "pkg:generic/" + c[0] + "@{version}"}
		s.add(fp, c[0], c[1], "binary-analysis", 0.7, location, "buildtrees/"+c[0]+"/src/…"+c[1]+"-….clean/",
			"vcpkg build path compiled into the binary: the port's source directory names its version")
	}
}
