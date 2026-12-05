package fingerprint

import (
	"bytes"
	"debug/elf"
	"debug/macho"
	"encoding/binary"
	"io"
)

// Mach-O: macOS and iOS libraries export the same version functions as their ELF
// and PE builds (with a leading underscore), so the probes apply to them too. A
// universal ("fat") binary holds one image per architecture; each is read.

type machoSlice struct {
	defined map[string]uint64
	cc      codeCtx
	exec    [][2]uint64
}

func machoSlices(data []byte, wanted [][]byte) []machoSlice {
	want := make(map[string]bool, len(wanted))
	for _, w := range wanted {
		want["_"+string(w)] = true
	}
	var files []*macho.File
	if ff, err := macho.NewFatFile(bytes.NewReader(data)); err == nil {
		for _, a := range ff.Arches {
			files = append(files, a.File)
		}
	} else if f, err := macho.NewFile(bytes.NewReader(data)); err == nil {
		files = append(files, f)
	}
	var out []machoSlice
	for _, f := range files {
		sl := machoSlice{defined: map[string]uint64{}}
		switch f.Cpu {
		case macho.CpuAmd64, macho.Cpu386:
			sl.cc.arch = "x86"
		case macho.CpuArm64:
			sl.cc.arch = "arm64"
		default:
			continue
		}
		if f.Symtab != nil {
			for _, sym := range f.Symtab.Syms {
				// N_SECT (defined in a section), not a stab, not undefined
				if sym.Type&0xe0 != 0 || sym.Type&0x0e != 0x0e || sym.Value == 0 || !want[sym.Name] {
					continue
				}
				if _, ok := sl.defined[sym.Name[1:]]; !ok {
					sl.defined[sym.Name[1:]] = sym.Value
				}
			}
		}
		f := f
		sl.cc.order = f.ByteOrder
		sl.cc.ptr64 = f.Magic == macho.Magic64
		sl.cc.read = func(addr uint64, n int) []byte { return machoRead(f, addr, n) }
		for _, l := range f.Loads {
			if seg, ok := l.(*macho.Segment); ok && seg.Prot&4 != 0 && seg.Filesz > 0 { // VM_PROT_EXECUTE
				sl.exec = append(sl.exec, [2]uint64{seg.Addr, seg.Addr + seg.Filesz})
			}
		}
		out = append(out, sl)
	}
	return out
}

func machoRead(f *macho.File, addr uint64, n int) []byte {
	if n <= 0 || n > 1<<20 {
		return nil
	}
	for _, l := range f.Loads {
		seg, ok := l.(*macho.Segment)
		if !ok || addr < seg.Addr || addr >= seg.Addr+seg.Filesz {
			continue
		}
		off := addr - seg.Addr
		size := uint64(n)
		if size > seg.Filesz-off {
			size = seg.Filesz - off
		}
		buf := make([]byte, size)
		if _, err := seg.ReadAt(buf, int64(off)); err != nil && err != io.EOF {
			return nil
		}
		return buf
	}
	return nil
}

// elfExecRanges lists the executable address ranges of an ELF file.
func elfExecRanges(f *elf.File) [][2]uint64 {
	var out [][2]uint64
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 && p.Filesz > 0 {
			out = append(out, [2]uint64{p.Vaddr, p.Vaddr + p.Filesz})
		}
	}
	return out
}

// execRanges lists the executable sections of a PE image (as RVAs).
func (img *peImage) execRanges() [][2]uint64 {
	var out [][2]uint64
	for _, s := range img.f.Sections {
		if s.Characteristics&0x20000000 != 0 && s.Size > 0 { // IMAGE_SCN_MEM_EXECUTE
			out = append(out, [2]uint64{uint64(s.VirtualAddress), uint64(s.VirtualAddress) + uint64(s.Size)})
		}
	}
	return out
}

// strippedStringProbe looks through executable code for functions shaped like
// `return "x.y.z";` (x86-64 lea rax,[rip+d]; ret, AArch64 adrp x0; add x0; ret) and
// returns the version only when exactly one distinct version-shaped literal is
// returned that way: several mean several libraries, and the probe cannot tell which
// is the component's.
func (s *Scanner) strippedStringProbe(cc codeCtx, exec [][2]uint64) (string, uint64, bool) {
	if cc.arch != "x86" && cc.arch != "arm64" {
		return "", 0, false
	}
	found := map[string]uint64{}
	const chunk = 1 << 20
	for _, r := range exec {
		for base := r[0]; base < r[1]; base += chunk {
			n := uint64(chunk + 16)
			if base+n > r[1] {
				n = r[1] - base
			}
			code := cc.read(base, int(n))
			if len(code) == 0 {
				break
			}
			switch cc.arch {
			case "x86":
				for i := 0; i+8 <= len(code); i++ {
					if code[i] != 0x48 || code[i+1] != 0x8d || code[i+2] != 0x05 || code[i+7] != 0xc3 {
						continue
					}
					disp := int32(binary.LittleEndian.Uint32(code[i+3:]))
					target := uint64(int64(base) + int64(i) + 7 + int64(disp))
					if v := versionIn(cc.read(target, 65)); versionShape.MatchString(v) && literalIsWhole(cc.read(target, 65)) {
						if _, ok := found[v]; !ok {
							found[v] = base + uint64(i)
						}
					}
				}
			case "arm64":
				for i := 0; i+12 <= len(code); i += 4 {
					if binary.LittleEndian.Uint32(code[i+8:]) != 0xD65F03C0 {
						continue
					}
					at := base + uint64(i)
					if target, ok := decodeAddress(code[i:i+12], "arm64", at); ok {
						if v := versionIn(cc.read(target, 65)); versionShape.MatchString(v) && literalIsWhole(cc.read(target, 65)) {
							if _, ok := found[v]; !ok {
								found[v] = at
							}
						}
					}
				}
			}
			if len(found) > 1 {
				return "", 0, false
			}
		}
	}
	for v, at := range found {
		return v, at, true
	}
	return "", 0, false
}

// literalIsWhole: the literal is the version and nothing else ("1.0.19\0"), not a
// sentence that happens to contain one.
func literalIsWhole(b []byte) bool {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return len(b) > 0 && len(b) <= 24 && versionShape.Match(bytes.TrimSuffix(bytes.TrimSuffix(b, []byte("-stable")), []byte("-release")))
}
