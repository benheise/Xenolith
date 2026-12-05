package fingerprint

// Version strings reached through data pointers. Some programs keep their version in
// a global `const char *` whose literal the linker places wherever it likes, with no
// recognisable text around it: libxml2 exports xmlParserVersion, and wget's generated
// version.c defines version_string, compilation_string and link_string side by side.
// The pointer itself sits in a predictable place, so these rules follow it: a probe
// reads the string an exported pointer variable points to, and a pointer rule finds
// the pointer to a string it can recognise (wget's compilation command line) and
// reads the strings its neighbouring pointers point to.
//
// A pointer in a data segment holds its target in place (non-PIE executables, REL
// relocations on i386, ARM and MIPS, and packed RELR relocations), or is zero with the
// target in a RELA relocation's addend (x86-64, AArch64, RISC-V, PowerPC). Both are
// read; nothing is executed or relocated in memory.

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"regexp"
)

// PointerRule reads a version through the pointers next to a pointer to a string the
// rule can recognise.
type PointerRule struct {
	Anchor     []byte         // a literal inside the string the neighbouring pointer points to
	Regex      *regexp.Regexp // matched against each neighbour's whole string; group v is the version
	Confidence float64
	Note       string
	// Field "int32": instead of neighbouring string pointers, read the 32-bit integer
	// stored right after the pointer (the next member of a {..., const char *name,
	// int version} struct) and Decode it (decimal_10000) before matching Regex.
	// OpenLDAP's LDAPAPIFeatureInfo {1, "X_OPENLDAP", LDAP_VENDOR_VERSION} is one.
	Field  string
	Decode string
}

type rawPointer struct {
	Anchor     string  `yaml:"anchor"`
	Regex      string  `yaml:"regex"`
	Confidence float64 `yaml:"confidence"`
	Note       string  `yaml:"note"`
	Field      string  `yaml:"field"`
	Decode     string  `yaml:"decode"`
}

// maxPointerSlots bounds the work on files that point at the anchor string from many
// places (it should be one or two).
const maxPointerSlots = 16

// elfPointers resolves pointer-sized words in an ELF file's loaded segments.
type elfPointers struct {
	f      *elf.File
	order  binary.ByteOrder
	size   int
	rela   map[uint64]uint64   // slot -> target, from relative RELA relocations
	byDest map[uint64][]uint64 // target -> slots, the same relocations
	limit  uint64              // the file's size: no segment claimed larger is read
}

func newELFPointers(f *elf.File, fileSize int) *elfPointers {
	p := &elfPointers{f: f, order: f.ByteOrder, size: 4, rela: map[uint64]uint64{}, byDest: map[uint64][]uint64{}, limit: uint64(fileSize)}
	if f.Class == elf.ELFCLASS64 {
		p.size = 8
	}
	relative := relativeType(f.Machine)
	add := func(raw []byte) {
		ent := 12
		if p.size == 8 {
			ent = 24
		}
		for i := 0; i+ent <= len(raw) && i < 64<<20; i += ent {
			var off, info, addend uint64
			if p.size == 8 {
				off, info, addend = p.order.Uint64(raw[i:]), p.order.Uint64(raw[i+8:]), p.order.Uint64(raw[i+16:])
				info &= 0xffffffff
			} else {
				off, info, addend = uint64(p.order.Uint32(raw[i:])), uint64(p.order.Uint32(raw[i+4:])), uint64(p.order.Uint32(raw[i+8:]))
				info &= 0xff
			}
			if relative != 0 && uint32(info) == relative {
				p.rela[off] = addend
				p.byDest[addend] = append(p.byDest[addend], off)
			}
		}
	}
	found := false
	for _, s := range f.Sections {
		if s.Type == elf.SHT_RELA && s.Size > 0 && s.Size < 64<<20 && s.Size <= p.limit {
			if raw, err := s.Data(); err == nil {
				add(raw)
				found = true
			}
		}
	}
	if !found { // no section headers (sstrip): the dynamic segment names the table
		if at, err := f.DynValue(elf.DT_RELA); err == nil && len(at) == 1 {
			if sz, err := f.DynValue(elf.DT_RELASZ); err == nil && len(sz) == 1 && sz[0] < 64<<20 && sz[0] <= p.limit {
				add(readAt(f, at[0], int(sz[0])))
			}
		}
	}
	return p
}

func relativeType(m elf.Machine) uint32 {
	switch m {
	case elf.EM_X86_64:
		return uint32(elf.R_X86_64_RELATIVE)
	case elf.EM_AARCH64:
		return uint32(elf.R_AARCH64_RELATIVE)
	case elf.EM_RISCV:
		return uint32(elf.R_RISCV_RELATIVE)
	case elf.EM_PPC64:
		return uint32(elf.R_PPC64_RELATIVE)
	case elf.EM_PPC:
		return uint32(elf.R_PPC_RELATIVE)
	case elf.EM_386:
		return uint32(elf.R_386_RELATIVE)
	case elf.EM_ARM:
		return uint32(elf.R_ARM_RELATIVE)
	}
	return 0
}

// at returns the address the pointer at slot holds.
func (p *elfPointers) at(slot uint64) (uint64, bool) {
	if t, ok := p.rela[slot]; ok {
		return t, true
	}
	b := readAt(p.f, slot, p.size)
	if len(b) < p.size {
		return 0, false
	}
	if p.size == 8 {
		return p.order.Uint64(b), true
	}
	return uint64(p.order.Uint32(b)), true
}

// refs returns the slots that point to target: relocations with that addend, and
// words holding it in place in the writable segments (where .data, .data.rel.ro and
// the GOT live).
func (p *elfPointers) refs(target uint64) []uint64 {
	out := append([]uint64(nil), p.byDest[target]...)
	want := make([]byte, p.size)
	if p.size == 8 {
		p.order.PutUint64(want, target)
	} else {
		p.order.PutUint32(want, uint32(target))
	}
	for _, prog := range p.f.Progs {
		if prog.Type != elf.PT_LOAD || prog.Flags&elf.PF_W == 0 || prog.Filesz == 0 || prog.Filesz > p.limit {
			continue
		}
		seg := make([]byte, prog.Filesz)
		if n, _ := prog.ReadAt(seg, 0); uint64(n) != prog.Filesz {
			continue
		}
		for i := 0; ; {
			j := bytes.Index(seg[i:], want)
			if j < 0 || len(out) >= maxPointerSlots {
				break
			}
			if (i+j)%p.size == 0 {
				out = append(out, prog.Vaddr+uint64(i+j))
			}
			i += j + 1
		}
	}
	if len(out) > maxPointerSlots {
		out = out[:maxPointerSlots]
	}
	return out
}

// cstring reads the NUL-terminated string at addr (at most max bytes).
func (p *elfPointers) cstring(addr uint64, max int) string {
	b := readAt(p.f, addr, max)
	if i := bytes.IndexByte(b, 0); i >= 0 {
		return string(b[:i])
	}
	return ""
}

// vaddrOf maps a file offset to the address it is loaded at.
func vaddrOf(f *elf.File, off uint64) (uint64, bool) {
	for _, prog := range f.Progs {
		if prog.Type == elf.PT_LOAD && off >= prog.Off && off < prog.Off+prog.Filesz {
			return prog.Vaddr + off - prog.Off, true
		}
	}
	return 0, false
}

// pointerRules applies the pointer rules whose anchor literal is in the file.
func (s *Scanner) pointerRules(f *elf.File, data []byte, h *hits, ix *litIndex, location string) {
	var p *elfPointers
	for _, fp := range s.Pack.Components {
		for _, rule := range fp.Pointers {
			id := ix.lookup(rule.Anchor)
			if !h.has(id) {
				continue
			}
			if p == nil {
				p = newELFPointers(f, len(data))
			}
			if v, how, ok := p.follow(f, data, h.ends[id], len(rule.Anchor), rule); ok {
				s.add(fp, fp.Name, v, "binary-analysis", rule.Confidence, location, how, rule.Note)
			}
		}
	}
}

// follow finds the strings containing the anchor (ending at the given offsets),
// the pointers to them, and the first neighbouring pointer whose string matches re.
func (p *elfPointers) follow(f *elf.File, data []byte, ends []int, litLen int, rule PointerRule) (string, string, bool) {
	re := rule.Regex
	vi := re.SubexpIndex("v")
	for n, end := range ends {
		if n >= 8 {
			break
		}
		pos := end - litLen
		for pos < end && data[pos] == 0 { // an anchor may start with the NUL that ends the previous string
			pos++
		}
		// The pointer goes to the start of the string holding the anchor: the anchor
		// itself, or the byte after the previous NUL (the string may follow
		// non-string data, such as a jump table, with no NUL in front).
		starts := []int{pos}
		if st := bytes.LastIndexByte(data[:pos], 0) + 1; st != pos {
			starts = append(starts, st)
		}
		var slots []uint64
		start := pos
		for _, st := range starts {
			addr, ok := vaddrOf(f, uint64(st))
			if !ok {
				continue
			}
			if slots = p.refs(addr); len(slots) > 0 {
				start = st
				break
			}
		}
		for _, slot := range slots {
			if rule.Field == "int32" {
				b := readAt(p.f, slot+uint64(p.size), 4)
				if len(b) < 4 {
					continue
				}
				num := fmt.Sprint(p.order.Uint32(b))
				v := num
				if rule.Decode == "decimal_10000" {
					v = decimal10000(num)
				}
				if m := re.FindStringSubmatch(v); m != nil && m[vi] != "" {
					return m[vi], fmt.Sprintf(`the integer after the pointer at 0x%x to "%s" is %s`, slot,
						printable([]byte(clip(string(data[start:end]), 40))), num), true
				}
				continue
			}
			for _, k := range []int{1, -1, 2, -2} {
				t, ok := p.at(uint64(int64(slot) + int64(k*p.size)))
				if !ok || t == 0 {
					continue
				}
				str := p.cstring(t, 129)
				if m := re.FindStringSubmatch(str); m != nil && m[vi] != "" {
					return m[vi], fmt.Sprintf(`pointer at 0x%x, next to the pointer to "%s", points to "%s"`,
						uint64(int64(slot)+int64(k*p.size)), printable([]byte(clip(string(data[start:end]), 40))), str), true
				}
			}
		}
	}
	return "", "", false
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
