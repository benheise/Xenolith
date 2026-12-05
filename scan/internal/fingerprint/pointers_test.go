package fingerprint

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"testing"
)

// tinyELF builds a minimal x86-64 ELF with a read-only string segment, a writable
// data segment, optional RELA relocations and an optional symbol table: enough for
// the pointer readers, without a compiler.
type tinyELF struct {
	rodata, data []byte
	relas        [][2]uint64 // slot vaddr, addend (R_X86_64_RELATIVE)
	syms         map[string]uint64
	pie          bool
}

func (t tinyELF) base() uint64 {
	if t.pie {
		return 0
	}
	return 0x400000
}

func (t tinyELF) roAddr() uint64   { return t.base() + 0x1000 }
func (t tinyELF) dataAddr() uint64 { return t.base() + 0x2000 }

func (t tinyELF) build() []byte {
	le := binary.LittleEndian
	const roOff, dataOff, relaOff = 0x1000, 0x2000, 0x3000
	out := make([]byte, relaOff)
	copy(out[roOff:], t.rodata)
	copy(out[dataOff:], t.data)
	var rela []byte
	for _, r := range t.relas {
		e := make([]byte, 24)
		le.PutUint64(e, r[0])
		le.PutUint64(e[8:], uint64(elf.R_X86_64_RELATIVE))
		le.PutUint64(e[16:], r[1])
		rela = append(rela, e...)
	}
	out = append(out, rela...)
	strtab := []byte{0}
	var symtab []byte = make([]byte, 24) // null symbol
	for name, addr := range t.syms {
		e := make([]byte, 24)
		le.PutUint32(e, uint32(len(strtab)))
		e[4] = byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_OBJECT)
		le.PutUint16(e[6:], 2) // .data
		le.PutUint64(e[8:], addr)
		le.PutUint64(e[16:], 8)
		symtab = append(symtab, e...)
		strtab = append(strtab, append([]byte(name), 0)...)
	}
	symOff := len(out)
	out = append(out, symtab...)
	strOff := len(out)
	out = append(out, strtab...)
	shstr := []byte("\x00.rodata\x00.data\x00.rela.dyn\x00.symtab\x00.strtab\x00.shstrtab\x00")
	shstrOff := len(out)
	out = append(out, shstr...)
	for len(out)%8 != 0 {
		out = append(out, 0)
	}
	shOff := len(out)
	sh := func(name, typ uint32, flags, addr, off, size uint64, link, info uint32, entsize uint64) {
		e := make([]byte, 64)
		le.PutUint32(e, name)
		le.PutUint32(e[4:], typ)
		le.PutUint64(e[8:], flags)
		le.PutUint64(e[16:], addr)
		le.PutUint64(e[24:], off)
		le.PutUint64(e[32:], size)
		le.PutUint32(e[40:], link)
		le.PutUint32(e[44:], info)
		le.PutUint64(e[48:], 1)
		le.PutUint64(e[56:], entsize)
		out = append(out, e...)
	}
	sh(0, 0, 0, 0, 0, 0, 0, 0, 0)
	sh(1, uint32(elf.SHT_PROGBITS), uint64(elf.SHF_ALLOC), t.roAddr(), roOff, uint64(len(t.rodata)), 0, 0, 0)
	sh(9, uint32(elf.SHT_PROGBITS), uint64(elf.SHF_ALLOC|elf.SHF_WRITE), t.dataAddr(), dataOff, uint64(len(t.data)), 0, 0, 0)
	sh(15, uint32(elf.SHT_RELA), 0, 0, relaOff, uint64(len(rela)), 0, 0, 24)
	sh(25, uint32(elf.SHT_SYMTAB), 0, 0, uint64(symOff), uint64(len(symtab)), 5, 1, 24)
	sh(33, uint32(elf.SHT_STRTAB), 0, 0, uint64(strOff), uint64(len(strtab)), 0, 0, 0)
	sh(41, uint32(elf.SHT_STRTAB), 0, 0, uint64(shstrOff), uint64(len(shstr)), 0, 0, 0)
	// ELF header and two PT_LOAD program headers
	h := out[:64]
	copy(h, "\x7fELF\x02\x01\x01")
	typ := elf.ET_EXEC
	if t.pie {
		typ = elf.ET_DYN
	}
	le.PutUint16(h[16:], uint16(typ))
	le.PutUint16(h[18:], uint16(elf.EM_X86_64))
	le.PutUint32(h[20:], 1)
	le.PutUint64(h[32:], 64)            // phoff
	le.PutUint64(h[40:], uint64(shOff)) // shoff
	le.PutUint16(h[52:], 64)
	le.PutUint16(h[54:], 56)
	le.PutUint16(h[56:], 2)
	le.PutUint16(h[58:], 64)
	le.PutUint16(h[60:], 7)
	le.PutUint16(h[62:], 6)
	ph := func(i int, flags elf.ProgFlag, off, addr uint64, size int) {
		p := out[64+i*56 : 64+(i+1)*56]
		le.PutUint32(p, uint32(elf.PT_LOAD))
		le.PutUint32(p[4:], uint32(flags))
		le.PutUint64(p[8:], off)
		le.PutUint64(p[16:], addr)
		le.PutUint64(p[24:], addr)
		le.PutUint64(p[32:], uint64(size))
		le.PutUint64(p[40:], uint64(size))
		le.PutUint64(p[48:], 0x1000)
	}
	ph(0, elf.PF_R, roOff, t.roAddr(), len(t.rodata))
	ph(1, elf.PF_R|elf.PF_W, dataOff, t.dataAddr(), len(t.data))
	return out
}

const wgetPack = `version: 2
components:
  wget:
    name: wget
    pointers:
      - anchor: "-DSYSTEM_WGETRC="
        regex: '^(?P<v>1\.\d{1,2}(?:\.\d{1,2})?)$'
  libxml2:
    name: libxml2
    probes:
      - {symbol: xmlParserVersion, pointer: true, decode: decimal_10000}
`

func scanTiny(t *testing.T, img []byte) map[string]string {
	t.Helper()
	pack, err := Load([]byte(wgetPack))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := elf.NewFile(bytes.NewReader(img)); err != nil {
		t.Fatalf("test ELF does not parse: %v", err)
	}
	s := New(pack)
	s.Data(img, InExec, "test")
	got := map[string]string{}
	for _, f := range s.Findings {
		got[f.Name] = f.Version
	}
	if len(s.Skipped) > 0 {
		t.Logf("skipped: %v", s.Skipped)
	}
	return got
}

func TestPointerNeighbour(t *testing.T) {
	ro := []byte("\x00gcc -DHAVE_CONFIG_H -DSYSTEM_WGETRC=\"/etc/wgetrc\" -O2\x00gcc -o wget -lgnutls\x00x\x00filler\x001.24.5\x00")
	compile := bytes.Index(ro, []byte("gcc -DHAVE"))
	link := bytes.Index(ro, []byte("gcc -o"))
	ver := bytes.Index(ro, []byte("1.24.5"))
	for _, pie := range []bool{false, true} {
		img := tinyELF{rodata: ro, data: make([]byte, 64), pie: pie}
		le := binary.LittleEndian
		ptrs := []int{link, compile, ver} // link_string, compilation_string, version_string
		for i, off := range ptrs {
			if pie {
				img.relas = append(img.relas, [2]uint64{img.dataAddr() + 16 + uint64(i*8), img.roAddr() + uint64(off)})
			} else {
				le.PutUint64(img.data[16+i*8:], img.roAddr()+uint64(off))
			}
		}
		if got := scanTiny(t, img.build()); got["wget"] != "1.24.5" {
			t.Errorf("pie=%v: wget = %q, want 1.24.5 (%v)", pie, got["wget"], got)
		}
	}
	// no pointer to the compile string: nothing reported, even with a version nearby
	img := tinyELF{rodata: ro, data: make([]byte, 64)}
	if got := scanTiny(t, img.build()); got["wget"] != "" {
		t.Errorf("reported %q without a pointer", got["wget"])
	}
}

func TestPointerProbe(t *testing.T) {
	// "::20914": the linker merged the literal into the tail of another string
	ro := []byte("\x00jump\x00::20914\x00\x00\x00")
	at := bytes.Index(ro, []byte("20914"))
	for _, pie := range []bool{false, true} {
		img := tinyELF{rodata: ro, data: make([]byte, 32), pie: pie}
		slot := img.dataAddr() + 8
		img.syms = map[string]uint64{"xmlParserVersion": slot}
		if pie {
			img.relas = [][2]uint64{{slot, img.roAddr() + uint64(at)}}
		} else {
			binary.LittleEndian.PutUint64(img.data[8:], img.roAddr()+uint64(at))
		}
		if got := scanTiny(t, img.build()); got["libxml2"] != "2.9.14" {
			t.Errorf("pie=%v: libxml2 = %q, want 2.9.14 (%v)", pie, got["libxml2"], got)
		}
	}
}
