package fingerprint

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// mem is a flat test image starting at base.
type mem struct {
	base uint64
	b    []byte
}

func (m *mem) read(addr uint64, n int) []byte {
	if addr < m.base || addr >= m.base+uint64(len(m.b)) {
		return nil
	}
	off := addr - m.base
	end := off + uint64(n)
	if end > uint64(len(m.b)) {
		end = uint64(len(m.b))
	}
	return m.b[off:end]
}

func (m *mem) put32(order binary.ByteOrder, addr uint64, words ...uint32) {
	for i, w := range words {
		order.PutUint32(m.b[addr-m.base+uint64(i*4):], w)
	}
}

func (m *mem) put16(addr uint64, hws ...uint16) {
	for i, h := range hws {
		binary.LittleEndian.PutUint16(m.b[addr-m.base+uint64(i*2):], h)
	}
}

func newMem(base uint64) *mem { return &mem{base: base, b: make([]byte, 0x400)} }

func TestARMModeProbes(t *testing.T) {
	m := newMem(0x1000)
	le := binary.LittleEndian
	m.put32(le, 0x1000, 0xE3050274, 0xE12FFF1E) // movw r0, #0x5274; bx lr
	c := codeCtx{arch: "arm", order: le, read: m.read}
	if v, ok := c.returnValue(0x1000); !ok || v != 0x5274 {
		t.Fatalf("movw: %x %v", v, ok)
	}
	// PIC literal: ldr r0,[pc,#4]; add r0,pc,r0; bx lr; .word target-(0x1104+8)
	target := uint64(0x1200)
	m.put32(le, 0x1100, 0xE59F0004, 0xE08F0000, 0xE12FFF1E, uint32(target-(0x1104+8)))
	if a, ok := c.returnAddress(0x1100); !ok || a != target {
		t.Fatalf("pic literal: %x %v", a, ok)
	}
	m.put32(le, 0x1180, 0xE3A00007, 0xE12FFF1E) // mov r0, #7
	if v, ok := c.returnValue(0x1180); !ok || v != 7 {
		t.Fatalf("mov imm: %x %v", v, ok)
	}
}

func TestThumbProbes(t *testing.T) {
	m := newMem(0x2000)
	c := codeCtx{arch: "arm", order: binary.LittleEndian, read: m.read}
	m.put16(0x2000, 0x2007, 0x4770) // movs r0, #7; bx lr
	if v, ok := c.returnValue(0x2001); !ok || v != 7 {
		t.Fatalf("movs: %x %v", v, ok)
	}
	// ldr r0,[pc,#4]; add r0,pc; bx lr; nop; .word target-(0x2102+4)
	target := uint64(0x2300)
	m.put16(0x2100, 0x4801, 0x4478, 0x4770, 0xBF00)
	m.put32(binary.LittleEndian, 0x2108, uint32(target-(0x2102+4)))
	if a, ok := c.returnAddress(0x2101); !ok || a != target {
		t.Fatalf("thumb pic: %x %v", a, ok)
	}
	// movw r0, #0x1234 ; movt r0, #0x5 ; bx lr
	m.put16(0x2200, 0xF241, 0x2034, 0xF2C0, 0x0005, 0x4770)
	if v, ok := c.returnValue(0x2201); !ok || v != 0x51234 {
		t.Fatalf("movw/movt: %x %v", v, ok)
	}
}

func TestMIPSProbes(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.BigEndian, binary.LittleEndian} {
		m := newMem(0x10000)
		c := codeCtx{arch: "mips", order: order, read: m.read}
		// li v0, 0x10203 (lui v0,1; ori v0,v0,0x203); jr ra; nop
		m.put32(order, 0x10000, 0x3C020001, 0x34420203, 0x03E00008, 0x00000000)
		if v, ok := c.returnValue(0x10000); !ok || v != 0x10203 {
			t.Fatalf("li: %x %v", v, ok)
		}
		// PIC: lui gp,0; addiu gp,gp,0x100; addu gp,gp,t9; lw v0,0x10(gp); jr ra; addiu v0,v0,0x20
		fn := uint64(0x10100)
		m.put32(order, fn, 0x3C1C0000, 0x279C0100, 0x0399E021, 0x8F820010, 0x03E00008, 0x24420020)
		gp := fn + 0x100
		m.put32(order, gp+0x10, 0x10300) // GOT page entry
		if a, ok := c.returnAddress(fn); !ok || a != 0x10320 {
			t.Fatalf("pic: %x %v (%v)", a, ok, order)
		}
	}
}

func TestPPCProbes(t *testing.T) {
	le := binary.LittleEndian
	m := newMem(0x4000)
	c := codeCtx{arch: "ppc64", order: le, ptr64: true, read: m.read}
	// ELFv2: addis r2,r12,0; addi r2,r2,0x200; addis r3,r2,0; addi r3,r3,-0x10; blr
	m.put32(le, 0x4000, 0x3C4C0000, 0x38420200, 0x3C620000, 0x3863FFF0, 0x4E800020)
	if a, ok := c.returnAddress(0x4000); !ok || a != 0x41F0 {
		t.Fatalf("elfv2: %x %v", a, ok)
	}
	// li r3, 42; blr
	m.put32(le, 0x4100, 0x3860002A, 0x4E800020)
	if v, ok := c.returnValue(0x4100); !ok || v != 42 {
		t.Fatalf("li: %d %v", v, ok)
	}
}

func TestRISCVProbes(t *testing.T) {
	le := binary.LittleEndian
	m := newMem(0x8000)
	c := codeCtx{arch: "riscv", order: le, ptr64: true, read: m.read}
	// auipc a0,0; addi a0,a0,0x40; ret
	m.put32(le, 0x8000, 0x00000517, 0x04050513, 0x00008067)
	if a, ok := c.returnAddress(0x8000); !ok || a != 0x8040 {
		t.Fatalf("auipc: %x %v", a, ok)
	}
	// c.li a0, 5; c.ret
	m.put16(0x8100, 0x4515, 0x8082)
	if v, ok := c.returnValue(0x8100); !ok || v != 5 {
		t.Fatalf("c.li: %d %v", v, ok)
	}
	// lui a0, 0x5; addiw a0, a0, 0x274; ret  -> 0x5274
	m.put32(le, 0x8200, 0x00005537, 0x2745051B, 0x00008067)
	if v, ok := c.returnValue(0x8200); !ok || v != 0x5274 {
		t.Fatalf("lui/addiw: %x %v", v, ok)
	}
}

func TestDecodersRejectBranches(t *testing.T) {
	le := binary.LittleEndian
	m := newMem(0x1000)
	m.put32(le, 0x1000, 0xEA000000, 0xE12FFF1E) // b . ; bx lr
	if _, ok := (codeCtx{arch: "arm", order: le, read: m.read}).returnValue(0x1000); ok {
		t.Fatal("arm branch accepted")
	}
	m.put32(binary.BigEndian, 0x1100, 0x10000002, 0x00000000, 0x03E00008, 0) // beq; nop; jr ra; nop
	if _, ok := (codeCtx{arch: "mips", order: binary.BigEndian, read: m.read}).returnValue(0x1100); ok {
		t.Fatal("mips branch accepted")
	}
}

func FuzzArchDecoders(f *testing.F) {
	f.Add([]byte{0x74, 0x02, 0x05, 0xE3, 0x1E, 0xFF, 0x2F, 0xE1}, uint8(0))
	f.Fuzz(func(t *testing.T, code []byte, which uint8) {
		m := &mem{base: 0x1000, b: append(code, make([]byte, 64)...)}
		arch := []string{"arm", "mips", "ppc", "ppc64", "riscv", "x86", "arm64"}[int(which)%7]
		c := codeCtx{arch: arch, order: binary.LittleEndian, ptr64: true, read: m.read}
		c.returnValue(0x1000)
		c.returnAddress(0x1001)
	})
}

// OpenWrt 23.05.5's libjson-c (mips_24kc, built with -mips16): json_c_version()
// returns "0.16" through $gp and the GOT.
func TestMIPS16Probe(t *testing.T) {
	be := binary.BigEndian
	m := &mem{base: 0, b: make([]byte, 0x28200)}
	code := []byte{0xf0, 0x00, 0x6a, 0x02, 0xf1, 0x6a, 0x0b, 0x0c, 0xf4, 0x00, 0x32, 0x40, 0xe2, 0x69, 0x65, 0x9a,
		0x67, 0x5c, 0xf0, 0x10, 0x9a, 0x58, 0xf0, 0x33, 0x4a, 0x0c, 0xe8, 0xa0}
	copy(m.b[0x2f30:], code)
	m.put32(be, 0x200b8, 0x10000) // GOT page entry
	copy(m.b[0x982c:], "0.16\x00")
	c := codeCtx{arch: "mips", order: be, read: m.read}
	a, ok := c.returnAddress(0x2f31)
	if !ok || a != 0x982c {
		t.Fatalf("mips16: %x %v", a, ok)
	}
	if v := versionIn(m.read(a, 65)); v != "0.16" {
		t.Fatalf("version %q", v)
	}
}

func TestI386PICProbe(t *testing.T) {
	le := binary.LittleEndian
	m := newMem(0x1000)
	// call thunk (at 0x1100); add eax, 0x200; lea eax, [eax+0x40]; ret
	m.b[0] = 0xe8
	le.PutUint32(m.b[1:], uint32(0x1100-0x1005))
	m.b[5] = 0x05
	le.PutUint32(m.b[6:], 0x200)
	m.b[10], m.b[11] = 0x8d, 0x80
	le.PutUint32(m.b[12:], 0x40)
	m.b[16] = 0xc3
	copy(m.b[0x100:], []byte{0x8b, 0x04, 0x24, 0xc3})
	c := codeCtx{arch: "x86", order: le, read: m.read}
	if a, ok := c.returnAddress(0x1000); !ok || a != 0x1005+0x200+0x40 {
		t.Fatalf("i386 pic: %x %v", a, ok)
	}
}

func TestRustCratePaths(t *testing.T) {
	data := []byte("rust_panic\x00/home/u/.cargo/registry/src/index.crates.io-6f17d22bba15001f/serde_json-1.0.108/src/de.rs\x00" +
		"/cargo/registry/src/github.com-1ecc6299db9ec823/windows-sys-0.48.0/src/lib.rs\x00")
	var ends []int
	for i := 0; ; {
		j := bytes.Index(data[i:], rustCrateLit)
		if j < 0 {
			break
		}
		ends = append(ends, i+j+len(rustCrateLit))
		i += j + 1
	}
	got := rustCrates(data, ends)
	if len(got) != 2 || got[0] != [2]string{"serde_json", "1.0.108"} || got[1] != [2]string{"windows-sys", "0.48.0"} {
		t.Fatalf("crates: %v", got)
	}
}

func TestDecodeStores(t *testing.T) {
	for _, tc := range []struct {
		name string
		code []byte
		want string
	}{
		// libilbc 2.0.2 (Wireshark's libilbc-2.dll): movw $0x32,0x4(%rcx); movl $0x2e302e32,(%rcx); ret
		{"win64", []byte{0x66, 0xc7, 0x41, 0x04, 0x32, 0x00, 0xc7, 0x01, 0x32, 0x2e, 0x30, 0x2e, 0xc3}, "2.0.2"},
		// SysV with endbr64 and a byte store: movl $0x2e322e33,(%rdi); movw $0x2e31,4(%rdi); movb $0,6(%rdi)... "3.2.1"
		{"sysv", []byte{0xf3, 0x0f, 0x1e, 0xfa, 0xc7, 0x07, 0x33, 0x2e, 0x32, 0x2e, 0x66, 0xc7, 0x47, 0x04, 0x31, 0x00, 0xc3}, "3.2.1"},
		// 32-bit cdecl: mov eax,[esp+4]; movl $0x2e302e31,(%eax); movw $0x30,4(%eax); ret
		{"cdecl", []byte{0x8b, 0x44, 0x24, 0x04, 0xc7, 0x00, 0x31, 0x2e, 0x30, 0x2e, 0x66, 0xc7, 0x40, 0x04, 0x30, 0x00, 0xc3}, "1.0.0"},
		// two base registers: rejected
		{"mixed", []byte{0xc7, 0x01, 0x32, 0x2e, 0x30, 0x2e, 0x66, 0xc7, 0x42, 0x04, 0x32, 0x00, 0xc3}, ""},
		// a call before ret: rejected
		{"call", []byte{0xe8, 0, 0, 0, 0, 0xc3}, ""},
	} {
		if got := versionIn(decodeStores(tc.code)); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestFirstRIPLea(t *testing.T) {
	// nghttp3_version (Wireshark's nghttp3.dll): xor edx,edx; lea rax,[rip+0xf8d7]; cmp ecx,0xe00; cmovg rax,rdx; ret
	code := []byte{0x33, 0xd2, 0x48, 0x8d, 0x05, 0xd7, 0xf8, 0x00, 0x00, 0x81, 0xf9, 0x00, 0x0e, 0x00, 0x00, 0x48, 0x0f, 0x4f, 0xc2, 0xc3}
	if a, ok := firstRIPLea(code, 0x10c60); !ok || a != 0x10c60+2+7+0xf8d7 {
		t.Fatalf("%x %v", a, ok)
	}
}

func TestVcpkgPorts(t *testing.T) {
	data := []byte("x\x00C:\\vcpkg\\buildtrees\\nghttp3\\src\\v0.14.0-0d7978b4ef.clean\\lib\\nghttp3_conv.c\x00" +
		"C:\\vcpkg\\buildtrees\\speexdsp\\src\\1.2.1-6efcf61068.clean\\libspeexdsp\\jitter.c\x00" +
		"C:\\vcpkg\\buildtrees\\glib\\src\\glib-2-0931cd8d4d.clean\\glib\\gmain.c\x00" +
		"/home/u/vcpkg/buildtrees/openssl/src/openssl-3.0.8-1a2b3c4d5e.clean/crypto/mem.c\x00")
	var ends []int
	for i := 0; ; {
		j := bytes.Index(data[i:], vcpkgLit)
		if j < 0 {
			break
		}
		ends = append(ends, i+j+len(vcpkgLit))
		i += j + 1
	}
	got := vcpkgPorts(data, ends)
	want := [][2]string{{"nghttp3", "0.14.0"}, {"openssl", "3.0.8"}, {"speexdsp", "1.2.1"}}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("got %v, want %v", got[i], want[i])
		}
	}
}
