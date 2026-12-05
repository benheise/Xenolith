package fingerprint

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
)

// Version probes beyond x86 and AArch64. Firmware is mostly 32-bit ARM (often
// Thumb-2) and MIPS, appliances add PowerPC, and RISC-V is arriving. A version
// function is a handful of straight-line instructions that put a constant or an
// address in the return register and return, so each decoder below reads at most a
// few instructions of one function, follows only the register writes these idioms
// use (immediates, PC-relative and GOT/TOC-relative loads from the file's own data)
// and gives up on anything else: a branch, a store, an instruction it does not know.
// Nothing is run; the bytes are read and the arithmetic is done here.

// codeCtx is what a decoder needs from the file: its architecture, its data byte
// order and a reader for its mapped content.
type codeCtx struct {
	arch  string // x86, arm64, arm, mips, ppc, ppc64, riscv
	order binary.ByteOrder
	ptr64 bool
	read  func(addr uint64, n int) []byte
	// entry, for 64-bit big-endian PowerPC (ELFv1), maps a function descriptor in
	// .opd to the code address and TOC pointer.
	opd func(addr uint64) (entry, toc uint64, ok bool)
	// ptr reads the pointer stored at a data address (ELF: in place or from a
	// relative relocation); nil where not supported.
	ptr func(addr uint64) (uint64, bool)
}

const maxProbeInsns = 16

// returnValue decodes `return CONSTANT;`.
func (c codeCtx) returnValue(addr uint64) (uint32, bool) {
	switch c.arch {
	case "x86", "arm64":
		return decodeReturn(c.read(addr, 32), c.arch)
	}
	v, ok := c.machine(addr)
	return uint32(v), ok
}

// returnAddress decodes `return "literal";` and gives the literal's address.
func (c codeCtx) returnAddress(addr uint64) (uint64, bool) {
	switch c.arch {
	case "x86":
		if !c.ptr64 {
			if a, ok := c.i386PIC(addr); ok {
				return a, true
			}
		}
		return decodeAddress(c.read(addr, 32), c.arch, addr)
	case "arm64":
		return decodeAddress(c.read(addr, 32), c.arch, addr)
	}
	return c.machine(addr)
}

// i386PIC decodes 32-bit x86 position-independent code, which has no PC-relative
// addressing: `call __x86.get_pc_thunk.ax; add eax, GOT-offset; lea eax,
// [eax+literal-GOT]; ret`, with the thunk being `mov eax, [esp]; ret`.
func (c codeCtx) i386PIC(addr uint64) (uint64, bool) {
	code := c.read(addr, 32)
	at := 0
	if len(code) >= 4 && code[0] == 0xf3 && code[1] == 0x0f && code[2] == 0x1e && code[3] == 0xfb {
		at = 4 // endbr32
	}
	if len(code) < at+18 || code[at] != 0xe8 || code[at+5] != 0x05 || code[at+10] != 0x8d || code[at+11] != 0x80 || code[at+16] != 0xc3 {
		return 0, false
	}
	next := addr + uint64(at) + 5
	thunk := uint64(int64(next) + int64(int32(binary.LittleEndian.Uint32(code[at+1:]))))
	if t := c.read(thunk, 4); len(t) < 4 || t[0] != 0x8b || t[1] != 0x04 || t[2] != 0x24 || t[3] != 0xc3 {
		return 0, false
	}
	got := next + uint64(int64(int32(binary.LittleEndian.Uint32(code[at+6:]))))
	return (got + uint64(int64(int32(binary.LittleEndian.Uint32(code[at+12:]))))) & 0xFFFFFFFF, true
}

func (c codeCtx) machine(addr uint64) (uint64, bool) {
	switch c.arch {
	case "arm":
		if addr&1 == 1 {
			return c.thumb(addr &^ 1)
		}
		return c.armMode(addr)
	case "mips":
		if addr&1 == 1 { // MIPS16e: OpenWrt builds userland with -mips16 to save space
			return c.mips16(addr &^ 1)
		}
		return c.mips(addr)
	case "ppc", "ppc64":
		return c.ppc(addr)
	case "riscv":
		return c.riscv(addr)
	}
	return 0, false
}

func (c codeCtx) u32(addr uint64) (uint64, bool) {
	b := c.read(addr, 4)
	if len(b) < 4 {
		return 0, false
	}
	return uint64(c.order.Uint32(b)), true
}

func (c codeCtx) u64(addr uint64) (uint64, bool) {
	b := c.read(addr, 8)
	if len(b) < 8 {
		return 0, false
	}
	return c.order.Uint64(b), true
}

// ---------------------------------------------------------------- 32-bit ARM, ARM mode

func armImm(ins uint32) uint32 { // modified immediate: imm8 rotated right by 2*rot
	rot, imm := (ins>>8)&0xF, ins&0xFF
	return imm>>(2*rot) | imm<<(32-2*rot)
}

func (c codeCtx) armMode(addr uint64) (uint64, bool) {
	code := c.read(addr, maxProbeInsns*4)
	var r0 uint64
	known := false
	for i := 0; i+4 <= len(code); i += 4 {
		ins := binary.LittleEndian.Uint32(code[i:]) // ARMv7 code is little-endian (BE8 too)
		pc := addr + uint64(i) + 8
		switch {
		case ins == 0xE12FFF1E, ins == 0xE8BD8800, ins == 0xE8BD8010: // bx lr; pop {fp,pc}; pop {r4,pc}
			return r0, known
		case ins == 0xE320F000, ins == 0xE1A00000, ins&0xFFFF0000 == 0xE92D0000, ins == 0xE28DB000,
			ins == 0xE52DB004, ins == 0xE49DB004, ins == 0xE24BD000, ins&0xFFFFF000 == 0xE28DB000:
			continue // nop, push, frame set-up and tear-down
		case ins&0xFF7FF000 == 0xE51F0000: // ldr r0, [pc, #±imm12]
			off := uint64(ins & 0xFFF)
			at := pc + off
			if ins&0x00800000 == 0 {
				at = pc - off
			}
			v, ok := c.u32(at)
			if !ok {
				return 0, false
			}
			r0, known = v, true
		case ins&0xFFF0F000 == 0xE3000000: // movw r0, #imm16
			r0, known = uint64((ins>>4)&0xF000|ins&0xFFF), true
		case ins&0xFFF0F000 == 0xE3400000 && known: // movt r0, #imm16
			r0 = r0&0xFFFF | uint64((ins>>4)&0xF000|ins&0xFFF)<<16
		case ins&0xFFFFF000 == 0xE3A00000: // mov r0, #imm
			r0, known = uint64(armImm(ins)), true
		case ins == 0xE08F0000 && known: // add r0, pc, r0
			r0 = (pc + r0) & 0xFFFFFFFF
		case ins&0xFFFFF000 == 0xE28F0000: // adr r0 (add r0, pc, #imm)
			r0, known = (pc+uint64(armImm(ins)))&0xFFFFFFFF, true
		case ins&0xFFFFF000 == 0xE24F0000: // adr r0 (sub r0, pc, #imm)
			r0, known = (pc-uint64(armImm(ins)))&0xFFFFFFFF, true
		default:
			return 0, false
		}
	}
	return 0, false
}

// ---------------------------------------------------------------- Thumb-2

func (c codeCtx) thumb(addr uint64) (uint64, bool) {
	code := c.read(addr, maxProbeInsns*4)
	var r0 uint64
	known := false
	for i := 0; i+2 <= len(code); {
		hw := uint32(binary.LittleEndian.Uint16(code[i:]))
		pc := addr + uint64(i) + 4
		if hw>>11 >= 0x1D { // 32-bit instruction
			if i+4 > len(code) {
				return 0, false
			}
			hw2 := uint32(binary.LittleEndian.Uint16(code[i+2:]))
			i += 4
			imm16 := (hw&0xF)<<12 | (hw>>10&1)<<11 | (hw2>>12&7)<<8 | hw2&0xFF
			switch {
			case hw&0xFBF0 == 0xF240 && hw2&0x8F00 == 0: // movw r0, #imm16
				r0, known = uint64(imm16), true
			case hw&0xFBF0 == 0xF2C0 && hw2&0x8F00 == 0 && known: // movt r0, #imm16
				r0 = r0&0xFFFF | uint64(imm16)<<16
			case (hw == 0xF8DF || hw == 0xF85F) && hw2&0xF000 == 0: // ldr.w r0, [pc, #±imm12]
				at := pc &^ 3
				if hw == 0xF8DF {
					at += uint64(hw2 & 0xFFF)
				} else {
					at -= uint64(hw2 & 0xFFF)
				}
				v, ok := c.u32(at)
				if !ok {
					return 0, false
				}
				r0, known = v, true
			default:
				return 0, false
			}
			continue
		}
		i += 2
		switch {
		case hw == 0x4770, hw == 0xBD80, hw == 0xBD10, hw == 0xBD08: // bx lr; pop {r7,pc}; pop {r4,pc}; pop {r3,pc}
			return r0, known
		case hw == 0xBF00, hw == 0xB580, hw == 0xAF00, hw == 0x46BD, hw == 0xB510, hw == 0xB508, hw == 0xB082, hw == 0xB002:
			continue // nop, push {r7,lr}, add r7,sp,#0, mov sp,r7, push {r4,lr}, push {r3,lr}, sub/add sp
		case hw&0xFF00 == 0x2000: // movs r0, #imm8
			r0, known = uint64(hw&0xFF), true
		case hw&0xFF00 == 0x4800: // ldr r0, [pc, #imm8*4]
			v, ok := c.u32(pc&^3 + uint64(hw&0xFF)*4)
			if !ok {
				return 0, false
			}
			r0, known = v, true
		case hw == 0x4478 && known: // add r0, pc
			r0 = (r0 + pc) & 0xFFFFFFFF
		case hw&0xFF00 == 0xA000: // adr r0, label
			r0, known = pc&^3+uint64(hw&0xFF)*4, true
		default:
			return 0, false
		}
	}
	return 0, false
}

// ---------------------------------------------------------------- MIPS (o32, n64)

// mips follows the registers the MIPS idioms use: lui/ori/addiu for constants and
// absolute addresses, and for PIC code $gp from $t9 (the function's own address)
// plus _gp_disp, then a load from the GOT, which the linker fills in the file.
func (c codeCtx) mips(addr uint64) (uint64, bool) {
	code := c.read(addr, maxProbeInsns*4)
	var reg [32]uint64
	var known [32]bool
	known[0] = true
	reg[25], known[25] = addr, true // $t9 holds the callee's address under the PIC ABI
	mask := func(v uint64) uint64 {
		if c.ptr64 {
			return v
		}
		return v & 0xFFFFFFFF
	}
	sext32 := func(v uint64) uint64 { return uint64(int64(int32(uint32(v)))) }
	returning := false
	for i := 0; i+4 <= len(code); i += 4 {
		ins := c.order.Uint32(code[i:])
		op, rs, rt, rd := ins>>26, ins>>21&31, ins>>16&31, ins>>11&31
		imm := uint64(int64(int16(ins & 0xFFFF)))
		ok := true
		switch op {
		case 0: // SPECIAL
			switch ins & 63 {
			case 0x08: // jr
				if rs != 31 {
					return 0, false
				}
				returning = true
				continue
			case 0x21, 0x2D: // addu, daddu
				if known[rs] && known[rt] {
					reg[rd], known[rd] = mask(reg[rs]+reg[rt]), true
				} else {
					known[rd] = false
				}
			case 0x25: // or (move)
				if known[rs] && known[rt] {
					reg[rd], known[rd] = reg[rs]|reg[rt], true
				} else {
					known[rd] = false
				}
			case 0x00: // sll; sll $0,$0,0 is nop
				if ins != 0 {
					ok = false
				}
			default:
				ok = false
			}
		case 0x0F: // lui
			reg[rt], known[rt] = mask(sext32(uint64(ins&0xFFFF)<<16)), true
		case 0x09, 0x19: // addiu, daddiu
			if !known[rs] {
				return 0, false
			}
			reg[rt], known[rt] = mask(reg[rs]+imm), true
		case 0x0D: // ori
			if !known[rs] {
				return 0, false
			}
			reg[rt], known[rt] = reg[rs]|uint64(ins&0xFFFF), true
		case 0x23: // lw
			if !known[rs] {
				return 0, false
			}
			v, okr := c.u32(mask(reg[rs] + imm))
			if !okr {
				return 0, false
			}
			reg[rt], known[rt] = mask(sext32(v)), true
		case 0x37: // ld
			if !known[rs] {
				return 0, false
			}
			v, okr := c.u64(reg[rs] + imm)
			if !okr {
				return 0, false
			}
			reg[rt], known[rt] = v, true
		default:
			ok = false
		}
		if !ok {
			return 0, false
		}
		reg[0] = 0
		if returning { // the delay slot has run
			return reg[2], known[2]
		}
	}
	return 0, false
}

// ---------------------------------------------------------------- MIPS16e

var mips16Reg = [8]int{16, 17, 2, 3, 4, 5, 6, 7}

// mips16 decodes the MIPS16e idioms GCC emits for `return CONSTANT;` and
// `return "literal";` under the PIC ABI: li/sll/addiu for constants, and for
// addresses $gp built from %hi(_gp_disp) and a PC-relative add, a load from the GOT
// and the low part added. EXTEND prefixes widen the immediates.
func (c codeCtx) mips16(addr uint64) (uint64, bool) {
	code := c.read(addr, maxProbeInsns*4)
	var reg [32]uint64
	var known [32]bool
	known[0] = true
	mask := func(v uint64) uint64 { return v & 0xFFFFFFFF }
	set := func(r int, v uint64) { reg[r], known[r] = mask(v), true }
	sext16 := func(v uint32) uint64 { return uint64(int64(int16(v))) }
	returning := false
	for i := 0; i+2 <= len(code); {
		pc := addr + uint64(i)
		ins := uint32(c.order.Uint16(code[i:]))
		i += 2
		extended, ext := false, uint32(0)
		if ins>>11 == 0x1E { // EXTEND
			if i+2 > len(code) {
				return 0, false
			}
			ext, extended = ins&0x7FF, true
			ins = uint32(c.order.Uint16(code[i:]))
			i += 2
		}
		imm16 := (ext&0x1F)<<11 | (ext>>5&0x3F)<<5 | ins&0x1F
		op, rx, ry := ins>>11, mips16Reg[ins>>8&7], mips16Reg[ins>>5&7]
		switch {
		case op == 0x0D: // li rx, imm
			if extended {
				set(rx, uint64(imm16))
			} else {
				set(rx, uint64(ins&0xFF))
			}
		case op == 0x09: // addiu rx, imm
			if !known[rx] {
				return 0, false
			}
			if extended {
				set(rx, reg[rx]+sext16(imm16))
			} else {
				set(rx, reg[rx]+uint64(int64(int8(ins&0xFF))))
			}
		case op == 0x01: // addiu rx, pc, imm
			if extended {
				set(rx, (pc&^3)+sext16(imm16))
			} else {
				set(rx, (pc&^3)+uint64(ins&0xFF)<<2)
			}
		case op == 0x06 && ins&3 == 0: // sll rx, ry, sa
			if !known[ry] {
				return 0, false
			}
			sa := ins >> 2 & 7
			if extended {
				sa = ext >> 6 & 0x1F
			} else if sa == 0 {
				sa = 8
			}
			set(rx, reg[ry]<<sa)
		case op == 0x1C && ins&3 == 1: // addu rz, rx, ry
			rz := mips16Reg[ins>>2&7]
			if !known[rx] || !known[ry] {
				return 0, false
			}
			set(rz, reg[rx]+reg[ry])
		case op == 0x13: // lw ry, offset(rx)
			if !known[rx] {
				return 0, false
			}
			off := uint64(ins&0x1F) << 2
			if extended {
				off = sext16(imm16)
			}
			v, ok := c.u32(mask(reg[rx] + off))
			if !ok {
				return 0, false
			}
			set(ry, v)
		case op == 0x16: // lw rx, offset(pc)
			off := uint64(ins&0xFF) << 2
			if extended {
				off = sext16(imm16)
			}
			v, ok := c.u32(mask((pc &^ 3) + off))
			if !ok {
				return 0, false
			}
			set(rx, v)
		case op == 0x0C && ins>>8&7 == 5: // move r32, rz
			r32, rz := int(ins>>3&3)<<3|int(ins>>5&7), mips16Reg[ins&7]
			if !known[rz] {
				return 0, false
			}
			set(r32, reg[rz])
		case op == 0x0C && ins>>8&7 == 7: // move ry, r32
			r32 := int(ins & 0x1F)
			if !known[r32] {
				return 0, false
			}
			set(mips16Reg[ins>>5&7], reg[r32])
		case ins == 0xE8A0 && !extended: // jrc ra
			return reg[2], known[2]
		case ins == 0xE820 && !extended: // jr ra (one delay slot)
			returning = true
			continue
		case ins == 0x6500 && !extended: // nop
		default:
			return 0, false
		}
		reg[0], known[0] = 0, true
		if returning {
			return reg[2], known[2]
		}
	}
	return 0, false
}

// ---------------------------------------------------------------- PowerPC

// ppc covers 64-bit ELFv2 (r12 holds the global entry address, the TOC pointer r2 is
// computed from it), 64-bit ELFv1 (the symbol is a function descriptor in .opd that
// gives the code address and the TOC) and 32-bit code with absolute addresses.
func (c codeCtx) ppc(addr uint64) (uint64, bool) {
	var reg [32]uint64
	var known [32]bool
	if c.opd != nil {
		if entry, toc, ok := c.opd(addr); ok {
			addr = entry
			reg[2], known[2] = toc, true
		}
	}
	reg[12], known[12] = addr, true
	code := c.read(addr, maxProbeInsns*4)
	mask := func(v uint64) uint64 {
		if c.arch == "ppc64" {
			return v
		}
		return v & 0xFFFFFFFF
	}
	base := func(ra uint32) (uint64, bool) {
		if ra == 0 {
			return 0, true
		}
		return reg[ra], known[ra]
	}
	for i := 0; i+4 <= len(code); i += 4 {
		ins := c.order.Uint32(code[i:])
		op, rt, ra := ins>>26, ins>>21&31, ins>>16&31
		simm := uint64(int64(int16(ins & 0xFFFF)))
		switch op {
		case 14, 15: // addi, addis
			b, ok := base(ra)
			if !ok {
				return 0, false
			}
			if op == 15 {
				simm <<= 16
			}
			reg[rt], known[rt] = mask(b+simm), true
		case 24: // ori ra, rs, uimm (also the nop ori 0,0,0)
			rs := rt
			if ins == 0x60000000 {
				continue
			}
			if !known[rs] {
				return 0, false
			}
			reg[ra], known[ra] = reg[rs]|uint64(ins&0xFFFF), true
		case 32: // lwz
			b, ok := base(ra)
			if !ok {
				return 0, false
			}
			v, okr := c.u32(mask(b + simm))
			if !okr {
				return 0, false
			}
			reg[rt], known[rt] = v, true
		case 58: // ld
			if ins&3 != 0 {
				return 0, false
			}
			b, ok := base(ra)
			if !ok {
				return 0, false
			}
			v, okr := c.u64(b + simm)
			if !okr {
				return 0, false
			}
			reg[rt], known[rt] = v, true
		case 19:
			if ins == 0x4E800020 { // blr
				return reg[3], known[3]
			}
			return 0, false
		default:
			return 0, false
		}
	}
	return 0, false
}

// ---------------------------------------------------------------- RISC-V (RV64GC)

func sext(v uint64, bits uint) uint64 {
	shift := 64 - bits
	return uint64(int64(v<<shift) >> shift)
}

func (c codeCtx) riscv(addr uint64) (uint64, bool) {
	code := c.read(addr, maxProbeInsns*4)
	var reg [32]uint64
	var known [32]bool
	known[0] = true
	set := func(rd uint32, v uint64) {
		if rd != 0 {
			reg[rd], known[rd] = v, true
		}
	}
	for i := 0; i+2 <= len(code); {
		pc := addr + uint64(i)
		lo := uint32(binary.LittleEndian.Uint16(code[i:]))
		if lo&3 != 3 { // compressed
			i += 2
			op, f3 := lo&3, lo>>13
			rd := lo >> 7 & 31
			imm6 := sext(uint64((lo>>12&1)<<5|lo>>2&31), 6)
			switch {
			case lo == 0x8082: // c.ret
				return reg[10], known[10]
			case lo == 0x0001: // c.nop
			case op == 1 && f3 == 2: // c.li
				set(rd, imm6)
			case op == 1 && f3 == 3 && rd != 2 && rd != 0: // c.lui
				set(rd, imm6<<12)
			case op == 1 && f3 == 0 && known[rd]: // c.addi
				set(rd, reg[rd]+imm6)
			case op == 1 && f3 == 1 && known[rd]: // c.addiw
				set(rd, sext((reg[rd]+imm6)&0xFFFFFFFF, 32))
			case op == 2 && lo>>12 == 0x8 && lo>>2&31 != 0: // c.mv
				rs2 := lo >> 2 & 31
				if !known[rs2] {
					return 0, false
				}
				set(rd, reg[rs2])
			default:
				return 0, false
			}
			continue
		}
		if i+4 > len(code) {
			return 0, false
		}
		ins := binary.LittleEndian.Uint32(code[i:])
		i += 4
		opcode, rd, f3, rs1 := ins&0x7F, ins>>7&31, ins>>12&7, ins>>15&31
		immI := sext(uint64(ins>>20), 12)
		switch {
		case opcode == 0x37: // lui
			set(rd, sext(uint64(ins&0xFFFFF000), 32))
		case opcode == 0x17: // auipc
			set(rd, pc+sext(uint64(ins&0xFFFFF000), 32))
		case opcode == 0x13 && f3 == 0 && known[rs1]: // addi
			set(rd, reg[rs1]+immI)
		case opcode == 0x1B && f3 == 0 && known[rs1]: // addiw
			set(rd, sext((reg[rs1]+immI)&0xFFFFFFFF, 32))
		case opcode == 0x03 && known[rs1] && (f3 == 2 || f3 == 3): // lw, ld
			if f3 == 2 {
				v, ok := c.u32(reg[rs1] + immI)
				if !ok {
					return 0, false
				}
				set(rd, sext(v, 32))
			} else {
				v, ok := c.u64(reg[rs1] + immI)
				if !ok {
					return 0, false
				}
				set(rd, v)
			}
		case opcode == 0x67 && rd == 0 && rs1 == 1 && ins>>20 == 0: // ret (jalr x0, ra, 0)
			return reg[10], known[10]
		default:
			return 0, false
		}
	}
	return 0, false
}

// elfCode describes an ELF file for the decoders.
func elfCode(f *elf.File) codeCtx {
	c := codeCtx{order: f.ByteOrder, ptr64: f.Class == elf.ELFCLASS64,
		read: func(addr uint64, n int) []byte { return readAt(f, addr, n) }}
	var pp *elfPointers
	c.ptr = func(addr uint64) (uint64, bool) {
		if pp == nil {
			pp = newELFPointers(f, 512<<20)
		}
		return pp.at(addr)
	}
	switch f.Machine {
	case elf.EM_X86_64, elf.EM_386:
		c.arch = "x86"
	case elf.EM_AARCH64:
		c.arch = "arm64"
	case elf.EM_ARM:
		c.arch = "arm"
	case elf.EM_MIPS, elf.EM_MIPS_RS3_LE:
		c.arch = "mips"
	case elf.EM_PPC:
		c.arch = "ppc"
	case elf.EM_PPC64:
		c.arch = "ppc64"
		if f.ByteOrder == binary.BigEndian {
			if opd := f.Section(".opd"); opd != nil {
				c.opd = func(addr uint64) (uint64, uint64, bool) {
					if addr < opd.Addr || addr+16 > opd.Addr+opd.Size {
						return 0, 0, false
					}
					b := readAt(f, addr, 16)
					if len(b) < 16 {
						return 0, 0, false
					}
					return binary.BigEndian.Uint64(b), binary.BigEndian.Uint64(b[8:]), true
				}
			}
		}
	case elf.EM_RISCV:
		c.arch = "riscv"
	}
	return c
}

// decodeStores reads a version function that copies its answer into the caller's
// buffer with immediate stores (an inlined strcpy): x86-64 `mov word [rcx+4], 0x32;
// mov dword [rcx], 0x2e302e32; ret` is libilbc's WebRtcIlbcfix_version() writing
// "2.0.2". It accepts only immediate stores through one base register, optionally
// after loading that register from the stack (32-bit cdecl), followed by ret, and
// returns the bytes the stores leave in the buffer.
func decodeStores(code []byte) []byte {
	buf := make([]byte, 32)
	end, base, stores := 0, -1, 0
	i := 0
	if len(code) >= 4 && code[0] == 0xf3 && code[1] == 0x0f && code[2] == 0x1e && (code[3] == 0xfa || code[3] == 0xfb) {
		i = 4 // endbr64 / endbr32
	}
	// 32-bit: mov reg, [esp+disp8] (the buffer argument)
	if i+4 <= len(code) && code[i] == 0x8b && code[i+1]&0xc7 == 0x44 && code[i+2] == 0x24 {
		base = int(code[i+1]>>3) & 7
		i += 4
	}
	for n := 0; n < 12 && i < len(code); n++ {
		if code[i] == 0xc3 {
			if stores == 0 {
				return nil
			}
			return buf[:end]
		}
		size := 4
		if code[i] == 0x66 {
			size = 2
			i++
		}
		rex := byte(0)
		if i < len(code) && code[i]&0xf0 == 0x40 {
			rex = code[i]
			i++
		}
		if rex&0x08 != 0 {
			size = 8 // movq: imm32 sign-extended to 64 bits
		}
		if i+2 > len(code) || (code[i] != 0xc7 && code[i] != 0xc6) {
			return nil
		}
		if code[i] == 0xc6 {
			size = 1
		}
		modrm := code[i+1]
		mod, reg, rm := modrm>>6, (modrm>>3)&7, int(modrm&7)
		i += 2
		if reg != 0 || mod == 3 || (mod == 0 && rm == 5) {
			return nil // not a store to memory, or RIP-relative
		}
		if rm == 4 { // SIB: accept base-only addressing (no index)
			if i >= len(code) || (code[i]>>3)&7 != 4 {
				return nil
			}
			rm = int(code[i] & 7)
			i++
		}
		if rex&0x01 != 0 {
			rm += 8
		}
		disp := 0
		switch mod {
		case 1:
			if i >= len(code) {
				return nil
			}
			disp = int(int8(code[i]))
			i++
		case 2:
			if i+4 > len(code) {
				return nil
			}
			disp = int(int32(binary.LittleEndian.Uint32(code[i:])))
			i += 4
		}
		if base >= 0 && rm != base {
			return nil
		}
		base = rm
		immLen := size
		if size == 8 {
			immLen = 4
		}
		if i+immLen > len(code) || disp < 0 || disp+size > len(buf) {
			return nil
		}
		imm := code[i : i+immLen]
		i += immLen
		copy(buf[disp:], imm)
		if size == 8 { // sign extension of the 32-bit immediate
			fill := byte(0)
			if imm[3]&0x80 != 0 {
				fill = 0xff
			}
			for k := 4; k < 8; k++ {
				buf[disp+k] = fill
			}
		}
		end = max(end, disp+size)
		stores++
	}
	return nil
}

// firstRIPLea finds the first `lea rax, [rip+disp32]` in a short x86-64 function
// that returns (a ret within the bytes read) and returns its target.
func firstRIPLea(code []byte, addr uint64) (uint64, bool) {
	if bytes.IndexByte(code, 0xc3) < 0 {
		return 0, false
	}
	for i := 0; i+7 <= len(code); i++ {
		if code[i] == 0x48 && code[i+1] == 0x8d && code[i+2] == 0x05 {
			disp := int32(binary.LittleEndian.Uint32(code[i+3:]))
			return uint64(int64(addr) + int64(i) + 7 + int64(disp)), true
		}
		if code[i] == 0xc3 {
			break
		}
	}
	return 0, false
}
