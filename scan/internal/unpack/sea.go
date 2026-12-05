package unpack

// Node.js single executable applications (SEA). `node --experimental-sea-config`
// writes a blob holding the application's main script (or a V8 startup snapshot),
// an optional code cache, optional assets and optional exec arguments; postject
// injects it into a copy of the node binary (an ELF note, a Mach-O section or a PE
// resource named NODE_SEA_BLOB) and flips the sentinel fuse to ":1". The reader
// below finds the injected region from the executable's headers, the blob inside it by
// its magic number, checks every length against the file,
// and writes the main script and the assets out, so the JavaScript fingerprints and
// the notices layer see the application's bundled code. The node binary itself
// stays in the tree and is scanned as node.

import (
	"bytes"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
)

var (
	seaFuse  = []byte("NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2:1")
	seaMagic = []byte{0x20, 0xda, 0x43, 0x01} // kMagic 0x0143da20, little-endian
)

// SeaFlags (src/node_sea.h)
const (
	seaUseSnapshot    = 1 << 1
	seaUseCodeCache   = 1 << 2
	seaIncludeAssets  = 1 << 3
	seaKnownFlagsMask = 1<<5 - 1
)

type seaSpan struct{ off, n int64 }

type seaBlob struct {
	off       int64
	flags     uint32
	codePath  string
	main      seaSpan
	assets    []seaAsset
	sizeWidth int
}

type seaAsset struct {
	key  string
	data seaSpan
}

// seaRegion finds where postject put the blob, from the executable's own
// structure: an ELF note named NODE_SEA_BLOB, the Mach-O section __NODE_SEA_BLOB in
// segment NODE_SEA, or a PE resource named NODE_SEA_BLOB (the region searched is
// then the resource section). Only headers are read, so this is cheap for every
// executable; the blob itself is located inside the region by its magic number.
func seaRegion(f *os.File, size int64, head []byte) (seaSpan, bool) {
	switch {
	case bytes.HasPrefix(head, []byte{0x7f, 'E', 'L', 'F'}):
		ef, err := elf.NewFile(f)
		if err != nil {
			return seaSpan{}, false
		}
		var spans []seaSpan
		for _, p := range ef.Progs {
			if p.Type == elf.PT_NOTE {
				spans = append(spans, seaSpan{int64(p.Off), int64(p.Filesz)})
			}
		}
		for _, s := range ef.Sections {
			if s.Type == elf.SHT_NOTE {
				spans = append(spans, seaSpan{int64(s.Offset), int64(s.Size)})
			}
		}
		for _, sp := range spans {
			if d, ok := elfNote(f, ef.ByteOrder, sp, size, "NODE_SEA_BLOB"); ok {
				return d, true
			}
		}
	case isThinMachO(head):
		mf, err := macho.NewFile(f)
		if err != nil {
			return seaSpan{}, false
		}
		if sec := mf.Section("__NODE_SEA_BLOB"); sec != nil && sec.Seg == "NODE_SEA" && int64(sec.Offset)+int64(sec.Size) <= size {
			return seaSpan{int64(sec.Offset), int64(sec.Size)}, true
		}
	case bytes.HasPrefix(head, []byte("MZ")):
		pf, err := pe.NewFile(f)
		if err != nil {
			return seaSpan{}, false
		}
		if sec := pf.Section(".rsrc"); sec != nil && int64(sec.Offset)+int64(sec.Size) <= size {
			dir := make([]byte, min(int64(sec.Size), 64<<10))
			if _, err := f.ReadAt(dir, int64(sec.Offset)); err == nil && bytes.Contains(dir, utf16LE("NODE_SEA_BLOB")) {
				return seaSpan{int64(sec.Offset), int64(sec.Size)}, true
			}
		}
	}
	return seaSpan{}, false
}

// elfNote returns the descriptor of the note with the given name in a note area.
func elfNote(f *os.File, order binary.ByteOrder, area seaSpan, size int64, name string) (seaSpan, bool) {
	pos, end := area.off, area.off+area.n
	if area.off < 0 || end > size {
		return seaSpan{}, false
	}
	for n := 0; pos+12 <= end && n < 1024; n++ {
		var h [12]byte
		if _, err := f.ReadAt(h[:], pos); err != nil {
			return seaSpan{}, false
		}
		namesz, descsz := int64(order.Uint32(h[0:])), int64(order.Uint32(h[4:]))
		nameOff := pos + 12
		descOff := nameOff + (namesz+3)&^3
		next := descOff + (descsz+3)&^3
		if namesz > 256 || descOff+descsz > end || next <= pos {
			return seaSpan{}, false
		}
		nm := make([]byte, namesz)
		if _, err := f.ReadAt(nm, nameOff); err != nil {
			return seaSpan{}, false
		}
		if string(bytes.TrimRight(nm, "\x00")) == name {
			return seaSpan{descOff, descsz}, true
		}
		pos = next
	}
	return seaSpan{}, false
}

func utf16LE(s string) []byte {
	out := make([]byte, 0, 2*len(s))
	for i := 0; i < len(s); i++ {
		out = append(out, s[i], 0)
	}
	return out
}

// findSEA looks for a blob whose header and lengths are consistent with the file.
// node's own code may hold the magic as an immediate; those candidates fail the
// checks.
func findSEA(f *os.File, size int64, region seaSpan) (seaBlob, bool) {
	const chunk = 4 << 20
	buf := make([]byte, chunk+len(seaMagic))
	end := region.off + region.n
	for base := region.off; base < end; base += chunk {
		n, err := f.ReadAt(buf[:min(int64(len(buf)), end-base)], base)
		if n <= 0 {
			break
		}
		data := buf[:n]
		for from := 0; ; {
			i := bytes.Index(data[from:], seaMagic)
			if i < 0 {
				break
			}
			i += from
			if b, ok := parseSEA(f, size, base+int64(i)); ok {
				return b, true
			}
			from = i + 1
		}
		if err != nil {
			break
		}
	}
	return seaBlob{}, false
}

// parseSEA reads a blob at off: magic, flags, (since Node 22.20) an exec-argv
// extension byte, then length-prefixed strings (size_t: 8 bytes, or 4 on 32-bit
// builds): the code path, the main script or snapshot, the code cache, and the
// assets.
func parseSEA(f *os.File, size, off int64) (seaBlob, bool) {
	var hdr [9]byte
	if _, err := f.ReadAt(hdr[:], off); err != nil {
		return seaBlob{}, false
	}
	flags := binary.LittleEndian.Uint32(hdr[4:])
	if flags&^seaKnownFlagsMask != 0 {
		return seaBlob{}, false
	}
	for _, head := range []int64{9, 8} {
		if head == 9 && hdr[8] > 2 {
			continue // SeaExecArgvExtension: none, env, cli
		}
		for _, width := range []int{8, 4} {
			if b, ok := parseSEABody(f, size, off, off+head, flags, width); ok {
				return b, true
			}
		}
	}
	return seaBlob{}, false
}

func parseSEABody(f *os.File, size, start, pos int64, flags uint32, width int) (seaBlob, bool) {
	b := seaBlob{off: start, flags: flags, sizeWidth: width}
	readLen := func() (int64, bool) {
		var w [8]byte
		if _, err := f.ReadAt(w[:width], pos); err != nil {
			return 0, false
		}
		pos += int64(width)
		var n uint64
		if width == 8 {
			n = binary.LittleEndian.Uint64(w[:])
		} else {
			n = uint64(binary.LittleEndian.Uint32(w[:]))
		}
		if n > uint64(size) {
			return 0, false
		}
		return int64(n), true
	}
	readSpan := func() (seaSpan, bool) {
		n, ok := readLen()
		if !ok || pos+n > size {
			return seaSpan{}, false
		}
		s := seaSpan{pos, n}
		pos += n
		return s, true
	}
	readText := func(max int64) (string, bool) {
		s, ok := readSpan()
		if !ok || s.n == 0 || s.n > max {
			return "", false
		}
		t := make([]byte, s.n)
		if _, err := f.ReadAt(t, s.off); err != nil || !printableText(t) {
			return "", false
		}
		return string(t), true
	}
	var ok bool
	if b.codePath, ok = readText(4096); !ok {
		return b, false
	}
	if b.main, ok = readSpan(); !ok || b.main.n == 0 {
		return b, false
	}
	if flags&seaUseSnapshot == 0 { // a script: its first bytes are text
		head := make([]byte, min(b.main.n, 256))
		if _, err := f.ReadAt(head, b.main.off); err != nil || !printableText(head) {
			return b, false
		}
	}
	if flags&seaUseCodeCache != 0 {
		if _, ok = readSpan(); !ok {
			return b, false
		}
	}
	if flags&seaIncludeAssets != 0 {
		count, ok := readLen()
		if !ok || count > 100000 {
			return b, false
		}
		for i := int64(0); i < count; i++ {
			key, ok := readText(4096)
			if !ok {
				return b, false
			}
			data, ok := readSpan()
			if !ok {
				return b, false
			}
			b.assets = append(b.assets, seaAsset{key, data})
		}
	}
	return b, true
}

// printableText: UTF-8 text without NULs or control bytes other than whitespace.
func printableText(b []byte) bool {
	for _, c := range b {
		if c == 0 || (c < 0x20 && c != '\n' && c != '\r' && c != '\t') {
			return false
		}
	}
	return true
}

// extractSEA writes the main script (or snapshot) and the assets of a Node.js
// single executable application.
func (r *Result) extractSEA(p, dir, location string, depth int) (int, error) {
	f, err := os.Open(p)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	head := make([]byte, 64)
	_, _ = f.ReadAt(head, 0)
	region, ok := seaRegion(f, st.Size(), head)
	if !ok {
		return 0, errors.New("no NODE_SEA_BLOB note, section or resource")
	}
	b, ok := findSEA(f, st.Size(), region)
	if !ok {
		return 0, errors.New("NODE_SEA_BLOB holds no consistent blob")
	}
	n := 0
	write := func(name string, s seaSpan) error {
		ok, err := r.writeMember(dir, location, name, s.n, depth, io.NewSectionReader(f, s.off, s.n))
		if ok {
			n++
		}
		return err
	}
	main := path.Base(strings.ReplaceAll(b.codePath, "\\", "/"))
	if b.flags&seaUseSnapshot != 0 {
		main = "sea-snapshot.blob" // a V8 startup snapshot, not source
	} else if main == "" || main == "." || main == "/" {
		main = "sea-main.js"
	}
	if err := write(main, b.main); err != nil {
		return n, err
	}
	for _, a := range b.assets {
		if err := write("assets/"+a.key, a.data); err != nil {
			return n, err
		}
	}
	if n == 0 {
		return 0, fmt.Errorf("SEA blob at %d: nothing to write", b.off)
	}
	return n, nil
}
