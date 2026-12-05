package unpack

// Application bundles appended to (or embedded in) an executable: PyInstaller's
// CArchive and the .NET single-file bundle. Both formats carry a table of contents
// that gives each member's name, offset and size; the readers below take those from
// the file, check them against its size, and write the members through the usual
// limits. The executable itself stays in the tree and is scanned as well.

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// ---------------------------------------------------------------- PyInstaller

// pyiMagic opens the cookie at the end of a PyInstaller CArchive
// (PyInstaller/archive/writers.py, bootloader/src/pyi_archive.h).
var pyiMagic = []byte("MEI\x0c\x0b\x0a\x0b\x0e")

const (
	pyiCookie20 = 24      // magic, package length, TOC offset, TOC length, Python version
	pyiCookie21 = 24 + 64 // ... and the Python library name (PyInstaller 2.1 and later)
	pyiTail     = 256 << 10
)

type pyiArchive struct {
	start, tocPos, tocLen int64
}

// findPyInstaller looks for the CArchive cookie in the last 256 KiB of an
// executable: at the very end for Windows and macOS builds, a little before it
// (ahead of the section headers, or an Authenticode signature) for Linux builds,
// which keep the archive in a "pydata" section, and for signed ones.
func findPyInstaller(f *os.File, size int64) (pyiArchive, bool) {
	tail := int64(pyiTail)
	if tail > size {
		tail = size
	}
	buf := make([]byte, tail)
	if _, err := f.ReadAt(buf, size-tail); err != nil && !errors.Is(err, io.EOF) {
		return pyiArchive{}, false
	}
	at := bytes.LastIndex(buf, pyiMagic)
	if at < 0 || at+pyiCookie20 > len(buf) {
		return pyiArchive{}, false
	}
	cookiePos := size - tail + int64(at)
	c := buf[at:]
	cookieLen := int64(pyiCookie20)
	if len(c) >= pyiCookie21 && bytes.Contains(bytes.ToLower(c[24:pyiCookie21]), []byte("python")) {
		cookieLen = pyiCookie21
	}
	pkgLen := int64(binary.BigEndian.Uint32(c[8:]))
	toc := int64(binary.BigEndian.Uint32(c[12:]))
	tocLen := int64(binary.BigEndian.Uint32(c[16:]))
	start := cookiePos + cookieLen - pkgLen
	if start < 0 || toc < 0 || tocLen < 18 || start+toc+tocLen > cookiePos {
		return pyiArchive{}, false
	}
	// The bootloader itself carries the magic as a constant; a real archive's first
	// table-of-contents entry is well formed.
	var first [18]byte
	if _, err := f.ReadAt(first[:], start+toc); err != nil {
		return pyiArchive{}, false
	}
	if l := int64(binary.BigEndian.Uint32(first[:])); l < 18 || l > tocLen || first[16] > 1 {
		return pyiArchive{}, false
	}
	return pyiArchive{start: start, tocPos: start + toc, tocLen: tocLen}, true
}

// extractPyInstaller writes every member of the CArchive: the bundled shared
// libraries and Python runtime, data files (dist-info metadata included), the PYZ
// module archive as one file, and base_library.zip, which is opened in turn.
// Compressed members are zlib streams.
func (r *Result) extractPyInstaller(p, dir, location string, depth int) (int, error) {
	f, err := os.Open(p)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	a, ok := findPyInstaller(f, st.Size())
	if !ok {
		return 0, errors.New("no PyInstaller archive cookie")
	}
	if a.tocLen > 64<<20 {
		return 0, fmt.Errorf("table of contents of %d bytes", a.tocLen)
	}
	toc := make([]byte, a.tocLen)
	if _, err := f.ReadAt(toc, a.tocPos); err != nil {
		return 0, err
	}
	n := 0
	for pos := 0; pos+18 <= len(toc); {
		entryLen := int(binary.BigEndian.Uint32(toc[pos:]))
		if entryLen < 18 || pos+entryLen > len(toc) {
			return n, fmt.Errorf("bad table of contents entry at %d", pos)
		}
		e := toc[pos : pos+entryLen]
		pos += entryLen
		off := a.start + int64(binary.BigEndian.Uint32(e[4:]))
		csize := int64(binary.BigEndian.Uint32(e[8:]))
		usize := int64(binary.BigEndian.Uint32(e[12:]))
		compressed, typ := e[16] == 1, e[17]
		name := strings.TrimRight(string(e[18:]), "\x00")
		switch typ {
		case 'o', 'n': // run-time options; symbolic links (PyInstaller 6): no file content
			continue
		case 's', 'm', 'M':
			// entry-point scripts and modules: marshalled code objects
			name += ".pyc"
		}
		if name == "" || off < 0 || csize < 0 || off+csize > a.tocPos {
			r.skip(location+"!/"+name, "PyInstaller member outside the archive")
			continue
		}
		var src io.Reader = io.NewSectionReader(f, off, csize)
		size := csize
		if compressed {
			zr, err := zlib.NewReader(src)
			if err != nil {
				r.skip(location+"!/"+name, "PyInstaller member: "+err.Error())
				continue
			}
			src, size = io.LimitReader(zr, usize), usize
		}
		ok, err := r.writeMember(dir, location, name, size, depth, src)
		if err != nil {
			return n, err
		}
		if ok {
			n++
		}
	}
	return n, nil
}

// ---------------------------------------------------------------- .NET single-file

// dotnetBundleSignature is the SHA-256 of ".net core bundle". The .NET apphost
// carries it with an 8-byte bundle header offset in front, zero until the SDK
// bundles the application into the host (Microsoft.NET.HostModel HostWriter.cs).
var dotnetBundleSignature = []byte{
	0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
	0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae,
}

const dotnetSearchLimit = 64 << 20

// findDotnetBundle searches the host part of an executable for the bundle marker
// and returns the bundle header offset when the host carries a bundle.
func findDotnetBundle(f *os.File, size int64) (int64, bool) {
	const chunk = 1 << 20
	overlap := int64(len(dotnetBundleSignature) + 8)
	buf := make([]byte, chunk+overlap)
	for base := int64(0); base < size && base < dotnetSearchLimit; base += chunk {
		n, err := f.ReadAt(buf, base)
		if n <= 0 {
			return 0, false
		}
		data := buf[:n]
		for from := 0; ; {
			i := bytes.Index(data[from:], dotnetBundleSignature)
			if i < 0 {
				break
			}
			i += from
			if i >= 8 {
				hdr := int64(binary.LittleEndian.Uint64(data[i-8:]))
				if hdr > 0 && hdr < size && dotnetHeaderOK(f, hdr) {
					return hdr, true
				}
			}
			from = i + 1
		}
		if err != nil {
			return 0, false
		}
	}
	return 0, false
}

// dotnetHeaderOK checks the start of a bundle header: tools that write bundles
// (Microsoft.NET.HostModel) carry the signature too, with other bytes in front.
func dotnetHeaderOK(f *os.File, hdr int64) bool {
	var b [12]byte
	if _, err := f.ReadAt(b[:], hdr); err != nil {
		return false
	}
	major, minor := binary.LittleEndian.Uint32(b[0:]), binary.LittleEndian.Uint32(b[4:])
	count := int32(binary.LittleEndian.Uint32(b[8:]))
	return major >= 1 && major <= 64 && minor < 64 && count > 0 && count < 1<<20
}

// bundleReader reads the .NET BinaryWriter encoding the bundle manifest uses.
type bundleReader struct {
	b   []byte
	pos int
	err error
}

func (br *bundleReader) need(n int) []byte {
	if br.err != nil || n < 0 || br.pos+n > len(br.b) {
		br.err = errors.New("truncated bundle manifest")
		return make([]byte, max(n, 0))
	}
	s := br.b[br.pos : br.pos+n]
	br.pos += n
	return s
}

func (br *bundleReader) u32() uint32 { return binary.LittleEndian.Uint32(br.need(4)) }
func (br *bundleReader) i64() int64  { return int64(binary.LittleEndian.Uint64(br.need(8))) }
func (br *bundleReader) byte1() byte { return br.need(1)[0] }

// str reads a 7-bit-encoded length followed by UTF-8 bytes.
func (br *bundleReader) str() string {
	n, shift := 0, 0
	for i := 0; i < 5; i++ {
		c := br.byte1()
		n |= int(c&0x7f) << shift
		if c&0x80 == 0 {
			break
		}
		shift += 7
	}
	if n > 4096 {
		br.err = errors.New("bundle manifest string too long")
		return ""
	}
	return string(br.need(n))
}

// extractDotnetBundle writes the files of a .NET single-file bundle: the
// application's assemblies and native libraries, its .deps.json (which lists every
// NuGet package and version) and runtimeconfig.json. Members compressed by the
// SDK (bundle format 6 and later) are raw deflate streams.
func (r *Result) extractDotnetBundle(p, dir, location string, depth int) (int, error) {
	f, err := os.Open(p)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	size := st.Size()
	hdr, ok := findDotnetBundle(f, size)
	if !ok {
		return 0, errors.New("no .NET bundle marker")
	}
	// The manifest is small: a few hundred bytes per file.
	mlen := size - hdr
	if mlen > 16<<20 {
		mlen = 16 << 20
	}
	buf := make([]byte, mlen)
	if _, err := f.ReadAt(buf, hdr); err != nil && !errors.Is(err, io.EOF) {
		return 0, err
	}
	br := &bundleReader{b: buf}
	major := br.u32()
	_ = br.u32() // minor
	count := int(int32(br.u32()))
	_ = br.str() // bundle id
	if major >= 2 {
		for i := 0; i < 4; i++ {
			_ = br.i64() // deps.json and runtimeconfig.json offsets and sizes (also listed as files)
		}
		_ = br.i64() // flags
	}
	if br.err != nil || major < 1 || major > 64 || count < 0 || count > 1<<20 {
		return 0, fmt.Errorf("unrecognised .NET bundle header (version %d, %d files)", major, count)
	}
	n := 0
	for i := 0; i < count; i++ {
		off, length := br.i64(), br.i64()
		var csize int64
		if major >= 6 {
			csize = br.i64()
		}
		_ = br.byte1() // type: assembly, native binary, deps.json, runtimeconfig.json, symbols
		name := br.str()
		if br.err != nil {
			return n, br.err
		}
		stored := length
		if csize > 0 {
			stored = csize
		}
		if off <= 0 || stored < 0 || off+stored > hdr {
			r.skip(location+"!/"+name, ".NET bundle member outside the file")
			continue
		}
		var src io.Reader = io.NewSectionReader(f, off, stored)
		if csize > 0 {
			src = io.LimitReader(flate.NewReader(src), length)
		}
		ok, err := r.writeMember(dir, location, name, length, depth, src)
		if err != nil {
			return n, err
		}
		if ok {
			n++
		}
	}
	return n, nil
}

// sniffAppBundle checks an executable for an application bundle. Called for ELF,
// PE and Mach-O files only.
func sniffAppBundle(f *os.File, size int64) string {
	if size < 64<<10 {
		return ""
	}
	if _, ok := findPyInstaller(f, size); ok {
		return "pyinstaller"
	}
	if _, ok := findDotnetBundle(f, size); ok {
		return "dotnetbundle"
	}
	head := make([]byte, 64)
	if _, err := f.ReadAt(head, 0); err == nil {
		if _, ok := seaRegion(f, size, head); ok {
			return "nodesea"
		}
	}
	return ""
}
