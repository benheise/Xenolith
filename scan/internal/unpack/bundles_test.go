package unpack

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"encoding/binary"
	"strings"
	"testing"
)

// fakeELF is enough of an ELF header for sniff to treat the file as an executable.
func fakeELF(size int) []byte {
	b := make([]byte, size)
	copy(b, "\x7fELF\x02\x01\x01")
	return b
}

func zl(b []byte) []byte {
	var buf bytes.Buffer
	w := zlib.NewWriter(&buf)
	w.Write(b)
	w.Close()
	return buf.Bytes()
}

// pyiBuild appends a PyInstaller 2.1+ CArchive (members, TOC, cookie) to host.
func pyiBuild(host []byte, members []struct {
	name     string
	typ      byte
	data     []byte
	compress bool
}, trailer int) []byte {
	var pkg, toc bytes.Buffer
	for _, m := range members {
		stored := m.data
		flag := byte(0)
		if m.compress {
			stored, flag = zl(m.data), 1
		}
		pos := pkg.Len()
		pkg.Write(stored)
		name := append([]byte(m.name), 0, 0, 0)
		entry := make([]byte, 18, 18+len(name))
		binary.BigEndian.PutUint32(entry[0:], uint32(18+len(name)))
		binary.BigEndian.PutUint32(entry[4:], uint32(pos))
		binary.BigEndian.PutUint32(entry[8:], uint32(len(stored)))
		binary.BigEndian.PutUint32(entry[12:], uint32(len(m.data)))
		entry[16], entry[17] = flag, m.typ
		toc.Write(append(entry, name...))
	}
	tocPos := pkg.Len()
	pkg.Write(toc.Bytes())
	cookie := make([]byte, pyiCookie21)
	copy(cookie, pyiMagic)
	binary.BigEndian.PutUint32(cookie[8:], uint32(pkg.Len()+len(cookie)))
	binary.BigEndian.PutUint32(cookie[12:], uint32(tocPos))
	binary.BigEndian.PutUint32(cookie[16:], uint32(toc.Len()))
	binary.BigEndian.PutUint32(cookie[20:], 311)
	copy(cookie[24:], "libpython3.11.so.1.0")
	out := append(append(append([]byte{}, host...), pkg.Bytes()...), cookie...)
	return append(out, make([]byte, trailer)...) // section headers or a signature after the archive
}

func TestPyInstaller(t *testing.T) {
	ssl := []byte("OpenSSL 3.0.13 30 Jan 2024\x00")
	meta := []byte("Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\n")
	data := pyiBuild(fakeELF(80<<10), []struct {
		name     string
		typ      byte
		data     []byte
		compress bool
	}{
		{"pyi-runtime-tmpdir", 'o', nil, false},
		{"libcrypto.so.3", 'b', ssl, true},
		{"requests-2.31.0.dist-info/METADATA", 'x', meta, false},
		{"app", 's', []byte("marshalled code"), true},
		{"../../etc/passwd", 'x', []byte("x"), false},
	}, 3000)
	r := runOn(t, "app", data)
	if got := member(t, r, "app!/libcrypto.so.3"); !bytes.Equal(got, ssl) {
		t.Errorf("libcrypto: %q", got)
	}
	if got := member(t, r, "app!/requests-2.31.0.dist-info/METADATA"); !bytes.Equal(got, meta) {
		t.Errorf("METADATA: %q", got)
	}
	member(t, r, "app!/app.pyc")
	if r.Formats["pyinstaller"] != 1 {
		t.Errorf("formats %v", r.Formats)
	}
	for _, e := range r.Entries {
		if bytes.Contains([]byte(e.Location), []byte("passwd")) {
			t.Errorf("traversal member written: %s", e.Location)
		}
	}
	// The bootloader alone carries the magic as a constant: not an archive.
	boot := fakeELF(80 << 10)
	copy(boot[40000:], append(append([]byte{}, pyiMagic...), 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 1, 0, 0, 0, 40))
	if r := runOn(t, "run", boot); len(r.Containers) != 0 {
		t.Errorf("bootloader opened as an archive: %v", r.Containers)
	}
}

// dotnetBuild makes a host with the bundle marker, appends the members and a
// version-6 (or 1) manifest, and writes the header offset in front of the marker.
func dotnetBuild(major uint32, files map[string][]byte, compress map[string]bool) []byte {
	host := make([]byte, 0, 200<<10)
	host = append(host, "MZ"...)
	host = append(host, make([]byte, 70<<10)...)
	markerAt := len(host) + 8
	host = append(host, make([]byte, 8)...)
	host = append(host, dotnetBundleSignature...)
	host = append(host, make([]byte, 30<<10)...)
	type ent struct {
		off, size, csize int64
		name             string
	}
	var ents []ent
	body := append([]byte{}, host...)
	for _, name := range []string{"App.dll", "App.deps.json", "libSystem.Native.so"} {
		data, ok := files[name]
		if !ok {
			continue
		}
		stored, csize := data, int64(0)
		if compress[name] {
			var buf bytes.Buffer
			w, _ := flate.NewWriter(&buf, flate.BestCompression)
			w.Write(data)
			w.Close()
			stored, csize = buf.Bytes(), int64(buf.Len())
		}
		ents = append(ents, ent{int64(len(body)), int64(len(data)), csize, name})
		body = append(body, stored...)
	}
	hdr := int64(len(body))
	var m bytes.Buffer
	w32 := func(v uint32) { binary.Write(&m, binary.LittleEndian, v) }
	w64 := func(v int64) { binary.Write(&m, binary.LittleEndian, v) }
	str := func(s string) { m.WriteByte(byte(len(s))); m.WriteString(s) }
	w32(major)
	w32(0)
	w32(uint32(len(ents)))
	str("AbCdEfGh")
	if major >= 2 {
		for i := 0; i < 5; i++ {
			w64(0)
		}
	}
	for _, e := range ents {
		w64(e.off)
		w64(e.size)
		if major >= 6 {
			w64(e.csize)
		}
		m.WriteByte(1)
		str(e.name)
	}
	body = append(body, m.Bytes()...)
	binary.LittleEndian.PutUint64(body[markerAt-8:], uint64(hdr))
	return body
}

func TestDotnetBundle(t *testing.T) {
	deps := []byte(`{"libraries":{"Newtonsoft.Json/13.0.1":{"type":"package"}}}`)
	dll := append([]byte("MZ"), bytes.Repeat([]byte{0x90}, 5000)...)
	for _, major := range []uint32{1, 2, 6} {
		data := dotnetBuild(major, map[string][]byte{"App.dll": dll, "App.deps.json": deps, "libSystem.Native.so": []byte("\x7fELF native")},
			map[string]bool{"App.deps.json": major >= 6, "App.dll": major >= 6})
		r := runOn(t, "App.exe", data)
		if got := member(t, r, "App.exe!/App.deps.json"); !bytes.Equal(got, deps) {
			t.Errorf("v%d deps.json: %q", major, got)
		}
		if got := member(t, r, "App.exe!/App.dll"); !bytes.Equal(got, dll) {
			t.Errorf("v%d App.dll: %d bytes", major, len(got))
		}
		if r.Formats["dotnetbundle"] != 1 {
			t.Errorf("v%d formats %v", major, r.Formats)
		}
	}
	// An apphost that was never bundled (zero offset), and a tool carrying the
	// signature as data with junk in front: neither is opened.
	plain := dotnetBuild(6, nil, nil)
	at := bytes.Index(plain, dotnetBundleSignature)
	binary.LittleEndian.PutUint64(plain[at-8:], 0)
	if r := runOn(t, "apphost.exe", plain); len(r.Containers) != 0 {
		t.Errorf("unbundled apphost opened: %v", r.Containers)
	}
	binary.LittleEndian.PutUint64(plain[at-8:], 1234)
	if r := runOn(t, "Microsoft.NET.HostModel.dll", plain); len(r.Containers) != 0 {
		t.Errorf("signature constant opened as a bundle: %v %v", r.Containers, r.NotInspected)
	}
}

func FuzzAppBundles(f *testing.F) {
	f.Add(pyiBuild(fakeELF(70<<10), nil, 0))
	f.Add(dotnetBuild(6, map[string][]byte{"App.dll": []byte("MZ")}, nil))
	f.Add(seaHost(seaBuild(1|seaIncludeAssets, true, 8, "main.js", []byte("console.log(1)"), nil, [][2]string{{"a", "b"}}), true))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		r := runOn(t, "x.exe", data)
		_ = r
	})
}

// seaBuild makes a SEA blob: magic, flags, an optional exec-argv extension byte,
// then size_t-prefixed strings of the given width.
func seaBuild(flags uint32, extByte bool, width int, codePath string, main []byte, cache []byte, assets [][2]string) []byte {
	var b bytes.Buffer
	b.Write(seaMagic)
	binary.Write(&b, binary.LittleEndian, flags)
	if extByte {
		b.WriteByte(0)
	}
	str := func(s []byte) {
		if width == 8 {
			binary.Write(&b, binary.LittleEndian, uint64(len(s)))
		} else {
			binary.Write(&b, binary.LittleEndian, uint32(len(s)))
		}
		b.Write(s)
	}
	str([]byte(codePath))
	str(main)
	if flags&seaUseCodeCache != 0 {
		str(cache)
	}
	if flags&seaIncludeAssets != 0 {
		if width == 8 {
			binary.Write(&b, binary.LittleEndian, uint64(len(assets)))
		} else {
			binary.Write(&b, binary.LittleEndian, uint32(len(assets)))
		}
		for _, a := range assets {
			str([]byte(a[0]))
			str([]byte(a[1]))
		}
	}
	return b.Bytes()
}

// seaHost is a stand-in node binary: a minimal ELF64 whose one program header is a
// PT_NOTE holding the NODE_SEA_BLOB note (as postject writes it), and the magic as a
// code immediate (cmp eax, 0x143da20) elsewhere, which must not be taken for a blob.
func seaHost(blob []byte, injected bool) []byte {
	le := binary.LittleEndian
	img := make([]byte, 64+56)
	copy(img, "\x7fELF\x02\x01\x01")
	le.PutUint16(img[16:], 3)  // ET_DYN
	le.PutUint16(img[18:], 62) // EM_X86_64
	le.PutUint32(img[20:], 1)
	le.PutUint64(img[32:], 64) // phoff
	le.PutUint16(img[52:], 64)
	le.PutUint16(img[54:], 56)
	le.PutUint16(img[56:], 1)
	le.PutUint16(img[58:], 64)
	code := make([]byte, 100<<10)
	copy(code[20000:], []byte{0x3d, 0x20, 0xda, 0x43, 0x01, 0x75, 0x10})
	copy(code[30000:], "NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2:0")
	img = append(img, code...)
	name := "NODE_SEA_BLOB\x00\x00\x00"
	if !injected {
		name = "GNU\x00"
	}
	note := make([]byte, 12)
	le.PutUint32(note, uint32(len(strings.TrimRight(name, "\x00"))+1))
	le.PutUint32(note[4:], uint32(len(blob)))
	note = append(append(note, name...), blob...)
	for len(note)%4 != 0 {
		note = append(note, 0)
	}
	ph := img[64:]
	le.PutUint32(ph, 4) // PT_NOTE
	le.PutUint64(ph[8:], uint64(len(img)))
	le.PutUint64(ph[32:], uint64(len(note)))
	return append(img, note...)
}

func TestNodeSEA(t *testing.T) {
	main := []byte("const x = require('lodash');\n/*! lodash 4.17.21 */\nconsole.log(x.VERSION);\n")
	for _, tc := range []struct {
		name   string
		ext    bool
		width  int
		flags  uint32
		assets [][2]string
	}{
		{"node22.20+, assets", true, 8, 1 | seaIncludeAssets, [][2]string{{"banner.txt", "Acme 3.1"}, {"vendor/lodash.min.js", "/*! lodash */"}}},
		{"node20, code cache", false, 8, 1 | seaUseCodeCache, nil},
		{"32-bit", true, 4, seaIncludeAssets, [][2]string{{"a.json", "{}"}}},
	} {
		blob := seaBuild(tc.flags, tc.ext, tc.width, "src/main.js", main, []byte{0xc0, 0xde, 0x00}, tc.assets)
		r := runOn(t, "app", seaHost(blob, true))
		if got := member(t, r, "app!/main.js"); !bytes.Equal(got, main) {
			t.Errorf("%s: main.js = %q", tc.name, got)
		}
		for _, a := range tc.assets {
			if got := member(t, r, "app!/assets/"+a[0]); string(got) != a[1] {
				t.Errorf("%s: asset %s = %q", tc.name, a[0], got)
			}
		}
		if r.Formats["nodesea"] != 1 {
			t.Errorf("%s: formats %v (%v)", tc.name, r.Formats, r.NotInspected)
		}
	}
	// a snapshot is written as a blob, not as a script
	blob := seaBuild(seaUseSnapshot, true, 8, "main.js", []byte{0x01, 0x02, 0x00, 0xff}, nil, nil)
	member(t, runOn(t, "app", seaHost(blob, true)), "app!/sea-snapshot.blob")
	// plain node (no NODE_SEA_BLOB note) is left alone
	if r := runOn(t, "node", seaHost(seaBuild(1, true, 8, "main.js", main, nil, nil), false)); len(r.Containers) != 0 {
		t.Errorf("plain node opened: %v", r.Containers)
	}
	// lengths that run past the end of the file are refused
	bad := seaBuild(1, true, 8, "main.js", main, nil, nil)
	binary.LittleEndian.PutUint64(bad[9+8+7:], 1<<40)
	if r := runOn(t, "app", seaHost(bad, true)); len(r.Entries) > 1 || r.Formats["nodesea"] != 0 {
		t.Errorf("inconsistent blob extracted: %v", locations(r))
	}
}

// seaPE is a minimal PE whose .rsrc section names the NODE_SEA_BLOB resource (UTF-16)
// and holds the blob.
func seaPE(blob []byte) []byte {
	le := binary.LittleEndian
	img := make([]byte, 0x200)
	copy(img, "MZ")
	le.PutUint32(img[0x3c:], 0x80)
	copy(img[0x80:], "PE\x00\x00")
	coff := img[0x84:]
	le.PutUint16(coff[0:], 0x8664) // machine
	le.PutUint16(coff[2:], 1)      // sections
	le.PutUint16(coff[16:], 0)     // no optional header
	sec := img[0x84+20:]
	copy(sec, ".rsrc\x00\x00\x00")
	rsrc := append(append(make([]byte, 64), utf16LE("NODE_SEA_BLOB")...), make([]byte, 6)...)
	rsrc = append(rsrc, blob...)
	le.PutUint32(sec[8:], uint32(len(rsrc)))  // virtual size
	le.PutUint32(sec[12:], 0x1000)            // virtual address
	le.PutUint32(sec[16:], uint32(len(rsrc))) // raw size
	le.PutUint32(sec[20:], 0x200)             // raw offset
	img = append(img, rsrc...)
	return append(img, make([]byte, 70<<10)...)
}

// seaMachO is a minimal 64-bit Mach-O with segment NODE_SEA, section __NODE_SEA_BLOB.
func seaMachO(blob []byte) []byte {
	le := binary.LittleEndian
	const cmdSize = 72 + 80
	img := make([]byte, 32+cmdSize)
	le.PutUint32(img, 0xfeedfacf)
	le.PutUint32(img[4:], 0x01000007) // x86_64
	le.PutUint32(img[12:], 2)         // MH_EXECUTE
	le.PutUint32(img[16:], 1)         // ncmds
	le.PutUint32(img[20:], cmdSize)
	c := img[32:]
	le.PutUint32(c, 0x19) // LC_SEGMENT_64
	le.PutUint32(c[4:], cmdSize)
	copy(c[8:], "NODE_SEA")
	off := uint64(4096)
	le.PutUint64(c[24:], 0x200000000) // vmaddr
	le.PutUint64(c[32:], uint64(len(blob)))
	le.PutUint64(c[40:], off)
	le.PutUint64(c[48:], uint64(len(blob)))
	le.PutUint32(c[64:], 1) // nsects
	s := c[72:]
	copy(s, "__NODE_SEA_BLOB")
	copy(s[16:], "NODE_SEA")
	le.PutUint64(s[32:], 0x200000000)
	le.PutUint64(s[40:], uint64(len(blob)))
	le.PutUint32(s[48:], uint32(off))
	img = append(img, make([]byte, int(off)-len(img))...)
	img = append(img, blob...)
	return append(img, make([]byte, 70<<10)...)
}

func TestNodeSEAContainers(t *testing.T) {
	main := []byte("console.log('acme');\n")
	blob := seaBuild(1, true, 8, "app.js", main, nil, nil)
	for name, img := range map[string][]byte{"app.exe": seaPE(blob), "app-macos": seaMachO(blob)} {
		r := runOn(t, name, img)
		if got := member(t, r, name+"!/app.js"); !bytes.Equal(got, main) {
			t.Errorf("%s: %q", name, got)
		}
	}
}
