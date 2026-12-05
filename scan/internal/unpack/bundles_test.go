package unpack

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"encoding/binary"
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
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		r := runOn(t, "x.exe", data)
		_ = r
	})
}
