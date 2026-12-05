package unpack

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cavaliergopher/cpio"
	"github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

func gz(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(b)
	w.Close()
	return buf.Bytes()
}

// runOn writes data as name, unpacks it and returns the result.
func runOn(t *testing.T, name string, data []byte) *Result {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := Run(p, Options{Root: filepath.Join(dir, "out"), Helpers: "none"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Cleanup)
	return r
}

// member returns the content of the extracted member whose location ends with suffix.
func member(t *testing.T, r *Result, suffix string) []byte {
	t.Helper()
	for _, e := range r.Entries {
		if strings.HasSuffix(e.Location, suffix) {
			b, err := os.ReadFile(e.Path)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
	}
	t.Fatalf("no member ending in %q; have %v; not inspected %v", suffix, locations(r), r.NotInspected)
	return nil
}

const banner = "Linux version 5.15.167 (builder@buildhost) #0 SMP"

func uimage(name string, comp byte, payload []byte) []byte {
	h := make([]byte, 64)
	binary.BigEndian.PutUint32(h, 0x27051956)
	binary.BigEndian.PutUint32(h[12:], uint32(len(payload)))
	h[28], h[29], h[30], h[31] = 5, 5, 2, comp // linux, mips, kernel
	copy(h[32:], name)
	return append(h, payload...)
}

func TestUImage(t *testing.T) {
	r := runOn(t, "fw.uimage", uimage("MIPS OpenWrt Linux-5.15.167", 1, gz(t, []byte(banner))))
	if got := member(t, r, "MIPS_OpenWrt_Linux-5.15.167"); string(got) != banner {
		t.Fatalf("payload %q", got)
	}
}

// fdtBuilder writes a minimal flattened device tree.
type fdtBuilder struct {
	st, strs bytes.Buffer
	names    map[string]int
}

func (b *fdtBuilder) u32(v uint32) { binary.Write(&b.st, binary.BigEndian, v) }
func (b *fdtBuilder) pad() {
	for b.st.Len()%4 != 0 {
		b.st.WriteByte(0)
	}
}
func (b *fdtBuilder) begin(name string) { b.u32(1); b.st.WriteString(name + "\x00"); b.pad() }
func (b *fdtBuilder) end()              { b.u32(2) }
func (b *fdtBuilder) prop(name string, v []byte) {
	if b.names == nil {
		b.names = map[string]int{}
	}
	off, ok := b.names[name]
	if !ok {
		off = b.strs.Len()
		b.names[name] = off
		b.strs.WriteString(name + "\x00")
	}
	b.u32(3)
	b.u32(uint32(len(v)))
	b.u32(uint32(off))
	b.st.Write(v)
	b.pad()
}
func (b *fdtBuilder) bytes() []byte {
	b.u32(9)
	hdr := make([]byte, 40)
	offStruct := 40
	offStrings := offStruct + b.st.Len()
	total := offStrings + b.strs.Len()
	binary.BigEndian.PutUint32(hdr, 0xd00dfeed)
	binary.BigEndian.PutUint32(hdr[4:], uint32(total))
	binary.BigEndian.PutUint32(hdr[8:], uint32(offStruct))
	binary.BigEndian.PutUint32(hdr[12:], uint32(offStrings))
	binary.BigEndian.PutUint32(hdr[20:], 17)
	return append(append(hdr, b.st.Bytes()...), b.strs.Bytes()...)
}

func TestFIT(t *testing.T) {
	var b fdtBuilder
	b.begin("")
	b.prop("description", []byte("OpenWrt FIT\x00"))
	b.begin("images")
	b.begin("kernel-1")
	b.prop("data", gz(t, []byte(banner)))
	b.prop("compression", []byte("gzip\x00"))
	b.end()
	b.end()
	b.end()
	r := runOn(t, "sysupgrade.itb", b.bytes())
	if got := member(t, r, "kernel-1"); string(got) != banner {
		t.Fatalf("kernel %q", got)
	}
}

func TestAndroidSparse(t *testing.T) {
	blk := 4096
	var buf bytes.Buffer
	hdr := make([]byte, 28)
	binary.LittleEndian.PutUint32(hdr, 0xed26ff3a)
	binary.LittleEndian.PutUint16(hdr[4:], 1)
	binary.LittleEndian.PutUint16(hdr[8:], 28)
	binary.LittleEndian.PutUint16(hdr[10:], 12)
	binary.LittleEndian.PutUint32(hdr[12:], uint32(blk))
	binary.LittleEndian.PutUint32(hdr[16:], 4) // blocks
	binary.LittleEndian.PutUint32(hdr[20:], 3) // chunks
	buf.Write(hdr)
	chunk := func(typ uint16, blocks int, body []byte) {
		c := make([]byte, 12)
		binary.LittleEndian.PutUint16(c, typ)
		binary.LittleEndian.PutUint32(c[4:], uint32(blocks))
		binary.LittleEndian.PutUint32(c[8:], uint32(12+len(body)))
		buf.Write(c)
		buf.Write(body)
	}
	raw := bytes.Repeat([]byte("A"), blk)
	chunk(0xCAC1, 1, raw)
	chunk(0xCAC3, 2, nil)
	chunk(0xCAC2, 1, []byte("abcd"))
	r := runOn(t, "system.img", buf.Bytes())
	got := member(t, r, "system.raw.img")
	if len(got) != 4*blk || !bytes.Equal(got[:blk], raw) || got[blk] != 0 || string(got[3*blk:3*blk+8]) != "abcdabcd" {
		t.Fatalf("sparse image: len %d", len(got))
	}
}

func TestAndroidBoot(t *testing.T) {
	page := 2048
	img := make([]byte, page)
	copy(img, "ANDROID!")
	kernel := []byte("Linux version 6.1.25-android14 (build@x) #1 SMP PREEMPT")
	ramdisk := gz(t, []byte("ramdisk"))
	binary.LittleEndian.PutUint32(img[8:], uint32(len(kernel)))
	binary.LittleEndian.PutUint32(img[16:], uint32(len(ramdisk)))
	binary.LittleEndian.PutUint32(img[36:], uint32(page))
	k := make([]byte, page)
	copy(k, kernel)
	img = append(append(img, k...), ramdisk...)
	r := runOn(t, "boot.img", img)
	if got := member(t, r, "boot.img!/kernel"); !bytes.Equal(got, kernel) {
		t.Fatalf("kernel %q", got)
	}
	member(t, r, "boot.img!/ramdisk")
}

func TestAndroidSuper(t *testing.T) {
	img := make([]byte, 64*1024)
	binary.LittleEndian.PutUint32(img[4096:], 0x616c4467)
	binary.LittleEndian.PutUint32(img[4096+40:], 4096) // metadata_max_size
	meta := img[4096*3:]
	binary.LittleEndian.PutUint32(meta, 0x414C5030)
	hdrSize := 128
	binary.LittleEndian.PutUint32(meta[8:], uint32(hdrSize))
	tables := meta[hdrSize:]
	// partitions table at 0 (one entry, 52 bytes), extents table at 52 (one entry, 24 bytes)
	binary.LittleEndian.PutUint32(meta[44:], 52+24)
	put := func(i, off, num, size int) {
		binary.LittleEndian.PutUint32(meta[80+12*i:], uint32(off))
		binary.LittleEndian.PutUint32(meta[84+12*i:], uint32(num))
		binary.LittleEndian.PutUint32(meta[88+12*i:], uint32(size))
	}
	put(0, 0, 1, 52)
	put(1, 52, 1, 24)
	copy(tables, "system_a")
	binary.LittleEndian.PutUint32(tables[40:], 0) // first extent
	binary.LittleEndian.PutUint32(tables[44:], 1) // one extent
	ext := tables[52:]
	binary.LittleEndian.PutUint64(ext, 2)        // 2 sectors
	binary.LittleEndian.PutUint64(ext[12:], 100) // at sector 100
	copy(img[100*512:], "PARTITION DATA")
	r := runOn(t, "super.img", img)
	if got := member(t, r, "system_a.img"); len(got) != 1024 || !bytes.HasPrefix(got, []byte("PARTITION DATA")) {
		t.Fatalf("partition %q", got[:20])
	}
}

func pbVarint(field int, v uint64) []byte {
	b := binary.AppendUvarint(nil, uint64(field)<<3)
	return binary.AppendUvarint(b, v)
}

func pbBytes(field int, d []byte) []byte {
	b := binary.AppendUvarint(nil, uint64(field)<<3|2)
	b = binary.AppendUvarint(b, uint64(len(d)))
	return append(b, d...)
}

func TestOTAPayload(t *testing.T) {
	block := 4096
	data := bytes.Repeat([]byte("B"), block)
	var xzb bytes.Buffer
	xw, _ := xz.NewWriter(&xzb)
	xw.Write(data)
	xw.Close()
	extent := append(pbVarint(1, 1), pbVarint(2, 1)...) // block 1, one block
	op := append(append(append(pbVarint(1, 8), pbVarint(2, 0)...), pbVarint(3, uint64(xzb.Len()))...), pbBytes(6, extent)...)
	part := append(append(pbBytes(1, []byte("vendor")), pbBytes(7, pbVarint(1, uint64(2*block)))...), pbBytes(8, op)...)
	man := append(pbVarint(3, uint64(block)), pbBytes(13, part)...)
	hdr := make([]byte, 24)
	copy(hdr, "CrAU")
	binary.BigEndian.PutUint64(hdr[4:], 2)
	binary.BigEndian.PutUint64(hdr[12:], uint64(len(man)))
	payload := append(append(hdr, man...), xzb.Bytes()...)
	r := runOn(t, "payload.bin", payload)
	got := member(t, r, "vendor.img")
	if len(got) != 2*block || !bytes.Equal(got[block:], data) || got[0] != 0 {
		t.Fatalf("partition len %d", len(got))
	}
}

func TestHexRecords(t *testing.T) {
	ihex := ":0400000048656C6C00\n:040004006F2C207700\n:00000001FF\n"
	r := runOn(t, "fw.hex", []byte(ihex))
	if got := member(t, r, "fw@0x0.bin"); string(got) != "Hello, w" {
		t.Fatalf("ihex %q", got)
	}
	srec := "S00600004844521B\nS1070000536F6D65E6\nS10700045245432188\nS9030000FC\n"
	r = runOn(t, "fw.s19", []byte(srec))
	if got := member(t, r, "fw@0x0.bin"); string(got) != "SomeREC!" {
		t.Fatalf("srec %q", got)
	}
}

func TestXarAndPbzx(t *testing.T) {
	// a pbzx payload holding a tiny cpio archive
	cpioData := cpioNewc(t, map[string]string{"usr/lib/libfoo.dylib": "OpenSSL 3.0.13 30 Jan 2024"})
	var xzb bytes.Buffer
	xw, _ := xz.NewWriter(&xzb)
	xw.Write(cpioData)
	xw.Close()
	var pbzx bytes.Buffer
	pbzx.WriteString("pbzx")
	binary.Write(&pbzx, binary.BigEndian, uint64(1<<24))
	binary.Write(&pbzx, binary.BigEndian, uint64(1<<24))
	binary.Write(&pbzx, binary.BigEndian, uint64(xzb.Len()))
	pbzx.Write(xzb.Bytes())
	heap := pbzx.Bytes()
	toc := fmt.Sprintf(`<?xml version="1.0"?><xar><toc><file id="1"><name>Foo.pkg</name><type>directory</type>`+
		`<file id="2"><name>Payload</name><type>file</type><data><offset>0</offset><length>%d</length><size>%d</size>`+
		`<encoding style="application/octet-stream"/></data></file></file></toc></xar>`, len(heap), len(heap))
	var zb bytes.Buffer
	zw := zlib.NewWriter(&zb)
	zw.Write([]byte(toc))
	zw.Close()
	hdr := make([]byte, 28)
	copy(hdr, "xar!")
	binary.BigEndian.PutUint16(hdr[4:], 28)
	binary.BigEndian.PutUint16(hdr[6:], 1)
	binary.BigEndian.PutUint64(hdr[8:], uint64(zb.Len()))
	binary.BigEndian.PutUint64(hdr[16:], uint64(len(toc)))
	pkg := append(append(hdr, zb.Bytes()...), heap...)
	r := runOn(t, "Foo.pkg", pkg)
	if got := member(t, r, "usr/lib/libfoo.dylib"); !bytes.Contains(got, []byte("OpenSSL 3.0.13")) {
		t.Fatalf("dylib %q", got)
	}
}

func TestShellArchive(t *testing.T) {
	inner := tarGz(t, map[string][]byte{"bin/tool": []byte("BusyBox v1.36.1 (x)")})
	script := "#!/bin/sh\n# This script was generated using Makeself 2.4.5\nMS_Printf() { :; }\noffset=`head -n 5 \"$1\" | wc -c | tr -d \" \"`\nexit 0\n"
	data := append([]byte(script), inner...)
	data = append(data, make([]byte, 70*1024)...) // makes the file large enough to be considered
	off, ok := shellArchiveOffset(data[:len(script)+10])
	if !ok || off != len(script) {
		t.Fatalf("offset %d %v want %d", off, ok, len(script))
	}
	r := runOn(t, "tool.run", data)
	member(t, r, "bin/tool")
}

func TestUPXAndEntropyLabels(t *testing.T) {
	elf := append([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1}, make([]byte, 200)...)
	elf = append(elf, []byte("UPX!....UPX0....")...)
	r := runOn(t, "packed", elf)
	found := false
	for _, n := range r.NotInspected {
		found = found || strings.Contains(n, "UPX")
	}
	if !found {
		t.Fatalf("UPX not labelled: %v", r.NotInspected)
	}
	// 4 MiB of noise named .bin: no filesystem, high entropy
	noise := make([]byte, 4<<20)
	x := uint32(2463534242)
	for i := range noise {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		noise[i] = byte(x)
	}
	r = runOn(t, "fw-enc.bin", noise)
	found = false
	for _, n := range r.NotInspected {
		found = found || strings.Contains(n, "encrypted")
	}
	if !found {
		t.Fatalf("encrypted image not labelled: %v", r.NotInspected)
	}
}

func FuzzParseFDT(f *testing.F) {
	var b fdtBuilder
	b.begin("")
	b.begin("images")
	b.prop("data", []byte("x"))
	b.end()
	b.end()
	f.Add(b.bytes())
	f.Fuzz(func(t *testing.T, data []byte) { parseFDT(data) })
}

func FuzzProtobuf(f *testing.F) {
	f.Add(append(pbVarint(3, 4096), pbBytes(13, pbBytes(1, []byte("system")))...))
	f.Fuzz(func(t *testing.T, data []byte) {
		pb(data, func(int, int, uint64, []byte) bool { return true })
	})
}

func FuzzNewImageFormats(f *testing.F) {
	f.Add([]byte("ANDROID!"), uint8(0))
	f.Fuzz(func(t *testing.T, data []byte, which uint8) {
		dir := t.TempDir()
		p := filepath.Join(dir, "in")
		os.WriteFile(p, data, 0o644)
		r := &Result{Root: dir, Formats: map[string]int{}, locations: map[string]string{}, opts: Options{MaxDepth: 2, MaxBytes: 1 << 26, MaxFiles: 100, MaxFileSize: 1 << 24, Log: func(string) {}}}
		out := filepath.Join(dir, "out")
		os.MkdirAll(out, 0o755)
		switch which % 8 {
		case 0:
			r.extractUImage(p, out, "x", 1)
		case 1:
			r.extractFIT(p, out, "x", 1)
		case 2:
			r.extractAndroidSparse(p, out, "x", 1)
		case 3:
			r.extractAndroidBoot(p, out, "x", 1)
		case 4:
			r.extractAndroidSuper(p, out, "x", 1)
		case 5:
			r.extractPayloadBin(p, out, "x", 1)
		case 6:
			r.extractXar(p, out, "x", 1)
		case 7:
			r.extractPbzx(p, out, "x", 1)
		}
	})
}

func cpioNewc(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var cp bytes.Buffer
	cw := cpio.NewWriter(&cp)
	for n, c := range files {
		cw.WriteHeader(&cpio.Header{Name: n, Mode: 0o644, Size: int64(len(c))})
		cw.Write([]byte(c))
	}
	cw.Close()
	return cp.Bytes()
}

func TestHelperSandbox(t *testing.T) {
	r := &Result{Helpers: map[string]string{"bwrap": "/usr/bin/bwrap"}}
	cmd := r.helperCommand(t.Context(), "/tmp/work", []string{"/tmp/in/a.cab"}, "/usr/bin/7z", "x", "a.cab")
	got := strings.Join(cmd.Args, " ")
	for _, want := range []string{"--ro-bind / /", "--tmpfs /tmp --ro-bind /tmp/in/a.cab /tmp/in/a.cab --bind /tmp/work /tmp/work", "--unshare-all", "-- /usr/bin/7z x a.cab"} {
		if !strings.Contains(got, want) {
			t.Errorf("sandbox args %q lack %q", got, want)
		}
	}
	t.Setenv("XENOLITH_SANDBOX", "off")
	if cmd := r.helperCommand(t.Context(), "/tmp/work", nil, "/usr/bin/7z"); cmd.Path != "/usr/bin/7z" {
		t.Errorf("sandbox off: %s", cmd.Path)
	}
}

func uefiSection(typ byte, body []byte) []byte {
	n := 4 + len(body)
	s := []byte{byte(n), byte(n >> 8), byte(n >> 16), typ}
	s = append(s, body...)
	for len(s)%4 != 0 {
		s = append(s, 0)
	}
	return s
}

func TestUEFIVolume(t *testing.T) {
	pe := append([]byte("MZ"), []byte(" fake driver: sbat,1,SBAT Version,sbat,1,https://x")...)
	ui := []byte{}
	for _, c := range "UsbBusDxe" {
		ui = append(ui, byte(c), 0)
	}
	ui = append(ui, 0, 0)
	// a second file whose PE sits in an LZMA GUID-defined section
	var lz bytes.Buffer
	lw, _ := lzmaWriter(&lz)
	lw.Write(uefiSection(0x10, pe))
	lw.Close()
	guided := append(append([]byte{}, lzmaSectionGUID...), 0, 0, 0, 0)
	binary.LittleEndian.PutUint16(guided[16:], uint16(4+20)) // data offset from the section start
	guided = append(guided, lz.Bytes()...)
	file := func(guidByte byte, secs ...[]byte) []byte {
		var body []byte
		for _, s := range secs {
			body = append(body, s...)
		}
		h := make([]byte, 24)
		h[0] = guidByte
		h[18] = 0x07 // driver
		n := 24 + len(body)
		h[20], h[21], h[22] = byte(n), byte(n>>8), byte(n>>16)
		f := append(h, body...)
		for len(f)%8 != 0 {
			f = append(f, 0xff)
		}
		return f
	}
	files := append(file(1, uefiSection(0x15, ui), uefiSection(0x10, pe)), file(2, uefiSection(0x02, guided))...)
	hdr := make([]byte, 72)
	total := len(hdr) + len(files)
	binary.LittleEndian.PutUint64(hdr[32:], uint64(total))
	copy(hdr[40:], "_FVH")
	binary.LittleEndian.PutUint16(hdr[48:], 72)
	fv := append(hdr, files...)
	r := runOn(t, "bios.fd", fv)
	if got := member(t, r, "UsbBusDxe.efi"); !bytes.Equal(got, pe) {
		t.Fatalf("driver %q", got)
	}
	member(t, r, "00000002-0000-0000-0000-000000000000.efi")
}

func lzmaWriter(w *bytes.Buffer) (*lzma.Writer, error) { return lzma.NewWriter(w) }

// TestHelperSandboxRuns runs a real program through bubblewrap, when it is
// installed, with its input and output under /tmp (where extraction trees live).
func TestHelperSandboxRuns(t *testing.T) {
	bw, err := exec.LookPath("bwrap")
	if err != nil {
		t.Skip("bubblewrap not installed")
	}
	if exec.Command(bw, "--ro-bind", "/", "/", "--unshare-all", "true").Run() != nil {
		t.Skip("bubblewrap cannot create namespaces here")
	}
	in := filepath.Join(t.TempDir(), "in.txt")
	os.WriteFile(in, []byte("hello"), 0o644)
	work := t.TempDir()
	r := &Result{Helpers: map[string]string{"bwrap": bw}}
	cmd := r.helperCommand(t.Context(), work, []string{in}, "/bin/sh", "-c", "cp "+in+" out.txt")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sandboxed helper failed: %v %s", err, out)
	}
	if b, err := os.ReadFile(filepath.Join(work, "out.txt")); err != nil || string(b) != "hello" {
		t.Fatalf("output %q %v", b, err)
	}
}
