package unpack

import (
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"compress/zlib"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/klauspost/compress/zstd"
	"github.com/pierrec/lz4/v4"
	"github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

// Firmware, Android and installer containers read in Go (Phase 8): U-Boot legacy and
// FIT images, Android sparse, boot, super (dynamic partitions) and OTA payload.bin
// images, Intel HEX and S-record files, macOS xar packages with pbzx payloads, and
// makeself/.run self-extracting shell archives. Each reader takes its offsets and
// sizes from the container's own header, checks them against the file, and writes
// members through the same limits as every other extractor. Nothing is executed.

// writeMemberWith creates a member whose content is written at chosen offsets
// (images assembled from extents or sparse chunks). size, the final size, is checked
// against the limits before anything is written.
func (r *Result) writeMemberWith(dir, container, name string, size int64, depth int, fill func(f *os.File) error) (bool, error) {
	clean, ok := safeName(name)
	if !ok {
		r.skip(container+"!/"+name, "unsafe member path")
		return false, nil
	}
	if size < 0 || size > r.opts.MaxFileSize {
		r.skip(container+"!/"+clean, fmt.Sprintf("member larger than %s", humanBytes(r.opts.MaxFileSize)))
		return false, nil
	}
	if r.files >= r.opts.MaxFiles {
		return false, fmt.Errorf("%w: more than %d files", errLimit, r.opts.MaxFiles)
	}
	if size > r.opts.MaxBytes-r.written {
		return false, fmt.Errorf("%w: more than %s extracted", errLimit, humanBytes(r.opts.MaxBytes))
	}
	dst := dir + "/" + clean
	if err := os.MkdirAll(path.Dir(dst), 0o755); err != nil {
		return false, err
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o644)
	if err != nil {
		return false, err
	}
	err = fill(f)
	if err == nil {
		err = f.Truncate(size)
	}
	f.Close()
	if err != nil {
		_ = os.Remove(dst)
		return false, err
	}
	r.written += size
	r.files++
	loc := container + "!/" + clean
	r.Entries = append(r.Entries, Entry{Path: dst, Location: loc, Size: size, Depth: depth})
	r.consider(dst, loc, size, depth)
	return true, nil
}

// decompressor returns a reader for one of the compression names firmware headers use.
func decompressor(kind string, src io.Reader) (io.Reader, func(), error) {
	noop := func() {}
	switch kind {
	case "", "none":
		return src, noop, nil
	case "gzip":
		gz, err := gzip.NewReader(src)
		if err != nil {
			return nil, noop, err
		}
		return gz, func() { gz.Close() }, nil
	case "bzip2":
		return bzip2.NewReader(src), noop, nil
	case "lzma":
		lr, err := lzma.NewReader(src)
		return lr, noop, err
	case "xz":
		xr, err := xz.NewReader(src)
		return xr, noop, err
	case "zstd":
		zr, err := zstd.NewReader(src)
		if err != nil {
			return nil, noop, err
		}
		return zr, zr.Close, nil
	case "lz4":
		return lz4.NewReader(src), noop, nil
	case "zlib":
		zr, err := zlib.NewReader(src)
		if err != nil {
			return nil, noop, err
		}
		return zr, func() { zr.Close() }, nil
	}
	return nil, noop, fmt.Errorf("%s compression is not supported", kind)
}

// writeDecompressed writes one member, decompressing it when kind says so; a payload
// that fails to decompress is written as stored, so the other layers still see it.
func (r *Result) writeDecompressed(dir, container, name, kind string, data []byte, depth int) (bool, error) {
	if kind != "" && kind != "none" {
		dr, done, err := decompressor(kind, bytes.NewReader(data))
		if err == nil {
			var out bytes.Buffer
			_, cerr := io.Copy(&out, io.LimitReader(dr, r.opts.MaxFileSize+1))
			done()
			if out.Len() > 0 && (cerr == nil || errors.Is(cerr, io.ErrUnexpectedEOF) || out.Len() > 1<<16) {
				return r.writeMember(dir, container, name, int64(out.Len()), depth, &out)
			}
		}
	}
	return r.writeMember(dir, container, name, int64(len(data)), depth, bytes.NewReader(data))
}

func readFileLimited(p string, limit int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit))
}

// ---------------------------------------------------------------- U-Boot legacy image

var uimageComp = map[byte]string{0: "none", 1: "gzip", 2: "bzip2", 3: "lzma", 5: "lz4", 6: "zstd"}

func isUImage(head []byte) bool {
	return len(head) >= 64 && binary.BigEndian.Uint32(head) == 0x27051956
}

func (r *Result) extractUImage(p, dir, location string, depth int) (int, error) {
	data, err := readFileLimited(p, 1<<30)
	if err != nil {
		return 0, err
	}
	if !isUImage(data) {
		return 0, errors.New("not a uImage")
	}
	size := int(binary.BigEndian.Uint32(data[12:]))
	typ, comp := data[30], data[31]
	name := strings.TrimRight(string(data[32:64]), "\x00")
	name = regexp.MustCompile(`[^\w.+-]+`).ReplaceAllString(name, "_")
	if name == "" {
		name = "image"
	}
	if 64+size > len(data) {
		size = len(data) - 64
	}
	kind, known := uimageComp[comp]
	if !known {
		kind = "none"
		r.skip(location, fmt.Sprintf("uImage: compression %d not supported; payload kept as stored", comp))
	}
	n := 0
	payload := data[64 : 64+size]
	if typ == 4 { // multi-file image: sizes, a zero word, then each image 4-byte aligned
		var sizes []int
		for off := 0; off+4 <= len(payload); off += 4 {
			s := int(binary.BigEndian.Uint32(payload[off:]))
			if s == 0 {
				payload = payload[off+4:]
				break
			}
			sizes = append(sizes, s)
			if len(sizes) > 64 {
				return 0, errors.New("uImage: too many parts")
			}
		}
		at := 0
		for i, s := range sizes {
			if at+s > len(payload) {
				break
			}
			if ok, err := r.writeDecompressed(dir, location, fmt.Sprintf("%s.part%d", name, i), kind, payload[at:at+s], depth); ok {
				n++
			} else if err != nil {
				return n, err
			}
			at += (s + 3) &^ 3
		}
	} else if ok, err := r.writeDecompressed(dir, location, name, kind, payload, depth); ok {
		n++
	} else if err != nil {
		return n, err
	}
	// sysupgrade images put the root filesystem after the kernel
	if rest := len(data) - (64 + size); rest > 4096 {
		if m, err := r.carveSquashfsAfter(p, int64(64+size), dir, location, depth); err == nil {
			n += m
		}
	}
	return n, nil
}

// carveSquashfsAfter carves squashfs filesystems from the part of p after skip.
func (r *Result) carveSquashfsAfter(p string, skip int64, dir, location string, depth int) (int, error) {
	f, err := os.Open(p)
	if err != nil {
		return 0, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return 0, err
	}
	offsets := findSquashfs(f, st.Size())
	f.Close()
	total := 0
	for _, off := range offsets {
		if off < skip {
			continue
		}
		sub := fmt.Sprintf("%s/squashfs-0x%x", dir, off)
		loc := fmt.Sprintf("%s!/squashfs@0x%x", location, off)
		if err := os.MkdirAll(sub, 0o755); err != nil {
			return total, err
		}
		r.locations[sub] = loc
		n, err := r.extractSquashfs(p, off, sub, loc, depth)
		total += n
		if err != nil {
			r.skip(loc, "squashfs: "+err.Error())
		}
	}
	return total, nil
}

// ---------------------------------------------------------------- FIT (flattened image tree)

func isFDT(head []byte) bool { return len(head) >= 40 && binary.BigEndian.Uint32(head) == 0xd00dfeed }

type fdtNode struct {
	name     string
	props    map[string][]byte
	children []*fdtNode
}

// parseFDT reads a flattened device tree (the format of FIT images and .dtb files).
func parseFDT(data []byte) (*fdtNode, int, error) {
	if !isFDT(data) {
		return nil, 0, errors.New("not a device tree")
	}
	total := int(binary.BigEndian.Uint32(data[4:]))
	offStruct, offStrings := int(binary.BigEndian.Uint32(data[8:])), int(binary.BigEndian.Uint32(data[12:]))
	if total > len(data) || offStruct >= total || offStrings >= total {
		return nil, 0, errors.New("device tree header out of range")
	}
	strs := data[offStrings:total]
	pos := offStruct
	u32 := func() (uint32, bool) {
		if pos+4 > total {
			return 0, false
		}
		v := binary.BigEndian.Uint32(data[pos:])
		pos += 4
		return v, true
	}
	root := &fdtNode{props: map[string][]byte{}}
	stack := []*fdtNode{}
	var cur *fdtNode
	for steps := 0; steps < 1<<20; steps++ {
		tok, ok := u32()
		if !ok {
			return nil, 0, errors.New("device tree truncated")
		}
		switch tok {
		case 1: // FDT_BEGIN_NODE
			end := bytes.IndexByte(data[pos:total], 0)
			if end < 0 {
				return nil, 0, errors.New("device tree: unterminated node name")
			}
			n := &fdtNode{name: string(data[pos : pos+end]), props: map[string][]byte{}}
			pos += (end + 4) &^ 3
			if cur == nil {
				root = n
			} else {
				cur.children = append(cur.children, n)
				stack = append(stack, cur)
			}
			cur = n
		case 2: // FDT_END_NODE
			if len(stack) == 0 {
				cur = nil
				continue
			}
			cur, stack = stack[len(stack)-1], stack[:len(stack)-1]
		case 3: // FDT_PROP
			l, ok1 := u32()
			nameOff, ok2 := u32()
			if !ok1 || !ok2 || pos+int(l) > total || int(nameOff) >= len(strs) || cur == nil {
				return nil, 0, errors.New("device tree: bad property")
			}
			end := bytes.IndexByte(strs[nameOff:], 0)
			if end < 0 {
				return nil, 0, errors.New("device tree: bad property name")
			}
			cur.props[string(strs[nameOff:int(nameOff)+end])] = data[pos : pos+int(l)]
			pos += (int(l) + 3) &^ 3
		case 4: // FDT_NOP
		case 9: // FDT_END
			return root, total, nil
		default:
			return nil, 0, fmt.Errorf("device tree: unknown token %d", tok)
		}
	}
	return nil, 0, errors.New("device tree too large")
}

func propString(b []byte) string { return strings.TrimRight(string(b), "\x00") }

func propU32(b []byte) (int, bool) {
	if len(b) != 4 {
		return 0, false
	}
	return int(binary.BigEndian.Uint32(b)), true
}

func (r *Result) extractFIT(p, dir, location string, depth int) (int, error) {
	data, err := readFileLimited(p, 1<<31)
	if err != nil {
		return 0, err
	}
	root, total, err := parseFDT(data)
	if err != nil {
		return 0, err
	}
	var images *fdtNode
	for _, c := range root.children {
		if c.name == "images" {
			images = c
		}
	}
	if images == nil {
		return 0, errors.New("device tree without /images (a .dtb, not a FIT image)")
	}
	n := 0
	external := (total + 3) &^ 3
	for _, img := range images.children {
		var payload []byte
		if d, ok := img.props["data"]; ok {
			payload = d
		} else if sz, ok := propU32(img.props["data-size"]); ok {
			start := -1
			if off, ok := propU32(img.props["data-offset"]); ok {
				start = external + off
			} else if pos, ok := propU32(img.props["data-position"]); ok {
				start = pos
			}
			if start < 0 || start+sz > len(data) {
				r.skip(location+"!/"+img.name, "FIT: external data out of range")
				continue
			}
			payload = data[start : start+sz]
		}
		if len(payload) == 0 {
			continue
		}
		comp := propString(img.props["compression"])
		if comp == "lzo" {
			r.skip(location+"!/"+img.name, "FIT: lzo compression not supported; kept as stored")
			comp = "none"
		}
		name := regexp.MustCompile(`[^\w.+@-]+`).ReplaceAllString(img.name, "_")
		if ok, err := r.writeDecompressed(dir, location, name, comp, payload, depth); ok {
			n++
		} else if err != nil {
			return n, err
		}
	}
	// OpenWrt appends the root filesystem after the FIT image (ipq40xx sysupgrade)
	if m, err := r.carveSquashfsAfter(p, int64(total), dir, location, depth); err == nil {
		n += m
	}
	if n == 0 {
		return 0, errors.New("FIT image with no payloads")
	}
	return n, nil
}

// ---------------------------------------------------------------- Android sparse image

func isAndroidSparse(head []byte) bool {
	return len(head) >= 28 && binary.LittleEndian.Uint32(head) == 0xed26ff3a
}

func (r *Result) extractAndroidSparse(p, dir, location string, depth int) (int, error) {
	f, err := os.Open(p)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	hdr := make([]byte, 28)
	if _, err := io.ReadFull(f, hdr); err != nil {
		return 0, err
	}
	fileHdr, chunkHdr := int64(binary.LittleEndian.Uint16(hdr[8:])), int64(binary.LittleEndian.Uint16(hdr[10:]))
	blk, totalBlks, chunks := int64(binary.LittleEndian.Uint32(hdr[12:])), int64(binary.LittleEndian.Uint32(hdr[16:])), int(binary.LittleEndian.Uint32(hdr[20:]))
	if blk == 0 || blk%4 != 0 || fileHdr < 28 || chunkHdr < 12 || totalBlks <= 0 || totalBlks > math.MaxInt64/blk {
		return 0, errors.New("android sparse: bad header")
	}
	size := totalBlks * blk
	name := strings.TrimSuffix(path.Base(location), ".img") + ".raw.img"
	ok, err := r.writeMemberWith(dir, location, name, size, depth, func(out *os.File) error {
		in := bufio.NewReaderSize(f, 1<<20)
		if _, err := f.Seek(fileHdr, io.SeekStart); err != nil {
			return err
		}
		in.Reset(f)
		var at int64
		ch := make([]byte, chunkHdr)
		for i := 0; i < chunks; i++ {
			if _, err := io.ReadFull(in, ch); err != nil {
				return fmt.Errorf("android sparse: chunk %d: %w", i, err)
			}
			typ, n := binary.LittleEndian.Uint16(ch), int64(binary.LittleEndian.Uint32(ch[4:]))
			body := int64(binary.LittleEndian.Uint32(ch[8:])) - chunkHdr
			length := n * blk
			if at+length > size || body < 0 {
				return errors.New("android sparse: chunk beyond the image")
			}
			switch typ {
			case 0xCAC1: // raw
				if body != length {
					return errors.New("android sparse: raw chunk size")
				}
				if _, err := out.Seek(at, io.SeekStart); err != nil {
					return err
				}
				if _, err := io.CopyN(out, in, length); err != nil {
					return err
				}
			case 0xCAC2: // fill
				fill := make([]byte, 4)
				if _, err := io.ReadFull(in, fill); err != nil {
					return err
				}
				if !bytes.Equal(fill, []byte{0, 0, 0, 0}) {
					if _, err := out.Seek(at, io.SeekStart); err != nil {
						return err
					}
					buf := bytes.Repeat(fill, int(min(length, 1<<20)/4))
					for left := length; left > 0; {
						w := min(left, int64(len(buf)))
						if _, err := out.Write(buf[:w]); err != nil {
							return err
						}
						left -= w
					}
				}
				if _, err := in.Discard(int(body - 4)); err != nil {
					return err
				}
			case 0xCAC3: // don't care: a hole
				if _, err := in.Discard(int(body)); err != nil {
					return err
				}
			case 0xCAC4: // crc32
				if _, err := in.Discard(int(body)); err != nil {
					return err
				}
				length = 0
			default:
				return fmt.Errorf("android sparse: unknown chunk type %#x", typ)
			}
			at += length
		}
		return nil
	})
	if ok {
		return 1, err
	}
	return 0, err
}

// ---------------------------------------------------------------- Android boot image

func (r *Result) extractAndroidBoot(p, dir, location string, depth int) (int, error) {
	data, err := readFileLimited(p, 512<<20)
	if err != nil {
		return 0, err
	}
	if len(data) < 1648 || string(data[:8]) != "ANDROID!" {
		return 0, errors.New("not an Android boot image")
	}
	hv := binary.LittleEndian.Uint32(data[40:])
	var page, kernel, ramdisk int
	if hv >= 3 {
		page, kernel, ramdisk = 4096, int(binary.LittleEndian.Uint32(data[8:])), int(binary.LittleEndian.Uint32(data[12:]))
	} else {
		page, kernel, ramdisk = int(binary.LittleEndian.Uint32(data[36:])), int(binary.LittleEndian.Uint32(data[8:])), int(binary.LittleEndian.Uint32(data[16:]))
	}
	if page < 512 || page > 1<<16 || page&(page-1) != 0 {
		return 0, errors.New("android boot: bad page size")
	}
	align := func(n int) int { return (n + page - 1) / page * page }
	n := 0
	at := page
	for _, part := range []struct {
		name string
		size int
	}{{"kernel", kernel}, {"ramdisk", ramdisk}} {
		if part.size > 0 && at+part.size <= len(data) {
			if ok, err := r.writeMember(dir, location, part.name, int64(part.size), depth, bytes.NewReader(data[at:at+part.size])); ok {
				n++
			} else if err != nil {
				return n, err
			}
		}
		at += align(part.size)
	}
	if n == 0 {
		return 0, errors.New("android boot: no kernel or ramdisk")
	}
	return n, nil
}

// ---------------------------------------------------------------- Android super image (dynamic partitions)

func isAndroidSuper(f io.ReaderAt) bool {
	b := make([]byte, 4)
	if _, err := f.ReadAt(b, 4096); err != nil {
		return false
	}
	return binary.LittleEndian.Uint32(b) == 0x616c4467
}

func (r *Result) extractAndroidSuper(p, dir, location string, depth int) (int, error) {
	f, err := os.Open(p)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	geo := make([]byte, 52)
	if _, err := f.ReadAt(geo, 4096); err != nil || binary.LittleEndian.Uint32(geo) != 0x616c4467 {
		return 0, errors.New("android super: no geometry")
	}
	maxMeta := int64(binary.LittleEndian.Uint32(geo[40:]))
	if maxMeta <= 0 || maxMeta > 1<<24 {
		return 0, errors.New("android super: bad geometry")
	}
	meta := make([]byte, maxMeta)
	if _, err := f.ReadAt(meta, 4096*3); err != nil && !errors.Is(err, io.EOF) {
		return 0, err
	}
	if binary.LittleEndian.Uint32(meta) != 0x414C5030 {
		return 0, errors.New("android super: no metadata header")
	}
	hdrSize := int(binary.LittleEndian.Uint32(meta[8:]))
	tableSize := int(binary.LittleEndian.Uint32(meta[44:]))
	desc := func(i int) (off, num, size int) {
		b := meta[80+12*i:]
		return int(binary.LittleEndian.Uint32(b)), int(binary.LittleEndian.Uint32(b[4:])), int(binary.LittleEndian.Uint32(b[8:]))
	}
	if hdrSize < 128 || hdrSize+tableSize > len(meta) {
		return 0, errors.New("android super: metadata out of range")
	}
	tables := meta[hdrSize : hdrSize+tableSize]
	pOff, pNum, pSize := desc(0)
	eOff, eNum, eSize := desc(1)
	if pSize < 52 || eSize < 24 || pOff+pNum*pSize > len(tables) || eOff+eNum*eSize > len(tables) {
		return 0, errors.New("android super: tables out of range")
	}
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	n := 0
	for i := 0; i < pNum; i++ {
		e := tables[pOff+i*pSize:]
		name := strings.TrimRight(string(e[:36]), "\x00")
		first, count := int(binary.LittleEndian.Uint32(e[40:])), int(binary.LittleEndian.Uint32(e[44:]))
		if name == "" || count == 0 || first+count > eNum {
			continue
		}
		type ext struct{ phys, n int64 }
		var exts []ext
		var size int64
		valid := true
		for j := first; j < first+count; j++ {
			x := tables[eOff+j*eSize:]
			sectors := int64(binary.LittleEndian.Uint64(x))
			typ := binary.LittleEndian.Uint32(x[8:])
			phys := int64(binary.LittleEndian.Uint64(x[12:]))
			if typ == 1 { // zero
				phys = -1
			} else if phys*512+sectors*512 > st.Size() {
				valid = false
			}
			exts = append(exts, ext{phys, sectors})
			size += sectors * 512
		}
		if !valid {
			r.skip(location+"!/"+name, "android super: extent beyond the image (a sparse super image needs the sparse layer first)")
			continue
		}
		ok, err := r.writeMemberWith(dir, location, name+".img", size, depth, func(out *os.File) error {
			var at int64
			for _, x := range exts {
				if x.phys >= 0 {
					if _, err := out.Seek(at, io.SeekStart); err != nil {
						return err
					}
					if _, err := io.Copy(out, io.NewSectionReader(f, x.phys*512, x.n*512)); err != nil {
						return err
					}
				}
				at += x.n * 512
			}
			return nil
		})
		if ok {
			n++
		} else if err != nil {
			return n, err
		}
	}
	if n == 0 {
		return 0, errors.New("android super: no partitions with data")
	}
	return n, nil
}

// ---------------------------------------------------------------- Android OTA payload.bin

// pb walks protobuf wire format: field number, wire type, and the value (varint or bytes).
func pb(b []byte, each func(field int, wire int, v uint64, data []byte) bool) error {
	for len(b) > 0 {
		key, n := binary.Uvarint(b)
		if n <= 0 {
			return errors.New("protobuf: bad key")
		}
		b = b[n:]
		field, wire := int(key>>3), int(key&7)
		switch wire {
		case 0:
			v, n := binary.Uvarint(b)
			if n <= 0 {
				return errors.New("protobuf: bad varint")
			}
			b = b[n:]
			if !each(field, wire, v, nil) {
				return nil
			}
		case 2:
			l, n := binary.Uvarint(b)
			if n <= 0 || uint64(len(b)-n) < l {
				return errors.New("protobuf: bad length")
			}
			if !each(field, wire, 0, b[n:n+int(l)]) {
				return nil
			}
			b = b[n+int(l):]
		case 1:
			if len(b) < 8 {
				return errors.New("protobuf: short fixed64")
			}
			b = b[8:]
		case 5:
			if len(b) < 4 {
				return errors.New("protobuf: short fixed32")
			}
			b = b[4:]
		default:
			return fmt.Errorf("protobuf: wire type %d", wire)
		}
	}
	return nil
}

type otaOp struct {
	typ          int
	offset, size uint64
	extents      [][2]uint64 // start block, block count
}

func (r *Result) extractPayloadBin(p, dir, location string, depth int) (int, error) {
	f, err := os.Open(p)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	hdr := make([]byte, 24)
	if _, err := io.ReadFull(f, hdr); err != nil || string(hdr[:4]) != "CrAU" {
		return 0, errors.New("not an OTA payload")
	}
	version := binary.BigEndian.Uint64(hdr[4:])
	manSize := binary.BigEndian.Uint64(hdr[12:])
	sigSize := uint64(binary.BigEndian.Uint32(hdr[20:]))
	headerLen := uint64(24)
	if version == 1 {
		headerLen, sigSize = 20, 0
	}
	if manSize == 0 || manSize > 64<<20 {
		return 0, errors.New("OTA payload: bad manifest size")
	}
	man := make([]byte, manSize)
	if _, err := f.ReadAt(man, int64(headerLen)); err != nil {
		return 0, err
	}
	dataStart := int64(headerLen + manSize + sigSize)
	block := uint64(4096)
	type part struct {
		name string
		size uint64
		ops  []otaOp
	}
	var parts []part
	err = pb(man, func(field, wire int, v uint64, data []byte) bool {
		switch {
		case field == 3 && wire == 0:
			block = v
		case field == 13 && wire == 2:
			var pt part
			_ = pb(data, func(f2, w2 int, v2 uint64, d2 []byte) bool {
				switch {
				case f2 == 1 && w2 == 2:
					pt.name = string(d2)
				case f2 == 7 && w2 == 2:
					_ = pb(d2, func(f3, w3 int, v3 uint64, _ []byte) bool {
						if f3 == 1 && w3 == 0 {
							pt.size = v3
						}
						return true
					})
				case f2 == 8 && w2 == 2:
					var op otaOp
					_ = pb(d2, func(f3, w3 int, v3 uint64, d3 []byte) bool {
						switch {
						case f3 == 1 && w3 == 0:
							op.typ = int(v3)
						case f3 == 2 && w3 == 0:
							op.offset = v3
						case f3 == 3 && w3 == 0:
							op.size = v3
						case f3 == 6 && w3 == 2:
							var e [2]uint64
							_ = pb(d3, func(f4, w4 int, v4 uint64, _ []byte) bool {
								if w4 == 0 && (f4 == 1 || f4 == 2) {
									e[f4-1] = v4
								}
								return true
							})
							op.extents = append(op.extents, e)
						}
						return true
					})
					pt.ops = append(pt.ops, op)
				}
				return true
			})
			parts = append(parts, pt)
		}
		return true
	})
	if err != nil {
		return 0, err
	}
	if block == 0 || block > 1<<20 {
		return 0, errors.New("OTA payload: bad block size")
	}
	n := 0
	for _, pt := range parts {
		if pt.name == "" || pt.size == 0 {
			continue
		}
		delta := false
		for _, op := range pt.ops {
			switch op.typ {
			case 0, 1, 6, 7, 8, 14: // REPLACE, REPLACE_BZ, ZERO, DISCARD, REPLACE_XZ, REPLACE_ZSTD
			default:
				delta = true
			}
		}
		if delta {
			r.skip(location+"!/"+pt.name, "OTA payload: incremental (delta) partition; needs the source build, not inspected")
			continue
		}
		ok, err := r.writeMemberWith(dir, location, pt.name+".img", int64(pt.size), depth, func(out *os.File) error {
			for _, op := range pt.ops {
				if op.typ == 6 || op.typ == 7 || len(op.extents) == 0 {
					continue
				}
				kind := map[int]string{0: "none", 1: "bzip2", 8: "xz", 14: "zstd"}[op.typ]
				src, done, err := decompressor(kind, io.NewSectionReader(f, dataStart+int64(op.offset), int64(op.size)))
				if err != nil {
					return err
				}
				for _, e := range op.extents {
					at, length := int64(e[0]*block), int64(e[1]*block)
					if uint64(at+length) > pt.size {
						done()
						return errors.New("OTA payload: extent beyond the partition")
					}
					if _, err := out.Seek(at, io.SeekStart); err != nil {
						done()
						return err
					}
					if _, err := io.CopyN(out, src, length); err != nil && !errors.Is(err, io.EOF) {
						done()
						return err
					}
				}
				done()
			}
			return nil
		})
		if ok {
			n++
		} else if err != nil {
			return n, err
		}
	}
	if n == 0 {
		return 0, errors.New("OTA payload: no full partitions")
	}
	return n, nil
}

// ---------------------------------------------------------------- Intel HEX and Motorola S-records

var hexLine = regexp.MustCompile(`^:[0-9A-Fa-f]{10,}$`)
var srecLine = regexp.MustCompile(`^S[0-9][0-9A-Fa-f]{6,}$`)

// isHexRecords reports whether the start of a text file is Intel HEX or S-records.
func isHexRecords(head []byte, base string) (string, bool) {
	ext := strings.ToLower(path.Ext(base))
	lines := strings.SplitN(strings.TrimSpace(string(head)), "\n", 9)
	if len(lines) < 3 {
		return "", false
	}
	lines = lines[:len(lines)-1] // the last one may be cut
	check := func(re *regexp.Regexp) bool {
		for _, l := range lines {
			if !re.MatchString(strings.TrimRight(l, "\r")) {
				return false
			}
		}
		return true
	}
	switch {
	case check(hexLine) && (ext == ".hex" || ext == ".ihex" || ext == ".ihx" || ext == ".mcs" || ext == ".a43" || ext == ""):
		return "ihex", true
	case check(srecLine) && (ext == ".srec" || ext == ".s19" || ext == ".s28" || ext == ".s37" || ext == ".mot" || ext == ".sx" || ext == ""):
		return "srec", true
	}
	return "", false
}

func (r *Result) extractHexRecords(kind, p, dir, location string, depth int) (int, error) {
	data, err := readFileLimited(p, 256<<20)
	if err != nil {
		return 0, err
	}
	type chunk struct {
		addr uint64
		b    []byte
	}
	var chunks []chunk
	var base uint64
	for _, raw := range strings.Split(string(data), "\n") {
		l := strings.TrimSpace(raw)
		if l == "" {
			continue
		}
		switch kind {
		case "ihex":
			if l[0] != ':' {
				return 0, errors.New("intel hex: bad line")
			}
			b, err := hex.DecodeString(l[1:])
			if err != nil || len(b) < 5 || int(b[0])+5 != len(b) {
				return 0, errors.New("intel hex: bad record")
			}
			addr, typ, payload := uint64(binary.BigEndian.Uint16(b[1:])), b[3], b[4:len(b)-1]
			switch typ {
			case 0:
				chunks = append(chunks, chunk{base + addr, payload})
			case 2:
				if len(payload) == 2 {
					base = uint64(binary.BigEndian.Uint16(payload)) << 4
				}
			case 4:
				if len(payload) == 2 {
					base = uint64(binary.BigEndian.Uint16(payload)) << 16
				}
			}
		case "srec":
			if len(l) < 4 || l[0] != 'S' {
				return 0, errors.New("s-record: bad line")
			}
			b, err := hex.DecodeString(l[2:])
			if err != nil || len(b) < 3 || int(b[0])+1 != len(b) {
				return 0, errors.New("s-record: bad record")
			}
			alen := map[byte]int{'1': 2, '2': 3, '3': 4}[l[1]]
			if alen == 0 || len(b) < 1+alen+1 {
				continue
			}
			var addr uint64
			for _, c := range b[1 : 1+alen] {
				addr = addr<<8 | uint64(c)
			}
			chunks = append(chunks, chunk{addr, b[1+alen : len(b)-1]})
		}
	}
	if len(chunks) == 0 {
		return 0, errors.New("no data records")
	}
	lo, hi := chunks[0].addr, uint64(0)
	for _, c := range chunks {
		lo = min(lo, c.addr)
		hi = max(hi, c.addr+uint64(len(c.b)))
	}
	if hi-lo > 512<<20 {
		return 0, errors.New("records span more than 512 MiB")
	}
	img := make([]byte, hi-lo)
	for _, c := range chunks {
		copy(img[c.addr-lo:], c.b)
	}
	name := strings.TrimSuffix(path.Base(location), path.Ext(location)) + fmt.Sprintf("@0x%x.bin", lo)
	if ok, err := r.writeMember(dir, location, name, int64(len(img)), depth, bytes.NewReader(img)); ok {
		return 1, err
	} else {
		return 0, err
	}
}

// ---------------------------------------------------------------- xar (macOS .pkg) and pbzx

type xarFile struct {
	Name  string    `xml:"name"`
	Type  string    `xml:"type"`
	Data  *xarData  `xml:"data"`
	Files []xarFile `xml:"file"`
}

type xarData struct {
	Offset   int64 `xml:"offset"`
	Length   int64 `xml:"length"`
	Size     int64 `xml:"size"`
	Encoding struct {
		Style string `xml:"style,attr"`
	} `xml:"encoding"`
}

func (r *Result) extractXar(p, dir, location string, depth int) (int, error) {
	f, err := os.Open(p)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	hdr := make([]byte, 28)
	if _, err := io.ReadFull(f, hdr); err != nil || string(hdr[:4]) != "xar!" {
		return 0, errors.New("not a xar archive")
	}
	hsize := int64(binary.BigEndian.Uint16(hdr[4:]))
	tocC, tocU := int64(binary.BigEndian.Uint64(hdr[8:])), int64(binary.BigEndian.Uint64(hdr[16:]))
	if tocC <= 0 || tocC > 64<<20 || tocU > 256<<20 {
		return 0, errors.New("xar: bad table of contents size")
	}
	zr, err := zlib.NewReader(io.NewSectionReader(f, hsize, tocC))
	if err != nil {
		return 0, err
	}
	var toc struct {
		Files []xarFile `xml:"toc>file"`
	}
	if err := xml.NewDecoder(io.LimitReader(zr, tocU+1)).Decode(&toc); err != nil {
		return 0, fmt.Errorf("xar: table of contents: %w", err)
	}
	heap := hsize + tocC
	n := 0
	var walk func(prefix string, files []xarFile) error
	walk = func(prefix string, files []xarFile) error {
		for _, fl := range files {
			name := path.Join(prefix, fl.Name)
			if fl.Type == "directory" {
				if err := walk(name, fl.Files); err != nil {
					return err
				}
				continue
			}
			if fl.Type != "file" || fl.Data == nil || fl.Data.Length < 0 {
				continue
			}
			src := io.Reader(io.NewSectionReader(f, heap+fl.Data.Offset, fl.Data.Length))
			done := func() {}
			switch fl.Data.Encoding.Style {
			case "application/x-gzip": // zlib streams, despite the name
				src, done, err = decompressor("zlib", src)
			case "application/x-bzip2":
				src, done, err = decompressor("bzip2", src)
			case "application/x-xz":
				src, done, err = decompressor("xz", src)
			}
			if err != nil {
				r.skip(location+"!/"+name, "xar: "+err.Error())
				continue
			}
			ok, werr := r.writeMember(dir, location, name, fl.Data.Size, depth, src)
			done()
			if ok {
				n++
			} else if werr != nil {
				return werr
			}
		}
		return nil
	}
	if err := walk("", toc.Files); err != nil {
		return n, err
	}
	return n, nil
}

// extractPbzx decodes Apple's pbzx stream (the Payload of macOS packages): chunks of
// xz-compressed or stored data that together are a cpio archive.
func (r *Result) extractPbzx(p, dir, location string, depth int) (int, error) {
	f, err := os.Open(p)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	in := bufio.NewReader(f)
	hdr := make([]byte, 12)
	if _, err := io.ReadFull(in, hdr); err != nil || string(hdr[:4]) != "pbzx" {
		return 0, errors.New("not a pbzx stream")
	}
	pr, pw := io.Pipe()
	go func() {
		var err error
		defer func() { pw.CloseWithError(err) }()
		ch := make([]byte, 16)
		for {
			if _, err = io.ReadFull(in, ch); err != nil {
				if errors.Is(err, io.EOF) {
					err = nil
				}
				return
			}
			size := int64(binary.BigEndian.Uint64(ch[8:]))
			if size <= 0 || size > 1<<30 {
				err = errors.New("pbzx: bad chunk size")
				return
			}
			body := io.LimitReader(in, size)
			peek, _ := in.Peek(6)
			if bytes.Equal(peek, []byte{0xfd, '7', 'z', 'X', 'Z', 0}) {
				var xr *xz.Reader
				if xr, err = xz.NewReader(body); err != nil {
					return
				}
				if _, err = io.Copy(pw, xr); err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, body)
			} else if _, err = io.Copy(pw, body); err != nil {
				return
			}
		}
	}()
	name := strings.TrimSuffix(path.Base(location), path.Ext(location)) + ".cpio"
	ok, err := r.writeMember(dir, location, name, -1, depth, pr)
	pr.Close()
	if ok {
		return 1, err
	}
	return 0, err
}

// ---------------------------------------------------------------- makeself and other .run archives

var makeselfSkip = regexp.MustCompile(`(?:head|sed) -n ['"]?\+?(\d+)`)

// shellArchiveOffset finds where the archive starts in a self-extracting shell
// script: makeself records the number of script lines; other .run installers mark
// the boundary with a line such as __ARCHIVE_BELOW__.
func shellArchiveOffset(head []byte) (int, bool) {
	if !bytes.HasPrefix(head, []byte("#!")) {
		return 0, false
	}
	if bytes.Contains(head, []byte("makeself")) || bytes.Contains(head, []byte("MS_Printf")) {
		if m := makeselfSkip.FindSubmatch(head); m != nil {
			lines, err := strconv.Atoi(string(m[1]))
			if err == nil && lines > 0 && lines < 100000 {
				at := 0
				for i := 0; i < lines; i++ {
					j := bytes.IndexByte(head[at:], '\n')
					if j < 0 {
						return 0, false
					}
					at += j + 1
				}
				return at, true
			}
		}
	}
	for _, marker := range []string{"__ARCHIVE_BELOW__\n", "__ARCHIVE__\n", "__PAYLOAD_BELOW__\n", "__BIN_START__\n"} {
		// the marker as a line of its own, not the script's reference to it
		if i := bytes.LastIndex(head, []byte("\n"+marker)); i >= 0 {
			return i + 1 + len(marker), true
		}
	}
	return 0, false
}

func (r *Result) extractShellArchive(p, dir, location string, depth int) (int, error) {
	f, err := os.Open(p)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	head := make([]byte, 256<<10)
	n, _ := io.ReadFull(f, head)
	off, ok := shellArchiveOffset(head[:n])
	if !ok {
		return 0, errors.New("no archive boundary in the script")
	}
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	name := strings.TrimSuffix(path.Base(location), path.Ext(location)) + ".payload"
	if okw, err := r.writeMember(dir, location, name, st.Size()-int64(off), depth, io.NewSectionReader(f, int64(off), st.Size()-int64(off))); okw {
		return 1, err
	} else {
		return 0, err
	}
}

// ---------------------------------------------------------------- what is labelled, not opened

// upxPacked: UPX keeps its magic and section names in the first kilobytes.
func upxPacked(head []byte) bool {
	h := head
	if len(h) > 4096 {
		h = h[:4096]
	}
	return bytes.Contains(h, []byte("UPX!")) && (bytes.Contains(h, []byte("UPX0")) || bytes.Contains(h, []byte("UPX1")) || bytes.HasPrefix(h, []byte{0x7f, 'E', 'L', 'F'}))
}

// entropyProfile measures the Shannon entropy of the first blocks of a file. Firmware
// that is encrypted, or compressed by an unknown method, sits near 8 bits per byte
// throughout; the report says so instead of guessing at its content.
func entropyProfile(p string) (float64, bool) {
	f, err := os.Open(p)
	if err != nil {
		return 0, false
	}
	defer f.Close()
	buf := make([]byte, 64<<10)
	var sum float64
	blocks := 0
	for blocks < 16 {
		n, err := io.ReadFull(f, buf)
		if n < 4096 {
			break
		}
		var counts [256]int
		for _, c := range buf[:n] {
			counts[c]++
		}
		e := 0.0
		for _, c := range counts {
			if c > 0 {
				q := float64(c) / float64(n)
				e -= q * math.Log2(q)
			}
		}
		sum += e
		blocks++
		if err != nil {
			break
		}
	}
	if blocks == 0 {
		return 0, false
	}
	return sum / float64(blocks), true
}
