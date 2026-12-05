package unpack

import (
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"io"
	"os"

	"github.com/klauspost/compress/zstd"
	"github.com/pierrec/lz4/v4"
	"github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

// Linux kernel images keep the kernel compressed behind a small decompressor, so the
// version banner ("Linux version 6.1.76 ...") is not in the file as stored. x86
// bzImage (also the EFI-stub vmlinuz) and 32-bit ARM zImage are recognised by their
// headers; the compressed kernel inside is found by its stream magic, decompressed
// (never executed) and written as a member named vmlinux, where the fingerprint
// layer reads the banner. 64-bit ARM Image files are not compressed and need nothing.

const maxKernelImage = 128 << 20

// kernelImage reports whether head is the start of an x86 bzImage or an ARM zImage.
func kernelImage(head []byte) bool {
	if len(head) > 0x206 && string(head[0x202:0x206]) == "HdrS" && (bytes.HasPrefix(head, []byte("MZ")) || (head[0x1fe] == 0x55 && head[0x1ff] == 0xaa)) {
		return true
	}
	return len(head) > 0x28 && binary.LittleEndian.Uint32(head[0x24:]) == 0x016f2818
}

var kernelMagics = []struct {
	kind  string
	magic []byte
}{
	{"gzip", []byte{0x1f, 0x8b, 0x08}},
	{"xz", []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}},
	{"zstd", []byte{0x28, 0xb5, 0x2f, 0xfd}},
	{"lz4", []byte{0x02, 0x21, 0x4c, 0x18}},
	{"bzip2", []byte("BZh91AY&SY")},
	{"lzma", []byte{0x5d, 0x00, 0x00}},
}

func (r *Result) extractKernel(p, dir, location string, depth int) (int, error) {
	f, err := os.Open(p)
	if err != nil {
		return 0, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxKernelImage))
	f.Close()
	if err != nil {
		return 0, err
	}
	limit := int64(1 << 30)
	if r.opts.MaxFileSize > 0 && r.opts.MaxFileSize < limit {
		limit = r.opts.MaxFileSize
	}
	type cand struct {
		kind string
		off  int
	}
	var cands []cand
	// bzImage: the setup header says where the compressed payload starts.
	if len(data) > 0x250 && string(data[0x202:0x206]) == "HdrS" {
		setup := int(data[0x1f1])
		if setup == 0 {
			setup = 4
		}
		off := (setup+1)*512 + int(binary.LittleEndian.Uint32(data[0x248:]))
		for _, m := range kernelMagics {
			if off >= 0 && off+len(m.magic) <= len(data) && bytes.HasPrefix(data[off:], m.magic) {
				cands = append(cands, cand{m.kind, off})
			}
		}
	}
	for _, m := range kernelMagics {
		for from, n := 0, 0; n < 8; {
			i := bytes.Index(data[from:], m.magic)
			if i < 0 {
				break
			}
			at := from + i
			from = at + 1
			// "5d 00 00" is common in code: keep only plausible LZMA headers (a
			// power-of-two dictionary, an unknown or sane uncompressed size)
			if m.kind == "lzma" && !lzmaHeaderPlausible(data[at:]) {
				continue
			}
			cands = append(cands, cand{m.kind, at})
			n++
		}
	}
	for _, c := range cands {
		out, err := decompressAt(c.kind, data[c.off:], limit)
		if err != nil && len(out) == 0 {
			continue
		}
		if !bytes.Contains(out, []byte("Linux version ")) {
			continue
		}
		ok, werr := r.writeMember(dir, location, "vmlinux", int64(len(out)), depth, bytes.NewReader(out))
		if ok {
			r.opts.Log("  " + location + ": kernel decompressed (" + c.kind + ")")
			return 1, werr
		}
		return 0, werr
	}
	return 0, errors.New("no compressed kernel found in the image")
}

// decompressAt decompresses one stream; a kernel payload is usually followed by
// other data, so an error after some output still returns that output.
func decompressAt(kind string, b []byte, limit int64) ([]byte, error) {
	var src io.Reader
	var err error
	in := bytes.NewReader(b)
	switch kind {
	case "gzip":
		var gz *gzip.Reader
		if gz, err = gzip.NewReader(in); err == nil {
			gz.Multistream(false)
			src = gz
		}
	case "xz":
		var xr *xz.Reader
		if xr, err = xz.NewReader(in); err == nil {
			xr.SingleStream = true
			src = xr
		}
	case "zstd":
		var zr *zstd.Decoder
		if zr, err = zstd.NewReader(in, zstd.WithDecoderMaxMemory(uint64(limit))); err == nil {
			defer zr.Close()
			src = zr
		}
	case "lz4":
		src = lz4.NewReader(in)
	case "bzip2":
		src = bzip2.NewReader(in)
	case "lzma":
		src, err = lzma.NewReader(in)
	}
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	_, err = io.Copy(&out, io.LimitReader(src, limit))
	return out.Bytes(), err
}

func lzmaHeaderPlausible(b []byte) bool {
	if len(b) < 13 || b[0] != 0x5d {
		return false
	}
	dict := binary.LittleEndian.Uint32(b[1:])
	if dict < 1<<16 || dict > 1<<30 || dict&(dict-1) != 0 {
		return false
	}
	size := binary.LittleEndian.Uint64(b[5:])
	return size == ^uint64(0) || (size > 1<<16 && size < 1<<30)
}
