package unpack

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf16"

	"github.com/ulikunitz/xz/lzma"
)

// UEFI firmware volumes (PI specification, volume 3): the containers of BIOS and BMC
// images, capsule updates and option ROMs. A volume holds files; a file holds
// sections; sections can be compressed (LZMA in a GUID-defined section) or hold a
// whole nested volume. Each driver or application comes out as <name>.efi (its PE32
// or TE section), named from its user-interface section, so the fingerprint layer
// reads its strings, exports and SBAT record. Tiano/EFI-compressed sections are
// listed as not inspected.

var lzmaSectionGUID = []byte{0x98, 0x58, 0x4e, 0xee, 0x14, 0x39, 0x59, 0x42, 0x9d, 0x6e, 0xdc, 0x7b, 0xd7, 0x94, 0x03, 0xcf}

const maxFV = 512 << 20

func isFirmwareVolume(head []byte) bool {
	return len(head) >= 56 && string(head[40:44]) == "_FVH"
}

func guidString(g []byte) string {
	if len(g) < 16 {
		return ""
	}
	return fmt.Sprintf("%08X-%04X-%04X-%X-%X", binary.LittleEndian.Uint32(g), binary.LittleEndian.Uint16(g[4:]),
		binary.LittleEndian.Uint16(g[6:]), g[8:10], g[10:16])
}

func u24(b []byte) int { return int(b[0]) | int(b[1])<<8 | int(b[2])<<16 }

// findVolumes lists the offsets of firmware volume headers in a blob (a capsule or a
// full flash image): "_FVH" at offset 40 of an 8-byte aligned header with a sane length.
func findVolumes(data []byte) []int {
	var out []int
	for from := 0; ; {
		i := bytes.Index(data[from:], []byte("_FVH"))
		if i < 0 {
			return out
		}
		at := from + i - 40
		from += i + 4
		if at < 0 || at%8 != 0 {
			continue
		}
		fvLen := binary.LittleEndian.Uint64(data[at+32:])
		hdrLen := int(binary.LittleEndian.Uint16(data[at+48:]))
		if fvLen < 64 || fvLen > maxFV || at+int(fvLen) > len(data) || hdrLen < 56 || hdrLen > 4096 {
			continue
		}
		out = append(out, at)
		from = at + int(fvLen)
	}
}

type uefiWalker struct {
	r        *Result
	dir      string
	location string
	depth    int
	n        int
	seen     map[string]int
	nest     int
}

func (r *Result) extractUEFI(p, dir, location string, depth int) (int, error) {
	data, err := readFileLimited(p, maxFV)
	if err != nil {
		return 0, err
	}
	vols := findVolumes(data)
	if len(vols) == 0 {
		return 0, errors.New("no firmware volume found")
	}
	w := &uefiWalker{r: r, dir: dir, location: location, depth: depth, seen: map[string]int{}}
	for _, at := range vols {
		if err := w.volume(data[at:], fmt.Sprintf("fv@0x%x", at)); err != nil {
			return w.n, err
		}
	}
	if w.n == 0 {
		return 0, errors.New("firmware volumes held no PE images")
	}
	return w.n, nil
}

func (w *uefiWalker) volume(fv []byte, prefix string) error {
	if w.nest > 8 {
		return errors.New("firmware volumes nested too deep")
	}
	w.nest++
	defer func() { w.nest-- }()
	if !isFirmwareVolume(fv) {
		return nil
	}
	fvLen := int(binary.LittleEndian.Uint64(fv[32:]))
	if fvLen > len(fv) {
		fvLen = len(fv)
	}
	off := int(binary.LittleEndian.Uint16(fv[48:]))
	if ext := int(binary.LittleEndian.Uint16(fv[52:])); ext != 0 && ext+20 <= fvLen {
		off = ext + int(binary.LittleEndian.Uint32(fv[ext+16:]))
	}
	for steps := 0; steps < 1<<16; steps++ {
		off = (off + 7) &^ 7
		if off+24 > fvLen {
			return nil
		}
		hdr := fv[off:]
		if bytes.Equal(hdr[:24], bytes.Repeat([]byte{0xff}, 24)) {
			return nil // free space
		}
		size, hlen := u24(hdr[20:]), 24
		if hdr[19]&0x01 != 0 && off+32 <= fvLen { // large file
			size, hlen = int(binary.LittleEndian.Uint64(hdr[24:])), 32
		}
		if size < hlen || off+size > fvLen {
			return nil
		}
		typ := hdr[18]
		if typ != 0xf0 { // pad files
			w.sections(fv[off+hlen:off+size], prefix, guidString(hdr[:16]))
		}
		off += size
	}
	return nil
}

func (w *uefiWalker) sections(b []byte, prefix, guid string) {
	name := ""
	var images [][]byte
	var walk func(b []byte, depth int)
	walk = func(b []byte, depth int) {
		if depth > 6 {
			return
		}
		for off := 0; off+4 <= len(b); {
			off = (off + 3) &^ 3
			if off+4 > len(b) {
				return
			}
			size, typ, hlen := u24(b[off:]), b[off+3], 4
			if size == 0xffffff && off+8 <= len(b) {
				size, hlen = int(binary.LittleEndian.Uint32(b[off+4:])), 8
			}
			if size < hlen || off+size > len(b) {
				return
			}
			body := b[off+hlen : off+size]
			switch typ {
			case 0x10, 0x12: // PE32, TE
				images = append(images, body)
			case 0x15: // user interface: UTF-16LE name
				if len(body) >= 2 {
					u := make([]uint16, 0, len(body)/2)
					for i := 0; i+1 < len(body); i += 2 {
						c := binary.LittleEndian.Uint16(body[i:])
						if c == 0 {
							break
						}
						u = append(u, c)
					}
					name = string(utf16.Decode(u))
				}
			case 0x02: // GUID-defined
				if len(body) >= 20 {
					dataOff := int(binary.LittleEndian.Uint16(body[16:])) - hlen
					if bytes.Equal(body[:16], lzmaSectionGUID) && dataOff >= 0 && dataOff < len(body) {
						if out, err := lzmaAlone(body[dataOff:]); err == nil {
							walk(out, depth+1)
						} else {
							w.r.skip(w.location+"!/"+prefix+"/"+guid, "UEFI: LZMA section: "+err.Error())
						}
					} else if dataOff >= 0 && dataOff < len(body) && binary.LittleEndian.Uint16(body[18:])&0x01 == 0 {
						walk(body[dataOff:], depth+1) // not processing-required: plain sections
					} else {
						w.r.skip(w.location+"!/"+prefix+"/"+guid, "UEFI: GUID-defined section "+guidString(body[:16])+" not supported")
					}
				}
			case 0x01: // compression
				if len(body) >= 5 {
					switch body[4] {
					case 0:
						walk(body[5:], depth+1)
					default:
						w.r.skip(w.location+"!/"+prefix+"/"+guid, "UEFI: EFI/Tiano-compressed section not supported")
					}
				}
			case 0x17: // nested firmware volume
				_ = w.volume(body, prefix+"/"+guid)
			}
			off += size
		}
	}
	walk(b, 0)
	if len(images) == 0 {
		return
	}
	base := safeComponentName(name)
	if base == "" {
		base = guid
	}
	for i, img := range images {
		n := base
		if i > 0 {
			n = fmt.Sprintf("%s.%d", base, i)
		}
		if c := w.seen[prefix+"/"+n]; c > 0 {
			n = fmt.Sprintf("%s~%d", n, c)
		}
		w.seen[prefix+"/"+n]++
		if ok, err := w.r.writeMember(w.dir, w.location, prefix+"/"+n+".efi", int64(len(img)), w.depth, bytes.NewReader(img)); ok {
			w.n++
		} else if err != nil {
			return
		}
	}
}

func safeComponentName(s string) string {
	var b strings.Builder
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_', c == '.':
			b.WriteRune(c)
		default:
			b.WriteByte('_')
		}
	}
	return strings.Trim(b.String(), "._")
}

// lzmaAlone decompresses the LZMA "alone" format UEFI uses (13-byte header).
func lzmaAlone(b []byte) ([]byte, error) {
	lr, err := lzma.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	_, err = io.Copy(&out, io.LimitReader(lr, 256<<20))
	if out.Len() > 0 && (err == nil || errors.Is(err, io.ErrUnexpectedEOF)) {
		return out.Bytes(), nil
	}
	if err == nil {
		err = errors.New("empty")
	}
	return nil, err
}

// hasFirmwareVolume checks a blob's first megabytes for a firmware volume header.
func hasFirmwareVolume(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	buf := make([]byte, 16<<20)
	n, _ := io.ReadFull(f, buf)
	return len(findVolumes(buf[:n])) > 0
}
