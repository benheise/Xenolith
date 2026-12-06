package unpack

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
)

// The portable ASCII ("odc", magic 070707) cpio format is what macOS installer
// packages use for their Payload and Scripts. The cpio library only reads the SVR4
// ("newc") formats, so odc archives are read here: a 76-byte header of octal fields,
// the NUL-terminated name, then the data, with no padding.

const odcHeaderLen = 76

type odcHeader struct {
	mode int64
	name string
	size int64
}

func readOdcHeader(br *bufio.Reader) (odcHeader, error) {
	var h odcHeader
	buf := make([]byte, odcHeaderLen)
	if _, err := io.ReadFull(br, buf); err != nil {
		if errors.Is(err, io.EOF) {
			return h, io.EOF
		}
		return h, fmt.Errorf("cpio odc: short header: %w", err)
	}
	if string(buf[:6]) != "070707" {
		return h, errors.New("cpio odc: bad magic")
	}
	octal := func(b []byte) (int64, error) { return strconv.ParseInt(string(b), 8, 64) }
	mode, err1 := octal(buf[18:24])
	namesize, err2 := octal(buf[59:65])
	size, err3 := octal(buf[65:76])
	if err1 != nil || err2 != nil || err3 != nil || namesize < 1 || namesize > 4096 || size < 0 {
		return h, errors.New("cpio odc: invalid header")
	}
	name := make([]byte, namesize)
	if _, err := io.ReadFull(br, name); err != nil {
		return h, fmt.Errorf("cpio odc: short name: %w", err)
	}
	if name[namesize-1] == 0 {
		name = name[:namesize-1]
	}
	h.mode, h.name, h.size = mode, string(name), size
	return h, nil
}

func (r *Result) extractCpioOdc(br *bufio.Reader, dir, location string, depth int) (int, error) {
	n := 0
	for {
		h, err := readOdcHeader(br)
		if err == io.EOF {
			return n, nil
		}
		if err != nil {
			return n, err
		}
		if h.name == "TRAILER!!!" {
			return n, nil
		}
		data := io.LimitReader(br, h.size)
		if h.mode&0o170000 == 0o100000 {
			ok, err := r.writeMember(dir, location, h.name, h.size, depth, data)
			if ok {
				n++
			}
			if errors.Is(err, errLimit) {
				return n, err
			}
		}
		if _, err := io.Copy(io.Discard, data); err != nil {
			return n, err
		}
	}
}
