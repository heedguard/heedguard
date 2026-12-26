package inventory

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"io"
	"unicode/utf16"

	"github.com/heedguard/heedguard/internal/safeio"
)

const maxPlist = 1 << 20

// readPlistStrings returns the string values of the top-level dictionary of
// a property list, XML or binary. Other values are ignored. The file is
// untrusted: every offset is checked and the size is capped.
func readPlistStrings(path string) (map[string]string, error) {
	f, err := safeio.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxPlist+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxPlist {
		return nil, errors.New("plist too big")
	}
	if bytes.HasPrefix(b, []byte("bplist00")) {
		return parseBinaryPlist(b)
	}
	return parseXMLPlist(b)
}

func parseXMLPlist(b []byte) (map[string]string, error) {
	d := xml.NewDecoder(bytes.NewReader(b))
	d.Strict = true
	out := map[string]string{}
	depth := 0 // depth inside the top-level <dict>
	inDict := false
	key, pendingKey := "", false
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if !inDict {
				if t.Name.Local == "dict" {
					inDict, depth = true, 0
				}
				continue
			}
			depth++
			if depth != 1 {
				continue
			}
			switch t.Name.Local {
			case "key":
				var k string
				if err := d.DecodeElement(&k, &t); err != nil {
					return nil, err
				}
				depth--
				key, pendingKey = k, true
			case "string":
				var v string
				if err := d.DecodeElement(&v, &t); err != nil {
					return nil, err
				}
				depth--
				if pendingKey {
					out[key] = v
				}
				pendingKey = false
			default:
				pendingKey = false
			}
		case xml.EndElement:
			if inDict {
				if depth == 0 {
					return out, nil
				}
				depth--
			}
		}
	}
	if !inDict {
		return nil, errors.New("plist has no dictionary")
	}
	return out, nil
}

var errBadPlist = errors.New("malformed binary plist")

type bplist struct {
	b       []byte
	offsets []uint64
	refSize int
}

func parseBinaryPlist(b []byte) (map[string]string, error) {
	if len(b) < 8+32 {
		return nil, errBadPlist
	}
	tr := b[len(b)-32:]
	offSize, refSize := int(tr[6]), int(tr[7])
	num := binary.BigEndian.Uint64(tr[8:16])
	top := binary.BigEndian.Uint64(tr[16:24])
	tableAt := binary.BigEndian.Uint64(tr[24:32])
	if offSize < 1 || offSize > 8 || refSize < 1 || refSize > 8 || num == 0 || num > 1<<20 || top >= num {
		return nil, errBadPlist
	}
	end := uint64(len(b) - 32)
	if tableAt < 8 || tableAt > end || num*uint64(offSize) > end-tableAt {
		return nil, errBadPlist
	}
	p := bplist{b: b[:end], refSize: refSize, offsets: make([]uint64, num)}
	for i := range p.offsets {
		o := readUint(b[tableAt+uint64(i*offSize):], offSize)
		if o < 8 || o >= tableAt {
			return nil, errBadPlist
		}
		p.offsets[i] = o
	}
	return p.dictStrings(top)
}

func readUint(b []byte, n int) uint64 {
	var v uint64
	for i := 0; i < n; i++ {
		v = v<<8 | uint64(b[i])
	}
	return v
}

// count returns an object's length and where its payload starts.
func (p bplist) count(at uint64) (uint64, uint64, error) {
	n := uint64(p.b[at] & 0x0f)
	at++
	if n != 0x0f {
		return n, at, nil
	}
	if at >= uint64(len(p.b)) || p.b[at]>>4 != 0x1 {
		return 0, 0, errBadPlist
	}
	size := uint64(1) << (p.b[at] & 0x0f)
	at++
	if size > 8 || at+size > uint64(len(p.b)) {
		return 0, 0, errBadPlist
	}
	return readUint(p.b[at:], int(size)), at + size, nil
}

func (p bplist) obj(ref uint64) (uint64, error) {
	if ref >= uint64(len(p.offsets)) {
		return 0, errBadPlist
	}
	return p.offsets[ref], nil
}

func (p bplist) dictStrings(ref uint64) (map[string]string, error) {
	at, err := p.obj(ref)
	if err != nil {
		return nil, err
	}
	if p.b[at]>>4 != 0xd {
		return nil, errors.New("plist top object is not a dictionary")
	}
	n, at, err := p.count(at)
	if err != nil {
		return nil, err
	}
	rs := uint64(p.refSize)
	if n > uint64(len(p.offsets)) || at+2*n*rs > uint64(len(p.b)) {
		return nil, errBadPlist
	}
	out := map[string]string{}
	for i := uint64(0); i < n; i++ {
		k, kerr := p.str(readUint(p.b[at+i*rs:], p.refSize))
		v, verr := p.str(readUint(p.b[at+(n+i)*rs:], p.refSize))
		if kerr == nil && verr == nil {
			out[k] = v
		}
	}
	return out, nil
}

var errNotString = errors.New("not a string")

func (p bplist) str(ref uint64) (string, error) {
	at, err := p.obj(ref)
	if err != nil {
		return "", err
	}
	kind := p.b[at] >> 4
	if kind != 0x5 && kind != 0x6 {
		return "", errNotString
	}
	n, at, err := p.count(at)
	if err != nil {
		return "", err
	}
	if kind == 0x5 {
		if n > uint64(len(p.b)) || at+n > uint64(len(p.b)) {
			return "", errBadPlist
		}
		return string(p.b[at : at+n]), nil
	}
	if n > uint64(len(p.b))/2 || at+2*n > uint64(len(p.b)) {
		return "", errBadPlist
	}
	u := make([]uint16, n)
	for i := range u {
		u[i] = binary.BigEndian.Uint16(p.b[at+uint64(2*i):])
	}
	return string(utf16.Decode(u)), nil
}
