// Package dnsmsg is a minimal DNS wire codec (std-lib only):
// query building, response TXT parsing, query parsing, response building.
package dnsmsg

import (
	"encoding/binary"
	"fmt"
	"strings"
)

const (
	TypeA   = 1
	TypeTXT = 16
	TypeOPT = 41
	ClassIN = 1

	FlagRD = 0x0100
	FlagTC = 0x0200
)

func encodeNameWire(name string) []byte {
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return []byte{0}
	}
	var b []byte
	for _, label := range strings.Split(name, ".") {
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	return append(b, 0)
}

func BuildQuery(id uint16, name string, qtype uint16, ednsSize uint16) []byte {
	var b []byte
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], id)
	binary.BigEndian.PutUint16(hdr[2:4], FlagRD)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	if ednsSize > 0 {
		binary.BigEndian.PutUint16(hdr[10:12], 1)
	}
	b = append(b, hdr...)
	b = append(b, encodeNameWire(name)...)
	var q [4]byte
	binary.BigEndian.PutUint16(q[0:2], qtype)
	binary.BigEndian.PutUint16(q[2:4], ClassIN)
	b = append(b, q[:]...)
	if ednsSize > 0 {
		// OPT: root name, type 41, class=udp size, ttl 0, rdlen 0
		b = append(b, 0)
		var o [10]byte
		binary.BigEndian.PutUint16(o[0:2], TypeOPT)
		binary.BigEndian.PutUint16(o[2:4], ednsSize)
		b = append(b, o[:]...)
	}
	return b
}

func skipName(msg []byte, off int) (int, error) {
	for {
		if off >= len(msg) {
			return 0, fmt.Errorf("name out of range")
		}
		l := int(msg[off])
		if l == 0 {
			return off + 1, nil
		}
		if l&0xC0 == 0xC0 {
			if off+1 >= len(msg) {
				return 0, fmt.Errorf("pointer truncated")
			}
			return off + 2, nil
		}
		if l&0xC0 != 0 {
			return 0, fmt.Errorf("bad label type")
		}
		off += 1 + l
	}
}

func parseName(msg []byte, off int) (string, int, error) {
	var sb strings.Builder
	jumped := false
	end := 0
	jumps := 0
	for {
		if off >= len(msg) {
			return "", 0, fmt.Errorf("name out of range")
		}
		l := int(msg[off])
		if l == 0 {
			off++
			if !jumped {
				end = off
			}
			break
		}
		if l&0xC0 == 0xC0 {
			if off+1 >= len(msg) {
				return "", 0, fmt.Errorf("pointer truncated")
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3FFF)
			if !jumped {
				end = off + 2
			}
			off = ptr
			jumped = true
			jumps++
			if jumps > 20 {
				return "", 0, fmt.Errorf("compression loop")
			}
			continue
		}
		if l&0xC0 != 0 {
			return "", 0, fmt.Errorf("bad label type")
		}
		off++
		if off+l > len(msg) {
			return "", 0, fmt.Errorf("label truncated")
		}
		if sb.Len() > 0 {
			sb.WriteByte('.')
		}
		sb.Write(msg[off : off+l])
		off += l
	}
	return sb.String(), end, nil
}

// AnswerRR is a single answer record captured from a response.
type AnswerRR struct {
	Type  uint16
	RData []byte
	Off   int // offset of RData inside the message (for compressed names)
}

type Response struct {
	TC      bool
	RCode   int
	TXT     []string
	HasOPT  bool
	Answers []AnswerRR
}

func ParseResponse(msg []byte) (*Response, error) {
	if len(msg) < 12 {
		return nil, fmt.Errorf("short dns message")
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	r := &Response{TC: flags&FlagTC != 0, RCode: int(flags & 0xF)}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	ns := int(binary.BigEndian.Uint16(msg[8:10]))
	ar := int(binary.BigEndian.Uint16(msg[10:12]))
	off := 12
	var err error
	for i := 0; i < qd; i++ {
		off, err = skipName(msg, off)
		if err != nil {
			return nil, err
		}
		off += 4
		if off > len(msg) {
			return nil, fmt.Errorf("question truncated")
		}
	}
	// manual loop over all RRs
	total := an + ns + ar
	for i := 0; i < total; i++ {
		isAnswer := i < an
		off, err = skipName(msg, off)
		if err != nil {
			return nil, err
		}
		if off+10 > len(msg) {
			return nil, fmt.Errorf("rr header truncated")
		}
		rtype := binary.BigEndian.Uint16(msg[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		rdataOff := off + 10
		if rdataOff+rdlen > len(msg) {
			return nil, fmt.Errorf("rdata truncated")
		}
		if rtype == TypeOPT {
			r.HasOPT = true
		}
		if isAnswer {
			r.Answers = append(r.Answers, AnswerRR{
				Type:  rtype,
				RData: append([]byte(nil), msg[rdataOff:rdataOff+rdlen]...),
				Off:   rdataOff,
			})
		}
		if isAnswer && rtype == TypeTXT {
			p := rdataOff
			end := rdataOff + rdlen
			for p < end {
				l := int(msg[p])
				p++
				if p+l > end {
					return nil, fmt.Errorf("txt string truncated")
				}
				r.TXT = append(r.TXT, string(msg[p:p+l]))
				p += l
			}
		}
		off = rdataOff + rdlen
	}
	return r, nil
}

type Query struct {
	ID          uint16
	Flags       uint16
	Name        string
	QType       uint16
	QClass      uint16
	EDNS        uint16
	HasEDNS     bool
	QuestionEnd int
}

func ParseQuery(msg []byte) (*Query, error) {
	if len(msg) < 12 {
		return nil, fmt.Errorf("short dns query")
	}
	q := &Query{
		ID:    binary.BigEndian.Uint16(msg[0:2]),
		Flags: binary.BigEndian.Uint16(msg[2:4]),
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	ar := int(binary.BigEndian.Uint16(msg[10:12]))
	if qd < 1 {
		return nil, fmt.Errorf("no question")
	}
	name, off, err := parseName(msg, 12)
	if err != nil {
		return nil, err
	}
	if off+4 > len(msg) {
		return nil, fmt.Errorf("question truncated")
	}
	q.Name = name
	q.QType = binary.BigEndian.Uint16(msg[off : off+2])
	q.QClass = binary.BigEndian.Uint16(msg[off+2 : off+4])
	off += 4
	q.QuestionEnd = off
	// scan additional for EDNS
	for i := 0; i < ar; i++ {
		off, err = skipName(msg, off)
		if err != nil {
			return q, nil
		}
		if off+10 > len(msg) {
			return q, nil
		}
		rtype := binary.BigEndian.Uint16(msg[off : off+2])
		if rtype == TypeOPT {
			q.HasEDNS = true
			q.EDNS = binary.BigEndian.Uint16(msg[off+2 : off+4])
		}
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10 + rdlen
		if off > len(msg) {
			break
		}
	}
	return q, nil
}

// BuildResponse builds a TXT response (or NODATA if txt empty) echoing the question.
func BuildResponse(query []byte, q *Query, txt []string, ttl uint32) []byte {
	var b []byte
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], q.ID)
	flags := uint16(0x8000 | 0x0400) // QR, AA
	if q.Flags&FlagRD != 0 {
		flags |= FlagRD
	}
	binary.BigEndian.PutUint16(hdr[2:4], flags)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	if len(txt) > 0 {
		binary.BigEndian.PutUint16(hdr[6:8], 1)
	}
	if q.HasEDNS {
		binary.BigEndian.PutUint16(hdr[10:12], 1)
	}
	b = append(b, hdr...)
	b = append(b, query[12:q.QuestionEnd]...)
	if len(txt) > 0 {
		var rdata []byte
		for _, s := range txt {
			rdata = append(rdata, byte(len(s)))
			rdata = append(rdata, s...)
		}
		b = append(b, 0xC0, 0x0C)
		var rr [10]byte
		binary.BigEndian.PutUint16(rr[0:2], TypeTXT)
		binary.BigEndian.PutUint16(rr[2:4], ClassIN)
		binary.BigEndian.PutUint32(rr[4:8], ttl)
		binary.BigEndian.PutUint16(rr[8:10], uint16(len(rdata)))
		b = append(b, rr[:]...)
		b = append(b, rdata...)
	}
	if q.HasEDNS {
		b = append(b, 0)
		var o [10]byte
		binary.BigEndian.PutUint16(o[0:2], TypeOPT)
		binary.BigEndian.PutUint16(o[2:4], 1232)
		b = append(b, o[:]...)
	}
	return b
}

// BuildResponseRRs builds a response with arbitrary answer records,
// echoing the question section of the query.
func BuildResponseRRs(query []byte, q *Query, rrs []AnswerRR, ttl uint32) []byte {
	var b []byte
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], q.ID)
	flags := uint16(0x8000 | 0x0400) // QR, AA
	if q.Flags&FlagRD != 0 {
		flags |= FlagRD
	}
	binary.BigEndian.PutUint16(hdr[2:4], flags)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	binary.BigEndian.PutUint16(hdr[6:8], uint16(len(rrs)))
	if q.HasEDNS {
		binary.BigEndian.PutUint16(hdr[10:12], 1)
	}
	b = append(b, hdr...)
	b = append(b, query[12:q.QuestionEnd]...)
	for _, r := range rrs {
		b = append(b, 0xC0, 0x0C)
		var rr [10]byte
		binary.BigEndian.PutUint16(rr[0:2], r.Type)
		binary.BigEndian.PutUint16(rr[2:4], ClassIN)
		binary.BigEndian.PutUint32(rr[4:8], ttl)
		binary.BigEndian.PutUint16(rr[8:10], uint16(len(r.RData)))
		b = append(b, rr[:]...)
		b = append(b, r.RData...)
	}
	if q.HasEDNS {
		b = append(b, 0)
		var o [10]byte
		binary.BigEndian.PutUint16(o[0:2], TypeOPT)
		binary.BigEndian.PutUint16(o[2:4], 1232)
		b = append(b, o[:]...)
	}
	return b
}
