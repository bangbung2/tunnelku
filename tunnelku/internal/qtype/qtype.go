// Package qtype encodes/decodes tunnel packets into DNS answer records of
// many different QTYPEs. A codec is one of a handful of generic patterns:
//
//   - raw:     packet bytes are the (rest of the) RDATA after a fixed prefix
//   - rawlen:  fixed prefix + 1-byte length + packet bytes
//   - name:    packet base32-encoded into the labels of a domain name that
//     sits inside the RDATA between a fixed prefix and suffix
//   - strings: packet base32-encoded into character-strings (TXT-style)
//   - chunk:   length-prefixed packet split into fixed-size records
//     (A/AAAA/EUI48/... style address records)
//
// Every QTYPE except a few meta types (OPT, TSIG, TKEY, IXFR, AXFR, ANY)
// is supported: types without a dedicated codec fall back to raw RDATA,
// which resolvers generally forward opaquely (RFC 3597).
package qtype

import (
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"

	"tunnelku/internal/dnsmsg"
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// SpecialMeta lists QTYPEs that cannot carry answer data; the server falls
// back to TXT answers for these and the client decodes by answer type.
var SpecialMeta = map[uint16]bool{
	41:  true, // OPT
	249: true, // TKEY
	250: true, // TSIG
	251: true, // IXFR
	252: true, // AXFR
	255: true, // ANY
}

type codec struct {
	maxPacket int
	encode    func(pkt []byte) [][]byte
	decode    func(msg []byte, ans []dnsmsg.AnswerRR) ([]byte, error)
}

// Supported reports whether the server can answer with records of type q.
func Supported(q uint16) bool { return !SpecialMeta[q] }

// MaxPacket returns the largest tunnel packet (wire bytes, incl. header)
// that fits into answer records of type q.
func MaxPacket(q uint16) int {
	if c, ok := registry[q]; ok {
		return c.maxPacket
	}
	return 512
}

// Encode converts a tunnel packet into RDATA blobs for type q.
// Returns nil if q is special-meta or the packet exceeds MaxPacket(q).
func Encode(q uint16, pkt []byte) [][]byte {
	if SpecialMeta[q] || len(pkt) > MaxPacket(q) {
		return nil
	}
	if c, ok := registry[q]; ok {
		return c.encode(pkt)
	}
	return [][]byte{append([]byte(nil), pkt...)}
}

// Decode extracts the tunnel packet from answer records of type q.
// msg is the full DNS message (needed to resolve compressed names).
func Decode(q uint16, msg []byte, ans []dnsmsg.AnswerRR) ([]byte, error) {
	if SpecialMeta[q] {
		return nil, fmt.Errorf("qtype %d cannot carry data", q)
	}
	if c, ok := registry[q]; ok {
		return c.decode(msg, ans)
	}
	if len(ans) == 0 {
		return nil, fmt.Errorf("no answers")
	}
	return append([]byte(nil), ans[0].RData...), nil
}

// MinDownPayload returns the downstream payload cap (packet bytes minus a
// safety margin for the 13-byte packet header) that works for all qtypes.
func MinDownPayload(qs []uint16) int {
	capP := 512
	for _, q := range qs {
		if SpecialMeta[q] {
			continue // answered as TXT, 512 fits
		}
		if m := MaxPacket(q) - 14; m < capP {
			capP = m
		}
	}
	if capP < 32 {
		capP = 32
	}
	return capP
}

// ---------- generic codec constructors ----------

func rawCodec(prefix []byte) *codec {
	return &codec{maxPacket: 512,
		encode: func(pkt []byte) [][]byte {
			return [][]byte{append(append([]byte(nil), prefix...), pkt...)}
		},
		decode: func(msg []byte, ans []dnsmsg.AnswerRR) ([]byte, error) {
			if len(ans) == 0 {
				return nil, fmt.Errorf("no answers")
			}
			rd := ans[0].RData
			if len(rd) < len(prefix) {
				return nil, fmt.Errorf("rdata too short")
			}
			if len(prefix) > 0 && string(rd[:len(prefix)]) != string(prefix) {
				return nil, fmt.Errorf("rdata prefix mismatch")
			}
			return append([]byte(nil), rd[len(prefix):]...), nil
		}}
}

func rawLenCodec(prefix []byte) *codec {
	return &codec{maxPacket: 248,
		encode: func(pkt []byte) [][]byte {
			rd := append(append([]byte(nil), prefix...), byte(len(pkt)))
			return [][]byte{append(rd, pkt...)}
		},
		decode: func(msg []byte, ans []dnsmsg.AnswerRR) ([]byte, error) {
			if len(ans) == 0 {
				return nil, fmt.Errorf("no answers")
			}
			rd := ans[0].RData
			if len(rd) < len(prefix)+1 {
				return nil, fmt.Errorf("rdata too short")
			}
			l := int(rd[len(prefix)])
			rd = rd[len(prefix)+1:]
			if len(rd) < l {
				return nil, fmt.Errorf("rdata truncated")
			}
			return append([]byte(nil), rd[:l]...), nil
		}}
}

func nameCodec(prefix, suffix []byte) *codec {
	return &codec{maxPacket: 120,
		encode: func(pkt []byte) [][]byte {
			rd := append(append([]byte(nil), prefix...), nameWire(pkt)...)
			rd = append(rd, suffix...)
			return [][]byte{rd}
		},
		decode: func(msg []byte, ans []dnsmsg.AnswerRR) ([]byte, error) {
			if len(ans) == 0 {
				return nil, fmt.Errorf("no answers")
			}
			off := ans[0].Off + len(prefix)
			labels, _, err := readName(msg, off)
			if err != nil {
				return nil, err
			}
			return b32DecodeStr(labels)
		}}
}

func stringsCodec(secondEmpty bool) *codec {
	return &codec{maxPacket: 512,
		encode: func(pkt []byte) [][]byte {
			s := b32.EncodeToString(pkt)
			var rd []byte
			for len(s) > 0 {
				n := 250
				if len(s) < n {
					n = len(s)
				}
				rd = append(rd, byte(n))
				rd = append(rd, s[:n]...)
				s = s[n:]
			}
			if secondEmpty {
				rd = append(rd, 0)
			}
			return [][]byte{rd}
		},
		decode: func(msg []byte, ans []dnsmsg.AnswerRR) ([]byte, error) {
			var sb strings.Builder
			for _, a := range ans {
				p := 0
				rd := a.RData
				for p < len(rd) {
					l := int(rd[p])
					p++
					if p+l > len(rd) {
						return nil, fmt.Errorf("string truncated")
					}
					sb.Write(rd[p : p+l])
					p += l
					if secondEmpty {
						break // only first character-string carries data
					}
				}
			}
			return b32DecodeStr(sb.String())
		}}
}

func chunkCodec(size int, prefix []byte) *codec {
	return &codec{maxPacket: size * 32,
		encode: func(pkt []byte) [][]byte {
			stream := make([]byte, 2+len(pkt))
			binary.BigEndian.PutUint16(stream[0:2], uint16(len(pkt)))
			copy(stream[2:], pkt)
			var out [][]byte
			for i := 0; i < len(stream); i += size {
				end := i + size
				chunk := make([]byte, size)
				if end > len(stream) {
					end = len(stream)
				}
				copy(chunk, stream[i:end])
				out = append(out, append(append([]byte(nil), prefix...), chunk...))
			}
			return out
		},
		decode: func(msg []byte, ans []dnsmsg.AnswerRR) ([]byte, error) {
			var stream []byte
			for _, a := range ans {
				rd := a.RData
				if len(rd) < len(prefix) {
					return nil, fmt.Errorf("rdata too short")
				}
				stream = append(stream, rd[len(prefix):]...)
			}
			if len(stream) < 2 {
				return nil, fmt.Errorf("stream too short")
			}
			l := int(binary.BigEndian.Uint16(stream[0:2]))
			if len(stream) < 2+l {
				return nil, fmt.Errorf("stream truncated")
			}
			return append([]byte(nil), stream[2:2+l]...), nil
		}}
}

// ---------- name helpers ----------

func nameWire(pkt []byte) []byte {
	s := b32.EncodeToString(pkt)
	var b []byte
	for len(s) > 0 {
		n := 50
		if len(s) < n {
			n = len(s)
		}
		b = append(b, byte(n))
		b = append(b, s[:n]...)
		s = s[n:]
	}
	return append(b, 0)
}

// readName reads a (possibly compressed) domain name at off and returns the
// concatenated labels plus the offset just past the name in the original
// stream (pointers are followed for the label content).
func readName(msg []byte, off int) (string, int, error) {
	var sb strings.Builder
	next := -1
	jumps := 0
	for {
		if off >= len(msg) {
			return "", 0, fmt.Errorf("name out of bounds")
		}
		l := int(msg[off])
		if l == 0 {
			if next < 0 {
				next = off + 1
			}
			break
		}
		if l&0xC0 == 0xC0 {
			if off+1 >= len(msg) {
				return "", 0, fmt.Errorf("pointer truncated")
			}
			if next < 0 {
				next = off + 2
			}
			off = (l&0x3F)<<8 | int(msg[off+1])
			jumps++
			if jumps > 10 {
				return "", 0, fmt.Errorf("too many name pointers")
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
		sb.Write(msg[off : off+l])
		off += l
	}
	return sb.String(), next, nil
}

func b32DecodeStr(s string) ([]byte, error) {
	return b32.DecodeString(strings.ToUpper(s))
}

// ---------- registry ----------

var registry = map[uint16]*codec{}

func reg(q uint16, c *codec) { registry[q] = c }

func init() {
	// chunked address-like records
	reg(1, chunkCodec(4, nil))            // A
	reg(28, chunkCodec(16, nil))          // AAAA
	reg(38, chunkCodec(16, []byte{0}))    // A6 (prefixlen 0)
	reg(108, chunkCodec(6, nil))          // EUI48
	reg(109, chunkCodec(8, nil))          // EUI64
	reg(104, chunkCodec(8, []byte{0, 0})) // NID
	reg(105, chunkCodec(4, []byte{0, 0})) // L32
	reg(106, chunkCodec(8, []byte{0, 0})) // L64

	// name-carrying records
	reg(2, nameCodec(nil, nil))                                    // NS
	reg(3, nameCodec(nil, nil))                                    // MD
	reg(4, nameCodec(nil, nil))                                    // MF
	reg(5, nameCodec(nil, nil))                                    // CNAME
	reg(7, nameCodec(nil, nil))                                    // MB
	reg(8, nameCodec(nil, nil))                                    // MG
	reg(9, nameCodec(nil, nil))                                    // MR
	reg(12, nameCodec(nil, nil))                                   // PTR
	reg(23, nameCodec(nil, nil))                                   // NSAP-PTR
	reg(39, nameCodec(nil, nil))                                   // DNAME
	reg(253, nameCodec(nil, nil))                                  // MAILB
	reg(254, nameCodec(nil, nil))                                  // MAILA
	reg(6, nameCodec(nil, append([]byte{0}, make([]byte, 20)...))) // SOA: mname=data, rname=root + 5 timers
	reg(14, nameCodec(nil, []byte{0}))                             // MINFO
	reg(17, nameCodec(nil, []byte{0}))                             // RP
	reg(30, nameCodec(nil, []byte{0, 0}))                          // NXT
	reg(47, nameCodec(nil, []byte{0, 0}))                          // NSEC
	reg(58, nameCodec(nil, []byte{0}))                             // TALINK
	reg(15, nameCodec([]byte{0, 10}, nil))                         // MX
	reg(21, nameCodec([]byte{0, 10}, nil))                         // RT
	reg(36, nameCodec([]byte{0, 10}, nil))                         // KX
	reg(18, nameCodec([]byte{0, 1}, nil))                          // AFSDB
	reg(33, nameCodec([]byte{0, 10, 0, 0, 0, 0}, nil))             // SRV
	reg(26, nameCodec([]byte{0, 10}, []byte{0}))                   // PX
	reg(35, nameCodec([]byte{0, 10, 0, 10, 0, 0, 0}, nil))         // NAPTR
	reg(107, nameCodec([]byte{0, 10}, nil))                        // LP
	reg(64, nameCodec([]byte{0, 1}, nil))                          // SVCB
	reg(65, nameCodec([]byte{0, 1}, nil))                          // HTTPS

	// character-string records
	reg(16, stringsCodec(false))  // TXT
	reg(258, stringsCodec(false)) // AVC
	reg(261, stringsCodec(false)) // RESINFO
	reg(100, stringsCodec(false)) // UINFO
	reg(101, stringsCodec(false)) // UID
	reg(102, stringsCodec(false)) // GID
	reg(19, stringsCodec(false))  // X25
	reg(20, stringsCodec(false))  // ISDN
	reg(13, stringsCodec(true))   // HINFO (cpu=data, os empty)

	// raw with fixed plausible headers
	reg(10, rawCodec(nil))                                    // NULL
	reg(25, rawCodec([]byte{0, 0, 3, 8}))                     // KEY
	reg(24, rawCodec(sigPrefix()))                            // SIG
	reg(46, rawCodec(sigPrefix()))                            // RRSIG
	reg(48, rawCodec([]byte{1, 0, 3, 8}))                     // DNSKEY
	reg(60, rawCodec([]byte{1, 0, 3, 8}))                     // CDNSKEY
	reg(43, rawCodec([]byte{0, 1, 8, 2}))                     // DS
	reg(59, rawCodec([]byte{0, 1, 8, 2}))                     // CDS
	reg(32769, rawCodec([]byte{0, 1, 8, 2}))                  // DLV
	reg(32768, rawCodec([]byte{0, 1, 8, 2}))                  // TA
	reg(44, rawCodec([]byte{1, 2}))                           // SSHFP
	reg(52, rawCodec([]byte{3, 1, 1}))                        // TLSA
	reg(53, rawCodec([]byte{3, 1, 1}))                        // SMIMEA
	reg(37, rawCodec([]byte{0, 1, 0, 1, 8}))                  // CERT
	reg(45, rawCodec([]byte{0, 2, 0, 0, 0, 0}))               // IPSECKEY
	reg(49, rawCodec(nil))                                    // DHCID (opaque)
	reg(99, rawCodec(nil))                                    // SPF (opaque raw)
	reg(61, rawCodec(nil))                                    // OPENPGPKEY (opaque)
	reg(63, rawCodec([]byte{0, 0, 0, 1, 1, 1}))               // ZONEMD
	reg(62, rawCodec([]byte{0, 0, 0, 1, 0, 0}))               // CSYNC
	reg(257, rawCodec([]byte{0, 5, 'i', 's', 's', 'u', 'e'})) // CAA
	reg(256, rawCodec([]byte{0, 10, 0, 10}))                  // URI
	reg(40, rawCodec([]byte{0, 0}))                           // SINK
	reg(11, rawCodec([]byte{0, 0, 0, 0, 6}))                  // WKS
	reg(22, rawCodec([]byte{0, 1}))                           // NSAP
	reg(31, rawCodec(nil))                                    // EID (opaque)
	reg(32, rawCodec(nil))                                    // NIMLOC (opaque)
	reg(34, rawCodec(nil))                                    // ATMA (opaque)
	reg(103, rawCodec(nil))                                   // UNSPEC (experimental, opaque)

	// length-prefixed raw (hash fields)
	reg(50, rawLenCodec([]byte{1, 0, 0, 1, 0})) // NSEC3
	reg(51, rawLenCodec([]byte{1, 0, 0, 1, 0})) // NSEC3PARAM
}

// sigPrefix is a plausible SIG/RRSIG header: TypeCovered=TXT(16),
// Algorithm=8, Labels=0, OriginalTTL=0, Expiration=0, Inception=0,
// KeyTag=19769, SignerName=root(0). The packet follows as Signature.
func sigPrefix() []byte {
	return []byte{0, 16, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x4d, 0x39, 0}
}

// ---------- catalog ----------

// Named is one QTYPE catalog entry (display name + code).
type Named struct {
	Name string
	Code uint16
}

// Catalog lists every QTYPE name offered by the app, in display order.
// Codes follow IANA assignments; a few draft/private names use the
// private range (65280+) — functionally they behave as raw records.
var Catalog = []Named{
	{"A", 1}, {"SOA", 6}, {"NS", 2}, {"CNAME", 5}, {"MR", 9}, {"WKS", 11},
	{"MX", 15}, {"MINFO", 14}, {"RP", 17}, {"NSAP", 22}, {"KEY", 25},
	{"SIG", 24}, {"TXT", 16}, {"PX", 26}, {"GPOS", 27}, {"AAAA", 28},
	{"NXT", 30}, {"EID", 31}, {"ATMA", 34}, {"LOC", 29}, {"SRV", 33},
	{"MF", 4}, {"NIMLOC", 32}, {"MD", 3}, {"RT", 21}, {"PTR", 12},
	{"IPSECKEY", 45}, {"DS", 43}, {"NAPTR", 35}, {"NULL", 10},
	{"RRSIG", 46}, {"CERT", 37}, {"MB", 7}, {"DHCID", 49}, {"X25", 19},
	{"DNSKEY", 48}, {"NINFO", 56}, {"NSEC3", 50}, {"KX", 36},
	{"NSEC3PARAM", 51}, {"AFSDB", 18}, {"SMIMEA", 53}, {"CDS", 59},
	{"CDNSKEY", 60}, {"TALINK", 58}, {"HIP", 55}, {"SVCB", 64},
	{"ISDN", 20}, {"SINK", 40}, {"OPENPGPKEY", 61}, {"NSEC", 47},
	{"HINFO", 13}, {"APL", 42}, {"A6", 38}, {"HHIT", 65281},
	{"DNAME", 39}, {"TLSA", 52}, {"BRID", 65284}, {"ZONEMD", 63},
	{"MG", 8}, {"CSYNC", 62}, {"NSAP-PTR", 23}, {"HTTPS", 65},
	{"L64", 106}, {"GID", 102}, {"TSIG", 250}, {"EUI64", 109},
	{"NID", 104}, {"MAILB", 253}, {"UNECE", 65282}, {"RKEY", 57},
	{"SPF", 99}, {"L32", 105}, {"DSYNC", 66}, {"TKEY", 249},
	{"URI", 256}, {"WALLET", 65283}, {"EUI48", 108}, {"ANY", 255},
	{"SSHFP", 44}, {"CAA", 257}, {"UNSPEC", 103}, {"MAILA", 254},
	{"AMTRELAY", 260}, {"CLA", 65285}, {"TA", 32768}, {"ISO", 65286},
	{"RESINFO", 261}, {"UINFO", 100}, {"AVC", 258}, {"DOA", 123},
	{"IPN", 65287}, {"UID", 101}, {"LP", 107}, {"DLV", 32769},
	{"AXFR", 252}, {"IXFR", 251},
}

// ParseQTypes parses a comma-separated list of QTYPE codes or names
// ("16,10,A,AAAA") into codes. Invalid tokens are skipped.
func ParseQTypes(csv string) []uint16 {
	byName := make(map[string]uint16, len(Catalog))
	for _, n := range Catalog {
		byName[strings.ToUpper(n.Name)] = n.Code
	}
	var out []uint16
	seen := make(map[uint16]bool)
	for _, tok := range strings.Split(csv, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if v, err := strconv.Atoi(tok); err == nil {
			if v >= 1 && v <= 65535 && !seen[uint16(v)] {
				seen[uint16(v)] = true
				out = append(out, uint16(v))
			}
			continue
		}
		if code, ok := byName[strings.ToUpper(tok)]; ok && !seen[code] {
			seen[code] = true
			out = append(out, code)
		}
	}
	return out
}
