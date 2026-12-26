// Package wire defines the TunnelKu packet and frame formats.
//
// Packet (carried base32-encoded inside DNS query names / TXT responses):
//
//	[SID uint32][Seq uint32][Ack uint32][Flags byte][Payload ...]
//
// Seq/Ack are byte offsets in the reliable streams (see internal/session).
//
// Frame (inside the reliable stream):
//
//	[Type byte][ConnID uint16][body...]
package wire

import (
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
)

const (
	FlagSYN     = 1 << 0
	FlagPOLL    = 1 << 1
	FlagMORE    = 1 << 2
	FlagERR     = 1 << 3
	FlagSYNACK  = 1 << 4
	HeaderSize  = 13
	FrameOpen   = 1
	FrameData   = 2
	FrameClose  = 3
	FrameUDP    = 4
	FrameOpenOK = 5
	FrameOpenErr = 6
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

type Packet struct {
	SID     uint32
	Seq     uint32
	Ack     uint32
	Flags   byte
	Payload []byte
}

func EncodePacket(p *Packet) []byte {
	b := make([]byte, HeaderSize+len(p.Payload))
	binary.BigEndian.PutUint32(b[0:4], p.SID)
	binary.BigEndian.PutUint32(b[4:8], p.Seq)
	binary.BigEndian.PutUint32(b[8:12], p.Ack)
	b[12] = p.Flags
	copy(b[HeaderSize:], p.Payload)
	return b
}

func DecodePacket(b []byte) (*Packet, error) {
	if len(b) < HeaderSize {
		return nil, fmt.Errorf("packet too short: %d", len(b))
	}
	p := &Packet{
		SID:   binary.BigEndian.Uint32(b[0:4]),
		Seq:   binary.BigEndian.Uint32(b[4:8]),
		Ack:   binary.BigEndian.Uint32(b[8:12]),
		Flags: b[12],
	}
	if len(b) > HeaderSize {
		p.Payload = append([]byte(nil), b[HeaderSize:]...)
	}
	return p, nil
}

// EncodeName base32-encodes a packet and builds a DNS name under domain.
func EncodeName(packet []byte, domain string) (string, error) {
	enc := strings.ToLower(b32.EncodeToString(packet))
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	name := domain
	// labels of at most 50 chars, prepended chunks
	var labels []string
	for len(enc) > 0 {
		n := 50
		if len(enc) < n {
			n = len(enc)
		}
		labels = append(labels, enc[:n])
		enc = enc[n:]
	}
	if len(labels) > 0 {
		name = strings.Join(labels, ".") + "." + domain
	}
	if len(name) > 253 {
		return "", fmt.Errorf("dns name too long: %d", len(name))
	}
	return name, nil
}

// DecodeName extracts and decodes the packet from a query name under domain.
func DecodeName(name, domain string) ([]byte, error) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	var prefix string
	if name == domain {
		prefix = ""
	} else if strings.HasSuffix(name, "."+domain) {
		prefix = name[:len(name)-len(domain)-1]
	} else {
		return nil, fmt.Errorf("name %q not under domain %q", name, domain)
	}
	enc := strings.ReplaceAll(prefix, ".", "")
	enc = strings.ToUpper(enc)
	if enc == "" {
		return nil, fmt.Errorf("empty packet in name")
	}
	return b32.DecodeString(enc)
}

// MaxPacketPayload returns a safe upstream payload size for a tunnel domain
// such that the full query name stays within 253 bytes.
func MaxPacketPayload(domain string) int {
	budget := 253 - len(strings.TrimSuffix(domain, ".")) - 12
	binaryMax := budget * 5 / 8
	payload := binaryMax - HeaderSize
	if payload < 32 {
		payload = 32
	}
	if payload > 110 {
		payload = 110
	}
	return payload
}

// --- Addresses ---

type Address struct {
	Kind   byte // 1=ipv4, 3=domain, 4=ipv6
	IP     net.IP
	Domain string
	Port   uint16
}

func (a Address) String() string {
	host := a.Domain
	if a.Kind == 1 || a.Kind == 4 {
		host = a.IP.String()
	}
	return net.JoinHostPort(host, strconv.Itoa(int(a.Port)))
}

func (a Address) Marshal() []byte {
	var b []byte
	b = append(b, a.Kind)
	switch a.Kind {
	case 1:
		ip4 := a.IP.To4()
		b = append(b, ip4...)
	case 4:
		ip16 := a.IP.To16()
		b = append(b, ip16...)
	default:
		b = append(b, byte(len(a.Domain)))
		b = append(b, a.Domain...)
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], a.Port)
	return append(b, p[:]...)
}

var ErrIncomplete = fmt.Errorf("incomplete")

func ParseAddress(b []byte) (Address, int, error) {
	if len(b) < 1 {
		return Address{}, 0, ErrIncomplete
	}
	a := Address{Kind: b[0]}
	off := 1
	switch a.Kind {
	case 1:
		if len(b) < off+4 {
			return a, 0, ErrIncomplete
		}
		a.IP = net.IP(append([]byte(nil), b[off:off+4]...))
		off += 4
	case 4:
		if len(b) < off+16 {
			return a, 0, ErrIncomplete
		}
		a.IP = net.IP(append([]byte(nil), b[off:off+16]...))
		off += 16
	case 3:
		if len(b) < off+1 {
			return a, 0, ErrIncomplete
		}
		l := int(b[off])
		off++
		if len(b) < off+l {
			return a, 0, ErrIncomplete
		}
		a.Domain = string(b[off : off+l])
		off += l
	default:
		return a, 0, fmt.Errorf("bad atyp %d", a.Kind)
	}
	if len(b) < off+2 {
		return a, 0, ErrIncomplete
	}
	a.Port = binary.BigEndian.Uint16(b[off : off+2])
	return a, off + 2, nil
}

// --- Frames ---

type Frame struct {
	Type    byte
	ConnID  uint16
	Addr    Address // OPEN, UDP
	Payload []byte  // DATA, UDP
	ErrCode byte    // OPEN_ERR
}

func MarshalFrame(f Frame) []byte {
	b := []byte{f.Type, byte(f.ConnID >> 8), byte(f.ConnID)}
	switch f.Type {
	case FrameOpen:
		b = append(b, f.Addr.Marshal()...)
	case FrameData:
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(f.Payload)))
		b = append(b, l[:]...)
		b = append(b, f.Payload...)
	case FrameUDP:
		b = append(b, f.Addr.Marshal()...)
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(f.Payload)))
		b = append(b, l[:]...)
		b = append(b, f.Payload...)
	case FrameOpenErr:
		b = append(b, f.ErrCode)
	}
	return b
}

type FrameParser struct {
	buf []byte
}

func (p *FrameParser) Feed(data []byte) ([]Frame, error) {
	p.buf = append(p.buf, data...)
	var frames []Frame
	for {
		f, n, err := parseFrame(p.buf)
		if err == ErrIncomplete {
			break
		}
		if err != nil {
			return frames, err
		}
		frames = append(frames, f)
		p.buf = append([]byte(nil), p.buf[n:]...)
	}
	return frames, nil
}

func parseFrame(b []byte) (Frame, int, error) {
	var f Frame
	if len(b) < 3 {
		return f, 0, ErrIncomplete
	}
	f.Type = b[0]
	f.ConnID = binary.BigEndian.Uint16(b[1:3])
	rest := b[3:]
	switch f.Type {
	case FrameOpen:
		addr, n, err := ParseAddress(rest)
		if err != nil {
			return f, 0, err
		}
		f.Addr = addr
		return f, 3 + n, nil
	case FrameData:
		if len(rest) < 2 {
			return f, 0, ErrIncomplete
		}
		l := int(binary.BigEndian.Uint16(rest[:2]))
		if len(rest) < 2+l {
			return f, 0, ErrIncomplete
		}
		f.Payload = append([]byte(nil), rest[2:2+l]...)
		return f, 3 + 2 + l, nil
	case FrameUDP:
		addr, n, err := ParseAddress(rest)
		if err != nil {
			return f, 0, err
		}
		rest = rest[n:]
		if len(rest) < 2 {
			return f, 0, ErrIncomplete
		}
		l := int(binary.BigEndian.Uint16(rest[:2]))
		if len(rest) < 2+l {
			return f, 0, ErrIncomplete
		}
		f.Addr = addr
		f.Payload = append([]byte(nil), rest[2:2+l]...)
		return f, 3 + n + 2 + l, nil
	case FrameClose, FrameOpenOK:
		return f, 3, nil
	case FrameOpenErr:
		if len(rest) < 1 {
			return f, 0, ErrIncomplete
		}
		f.ErrCode = rest[0]
		return f, 4, nil
	default:
		return f, 0, fmt.Errorf("bad frame type %d", f.Type)
	}
}
