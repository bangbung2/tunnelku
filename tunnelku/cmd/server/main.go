// Command server is the TunnelKu tunnel server: an authoritative DNS
// server for a tunnel domain. It decodes client traffic carried in DNS
// query names, forwards it to the internet, and returns downstream
// traffic in TXT responses. Run it on a VPS and delegate a subdomain's
// NS records to it.
package main

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"tunnelku/internal/dnsmsg"
	"tunnelku/internal/qtype"
	"tunnelku/internal/session"
	"tunnelku/internal/wire"
)

var b32enc = base32.StdEncoding.WithPadding(base32.NoPadding)

type serverSession struct {
	sess     *session.Session
	parser   wire.FrameParser
	authOK   bool
	lastSeen time.Time
	mu       sync.Mutex
	tcpConns map[uint16]net.Conn
	udpConns map[string]*net.UDPConn // key: connID|target
	pending  map[uint16][][]byte     // DATA arrived before dial finished
}

type Server struct {
	domain    string
	auth      []byte
	downChunk int
	nsHost    string
	debug     bool

	mu       sync.Mutex
	sessions map[uint32]*serverSession
}

func (s *Server) queueFrame(ss *serverSession, f wire.Frame) {
	ss.sess.Queue(wire.MarshalFrame(f))
}

func (s *Server) onStream(ss *serverSession, data []byte) {
	frames, err := ss.parser.Feed(data)
	if err != nil {
		log.Printf("[server] sid=%08x frame error: %v", ss.sess.SID(), err)
		ss.parser = wire.FrameParser{}
		return
	}
	for _, f := range frames {
		s.dispatch(ss, f)
	}
}

func (s *Server) dispatch(ss *serverSession, f wire.Frame) {
	switch f.Type {
	case wire.FrameOpen:
		go s.handleOpen(ss, f)
	case wire.FrameData:
		ss.mu.Lock()
		conn, ok := ss.tcpConns[f.ConnID]
		if !ok {
			ss.pending[f.ConnID] = append(ss.pending[f.ConnID], append([]byte(nil), f.Payload...))
		}
		ss.mu.Unlock()
		if ok {
			conn.Write(f.Payload)
		}
	case wire.FrameClose:
		ss.mu.Lock()
		if conn, ok := ss.tcpConns[f.ConnID]; ok {
			conn.Close()
			delete(ss.tcpConns, f.ConnID)
		}
		delete(ss.pending, f.ConnID)
		prefix := fmt.Sprintf("%d|", f.ConnID)
		for k, uc := range ss.udpConns {
			if strings.HasPrefix(k, prefix) {
				uc.Close()
				delete(ss.udpConns, k)
			}
		}
		ss.mu.Unlock()
	case wire.FrameUDP:
		s.handleUDP(ss, f)
	}
}

func (s *Server) handleOpen(ss *serverSession, f wire.Frame) {
	target := f.Addr.String()
	conn, err := net.DialTimeout("tcp", target, 20*time.Second)
	if err != nil {
		if s.debug {
			log.Printf("[server] sid=%08x dial %s failed: %v", ss.sess.SID(), target, err)
		}
		s.queueFrame(ss, wire.Frame{Type: wire.FrameOpenErr, ConnID: f.ConnID, ErrCode: 1})
		return
	}
	ss.mu.Lock()
	ss.tcpConns[f.ConnID] = conn
	pending := ss.pending[f.ConnID]
	delete(ss.pending, f.ConnID)
	ss.mu.Unlock()
	for _, b := range pending {
		conn.Write(b)
	}
	s.queueFrame(ss, wire.Frame{Type: wire.FrameOpenOK, ConnID: f.ConnID})
	if s.debug {
		log.Printf("[server] sid=%08x conn #%d -> %s open", ss.sess.SID(), f.ConnID, target)
	}
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, err := conn.Read(buf)
			if n > 0 {
				s.queueFrame(ss, wire.Frame{Type: wire.FrameData, ConnID: f.ConnID, Payload: append([]byte(nil), buf[:n]...)})
			}
			if err != nil {
				break
			}
		}
		s.queueFrame(ss, wire.Frame{Type: wire.FrameClose, ConnID: f.ConnID})
		ss.mu.Lock()
		if c, ok := ss.tcpConns[f.ConnID]; ok && c == conn {
			delete(ss.tcpConns, f.ConnID)
		}
		ss.mu.Unlock()
		conn.Close()
	}()
}

func (s *Server) handleUDP(ss *serverSession, f wire.Frame) {
	target := f.Addr.String()
	key := fmt.Sprintf("%d|%s", f.ConnID, target)
	ss.mu.Lock()
	uc, ok := ss.udpConns[key]
	if !ok {
		raddr, err := net.ResolveUDPAddr("udp", target)
		if err != nil {
			ss.mu.Unlock()
			return
		}
		c, err := net.DialUDP("udp", nil, raddr)
		if err != nil {
			ss.mu.Unlock()
			return
		}
		uc = c
		ss.udpConns[key] = uc
		// reply reader
		go func(connID uint16, addr wire.Address, sock *net.UDPConn) {
			buf := make([]byte, 65535)
			for {
				n, err := sock.Read(buf)
				if err != nil {
					return
				}
				s.queueFrame(ss, wire.Frame{Type: wire.FrameUDP, ConnID: connID, Addr: addr, Payload: append([]byte(nil), buf[:n]...)})
			}
		}(f.ConnID, f.Addr, uc)
	}
	ss.mu.Unlock()
	uc.Write(f.Payload)
}

func (s *Server) getSession(sid uint32) *serverSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ss, ok := s.sessions[sid]; ok {
		return ss
	}
	ss := &serverSession{
		tcpConns: make(map[uint16]net.Conn),
		udpConns: make(map[string]*net.UDPConn),
		pending:  make(map[uint16][][]byte),
		lastSeen: time.Now(),
	}
	// onStream closure references ss (assigned below before use)
	ss.sess = session.New(sid, session.Config{MaxChunk: s.downChunk, MaxInflight: 256, Retransmit: 900 * time.Millisecond}, func(data []byte) {
		s.onStream(ss, data)
	})
	s.sessions[sid] = ss
	return ss
}

func (s *Server) cleanupLoop() {
	for {
		time.Sleep(60 * time.Second)
		now := time.Now()
		s.mu.Lock()
		for sid, ss := range s.sessions {
			if now.Sub(ss.lastSeen) > 10*time.Minute {
				ss.mu.Lock()
				for _, c := range ss.tcpConns {
					c.Close()
				}
				for _, c := range ss.udpConns {
					c.Close()
				}
				ss.mu.Unlock()
				delete(s.sessions, sid)
				log.Printf("[server] session %08x expired", sid)
			}
		}
		s.mu.Unlock()
	}
}

// handlePacket processes one DNS query message and returns a response message (nil = drop).
func (s *Server) handlePacket(msg []byte) []byte {
	q, err := dnsmsg.ParseQuery(msg)
	if err != nil {
		return nil
	}
	if !strings.EqualFold(q.Name, s.domain) && !strings.HasSuffix(strings.ToLower(q.Name), "."+strings.ToLower(s.domain)) {
		if s.debug {
			log.Printf("[server] query outside domain: %s", q.Name)
		}
		return nil
	}
	if strings.EqualFold(q.Name, s.domain) {
		return s.apexResponse(msg, q)
	}
	rawPkt, err := wire.DecodeName(q.Name, s.domain)
	if err != nil {
		return dnsmsg.BuildResponseRRs(msg, q, nil, 0)
	}
	pkt, err := wire.DecodePacket(rawPkt)
	if err != nil {
		if s.debug {
			log.Printf("[server] bad packet: %v", err)
		}
		return dnsmsg.BuildResponseRRs(msg, q, nil, 0)
	}
	isSYN := pkt.Flags&wire.FlagSYN != 0
	ss := s.getSession(pkt.SID)
	ss.mu.Lock()
	ss.lastSeen = time.Now()
	authOK := ss.authOK
	ss.mu.Unlock()

	buildResp := func(respPkt *wire.Packet) []byte {
		raw := wire.EncodePacket(respPkt)
		if rdatas := qtype.Encode(q.QType, raw); rdatas != nil {
			rrs := make([]dnsmsg.AnswerRR, len(rdatas))
			for i, rd := range rdatas {
				rrs[i] = dnsmsg.AnswerRR{Type: q.QType, RData: rd}
			}
			return dnsmsg.BuildResponseRRs(msg, q, rrs, 0)
		}
		// Fallback: TXT answers (special-meta qtypes / oversized packet).
		enc := strings.ToLower(b32enc.EncodeToString(raw))
		var txt []string
		for len(enc) > 0 {
			n := 250
			if len(enc) < n {
				n = len(enc)
			}
			txt = append(txt, enc[:n])
			enc = enc[n:]
		}
		return dnsmsg.BuildResponse(msg, q, txt, 0)
	}
	errPkt := func(reason string) []byte {
		return buildResp(&wire.Packet{SID: pkt.SID, Seq: 0, Ack: 0, Flags: wire.FlagERR, Payload: []byte(reason)})
	}

	if isSYN {
		if len(pkt.Payload) < len(s.auth) || string(pkt.Payload[:len(s.auth)]) != string(s.auth) {
			return errPkt("auth failed")
		}
		ss.mu.Lock()
		ss.authOK = true
		ss.mu.Unlock()
		authOK = true
		// v2 capability extension: [0x02][downCap uint16] — shrink the
		// downstream chunk size so packets fit the client's QTYPE records.
		if ext := pkt.Payload[len(s.auth):]; len(ext) >= 3 && ext[0] == 0x02 {
			if capDown := int(binary.BigEndian.Uint16(ext[1:3])); capDown > 0 {
				ss.sess.SetMaxChunk(capDown)
				log.Printf("[server] sid=%08x downCap=%d applied", pkt.SID, capDown)
			}
		}
		log.Printf("[server] handshake OK sid=%08x", pkt.SID)
	} else if !authOK {
		return errPkt("no session")
	}
	// feed packet (SYN payload is auth material, not stream data)
	if isSYN {
		p := *pkt
		p.Payload = nil
		ss.sess.OnPacket(&p)
	} else {
		ss.sess.OnPacket(pkt)
	}
	respPkt := ss.sess.NextPacketForResponse(time.Now())
	if isSYN {
		respPkt.Flags |= wire.FlagSYNACK
	}
	if s.debug {
		log.Printf("[server] sid=%08x in seq=%d ack=%d flags=%d plen=%d -> out seq=%d ack=%d flags=%d plen=%d", pkt.SID, pkt.Seq, pkt.Ack, pkt.Flags, len(pkt.Payload), respPkt.Seq, respPkt.Ack, respPkt.Flags, len(respPkt.Payload))
	}
	return buildResp(respPkt)
}

func (s *Server) serveUDP(addr string) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		log.Fatal(err)
	}
	conn, err := net.ListenUDP("udp", ua)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("[server] listening udp %s domain=%s", addr, s.domain)
	buf := make([]byte, 65535)
	for {
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			log.Printf("[server] udp read: %v", err)
			return
		}
		msg := append([]byte(nil), buf[:n]...)
		go func(m []byte, from *net.UDPAddr) {
			if resp := s.handlePacket(m); resp != nil {
				conn.WriteToUDP(resp, from)
			}
		}(msg, src)
	}
}

func (s *Server) serveTCP(addr string) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("[server] listening tcp %s", addr)
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			for {
				var lb [2]byte
				if _, err := io.ReadFull(c, lb[:]); err != nil {
					return
				}
				l := int(binary.BigEndian.Uint16(lb[:]))
				msg := make([]byte, l)
				if _, err := io.ReadFull(c, msg); err != nil {
					return
				}
				resp := s.handlePacket(msg)
				if resp == nil {
					continue
				}
				binary.BigEndian.PutUint16(lb[:], uint16(len(resp)))
				if _, err := c.Write(lb[:]); err != nil {
					return
				}
				if _, err := c.Write(resp); err != nil {
					return
				}
			}
		}(c)
	}
}

func main() {
	var (
		addr     = flag.String("addr", ":53", "listen addr (udp+tcp)")
		domain   = flag.String("domain", "", "tunnel domain (required)")
		password = flag.String("password", "", "account password (required)")
		down     = flag.Int("down-chunk", 512, "downstream chunk payload bytes")
		nsHost   = flag.String("ns-host", "", "authoritative host for NS/SOA answers (default: strip leading ns- from domain)")
		debug    = flag.Bool("debug", false, "packet debug logs")
	)
	flag.Parse()
	if *domain == "" || *password == "" {
		log.Fatalf("usage: server -domain <tunnel-domain> -password <pw> [-addr :53]")
	}
	h := sha256.Sum256([]byte(*password))
	auth := append([]byte{}, h[:16]...)
	auth = append(auth, 1)
	nsHostVal := strings.ToLower(*nsHost)
	if nsHostVal == "" {
		parts := strings.Split(strings.ToLower(*domain), ".")
		if len(parts) > 1 && strings.HasPrefix(parts[0], "ns-") {
			parts[0] = parts[0][3:]
		}
		nsHostVal = strings.Join(parts, ".")
	}
	s := &Server{domain: strings.ToLower(*domain), auth: auth, downChunk: *down, nsHost: nsHostVal, debug: *debug, sessions: make(map[uint32]*serverSession)}
	go s.cleanupLoop()
	go s.serveTCP(*addr)
	s.serveUDP(*addr)
}

// apexResponse answers NS/SOA (and NODATA for anything else) at the zone
// apex so public resolvers can verify the delegation points at this host.
func (s *Server) apexResponse(msg []byte, q *dnsmsg.Query) []byte {
	var rrs []dnsmsg.AnswerRR
	switch q.QType {
	case 2: // NS
		rrs = append(rrs, dnsmsg.AnswerRR{Type: 2, RData: wireNameOf(s.nsHost)})
	case 6: // SOA
		parent := s.domain
		if i := strings.Index(parent, "."); i >= 0 {
			parent = parent[i+1:]
		}
		rd := wireNameOf(s.nsHost)
		rd = append(rd, wireNameOf("hostmaster."+parent)...)
		var nums [20]byte
		binary.BigEndian.PutUint32(nums[0:4], 1)
		binary.BigEndian.PutUint32(nums[4:8], 7200)
		binary.BigEndian.PutUint32(nums[8:12], 600)
		binary.BigEndian.PutUint32(nums[12:16], 1209600)
		binary.BigEndian.PutUint32(nums[16:20], 60)
		rd = append(rd, nums[:]...)
		rrs = append(rrs, dnsmsg.AnswerRR{Type: 6, RData: rd})
	}
	return dnsmsg.BuildResponseRRs(msg, q, rrs, 60)
}

func wireNameOf(name string) []byte {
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
