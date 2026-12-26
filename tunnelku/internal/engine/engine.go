// Package engine implements the TunnelKu client: a local SOCKS5 server
// whose traffic is carried over DNS queries to a resolver for a tunnel
// domain (authoritative server implemented in cmd/server).
package engine

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"tunnelku/internal/dnsmsg"
	"tunnelku/internal/qtype"
	"tunnelku/internal/session"
	"tunnelku/internal/wire"
)

var b32dec = base32.StdEncoding.WithPadding(base32.NoPadding)

type dnsClient struct {
	conn    *net.UDPConn
	mu      sync.Mutex
	pending map[uint16]chan []byte
}

func newDNSClient(resolver *net.UDPAddr) (*dnsClient, error) {
	c, err := net.DialUDP("udp", nil, resolver)
	if err != nil {
		return nil, err
	}
	d := &dnsClient{conn: c, pending: make(map[uint16]chan []byte)}
	go d.readLoop()
	return d, nil
}

func (d *dnsClient) readLoop() {
	buf := make([]byte, 65535)
	for {
		n, err := d.conn.Read(buf)
		if err != nil {
			return
		}
		if n < 2 {
			continue
		}
		id := binary.BigEndian.Uint16(buf[:2])
		d.mu.Lock()
		ch, ok := d.pending[id]
		if ok {
			delete(d.pending, id)
		}
		d.mu.Unlock()
		if ok {
			ch <- append([]byte(nil), buf[:n]...)
		}
	}
}

func (d *dnsClient) query(msg []byte, timeout time.Duration) ([]byte, error) {
	id := binary.BigEndian.Uint16(msg[:2])
	ch := make(chan []byte, 1)
	d.mu.Lock()
	if _, taken := d.pending[id]; taken {
		d.mu.Unlock()
		return nil, fmt.Errorf("query id collision")
	}
	d.pending[id] = ch
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		delete(d.pending, id)
		d.mu.Unlock()
	}()
	if _, err := d.conn.Write(msg); err != nil {
		return nil, err
	}
	select {
	case resp := <-ch:
		return resp, nil
	case <-time.After(timeout):
		return nil, fmt.Errorf("dns timeout")
	}
}

type clientConn struct {
	id        uint16
	tcp       net.Conn // nil for UDP associated conn
	isUDP     bool
	openCh    chan error
	writeCh   chan []byte
	done      chan struct{}
	udpMu     sync.Mutex
	udpClient *net.UDPAddr
}

type Engine struct {
	resolver   string
	resolverIP *net.UDPAddr
	domain     string
	password   string
	socksAddr  string
	debug      bool

	sid     uint32
	sess    *session.Session
	parser  wire.FrameParser
	clients []*dnsClient
	cliCtr  atomic.Uint64
	idCtr   atomic.Uint32

	inflightLimit  int64
	inflight       atomic.Int64
	established    atomic.Bool
	estCh          chan struct{}
	estOnce        sync.Once
	lastPollNano   atomic.Int64
	burstUntilNano atomic.Int64
	pollInterval   time.Duration
	wakeCh         chan struct{}

	mu        sync.Mutex
	conns     map[uint16]*clientConn
	udpBySrc  map[string]*clientConn
	nextID    uint16
	udpSock   *net.UDPConn
	protectFn func(uintptr) bool
	qtypes    []uint16
	qctr      atomic.Uint64
	downCap   int

	ln       net.Listener
	stopCh   chan struct{}
	stopOnce sync.Once
}

func (e *Engine) wake() {
	select {
	case e.wakeCh <- struct{}{}:
	default:
	}
}

func (e *Engine) markEstablished() {
	e.establishOnceDo()
}
func (e *Engine) establishOnceDo() {
	e.estOnce.Do(func() {
		e.established.Store(true)
		close(e.estCh)
		e.wake()
	})
}

func (e *Engine) allocID() uint16 {
	e.mu.Lock()
	defer e.mu.Unlock()
	for {
		e.nextID++
		if e.nextID == 0 {
			continue
		}
		if _, used := e.conns[e.nextID]; !used {
			return e.nextID
		}
	}
}

func (e *Engine) queueFrame(f wire.Frame) {
	e.sess.Queue(wire.MarshalFrame(f))
	e.wake()
}

// onStream is the session delivery callback (serialized by session.recvMu).
func (e *Engine) onStream(data []byte) {
	frames, err := e.parser.Feed(data)
	if err != nil {
		log.Printf("[engine] frame parser error: %v", err)
		e.parser = wire.FrameParser{}
		return
	}
	for _, f := range frames {
		e.dispatch(f)
	}
}

func (e *Engine) dispatch(f wire.Frame) {
	e.mu.Lock()
	cc, ok := e.conns[f.ConnID]
	e.mu.Unlock()
	switch f.Type {
	case wire.FrameOpenOK, wire.FrameOpenErr:
		if !ok || cc.openCh == nil {
			return
		}
		var err error
		if f.Type == wire.FrameOpenErr {
			err = fmt.Errorf("open rejected code=%d", f.ErrCode)
		}
		select {
		case cc.openCh <- err:
		default:
		}
	case wire.FrameData:
		if !ok || cc.tcp == nil || cc.writeCh == nil {
			return
		}
		select {
		case cc.writeCh <- f.Payload:
		case <-cc.done:
		}
	case wire.FrameClose:
		if !ok {
			return
		}
		e.mu.Lock()
		delete(e.conns, f.ConnID)
		e.mu.Unlock()
		if cc.tcp != nil && cc.writeCh != nil {
			// ordered close: nil sentinel makes the writer flush queued DATA first
			select {
			case cc.writeCh <- nil:
			case <-cc.done:
			}
		}
	case wire.FrameUDP:
		if !ok || !cc.isUDP {
			return
		}
		cc.udpMu.Lock()
		dst := cc.udpClient
		cc.udpMu.Unlock()
		if dst == nil || e.udpSock == nil {
			return
		}
		pkt := append([]byte{0, 0, 0}, f.Addr.Marshal()...)
		pkt = append(pkt, f.Payload...)
		e.udpSock.WriteToUDP(pkt, dst)
	}
}

// nextQType rotates through the configured QTYPE list. The session
// retransmit timer gives fallback rotation: a packet whose query times
// out is resent later with the next QTYPE in the list.
func (e *Engine) nextQType() uint16 {
	if len(e.qtypes) == 0 {
		return dnsmsg.TypeTXT
	}
	idx := e.qctr.Add(1) - 1
	return e.qtypes[idx%uint64(len(e.qtypes))]
}

// queryPacket sends one packet as a DNS query and returns the response packet (may be nil).
func (e *Engine) queryPacket(pkt *wire.Packet, timeout time.Duration) (*wire.Packet, error) {
	name, err := wire.EncodeName(wire.EncodePacket(pkt), e.domain)
	if err != nil {
		return nil, err
	}
	idx := e.cliCtr.Add(1) - 1
	dc := e.clients[idx%uint64(len(e.clients))]
	// allocate a dns id not colliding in this client's pending map
	var id uint16
	var msg []byte
	for tries := 0; tries < 20; tries++ {
		id = uint16(e.idCtr.Add(1))
		msg = dnsmsg.BuildQuery(id, name, e.nextQType(), 1400)
		dc.mu.Lock()
		_, taken := dc.pending[id]
		dc.mu.Unlock()
		if !taken {
			break
		}
	}
	raw, err := dc.query(msg, timeout)
	if err != nil {
		return nil, err
	}
	resp, err := dnsmsg.ParseResponse(raw)
	if err != nil {
		return nil, err
	}
	rawMsg := raw
	if resp.TC {
		raw2, err := e.queryTCP(msg)
		if err != nil {
			return nil, err
		}
		resp, err = dnsmsg.ParseResponse(raw2)
		if err != nil {
			return nil, err
		}
		rawMsg = raw2
	}
	// Preferred: decode by the actual answer record type (any QTYPE).
	if len(resp.Answers) > 0 {
		t := resp.Answers[0].Type
		if rawAns, derr := qtype.Decode(t, rawMsg, resp.Answers); derr == nil {
			if rp, derr2 := wire.DecodePacket(rawAns); derr2 == nil && rp.SID == e.sid {
				if e.debug {
					log.Printf("[engine] pkt seq=%d ack=%d flags=%d plen=%d qtype=%d", rp.Seq, rp.Ack, rp.Flags, len(rp.Payload), t)
				}
				return rp, nil
			}
		}
	}
	if len(resp.TXT) == 0 {
		return nil, nil
	}
	joined := strings.ToUpper(strings.Join(resp.TXT, ""))
	rawPkt, err := b32dec.DecodeString(joined)
	if err != nil {
		return nil, fmt.Errorf("decode response packet: %w", err)
	}
	rp, err := wire.DecodePacket(rawPkt)
	if err != nil {
		return nil, err
	}
	if rp.SID != e.sid {
		return nil, fmt.Errorf("sid mismatch")
	}
	if e.debug {
		log.Printf("[engine] pkt seq=%d ack=%d flags=%d plen=%d", rp.Seq, rp.Ack, rp.Flags, len(rp.Payload))
	}
	return rp, nil
}

func (e *Engine) queryTCP(msg []byte) ([]byte, error) {
	addr := e.resolver
	d := net.Dialer{Timeout: 5 * time.Second}
	if e.protectFn != nil {
		d.Control = func(network, address string, c syscall.RawConn) error {
			var fd uintptr
			if err := c.Control(func(f uintptr) { fd = f }); err != nil {
				return err
			}
			if !e.protectFn(fd) {
				return fmt.Errorf("socket protect failed")
			}
			return nil
		}
	}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(msg)))
	if _, err := conn.Write(lb[:]); err != nil {
		return nil, err
	}
	if _, err := conn.Write(msg); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, lb[:]); err != nil {
		return nil, err
	}
	l := int(binary.BigEndian.Uint16(lb[:]))
	buf := make([]byte, l)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func (e *Engine) sendPacketAsync(pkt *wire.Packet) {
	defer e.inflight.Add(-1)
	rp, err := e.queryPacket(pkt, 4*time.Second)
	if err != nil {
		if e.debug {
			log.Printf("[engine] query err: %v", err)
		}
		e.wake()
		return
	}
	if rp == nil {
		e.wake()
		return
	}
	if rp.Flags&wire.FlagERR != 0 {
		log.Printf("[engine] server error: %s", string(rp.Payload))
	}
	if rp.Flags&wire.FlagSYNACK != 0 {
		e.markEstablished()
	}
	e.sess.OnPacket(rp)
	if rp.Flags&wire.FlagMORE != 0 || len(rp.Payload) > 0 {
		e.burstUntilNano.Store(time.Now().Add(2 * time.Second).UnixNano())
	}
	e.wake()
}

func (e *Engine) handshakeLoop() {
	h := sha256.Sum256([]byte(e.password))
	payload := append([]byte{}, h[:16]...)
	// payload: auth16 | 0x01 | 0x02 | downCap(uint16 BE)  (v2 extension)
	payload = append(payload, 1, 2, byte(e.downCap>>8), byte(e.downCap))
	for {
		select {
		case <-e.estCh:
			return
		case <-e.stopCh:
			return
		default:
		}
		pkt := &wire.Packet{SID: e.sid, Seq: 0, Ack: 0, Flags: wire.FlagSYN, Payload: payload}
		rp, err := e.queryPacket(pkt, 4*time.Second)
		if err == nil && rp != nil && rp.Flags&wire.FlagERR != 0 {
			log.Printf("[engine] handshake rejected: %s (retry in 3s)", string(rp.Payload))
			time.Sleep(3 * time.Second)
			continue
		}
		if err == nil && rp != nil && rp.Flags&wire.FlagSYNACK != 0 {
			log.Printf("[engine] handshake OK sid=%08x", e.sid)
			e.markEstablished()
			e.sess.OnPacket(rp)
			return
		}
		if e.debug {
			log.Printf("[engine] handshake retry err=%v", err)
		}
		time.Sleep(1 * time.Second)
	}
}

func (e *Engine) pump() {
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-e.wakeCh:
		case <-e.stopCh:
			return
		case <-ticker.C:
		}
		if !e.established.Load() {
			continue
		}
		// launch new/retransmit packets up to inflight limit
		for e.inflight.Load() < e.inflightLimit {
			pkt := e.sess.NextPacket(time.Now(), false)
			if pkt == nil {
				break
			}
			e.inflight.Add(1)
			go e.sendPacketAsync(pkt)
		}
		// Polls fetch downstream packets. While the server has signaled
		// more data recently (FlagMORE), keep up to inflightLimit polls
		// outstanding so throughput scales with the window instead of
		// one packet per RTT. When idle, send one poll per interval.
		if time.Now().UnixNano() < e.burstUntilNano.Load() {
			for e.inflight.Load() < e.inflightLimit {
				pkt := e.sess.NextPacket(time.Now(), true)
				if pkt == nil {
					break
				}
				e.inflight.Add(1)
				go e.sendPacketAsync(pkt)
			}
		} else if e.inflight.Load() == 0 {
			last := e.lastPollNano.Load()
			now := time.Now().UnixNano()
			if last == 0 || time.Duration(now-last) >= e.pollInterval {
				if pkt := e.sess.NextPacket(time.Now(), true); pkt != nil {
					e.lastPollNano.Store(now)
					e.inflight.Add(1)
					go e.sendPacketAsync(pkt)
				}
			}
		}
	}
}

// --- SOCKS5 server ---

func socksAddrFromRequest(r *net.TCPConn, atyp byte) (wire.Address, error) {
	var a wire.Address
	a.Kind = atyp
	switch atyp {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return a, err
		}
		a.IP = net.IP(b)
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return a, err
		}
		a.IP = net.IP(b)
	case 3:
		lb := []byte{0}
		if _, err := io.ReadFull(r, lb); err != nil {
			return a, err
		}
		b := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(r, b); err != nil {
			return a, err
		}
		a.Domain = string(b)
	default:
		return a, fmt.Errorf("bad atyp %d", atyp)
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(r, pb); err != nil {
		return a, err
	}
	a.Port = binary.BigEndian.Uint16(pb)
	return a, nil
}

func socksReply(w io.Writer, rep byte, bind wire.Address) {
	buf := []byte{5, rep, 0}
	if bind.Kind == 0 {
		bind = wire.Address{Kind: 1, IP: net.IPv4(127, 0, 0, 1), Port: 0}
	}
	buf = append(buf, bind.Marshal()...)
	w.Write(buf)
}

func (e *Engine) handleTCP(c net.Conn) {
	defer c.Close()
	tc, _ := c.(*net.TCPConn)
	head := make([]byte, 2)
	if _, err := io.ReadFull(c, head); err != nil {
		return
	}
	if head[0] != 5 {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil {
		return
	}
	if req[0] != 5 {
		return
	}
	cmd := req[1]
	addr, err := socksAddrFromRequest(tc, req[3])
	if err != nil {
		socksReply(c, 7, wire.Address{})
		return
	}
	switch cmd {
	case 1: // CONNECT
		e.handleConnect(c, addr)
	case 3: // UDP ASSOCIATE
		e.handleUDPAssoc(c)
	default:
		socksReply(c, 7, wire.Address{})
	}
}

func (e *Engine) handleConnect(c net.Conn, addr wire.Address) {
	id := e.allocID()
	cc := &clientConn{id: id, tcp: c, openCh: make(chan error, 1), writeCh: make(chan []byte, 256), done: make(chan struct{})}
	e.mu.Lock()
	e.conns[id] = cc
	e.mu.Unlock()
	e.queueFrame(wire.Frame{Type: wire.FrameOpen, ConnID: id, Addr: addr})
	if e.debug {
		log.Printf("[engine] socks connect #%d -> %s", id, addr.String())
	}
	select {
	case err := <-cc.openCh:
		if err != nil {
			socksReply(c, 4, wire.Address{})
			e.mu.Lock()
			delete(e.conns, id)
			e.mu.Unlock()
			return
		}
	case <-time.After(30 * time.Second):
		socksReply(c, 4, wire.Address{})
		e.mu.Lock()
		delete(e.conns, id)
		e.mu.Unlock()
		return
	}
	socksReply(c, 0, wire.Address{})
	// writer: stream -> socket
	go func() {
		defer close(cc.done)
		defer c.Close()
		for b := range cc.writeCh {
			if b == nil {
				return
			}
			if _, err := c.Write(b); err != nil {
				return
			}
		}
	}()
	buf := make([]byte, 32*1024)
	for {
		n, err := c.Read(buf)
		if n > 0 {
			e.queueFrame(wire.Frame{Type: wire.FrameData, ConnID: id, Payload: append([]byte(nil), buf[:n]...)})
		}
		if err != nil {
			break
		}
	}
	e.queueFrame(wire.Frame{Type: wire.FrameClose, ConnID: id})
	e.mu.Lock()
	delete(e.conns, id)
	e.mu.Unlock()
	select {
	case cc.writeCh <- nil:
	case <-cc.done:
	}
}

func (e *Engine) handleUDPAssoc(c net.Conn) {
	id := e.allocID()
	cc := &clientConn{id: id, isUDP: true}
	e.mu.Lock()
	e.conns[id] = cc
	e.mu.Unlock()
	_, portStr, _ := net.SplitHostPort(e.socksAddr)
	var port int
	fmt.Sscanf(portStr, "%d", &port)
	bind := wire.Address{Kind: 1, IP: net.IPv4(127, 0, 0, 1), Port: uint16(port)}
	socksReply(c, 0, bind)
	if e.debug {
		log.Printf("[engine] socks udp-associate #%d", id)
	}
	io.Copy(io.Discard, c) // control conn; discard until closed
	e.queueFrame(wire.Frame{Type: wire.FrameClose, ConnID: id})
	e.mu.Lock()
	delete(e.conns, id)
	for k, v := range e.udpBySrc {
		if v == cc {
			delete(e.udpBySrc, k)
		}
	}
	e.mu.Unlock()
}

func (e *Engine) udpLoop() {
	buf := make([]byte, 65535)
	for {
		n, src, err := e.udpSock.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n < 4 || buf[2] != 0 {
			continue // RSV(2) + FRAG must be 0
		}
		addr, consumed, err := wire.ParseAddress(buf[3:n])
		if err != nil {
			continue
		}
		payload := append([]byte(nil), buf[3+consumed:n]...)
		key := src.String()
		e.mu.Lock()
		cc, ok := e.udpBySrc[key]
		if !ok {
			// find any udp assoc conn (hev uses one assoc)
			for _, cand := range e.conns {
				if cand.isUDP {
					cc = cand
					e.udpBySrc[key] = cc
					ok = true
					break
				}
			}
		}
		e.mu.Unlock()
		if !ok || cc == nil {
			continue
		}
		cc.udpMu.Lock()
		cc.udpClient = src
		cc.udpMu.Unlock()
		e.queueFrame(wire.Frame{Type: wire.FrameUDP, ConnID: cc.id, Addr: addr, Payload: payload})
	}
}

func (e *Engine) acceptLoop() {
	for {
		c, err := e.ln.Accept()
		if err != nil {
			select {
			case <-e.stopCh:
				return
			default:
			}
			log.Printf("[engine] accept: %v", err)
			return
		}
		go e.handleTCP(c)
	}
}

// Config configures a tunnel engine instance.
type Config struct {
	Resolver  string // resolver host:port, e.g. "1.1.1.1:53"
	Domain    string // tunnel domain
	Password  string
	SocksAddr string // local SOCKS5 listen addr, e.g. "127.0.0.1:18080"
	PollMs    int
	Inflight  int
	Sockets   int
	Debug     bool
	// Protect, if set, is called with the fd of each outbound socket
	// (Android VpnService.protect) so traffic bypasses the VPN tunnel.
	Protect func(fd uintptr) bool
	// QTypes lists transport QTYPE codes in preference order. Empty = [TXT].
	QTypes []uint16
}

// Start builds an Engine and starts serving in background goroutines.
func Start(cfg Config) (*Engine, error) {
	if cfg.Domain == "" || cfg.Password == "" {
		return nil, fmt.Errorf("domain and password required")
	}
	if cfg.Resolver == "" {
		cfg.Resolver = "1.1.1.1:53"
	}
	if cfg.SocksAddr == "" {
		cfg.SocksAddr = "127.0.0.1:18080"
	}
	if cfg.PollMs <= 0 {
		cfg.PollMs = 100
	}
	if cfg.Inflight <= 0 {
		cfg.Inflight = 64
	}
	if cfg.Sockets <= 0 {
		cfg.Sockets = 2
	}
	qts := cfg.QTypes
	if len(qts) == 0 {
		qts = []uint16{dnsmsg.TypeTXT}
	}
	resolverIP, err := net.ResolveUDPAddr("udp", cfg.Resolver)
	if err != nil {
		return nil, fmt.Errorf("resolve resolver: %w", err)
	}
	var sidb [4]byte
	if _, err := rand.Read(sidb[:]); err != nil {
		return nil, err
	}
	sid := binary.BigEndian.Uint32(sidb[:])
	if sid == 0 {
		sid = 1
	}
	e := &Engine{
		resolver: cfg.Resolver, resolverIP: resolverIP, domain: cfg.Domain, password: cfg.Password,
		socksAddr: cfg.SocksAddr, debug: cfg.Debug, sid: sid,
		estCh: make(chan struct{}), wakeCh: make(chan struct{}, 1), stopCh: make(chan struct{}),
		conns: make(map[uint16]*clientConn), udpBySrc: make(map[string]*clientConn),
		inflightLimit: int64(cfg.Inflight), pollInterval: time.Duration(cfg.PollMs) * time.Millisecond,
		protectFn: cfg.Protect,
		qtypes:    qts,
		downCap:   qtype.MinDownPayload(qts),
	}
	e.idCtr.Store(uint32(time.Now().UnixNano() & 0xffff))
	maxChunk := wire.MaxPacketPayload(cfg.Domain)
	e.sess = session.New(sid, session.Config{MaxChunk: maxChunk, MaxInflight: cfg.Inflight, Retransmit: 900 * time.Millisecond}, e.onStream)
	closeClients := func() {
		for _, c := range e.clients {
			c.conn.Close()
		}
	}
	for i := 0; i < cfg.Sockets; i++ {
		dc, err := newDNSClient(resolverIP)
		if err != nil {
			closeClients()
			return nil, fmt.Errorf("dns client: %w", err)
		}
		e.clients = append(e.clients, dc)
		if cfg.Protect != nil {
			if f, ferr := dc.conn.File(); ferr == nil {
				cfg.Protect(f.Fd())
				f.Close()
			}
		}
	}
	udpAddr, err := net.ResolveUDPAddr("udp", cfg.SocksAddr)
	if err != nil {
		return nil, err
	}
	// Bind with retry: a previous engine instance (ping test / reconnect)
	// may still be releasing the SOCKS port.
	bindDeadline := time.Now().Add(3 * time.Second)
	for {
		e.udpSock, err = net.ListenUDP("udp", udpAddr)
		if err == nil {
			break
		}
		if time.Now().After(bindDeadline) {
			closeClients()
			return nil, fmt.Errorf("listen udp %s: %w", cfg.SocksAddr, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	for {
		e.ln, err = net.Listen("tcp", cfg.SocksAddr)
		if err == nil {
			break
		}
		if time.Now().After(bindDeadline) {
			e.udpSock.Close()
			closeClients()
			return nil, fmt.Errorf("listen tcp %s: %w", cfg.SocksAddr, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	go e.udpLoop()
	go e.handshakeLoop()
	go e.pump()
	go e.acceptLoop()
	log.Printf("[engine] TunnelKu engine sid=%08x socks=%s resolver=%s domain=%s upChunk=%d", sid, cfg.SocksAddr, cfg.Resolver, cfg.Domain, maxChunk)
	return e, nil
}

// Ready reports whether the tunnel handshake has completed.
func (e *Engine) Ready() bool { return e.established.Load() }

// Close stops the engine and releases listeners and sockets. Safe to call once.
func (e *Engine) Close() {
	e.stopOnce.Do(func() { close(e.stopCh) })
	if e.ln != nil {
		e.ln.Close()
	}
	if e.udpSock != nil {
		e.udpSock.Close()
	}
	for _, dc := range e.clients {
		dc.conn.Close()
	}
}
