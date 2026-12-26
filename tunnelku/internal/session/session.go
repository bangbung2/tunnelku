// Package session implements the reliable byte-stream layer carried
// inside wire packets: chunking, cumulative ACKs, out-of-order buffering
// and retransmission. Used identically by client engine and server;
// the two directions are managed by the same struct on each peer.
package session

import (
	"sync"
	"sync/atomic"
	"time"
	"tunnelku/internal/wire"
)

type Config struct {
	MaxChunk    int           // max payload bytes per packet
	MaxInflight int           // max unacked chunks before pausing new sends (client)
	Retransmit  time.Duration // resend oldest unacked after this
}

type chunk struct {
	seq      uint32
	data     []byte
	lastSent time.Time
}

type Session struct {
	sid uint32
	cfg Config

	sendMu   sync.Mutex
	queue    []byte // stream bytes not yet assigned to a chunk
	chunks   []*chunk
	sendNext uint32

	recvMu   sync.Mutex
	recvBuf  map[uint32][]byte
	recvNext uint32
	recvAck  atomic.Uint32

	onStream func([]byte)
}

func New(sid uint32, cfg Config, onStream func([]byte)) *Session {
	if cfg.MaxChunk <= 0 {
		cfg.MaxChunk = 100
	}
	if cfg.MaxInflight <= 0 {
		cfg.MaxInflight = 64
	}
	if cfg.Retransmit <= 0 {
		cfg.Retransmit = 800 * time.Millisecond
	}
	return &Session{sid: sid, cfg: cfg, recvBuf: make(map[uint32][]byte), onStream: onStream}
}

func (s *Session) SID() uint32 { return s.sid }

// SetMaxChunk shrinks the chunk size for new data (handshake capability
// negotiation). Existing unacked chunks are unaffected.
func (s *Session) SetMaxChunk(n int) {
	if n <= 0 {
		return
	}
	s.sendMu.Lock()
	if n < s.cfg.MaxChunk {
		s.cfg.MaxChunk = n
	}
	s.sendMu.Unlock()
}

// Queue appends stream bytes to the send queue.
func (s *Session) Queue(data []byte) {
	if len(data) == 0 {
		return
	}
	s.sendMu.Lock()
	s.queue = append(s.queue, data...)
	s.sendMu.Unlock()
}

func (s *Session) RecvNext() uint32 { return s.recvAck.Load() }

// HasPending reports unsent queue or unacked chunks remain.
func (s *Session) HasPending() bool {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	return len(s.queue) > 0 || len(s.chunks) > 0
}

func (s *Session) Inflight() int {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	return len(s.chunks)
}

func (s *Session) mkPacket(seq uint32, payload []byte, flags byte) *wire.Packet {
	return &wire.Packet{SID: s.sid, Seq: seq, Ack: s.recvAck.Load(), Flags: flags, Payload: payload}
}

// NextPacket chooses the next packet for the client-style pump:
// new data first (up to MaxInflight), then retransmit, then poll.
func (s *Session) NextPacket(now time.Time, allowPoll bool) *wire.Packet {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	// new chunk
	if len(s.queue) > 0 && len(s.chunks) < s.cfg.MaxInflight {
		return s.takeNewLocked(now)
	}
	// retransmit oldest due
	if len(s.chunks) > 0 && now.Sub(s.chunks[0].lastSent) >= s.cfg.Retransmit {
		c := s.chunks[0]
		c.lastSent = now
		p := s.mkPacketLocked(c.seq, c.data)
		if len(s.queue) > 0 || len(s.chunks) > 0 {
			p.Flags |= wire.FlagMORE
		}
		return p
	}
	if allowPoll {
		return s.mkPacketLocked(s.sendNext, nil)
	}
	return nil
}

// NextPacketForResponse is the server-style selection (one packet per DNS
// response): new data, else resend oldest unacked, else ack/poll packet.
func (s *Session) NextPacketForResponse(now time.Time) *wire.Packet {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	if len(s.queue) > 0 {
		return s.takeNewLocked(now)
	}
	if len(s.chunks) > 0 {
		c := s.chunks[0]
		c.lastSent = now
		p := s.mkPacketLocked(c.seq, c.data)
		p.Flags |= wire.FlagMORE
		return p
	}
	return s.mkPacketLocked(s.sendNext, nil)
}

func (s *Session) takeNewLocked(now time.Time) *wire.Packet {
	n := s.cfg.MaxChunk
	if len(s.queue) < n {
		n = len(s.queue)
	}
	data := append([]byte(nil), s.queue[:n]...)
	seq := s.sendNext
	s.chunks = append(s.chunks, &chunk{seq: seq, data: data, lastSent: now})
	s.sendNext += uint32(n)
	s.queue = append([]byte(nil), s.queue[n:]...)
	p := s.mkPacketLocked(seq, data)
	if len(s.queue) > 0 || len(s.chunks) > 1 {
		p.Flags |= wire.FlagMORE
	}
	return p
}

func (s *Session) mkPacketLocked(seq uint32, payload []byte) *wire.Packet {
	return &wire.Packet{SID: s.sid, Seq: seq, Ack: s.recvAck.Load(), Flags: wire.FlagPOLL, Payload: payload}
}

// OnPacket processes an incoming packet: ack pruning + data reassembly.
// Stream delivery callback is invoked in-order, serialized by recvMu.
func (s *Session) OnPacket(p *wire.Packet) {
	// ack pruning (send side)
	s.sendMu.Lock()
	if p.Ack > 0 && p.Ack <= s.sendNext {
		for len(s.chunks) > 0 {
			c := s.chunks[0]
			if c.seq+uint32(len(c.data)) <= p.Ack {
				s.chunks = s.chunks[1:]
			} else {
				break
			}
		}
	}
	s.sendMu.Unlock()

	if len(p.Payload) == 0 {
		return
	}
	s.recvMu.Lock()
	defer s.recvMu.Unlock()
	seq := p.Seq
	data := p.Payload
	end := seq + uint32(len(data))
	if end <= s.recvNext {
		return // duplicate
	}
	if seq < s.recvNext {
		trim := s.recvNext - seq
		data = data[trim:]
		seq = s.recvNext
	}
	if _, ok := s.recvBuf[seq]; !ok {
		s.recvBuf[seq] = append([]byte(nil), data...)
	}
	var out []byte
	for {
		c, ok := s.recvBuf[s.recvNext]
		if !ok {
			break
		}
		out = append(out, c...)
		delete(s.recvBuf, s.recvNext)
		s.recvNext += uint32(len(c))
		s.recvAck.Store(s.recvNext)
	}
	if len(out) > 0 && s.onStream != nil {
		s.onStream(out)
	}
}
