// Package radio drives one Meshtastic node over its USB serial API: handshake, admin channel reads and writes, broadcast packets
package radio

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"meshtastic_qkd/internal/logx"
	"meshtastic_qkd/meshtastic/internal/pb"
)

// ErrNoReply means the radio sent no answer in time; with a phone attached over Bluetooth the phone can take the reply, so callers verify by reading back
var ErrNoReply = errors.New("radio: no reply")

const heartbeatEvery = 60 * time.Second // firmware drops an idle serial API client after some minutes, the Python client beats every 300s

type Info struct {
	Device      string
	NodeNum     uint32
	RebootCount uint32 // only some firmware builds keep it, 0 means unknown
	Firmware    string
	PioEnv      string
	LoRa        LoRa
	Exposure    Exposure
	Channels    map[int32]Channel
}

func (i Info) NodeID() string { return fmt.Sprintf("!%08x", i.NodeNum) }

// Packet is a decoded packet on PortQKD, PortApp or PortText
type Packet struct {
	From    uint32
	Channel uint32
	Port    uint32
	Payload []byte
}

type dumpState struct {
	nonce uint32
	info  Info
	done  chan struct{}
}

type Session struct {
	Device string

	rw  io.ReadWriteCloser
	log *logx.Logger

	wmu    sync.Mutex
	idMu   sync.Mutex
	nextID uint32

	mu      sync.Mutex
	info    Info
	waiters map[uint32]chan packet
	dump    *dumpState

	hops     atomic.Uint32 // hop limit of broadcasts; 0 reaches the direct neighbour only, nobody relays it
	packets  chan Packet
	done     chan struct{}
	err      error
	once     sync.Once
	rebooted atomic.Bool
}

// Open opens the serial port and completes the config handshake
func Open(ctx context.Context, device string, log *logx.Logger) (*Session, error) {
	f, err := OpenSerial(device)
	if err != nil {
		return nil, err
	}
	s := NewSession(f, device, log)
	hctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if _, err := s.Handshake(hctx); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// NewSession starts reading rw at once: the stream must always be drained or the firmware stalls on its own writes
func NewSession(rw io.ReadWriteCloser, device string, log *logx.Logger) *Session {
	var seed [4]byte
	rand.Read(seed[:])
	s := &Session{
		Device:  device,
		rw:      rw,
		log:     log,
		nextID:  binary.LittleEndian.Uint32(seed[:]),
		waiters: map[uint32]chan packet{},
		packets: make(chan Packet, 16),
		done:    make(chan struct{}),
	}
	s.hops.Store(3)
	go s.readLoop()
	go s.heartbeatLoop()
	return s
}

// SetHopLimit sets how far broadcasts travel: 0 for two radios in direct range, more only with relays between them
func (s *Session) SetHopLimit(n uint32) { s.hops.Store(min(n, 7)) }

func (s *Session) Done() <-chan struct{}  { return s.done }
func (s *Session) Packets() <-chan Packet { return s.packets }
func (s *Session) Rebooted() bool         { return s.rebooted.Load() }

func (s *Session) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

func (s *Session) Info() Info {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.info
}

// Close tells the firmware the client is leaving, then closes the port
func (s *Session) Close() error {
	select {
	case <-s.done:
	default:
		s.send(pb.NewWriter().Bool(toRadioDisconnect, true).Out())
	}
	s.fail(errors.New("radio: session closed"))
	return nil
}

// Handshake sends want_config_id and collects my_info, metadata, channels and LoRa config until config_complete_id echoes the nonce
// Without it the firmware streams nothing to this client, and nothing can be received
func (s *Session) Handshake(ctx context.Context) (Info, error) {
	d := &dumpState{nonce: nonceOnlyConfig, info: Info{Device: s.Device, Channels: map[int32]Channel{}}, done: make(chan struct{})}
	s.mu.Lock()
	s.dump = d
	s.mu.Unlock()

	if err := s.send(pb.NewWriter().Varint(toRadioWantConfig, uint64(d.nonce)).Out()); err != nil {
		return Info{}, err
	}
	select {
	case <-d.done:
	case <-ctx.Done():
		return Info{}, fmt.Errorf("radio: no config from %s: %w (wrong port, or firmware not Meshtastic?)", s.Device, ctx.Err())
	case <-s.done:
		return Info{}, s.Err()
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if d.info.NodeNum == 0 {
		return Info{}, fmt.Errorf("radio: config dump from %s had no my_info", s.Device)
	}
	s.info = d.info
	return s.info, nil
}

// GetChannel reads a channel slot through AdminMessage.get_channel_request, retrying when a reply goes missing
func (s *Session) GetChannel(ctx context.Context, index int32) (Channel, error) {
	req := pb.NewWriter().Varint(adminGetChannelRequest, uint64(index)+1).Out() // the firmware subtracts one
	for attempt := 1; attempt <= 4; attempt++ {
		p, err := s.adminRequest(ctx, req, 2*time.Second)
		if errors.Is(err, ErrNoReply) {
			continue
		}
		if err != nil {
			return Channel{}, err
		}
		if p.port == PortRouting {
			if code, ok := parseRoutingError(p.payload); ok && code != 0 {
				return Channel{}, fmt.Errorf("radio: get_channel %d refused: %s", index, routingErrorName(code))
			}
			continue
		}
		c, ok, err := parseAdminChannel(p.payload)
		if err != nil {
			return Channel{}, err
		}
		if ok && c.Index == index {
			return c, nil
		}
	}
	return Channel{}, fmt.Errorf("radio: no get_channel_response for channel %d after 4 tries: %w", index, ErrNoReply)
}

// WriteChannel sends one set_channel to the local node; the handler calls saveChanges(SEGMENT_CHANNELS, shouldReboot=false), so it never reboots
// With an edit transaction open the change stays in RAM, otherwise it is written to flash as well
func (s *Session) WriteChannel(ctx context.Context, channel []byte) error {
	return s.ack(ctx, pb.NewWriter().Bytes(adminSetChannel, channel).Out(), "set_channel")
}

// WriteDisabled empties a secondary channel slot
func (s *Session) WriteDisabled(ctx context.Context, index int32) error {
	return s.WriteChannel(ctx, disabledChannel(index))
}

// BeginEdit opens the firmware's settings transaction: until a commit, and only a commit reboots, set_channel changes RAM and skips the flash write
func (s *Session) BeginEdit(ctx context.Context) error {
	return s.ack(ctx, pb.NewWriter().Bool(adminBeginEditSettings, true).Out(), "begin_edit_settings")
}

// CommitEdit saves everything to flash and REBOOTS the radio, used only by qkdradio scrub
func (s *Session) CommitEdit(ctx context.Context) error {
	return s.ack(ctx, pb.NewWriter().Bool(adminCommitEditSettings, true).Out(), "commit_edit_settings")
}

// SendBroadcast transmits payload on a channel, encrypted by the firmware under that channel's PSK
func (s *Session) SendBroadcast(channel uint32, port uint64, payload []byte) error {
	pkt := encodeMeshPacket(Broadcast, channel, s.newID(), s.hops.Load(), encodeData(port, payload, false))
	return s.send(toRadioWithPacket(pkt))
}

func (s *Session) ack(ctx context.Context, admin []byte, what string) error {
	p, err := s.adminRequest(ctx, admin, 3*time.Second)
	if err != nil {
		return err
	}
	if p.port == PortRouting {
		if code, ok := parseRoutingError(p.payload); ok && code != 0 {
			return fmt.Errorf("radio: %s refused: %s", what, routingErrorName(code))
		}
	}
	return nil
}

// adminRequest sends an AdminMessage to the local node, from 0, which the firmware trusts without a session passkey, and waits for the reply naming its id
func (s *Session) adminRequest(ctx context.Context, admin []byte, wait time.Duration) (packet, error) {
	s.mu.Lock()
	node := s.info.NodeNum
	s.mu.Unlock()
	if node == 0 {
		return packet{}, errors.New("radio: admin request before handshake")
	}

	id := s.newID()
	ch := make(chan packet, 1)
	s.mu.Lock()
	s.waiters[id] = ch
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.waiters, id)
		s.mu.Unlock()
	}()

	if err := s.send(toRadioWithPacket(encodeMeshPacket(node, 0, id, 3, encodeData(PortAdmin, admin, true)))); err != nil {
		return packet{}, err
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case p := <-ch:
		return p, nil
	case <-t.C:
		return packet{}, ErrNoReply
	case <-ctx.Done():
		return packet{}, ctx.Err()
	case <-s.done:
		return packet{}, s.Err()
	}
}

func (s *Session) newID() uint32 {
	s.idMu.Lock()
	defer s.idMu.Unlock()
	s.nextID++
	if s.nextID == 0 {
		s.nextID = 1
	}
	return s.nextID
}

type writeDeadliner interface{ SetWriteDeadline(time.Time) error }

func (s *Session) send(payload []byte) error {
	frame, err := encodeFrame(payload)
	if err != nil {
		return err
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	select {
	case <-s.done:
		return s.Err()
	default:
	}
	if d, ok := s.rw.(writeDeadliner); ok {
		d.SetWriteDeadline(time.Now().Add(5 * time.Second))
	}
	if _, err := s.rw.Write(frame); err != nil {
		err = fmt.Errorf("radio: serial write: %w", err)
		s.fail(err)
		return err
	}
	return nil
}

func (s *Session) fail(err error) {
	s.once.Do(func() {
		s.mu.Lock()
		s.err = err
		s.mu.Unlock()
		close(s.done)
		s.rw.Close()
	})
}

func (s *Session) readLoop() {
	fr := newFrameReader(s.rw)
	for {
		buf, err := fr.next()
		if err != nil {
			s.fail(fmt.Errorf("radio: %s dropped off the serial port (unplugged or rebooted): %w", s.Device, err))
			return
		}
		m, err := parseFromRadio(buf)
		if err != nil {
			continue
		}
		s.dispatch(m)
	}
}

func (s *Session) dispatch(m fromRadio) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.dump

	switch m.kind {
	case fromRadioMyInfo:
		if d != nil {
			d.info.NodeNum = m.myInfo.nodeNum
			d.info.RebootCount = m.myInfo.rebootCount
			d.info.PioEnv = m.myInfo.pioEnv
		}
	case fromRadioMetadata:
		if d != nil {
			d.info.Firmware = parseFirmwareVersion(m.inner)
		}
	case fromRadioChannel:
		if d != nil {
			if c, err := parseChannel(m.inner); err == nil {
				d.info.Channels[c.Index] = c
			}
		}
	case fromRadioConfig:
		if d != nil {
			if l, ok := parseLoRa(m.inner); ok {
				d.info.LoRa = l
			}
			parseExposure(m.inner, &d.info.Exposure)
		}
	case fromRadioConfigComplete:
		if d != nil && m.nonce == d.nonce {
			s.dump = nil
			close(d.done)
		}
	case fromRadioRebooted:
		if m.rebooted {
			s.rebooted.Store(true)
		}
	case fromRadioPacket:
		p := m.packet
		if !p.decoded {
			return
		}
		if p.requestID != 0 {
			if ch, ok := s.waiters[p.requestID]; ok {
				select {
				case ch <- p:
				default:
				}
				return
			}
		}
		if p.port == PortQKD || p.port == PortApp || p.port == PortText {
			select {
			case s.packets <- Packet{From: p.from, Channel: p.channel, Port: uint32(p.port), Payload: p.payload}:
			default:
			}
		}
	}
}

func (s *Session) heartbeatLoop() {
	t := time.NewTicker(heartbeatEvery)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
			s.send(pb.NewWriter().Bytes(toRadioHeartbeat, nil).Out())
		}
	}
}
