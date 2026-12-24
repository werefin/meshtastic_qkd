package link

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"meshtastic_qkd/internal/agentproto"
	"meshtastic_qkd/internal/logx"
	"meshtastic_qkd/kms/internal/etsi014"
)

// Two QKD boxes sharing keys: enc_keys on one side, dec_keys once on the other, as a real KMS pair does

type boxes struct {
	mu      sync.Mutex
	store   map[string][]byte
	n       int
	decs    int
	corrupt bool // slave's box hands out a different key for the same key_ID
}

type masterBox struct{ *boxes }
type slaveBox struct{ *boxes }

func (b masterBox) EncKeys(_ context.Context, n int) ([]etsi014.Key, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []etsi014.Key
	for i := 0; i < n; i++ {
		b.n++
		id := fmt.Sprintf("0000%04x-0000-4000-8000-000000000000", b.n)
		k := make([]byte, 32)
		rand.Read(k)
		b.store[id] = append([]byte{}, k...)
		out = append(out, etsi014.Key{ID: id, Bytes: k})
	}
	return out, nil
}

func (b slaveBox) DecKey(_ context.Context, id string) (etsi014.Key, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.decs++
	k, ok := b.store[id]
	if !ok {
		return etsi014.Key{}, fmt.Errorf("no key %s", id)
	}
	delete(b.store, id) // handed out once, like a real KMS
	if b.corrupt {
		k[0] ^= 1
	}
	return etsi014.Key{ID: id, Bytes: k}, nil
}

func (masterBox) DecKey(context.Context, string) (etsi014.Key, error) {
	panic("master never calls dec_keys")
}
func (slaveBox) EncKeys(context.Context, int) ([]etsi014.Key, error) {
	panic("slave never calls enc_keys")
}
func (masterBox) DecKeys(context.Context, []string) ([]etsi014.Key, error) {
	panic("master never calls dec_keys")
}

func (b slaveBox) DecKeys(ctx context.Context, ids []string) ([]etsi014.Key, error) {
	var out []etsi014.Key
	for _, id := range ids {
		k, err := b.DecKey(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, nil
}

func (masterBox) Status(context.Context) (etsi014.Status, error) {
	return etsi014.Status{StoredKeyCount: 100}, nil
}
func (slaveBox) Status(context.Context) (etsi014.Status, error) {
	return etsi014.Status{StoredKeyCount: 100}, nil
}

// The air: a packet reaches every other radio holding the same key on some channel, and that radio reports which channel decrypted it

type sent struct {
	from    uint32
	slot    string
	port    uint32
	key     []byte
	payload []byte
}

type air struct {
	mu     sync.Mutex
	radios []*fakeRadio
	log    []sent
	drop   func(s sent, m wireMsg) bool
}

type fakeRadio struct {
	air     *air
	node    uint32
	mu      sync.Mutex
	qkd     []byte
	ctrl    []byte
	pending []byte
	fires   int
	parked  bool
	busy    int // sends refused as "radio not connected", as while the agent scrubs at start
	rx      chan agentproto.Event
}

func (a *air) radio(node uint32) *fakeRadio {
	r := &fakeRadio{air: a, node: node, rx: make(chan agentproto.Event, 32)}
	r.qkd = make([]byte, 32)
	rand.Read(r.qkd) // radios start parked on unrelated keys
	a.mu.Lock()
	a.radios = append(a.radios, r)
	a.mu.Unlock()
	return r
}

func (r *fakeRadio) Prepare(_ context.Context, key []byte, _ string, _ uint64) error {
	r.mu.Lock()
	r.pending = append([]byte{}, key...)
	r.mu.Unlock()
	return nil
}
func (r *fakeRadio) Fire(context.Context) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pending == nil {
		return "", fmt.Errorf("nothing prepared")
	}
	r.qkd, r.pending, r.parked = r.pending, nil, false
	r.fires++
	return agentproto.Fingerprint(r.qkd), nil
}
func (r *fakeRadio) Abort(context.Context) { r.mu.Lock(); r.pending = nil; r.mu.Unlock() }
func (r *fakeRadio) Apply(_ context.Context, key []byte, _ string) error {
	r.mu.Lock()
	r.qkd = append([]byte{}, key...)
	r.mu.Unlock()
	return nil
}
func (r *fakeRadio) Park(context.Context) error {
	r.mu.Lock()
	r.qkd = make([]byte, 32)
	rand.Read(r.qkd)
	r.parked = true
	r.mu.Unlock()
	return nil
}
func (r *fakeRadio) SetControl(_ context.Context, key []byte) error {
	r.mu.Lock()
	r.ctrl = append([]byte{}, key...)
	r.mu.Unlock()
	return nil
}
func (r *fakeRadio) Send(_ context.Context, slot string, port uint32, payload []byte) error {
	r.mu.Lock()
	if r.busy > 0 {
		r.busy--
		r.mu.Unlock()
		return errors.New("radio not connected")
	}
	key := r.qkd
	if slot == agentproto.SlotControl {
		key = r.ctrl
	}
	key = append([]byte{}, key...)
	r.mu.Unlock()

	s := sent{from: r.node, slot: slot, port: port, key: key, payload: append([]byte{}, payload...)}
	m, _ := decodeMsg(payload)
	r.air.mu.Lock()
	r.air.log = append(r.air.log, s)
	drop := r.air.drop != nil && r.air.drop(s, m)
	radios := append([]*fakeRadio{}, r.air.radios...)
	r.air.mu.Unlock()
	if drop {
		return nil
	}
	for _, o := range radios {
		if o == r {
			continue
		}
		o.mu.Lock()
		slotThere := ""
		switch {
		case bytes.Equal(o.qkd, key):
			slotThere = agentproto.SlotQKD
		case bytes.Equal(o.ctrl, key):
			slotThere = agentproto.SlotControl
		}
		o.mu.Unlock()
		if slotThere != "" {
			ev := agentproto.Event{Ev: agentproto.EvRx, Slot: slotThere, From: r.node, Port: port, Payload: s.payload}
			go func(o *fakeRadio) { // airtime; a full receive queue drops the packet, as a radio would
				time.Sleep(20 * time.Millisecond)
				select {
				case o.rx <- ev:
				default:
				}
			}(o)
		}
	}
	return nil
}
func (r *fakeRadio) Rx() <-chan agentproto.Event { return r.rx }
func (r *fakeRadio) Info() *agentproto.RadioInfo {
	return &agentproto.RadioInfo{NodeNum: r.node, Preset: "SHORT_TURBO"}
}
func (r *fakeRadio) state() ([]byte, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]byte{}, r.qkd...), r.fires
}

type pair struct {
	b         *boxes
	air       *air
	mr, sr    *fakeRadio
	m, s      *Node
	sopt      Options
	ctx       context.Context
	stop      func()
	stopSlave func()
}

func freeUDP(t *testing.T) string {
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().String()
}

func startPair(t *testing.T, b *boxes, udp bool, interval time.Duration) *pair {
	t.Helper()
	a := &air{}
	p := &pair{b: b, air: a, mr: a.radio(0x1111), sr: a.radio(0x2222)}
	ctrl := ControlKey("SAE_A", "SAE_B", nil)
	base := Options{Interval: interval, MaxKeyAge: 0, Confirm: true, AppLayer: true, ControlKey: ctrl, Hop: 120 * time.Millisecond, HelloGap: time.Millisecond}
	mopt, sopt := base, base
	mopt.Role, sopt.Role = "master", "slave"
	mopt.StateDir, sopt.StateDir = t.TempDir(), t.TempDir()
	if udp {
		ma, sa := freeUDP(t), freeUDP(t)
		mopt.Listen, mopt.Peer = ma, sa
		sopt.Listen, sopt.Peer = sa, ma
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	p.ctx, p.sopt = ctx, sopt
	p.stop = func() { cancel(); wg.Wait() }
	t.Cleanup(p.stop)

	sctx, scancel := context.WithCancel(ctx)
	sdone := make(chan struct{})
	p.stopSlave = func() { scancel(); <-sdone }
	p.s = New(sopt, slaveBox{b}, p.sr, logx.Discard())
	p.m = New(mopt, masterBox{b}, p.mr, logx.Discard())
	wg.Add(2)
	go func() { defer wg.Done(); defer close(sdone); p.s.Run(sctx) }()
	go func() { defer wg.Done(); p.m.Run(ctx) }()
	return p
}

func waitFor(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func fires(r *fakeRadio) int { _, f := r.state(); return f }

// sameKeys waits for both radios to hold one key: right at a switch they may differ for a few milliseconds, which is expected
func sameKeys(t *testing.T, p *pair) []byte {
	t.Helper()
	var mk []byte
	waitFor(t, 5*time.Second, "both radios on the same key", func() bool {
		var sk []byte
		mk, _ = p.mr.state()
		sk, _ = p.sr.state()
		return bytes.Equal(mk, sk)
	})
	return mk
}

// Radio only, the deployment between two buildings: bootstrap over the control channel, then each next key_ID travels encrypted under the
// current QKD key
func TestRotationOverTheAir(t *testing.T) {
	b := &boxes{store: map[string][]byte{}}
	p := startPair(t, b, false, 2*time.Second)

	waitFor(t, 15*time.Second, "three rotations", func() bool { return fires(p.mr) >= 3 && fires(p.sr) >= 3 })
	waitFor(t, 5*time.Second, "slave to catch up", func() bool { return p.s.currentID() == p.m.currentID() })
	sameKeys(t, p)

	p.air.mu.Lock()
	defer p.air.mu.Unlock()
	var proposals []string
	for _, s := range p.air.log {
		m, _ := decodeMsg(s.payload)
		if m.Type == msgPropose {
			proposals = append(proposals, s.slot)
		}
		if (m.Type == msgSwitched || m.Type == msgActive) && s.slot != agentproto.SlotQKD {
			t.Fatalf("%s must go under the new QKD key, went on %s", msgNames[m.Type], s.slot)
		}
	}
	if proposals[0] != agentproto.SlotControl {
		t.Fatal("first proposal must bootstrap over the control channel")
	}
	if proposals[len(proposals)-1] != agentproto.SlotQKD {
		t.Fatalf("once in step, proposals must travel under the current QKD key: %v", proposals)
	}
}

// Lost packets on the air: a lost PROPOSE, ACCEPT and SWITCHED are each repeated, the rotation still completes
func TestLossyAirRecovers(t *testing.T) {
	b := &boxes{store: map[string][]byte{}}
	lost := map[byte]bool{}
	p := startPair(t, b, false, time.Minute)
	p.air.mu.Lock()
	p.air.drop = func(_ sent, m wireMsg) bool {
		if !lost[m.Type] && (m.Type == msgPropose || m.Type == msgAccept || m.Type == msgSwitched) {
			lost[m.Type] = true
			return true
		}
		return false
	}
	p.air.mu.Unlock()
	waitFor(t, 20*time.Second, "rotation despite losses", func() bool { return fires(p.mr) >= 1 && fires(p.sr) >= 1 && p.m.isInSync() })
	sameKeys(t, p)
}

// Slave's box returns a different key for the same key_ID: nothing activates anywhere
func TestMismatchedBoxesNeverActivate(t *testing.T) {
	b := &boxes{store: map[string][]byte{}, corrupt: true}
	p := startPair(t, b, false, time.Minute)
	time.Sleep(3 * time.Second)
	if fires(p.mr) != 0 || fires(p.sr) != 0 {
		t.Fatal("a radio switched to an unconfirmed key")
	}
}

// A replayed PROPOSE, and a forged one with a made-up key, change nothing
func TestReplayAndForgeryIgnored(t *testing.T) {
	b := &boxes{store: map[string][]byte{}}
	p := startPair(t, b, false, time.Minute)
	waitFor(t, 10*time.Second, "first rotation", func() bool { return fires(p.sr) >= 1 && p.m.isInSync() })
	key := sameKeys(t, p)

	p.air.mu.Lock()
	var old []byte
	for _, s := range p.air.log {
		if m, _ := decodeMsg(s.payload); m.Type == msgPropose {
			old = s.payload
		}
	}
	p.air.mu.Unlock()
	b.mu.Lock()
	decs := b.decs
	b.mu.Unlock()

	attacker := p.air.radio(0x6666)
	attacker.SetControl(context.Background(), ControlKey("SAE_A", "SAE_B", nil))
	time.Sleep(1100 * time.Millisecond)
	attacker.Send(context.Background(), agentproto.SlotControl, portCoord, old) // replay
	time.Sleep(1100 * time.Millisecond)

	forged := wireMsg{Type: msgPropose, Epoch: 99, KeyID: "deadbeef-0000-4000-8000-000000000000"}
	fake := make([]byte, 32)
	forged.seal(fake, 0x6666)
	attacker.Send(context.Background(), agentproto.SlotControl, portCoord, forged.encode())
	sw := wireMsg{Type: msgSwitch, Epoch: 99}
	sw.seal(fake, 0x6666)
	attacker.Send(context.Background(), agentproto.SlotControl, portCoord, sw.encode())
	time.Sleep(500 * time.Millisecond)

	if now, f := p.sr.state(); !bytes.Equal(now, key) || f != 1 {
		t.Fatal("slave switched on attacker input")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.decs-decs > 1 {
		t.Fatalf("replay drove slave's box %d times", b.decs-decs)
	}
}

// A restarted slave has no key, its HELLO makes master rotate at once instead of waiting a full interval
func TestSlaveRestartResyncs(t *testing.T) {
	b := &boxes{store: map[string][]byte{}}
	p := startPair(t, b, false, time.Hour)
	waitFor(t, 10*time.Second, "first rotation", func() bool { return fires(p.sr) >= 1 && p.m.isInSync() })

	p.stopSlave()
	p.sr.Park(context.Background())
	s2 := New(p.sopt, slaveBox{b}, p.sr, logx.Discard())
	ctx, cancel := context.WithCancel(p.ctx)
	done := make(chan struct{})
	defer func() { cancel(); <-done }()
	go func() { defer close(done); s2.Run(ctx) }()
	waitFor(t, 15*time.Second, "resync", func() bool { return s2.currentID() != "" && s2.currentID() == p.m.currentID() })
	sameKeys(t, p)
}

// Slave started while its radio is still busy: HELLO goes out on retry, master rotates without waiting an interval
func TestSlaveHelloRetriedWhileRadioBusy(t *testing.T) {
	b := &boxes{store: map[string][]byte{}}
	p := startPair(t, b, false, time.Hour)
	waitFor(t, 10*time.Second, "first rotation", func() bool { return fires(p.sr) >= 1 && p.m.isInSync() })

	p.stopSlave()
	p.sr.Park(context.Background())
	p.sr.mu.Lock()
	p.sr.busy = 1
	p.sr.mu.Unlock()
	s2 := New(p.sopt, slaveBox{b}, p.sr, logx.Discard())
	ctx, cancel := context.WithCancel(p.ctx)
	done := make(chan struct{})
	defer func() { cancel(); <-done }()
	go func() { defer close(done); s2.Run(ctx) }()
	waitFor(t, 15*time.Second, "resync after retried HELLO", func() bool { return s2.currentID() != "" && s2.currentID() == p.m.currentID() })
	sameKeys(t, p)
}

// UDP between the Pis when their networks are routed: same messages, same tags, the over-the-air proof still under the new key
func TestRotationWithUDP(t *testing.T) {
	b := &boxes{store: map[string][]byte{}}
	p := startPair(t, b, true, time.Minute)
	waitFor(t, 10*time.Second, "rotation", func() bool { return fires(p.mr) >= 1 && fires(p.sr) >= 1 && p.m.isInSync() })
	sameKeys(t, p)
	p.air.mu.Lock()
	defer p.air.mu.Unlock()
	for _, s := range p.air.log {
		m, _ := decodeMsg(s.payload)
		if m.Type == msgPropose || m.Type == msgAccept {
			t.Fatal("with a peer, coordination must go over UDP, not airtime")
		}
	}
}

// Rotation stops: once the key is older than max_key_age the radio is parked on a random key
func TestStaleKeyFailsClosed(t *testing.T) {
	r := (&air{}).radio(0x1)
	key := make([]byte, 32)
	n := New(Options{Role: "master", MaxKeyAge: 50 * time.Millisecond}, masterBox{&boxes{store: map[string][]byte{}}}, r, logx.Discard())
	r.Apply(context.Background(), key, "id")
	n.activate(newKey(1, "id", key, "app", make([]byte, 32)))
	time.Sleep(100 * time.Millisecond)
	n.checkAge(context.Background())
	if !r.parked || n.currentID() != "" {
		t.Fatal("stale key not parked")
	}
	if _, err := n.SendApp(context.Background(), "after park"); err == nil {
		t.Fatal("application key still usable after parking")
	}
}

func TestWireRoundTrip(t *testing.T) {
	k := bytes.Repeat([]byte{7}, 32)
	for _, id := range []string{"6f1c3b2a-9d4e-4f00-8a11-0123456789ab", "QKD-KEY:0042", "6F1C3B2A-9D4E-4F00-8A11-0123456789AB"} {
		m := wireMsg{Type: msgPropose, Epoch: 42, KeyID: id, Delay: 1500}
		m.seal(k, 0xabcd)
		b := m.encode()
		got, err := decodeMsg(b)
		if err != nil || got.KeyID != id || !got.verify(k, 0xabcd) {
			t.Fatalf("%q: %v %+v", id, err, got)
		}
		if got.verify(k, 0xabce) {
			t.Fatal("tag does not bind the sender")
		}
		b[len(b)-17] ^= 1
		if g2, _ := decodeMsg(b); g2.verify(k, 0xabcd) {
			t.Fatal("tampered message verified")
		}
	}
	if m := (wireMsg{Type: msgPropose, KeyID: "6f1c3b2a-9d4e-4f00-8a11-0123456789ab"}); len(m.encode()) != 45 {
		t.Fatalf("UUID message is %d bytes, want 45", len(m.encode()))
	}
	skip := wireMsg{Type: msgPropose, Epoch: 8, KeyID: "38c0a690b1e44625bcb580624fec701d", AppKeyID: "48c0a690b1e44625bcb580624fec701d"}
	skip.seal(k, 1)
	if b := skip.encode(); len(b) != 61 {
		t.Fatalf("SKIP keyIds take %d bytes, want 61 like two UUIDs", len(b))
	} else if got, err := decodeMsg(b); err != nil || got.KeyID != skip.KeyID || got.AppKeyID != skip.AppKeyID || !got.verify(k, 1) {
		t.Fatalf("SKIP keyId round trip: %v %+v", err, got)
	}
	for _, id := range []string{strings.Repeat("a", 63), strings.Repeat("ab", 63), "ABCDEF", "abc"} {
		if !wireID(id) {
			t.Fatalf("%q should fit", id)
		}
		if got, err := decodeMsg((wireMsg{Type: msgHello, KeyID: id}).encode()); err != nil || got.KeyID != id {
			t.Fatalf("%q did not survive the round trip: %v %q", id, err, got.KeyID)
		}
	}
	if wireID(strings.Repeat("x", 64)) || wireID(strings.Repeat("ab", 64)) {
		t.Fatal("over-long key_IDs must be refused before sending")
	}
	two := wireMsg{Type: msgPropose, Epoch: 7, KeyID: "6f1c3b2a-9d4e-4f00-8a11-0123456789ab", AppKeyID: "7f1c3b2a-9d4e-4f00-8a11-0123456789ab"}
	two.seal(k, 1)
	if b := two.encode(); len(b) != 61 {
		t.Fatalf("two-key message is %d bytes, want 61", len(b))
	} else if got, err := decodeMsg(b); err != nil || got.AppKeyID != two.AppKeyID || !got.verify(k, 1) {
		t.Fatalf("two-key round trip: %v %+v", err, got)
	}
	if a := airtime("LONG_FAST", 46); a < 600*time.Millisecond || a > 900*time.Millisecond {
		t.Fatalf("LONG_FAST airtime %s", a)
	}
	if !bytes.Equal(ControlKey("A", "B", nil), ControlKey("B", "A", nil)) || bytes.Equal(ControlKey("A", "B", nil), ControlKey("A", "B", []byte("x"))) {
		t.Fatal("control key derivation")
	}
}

// Application messages: AES-256-GCM under the second key, inside the channel encryption; tampered, replayed and re-attributed messages
// are dropped, and the text never appears on the air
func TestApplicationLayer(t *testing.T) {
	b := &boxes{store: map[string][]byte{}}
	p := startPair(t, b, false, time.Minute)
	waitFor(t, 10*time.Second, "first rotation", func() bool { return fires(p.sr) >= 1 && p.m.isInSync() })
	waitFor(t, 5*time.Second, "slave in step", func() bool { return p.s.currentID() == p.m.currentID() })
	p.m.mu.Lock()
	p.s.mu.Lock()
	shared := p.m.cur.appID != "" && p.m.cur.appID == p.s.cur.appID && bytes.Equal(p.m.cur.app, p.s.cur.app)
	appID := p.m.cur.appID
	p.s.mu.Unlock()
	p.m.mu.Unlock()
	if !shared {
		t.Fatal("the two Pis do not share the application key")
	}

	got, _, stop := p.s.Subscribe()
	defer stop()
	secret := "box A into calibration at 14:00"
	if _, err := p.m.SendApp(context.Background(), secret); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-got:
		if m.Text != secret || m.KeyID != appID {
			t.Fatalf("got %+v", m)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("application message not delivered")
	}

	p.air.mu.Lock()
	var onAir sent
	for _, s := range p.air.log {
		if s.port == PortApp {
			onAir = s
		}
		if bytes.Contains(s.payload, []byte("calibration")) {
			t.Fatal("plaintext on the air")
		}
	}
	p.air.mu.Unlock()
	if onAir.slot != agentproto.SlotQKD {
		t.Fatal("application message must travel on the QKD channel, under the channel key too")
	}

	p.s.appInbound(agentproto.Event{Slot: agentproto.SlotQKD, From: onAir.from, Port: PortApp, Payload: onAir.payload}) // replay
	bad := append([]byte{}, onAir.payload...)
	bad[len(bad)-1] ^= 1
	p.s.appInbound(agentproto.Event{Slot: agentproto.SlotQKD, From: onAir.from, Port: PortApp, Payload: bad})       // tampered
	p.s.appInbound(agentproto.Event{Slot: agentproto.SlotQKD, From: 0x6666, Port: PortApp, Payload: onAir.payload}) // other sender
	select {
	case m := <-got:
		t.Fatalf("replayed, tampered or re-attributed message delivered: %+v", m)
	case <-time.After(300 * time.Millisecond):
	}
	if _, err := p.m.SendApp(context.Background(), strings.Repeat("x", MaxAppText+1)); err == nil {
		t.Fatal("oversized message accepted")
	}
}

// Plain channel text, what a phone with the Meshtastic app sends, reaches the other Pi marked as channel text, on the QKD channel only
func TestChannelTextBridge(t *testing.T) {
	b := &boxes{store: map[string][]byte{}}
	p := startPair(t, b, false, time.Minute)
	waitFor(t, 10*time.Second, "first rotation", func() bool { return fires(p.sr) >= 1 && p.m.isInSync() })
	waitFor(t, 5*time.Second, "slave in step", func() bool { return p.s.currentID() == p.m.currentID() })

	got, _, stop := p.s.Subscribe()
	defer stop()
	if _, err := p.m.SendText(context.Background(), "phones read this too"); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-got:
		if m.Text != "phones read this too" || m.Layer != LayerChannel || m.KeyID != "" {
			t.Fatalf("got %+v", m)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("channel text not delivered")
	}
	p.air.mu.Lock()
	var onAir sent
	for _, s := range p.air.log {
		if s.port == PortText {
			onAir = s
		}
	}
	p.air.mu.Unlock()
	if onAir.slot != agentproto.SlotQKD {
		t.Fatal("channel text must travel on the QKD channel, under its QKD key")
	}

	p.s.textInbound(agentproto.Event{Slot: agentproto.SlotControl, From: 0xA, Port: PortText, Payload: []byte("on the control channel")})
	p.s.textInbound(agentproto.Event{Slot: agentproto.SlotQKD, From: 0xA, Port: PortText, Payload: []byte{0xff, 0xfe}})
	p.s.textInbound(agentproto.Event{Slot: agentproto.SlotQKD, From: 0xA, Port: PortText, Payload: bytes.Repeat([]byte("x"), MaxChannelText+1)})
	select {
	case m := <-got:
		t.Fatalf("text off the QKD channel, not UTF-8 or oversized delivered: %+v", m)
	case <-time.After(300 * time.Millisecond):
	}
	if _, err := p.m.SendText(context.Background(), strings.Repeat("x", MaxChannelText+1)); err == nil {
		t.Fatal("oversized channel text accepted")
	}
	p.m.mu.Lock()
	p.m.parked = true
	p.m.mu.Unlock()
	if _, err := p.m.SendText(context.Background(), "into a parked radio"); err == nil {
		t.Fatal("channel text sent while the radio is parked on a random key")
	}
}

// Forged HELLOs on the control channel cannot make master burn through the box's keys: at most one rotation per HelloGap
func TestHelloFloodIsRateLimited(t *testing.T) {
	b := &boxes{store: map[string][]byte{}}
	p := startPair(t, b, false, time.Hour)
	waitFor(t, 10*time.Second, "first rotation", func() bool { return fires(p.sr) >= 1 && p.m.isInSync() })
	p.m.opt.HelloGap = 1500 * time.Millisecond // set while master idles for an hour, read only when a HELLO arrives
	b.mu.Lock()
	before := b.n
	b.mu.Unlock()

	attacker := p.air.radio(0x6666)
	attacker.SetControl(context.Background(), ControlKey("SAE_A", "SAE_B", nil))
	for i := 0; i < 25; i++ {
		attacker.Send(context.Background(), agentproto.SlotControl, portCoord, (wireMsg{Type: msgHello}).encode())
		time.Sleep(200 * time.Millisecond)
	}
	b.mu.Lock()
	issued := b.n - before
	b.mu.Unlock()
	// 5s of flooding at one rotation per 1.5s is at most 4 rotations, 8 keys; unlimited it would be a rotation about every 0.8s
	if issued > 8 {
		t.Fatalf("25 forged HELLOs in 5s drew %d keys from the box", issued)
	}
	if issued == 0 {
		t.Fatal("a HELLO out of step must still lead to a rotation")
	}
}

// The fail-closed timer wipes a key while the rotation loop tags with it: under -race this must stay clean, and a wiped key must fail safe
func TestKeyWipeIsSafeUnderConcurrency(t *testing.T) {
	k := newKey(1, "id", bytes.Repeat([]byte{1}, 32), "app", bytes.Repeat([]byte{2}, 32))
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 2000; j++ {
				m := wireMsg{Type: msgSwitch, Epoch: 1}
				if k.seal(&m, 7) && !k.verify(m, 7) && k.live() {
					t.Error("a live key rejected its own tag")
					return
				}
				agentproto.Wipe(k.channelKey())
				agentproto.Wipe(k.appKey())
				_ = k.fingerprint()
			}
		}()
	}
	time.Sleep(time.Millisecond)
	k.wipe()
	wg.Wait()
	m := wireMsg{Type: msgSwitch, Epoch: 1}
	if k.live() || k.seal(&m, 7) || k.verify(m, 7) || len(k.channelKey()) != 0 {
		t.Fatal("a wiped key still works")
	}
}

// After rotations, application messages and a stop, every goroutine both nodes started must be gone
func TestNodesLeaveNoGoroutines(t *testing.T) {
	base := runtime.NumGoroutine()
	b := &boxes{store: map[string][]byte{}}
	p := startPair(t, b, true, 2*time.Second)
	waitFor(t, 10*time.Second, "two rotations", func() bool { return fires(p.sr) >= 2 && p.m.isInSync() })
	msgs, _, stop := p.s.Subscribe()
	p.m.SendApp(context.Background(), "hello")
	select {
	case <-msgs:
	case <-time.After(3 * time.Second):
		t.Fatal("no application message")
	}
	stop()
	p.stop()
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > base && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > base {
		buf := make([]byte, 1<<16)
		t.Fatalf("%d goroutines left behind\n%s", n-base, buf[:runtime.Stack(buf, true)])
	}
}

// Bench: one Pi, one box, two radios behind a Fanout; each key goes into both, messages cross the air between them, both park
func TestBenchWritesBothRadios(t *testing.T) {
	b := &boxes{store: map[string][]byte{}}
	a := &air{}
	r1, r2 := a.radio(0x1111), a.radio(0x2222)
	n := New(Options{Role: "bench", Interval: time.Hour, MaxKeyAge: time.Hour, AppLayer: true, ControlKey: ControlKey("SAE_A", "SAE_B", nil), Hop: 120 * time.Millisecond},
		masterBox{b}, NewFanout(r1, r2), logx.Discard())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	defer func() { cancel(); <-done }()
	go func() { defer close(done); n.Run(ctx) }()

	waitFor(t, 5*time.Second, "both radios keyed", func() bool {
		k1, _ := r1.state()
		k2, _ := r2.state()
		return fires(r1) == 1 && fires(r2) == 1 && bytes.Equal(k1, k2)
	})
	n.mu.Lock()
	inStep, epoch := n.status.Peer.InStep, n.status.Epoch
	n.mu.Unlock()
	if !inStep || epoch != 1 {
		t.Fatalf("status after the first bench rotation: in step %v, epoch %d", inStep, epoch)
	}

	got, _, stop := n.Subscribe()
	defer stop()
	if _, err := n.SendApp(ctx, "from radio 1 to radio 2"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.SendText(ctx, "channel text across the bench"); err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{}
	for len(seen) < 2 {
		select {
		case m := <-got:
			seen[m.Layer] = m.Text
		case <-time.After(3 * time.Second):
			t.Fatalf("messages from radio 1 did not come back through radio 2: %v", seen)
		}
	}
	if seen[LayerApp] != "from radio 1 to radio 2" || seen[LayerChannel] != "channel text across the bench" {
		t.Fatalf("got %v", seen)
	}

	n.mu.Lock()
	n.cur.at = n.cur.at.Add(-2 * time.Hour) // no rotation for two hours: past max_key_age, fail closed
	n.mu.Unlock()
	n.checkAge(ctx)
	parked := func(r *fakeRadio) bool { r.mu.Lock(); defer r.mu.Unlock(); return r.parked }
	if p1, p2 := parked(r1), parked(r2); !p1 || !p2 {
		t.Fatalf("fail closed must park every radio: radio 1 %v, radio 2 %v", p1, p2)
	}
}
