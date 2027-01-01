// Package link rotates keys between the two Pis over the LoRa link: PROPOSE, ACCEPT, SWITCH, then SWITCHED and ACTIVE under the new key;
// only key_IDs travel, every message is HMAC-tagged under the new keys (protocol and security in README.md and security.md)
package link

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"meshtastic_qkd/internal/agentproto"
	"meshtastic_qkd/internal/logx"
	"meshtastic_qkd/kms/internal/etsi014"
)

// KeySource is the local QKD box
type KeySource interface {
	EncKeys(ctx context.Context, n int) ([]etsi014.Key, error)
	DecKey(ctx context.Context, keyID string) (etsi014.Key, error)
	DecKeys(ctx context.Context, ids []string) ([]etsi014.Key, error)
	Status(ctx context.Context) (etsi014.Status, error)
}

type Options struct {
	Role       string // master or slave
	Peer       string // other Pi's UDP host:port; empty: everything goes over the radio
	Listen     string // UDP listen address when Peer is set
	Interval   time.Duration
	MaxKeyAge  time.Duration // park the radio when no rotation succeeded for this long, 0 never
	Confirm    bool          // master sends ACTIVE, proving master --> slave under the new key too
	AppLayer   bool          // master: fetch a second key per rotation for application messages (AES-256-GCM)
	Hops       int           // hop limit of the radios' broadcasts: 0 direct range, more with relays, scales the waits
	HelloGap   time.Duration // HELLO from slave starts a rotation at most this often, so forged HELLOs cannot drain the box; 0 means 1m
	ControlKey []byte
	StateDir   string
	StatusFile string
	Hop        time.Duration // one message there, for tests; 0 derives it from the radio's preset
}

// activeKey is one rotation's channel and application keys; mat, both together, keys the tags. The fail-closed timer may wipe it
// concurrently, so the material is reachable only through methods holding mu, callers get copies, and a wiped key fails safe
type activeKey struct {
	epoch uint32 // epoch, id, appID and at never change after newKey
	id    string
	appID string
	at    time.Time

	mu  sync.Mutex
	key []byte
	app []byte
	mat []byte
}

// newKey takes ownership of key and app
func newKey(epoch uint32, id string, key []byte, appID string, app []byte) *activeKey {
	mat := append(append(make([]byte, 0, len(key)+len(app)), key...), app...)
	return &activeKey{epoch: epoch, id: id, key: key, appID: appID, app: app, mat: mat, at: time.Now()}
}

func (k *activeKey) wipe() {
	k.mu.Lock()
	defer k.mu.Unlock()
	agentproto.Wipe(k.key)
	agentproto.Wipe(k.app)
	agentproto.Wipe(k.mat)
	k.key, k.app, k.mat = nil, nil, nil
}

// live is false once the key has been wiped
func (k *activeKey) live() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.mat != nil
}

// seal tags m with both keys; false once wiped
func (k *activeKey) seal(m *wireMsg, sender uint32) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.mat == nil {
		return false
	}
	m.seal(k.mat, sender)
	return true
}

func (k *activeKey) verify(m wireMsg, sender uint32) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.mat != nil && m.verify(k.mat, sender)
}

// channelKey and appKey are private copies, the caller wipes them
func (k *activeKey) channelKey() []byte {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]byte(nil), k.key...)
}

func (k *activeKey) appKey() []byte {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]byte(nil), k.app...)
}

func (k *activeKey) fingerprint() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return agentproto.Fingerprint(k.key)
}

type frame struct {
	slot string
	from uint32
	msg  wireMsg
	size int
	at   time.Time
}

// slotUDP marks a frame that came, or goes, over UDP rather than the radio
const slotUDP = "udp"

type Node struct {
	opt   Options
	kms   KeySource
	radio Radio
	log   *logx.Logger

	in       chan frame
	udp      *net.UDPConn
	peerAddr *net.UDPAddr
	lastBad  time.Time // slave: last PROPOSE that failed at the box or at the tag check

	mu     sync.Mutex
	cur    *activeKey
	parked bool
	inSync bool
	epoch  uint32
	status Status
	app    appState

	lastRotate time.Time // master: when the last rotation started, for the HELLO limit

	// slave only, touched by its loop goroutine alone
	next      *activeKey
	nextUntil time.Time
	accept    []byte
	used      map[string]time.Time
}

func New(opt Options, kms KeySource, radio Radio, log *logx.Logger) *Node {
	if opt.HelloGap == 0 {
		opt.HelloGap = time.Minute
	}
	n := &Node{opt: opt, kms: kms, radio: radio, log: log, used: map[string]time.Time{}, in: make(chan frame, 32)}
	n.status.Role = opt.Role
	n.loadState()
	return n
}

func (n *Node) Run(ctx context.Context) error {
	if n.opt.Peer != "" {
		if err := n.openUDP(ctx); err != nil {
			return err
		}
	}
	go n.pumpRadio(ctx)
	if err := n.waitRadio(ctx); err != nil {
		return err
	}
	if err := n.radio.SetControl(ctx, n.opt.ControlKey); err != nil {
		n.log.Warn(logx.TagPSK, "control channel: %v", err)
	}
	go n.ageWatch(ctx)
	switch n.opt.Role {
	case "master":
		return n.runMaster(ctx)
	case "bench":
		return n.runBench(ctx)
	}
	return n.runSlave(ctx)
}

// Reapply hands the control key and the held QKD key to a restarted radio agent
func (n *Node) Reapply() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	n.radio.SetControl(ctx, n.opt.ControlKey)
	n.mu.Lock()
	cur, parked := n.cur, n.parked
	n.mu.Unlock()
	if cur == nil || parked || !cur.live() {
		return
	}
	key := cur.channelKey()
	defer agentproto.Wipe(key)
	if err := n.radio.Apply(ctx, key, cur.id); err != nil {
		n.log.Warn(logx.TagPSK, "handing key_ID %s to restarted radio agent: %v", cur.id, err)
	}
}

func (n *Node) waitRadio(ctx context.Context) error {
	logged := false
	for {
		if ri := n.radio.Info(); ri != nil && ri.NodeNum != 0 {
			return nil
		}
		if !logged {
			n.log.Info(logx.TagCfg, "waiting for radio")
			logged = true
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func (n *Node) self() uint32 {
	if ri := n.radio.Info(); ri != nil {
		return ri.NodeNum
	}
	return 0
}

// hop is the budget for one message to cross one radio hop: airtime of the largest message plus firmware queueing and processing
func (n *Node) hop() time.Duration {
	if n.opt.Hop > 0 {
		return n.opt.Hop
	}
	return airtime(n.preset(), 61) + 400*time.Millisecond
}

// path is the budget for one message to reach the other Pi, through relays when the hop limit allows them
func (n *Node) path() time.Duration { return n.hop() * time.Duration(1+n.opt.Hops) }

func (n *Node) preset() string {
	if ri := n.radio.Info(); ri != nil {
		return ri.Preset
	}
	return ""
}

// openUDP listens for the peer; datagrams from any other address are dropped before parsing
func (n *Node) openUDP(ctx context.Context) error {
	peer, err := net.ResolveUDPAddr("udp", n.opt.Peer)
	if err != nil {
		return fmt.Errorf("peer %s: %w", n.opt.Peer, err)
	}
	listen := n.opt.Listen
	if listen == "" {
		listen = ":" + strconv.Itoa(peer.Port)
	}
	laddr, err := net.ResolveUDPAddr("udp", listen)
	if err != nil {
		return err
	}
	c, err := net.ListenUDP("udp", laddr)
	if err != nil {
		return fmt.Errorf("UDP listen %s: %w", listen, err)
	}
	n.udp, n.peerAddr = c, peer
	go func() { <-ctx.Done(); c.Close() }()
	go n.pumpUDP(ctx)
	n.log.Info(logx.TagNet, "coordinating with %s over UDP %s (messages tagged under QKD key, nothing secret on wire)", peer, c.LocalAddr())
	return nil
}

func (n *Node) pumpUDP(ctx context.Context) {
	buf := make([]byte, 512)
	for {
		sz, from, err := n.udp.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		if !from.IP.Equal(n.peerAddr.IP) || sz < 4+9 {
			continue
		}
		node := binary.BigEndian.Uint32(buf[:4])
		m, err := decodeMsg(buf[4:sz])
		if err != nil {
			continue
		}
		select {
		case n.in <- frame{slot: slotUDP, from: node, msg: m, size: sz - 4, at: time.Now()}:
		default:
		}
	}
}

func (n *Node) pumpRadio(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-n.radio.Rx():
			if ev.Port == PortApp {
				n.appInbound(ev)
				continue
			}
			if ev.Port == PortText {
				n.textInbound(ev)
				continue
			}
			m, err := decodeMsg(ev.Payload)
			if err != nil {
				continue
			}
			select {
			case n.in <- frame{slot: ev.Slot, from: ev.From, msg: m, size: len(ev.Payload), at: time.Now()}:
			default:
			}
		}
	}
}

// recv returns the next qkdkms message, from the radio or UDP, or false when deadline passes
func (n *Node) recv(ctx context.Context, deadline time.Time) (frame, bool) {
	t := time.NewTimer(time.Until(deadline))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return frame{}, false
		case <-t.C:
			return frame{}, false
		case f := <-n.in:
			if f.from == n.self() {
				continue
			}
			n.heard(f.from)
			return f, true
		}
	}
}

func (n *Node) send(ctx context.Context, slot string, m wireMsg) error {
	return n.sendRaw(ctx, slot, m.encode(), msgNames[m.Type])
}

func (n *Node) sendRaw(ctx context.Context, slot string, b []byte, what string) error {
	var err error
	if slot == slotUDP {
		_, err = n.udp.WriteToUDP(append(binary.BigEndian.AppendUint32(nil, n.self()), b...), n.peerAddr)
	} else {
		err = n.radio.Send(ctx, slot, portCoord, b)
	}
	if err != nil {
		n.log.Warn(logx.TagAir, "sending %s: %v", what, err)
	}
	return err
}

// ctlSlot is where coordination goes when the radios may not share a key: UDP if there is a peer, the radio's control channel otherwise
func (n *Node) ctlSlot() string {
	if n.udp != nil {
		return slotUDP
	}
	return agentproto.SlotControl
}

// Master

func (n *Node) runMaster(ctx context.Context) error {
	due := time.Now()
	failures := 0
	for {
		n.setNext(due)
		for time.Now().Before(due) {
			f, ok := n.recv(ctx, due)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if ok && f.msg.Type == msgHello && n.helloOutOfStep(f) {
				// at most one HELLO-driven rotation per HelloGap: the control channel key is not secret without a pairing secret, and
				// each rotation spends keys from the box and airtime; a genuine HELLO is still served, just not sooner than the gap
				if next := n.lastRotate.Add(n.opt.HelloGap); next.After(time.Now()) {
					if next.Before(due) {
						due = next
					}
				} else {
					due = time.Now()
				}
			}
		}
		err := n.rotate(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil {
			failures = 0
			due = time.Now().Add(n.opt.Interval)
			continue
		}
		failures++
		retry := min(30*time.Second<<min(failures-1, 5), n.opt.Interval)
		due = time.Now().Add(retry)
		n.fail(err)
		n.log.Error(logx.TagErr, "rotation failed: %v; retry in %s", err, retry)
	}
}

// helloOutOfStep: slave announced its key_ID, tagged under that key; anything but our own current key means rotate now
func (n *Node) helloOutOfStep(f frame) bool {
	n.mu.Lock()
	cur, parked := n.cur, n.parked
	n.mu.Unlock()
	if cur != nil && !parked && f.msg.KeyID == cur.id && cur.verify(f.msg, f.from) {
		return false
	}
	n.log.Info(logx.TagRot, "slave %s holds key_ID %q, this side key_ID %q: rotating now", nodeName(f.from), f.msg.KeyID, n.currentID())
	n.setInSync(false)
	return true
}

func (n *Node) rotate(ctx context.Context) error {
	started := time.Now()
	n.lastRotate = started
	epoch := n.nextEpoch()
	self := n.self()

	want := 1
	if n.opt.AppLayer {
		want = 2
	}
	keys, err := n.kms.EncKeys(ctx, want)
	if err != nil {
		n.setKMSError(err)
		return fmt.Errorf("enc_keys: %w", err)
	}
	k := keys[0]
	if !wireID(k.ID) || (want == 2 && !wireID(keys[1].ID)) {
		for _, x := range keys {
			agentproto.Wipe(x.Bytes)
		}
		return fmt.Errorf("box's key_ID %q is too long to send over radio", k.ID)
	}
	key := k.Bytes
	var appID string
	var appKey []byte
	if want == 2 {
		appID, appKey = keys[1].ID, keys[1].Bytes
	}
	nk := newKey(epoch, k.ID, key, appID, appKey)
	activated := false
	prepDone := make(chan struct{})
	var prepErr error
	go func() {
		prepErr = n.radio.Prepare(ctx, key, k.ID, uint64(epoch))
		close(prepDone)
	}()
	defer func() {
		if !activated { // never wipe under the agent while it still reads the key
			go func() { <-prepDone; n.radio.Abort(context.Background()); nk.wipe() }()
		}
	}()

	inSync := n.isInSync()
	via := "radio's control channel"
	switch {
	case n.udp != nil:
		via = "UDP link"
	case inSync:
		via = "radio's QKD channel, encrypted under current key"
	}
	n.log.Info(logx.TagKey, "epoch %d: enc_keys gave key_ID %s (%d bits, check value %s)%s, proposing over %s",
		epoch, k.ID, len(key)*8, agentproto.Fingerprint(key), appNote(appID, appKey), via)

	propose := wireMsg{Type: msgPropose, Epoch: epoch, KeyID: k.ID, AppKeyID: appID}
	nk.seal(&propose, self)
	var accept frame
	accepted := false
	for attempt := 1; attempt <= 4 && !accepted; attempt++ {
		slot := n.ctlSlot()
		if n.udp == nil && inSync && attempt%2 == 1 {
			slot = agentproto.SlotQKD
		}
		n.send(ctx, slot, propose)
		deadline := time.Now().Add(2*n.path() + 3*time.Second) // there, dec_keys on slave's box, back
		for !accepted {
			f, ok := n.recv(ctx, deadline)
			if !ok {
				break
			}
			switch {
			case f.msg.Type == msgAccept && f.msg.Epoch == epoch && f.msg.KeyID == k.ID && f.msg.AppKeyID == appID && nk.verify(f.msg, f.from):
				accept, accepted = f, true
			case f.msg.Type == msgAccept && f.msg.Epoch == epoch:
				n.log.Error(logx.TagErr, "ACCEPT from %s fails key confirmation: different key for this key_ID, or forged; ignored", nodeName(f.from))
			case f.msg.Type == msgReject && f.msg.Epoch == epoch:
				n.log.Warn(logx.TagRot, "slave %s reports it cannot take key_ID %s: %s (unauthenticated, details in slave's log)",
					nodeName(f.from), k.ID, rejectName(f.msg.Code))
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	if !accepted {
		return fmt.Errorf("no key confirmation for key_ID %s after 4 proposals: slave down, out of range, or its box lacks key", k.ID)
	}
	n.log.Info(logx.TagKey, "epoch %d: slave %s confirmed it holds same key (via %s)", epoch, nodeName(accept.from), accept.slot)

	select {
	case <-prepDone:
	case <-ctx.Done():
		return ctx.Err()
	}
	if prepErr != nil {
		return fmt.Errorf("local radio: %w", prepErr)
	}

	// slave has the key staged when it ACCEPTs, so SWITCH only has to arrive: one path plus a margin
	delay := n.path() + 300*time.Millisecond
	sw := wireMsg{Type: msgSwitch, Epoch: epoch, Delay: uint16(delay.Milliseconds())}
	nk.seal(&sw, self)
	n.send(ctx, accept.slot, sw)
	if !sleepUntil(time.Now().Add(delay), ctx.Done()) {
		return ctx.Err()
	}
	fp, ferr := n.radio.Fire(ctx)
	n.activate(nk)
	activated = true
	n.setInSync(false)
	if ferr != nil {
		return fmt.Errorf("epoch %d: local radio did not take key_ID %s: %w (held, written when radio is back)", epoch, k.ID, ferr)
	}
	n.log.Info(logx.TagPSK, "epoch %d: radio switched to key_ID %s (check value %s)", epoch, k.ID, fp)

	confirmed := false
	for attempt := 1; attempt <= 4 && !confirmed && ctx.Err() == nil; attempt++ {
		deadline := time.Now().Add(2*n.path() + time.Second)
		for !confirmed {
			f, ok := n.recv(ctx, deadline)
			if !ok {
				break
			}
			confirmed = f.msg.Type == msgSwitched && f.msg.Epoch == epoch && f.slot == agentproto.SlotQKD && nk.verify(f.msg, f.from)
		}
		if !confirmed && attempt < 4 {
			again := wireMsg{Type: msgSwitch, Epoch: epoch}
			nk.seal(&again, self)
			n.send(ctx, n.ctlSlot(), again) // slave may still be on the old key, repeat where it can hear
			n.log.Warn(logx.TagAir, "epoch %d: no SWITCHED over air under new key yet, repeating SWITCH via %s", epoch, n.ctlSlot())
		}
	}
	if !confirmed {
		return fmt.Errorf("epoch %d: switched to key_ID %s but slave never answered under it", epoch, k.ID)
	}
	n.setInSync(true)
	if n.opt.Confirm {
		act := wireMsg{Type: msgActive, Epoch: epoch}
		nk.seal(&act, self)
		n.send(ctx, agentproto.SlotQKD, act)
	}
	n.ok(true)
	n.log.Info(logx.TagOK, "epoch %d: key_ID %s active on both radios in %s, slave answered over air under new key",
		epoch, k.ID, time.Since(started).Round(time.Millisecond))
	go n.refreshKMS(ctx)
	return nil
}

// Bench: one Pi, one box, two or more radios behind a Fanout; no other Pi to agree with, the Pi writes each key into all of them

func (n *Node) runBench(ctx context.Context) error {
	failures := 0
	for {
		err := n.rotateBench(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		wait := n.opt.Interval
		if err != nil {
			failures++
			wait = min(30*time.Second<<min(failures-1, 5), n.opt.Interval)
			n.fail(err)
			n.log.Error(logx.TagErr, "rotation failed: %v; retry in %s", err, wait)
		} else {
			failures = 0
		}
		due := time.Now().Add(wait)
		n.setNext(due)
		if !sleepUntil(due, ctx.Done()) {
			return ctx.Err()
		}
	}
}

func (n *Node) rotateBench(ctx context.Context) error {
	started := time.Now()
	n.lastRotate = started
	epoch := n.nextEpoch()
	want := 1
	if n.opt.AppLayer {
		want = 2
	}
	keys, err := n.kms.EncKeys(ctx, want)
	if err != nil {
		n.setKMSError(err)
		return fmt.Errorf("enc_keys: %w", err)
	}
	k := keys[0]
	var appID string
	var appKey []byte
	if want == 2 {
		appID, appKey = keys[1].ID, keys[1].Bytes
	}
	nk := newKey(epoch, k.ID, k.Bytes, appID, appKey)
	n.log.Info(logx.TagKey, "epoch %d: key_ID %s from box (%d bits, check value %s)%s, into every radio",
		epoch, k.ID, len(k.Bytes)*8, agentproto.Fingerprint(k.Bytes), appNote(appID, appKey))
	if err := n.radio.Prepare(ctx, k.Bytes, k.ID, uint64(epoch)); err != nil {
		n.radio.Abort(context.Background())
		nk.wipe()
		return fmt.Errorf("radios: %w", err)
	}
	_, ferr := n.radio.Fire(ctx)
	n.activate(nk)
	if ferr != nil {
		return fmt.Errorf("epoch %d: a radio did not take key_ID %s: %w (held, written when radio is back)", epoch, k.ID, ferr)
	}
	n.mu.Lock()
	if f, ok := n.radio.(interface {
		Others() []*agentproto.RadioInfo
	}); ok {
		if o := f.Others(); len(o) > 0 && o[0] != nil {
			now := time.Now()
			n.status.Peer.Node, n.status.Peer.LastHeard = o[0].Node, &now
		}
	}
	n.inSync = true
	n.status.Peer.InStep = true
	n.mu.Unlock()
	n.ok(true)
	n.log.Info(logx.TagOK, "epoch %d: key_ID %s active on every radio in %s", epoch, k.ID, time.Since(started).Round(time.Millisecond))
	go n.refreshKMS(ctx)
	return nil
}

// Slave

const helloRetry = 5 * time.Second

func (n *Node) runSlave(ctx context.Context) error {
	n.log.Info(logx.TagRot, "waiting for master's proposals")
	// radio busy or not there yet: HELLO again after helloRetry, backing off to a minute, until it goes out or master proposes
	wait := helloRetry
	var helloDue time.Time
	sayHello := func() {
		if n.hello(ctx) == nil {
			helloDue, wait = time.Time{}, helloRetry
			return
		}
		helloDue, wait = time.Now().Add(wait), min(2*wait, time.Minute)
	}
	sayHello()
	for {
		deadline := time.Now().Add(time.Minute)
		if !helloDue.IsZero() && helloDue.Before(deadline) {
			deadline = helloDue
		}
		if n.next != nil && n.nextUntil.Before(deadline) {
			deadline = n.nextUntil
		}
		f, ok := n.recv(ctx, deadline)
		if ctx.Err() != nil {
			n.dropNext()
			return ctx.Err()
		}
		if n.next != nil && time.Now().After(n.nextUntil) {
			n.log.Warn(logx.TagRot, "epoch %d: no SWITCH from master, key_ID %s dropped", n.next.epoch, n.next.id)
			n.dropNext()
			sayHello()
		}
		if ok && f.msg.Type == msgPropose {
			helloDue, wait = time.Time{}, helloRetry // master is rotating: a late HELLO would only start another rotation
		}
		if !helloDue.IsZero() && !time.Now().Before(helloDue) {
			sayHello()
		}
		if ok {
			n.slaveHandle(ctx, f)
		}
	}
}

func (n *Node) slaveHandle(ctx context.Context, f frame) {
	self := n.self()
	m := f.msg
	switch m.Type {
	case msgPropose:
		if n.next != nil && m.Epoch == n.next.epoch && m.KeyID == n.next.id {
			n.sendRaw(ctx, f.slot, n.accept, "ACCEPT") // our ACCEPT was lost, answer again
			return
		}
		if !etsi014.ValidKeyID(m.KeyID) || n.currentID() == m.KeyID {
			return
		}
		if _, seen := n.used[m.KeyID]; seen {
			n.log.Warn(logx.TagRot, "PROPOSE for key_ID %s, already used: replay, ignored", m.KeyID)
			n.reject(ctx, m, rejectReplay)
			return
		}
		if time.Since(n.lastBad) < time.Second {
			return // after a failure, unauthenticated input waits a second before it may drive the box again; good proposals never wait
		}
		if m.AppKeyID != "" && (!etsi014.ValidKeyID(m.AppKeyID) || m.AppKeyID == m.KeyID) {
			return
		}
		ids := []string{m.KeyID}
		if m.AppKeyID != "" {
			ids = append(ids, m.AppKeyID)
		}
		got, err := n.kms.DecKeys(ctx, ids) // both keys in one request
		if err != nil {
			n.lastBad = time.Now()
			n.setKMSError(err)
			n.log.Error(logx.TagKey, "epoch %d: dec_keys %v: %v", m.Epoch, ids, err)
			n.reject(ctx, m, rejectKMS)
			return
		}
		var k etsi014.Key
		var appKey []byte
		for _, g := range got {
			n.markUsed(g.ID)
			switch g.ID {
			case m.KeyID:
				k = g
			case m.AppKeyID:
				appKey = g.Bytes
			}
		}
		nk := newKey(m.Epoch, m.KeyID, k.Bytes, m.AppKeyID, appKey)
		if !nk.verify(m, f.from) {
			n.lastBad = time.Now()
			nk.wipe()
			n.log.Error(logx.TagErr, "epoch %d: PROPOSE from %s fails key confirmation for key_ID %s: different key, or forged; key discarded",
				m.Epoch, nodeName(f.from), m.KeyID)
			n.fail(errors.New("key confirmation failed"))
			n.reject(ctx, m, rejectConfirm)
			return
		}
		n.dropNext()
		if err := n.radio.Prepare(ctx, k.Bytes, m.KeyID, uint64(m.Epoch)); err != nil {
			nk.wipe()
			n.log.Error(logx.TagPSK, "epoch %d: radio not ready: %v", m.Epoch, err)
			n.reject(ctx, m, rejectRadio)
			return
		}
		n.next = nk
		n.nextUntil = time.Now().Add(20*n.hop() + 30*time.Second)
		acc := wireMsg{Type: msgAccept, Epoch: m.Epoch, KeyID: m.KeyID, AppKeyID: m.AppKeyID}
		nk.seal(&acc, self)
		n.accept = acc.encode()
		n.sendRaw(ctx, f.slot, n.accept, "ACCEPT")
		n.log.Info(logx.TagKey, "epoch %d: dec_keys gave key_ID %s (%d bits, check value %s)%s, master %s holds same",
			m.Epoch, m.KeyID, len(k.Bytes)*8, agentproto.Fingerprint(k.Bytes), appNote(m.AppKeyID, appKey), nodeName(f.from))

	case msgSwitch:
		n.mu.Lock()
		cur := n.cur
		n.mu.Unlock()
		if cur != nil && m.Epoch == cur.epoch && cur.verify(m, f.from) {
			n.switched(ctx, cur) // already switched, our SWITCHED was lost
			return
		}
		if n.next == nil || m.Epoch != n.next.epoch || !n.next.verify(m, f.from) {
			return
		}
		// master switches Delay after sending; over the radio we heard it one airtime later
		lag := time.Duration(0)
		if f.slot != slotUDP {
			lag = airtime(n.preset(), f.size)
		}
		at := f.at.Add(time.Duration(m.Delay)*time.Millisecond - lag)
		if !sleepUntil(at, ctx.Done()) {
			return
		}
		p := n.next
		n.next, n.accept = nil, nil
		fp, ferr := n.radio.Fire(ctx)
		n.activate(p)
		if ferr != nil {
			n.log.Error(logx.TagPSK, "epoch %d: radio did not take key_ID %s: %v (held, written when radio is back)", p.epoch, p.id, ferr)
			return
		}
		n.log.Info(logx.TagPSK, "epoch %d: radio switched to key_ID %s (check value %s)", p.epoch, p.id, fp)
		sleepUntil(time.Now().Add(300*time.Millisecond), ctx.Done()) // let master's radio finish its own switch before answering under the new key
		n.mu.Lock()
		cur = n.cur
		n.mu.Unlock()
		n.switched(ctx, cur)

	case msgActive:
		n.mu.Lock()
		cur := n.cur
		n.mu.Unlock()
		if cur != nil && m.Epoch == cur.epoch && f.slot == agentproto.SlotQKD && cur.verify(m, f.from) {
			n.ok(true)
			n.log.Info(logx.TagOK, "epoch %d: key_ID %s active on both radios, master answered over air under new key", cur.epoch, cur.id)
		}
	}
}

func (n *Node) switched(ctx context.Context, cur *activeKey) {
	if cur == nil {
		return
	}
	s := wireMsg{Type: msgSwitched, Epoch: cur.epoch}
	if !cur.seal(&s, n.self()) {
		return
	}
	n.send(ctx, agentproto.SlotQKD, s)
}

func (n *Node) reject(ctx context.Context, m wireMsg, code byte) {
	n.send(ctx, n.ctlSlot(), wireMsg{Type: msgReject, Epoch: m.Epoch, Code: code}) // epoch only: a proposed key_ID never goes back in clear
}

// hello tells master which key this radio holds, tagged under it so a match cannot be faked; no key, no tag
func (n *Node) hello(ctx context.Context) error {
	n.mu.Lock()
	cur, parked := n.cur, n.parked
	n.mu.Unlock()
	h := wireMsg{Type: msgHello}
	if cur != nil && !parked && cur.live() {
		h.Epoch, h.KeyID = cur.epoch, cur.id
		if !cur.seal(&h, n.self()) {
			h.Epoch, h.KeyID = 0, ""
		}
	}
	return n.send(ctx, n.ctlSlot(), h)
}

func (n *Node) dropNext() {
	if n.next == nil {
		return
	}
	n.radio.Abort(context.Background())
	n.next.wipe()
	n.next, n.accept = nil, nil
}

func (n *Node) markUsed(id string) {
	n.used[id] = time.Now()
	for k, t := range n.used {
		if time.Since(t) > 24*time.Hour {
			delete(n.used, k)
		}
	}
}

// Shared

// ageWatch fails closed: a key older than MaxKeyAge with no successful rotation is replaced in the radio by a random one
func (n *Node) ageWatch(ctx context.Context) {
	if n.opt.MaxKeyAge <= 0 {
		return
	}
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		n.checkAge(ctx)
	}
}

func (n *Node) checkAge(ctx context.Context) {
	n.mu.Lock()
	cur, parked := n.cur, n.parked
	n.mu.Unlock()
	if cur == nil || parked || time.Since(cur.at) < n.opt.MaxKeyAge {
		return
	}
	if err := n.radio.Park(ctx); err != nil {
		n.log.Error(logx.TagPSK, "key_ID %s past max_key_age, parking failed: %v", cur.id, err)
		return
	}
	n.mu.Lock()
	n.parked, n.inSync = true, false
	cur.wipe()
	n.status.Parked = true
	n.mu.Unlock()
	n.dropApp()
	n.writeStatus()
	n.log.Error(logx.TagPSK, "key_ID %s is %s old with no successful rotation: radio parked on a random key, link down until next rotation (fail closed)",
		cur.id, time.Since(cur.at).Round(time.Second))
}

func (n *Node) activate(k *activeKey) {
	app := k.appKey()
	n.installApp(k.epoch, k.appID, app)
	agentproto.Wipe(app)
	n.mu.Lock()
	if n.cur != nil {
		n.cur.wipe()
	}
	k.at = time.Now()
	n.cur = k
	n.parked = false
	if k.epoch > n.epoch {
		n.epoch = k.epoch
	}
	n.status.Epoch, n.status.KeyID, n.status.KeyFP, n.status.AppKeyID = k.epoch, k.id, k.fingerprint(), k.appID
	at := n.cur.at
	n.status.ActivatedAt = &at
	n.status.Parked = false
	n.mu.Unlock()
	n.saveState()
	n.writeStatus()
}

func (n *Node) currentID() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.cur == nil || n.parked {
		return ""
	}
	return n.cur.id
}

func (n *Node) isInSync() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.inSync && !n.parked
}

func (n *Node) setInSync(v bool) {
	n.mu.Lock()
	n.inSync = v
	n.status.Peer.InStep = v
	n.mu.Unlock()
}

func (n *Node) nextEpoch() uint32 {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.epoch++
	return n.epoch
}

func (n *Node) refreshKMS(ctx context.Context) {
	st, err := n.kms.Status(ctx)
	n.mu.Lock()
	if err != nil {
		n.status.KMS.LastError = logx.Clean(err.Error())
	} else {
		n.status.KMS.StoredKeys, n.status.KMS.LastError = st.StoredKeyCount, ""
		if st.StoredKeyCount > 0 && st.StoredKeyCount < 10 {
			n.log.Warn(logx.TagKey, "QKD box key buffer down to %d", st.StoredKeyCount)
		}
	}
	n.mu.Unlock()
	n.writeStatus()
}

// Persistent state: epoch counter and current key_ID, never a key

type persisted struct {
	Epoch uint32 `json:"epoch"`
	KeyID string `json:"key_id"`
}

func (n *Node) loadState() {
	b, err := os.ReadFile(filepath.Join(n.opt.StateDir, "state.json"))
	if err != nil {
		return
	}
	var p persisted
	if json.Unmarshal(b, &p) == nil {
		n.epoch = p.Epoch
	}
}

func (n *Node) saveState() {
	if n.opt.StateDir == "" {
		return
	}
	n.mu.Lock()
	p := persisted{Epoch: n.epoch}
	if n.cur != nil {
		p.KeyID = n.cur.id
	}
	n.mu.Unlock()
	writeJSON(filepath.Join(n.opt.StateDir, "state.json"), p)
}

func nodeName(num uint32) string { return fmt.Sprintf("!%08x", num) }

func appNote(id string, key []byte) string {
	if id == "" {
		return ""
	}
	return fmt.Sprintf(", app key_ID %s (check value %s)", id, agentproto.Fingerprint(key))
}

// portCoord carries the coordination messages, PortApp the application messages
const portCoord = 300

func rejectName(c byte) string {
	switch c {
	case rejectKMS:
		return "its box has no such key"
	case rejectConfirm:
		return "key confirmation failed"
	case rejectRadio:
		return "its radio is not ready"
	case rejectReplay:
		return "key_ID already used"
	}
	return fmt.Sprintf("code %d", c)
}

func sleepUntil(t time.Time, done <-chan struct{}) bool {
	d := time.Until(t)
	if d <= 0 {
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-done:
		return false
	}
}
