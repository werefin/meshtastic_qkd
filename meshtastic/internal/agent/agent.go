// Package agent keeps one radio holding the keys qkdkms asks for, in RAM only: set_channel inside an open edit transaction never saves
// to flash and never reboots (only commit_edit_settings would); each write is read back, and rewritten after any reconnect
package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"meshtastic_qkd/internal/agentproto"
	"meshtastic_qkd/internal/logx"
	"meshtastic_qkd/meshtastic/internal/radio"
)

const (
	StorageRAM   = "ram"
	StorageFlash = "flash"
)

type Config struct {
	Device      string
	Channel     int32
	ChannelName string // name for a secondary QKD channel; the primary keeps its name, since that name picks the LoRa frequency slot
	Hops        uint32 // hop limit of the agent's broadcasts, 0 = direct neighbour only
	Control     int32  // control channel slot, -1 for none
	ControlName string // its name
	Storage     string
	Scrub       bool // ram only: make sure the radio's flash never holds a QKD key
	StateDir    string
	Settle      time.Duration
	ParkOnExit  bool // Shutdown leaves a random key behind: no key outlives the service that guards it

	Dial func(ctx context.Context) (*radio.Session, error) // tests swap in a fake radio
	Emit func(agentproto.Event)
	Log  *logx.Logger
}

type staged struct {
	key   []byte
	keyID string
	raw   []byte // the set_channel message, it carries the key too
	sess  *radio.Session
}

func (p *staged) wipe() {
	if p != nil {
		agentproto.Wipe(p.key)
		agentproto.Wipe(p.raw)
	}
}

type Agent struct {
	cfg Config
	log *logx.Logger

	opMu sync.Mutex // one radio operation at a time

	mu        sync.Mutex
	sess      *radio.Session
	ready     chan struct{}
	txOpen    bool
	desired   []byte
	desiredID string
	pending   *staged
	blocked   []string // exposure problems of the connected radio, while set no QKD key is written
	ctrlKey   []byte
	closing   bool // Shutdown started: no command may write a key any more

	// Ownership: desired, ctrlKey and pending belong to the agent alone and change only under mu; a caller's buffer is copied on the way in,
	// and code running outside mu works on its own copy, wiped when done, so a wipe elsewhere can never pull a key out from under a write

	lastScrub    time.Time
	scrubReboots int
	scrubOff     bool
	parkFPs      map[uint32][]string // used when there is no StateDir
}

func New(cfg Config) *Agent {
	if cfg.Storage == "" {
		cfg.Storage = StorageRAM
	}
	if cfg.ChannelName == "" {
		cfg.ChannelName = "qkd"
	}
	if cfg.ControlName == "" {
		cfg.ControlName = "qkdctl"
	}
	if cfg.Settle == 0 {
		cfg.Settle = 15 * time.Second
	}
	if cfg.Log == nil {
		cfg.Log = logx.Discard()
	}
	if cfg.Emit == nil {
		cfg.Emit = func(agentproto.Event) {}
	}
	a := &Agent{cfg: cfg, log: cfg.Log, ready: make(chan struct{}), parkFPs: map[uint32][]string{}}
	if cfg.Dial == nil {
		a.cfg.Dial = func(ctx context.Context) (*radio.Session, error) {
			dev, err := radio.Resolve(cfg.Device)
			if err != nil {
				return nil, err
			}
			return radio.Open(ctx, dev, a.log)
		}
	}
	return a
}

// Run connects, and reconnects after every unplug or radio reboot, until ctx ends
func (a *Agent) Run(ctx context.Context) {
	lastErr := ""
	for ctx.Err() == nil {
		s, err := a.cfg.Dial(ctx)
		if err != nil {
			if err.Error() != lastErr {
				a.log.Warn(logx.TagCfg, "%v, retrying every 3s", err)
				lastErr = err.Error()
			}
			sleep(ctx, 3*time.Second)
			continue
		}
		lastErr = ""
		a.onConnect(ctx, s)
		go a.forwardRx(s)

		select {
		case <-s.Done():
		case <-ctx.Done():
			s.Close()
			return
		}
		a.onDisconnect(s)
		sleep(ctx, time.Second)
	}
}

func (a *Agent) onConnect(ctx context.Context, s *radio.Session) {
	a.opMu.Lock()
	defer a.opMu.Unlock()

	s.SetHopLimit(a.cfg.Hops)
	info := s.Info()
	ch, ok := info.Channels[a.cfg.Channel]
	if !ok {
		c, err := s.GetChannel(ctx, a.cfg.Channel)
		if err != nil {
			a.log.Warn(logx.TagCfg, "reading channel %d: %v", a.cfg.Channel, err)
		}
		ch = c
		ch.Index = a.cfg.Channel
	}

	ri := a.radioInfo(info, ch)
	a.log.Info(logx.TagCfg, "radio %s on %s: firmware %s, %s, %s %s, channel %d %q holds key %s",
		ri.Node, ri.Device, orUnknown(ri.Firmware), orUnknown(ri.Hardware), ri.Region, ri.Preset, ch.Index, ch.Name, ri.KeyFP)
	if info.LoRa.Seen && info.LoRa.Region == 0 {
		a.log.Error(logx.TagCfg, "radio region is UNSET, it will not transmit: meshtastic --set lora.region EU_868")
	}
	for _, w := range ri.Warnings {
		a.log.Warn(logx.TagCfg, "%s", w)
	}
	for _, p := range ri.Problems {
		a.log.Error(logx.TagCfg, "REFUSING to key this radio: %s", p)
	}
	a.cfg.Emit(agentproto.Event{Ev: agentproto.EvConnected, OK: len(ri.Problems) == 0, Radio: &ri})

	a.mu.Lock()
	a.txOpen = false
	a.blocked = ri.Problems
	a.mu.Unlock()

	if a.cfg.Storage == StorageRAM && a.cfg.Scrub {
		a.hygiene(ctx, s, info.NodeNum, ch)
		if a.cfg.Control >= 0 {
			if cc, ok := info.Channels[a.cfg.Control]; ok && cc.Role != radio.RoleDisabled {
				if err := s.WriteDisabled(ctx, a.cfg.Control); err != nil && !errors.Is(err, radio.ErrNoReply) {
					a.log.Warn(logx.TagPSK, "clearing control channel %d: %v", a.cfg.Control, err)
				}
			}
		}
	}
	if a.cfg.Storage == StorageRAM {
		a.openTx(ctx, s)
	}
	a.mu.Lock()
	ctrl := clone(a.ctrlKey)
	a.mu.Unlock()
	if ctrl != nil {
		if _, err := a.writeSlot(ctx, s, agentproto.SlotControl, ctrl); err != nil {
			a.log.Error(logx.TagPSK, "control channel: %v", err)
		}
		agentproto.Wipe(ctrl)
	}

	a.mu.Lock()
	key, keyID := clone(a.desired), a.desiredID
	blocked := len(a.blocked) > 0
	a.mu.Unlock()
	defer agentproto.Wipe(key)
	if blocked {
		// whatever the channel holds is exposed, replace it with a key nobody has
		if fp, err := a.writeSlot(ctx, s, agentproto.SlotQKD, randomKey()); err == nil {
			a.log.Warn(logx.TagPSK, "channel %d parked on random key %s until the exposure is fixed", a.cfg.Channel, fp)
		}
		key = nil
	}
	if key != nil && bytes.Equal(ch.PSK, key) {
		// the radio kept the key (serial dropped but the radio did not reboot, or flash mode): writing again would only cost a write
		a.log.Info(logx.TagPSK, "radio still holds key_ID %s (%s), nothing to write", keyID, agentproto.Fingerprint(key))
		a.cfg.Emit(agentproto.Event{Ev: agentproto.EvRestored, OK: true, KeyID: keyID, KeyFP: agentproto.Fingerprint(key)})
		key = nil
	}
	if key != nil {
		fp, err := a.writeSlot(ctx, s, agentproto.SlotQKD, key)
		ev := agentproto.Event{Ev: agentproto.EvRestored, OK: err == nil, KeyID: keyID, KeyFP: fp}
		if err != nil {
			ev.Err = err.Error()
			a.log.Error(logx.TagPSK, "writing key_ID %s back after reconnect: %v", keyID, err)
		} else {
			a.log.Info(logx.TagPSK, "key_ID %s (%s) written back after reconnect", keyID, fp)
		}
		a.cfg.Emit(ev)
	}

	a.mu.Lock()
	a.sess = s
	close(a.ready)
	a.mu.Unlock()
}

func (a *Agent) onDisconnect(s *radio.Session) {
	a.mu.Lock()
	if a.sess == s {
		a.sess = nil
		a.ready = make(chan struct{})
	}
	a.pending.wipe()
	a.pending = nil
	scrubbedRecently := !a.lastScrub.IsZero() && time.Since(a.lastScrub) < 30*time.Second
	if scrubbedRecently {
		a.scrubReboots++
		if a.scrubReboots >= 2 {
			a.scrubOff = true
		}
	}
	off := a.scrubOff
	a.mu.Unlock()

	a.log.Warn(logx.TagCfg, "%v", s.Err())
	if scrubbedRecently {
		a.log.Error(logx.TagCfg, "radio dropped off right after a flash write")
		if off {
			a.log.Error(logx.TagCfg, "flash writes keep rebooting this radio: scrubbing off, keys still go to RAM only")
		}
	}
	a.cfg.Emit(agentproto.Event{Ev: agentproto.EvDisconnected, Err: fmt.Sprint(s.Err())})
}

// hygiene runs before the edit transaction opens: right after a boot RAM equals flash, so a key that is not one of our parking keys is
// in flash, and overwriting it now persists the overwrite; within a session it only touches RAM, which is harmless
func (a *Agent) hygiene(ctx context.Context, s *radio.Session, node uint32, ch radio.Channel) {
	if a.isClean(node, ch) {
		return
	}
	a.mu.Lock()
	off := a.scrubOff
	a.mu.Unlock()
	if off {
		a.log.Warn(logx.TagPSK, "channel %d holds key %s, possibly in flash, not scrubbing: flash writes reboot this radio", ch.Index, agentproto.Fingerprint(ch.PSK))
		return
	}

	a.mu.Lock()
	a.lastScrub = time.Now()
	a.mu.Unlock()

	if ch.Index == 0 {
		park := randomKey()
		raw, err := ch.Rewrite(park, "", radio.RolePrimary)
		if err == nil {
			err = s.WriteChannel(ctx, raw)
		}
		if err != nil && !errors.Is(err, radio.ErrNoReply) {
			a.log.Warn(logx.TagPSK, "scrubbing channel 0: %v", err)
			return
		}
		a.rememberPark(node, park)
		a.log.Info(logx.TagPSK, "flash scrubbed: channel 0 key %s replaced by random parking key %s, flash never holds a QKD key",
			agentproto.Fingerprint(ch.PSK), agentproto.Fingerprint(park))
	} else {
		if err := s.WriteDisabled(ctx, ch.Index); err != nil && !errors.Is(err, radio.ErrNoReply) {
			a.log.Warn(logx.TagPSK, "scrubbing channel %d: %v", ch.Index, err)
			return
		}
		a.log.Info(logx.TagPSK, "flash scrubbed: channel %d disabled, it exists only in RAM while qkdkms feeds it", ch.Index)
	}

	go func() {
		t := time.NewTimer(30 * time.Second)
		defer t.Stop()
		select {
		case <-s.Done():
		case <-t.C:
			a.mu.Lock()
			a.scrubReboots = 0
			a.mu.Unlock()
		}
	}()
}

func (a *Agent) isClean(node uint32, ch radio.Channel) bool {
	if ch.Index > 0 && ch.Role == radio.RoleDisabled {
		return true
	}
	if len(ch.PSK) < 16 {
		return true // default key or none, nothing secret
	}
	a.mu.Lock()
	ours := a.desired != nil && bytes.Equal(ch.PSK, a.desired)
	a.mu.Unlock()
	if ours {
		return true // key this agent wrote is still there: the radio stayed powered, so it is RAM, not flash
	}
	fp := agentproto.Fingerprint(ch.PSK)
	for _, p := range a.parks(node) {
		if p == fp {
			return true
		}
	}
	return false
}

func (a *Agent) openTx(ctx context.Context, s *radio.Session) {
	err := s.BeginEdit(ctx)
	switch {
	case err == nil:
	case errors.Is(err, radio.ErrNoReply):
		a.log.Warn(logx.TagPSK, "begin_edit_settings got no ACK (a Bluetooth client may have taken it), assuming it is open")
	default:
		a.log.Error(logx.TagPSK, "begin_edit_settings: %v, keys would also be written to flash", err)
		return
	}
	a.mu.Lock()
	a.txOpen = true
	a.mu.Unlock()
}

// Handle runs one command and returns its reply
func (a *Agent) Handle(ctx context.Context, c agentproto.Command) agentproto.Event {
	reply := agentproto.Event{Ev: agentproto.EvReply, ID: c.ID, KeyID: c.KeyID}
	fail := func(err error) agentproto.Event {
		reply.OK = false
		reply.Err = err.Error()
		return reply
	}
	a.mu.Lock()
	closing := a.closing
	a.mu.Unlock()
	if closing && c.Cmd != agentproto.CmdInfo {
		return fail(errors.New("agent shutting down"))
	}

	switch c.Cmd {
	case agentproto.CmdPrepare:
		if err := checkKey(c.Key); err != nil {
			return fail(err)
		}
		if err := a.exposed(); err != nil {
			return fail(err)
		}
		s, err := a.waitSession(ctx, 10*time.Second)
		if err != nil {
			return fail(err)
		}
		a.opMu.Lock()
		defer a.opMu.Unlock()
		ch, err := s.GetChannel(ctx, a.cfg.Channel)
		if err != nil {
			return fail(err)
		}
		own := clone(c.Key) // caller wipes its buffer as soon as Handle returns
		raw, err := a.rewrite(agentproto.SlotQKD, ch, own)
		if err != nil {
			agentproto.Wipe(own)
			return fail(err)
		}
		if a.cfg.Storage == StorageRAM && !a.isTxOpen() {
			a.openTx(ctx, s)
		}
		a.mu.Lock()
		a.pending.wipe()
		a.pending = &staged{key: own, keyID: c.KeyID, raw: raw, sess: s}
		a.mu.Unlock()
		reply.OK = true
		reply.KeyFP = agentproto.Fingerprint(own)
		return reply

	case agentproto.CmdGo:
		a.opMu.Lock()
		a.mu.Lock()
		p := a.pending
		a.pending = nil
		s := a.sess
		a.mu.Unlock()
		if p == nil {
			a.opMu.Unlock()
			return fail(errors.New("go without prepare"))
		}
		a.hold(p.key, p.keyID) // agent's own copy, held from now on: a reconnect writes it back even if this write fails
		key := a.heldCopy()
		defer agentproto.Wipe(p.raw)
		if err := a.exposed(); err != nil {
			a.opMu.Unlock()
			agentproto.Wipe(key)
			return fail(err)
		}
		reply.KeyID = p.keyID
		if s == nil {
			a.opMu.Unlock()
			agentproto.Wipe(key)
			return fail(errors.New("radio not connected, the key is held and will be written when it reconnects"))
		}
		var fp string
		var err error
		if s == p.sess {
			fp, err = a.writeRaw(ctx, s, a.cfg.Channel, p.raw, key)
		} else {
			fp, err = a.writeSlot(ctx, s, agentproto.SlotQKD, key)
		}
		a.opMu.Unlock()
		if err != nil {
			agentproto.Wipe(key)
			return fail(err)
		}
		go a.settle(ctx, s, key, p.keyID) // settle owns key and wipes it
		reply.OK = true
		reply.KeyFP = fp
		return reply

	case agentproto.CmdAbort:
		a.mu.Lock()
		a.pending.wipe()
		a.pending = nil
		a.mu.Unlock()
		reply.OK = true
		return reply

	case agentproto.CmdApply, agentproto.CmdPark:
		own, keyID := clone(c.Key), c.KeyID
		if c.Cmd == agentproto.CmdPark {
			own, keyID = randomKey(), "parked"
			reply.KeyID = keyID
		}
		if err := checkKey(own); err != nil {
			return fail(err)
		}
		if c.Cmd == agentproto.CmdApply {
			if err := a.exposed(); err != nil {
				agentproto.Wipe(own)
				return fail(err)
			}
		}
		a.hold(own, keyID)
		s, err := a.waitSession(ctx, 10*time.Second)
		if err != nil {
			return fail(fmt.Errorf("%w, the key is held and will be written when it connects", err))
		}
		key := a.heldCopy()
		a.opMu.Lock()
		fp, err := a.writeSlot(ctx, s, agentproto.SlotQKD, key)
		a.opMu.Unlock()
		if err != nil {
			agentproto.Wipe(key)
			return fail(err)
		}
		go a.settle(ctx, s, key, keyID) // settle owns key and wipes it
		reply.OK = true
		reply.KeyFP = fp
		return reply

	case agentproto.CmdControl:
		if a.cfg.Control < 0 {
			return fail(errors.New("no control channel configured"))
		}
		if err := checkKey(c.Key); err != nil {
			return fail(err)
		}
		a.mu.Lock()
		agentproto.Wipe(a.ctrlKey)
		a.ctrlKey = clone(c.Key)
		ctrl := clone(a.ctrlKey)
		s := a.sess
		a.mu.Unlock()
		defer agentproto.Wipe(ctrl)
		if s != nil {
			a.opMu.Lock()
			_, err := a.writeSlot(ctx, s, agentproto.SlotControl, ctrl)
			a.opMu.Unlock()
			if err != nil {
				return fail(err)
			}
		}
		reply.OK = true
		return reply

	case agentproto.CmdSend:
		a.mu.Lock()
		s := a.sess
		a.mu.Unlock()
		if s == nil {
			return fail(errors.New("radio not connected"))
		}
		idx, err := a.slotIndex(c.Slot)
		if err != nil {
			return fail(err)
		}
		port := uint64(radio.PortQKD)
		switch c.Port {
		case radio.PortApp:
			port = radio.PortApp
		case radio.PortText:
			if c.Slot != agentproto.SlotQKD {
				return fail(errors.New("channel text goes on the QKD channel only"))
			}
			port = radio.PortText
		}
		if err := s.SendBroadcast(uint32(idx), port, c.Payload); err != nil {
			return fail(err)
		}
		reply.OK = true
		return reply

	case agentproto.CmdInfo:
		s, err := a.waitSession(ctx, 2*time.Second)
		if err != nil {
			return fail(err)
		}
		ch, err := s.GetChannel(ctx, a.cfg.Channel)
		if err != nil {
			return fail(err)
		}
		ri := a.radioInfo(s.Info(), ch)
		reply.OK = true
		reply.Radio = &ri
		return reply
	}
	return fail(fmt.Errorf("unknown command %q", c.Cmd))
}

// hold makes key, which the agent must own, the one the radio carries, wiping the key it replaces
func (a *Agent) hold(key []byte, keyID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !sameBuffer(a.desired, key) {
		agentproto.Wipe(a.desired)
	}
	a.desired, a.desiredID = key, keyID
}

// heldCopy is a private copy of the held key for work done outside mu
func (a *Agent) heldCopy() []byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	return clone(a.desired)
}

func (a *Agent) exposed() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.blocked) > 0 {
		return fmt.Errorf("radio would leak the key, refusing: %s", strings.Join(a.blocked, "; "))
	}
	return nil
}

// Shutdown parks the radio on a random key when ParkOnExit is set: if the guarding service stops, the radio stops speaking under the QKD key
func (a *Agent) Shutdown(ctx context.Context) {
	a.mu.Lock()
	a.closing = true
	s := a.sess
	held := a.desired != nil
	a.mu.Unlock()
	if a.cfg.ParkOnExit && s != nil && held {
		a.opMu.Lock()
		fp, err := a.writeSlot(ctx, s, agentproto.SlotQKD, randomKey())
		a.opMu.Unlock()
		if err != nil {
			a.log.Error(logx.TagPSK, "parking on exit: %v", err)
		} else {
			a.log.Info(logx.TagPSK, "parked on random key %s, no QKD key left in the radio", fp)
		}
	}
	if a.cfg.ParkOnExit && s != nil && a.cfg.Control >= 0 {
		if err := s.WriteDisabled(ctx, a.cfg.Control); err != nil && !errors.Is(err, radio.ErrNoReply) {
			a.log.Warn(logx.TagPSK, "clearing control channel on exit: %v", err)
		}
	}
	a.opMu.Lock() // wait for any command still writing
	a.mu.Lock()
	agentproto.Wipe(a.desired)
	agentproto.Wipe(a.ctrlKey)
	a.pending.wipe()
	a.desired, a.ctrlKey, a.pending = nil, nil, nil
	a.mu.Unlock()
	a.opMu.Unlock()
	if s != nil {
		s.Close()
	}
}

func (a *Agent) slotIndex(slot string) (int32, error) {
	switch slot {
	case agentproto.SlotQKD, "":
		return a.cfg.Channel, nil
	case agentproto.SlotControl:
		if a.cfg.Control >= 0 {
			return a.cfg.Control, nil
		}
	}
	return 0, fmt.Errorf("no %q channel", slot)
}

// writeSlot reads the slot's channel, so every other setting survives, and writes key into it
func (a *Agent) writeSlot(ctx context.Context, s *radio.Session, slot string, key []byte) (string, error) {
	idx, err := a.slotIndex(slot)
	if err != nil {
		return "", err
	}
	ch, err := s.GetChannel(ctx, idx)
	if err != nil {
		return "", err
	}
	raw, err := a.rewrite(slot, ch, key)
	if err != nil {
		return "", err
	}
	return a.writeRaw(ctx, s, idx, raw, key)
}

func (a *Agent) writeRaw(ctx context.Context, s *radio.Session, idx int32, raw, key []byte) (string, error) {
	if a.cfg.Storage == StorageRAM && !a.isTxOpen() {
		a.openTx(ctx, s)
	}
	for attempt := 1; attempt <= 2; attempt++ {
		err := s.WriteChannel(ctx, raw)
		var back radio.Channel
		if err == nil || errors.Is(err, radio.ErrNoReply) {
			back, err = s.GetChannel(ctx, idx)
		}
		if err != nil {
			select {
			case <-s.Done():
				return "", fmt.Errorf("radio dropped off the serial port during the write: it rebooted or was unplugged (%v)", err)
			default:
				return "", fmt.Errorf("writing the key: %w", err)
			}
		}
		if bytes.Equal(back.PSK, key) {
			return agentproto.Fingerprint(key), nil
		}
		a.log.Warn(logx.TagPSK, "read back key %s, wrote %s, writing again", agentproto.Fingerprint(back.PSK), agentproto.Fingerprint(key))
	}
	return "", errors.New("radio did not take the key")
}

func (a *Agent) rewrite(slot string, ch radio.Channel, key []byte) ([]byte, error) {
	idx, err := a.slotIndex(slot)
	if err != nil {
		return nil, err
	}
	ch.Index = idx
	name := a.cfg.ChannelName
	if slot == agentproto.SlotControl {
		name = a.cfg.ControlName
	}
	if idx == 0 {
		return ch.Rewrite(key, "", radio.RolePrimary) // the primary keeps its name: it picks the LoRa frequency slot
	}
	return ch.Rewrite(key, name, radio.RoleSecondary)
}

// settle is the proof there was no reboot: the firmware schedules reboots seconds ahead, so the same serial session surviving the settle
// window with the key still readable means none happened. In ram mode a reboot would also have lost the key
func (a *Agent) settle(ctx context.Context, s *radio.Session, key []byte, keyID string) {
	defer agentproto.Wipe(key) // settle owns this copy
	t := time.NewTimer(a.cfg.Settle)
	defer t.Stop()
	ev := agentproto.Event{Ev: agentproto.EvSettled, KeyID: keyID, KeyFP: agentproto.Fingerprint(key)}
	select {
	case <-ctx.Done():
		return
	case <-s.Done():
		ev.Detail = fmt.Sprintf("radio dropped off the serial port within %s of the write, it rebooted or was unplugged", a.cfg.Settle)
		a.log.Error(logx.TagPSK, "key_ID %s: %s", keyID, ev.Detail)
		a.cfg.Emit(ev)
		return
	case <-t.C:
	}

	a.mu.Lock()
	current := bytes.Equal(a.desired, key)
	a.mu.Unlock()
	if !current {
		return
	}
	back, err := s.GetChannel(ctx, a.cfg.Channel)
	switch {
	case err != nil:
		ev.Detail = "could not read the key back: " + err.Error()
	case !bytes.Equal(back.PSK, key):
		ev.Detail = fmt.Sprintf("radio now holds key %s, something else wrote the channel", agentproto.Fingerprint(back.PSK))
	default:
		ev.OK = true
		where := "RAM only, flash untouched"
		if a.cfg.Storage == StorageFlash || !a.isTxOpen() {
			where = "RAM and flash"
		}
		ev.Detail = fmt.Sprintf("no reboot, still held %s after the write, %s", a.cfg.Settle, where)
	}
	if ev.OK {
		a.log.Info(logx.TagOK, "key_ID %s: %s", keyID, ev.Detail)
	} else {
		a.log.Error(logx.TagPSK, "key_ID %s: %s", keyID, ev.Detail)
	}
	a.cfg.Emit(ev)
}

// forwardRx hands qkdkms every coordination or application message heard on the QKD or control channel, and plain channel text
// heard on the QKD channel, naming the channel it was decrypted under and its port
func (a *Agent) forwardRx(s *radio.Session) {
	for {
		select {
		case <-s.Done():
			return
		case p := <-s.Packets():
			slot := ""
			switch {
			case int32(p.Channel) == a.cfg.Channel:
				slot = agentproto.SlotQKD
			case a.cfg.Control >= 0 && int32(p.Channel) == a.cfg.Control:
				slot = agentproto.SlotControl
			}
			if slot != "" && (p.Port != radio.PortText || slot == agentproto.SlotQKD) {
				a.cfg.Emit(agentproto.Event{Ev: agentproto.EvRx, OK: true, Slot: slot, From: p.From, Port: p.Port, Payload: p.Payload})
			}
		}
	}
}

func (a *Agent) waitSession(ctx context.Context, d time.Duration) (*radio.Session, error) {
	t := time.NewTimer(d)
	defer t.Stop()
	for {
		a.mu.Lock()
		s, ready := a.sess, a.ready
		a.mu.Unlock()
		if s != nil {
			return s, nil
		}
		select {
		case <-ready:
		case <-t.C:
			return nil, errors.New("radio not connected")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (a *Agent) isTxOpen() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.txOpen
}

func (a *Agent) radioInfo(info radio.Info, ch radio.Channel) agentproto.RadioInfo {
	ri := agentproto.RadioInfo{
		Device:      info.Device,
		Node:        info.NodeID(),
		NodeNum:     info.NodeNum,
		Firmware:    info.Firmware,
		Hardware:    info.PioEnv,
		RebootCount: info.RebootCount,
		Region:      radio.RegionName(info.LoRa.Region),
		Preset:      radio.PresetName(info.LoRa.Preset),
		UsePreset:   info.LoRa.UsePreset,
		LoRaSlot:    info.LoRa.ChannelNum,
		PrimaryName: info.Channels[0].Name,
		Channel:     a.cfg.Channel,
		ChannelName: ch.Name,
		Control:     a.cfg.Control,
		Storage:     a.cfg.Storage,
		Bluetooth:   bluetoothName(info.Exposure),
		Problems:    info.Exposure.Problems(),
		Warnings:    info.Exposure.Warnings(),
	}
	if len(ch.PSK) >= 16 {
		ri.KeyFP = agentproto.Fingerprint(ch.PSK)
	} else {
		ri.KeyFP = fmt.Sprintf("default (%d byte)", len(ch.PSK))
	}
	return ri
}

// Parking-key fingerprints, kept per radio so a reboot is recognised as clean

type nodeState struct {
	ParkFPs []string `json:"park_fps"`
}

func (a *Agent) statePath(node uint32) string {
	return filepath.Join(a.cfg.StateDir, fmt.Sprintf("radio-%08x.json", node))
}

func (a *Agent) parks(node uint32) []string {
	if a.cfg.StateDir == "" {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.parkFPs[node]
	}
	var st nodeState
	if b, err := os.ReadFile(a.statePath(node)); err == nil {
		json.Unmarshal(b, &st)
	}
	return st.ParkFPs
}

func (a *Agent) rememberPark(node uint32, park []byte) {
	fps := append(a.parks(node), agentproto.Fingerprint(park))
	if len(fps) > 8 {
		fps = fps[len(fps)-8:]
	}
	if a.cfg.StateDir == "" {
		a.mu.Lock()
		a.parkFPs[node] = fps
		a.mu.Unlock()
		return
	}
	b, _ := json.Marshal(nodeState{ParkFPs: fps})
	tmp := a.statePath(node) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err == nil {
		os.Rename(tmp, a.statePath(node))
	}
}

func sameBuffer(x, y []byte) bool {
	return len(x) > 0 && len(y) > 0 && &x[0] == &y[0]
}

// clone copies a key into a buffer the agent owns; nil stays nil
func clone(b []byte) []byte {
	if b == nil {
		return nil
	}
	return append(make([]byte, 0, len(b)), b...)
}

func checkKey(k []byte) error {
	if len(k) != 16 && len(k) != 32 {
		return fmt.Errorf("key must be 16 or 32 bytes, got %d", len(k))
	}
	return nil
}

func randomKey() []byte {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic(err)
	}
	return k
}

func bluetoothName(e radio.Exposure) string {
	switch {
	case !e.BluetoothSeen:
		return "unknown"
	case !e.BluetoothEnabled:
		return "off"
	case e.BluetoothMode == radio.BluetoothRandomPIN:
		return "on, random PIN"
	case e.BluetoothMode == radio.BluetoothFixedPIN:
		return "on, fixed PIN"
	default:
		return "on, NO PIN"
	}
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// Describe reports a radio the way the agent sees it, for qkdradio info
func Describe(a *Agent, info radio.Info, ch radio.Channel) agentproto.RadioInfo {
	return a.radioInfo(info, ch)
}
