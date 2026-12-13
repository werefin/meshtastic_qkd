package link

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"
	"unicode/utf8"

	"meshtastic_qkd/internal/agentproto"
	"meshtastic_qkd/internal/logx"
)

// The application layer: messages between the two Pis encrypted with AES-256-GCM under the application key, a second fresh QKD key fetched
// with the channel key at every rotation and held only by the two Pis, never by the radios. They travel on the QKD channel, so each message
// sits under two independent QKD keys: the radio's AES-256-CTR with the channel key, and GCM with the application key, which also gives what
// the channel layer lacks, per-message integrity
//
//	"QA" ver epoch(4) nonce(12) | GCM ciphertext and tag(16)      additional data: the header and the sender's radio node number

const (
	PortApp    = 256
	appMagic   = "QA"
	appHeader  = 2 + 1 + 4 + 12
	MaxAppText = 180 // a LoRa packet carries about 230 bytes of payload, minus Meshtastic's wrapper and this header
	appGrace   = 90 * time.Second
)

// AppMessage is a decrypted application message, delivered to local listeners only, never logged or stored
type AppMessage struct {
	From  string    `json:"from"`
	Epoch uint32    `json:"epoch"`
	KeyID string    `json:"app_key_id"`
	Text  string    `json:"text"`
	At    time.Time `json:"at"`
}

type appKey struct {
	epoch uint32
	id    string
	aead  cipher.AEAD
	until time.Time // zero while current; after a rotation the old key decrypts in-flight messages for appGrace
	seen  map[[12]byte]bool
}

type appState struct {
	mu        sync.Mutex
	keys      []*appKey // current first
	subs      map[chan AppMessage]bool
	recent    []AppMessage
	sent, got uint64
}

// aeadFor derives the GCM key from the application key: the raw key also feeds the confirmation tags, so the two uses are separated
func aeadFor(app []byte) (cipher.AEAD, error) {
	h := hmac.New(sha256.New, app)
	h.Write([]byte("qkdkms/v1/app-aead"))
	k := h.Sum(nil)
	defer agentproto.Wipe(k)
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func appAAD(hdr []byte, sender uint32) []byte {
	return binary.BigEndian.AppendUint32(append([]byte{}, hdr...), sender)
}

func sealApp(aead cipher.AEAD, epoch, sender uint32, text []byte) []byte {
	hdr := append([]byte(appMagic), wireVersion)
	hdr = binary.BigEndian.AppendUint32(hdr, epoch)
	nonce := make([]byte, 12)
	rand.Read(nonce)
	hdr = append(hdr, nonce...)
	return aead.Seal(hdr, nonce, text, appAAD(hdr, sender))
}

// installApp makes a new application key current; the previous one stays for appGrace to open messages sent just before the switch
func (n *Node) installApp(epoch uint32, id string, key []byte) {
	if key == nil {
		return
	}
	aead, err := aeadFor(key)
	if err != nil {
		n.log.Error(logx.TagCrypto, "application key: %v", err)
		return
	}
	a := &n.app
	a.mu.Lock()
	defer a.mu.Unlock()
	keep := []*appKey{{epoch: epoch, id: id, aead: aead, seen: map[[12]byte]bool{}}}
	for _, k := range a.keys {
		if k.until.IsZero() {
			k.until = time.Now().Add(appGrace)
		}
		if time.Now().Before(k.until) {
			keep = append(keep, k)
		}
	}
	a.keys = keep
}

// dropApp forgets every application key, used when the radio is parked: no stale key may encrypt anything
func (n *Node) dropApp() {
	n.app.mu.Lock()
	n.app.keys = nil
	n.app.mu.Unlock()
}

// SendApp encrypts text under the current application key and broadcasts it on the QKD channel
func (n *Node) SendApp(ctx context.Context, text string) (uint32, error) {
	if len(text) == 0 || len(text) > MaxAppText {
		return 0, fmt.Errorf("message must be 1 to %d bytes", MaxAppText)
	}
	if !utf8.ValidString(text) {
		return 0, errors.New("message must be UTF-8 text")
	}
	a := &n.app
	a.mu.Lock()
	if len(a.keys) == 0 || !a.keys[0].until.IsZero() {
		a.mu.Unlock()
		return 0, errors.New("no current application key: no rotation has completed, or the radio is parked")
	}
	k := a.keys[0]
	payload := sealApp(k.aead, k.epoch, n.self(), []byte(text))
	a.sent++
	a.mu.Unlock()
	if err := n.radio.Send(ctx, agentproto.SlotQKD, PortApp, payload); err != nil {
		return 0, err
	}
	n.log.Info(logx.TagSend, "application message, %d bytes, AES-256-GCM under app key_ID %s (epoch %d), on the QKD channel", len(text), k.id, k.epoch)
	return k.epoch, nil
}

// appInbound opens a message heard on the QKD channel; anything that does not open under a current key, or repeats a nonce, is dropped
func (n *Node) appInbound(ev agentproto.Event) {
	b := ev.Payload
	if ev.Slot != agentproto.SlotQKD || len(b) < appHeader+16 || string(b[:2]) != appMagic || b[2] != wireVersion {
		return
	}
	epoch := binary.BigEndian.Uint32(b[3:7])
	var nonce [12]byte
	copy(nonce[:], b[7:19])

	a := &n.app
	a.mu.Lock()
	var k *appKey
	for _, c := range a.keys {
		if c.epoch == epoch && (c.until.IsZero() || time.Now().Before(c.until)) {
			k = c
		}
	}
	if k == nil {
		a.mu.Unlock()
		n.log.Warn(logx.TagCrypto, "application message from %s for epoch %d, no key for it, dropped", nodeName(ev.From), epoch)
		return
	}
	if k.seen[nonce] {
		a.mu.Unlock()
		n.log.Warn(logx.TagCrypto, "application message from %s replayed, dropped", nodeName(ev.From))
		return
	}
	text, err := k.aead.Open(nil, nonce[:], b[appHeader:], appAAD(b[:appHeader], ev.From))
	if err != nil || !utf8.Valid(text) {
		a.mu.Unlock()
		n.log.Warn(logx.TagCrypto, "application message from %s fails AES-GCM authentication, dropped", nodeName(ev.From))
		return
	}
	if len(k.seen) < 4096 {
		k.seen[nonce] = true
	}
	m := AppMessage{From: nodeName(ev.From), Epoch: epoch, KeyID: k.id, Text: string(text), At: time.Now()}
	a.got++
	a.recent = append(a.recent, m)
	if len(a.recent) > 20 {
		a.recent = a.recent[len(a.recent)-20:]
	}
	for ch := range a.subs {
		select {
		case ch <- m:
		default:
		}
	}
	a.mu.Unlock()
	n.log.Info(logx.TagRecv, "application message from %s, %d bytes, AES-256-GCM tag verified under app key_ID %s (epoch %d)", m.From, len(text), k.id, epoch)
}

// Subscribe delivers decrypted messages, starting with the last few held in memory; cancel stops it
func (n *Node) Subscribe() (<-chan AppMessage, []AppMessage, func()) {
	ch := make(chan AppMessage, 16)
	a := &n.app
	a.mu.Lock()
	if a.subs == nil {
		a.subs = map[chan AppMessage]bool{}
	}
	a.subs[ch] = true
	recent := append([]AppMessage{}, a.recent...)
	a.mu.Unlock()
	return ch, recent, func() {
		a.mu.Lock()
		delete(a.subs, ch)
		a.mu.Unlock()
	}
}
