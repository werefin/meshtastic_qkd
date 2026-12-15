package link

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"strings"
	"time"
)

// Messages between the two Pis, each one LoRa packet, sent by the radios as broadcasts on the private port, encrypted by the firmware
// under the channel they go out on: the QKD channel (current QKD key) when the two radios share one, the control channel otherwise
const (
	msgPropose  = 1 // master: here is key_ID, tagged under the key it names
	msgAccept   = 2 // slave: I fetched it from my box and hold the same key
	msgSwitch   = 3 // master: switch D ms after you hear this
	msgSwitched = 4 // slave: switched, sent under the new key, so it is also the over-the-air proof slave-->master
	msgActive   = 5 // master: heard you, sent under the new key, proof master-->slave
	msgReject   = 6 // slave: could not take key_ID, unauthenticated, only shortens the master's wait
	msgHello    = 7 // slave: my current key_ID, so the master can tell whether the two are in step
)

const (
	wireMagic   = "QK"
	wireVersion = 1
	macLen      = 16
	packedUUID  = 0x80 // 16 bytes follow, the key_ID is their lowercase UUID form (ETSI 014)
	packedHex   = 0x40 // low 6 bits bytes follow, the key_ID is their lowercase hex (SKIP keyIds)
	maxRawID    = 0x3f // a key_ID sent as text has at most 63 characters, the length byte must keep both flag bits clear
)

var msgNames = map[byte]string{msgPropose: "PROPOSE", msgAccept: "ACCEPT", msgSwitch: "SWITCH", msgSwitched: "SWITCHED", msgActive: "ACTIVE", msgReject: "REJECT", msgHello: "HELLO"}

// Reject codes, deliberately coarse: details stay in the slave's own log
const (
	rejectKMS     = 1
	rejectConfirm = 2
	rejectRadio   = 3
	rejectReplay  = 4
)

type wireMsg struct {
	Type     byte
	Epoch    uint32
	KeyID    string // channel key, the one that goes into the radios
	AppKeyID string // application key, held by the two Pis only; empty without the application layer
	Delay    uint16 // SWITCH: milliseconds after hearing it
	Code     byte   // REJECT reason
	MAC      [macLen]byte
}

// encode: "QK" ver type epoch(4) id app_id delay(2) code(1) mac(16), each id as len(1, high bit = packed UUID) + bytes:
// 45 bytes with one UUID key_ID, 61 with two
func (m wireMsg) encode() []byte {
	b := m.body()
	return append(b, m.MAC[:]...)
}

func (m wireMsg) body() []byte {
	b := append([]byte(wireMagic), wireVersion, m.Type)
	b = binary.BigEndian.AppendUint32(b, m.Epoch)
	b = appendID(b, m.KeyID)
	b = appendID(b, m.AppKeyID)
	b = binary.BigEndian.AppendUint16(b, m.Delay)
	return append(b, m.Code)
}

func decodeMsg(b []byte) (wireMsg, error) {
	var m wireMsg
	if len(b) < 10 || string(b[:2]) != wireMagic || b[2] != wireVersion {
		return m, errors.New("not a qkdkms message")
	}
	m.Type = b[3]
	m.Epoch = binary.BigEndian.Uint32(b[4:8])
	rest := b[8:]
	var err error
	if m.KeyID, rest, err = readID(rest); err != nil {
		return m, err
	}
	if m.AppKeyID, rest, err = readID(rest); err != nil {
		return m, err
	}
	if len(rest) != 3+macLen {
		return m, errors.New("bad length")
	}
	m.Delay = binary.BigEndian.Uint16(rest)
	m.Code = rest[2]
	copy(m.MAC[:], rest[3:])
	if msgNames[m.Type] == "" {
		return m, errors.New("unknown type")
	}
	return m, nil
}

// macKey separates the tag key from the radio's encryption key: HMAC is a PRF, so the two uses never meet
func macKey(k []byte) []byte {
	h := hmac.New(sha256.New, k)
	h.Write([]byte("qkdkms/v1/mac-key"))
	return h.Sum(nil)
}

// tag covers every field and the sending radio's node number, so a message cannot be altered, reflected back to its sender, or
// replayed by another radio; replaying it unchanged gets nowhere either, the box hands each key out once
func (m wireMsg) tag(k []byte, sender uint32) [macLen]byte {
	h := hmac.New(sha256.New, macKey(k))
	h.Write([]byte("qkdkms/v1/msg\x00"))
	h.Write(m.body())
	h.Write(binary.BigEndian.AppendUint32(nil, sender))
	var t [macLen]byte
	copy(t[:], h.Sum(nil))
	return t
}

func (m *wireMsg) seal(k []byte, sender uint32) { m.MAC = m.tag(k, sender) }

func (m wireMsg) verify(k []byte, sender uint32) bool {
	if k == nil {
		return false
	}
	t := m.tag(k, sender)
	return hmac.Equal(t[:], m.MAC[:])
}

// wireID reports whether a key_ID fits the over-the-air format; callers check it before sending
func wireID(id string) bool {
	if _, ok := packUUID(id); ok {
		return true
	}
	if _, ok := packHex(id); ok {
		return true
	}
	return len(id) <= maxRawID
}

func appendID(b []byte, id string) []byte {
	if raw, ok := packUUID(id); ok {
		return append(append(b, packedUUID|16), raw...)
	}
	if raw, ok := packHex(id); ok {
		return append(append(b, packedHex|byte(len(raw))), raw...)
	}
	if len(id) > maxRawID {
		return append(b, 0) // never sent, wireID is checked first; an empty key_ID would only fail to match
	}
	return append(append(b, byte(len(id))), id...)
}

func packHex(s string) ([]byte, bool) {
	if len(s) == 0 || len(s)%2 != 0 || len(s)/2 > maxRawID || s != strings.ToLower(s) {
		return nil, false
	}
	raw, err := hex.DecodeString(s)
	return raw, err == nil
}

func readID(b []byte) (string, []byte, error) {
	if len(b) < 1 {
		return "", nil, errors.New("bad key_ID")
	}
	n := int(b[0])
	b = b[1:]
	switch {
	case n&packedUUID != 0:
		if n != packedUUID|16 || len(b) < 16 {
			return "", nil, errors.New("bad key_ID")
		}
		return unpackUUID(b[:16]), b[16:], nil
	case n&packedHex != 0:
		m := n & maxRawID
		if m == 0 || len(b) < m {
			return "", nil, errors.New("bad key_ID")
		}
		return hex.EncodeToString(b[:m]), b[m:], nil
	}
	if len(b) < n {
		return "", nil, errors.New("bad key_ID")
	}
	return string(b[:n]), b[n:], nil
}

func packUUID(s string) ([]byte, bool) {
	if len(s) != 36 || s != strings.ToLower(s) || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return nil, false
	}
	raw, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil || len(raw) != 16 {
		return nil, false
	}
	return raw, true
}

func unpackUUID(b []byte) string {
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// airtime of one qkdkms message on air (Semtech SX126x formula), from the Meshtastic preset; payloadLen is the qkdkms message, to which
// the firmware adds its 16 byte header and the Data wrapper
func airtime(preset string, payloadLen int) time.Duration {
	p, ok := presets[preset]
	if !ok {
		p = presets["LONG_FAST"]
	}
	pl := float64(payloadLen + 16 + 5)
	tsym := math.Pow(2, float64(p.sf)) / p.bw
	de := 0.0
	if tsym > 0.016 {
		de = 1
	}
	pre := (16 + 4.25) * tsym // Meshtastic uses a 16 symbol preamble
	n := math.Ceil((8*pl-4*float64(p.sf)+28+16)/(4*(float64(p.sf)-2*de))) * float64(p.cr)
	sym := 8 + math.Max(n, 0)
	return time.Duration((pre + sym*tsym) * float64(time.Second))
}

var presets = map[string]struct {
	sf int
	bw float64
	cr int
}{
	"SHORT_TURBO":    {7, 500e3, 5},
	"SHORT_FAST":     {7, 250e3, 5},
	"SHORT_SLOW":     {8, 250e3, 5},
	"MEDIUM_FAST":    {9, 250e3, 5},
	"MEDIUM_SLOW":    {10, 250e3, 5},
	"LONG_FAST":      {11, 250e3, 5},
	"LONG_MODERATE":  {11, 125e3, 8},
	"LONG_SLOW":      {12, 125e3, 8},
	"VERY_LONG_SLOW": {12, 62.5e3, 8},
	"LONG_TURBO":     {11, 500e3, 8},
}

// ControlKey derives the control channel's key from the two SAE IDs and, if set, a pairing secret. Without a secret it is not secret: it
// only ever carries key_IDs, which ETSI GS QKD 014 treats as public, and tagged messages nobody without the QKD key can forge
func ControlKey(saeA, saeB string, pairingSecret []byte) []byte {
	if saeB < saeA {
		saeA, saeB = saeB, saeA
	}
	secret := pairingSecret
	if len(secret) == 0 {
		secret = []byte("qkdkms/v1/no-pairing-secret")
	}
	h := hmac.New(sha256.New, secret)
	h.Write([]byte("qkdkms/v1/control\x00" + saeA + "\x00" + saeB))
	return h.Sum(nil)
}
