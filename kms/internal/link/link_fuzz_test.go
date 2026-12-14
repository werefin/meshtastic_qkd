package link

import (
	"bytes"
	"testing"

	"meshtastic_qkd/internal/agentproto"
	"meshtastic_qkd/internal/logx"
)

// Anyone in radio range can send these bytes: decoding must not panic, and what decodes must survive encode and decode unchanged
func FuzzDecodeMsg(f *testing.F) {
	k := bytes.Repeat([]byte{3}, 64)
	m := wireMsg{Type: msgPropose, Epoch: 9, KeyID: "6f1c3b2a-9d4e-4f00-8a11-0123456789ab", AppKeyID: "KEY:2"}
	m.seal(k, 1)
	f.Add(m.encode())
	f.Add((wireMsg{Type: msgHello}).encode())
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := decodeMsg(b)
		if err != nil {
			return
		}
		d.verify(k, 1)
		again, err := decodeMsg(d.encode())
		if err != nil || again.Type != d.Type || again.Epoch != d.Epoch || again.KeyID != d.KeyID || again.AppKeyID != d.AppKeyID ||
			again.Delay != d.Delay || again.Code != d.Code || again.MAC != d.MAC {
			t.Fatalf("round trip changed the message: %v", err)
		}
	})
}

// Application messages from the air: nothing may panic, and only what an independent AES-GCM opens under the key may be delivered
func FuzzAppInbound(f *testing.F) {
	key := bytes.Repeat([]byte{9}, 32)
	n := New(Options{Role: "slave"}, nil, &fakeRadio{rx: make(chan agentproto.Event, 1)}, logx.Discard())
	n.installApp(5, "app", key)
	ref, _ := aeadFor(key)
	f.Add(sealApp(ref, 5, 0x42, []byte("hello")))
	f.Add([]byte("QA\x01\x00\x00\x00\x05"))
	msgs, _, stop := n.Subscribe()
	defer stop()
	f.Fuzz(func(t *testing.T, b []byte) {
		n.appInbound(agentproto.Event{Slot: agentproto.SlotQKD, From: 0x42, Port: PortApp, Payload: b})
		select {
		case m := <-msgs:
			if len(b) < appHeader+16 {
				t.Fatalf("delivered %q from a message too short to carry a tag", m.Text)
			}
			if _, err := ref.Open(nil, b[7:appHeader], b[appHeader:], appAAD(b[:appHeader], 0x42)); err != nil {
				t.Fatalf("delivered %q, which does not open under the key: %v", m.Text, err)
			}
		default:
		}
	})
}
