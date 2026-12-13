package radio_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"meshtastic_qkd/internal/logx"
	"meshtastic_qkd/meshtastic/internal/pb"
	"meshtastic_qkd/meshtastic/internal/radio"
	"meshtastic_qkd/meshtastic/internal/radio/radiotest"
)

func key(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func open(t *testing.T, fw *radiotest.Firmware) *radio.Session {
	t.Helper()
	s := radio.NewSession(fw.Connect(), "fake", logx.Discard())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := s.Handshake(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// Every ChannelSettings field other than the PSK must survive, including fields this code does not model
func TestRewriteKeepsEverythingButPSK(t *testing.T) {
	moduleSettings := pb.Field{Num: 7, Type: pb.TypeBytes, B: pb.NewWriter().Varint(1, 13).Out()}
	uplink := pb.Field{Num: 5, Type: pb.TypeVarint, U: 1}
	unknown := pb.Field{Num: 42, Type: pb.TypeFixed32, U: 0xdeadbeef}
	fw := radiotest.New(0x1234, map[int32][]byte{0: radiotest.Channel(0, radio.RolePrimary, key(1), "qkd", moduleSettings, uplink, unknown)})
	s := open(t, fw)
	ctx := context.Background()

	ch, err := s.GetChannel(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if ch.Name != "qkd" || !bytes.Equal(ch.PSK, key(1)) {
		t.Fatalf("read %q %x", ch.Name, ch.PSK)
	}
	if fw.Seen[0] != 1 {
		t.Fatalf("get_channel_request for channel 0 must be sent as 1, sent %d", fw.Seen[0])
	}

	raw, err := ch.Rewrite(key(2), "", radio.RolePrimary)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.WriteChannel(ctx, raw); err != nil {
		t.Fatal(err)
	}
	back, err := s.GetChannel(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back.PSK, key(2)) || back.Name != "qkd" || back.Role != radio.RolePrimary {
		t.Fatalf("after write: %q role %d %x", back.Name, back.Role, back.PSK)
	}
	settings, _ := pb.Parse(back.Settings)
	for _, f := range settings {
		if f.Num == 5 && f.U != 0 {
			t.Error("uplink_enabled must be forced off on a QKD channel")
		}
	}
	_ = uplink
	for _, want := range []pb.Field{moduleSettings, unknown} {
		got, ok := pb.First(settings, want.Num)
		if !ok || got.U != want.U || !bytes.Equal(got.B, want.B) {
			t.Errorf("field %d lost or changed: %+v", want.Num, got)
		}
	}
}

// The heart of the no-reboot design: with the edit transaction open a write changes RAM only
func TestOpenTransactionKeepsKeyOutOfFlash(t *testing.T) {
	fw := radiotest.New(0x1234, map[int32][]byte{0: radiotest.Channel(0, radio.RolePrimary, key(1), "qkd")})
	s := open(t, fw)
	ctx := context.Background()

	if err := s.BeginEdit(ctx); err != nil {
		t.Fatal(err)
	}
	ch, _ := s.GetChannel(ctx, 0)
	raw, _ := ch.Rewrite(key(9), "", radio.RolePrimary)
	if err := s.WriteChannel(ctx, raw); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(radiotest.PSK(fw.RAM(0)), key(9)) {
		t.Fatal("RAM does not hold the new key")
	}
	if fw.FlashWrites() != 0 || !bytes.Equal(radiotest.PSK(fw.Flash(0)), key(1)) {
		t.Fatalf("flash was written %d times", fw.FlashWrites())
	}
	if fw.Reboots() != 0 {
		t.Fatal("radio rebooted")
	}
}

func TestProbeBroadcastAndReceive(t *testing.T) {
	fw := radiotest.New(0x1234, map[int32][]byte{0: radiotest.Channel(0, radio.RolePrimary, key(1), "qkd")})
	sent := make(chan []byte, 1)
	fw.Air = func(_ uint32, _ uint32, p []byte) { sent <- p }
	s := open(t, fw)

	if err := s.SendBroadcast(0, radio.PortQKD, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	select {
	case p := <-sent:
		if string(p) != "hello" {
			t.Fatalf("air got %q", p)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("probe never reached the air")
	}

	fw.Deliver(0x9999, 0, []byte("back"))
	select {
	case p := <-s.Packets():
		if string(p.Payload) != "back" || p.From != 0x9999 {
			t.Fatalf("got %+v", p)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("probe never delivered")
	}
}

func TestRebootEndsSession(t *testing.T) {
	fw := radiotest.New(0x1234, map[int32][]byte{0: radiotest.Channel(0, radio.RolePrimary, key(1), "qkd")})
	s := open(t, fw)
	fw.Reboot()
	select {
	case <-s.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("session did not notice the reboot")
	}
}
