package agent

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"meshtastic_qkd/internal/agentproto"
	"meshtastic_qkd/internal/logx"
	"meshtastic_qkd/meshtastic/internal/pb"
	"meshtastic_qkd/meshtastic/internal/radio"
	"meshtastic_qkd/meshtastic/internal/radio/radiotest"
)

func key(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

type events struct {
	mu  sync.Mutex
	evs []agentproto.Event
}

func (e *events) emit(ev agentproto.Event) { e.mu.Lock(); e.evs = append(e.evs, ev); e.mu.Unlock() }

func (e *events) wait(t *testing.T, kind string, n int) agentproto.Event {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		e.mu.Lock()
		count := 0
		for _, ev := range e.evs {
			if ev.Ev == kind {
				count++
				if count == n {
					e.mu.Unlock()
					return ev
				}
			}
		}
		e.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no %d %q events", n, kind)
	return agentproto.Event{}
}

func start(t *testing.T, fw *radiotest.Firmware, storage string) (*Agent, *events) {
	t.Helper()
	ev := &events{}
	a := New(Config{
		Channel: 0, Control: -1, Storage: storage, Scrub: true, Settle: 300 * time.Millisecond, ParkOnExit: true,
		Emit: ev.emit, Log: logx.Discard(),
		Dial: func(ctx context.Context) (*radio.Session, error) {
			s := radio.NewSession(fw.Connect(), "fake", logx.Discard())
			if _, err := s.Handshake(ctx); err != nil {
				s.Close()
				return nil, err
			}
			return s, nil
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go a.Run(ctx)
	return a, ev
}

func rotate(t *testing.T, a *Agent, k []byte, id string) {
	t.Helper()
	ctx := context.Background()
	if r := a.Handle(ctx, agentproto.Command{Cmd: agentproto.CmdPrepare, ID: 1, Key: k, KeyID: id}); !r.OK {
		t.Fatalf("prepare: %s", r.Err)
	}
	if r := a.Handle(ctx, agentproto.Command{Cmd: agentproto.CmdGo, ID: 2}); !r.OK {
		t.Fatalf("go: %s", r.Err)
	}
}

// The deployment scenario: flash starts dirty, gets scrubbed once, rotations stay in RAM, a radio reboot is healed without a new flash write
func TestRAMRotationNeverTouchesFlashAndSurvivesReboot(t *testing.T) {
	oldQKD := key(0xAA)
	fw := radiotest.New(0x1234, map[int32][]byte{0: radiotest.Channel(0, radio.RolePrimary, oldQKD, "qkd")})
	a, ev := start(t, fw, StorageRAM)
	ev.wait(t, agentproto.EvConnected, 1)

	if fw.FlashWrites() != 1 {
		t.Fatalf("expected exactly one scrub write, got %d", fw.FlashWrites())
	}
	park := radiotest.PSK(fw.Flash(0))
	if bytes.Equal(park, oldQKD) || len(park) != 32 {
		t.Fatal("old QKD key still in flash")
	}

	for i, k := range [][]byte{key(1), key(2), key(3)} {
		rotate(t, a, k, "id")
		if !bytes.Equal(radiotest.PSK(fw.RAM(0)), k) {
			t.Fatalf("rotation %d: RAM does not hold the key", i)
		}
		if settled := ev.wait(t, agentproto.EvSettled, i+1); !settled.OK {
			t.Fatalf("rotation %d did not settle: %s", i, settled.Detail)
		}
	}
	if fw.FlashWrites() != 1 || fw.Reboots() != 0 {
		t.Fatalf("rotations wrote flash %d times, rebooted %d times", fw.FlashWrites()-1, fw.Reboots())
	}
	if !bytes.Equal(radiotest.PSK(fw.Flash(0)), park) {
		t.Fatal("flash changed during rotation")
	}

	// Power glitch: RAM reloads from flash (the parking key), the agent writes the held key back by itself
	fw.Reboot()
	if r := ev.wait(t, agentproto.EvRestored, 1); !r.OK {
		t.Fatalf("restore failed: %s", r.Err)
	}
	if !bytes.Equal(radiotest.PSK(fw.RAM(0)), key(3)) {
		t.Fatal("key not restored after reboot")
	}
	if fw.FlashWrites() != 1 {
		t.Fatal("reboot recovery wrote flash: the parking key should have been recognised")
	}

	// Fail closed: shutting down leaves a random key behind
	a.Shutdown(context.Background())
	if left := radiotest.PSK(fw.RAM(0)); bytes.Equal(left, key(3)) {
		t.Fatal("QKD key left in the radio after shutdown")
	}
}

// Cable out, radio on battery: it keeps the QKD key in RAM, and the replug must neither scrub it nor write flash
func TestReplugOnBatteryKeepsKey(t *testing.T) {
	fw := radiotest.New(0x1234, map[int32][]byte{0: radiotest.Channel(0, radio.RolePrimary, key(0xAA), "qkd")})
	a, ev := start(t, fw, StorageRAM)
	ev.wait(t, agentproto.EvConnected, 1)
	rotate(t, a, key(3), "id3")
	ev.wait(t, agentproto.EvSettled, 1)
	writes := fw.FlashWrites()

	fw.Unplug()
	if r := ev.wait(t, agentproto.EvRestored, 1); !r.OK {
		t.Fatalf("replug: %s", r.Err)
	}
	if !bytes.Equal(radiotest.PSK(fw.RAM(0)), key(3)) {
		t.Fatal("replug replaced the QKD key the radio still held")
	}
	if fw.FlashWrites() != writes || fw.Reboots() != 0 {
		t.Fatalf("replug wrote flash %d times, rebooted %d times", fw.FlashWrites()-writes, fw.Reboots())
	}
}

// A firmware that reboots on every flash write (the nRF52 crash) costs one reboot at the first scrub, then never again
func TestFirmwareThatRebootsOnFlashWrites(t *testing.T) {
	fw := radiotest.New(0x1234, map[int32][]byte{0: radiotest.Channel(0, radio.RolePrimary, key(0xAA), "qkd")})
	fw.RebootOnFlashWrite = true
	a, ev := start(t, fw, StorageRAM)
	ev.wait(t, agentproto.EvConnected, 2) // scrub write reboots once, reconnect finds the parking key
	before := fw.Reboots()

	for i, k := range [][]byte{key(1), key(2)} {
		rotate(t, a, k, "id")
		ev.wait(t, agentproto.EvSettled, i+1)
	}
	if fw.Reboots() != before {
		t.Fatalf("RAM rotations rebooted the radio %d times", fw.Reboots()-before)
	}
}

// Flash mode on the same firmware shows why RAM mode exists: the agent reports the reboot instead of hiding it
func TestFlashModeReportsReboot(t *testing.T) {
	fw := radiotest.New(0x1234, map[int32][]byte{0: radiotest.Channel(0, radio.RolePrimary, key(0xAA), "qkd")})
	fw.RebootOnFlashWrite = true
	a, ev := start(t, fw, StorageFlash)
	ev.wait(t, agentproto.EvConnected, 1)

	a.Handle(context.Background(), agentproto.Command{Cmd: agentproto.CmdPrepare, ID: 1, Key: key(1)})
	r := a.Handle(context.Background(), agentproto.Command{Cmd: agentproto.CmdGo, ID: 2})
	if r.OK || !strings.Contains(r.Err, "rebooted") {
		t.Fatalf("reboot after a flash write went unreported: %+v", r)
	}

	// After the reboot flash holds the key, so the reconnect must not write again: no reboot loop
	if rs := ev.wait(t, agentproto.EvRestored, 1); !rs.OK {
		t.Fatalf("restore: %s", rs.Err)
	}
	time.Sleep(300 * time.Millisecond)
	if fw.Reboots() != 1 {
		t.Fatalf("reboot loop: %d reboots", fw.Reboots())
	}
}

// A radio with Bluetooth in NO_PIN mode would hand the key to anyone nearby: refuse, and park what it holds
func TestRefusesLeakyRadio(t *testing.T) {
	fw := radiotest.New(0x1234, map[int32][]byte{0: radiotest.Channel(0, radio.RolePrimary, key(0xAA), "qkd")})
	fw.Config = append(fw.Config, pb.NewWriter().Bytes(7, pb.NewWriter().Bool(1, true).Varint(2, radio.BluetoothNoPIN).Out()).Out())
	a, ev := start(t, fw, StorageRAM)
	if c := ev.wait(t, agentproto.EvConnected, 1); c.OK || len(c.Radio.Problems) == 0 {
		t.Fatal("NO_PIN Bluetooth not flagged")
	}
	r := a.Handle(context.Background(), agentproto.Command{Cmd: agentproto.CmdPrepare, ID: 1, Key: key(1)})
	if r.OK {
		t.Fatal("agent keyed a radio that leaks over Bluetooth")
	}
	time.Sleep(100 * time.Millisecond)
	if bytes.Equal(radiotest.PSK(fw.RAM(0)), key(0xAA)) {
		t.Fatal("exposed radio still holds its old key")
	}
}

// MQTT bridging is forced off on the QKD channel, everything else survives
func TestRotationForcesMQTTOff(t *testing.T) {
	uplink := pb.Field{Num: 5, Type: pb.TypeVarint, U: 1}
	precision := pb.Field{Num: 7, Type: pb.TypeBytes, B: pb.NewWriter().Varint(1, 13).Out()}
	fw := radiotest.New(0x1234, map[int32][]byte{0: radiotest.Channel(0, radio.RolePrimary, key(0xAA), "qkd", uplink, precision)})
	a, ev := start(t, fw, StorageRAM)
	ev.wait(t, agentproto.EvConnected, 1)
	rotate(t, a, key(1), "id")

	ch, _ := pb.Parse(fw.RAM(0))
	settingsField, _ := pb.First(ch, 2)
	settings, _ := pb.Parse(settingsField.B)
	var up uint64 = 99
	for _, f := range settings {
		if f.Num == 5 {
			up = f.U
		}
	}
	if up != 0 {
		t.Fatal("uplink_enabled not forced off")
	}
	if p, ok := pb.First(settings, 7); !ok || !bytes.Equal(p.B, precision.B) {
		t.Fatal("module_settings lost")
	}
	if n, _ := pb.First(settings, 3); string(n.B) != "qkd" {
		t.Fatal("primary channel name changed, that would move the LoRa frequency slot")
	}
}

// A secondary QKD channel exists only in RAM: scrub leaves the slot disabled in flash
func TestSecondaryChannelLivesInRAMOnly(t *testing.T) {
	fw := radiotest.New(0x1234, map[int32][]byte{0: radiotest.Channel(0, radio.RolePrimary, []byte{1}, "")})
	ev := &events{}
	a := New(Config{
		Channel: 1, Control: -1, ChannelName: "qkd", Storage: StorageRAM, Scrub: true, Settle: 200 * time.Millisecond,
		Emit: ev.emit, Log: logx.Discard(),
		Dial: func(ctx context.Context) (*radio.Session, error) {
			s := radio.NewSession(fw.Connect(), "fake", logx.Discard())
			_, err := s.Handshake(ctx)
			return s, err
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Run(ctx)
	ev.wait(t, agentproto.EvConnected, 1)
	rotate(t, a, key(5), "id")

	ch, _ := pb.Parse(fw.RAM(1))
	role, _ := pb.First(ch, 3)
	if role.U != radio.RoleSecondary || !bytes.Equal(radiotest.PSK(fw.RAM(1)), key(5)) {
		t.Fatal("secondary QKD channel not created in RAM")
	}
	if fw.Flash(1) != nil || fw.FlashWrites() != 0 {
		t.Fatal("secondary QKD channel reached flash")
	}
}

// The control channel the two Pis coordinate on lives in RAM only, and messages heard on it are reported with their channel
func TestControlChannelRAMOnlyAndRx(t *testing.T) {
	fw := radiotest.New(0x1234, map[int32][]byte{0: radiotest.Channel(0, radio.RolePrimary, key(0xAA), "qkd")})
	ev := &events{}
	a := New(Config{
		Channel: 0, Control: 1, ControlName: "qkdctl", Storage: StorageRAM, Scrub: true, Settle: 200 * time.Millisecond,
		Emit: ev.emit, Log: logx.Discard(),
		Dial: func(ctx context.Context) (*radio.Session, error) {
			s := radio.NewSession(fw.Connect(), "fake", logx.Discard())
			_, err := s.Handshake(ctx)
			return s, err
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Run(ctx)
	ev.wait(t, agentproto.EvConnected, 1)
	writesAfterScrub := fw.FlashWrites()

	if r := a.Handle(ctx, agentproto.Command{Cmd: agentproto.CmdControl, ID: 1, Key: key(0xCC)}); !r.OK {
		t.Fatalf("control: %s", r.Err)
	}
	ch, _ := pb.Parse(fw.RAM(1))
	role, _ := pb.First(ch, 3)
	settings, _ := pb.First(ch, 2)
	inner, _ := pb.Parse(settings.B)
	name, _ := pb.First(inner, 3)
	if role.U != radio.RoleSecondary || string(name.B) != "qkdctl" || !bytes.Equal(radiotest.PSK(fw.RAM(1)), key(0xCC)) {
		t.Fatal("control channel not set up in RAM")
	}
	if fw.Flash(1) != nil || fw.FlashWrites() != writesAfterScrub {
		t.Fatal("control channel reached flash")
	}

	fw.Deliver(0x9999, 1, []byte("QL-control"))
	fw.Deliver(0x9999, 0, []byte("QL-qkd"))
	fw.Deliver(0x9999, 5, []byte("other channel, not ours"))
	first := ev.wait(t, agentproto.EvRx, 1)
	second := ev.wait(t, agentproto.EvRx, 2)
	if first.Slot != agentproto.SlotControl || second.Slot != agentproto.SlotQKD || first.From != 0x9999 {
		t.Fatalf("rx slots: %+v %+v", first, second)
	}
	time.Sleep(100 * time.Millisecond)
	ev.mu.Lock()
	n := 0
	for _, e := range ev.evs {
		if e.Ev == agentproto.EvRx {
			n++
		}
	}
	ev.mu.Unlock()
	if n != 2 {
		t.Fatalf("%d rx events, a packet on an unrelated channel must not be forwarded", n)
	}

	// After a radio reboot both slots come back from the agent's memory, flash still clean
	fw.Reboot()
	ev.wait(t, agentproto.EvConnected, 2)
	time.Sleep(200 * time.Millisecond)
	if !bytes.Equal(radiotest.PSK(fw.RAM(1)), key(0xCC)) || fw.Flash(1) != nil {
		t.Fatal("control channel not restored in RAM after reboot")
	}
}

// qkdradio wipes every command's key right after Handle returns; the agent must keep its own copy, or a radio reboot would bring back an
// all-zero key, a key everyone knows
func TestAgentOwnsItsKeys(t *testing.T) {
	fw := radiotest.New(0x1234, map[int32][]byte{0: radiotest.Channel(0, radio.RolePrimary, key(0xAA), "qkd")})
	a, ev := start(t, fw, StorageRAM)
	ev.wait(t, agentproto.EvConnected, 1)
	ctx := context.Background()

	k := key(0x5A)
	if r := a.Handle(ctx, agentproto.Command{Cmd: agentproto.CmdPrepare, ID: 1, Key: k, KeyID: "id"}); !r.OK {
		t.Fatal(r.Err)
	}
	agentproto.Wipe(k) // what qkdradio's main does after every command
	if r := a.Handle(ctx, agentproto.Command{Cmd: agentproto.CmdGo, ID: 2}); !r.OK {
		t.Fatal(r.Err)
	}
	if !bytes.Equal(radiotest.PSK(fw.RAM(0)), key(0x5A)) {
		t.Fatal("radio did not get the key")
	}

	fw.Reboot()
	ev.wait(t, agentproto.EvRestored, 1)
	if got := radiotest.PSK(fw.RAM(0)); !bytes.Equal(got, key(0x5A)) {
		t.Fatalf("after a reboot the radio got %x, not the held key", got)
	}

	ap := key(0x3C)
	if r := a.Handle(ctx, agentproto.Command{Cmd: agentproto.CmdApply, ID: 3, Key: ap, KeyID: "id2"}); !r.OK {
		t.Fatal(r.Err)
	}
	agentproto.Wipe(ap)
	fw.Reboot()
	ev.wait(t, agentproto.EvRestored, 2)
	if got := radiotest.PSK(fw.RAM(0)); !bytes.Equal(got, key(0x3C)) {
		t.Fatalf("after apply and a reboot the radio got %x", got)
	}
}
