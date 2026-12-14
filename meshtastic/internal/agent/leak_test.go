package agent

import (
	"context"
	"runtime"
	"testing"
	"time"

	"meshtastic_qkd/internal/agentproto"
	"meshtastic_qkd/internal/logx"
	"meshtastic_qkd/meshtastic/internal/radio"
	"meshtastic_qkd/meshtastic/internal/radio/radiotest"
)

// After work, a radio reboot and Shutdown, every goroutine the agent started must be gone: a leaked one would hold memory forever
func TestAgentLeavesNoGoroutines(t *testing.T) {
	base := runtime.NumGoroutine()
	fw := radiotest.New(0x1234, map[int32][]byte{0: radiotest.Channel(0, radio.RolePrimary, key(0xAA), "qkd")})
	ev := &events{}
	a := New(Config{Control: 1, Storage: StorageRAM, Scrub: true, Settle: 50 * time.Millisecond, ParkOnExit: true, Emit: ev.emit, Log: logx.Discard(),
		Dial: func(ctx context.Context) (*radio.Session, error) {
			s := radio.NewSession(fw.Connect(), "fake", logx.Discard())
			_, err := s.Handshake(ctx)
			return s, err
		}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	ev.wait(t, agentproto.EvConnected, 1)
	a.Handle(ctx, agentproto.Command{Cmd: agentproto.CmdControl, Key: key(0xCC)})
	rotate(t, a, key(1), "id")
	fw.Reboot()
	ev.wait(t, agentproto.EvConnected, 2)
	rotate(t, a, key(2), "id")

	a.Shutdown(context.Background())
	cancel()
	<-done
	noLeak(t, base)
}

func noLeak(t *testing.T, base int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > base && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > base {
		buf := make([]byte, 1<<16)
		t.Fatalf("%d goroutines left behind\n%s", n-base, buf[:runtime.Stack(buf, true)])
	}
}
