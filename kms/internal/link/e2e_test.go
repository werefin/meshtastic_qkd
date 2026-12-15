package link

import (
	"bytes"
	"context"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"meshtastic_qkd/internal/logx"
	"meshtastic_qkd/kms/internal/etsi014"
	"meshtastic_qkd/kms/internal/mockkms"
	"meshtastic_qkd/kms/internal/skip"
)

// The whole chain minus the radio hardware: two mock QKD boxes over mutual TLS and ETSI 014, the real client, the rotation over the air;
// then an eavesdropper on the fiber, and the radios fail closed once the key gets too old
func TestFullStackWithMockBoxes(t *testing.T) {
	dir := t.TempDir()
	pki := mockkms.PKI{Dir: dir}
	if err := pki.Ensure([]string{"127.0.0.1"}, "SAE_A", "SAE_B"); err != nil {
		t.Fatal(err)
	}
	boxes := mockkms.New(mockkms.Config{PKI: pki, SAEA: "SAE_A", SAEB: "SAE_B", Initial: 50, Rate: 20})
	lnA, _ := net.Listen("tcp", "127.0.0.1:0")
	lnB, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	t.Cleanup(func() { cancel(); wg.Wait() })
	if err := boxes.Start(ctx, lnA, lnB); err != nil {
		t.Fatal(err)
	}

	client := func(ln net.Listener, sae, remote string) *etsi014.Client {
		d := filepath.Join(dir, sae)
		c, err := etsi014.New(etsi014.Config{URL: "https://" + ln.Addr().String() + "/api/v1/keys", RemoteSAE: remote,
			CertFile: d + "/client.crt", KeyFile: d + "/client.key", CAFile: d + "/ca.crt", VerifyHostname: true, KeyBits: 256})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	kmsA, kmsB := client(lnA, "sae-a", "SAE_B"), client(lnB, "sae-b", "SAE_A")

	a := &air{}
	mr, sr := a.radio(0xA), a.radio(0xB)
	base := Options{Interval: 2 * time.Second, MaxKeyAge: 6 * time.Second, Confirm: true, AppLayer: true, ControlKey: ControlKey("SAE_A", "SAE_B", nil), Hop: 120 * time.Millisecond}
	mo, so := base, base
	mo.Role, so.Role = "master", "slave"
	m := New(mo, kmsA, mr, logx.Discard())
	s := New(so, kmsB, sr, logx.Discard())
	wg.Add(2)
	go func() { defer wg.Done(); s.Run(ctx) }()
	go func() { defer wg.Done(); m.Run(ctx) }()

	waitFor(t, 15*time.Second, "two rotations from the mock boxes, both radios on one key", func() bool {
		mk, _ := mr.state()
		sk, _ := sr.state()
		return fires(mr) >= 2 && fires(sr) >= 2 && m.isInSync() && bytes.Equal(mk, sk) && m.currentID() == s.currentID()
	})

	// Eve taps the fiber: the boxes discard their stock and stop; rotation fails, and the radios park once the key is older than max_key_age
	boxes.SetLink(false, true)
	waitFor(t, 30*time.Second, "both radios to fail closed", func() bool {
		mr.mu.Lock()
		sr.mu.Lock()
		defer mr.mu.Unlock()
		defer sr.mu.Unlock()
		return mr.parked && sr.parked
	})

	// The fiber is repaired: keys flow again and the link comes back by itself
	boxes.SetLink(true, false)
	waitFor(t, 90*time.Second, "recovery after the link returns", func() bool {
		mr.mu.Lock()
		sr.mu.Lock()
		defer mr.mu.Unlock()
		defer sr.mu.Unlock()
		return !mr.parked && !sr.parked && bytes.Equal(mr.qkd, sr.qkd)
	})
}

// The same chain with keys over SKIP: the master gets new keys, the slave gets them by keyId, hex keyIds travel over the air
func TestFullStackSKIP(t *testing.T) {
	dir := t.TempDir()
	pki := mockkms.PKI{Dir: dir}
	if err := pki.Ensure([]string{"127.0.0.1"}, "SAE_A", "SAE_B"); err != nil {
		t.Fatal(err)
	}
	boxes := mockkms.New(mockkms.Config{PKI: pki, SAEA: "SAE_A", SAEB: "SAE_B", Initial: 50, Rate: 20})
	lnA, _ := net.Listen("tcp", "127.0.0.1:0")
	lnB, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	t.Cleanup(func() { cancel(); wg.Wait() })
	if err := boxes.Start(ctx, lnA, lnB); err != nil {
		t.Fatal(err)
	}
	client := func(ln net.Listener, sae, local, remote string) *skip.Client {
		d := filepath.Join(dir, sae)
		c, err := skip.New(skip.Config{URL: "https://" + ln.Addr().String(), LocalID: local, RemoteID: remote, KeyBits: 256,
			TLS: etsi014.Config{CertFile: d + "/client.crt", KeyFile: d + "/client.key", CAFile: d + "/ca.crt", VerifyHostname: true}})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	a := &air{}
	mr, sr := a.radio(0xA), a.radio(0xB)
	base := Options{Interval: 2 * time.Second, Confirm: true, AppLayer: true, ControlKey: ControlKey("SAE_A", "SAE_B", nil), Hop: 120 * time.Millisecond}
	mo, so := base, base
	mo.Role, so.Role = "master", "slave"
	m := New(mo, client(lnA, "sae-a", "SAE_A", "SAE_B"), mr, logx.Discard())
	s := New(so, client(lnB, "sae-b", "SAE_B", "SAE_A"), sr, logx.Discard())
	wg.Add(2)
	go func() { defer wg.Done(); s.Run(ctx) }()
	go func() { defer wg.Done(); m.Run(ctx) }()

	waitFor(t, 15*time.Second, "two SKIP rotations, both radios on one key", func() bool {
		mk, _ := mr.state()
		sk, _ := sr.state()
		return fires(mr) >= 2 && fires(sr) >= 2 && m.isInSync() && bytes.Equal(mk, sk) && m.currentID() == s.currentID()
	})
	if id := m.currentID(); len(id) != 32 {
		t.Fatalf("expected a 32 hex digit SKIP keyId, got %q", id)
	}
}
