package link

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"meshtastic_qkd/internal/logx"
	"meshtastic_qkd/kms/internal/etsi014"
	"meshtastic_qkd/kms/internal/skip"
	"meshtastic_qkd/kms/internal/skip/skiptest"
)

// The whole rotation with QuKayDee as the two QKD boxes and simulated radios; runs only with QUKAYDEE_ACCOUNT set
func TestQuKayDeeRotation(t *testing.T) {
	acct, dir := os.Getenv("QUKAYDEE_ACCOUNT"), os.Getenv("QUKAYDEE_DIR")
	if acct == "" {
		t.Skip("set QUKAYDEE_ACCOUNT to run against QuKayDee")
	}
	if dir == "" {
		dir = filepath.Join("..", "..", "..", "qukaydee") // the project's qukaydee folder
	}
	client := func(kme, sae, remote string) *etsi014.Client {
		c, err := etsi014.New(etsi014.Config{
			URL:       fmt.Sprintf("https://%s.acct-%s.etsi-qkd-api.qukaydee.com/api/v1/keys", kme, acct),
			RemoteSAE: remote, CertFile: filepath.Join(dir, sae+".crt"), KeyFile: filepath.Join(dir, sae+".key"),
			CAFile:         filepath.Join(dir, "account-"+acct+"-server-ca-qukaydee-com.crt"),
			VerifyHostname: true, KeyBits: 256, RequirePQ: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	a := &air{}
	mr, sr := a.radio(0xA), a.radio(0xB)
	base := Options{Interval: 5 * time.Second, Confirm: true, AppLayer: true, ControlKey: ControlKey("sae-1", "sae-2", nil), Hop: 150 * time.Millisecond}
	mo, so := base, base
	mo.Role, so.Role = "master", "slave"
	m := New(mo, client("kme-1", "sae-1", "sae-2"), mr, logx.Discard())
	s := New(so, client("kme-2", "sae-2", "sae-1"), sr, logx.Discard())

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	wg.Add(2)
	go func() { defer wg.Done(); s.Run(ctx) }()
	go func() { defer wg.Done(); m.Run(ctx) }()

	waitFor(t, 45*time.Second, "two rotations with keys from QuKayDee, both radios on one key", func() bool {
		mk, _ := mr.state()
		sk, _ := sr.state()
		return fires(mr) >= 2 && fires(sr) >= 2 && m.isInSync() && bytes.Equal(mk, sk) && m.currentID() == s.currentID()
	})
	m.mu.Lock()
	s.mu.Lock()
	mApp, sApp := m.cur.appKey(), s.cur.appKey()
	id, appID := m.cur.id, m.cur.appID
	s.mu.Unlock()
	m.mu.Unlock()
	if len(mApp) != 32 || !bytes.Equal(mApp, sApp) {
		t.Fatal("the two Pis do not share the application key")
	}
	t.Logf("both radios on QuKayDee key_ID %s, both Pis on application key_ID %s", id, appID)
}

// The whole rotation with QuKayDee's SKIP as the two QKD boxes, through the test-only openssl transport; needs qukaydee/sae-N.psk
func TestQuKayDeeSKIPRotation(t *testing.T) {
	acct := os.Getenv("QUKAYDEE_ACCOUNT")
	if acct == "" {
		t.Skip("set QUKAYDEE_ACCOUNT to run against QuKayDee")
	}
	dir := os.Getenv("QUKAYDEE_DIR")
	if dir == "" {
		dir = filepath.Join("..", "..", "..", "qukaydee")
	}
	client := func(sae, remote string) *skip.Client {
		psk, err := os.ReadFile(filepath.Join(dir, sae+".psk"))
		if err != nil {
			t.Skipf("put %s's SKIP pre-shared key in qukaydee/%s.psk", sae, sae)
		}
		c, err := skip.New(skip.Config{URL: "https://skip.qukaydee.com", LocalID: sae, RemoteID: remote, KeyBits: 256,
			Transport: skiptest.OpenSSLPSK{Host: "skip.qukaydee.com", Identity: sae + ".acct-" + acct, PSK: strings.TrimSpace(string(psk))}})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	a := &air{}
	mr, sr := a.radio(0xA), a.radio(0xB)
	base := Options{Interval: 8 * time.Second, Confirm: true, AppLayer: true, ControlKey: ControlKey("sae-1", "sae-2", nil), Hop: 150 * time.Millisecond}
	mo, so := base, base
	mo.Role, so.Role = "master", "slave"
	m := New(mo, client("sae-1", "sae-2"), mr, logx.Discard())
	s := New(so, client("sae-2", "sae-1"), sr, logx.Discard())

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	wg.Add(2)
	go func() { defer wg.Done(); s.Run(ctx) }()
	go func() { defer wg.Done(); m.Run(ctx) }()

	waitFor(t, 90*time.Second, "two rotations with SKIP keys from QuKayDee, both radios on one key", func() bool {
		mk, _ := mr.state()
		sk, _ := sr.state()
		return fires(mr) >= 2 && fires(sr) >= 2 && m.isInSync() && bytes.Equal(mk, sk) && m.currentID() == s.currentID()
	})
	t.Logf("both radios on QuKayDee SKIP keyId %s", m.currentID())
}
