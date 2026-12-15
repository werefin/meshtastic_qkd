package skip_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"meshtastic_qkd/kms/internal/skip"
	"meshtastic_qkd/kms/internal/skip/skiptest"
)

// qukaydee reaches QuKayDee's SKIP endpoint, TLS 1.2 with a pre-shared key, through the test-only openssl transport; runs with
// QUKAYDEE_ACCOUNT set and each SAE's pre-shared key in qukaydee/sae-N.psk
func qukaydee(t *testing.T, sae, remote string) *skip.Client {
	t.Helper()
	acct := os.Getenv("QUKAYDEE_ACCOUNT")
	if acct == "" {
		t.Skip("set QUKAYDEE_ACCOUNT to run against QuKayDee")
	}
	dir := os.Getenv("QUKAYDEE_DIR")
	if dir == "" {
		dir = filepath.Join("..", "..", "..", "qukaydee")
	}
	psk, err := os.ReadFile(filepath.Join(dir, sae+".psk"))
	if err != nil {
		t.Skipf("put %s's SKIP pre-shared key in qukaydee/%s.psk to run against QuKayDee's SKIP", sae, sae)
	}
	c, err := skip.New(skip.Config{URL: "https://skip.qukaydee.com", LocalID: sae, RemoteID: remote, KeyBits: 256,
		Transport: skiptest.OpenSSLPSK{Host: "skip.qukaydee.com", Identity: sae + ".acct-" + acct, PSK: strings.TrimSpace(string(psk))}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestQuKayDeeSKIP(t *testing.T) {
	a := qukaydee(t, "sae-1", "sae-2")
	b := qukaydee(t, "sae-2", "sae-1")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	cp, err := a.Capabilities(ctx)
	if err != nil {
		t.Fatalf("capabilities: %v", err)
	}
	t.Logf("capabilities: %+v", cp)
	if _, err := a.Status(ctx); err != nil {
		t.Fatal(err)
	}
	keys, err := a.EncKeys(ctx, 2)
	if err != nil {
		t.Fatalf("get key: %v", err)
	}
	got, err := b.DecKeys(ctx, []string{keys[0].ID, keys[1].ID})
	if err != nil {
		t.Fatalf("get key by keyId: %v", err)
	}
	for i := range keys {
		if !bytes.Equal(got[i].Bytes, keys[i].Bytes) || len(got[i].Bytes) != 32 {
			t.Fatalf("key %d differs between the two sides", i)
		}
	}
	t.Logf("SKIP: sae-1 got keyIds %s and %s, sae-2 fetched the same 256-bit keys", keys[0].ID, keys[1].ID)
	if _, err := b.DecKey(ctx, keys[0].ID); err == nil {
		t.Fatal("a key was delivered twice")
	}
}
