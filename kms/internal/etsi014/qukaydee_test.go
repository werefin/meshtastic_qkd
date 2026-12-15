package etsi014

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// qukaydee builds a client for QuKayDee, a public ETSI GS QKD 014 simulator; runs with QUKAYDEE_ACCOUNT set, certificates from
// the project's qukaydee folder or QUKAYDEE_DIR
func qukaydee(t *testing.T, sae, remote string) *Client {
	t.Helper()
	acct, dir := os.Getenv("QUKAYDEE_ACCOUNT"), os.Getenv("QUKAYDEE_DIR")
	if acct == "" {
		t.Skip("set QUKAYDEE_ACCOUNT to run against QuKayDee")
	}
	if dir == "" {
		dir = filepath.Join("..", "..", "..", "qukaydee") // the project's qukaydee folder
	}
	kme := map[string]string{"sae-1": "kme-1", "sae-2": "kme-2"}[sae]
	c, err := New(Config{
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

func TestQuKayDee(t *testing.T) {
	a := qukaydee(t, "sae-1", "sae-2")
	b := qukaydee(t, "sae-2", "sae-1")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	st, err := a.Status(ctx)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	t.Logf("status: KME %s to %s, master %s, slave %s, default %d bits, %d keys stored", st.SourceKME, st.TargetKME, st.MasterSAE, st.SlaveSAE, st.KeySize, st.StoredKeyCount)
	if info := a.TLS(); info.Version != "TLS 1.3" || !info.PostQuantum {
		t.Fatalf("session: %s", info)
	} else {
		t.Logf("session: %s", info)
	}

	keys, err := a.EncKeys(ctx, 2)
	if err != nil {
		t.Fatalf("enc_keys: %v", err)
	}
	got, err := b.DecKeys(ctx, []string{keys[0].ID, keys[1].ID})
	if err != nil {
		t.Fatalf("dec_keys: %v", err)
	}
	for i := range keys {
		if got[i].ID != keys[i].ID || !bytes.Equal(got[i].Bytes, keys[i].Bytes) || len(got[i].Bytes) != 32 {
			t.Fatalf("key %d differs between the two KMEs", i)
		}
	}
	b.mu.Lock()
	t.Logf("enc_keys and dec_keys agree on 2 keys of 256 bits; dec_keys used %s", map[bool]string{false: "one POST", true: "GET per key, POST refused"}[b.noPOST])
	b.mu.Unlock()
	if _, err := b.DecKey(ctx, keys[0].ID); err == nil {
		t.Fatal("a key was delivered twice")
	}
}
