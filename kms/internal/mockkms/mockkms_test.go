package mockkms_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"meshtastic_qkd/kms/internal/etsi014"
	"meshtastic_qkd/kms/internal/mockkms"
)

type mock struct {
	pair       *mockkms.Pair
	urlA, urlB string
	dir        string
}

func start(t *testing.T, initial int) *mock {
	t.Helper()
	dir := t.TempDir()
	pki := mockkms.PKI{Dir: dir}
	if err := pki.Ensure([]string{"127.0.0.1"}, "SAE_A", "SAE_B"); err != nil {
		t.Fatal(err)
	}
	p := mockkms.New(mockkms.Config{PKI: pki, SAEA: "SAE_A", SAEB: "SAE_B", Initial: initial})
	lnA, _ := net.Listen("tcp", "127.0.0.1:0")
	lnB, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := p.Start(ctx, lnA, lnB); err != nil {
		t.Fatal(err)
	}
	return &mock{pair: p, urlA: "https://" + lnA.Addr().String() + "/api/v1/keys", urlB: "https://" + lnB.Addr().String() + "/api/v1/keys", dir: dir}
}

// client is the very ETSI 014 client the Pis run
func (m *mock) client(t *testing.T, url, sae, remote string) *etsi014.Client {
	t.Helper()
	d := filepath.Join(m.dir, sae)
	c, err := etsi014.New(etsi014.Config{URL: url, RemoteSAE: remote, CertFile: d + "/client.crt", KeyFile: d + "/client.key", CAFile: d + "/ca.crt", VerifyHostname: true, KeyBits: 256})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestKeyCrossesFromAToBExactlyOnce(t *testing.T) {
	m := start(t, 10)
	a := m.client(t, m.urlA, "sae-a", "SAE_B")
	b := m.client(t, m.urlB, "sae-b", "SAE_A")
	ctx := context.Background()

	st, err := a.Status(ctx)
	if err != nil || st.KeySize != 256 || st.StoredKeyCount != 10 || st.SourceKME != "KME_A" || st.SlaveSAE != "SAE_B" {
		t.Fatalf("status %+v %v", st, err)
	}
	ka, err := a.EncKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := b.DecKey(ctx, ka.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ka.Bytes, kb.Bytes) || len(ka.Bytes) != 32 {
		t.Fatal("the two KMEs gave different keys")
	}
	if _, err := b.DecKey(ctx, ka.ID); err == nil {
		t.Fatal("a key was delivered twice")
	}
	if st, _ := a.Status(ctx); st.StoredKeyCount != 9 {
		t.Fatalf("stock %d after one key", st.StoredKeyCount)
	}
}

// Reverse direction works too: B as master, A as slave
func TestBothDirections(t *testing.T) {
	m := start(t, 10)
	a := m.client(t, m.urlA, "sae-a", "SAE_B")
	b := m.client(t, m.urlB, "sae-b", "SAE_A")
	kb, err := b.EncKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ka, err := a.DecKey(context.Background(), kb.ID)
	if err != nil || !bytes.Equal(ka.Bytes, kb.Bytes) {
		t.Fatal("B to A failed")
	}
}

func TestWrongSAERefused(t *testing.T) {
	m := start(t, 10)
	// SAE B's certificate at KME A: 401
	wrong := m.client(t, m.urlA, "sae-b", "SAE_B")
	if _, err := wrong.EncKey(context.Background()); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401, got %v", err)
	}
	// the master itself cannot dec_keys its own key at the slave's KME, and an attacker's key_ID is unknown
	a := m.client(t, m.urlA, "sae-a", "SAE_B")
	k, _ := a.EncKey(context.Background())
	if _, err := a.DecKey(context.Background(), k.ID); err == nil {
		t.Fatal("master fetched its own key as slave")
	}
}

func TestNoCertificateNoConnection(t *testing.T) {
	m := start(t, 10)
	ca, _ := os.ReadFile(filepath.Join(m.dir, "ca.crt"))
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	if _, err := hc.Get(m.urlA + "/SAE_B/status"); err == nil {
		t.Fatal("KME answered a client without a certificate")
	}
}

func TestExhaustionAndEavesdropper(t *testing.T) {
	m := start(t, 2)
	a := m.client(t, m.urlA, "sae-a", "SAE_B")
	b := m.client(t, m.urlB, "sae-b", "SAE_A")
	ctx := context.Background()
	a.EncKey(ctx)
	pending, _ := a.EncKey(ctx)
	if _, err := a.EncKey(ctx); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("expected 503 on an empty stock, got %v", err)
	}
	m.pair.SetLink(false, true)
	if _, err := b.DecKey(ctx, pending.ID); err == nil {
		t.Fatal("key survived the eavesdropper alarm")
	}
}

func TestPOSTVariantsAndErrorBody(t *testing.T) {
	m := start(t, 10)
	d := filepath.Join(m.dir, "sae-a")
	cert, _ := tls.LoadX509KeyPair(d+"/client.crt", d+"/client.key")
	ca, _ := os.ReadFile(d + "/ca.crt")
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}}}}

	resp, err := hc.Post(m.urlA+"/SAE_B/enc_keys", "application/json", strings.NewReader(`{"number":2,"size":512}`))
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Keys []struct {
			KeyID string `json:"key_ID"`
			Key   string `json:"key"`
		} `json:"keys"`
	}
	json.NewDecoder(resp.Body).Decode(&got)
	resp.Body.Close()
	if resp.StatusCode != 200 || len(got.Keys) != 2 || len(got.Keys[0].Key) != 88 {
		t.Fatalf("POST enc_keys: %d %+v", resp.StatusCode, got)
	}

	resp, _ = hc.Post(m.urlA+"/SAE_B/enc_keys", "application/json", strings.NewReader(`{"number":1,"extension_mandatory":[{"x":1}]}`))
	var e struct {
		Message string `json:"message"`
	}
	json.NewDecoder(resp.Body).Decode(&e)
	resp.Body.Close()
	if resp.StatusCode != 400 || e.Message == "" {
		t.Fatalf("unsupported mandatory extension: %d %q", resp.StatusCode, e.Message)
	}

	// POST dec_keys at B
	db := filepath.Join(m.dir, "sae-b")
	certB, _ := tls.LoadX509KeyPair(db+"/client.crt", db+"/client.key")
	hcB := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{certB}}}}
	body := `{"key_IDs":[{"key_ID":"` + got.Keys[0].KeyID + `"},{"key_ID":"` + got.Keys[1].KeyID + `"}]}`
	resp, err = hcB.Post(m.urlB+"/SAE_A/dec_keys", "application/json", strings.NewReader(body))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("POST dec_keys: %v %d", err, resp.StatusCode)
	}
	resp.Body.Close()
}
