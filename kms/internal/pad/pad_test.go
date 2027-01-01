package pad

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha3"
	"errors"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"meshtastic_qkd/kms/internal/etsi014"
)

func TestKeyIDRoundTrip(t *testing.T) {
	var id, other [8]byte
	rand.Read(id[:])
	copy(other[:], id[:])
	other[7] ^= 1
	for _, i := range []uint64{0, 1, 255, 1<<32 + 7, maxKeys - 1} {
		s := KeyID(id, i)
		if !etsi014.ValidKeyID(s) || len(s) != 36 {
			t.Fatalf("key_ID %q not a valid UUID form", s)
		}
		if got, ok := ParseKeyID(id, s); !ok || got != i {
			t.Fatalf("index %d came back as %d, %v", i, got, ok)
		}
		if _, ok := ParseKeyID(other, s); ok {
			t.Fatalf("key_ID of another pad accepted")
		}
	}
	for _, bad := range []string{"", "not-a-uuid", "6f1c3b2a-9d4e-4f00-8a11-0123456789ab", strings.Repeat("0", 36)} {
		if _, ok := ParseKeyID(id, bad); ok {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func TestHealthTests(t *testing.T) {
	if c := newHealth().aptCut; c < 300 || c > 320 {
		t.Fatalf("adaptive proportion cutoff %d, expected about 311 for H=1, W=512", c)
	}
	good := make([]byte, 1<<20)
	rand.Read(good)
	if err := newHealth().feed(good); err != nil {
		t.Fatalf("healthy source refused: %v", err)
	}
	if err := newHealth().feed(bytes.Repeat([]byte{0x5a}, 4096)); err == nil || !strings.Contains(err.Error(), "repetition") {
		t.Fatalf("stuck source accepted: %v", err)
	}
	biased := make([]byte, 1<<20)
	r := mrand.New(mrand.NewChaCha8([32]byte{1}))
	for i := range biased {
		if r.Float64() < 0.75 {
			biased[i] = 0x41
		} else {
			biased[i] = byte(r.Uint32())
		}
	}
	if err := newHealth().feed(biased); err == nil {
		t.Fatal("biased source accepted")
	}
}

// With a zero mix, each key is exactly SHA3-256 of its 64 raw bytes: conditioning is what it claims
func TestGenerateConditioning(t *testing.T) {
	raw := make([]byte, 100*rawPerKey)
	mrand.NewChaCha8([32]byte{2}).Read(raw)
	var buf bytes.Buffer
	h, err := Generate(&buf, GenOptions{Raw: bytes.NewReader(raw), Mix: zeros{}, Keys: 100, Master: "sae-1", Slave: "sae-2"})
	if err != nil {
		t.Fatal(err)
	}
	b := buf.Bytes()
	if len(b) != HeaderLen+100*KeyBytes {
		t.Fatalf("pad is %d bytes", len(b))
	}
	if ph, err := parseHeader(b); err != nil || ph != h {
		t.Fatalf("header %+v, %v", ph, err)
	}
	for k := 0; k < 100; k++ {
		want := sha3.Sum256(raw[k*rawPerKey : (k+1)*rawPerKey])
		if !bytes.Equal(b[HeaderLen+k*KeyBytes:HeaderLen+(k+1)*KeyBytes], want[:]) {
			t.Fatalf("key %d is not SHA3-256 of its raw block", k)
		}
	}
	if _, err := Generate(io.Discard, GenOptions{Raw: bytes.NewReader(raw[:10]), Mix: rand.Reader, Keys: 100, Master: "a", Slave: "b"}); err == nil {
		t.Fatal("short noise source accepted")
	}
	if _, err := Generate(io.Discard, GenOptions{Raw: rand.Reader, Mix: rand.Reader, Keys: 1, Master: "a", Slave: "a"}); err == nil {
		t.Fatal("same SAE on both ends accepted")
	}
}

type zeros struct{}

func (zeros) Read(b []byte) (int, error) { clear(b); return len(b), nil }

func makePad(t *testing.T, keys uint64) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pad.qkdpad")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Generate(f, GenOptions{Raw: rand.Reader, Mix: rand.Reader, Keys: keys, Master: "sae-1", Slave: "sae-2"}); err != nil {
		t.Fatal(err)
	}
	f.Close()
	return path
}

type side struct {
	dir, certs string
	kme        *KME
	url        string
	srv        *http.Server
}

func startSide(t *testing.T, src, sae string) *side {
	t.Helper()
	s := &side{dir: t.TempDir(), certs: t.TempDir()}
	if _, _, err := Import(src, s.dir, sae); err != nil {
		t.Fatal(err)
	}
	if err := MakePKI(s.certs, sae); err != nil {
		t.Fatal(err)
	}
	s.start(t, sae)
	return s
}

func (s *side) start(t *testing.T, sae string) {
	t.Helper()
	k, err := OpenKME(s.dir, sae, nil)
	if err != nil {
		t.Fatal(err)
	}
	tc, err := TLSConfig(filepath.Join(s.certs, "server.crt"), filepath.Join(s.certs, "server.key"), filepath.Join(s.certs, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.kme, s.url = k, "https://"+ln.Addr().String()+"/api/v1/keys"
	s.srv = &http.Server{Handler: k.Handler(), TLSConfig: tc, ReadHeaderTimeout: 5 * time.Second}
	go s.srv.ServeTLS(ln, "", "")
	t.Cleanup(s.stop)
}

func (s *side) stop() { s.srv.Close(); s.kme.Close() }

func (s *side) client(t *testing.T, remote string) *etsi014.Client {
	t.Helper()
	c, err := etsi014.New(etsi014.Config{URL: s.url, RemoteSAE: remote, CertFile: filepath.Join(s.certs, "client.crt"),
		KeyFile: filepath.Join(s.certs, "client.key"), CAFile: filepath.Join(s.certs, "ca.crt"), VerifyHostname: true, RequirePQ: true})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (s *side) wiped(t *testing.T, i uint64) bool {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(s.dir, "pad"))
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Equal(b[HeaderLen+i*KeyBytes:HeaderLen+(i+1)*KeyBytes], make([]byte, KeyBytes))
}

// Both Pis' KMEs through qkdkms's own ETSI 014 client: same keys on both sides, each once, never again after a restart
func TestMasterAndSlaveThroughETSI014(t *testing.T) {
	src := makePad(t, 20)
	m, s := startSide(t, src, "sae-1"), startSide(t, src, "sae-2")
	mc, sc := m.client(t, "sae-2"), s.client(t, "sae-1")
	ctx := context.Background()

	st, err := mc.Status(ctx)
	if err != nil || st.StoredKeyCount != 20 || st.KeySize != 256 {
		t.Fatalf("status %+v, %v", st, err)
	}
	enc, err := mc.EncKeys(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	if !mc.TLS().PostQuantum || mc.TLS().Version != "TLS 1.3" {
		t.Fatalf("session %s", mc.TLS())
	}
	dec, err := sc.DecKeys(ctx, []string{enc[0].ID, enc[1].ID})
	if err != nil {
		t.Fatal(err)
	}
	for i := range enc {
		if enc[i].ID != dec[i].ID || !bytes.Equal(enc[i].Bytes, dec[i].Bytes) || len(enc[i].Bytes) != KeyBytes {
			t.Fatalf("key %d differs between master and slave", i)
		}
	}
	if bytes.Equal(enc[0].Bytes, enc[1].Bytes) {
		t.Fatal("two keys equal")
	}
	for _, sd := range []*side{m, s} {
		if !sd.wiped(t, 0) || !sd.wiped(t, 1) || sd.wiped(t, 2) {
			t.Fatal("used keys not wiped, or unused key wiped")
		}
	}
	if _, err := sc.DecKeys(ctx, []string{enc[0].ID, enc[1].ID}); err == nil {
		t.Fatal("slave got same keys twice")
	}
	if _, err := sc.EncKeys(ctx, 1); err == nil {
		t.Fatal("slave drew keys of its own")
	}
	if _, err := mc.DecKeys(ctx, []string{enc[0].ID}); err == nil {
		t.Fatal("master fetched a key by key_ID")
	}

	// master restarts: it carries on after keys already handed out
	m.stop()
	m.start(t, "sae-1")
	mc = m.client(t, "sae-2")
	again, err := mc.EncKeys(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	if i, _ := ParseKeyID(m.kme.Header().ID, again[0].ID); i != 2 {
		t.Fatalf("after restart master handed out key %d, expected 2", i)
	}
	// slave skips keys master handed out but never named, and refuses them afterwards
	later, err := mc.EncKeys(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sc.DecKeys(ctx, []string{later[0].ID, later[1].ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := sc.DecKeys(ctx, []string{again[0].ID}); err == nil {
		t.Fatal("slave served a key older than one it already served")
	}
	if !s.wiped(t, 2) || !s.wiped(t, 3) {
		t.Fatal("skipped keys not wiped on slave")
	}
}

func TestExhaustedAndWrongSAE(t *testing.T) {
	src := makePad(t, 3)
	m := startSide(t, src, "sae-1")
	mc := m.client(t, "sae-2")
	ctx := context.Background()
	if _, err := mc.EncKeys(ctx, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := mc.EncKeys(ctx, 2); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("exhausted pad: %v", err)
	}
	if _, err := mc.EncKeys(ctx, 1); err != nil {
		t.Fatalf("last key: %v", err)
	}

	// a certificate for another SAE, from another Pi's CA, is refused at TLS or by name
	other := t.TempDir()
	if err := MakePKI(other, "sae-2"); err != nil {
		t.Fatal(err)
	}
	oc, err := etsi014.New(etsi014.Config{URL: m.url, RemoteSAE: "sae-2", CertFile: filepath.Join(other, "client.crt"),
		KeyFile: filepath.Join(other, "client.key"), CAFile: filepath.Join(m.certs, "ca.crt"), VerifyHostname: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oc.Status(ctx); err == nil {
		t.Fatal("foreign client certificate accepted")
	}
	if _, _, err := Import(src, t.TempDir(), "sae-3"); err == nil {
		t.Fatal("pad loaded for an SAE it was not made for")
	}
}

// Loading a pad again, even from an untouched copy, never brings back keys this Pi already used
func TestReimportKeepsUsedKeysGone(t *testing.T) {
	src := makePad(t, 10)
	m := startSide(t, src, "sae-1")
	if _, err := m.client(t, "sae-2").EncKeys(context.Background(), 4); err != nil {
		t.Fatal(err)
	}
	m.stop()
	h, next, err := Import(src, m.dir, "sae-1")
	if err != nil || next != 4 || h.Keys != 10 {
		t.Fatalf("reimport: next %d, %v", next, err)
	}
	for i := uint64(0); i < 4; i++ {
		if !m.wiped(t, i) {
			t.Fatalf("key %d back after reimport", i)
		}
	}
	st, _ := LoadState(filepath.Join(m.dir, "state"))
	if err := st.Advance(h.IDString(), 2); err == nil {
		t.Fatal("state went back")
	}
}

func TestDamagedPadRefused(t *testing.T) {
	src := makePad(t, 5)
	b, _ := os.ReadFile(src)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "short"), b[:len(b)-1], 0o600)
	os.WriteFile(filepath.Join(dir, "magic"), append([]byte("NOTAPAD!"), b[8:]...), 0o600)
	for _, n := range []string{"short", "magic"} {
		if _, err := Open(filepath.Join(dir, n)); err == nil {
			t.Fatalf("%s pad opened", n)
		}
	}
	if _, err := Open(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing pad: %v", err)
	}
}
