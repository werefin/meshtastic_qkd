package webui

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	CertFile = "tls.crt"
	KeyFile  = "tls.key"
)

// EnsureCert makes the interface's own certificate, for this host's names, its addresses and extra, and returns its SHA-256 so
// the operator can match the browser's warning; it is made again only when one of extra is missing; uid, gid own the files
func EnsureCert(dir string, uid, gid int, extra ...net.IP) (string, error) {
	crt := filepath.Join(dir, CertFile)
	if b, err := os.ReadFile(crt); err == nil && covers(b, extra) {
		return pemFingerprint(b)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	host, _ := os.Hostname()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Meshtastic QKD " + host},
		NotBefore:             time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), // a Pi without network may boot with an old clock
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              HostNames(),
		IPAddresses:           append([]net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}, extra...),
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
				tmpl.IPAddresses = append(tmpl.IPAddresses, n.IP)
			}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", err
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", err
	}
	kpem := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})
	err = writeSecret(filepath.Join(dir, KeyFile), kpem, uid, gid)
	wipe(kder)
	wipe(kpem)
	if err != nil {
		return "", err
	}
	if err := writeSecret(crt, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), uid, gid); err != nil {
		return "", err
	}
	return fingerprint(der), nil
}

// HostNames are the names the interface answers to besides IP addresses: localhost, the host name and its .local name
func HostNames() []string {
	names := []string{"localhost"}
	if h, err := os.Hostname(); err == nil && h != "" {
		h = strings.ToLower(strings.TrimSuffix(h, "."))
		names = append(names, h)
		if !strings.Contains(h, ".") {
			names = append(names, h+".local")
		}
	}
	return names
}

// TLSConfig serves the certificate over TLS 1.3 only, with the post-quantum hybrid key exchange preferred
func TLSConfig(dir string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, CertFile), filepath.Join(dir, KeyFile))
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
	}, nil
}

// covers reports whether the certificate in b names every address in want
func covers(b []byte, want []net.IP) bool {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return false
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return false
	}
	for _, w := range want {
		found := false
		for _, ip := range c.IPAddresses {
			found = found || ip.Equal(w)
		}
		if !found {
			return false
		}
	}
	return true
}

func pemFingerprint(b []byte) (string, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return "", errors.New("interface certificate is not PEM")
	}
	return fingerprint(blk.Bytes), nil
}

func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	var parts []string
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}
