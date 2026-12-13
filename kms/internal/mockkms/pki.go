package mockkms

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// PKI is the mock's own little certificate authority: it signs both KMEs' server certificates and both SAEs' client certificates, CN = SAE ID,
// the way a QKD deployment's CA does. Files:
//
//	ca.crt ca.key                       the mock CA (ca.key stays here)
//	kme-a.crt kme-a.key kme-b.crt ...   the two KMEs' server identities
//	sae-a/client.crt client.key ca.crt  what Pi A imports: qkdkms setup -certs sae-a/client.crt,sae-a/client.key,sae-a/ca.crt
//	sae-b/...                           the same for Pi B
type PKI struct {
	Dir string
}

func (p PKI) path(name string) string { return filepath.Join(p.Dir, name) }

// Ensure creates whatever is missing; existing files are kept so the Pis' imported certificates stay valid across restarts
func (p PKI) Ensure(hosts []string, saeA, saeB string) error {
	if err := os.MkdirAll(p.Dir, 0o700); err != nil {
		return err
	}
	caCert, caKey, err := p.loadOrMakeCA()
	if err != nil {
		return err
	}
	for _, kme := range []string{"kme-a", "kme-b"} {
		if _, err := os.Stat(p.path(kme + ".crt")); err == nil {
			continue
		}
		if err := p.issue(kme, kme, hosts, x509.ExtKeyUsageServerAuth, caCert, caKey); err != nil {
			return err
		}
	}
	for dir, sae := range map[string]string{"sae-a": saeA, "sae-b": saeB} {
		if _, err := os.Stat(p.path(dir + "/client.crt")); err == nil {
			continue
		}
		if err := os.MkdirAll(p.path(dir), 0o700); err != nil {
			return err
		}
		if err := p.issue(dir+"/client", sae, nil, x509.ExtKeyUsageClientAuth, caCert, caKey); err != nil {
			return err
		}
		ca, _ := os.ReadFile(p.path("ca.crt"))
		if err := os.WriteFile(p.path(dir+"/ca.crt"), ca, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func (p PKI) loadOrMakeCA() (*x509.Certificate, *ecdsa.PrivateKey, error) {
	if b, err := os.ReadFile(p.path("ca.crt")); err == nil {
		kb, err := os.ReadFile(p.path("ca.key"))
		if err != nil {
			return nil, nil, err
		}
		cb, _ := pem.Decode(b)
		kblk, _ := pem.Decode(kb)
		if cb == nil || kblk == nil {
			return nil, nil, fmt.Errorf("mock CA files in %s are damaged, delete the directory", p.Dir)
		}
		cert, err := x509.ParseCertificate(cb.Bytes)
		if err != nil {
			return nil, nil, err
		}
		k, err := x509.ParseECPrivateKey(kblk.Bytes)
		return cert, k, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "Mock KMS CA", Organization: []string{"qkdkms test"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(5, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		return nil, nil, err
	}
	if err := writePEM(p.path("ca.crt"), "CERTIFICATE", der, 0o644); err != nil {
		return nil, nil, err
	}
	kder, _ := x509.MarshalECPrivateKey(k)
	if err := writePEM(p.path("ca.key"), "EC PRIVATE KEY", kder, 0o600); err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return cert, k, err
}

func (p PKI) issue(name, cn string, hosts []string, eku x509.ExtKeyUsage, ca *x509.Certificate, caKey *ecdsa.PrivateKey) error {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"qkdkms test"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(2, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{eku},
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if h != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &k.PublicKey, caKey)
	if err != nil {
		return err
	}
	if err := writePEM(p.path(name+".crt"), "CERTIFICATE", der, 0o644); err != nil {
		return err
	}
	kder, _ := x509.MarshalPKCS8PrivateKey(k)
	return writePEM(p.path(name+".key"), "PRIVATE KEY", kder, 0o600)
}

func serial() *big.Int {
	s, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	return s
}

func writePEM(path, typ string, der []byte, mode os.FileMode) error {
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), mode)
}
