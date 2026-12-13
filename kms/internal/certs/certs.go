// Package certs handles the Pi's certificates for the mutual TLS session with its QKD box: the Pi's own identity (generated here, the private
// key never leaves the Pi, or imported from the box's bundle) and trust in the box's server certificate
package certs

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	ClientCert = "client.crt"
	ClientKey  = "client.key"
	ClientCSR  = "client.csr"
	CACert     = "ca.crt"
)

// Owner, when Set, is applied to every file written: root:qkdkms, so the service user can read and nobody else can
type Owner struct {
	UID, GID int
	Set      bool
}

func writeFile(path string, data []byte, mode os.FileMode, o Owner) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if o.Set {
		if err := f.Chown(o.UID, o.GID); err != nil {
			f.Close()
			os.Remove(tmp)
			return err
		}
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	f.Close()
	return os.Rename(tmp, path)
}

// Request makes a new private key on this Pi and a certificate signing request for the QKD box's CA, CN = the local SAE ID
func Request(dir, cn, algo string, force bool, o Owner) ([]byte, error) {
	keyPath := filepath.Join(dir, ClientKey)
	if _, err := os.Stat(keyPath); err == nil && !force {
		return nil, fmt.Errorf("%s exists, a certificate may already be issued for it; pass -force to replace it", keyPath)
	}

	var signer crypto.Signer
	var err error
	switch algo {
	case "ec", "ecdsa", "p256":
		signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "rsa", "":
		signer, err = rsa.GenerateKey(rand.Reader, 3072)
	default:
		return nil, fmt.Errorf("unknown key algorithm %q, use rsa or ec", algo)
	}
	if err != nil {
		return nil, err
	}

	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}}, signer)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		return nil, err
	}
	if err := writeFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o640, o); err != nil {
		return nil, err
	}
	csr := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	if err := writeFile(filepath.Join(dir, ClientCSR), csr, 0o644, o); err != nil {
		return nil, err
	}
	return csr, nil
}

type Report struct {
	Subject, Issuer string
	NotBefore       time.Time
	NotAfter        time.Time
	SHA256          string
	CAs             []string
	Warnings        []string
}

// Import installs a client certificate, its key and CAs from any mix of PEM, DER and PKCS#12 files; with no key among them the one made by
// Request is used. p12Pass reaches openssl through a pipe, never argv or the environment
func Import(dir string, files []string, p12Pass []byte, localSAE string, o Owner) (Report, error) {
	var certs []*x509.Certificate
	var keys []crypto.Signer
	for _, f := range files {
		c, k, err := readAny(f, p12Pass)
		if err != nil {
			return Report{}, fmt.Errorf("%s: %w", f, err)
		}
		certs = append(certs, c...)
		keys = append(keys, k...)
	}
	if len(keys) > 1 {
		return Report{}, errors.New("more than one private key given")
	}
	var key crypto.Signer
	keyFromInput := len(keys) == 1
	if keyFromInput {
		key = keys[0]
	} else {
		b, err := os.ReadFile(filepath.Join(dir, ClientKey))
		if err != nil {
			return Report{}, errors.New("no private key given and none on this Pi, run qkdkms certs request first or include the key")
		}
		_, ks, err := parsePEM(b)
		if err != nil || len(ks) != 1 {
			return Report{}, fmt.Errorf("%s: unreadable private key", ClientKey)
		}
		key = ks[0]
	}
	if r, ok := key.Public().(*rsa.PublicKey); ok && r.N.BitLen() < 2048 {
		return Report{}, fmt.Errorf("RSA key of %d bits is too weak, 2048 is the minimum", r.N.BitLen())
	}

	pub, _ := x509.MarshalPKIXPublicKey(key.Public())
	var leaf *x509.Certificate
	var cas, inters []*x509.Certificate
	for _, c := range certs {
		switch {
		case bytes.Equal(c.RawSubjectPublicKeyInfo, pub) && !c.IsCA:
			leaf = c
		case c.IsCA || selfSigned(c):
			cas = append(cas, c)
			if !selfSigned(c) {
				inters = append(inters, c)
			}
		}
	}
	if leaf == nil {
		return Report{}, errors.New("none of the certificates belongs to the private key")
	}

	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return Report{}, fmt.Errorf("certificate valid %s to %s, not now (is the Pi's clock right?)", leaf.NotBefore.Format(time.DateOnly), leaf.NotAfter.Format(time.DateOnly))
	}
	if len(leaf.ExtKeyUsage) > 0 && !hasEKU(leaf, x509.ExtKeyUsageClientAuth) {
		return Report{}, errors.New("certificate is not valid for TLS client authentication (no clientAuth extended key usage)")
	}

	r := describe(leaf)
	if leaf.Subject.CommonName != localSAE && localSAE != "" {
		r.Warnings = append(r.Warnings, fmt.Sprintf("certificate CN %q differs from local SAE ID %q, some KMSes identify the SAE by CN", leaf.Subject.CommonName, localSAE))
	}
	if time.Until(leaf.NotAfter) < 30*24*time.Hour {
		r.Warnings = append(r.Warnings, "certificate expires within 30 days")
	}

	pool := x509.NewCertPool()
	for _, c := range cas {
		pool.AddCert(c)
	}
	if existing, err := os.ReadFile(filepath.Join(dir, CACert)); err == nil {
		pool.AppendCertsFromPEM(existing)
	}
	interPool := x509.NewCertPool()
	for _, c := range inters {
		interPool.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, Intermediates: interPool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		r.Warnings = append(r.Warnings, "could not chain the certificate to a CA given here, the box may still accept it: "+err.Error())
	}

	if keyFromInput {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return r, err
		}
		if err := writeFile(filepath.Join(dir, ClientKey), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o640, o); err != nil {
			return r, err
		}
	}
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	for _, c := range inters {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	if err := writeFile(filepath.Join(dir, ClientCert), chain, 0o644, o); err != nil {
		return r, err
	}
	if len(cas) > 0 {
		added, err := MergeCAs(dir, cas, o)
		if err != nil {
			return r, err
		}
		r.CAs = added
	}
	return r, nil
}

// MergeCAs adds CAs to ca.crt, skipping ones already there, and returns the names of those added
func MergeCAs(dir string, cas []*x509.Certificate, o Owner) ([]string, error) {
	path := filepath.Join(dir, CACert)
	existing, _ := os.ReadFile(path)
	have := map[string]bool{}
	old, _, _ := parsePEM(existing)
	for _, c := range old {
		have[Fingerprint(c)] = true
	}
	out := existing
	var added []string
	for _, c := range cas {
		if have[Fingerprint(c)] {
			continue
		}
		have[Fingerprint(c)] = true
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
		added = append(added, c.Subject.String())
	}
	if len(added) == 0 {
		return nil, nil
	}
	return added, writeFile(path, out, 0o644, o)
}

// Inspect reports on the installed client certificate
func Inspect(dir string) (Report, error) {
	b, err := os.ReadFile(filepath.Join(dir, ClientCert))
	if err != nil {
		return Report{}, err
	}
	cs, _, err := parsePEM(b)
	if err != nil || len(cs) == 0 {
		return Report{}, errors.New("no certificate in " + ClientCert)
	}
	r := describe(cs[0])
	if time.Until(cs[0].NotAfter) < 30*24*time.Hour {
		r.Warnings = append(r.Warnings, fmt.Sprintf("client certificate expires %s", cs[0].NotAfter.Format(time.DateOnly)))
	}
	return r, nil
}

// FetchServerChain connects to the KMS and returns the certificates it presents, unverified: the caller shows fingerprints for the operator to
// compare with the box before trusting them. The client certificate is offered if present, some boxes stop the handshake without one
func FetchServerChain(ctx context.Context, kmsURL, dir string) ([]*x509.Certificate, error) {
	u, err := url.Parse(kmsURL)
	if err != nil {
		return nil, err
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "443")
	}
	var captured []*x509.Certificate
	tc := &tls.Config{
		InsecureSkipVerify: true,             // trust is decided by the operator from the fingerprints, nothing is sent over this connection
		MinVersion:         tls.VersionTLS13, // the same floor the service enforces: a box below it is not worth trusting
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			for _, r := range raw {
				if c, err := x509.ParseCertificate(r); err == nil {
					captured = append(captured, c)
				}
			}
			return nil
		},
	}
	if cert, err := tls.LoadX509KeyPair(filepath.Join(dir, ClientCert), filepath.Join(dir, ClientKey)); err == nil {
		tc.Certificates = []tls.Certificate{cert}
	}
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: tc}
	conn, err := d.DialContext(ctx, "tcp", host)
	if conn != nil {
		conn.Close()
	}
	if len(captured) == 0 {
		return nil, fmt.Errorf("no certificate from %s: %v", host, err)
	}
	return captured, nil
}

func Fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	var parts []string
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

func describe(c *x509.Certificate) Report {
	return Report{Subject: c.Subject.String(), Issuer: c.Issuer.String(), NotBefore: c.NotBefore, NotAfter: c.NotAfter, SHA256: Fingerprint(c)}
}

func selfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignatureFrom(c) == nil
}

func hasEKU(c *x509.Certificate, want x509.ExtKeyUsage) bool {
	for _, u := range c.ExtKeyUsage {
		if u == want || u == x509.ExtKeyUsageAny {
			return true
		}
	}
	return false
}

func readAny(path string, p12Pass []byte) ([]*x509.Certificate, []crypto.Signer, error) {
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".p12" || ext == ".pfx" {
		pemOut, err := unpackPKCS12(path, p12Pass)
		if err != nil {
			return nil, nil, err
		}
		defer wipe(pemOut)
		return parsePEM(pemOut)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	if bytes.Contains(b, []byte("-----BEGIN")) {
		defer wipe(b) // PEM text may hold a key; parsed certificates point into pem.Decode's own buffers, not into b
		return parsePEM(b)
	}
	c, err := x509.ParseCertificate(b) // DER certificate, aliases b, so b is not wiped
	if err != nil {
		return nil, nil, errors.New("neither PEM nor a DER certificate")
	}
	return []*x509.Certificate{c}, nil, nil
}

// unpackPKCS12 runs openssl with the password on file descriptor 3, the bundle's key comes back on stdout, in memory only
func unpackPKCS12(path string, pass []byte) ([]byte, error) {
	try := func(legacy bool) ([]byte, error) {
		args := []string{"pkcs12", "-in", path, "-nodes", "-passin", "fd:3"}
		if legacy {
			args = append(args, "-legacy")
		}
		r, w, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		cmd := exec.Command("openssl", args...)
		cmd.ExtraFiles = []*os.File{r}
		var out, errOut bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errOut
		if err := cmd.Start(); err != nil {
			r.Close()
			w.Close()
			return nil, fmt.Errorf("openssl is needed for PKCS#12: %w", err)
		}
		r.Close()
		w.Write(append(append([]byte{}, pass...), '\n'))
		w.Close()
		if err := cmd.Wait(); err != nil {
			return nil, fmt.Errorf("openssl pkcs12: %s", strings.TrimSpace(errOut.String()))
		}
		return out.Bytes(), nil
	}
	out, err := try(false)
	if err != nil {
		if out2, err2 := try(true); err2 == nil {
			return out2, nil
		}
		return nil, fmt.Errorf("%w (wrong password? set it with -p12-pass-file)", err)
	}
	return out, nil
}

func parsePEM(b []byte) ([]*x509.Certificate, []crypto.Signer, error) {
	var certs []*x509.Certificate
	var keys []crypto.Signer
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		switch blk.Type {
		case "CERTIFICATE":
			c, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				return nil, nil, err
			}
			certs = append(certs, c)
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
			if err != nil {
				return nil, nil, err
			}
			s, ok := k.(crypto.Signer)
			if !ok {
				return nil, nil, errors.New("unsupported private key type")
			}
			keys = append(keys, s)
			wipe(blk.Bytes)
		case "RSA PRIVATE KEY":
			k, err := x509.ParsePKCS1PrivateKey(blk.Bytes)
			if err != nil {
				return nil, nil, err
			}
			keys = append(keys, k)
			wipe(blk.Bytes)
		case "EC PRIVATE KEY":
			k, err := x509.ParseECPrivateKey(blk.Bytes)
			if err != nil {
				return nil, nil, err
			}
			keys = append(keys, k)
			wipe(blk.Bytes)
		case "ENCRYPTED PRIVATE KEY":
			return nil, nil, errors.New("the private key is password-protected, decrypt it first: openssl pkey -in key.pem -out plain.pem")
		}
	}
	return certs, keys, nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
