package main

import (
	"bufio"
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"meshtastic_qkd/kms/internal/certs"
	"meshtastic_qkd/kms/internal/config"
	"meshtastic_qkd/kms/internal/etsi014"
)

func cmdCerts(args []string) {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, `usage: qkdkms certs <command>
  request   [-force]                       new EC P-256 private key on this Pi and a CSR for the box's CA, CN = local SAE ID
  import    [-p12-pass-file F] FILE...     install the signed certificate (and CA, key, or a .p12 bundle)
  trust-kms [-yes] [-expect SHA256]        fetch the box's server certificate, show its fingerprint, trust it
  show                                     what is installed
`)
		os.Exit(2)
	}
	fs := flag.NewFlagSet("certs", flag.ExitOnError)
	path := fs.String("config", defaultConfig, "config file")
	force := fs.Bool("force", false, "replace an existing private key")
	passFile := fs.String("p12-pass-file", "", "file holding the PKCS#12 password; without it you are asked")
	yes := fs.Bool("yes", false, "trust-kms: do not ask, the fingerprint is still printed")
	expect := fs.String("expect", "", "trust-kms: trust only a CA with this SHA-256 fingerprint, the one you compared on the box")
	fs.Parse(args[1:])
	c := load(*path)
	o := owner()

	switch args[0] {
	case "request":
		csr, err := certs.Request(c.CertsDir, c.KMS.LocalSAE, *force, o)
		if err != nil {
			die("%v", err)
		}
		fmt.Printf("private key made on this Pi: %s (never leaves it)\n\n%s\n", filepath.Join(c.CertsDir, certs.ClientKey), csr)
		fmt.Printf("Have the QKD box's CA sign %s for SAE %s (client authentication), then:\n  sudo qkdkms certs import <signed.crt> [ca.crt]\n",
			filepath.Join(c.CertsDir, certs.ClientCSR), c.KMS.LocalSAE)
	case "import":
		if err := importCerts(c, fs.Args(), *passFile, o); err != nil {
			die("%v", err)
		}
	case "trust-kms":
		if err := trustKMS(c, *path, *yes, *expect, o); err != nil {
			die("%v", err)
		}
	case "show":
		showCerts(c)
	default:
		die("unknown certs command %q", args[0])
	}
}

// owner is root:qkdkms when running as root, so the service user can read the key and nobody else can
func owner() certs.Owner {
	if !isRoot() {
		return certs.Owner{}
	}
	g, err := user.LookupGroup("qkdkms")
	if err != nil {
		return certs.Owner{}
	}
	gid, _ := strconv.Atoi(g.Gid)
	return certs.Owner{UID: 0, GID: gid, Set: true}
}

func importCerts(c *config.Config, files []string, passFile string, o certs.Owner) error {
	if len(files) == 0 {
		return errors.New("no files given")
	}
	var pass []byte
	for _, f := range files {
		ext := strings.ToLower(filepath.Ext(f))
		if ext != ".p12" && ext != ".pfx" {
			continue
		}
		var err error
		if passFile != "" {
			pass, err = os.ReadFile(passFile)
			pass = []byte(strings.TrimRight(string(pass), "\r\n"))
		} else {
			pass, err = askSecret("PKCS#12 password for " + filepath.Base(f) + ": ")
		}
		if err != nil {
			return err
		}
		break
	}
	r, err := certs.Import(c.CertsDir, files, pass, c.KMS.LocalSAE, o)
	for i := range pass {
		pass[i] = 0
	}
	if err != nil {
		return err
	}
	fmt.Printf("client certificate  %s\n  issued by         %s\n  valid until       %s\n  SHA-256           %s\n",
		r.Subject, r.Issuer, r.NotAfter.Format(time.DateOnly), r.SHA256)
	for _, ca := range r.CAs {
		fmt.Printf("trusted CA          %s\n", ca)
	}
	for _, w := range r.Warnings {
		fmt.Printf("warning             %s\n", w)
	}
	return nil
}

// trustKMS shows the box's chain and, once the operator agrees or it matches expect, trusts its top; the name check is relaxed only
// when the certificate cannot match the address in kms.url, the chain itself is always verified
func trustKMS(c *config.Config, cfgPath string, yes bool, expect string, o certs.Owner) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	chain, err := certs.FetchServerChain(ctx, c.KMS.URL, c.CertsDir)
	if err != nil {
		return fmt.Errorf("%w (is the Pi on the box's keys port?)", err)
	}
	fmt.Printf("%s presents:\n", c.KMS.URL)
	for i, cert := range chain {
		fmt.Printf("  [%d] %s\n      issued by %s, valid until %s\n      SHA-256 %s\n", i, cert.Subject, cert.Issuer, cert.NotAfter.Format(time.DateOnly), certs.Fingerprint(cert))
	}
	anchor := chain[len(chain)-1]
	if expect != "" && normFP(expect) != normFP(certs.Fingerprint(anchor)) {
		return fmt.Errorf("the box now presents a CA with SHA-256 %s, not the %s you approved: nothing trusted", certs.Fingerprint(anchor), expect)
	}
	fmt.Printf("\nTrust [%d] as the box's CA? Compare its SHA-256 with the one shown on the box first. ", len(chain)-1)
	if !yes && expect == "" {
		fmt.Print("[y/N] ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if strings.ToLower(strings.TrimSpace(line)) != "y" {
			return errors.New("not trusted")
		}
	} else if expect != "" {
		fmt.Println("(matches the fingerprint approved)")
	} else {
		fmt.Println("(-yes)")
	}
	if _, err := certs.MergeCAs(c.CertsDir, []*x509.Certificate{anchor}, o); err != nil {
		return err
	}

	u, _ := url.Parse(c.KMS.URL)
	leaf := chain[0]
	name := c.KMS.ServerName
	if name == "" {
		name = u.Hostname()
	}
	if err := leaf.VerifyHostname(name); err != nil {
		f := false
		switch {
		case len(leaf.DNSNames) > 0:
			c.KMS.ServerName = leaf.DNSNames[0]
			fmt.Printf("the certificate does not name %s, checking it as %s instead\n", u.Hostname(), c.KMS.ServerName)
		default:
			c.KMS.VerifyHostname = &f
			fmt.Println("the certificate names no host or address, only its chain to the trusted CA is checked")
		}
		if err := os.WriteFile(cfgPath, c.Marshal(), 0o640); err != nil {
			return err
		}
	}
	fmt.Println("box trusted")
	return nil
}

// normFP compares fingerprints however they were copied: case, colons and spaces do not matter
func normFP(s string) string {
	return strings.ToLower(strings.NewReplacer(":", "", " ", "", "-", "").Replace(strings.TrimSpace(s)))
}

func showCerts(c *config.Config) {
	r, err := certs.Inspect(c.CertsDir)
	if err != nil {
		fmt.Printf("client certificate  none (%v)\n", err)
	} else {
		fmt.Printf("client certificate  %s\n  issued by         %s\n  valid until       %s\n", r.Subject, r.Issuer, r.NotAfter.Format(time.DateOnly))
	}
	key := filepath.Join(c.CertsDir, certs.ClientKey)
	if st, err := os.Stat(key); err == nil {
		fmt.Printf("private key         %s, mode %o\n", key, st.Mode().Perm())
	}
	if b, err := os.ReadFile(filepath.Join(c.CertsDir, certs.CACert)); err == nil {
		fmt.Printf("trusted CAs         %d in %s\n", strings.Count(string(b), "BEGIN CERTIFICATE"), filepath.Join(c.CertsDir, certs.CACert))
	} else {
		fmt.Println("trusted CAs         none, run: sudo qkdkms certs trust-kms")
	}
}

// askSecret reads a line from the terminal with echo off
func askSecret(prompt string) ([]byte, error) {
	fmt.Fprint(os.Stderr, prompt)
	off := exec.Command("stty", "-echo")
	off.Stdin = os.Stdin
	if off.Run() == nil {
		defer func() {
			on := exec.Command("stty", "echo")
			on.Stdin = os.Stdin
			on.Run()
			fmt.Fprintln(os.Stderr)
		}()
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return nil, err
	}
	return []byte(strings.TrimRight(line, "\r\n")), nil
}

// checkClientCert is used by check and setup: certificate, key permissions and CA all present
func checkClientCert(c *config.Config) error {
	if _, err := certs.Inspect(c.CertsDir); err != nil {
		return fmt.Errorf("no client certificate: %v", err)
	}
	if err := etsi014.CheckKeyFile(filepath.Join(c.CertsDir, certs.ClientKey)); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(c.CertsDir, certs.CACert)); err != nil {
		return errors.New("no CA for the box's server certificate: sudo qkdkms certs trust-kms")
	}
	return nil
}
