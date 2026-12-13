// mockkms stands in for a pair of QKD boxes while none is available: two ETSI GS QKD 014 key management entities joined by a simulated QKD
// link, with their own mutual-TLS PKI. A test tool for a laptop on the bench, never deployed on the Pis
//
//	./mockkms -hosts 192.168.1.50            first run writes the PKI to ./mockkms-pki and prints the setup line for each Pi
//	curl -X POST 127.0.0.1:8080/link/down    stop distilling keys (stock kept until used)
//	curl -X POST 127.0.0.1:8080/eve          eavesdropper: link down, stock and pending keys discarded
//	curl -X POST 127.0.0.1:8080/link/up
//	curl 127.0.0.1:8080/status
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"meshtastic_qkd/internal/logx"
	"meshtastic_qkd/kms/internal/mockkms"
)

func main() {
	dir := flag.String("dir", "mockkms-pki", "where the mock PKI lives; delete it to start over")
	hosts := flag.String("hosts", "127.0.0.1,localhost", "comma-separated names and IPs the Pis use to reach this machine, put in the KME certificates")
	addrA := flag.String("a", ":8443", "KME A listen address (Pi A, master)")
	addrB := flag.String("b", ":9443", "KME B listen address (Pi B, slave)")
	saeA := flag.String("sae-a", "SAE_A", "SAE ID of Pi A")
	saeB := flag.String("sae-b", "SAE_B", "SAE ID of Pi B")
	rate := flag.Float64("rate", 2, "keys per second the simulated QKD link distils")
	maxKeys := flag.Int("max", 2000, "max_key_count")
	initial := flag.Int("initial", 100, "keys in stock at start")
	admin := flag.String("admin", "127.0.0.1:8080", "admin HTTP (link down/up, eavesdropper), keep it on localhost")
	flag.Parse()

	log := logx.New("MOCKKMS", fmt.Sprint(os.Getpid()))
	pki := mockkms.PKI{Dir: *dir}
	hostList := strings.Split(*hosts, ",")
	if err := pki.Ensure(hostList, *saeA, *saeB); err != nil {
		log.Error(logx.TagTLS, "%v", err)
		os.Exit(1)
	}

	pair := mockkms.New(mockkms.Config{PKI: pki, SAEA: *saeA, SAEB: *saeB, Rate: *rate, Max: *maxKeys, Initial: *initial, Log: log})
	lnA, err := net.Listen("tcp", *addrA)
	if err != nil {
		log.Error(logx.TagNet, "%v", err)
		os.Exit(1)
	}
	lnB, err := net.Listen("tcp", *addrB)
	if err != nil {
		log.Error(logx.TagNet, "%v", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := pair.Start(ctx, lnA, lnB); err != nil {
		log.Error(logx.TagNet, "%v", err)
		os.Exit(1)
	}
	adm := &http.Server{Addr: *admin, Handler: pair.AdminHandler(), ReadHeaderTimeout: 5 * time.Second}
	go adm.ListenAndServe()

	abs, _ := filepath.Abs(*dir)
	host := hostList[0]
	_, pa, _ := net.SplitHostPort(lnA.Addr().String())
	_, pb, _ := net.SplitHostPort(lnB.Addr().String())
	fmt.Printf(`
Mock KMS pair running: KME_A https://%[1]s:%[2]s (SAE %[3]s), KME_B https://%[1]s:%[4]s (SAE %[5]s), %.1f keys/s
PKI in %[7]s, copy sae-a/ to Pi A and sae-b/ to Pi B, then:

  Pi A  sudo ./qkdkms setup -role master -kms https://%[1]s:%[2]s/api/v1/keys -local-sae %[3]s -remote-sae %[5]s \
          -certs sae-a/client.crt,sae-a/client.key,sae-a/ca.crt
  Pi B  sudo ./qkdkms setup -role slave  -kms https://%[1]s:%[4]s/api/v1/keys -local-sae %[5]s -remote-sae %[3]s \
          -certs sae-b/client.crt,sae-b/client.key,sae-b/ca.crt

  curl -X POST %[8]s/link/down   |   curl -X POST %[8]s/eve   |   curl -X POST %[8]s/link/up   |   curl %[8]s/status

`, host, pa, *saeA, pb, *saeB, *rate, abs, *admin)

	<-ctx.Done()
	adm.Close()
}
