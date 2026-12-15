// Package skiptest reaches SKIP key providers that speak only TLS 1.2 with a pre-shared key, as QuKayDee does, through openssl;
// for tests only, never import it from a binary: the PSK goes on openssl's command line, and the product speaks TLS 1.3 only
package skiptest

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"strings"
)

// OpenSSLPSK is an http.RoundTripper running each request through openssl s_client with a pre-shared key
type OpenSSLPSK struct {
	Host     string // host or host:port, port 443 by default
	Identity string // PSK identity, on QuKayDee sae-N.acct-<account>
	PSK      string // the pre-shared key in hex
	Cipher   string // DHE-PSK-AES256-CBC-SHA384 by default, QuKayDee's
}

func (o OpenSSLPSK) RoundTrip(req *http.Request) (*http.Response, error) {
	hostport := o.Host
	if _, _, err := net.SplitHostPort(hostport); err != nil {
		hostport = net.JoinHostPort(o.Host, "443")
	}
	host, _, _ := net.SplitHostPort(hostport)
	cipher := o.Cipher
	if cipher == "" {
		cipher = "DHE-PSK-AES256-CBC-SHA384"
	}
	cmd := exec.CommandContext(req.Context(), "openssl", "s_client", "-quiet", "-connect", hostport, "-servername", host,
		"-tls1_2", "-cipher", cipher, "-psk_identity", o.Identity, "-psk", strings.NewReplacer(":", "", " ", "").Replace(o.PSK))
	var in, out, errOut bytes.Buffer
	fmt.Fprintf(&in, "%s %s HTTP/1.1\r\nHost: %s\r\nAccept: application/json\r\nConnection: close\r\n\r\n", req.Method, req.URL.RequestURI(), host)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = &in, &out, &errOut
	err := cmd.Run() // -quiet keeps the connection until the server closes it after the answer
	if out.Len() == 0 {
		return nil, fmt.Errorf("openssl s_client: %v: %s", err, strings.TrimSpace(errOut.String()))
	}
	return http.ReadResponse(bufio.NewReader(&out), req)
}
