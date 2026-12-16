// Command preview serves the real web interface against a simulated Pi, to try it without a Pi, a QKD box or a radio:
// go run ./kms/internal/webui/preview, then open https://localhost:8443; never part of a release
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"time"

	"meshtastic_qkd/internal/agentproto"
	"meshtastic_qkd/kms/internal/link"
	"meshtastic_qkd/kms/internal/webui"
)

func main() {
	addr := flag.String("listen", "127.0.0.1:8443", "address, localhost only by default")
	interval := flag.Duration("interval", 2*time.Minute, "simulated rotation interval; 20s shows rotations quickly")
	open := flag.Bool("signed-in", false, "skip the sign-in: every browser gets a session (screenshots)")
	flag.Parse()

	dir, err := os.MkdirTemp("", "qkdkms-ui-preview-")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(dir)
	fp, err := webui.EnsureCert(dir, -1, -1)
	if err != nil {
		log.Fatal(err)
	}
	code, err := webui.NewSetupCode(dir, -1, -1)
	if err != nil {
		log.Fatal(err)
	}
	sim := newSim(*interval)
	ui := webui.New(sim, dir, nil)
	var h http.Handler = ui
	if *open {
		h = autoSession(ui, code)
	}
	tc, err := webui.TLSConfig(dir)
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{Addr: *addr, Handler: h, TLSConfig: tc, ErrorLog: log.New(io.Discard, "", 0), ReadHeaderTimeout: 10 * time.Second}
	fmt.Printf("Meshtastic QKD web interface preview, simulated master Pi, rotation every %s\npage: https://%s\n", *interval, strings.Replace(*addr, "127.0.0.1", "localhost", 1))
	fmt.Printf("certificate SHA-256, compare it with the browser's warning: %s\n", fp)
	if !*open {
		fmt.Printf("one-time code for the first sign-in: %s\n", code)
	}
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

// autoSession signs in once with the setup code and hands that session to every request without one
func autoSession(ui *webui.Server, code string) http.Handler {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "https://localhost/api/first", strings.NewReader(`{"code":"`+code+`","password":"preview-password"}`))
	req.Header.Set("X-QKD-UI", "1")
	ui.ServeHTTP(rec, req)
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		log.Fatal("preview: could not open a session")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := r.Cookie(cookies[0].Name); err != nil {
			r.AddCookie(cookies[0])
		}
		ui.ServeHTTP(w, r)
	})
}

type sim struct {
	mu                         sync.Mutex
	interval                   time.Duration
	service                    string
	epoch                      uint32
	activated, next, lastOK    time.Time
	heard                      time.Time
	rotations, failures, stock int
	logs                       []string
	subs                       map[chan link.AppMessage]bool
	logSubs                    map[chan string]bool
	msgs                       []link.AppMessage
}

var chatter = []string{"Building B here, link is up.", "Rotation looks clean on our side.", "Copy, keys in step.", "All quiet at B."}

func newSim(interval time.Duration) *sim {
	now := time.Now()
	s := &sim{interval: interval, service: "active", epoch: 41, activated: now.Add(-interval / 3), stock: 1834,
		subs: map[chan link.AppMessage]bool{}, logSubs: map[chan string]bool{}}
	s.next, s.lastOK, s.heard, s.rotations = s.activated.Add(interval), s.activated, s.activated, 40
	for i := 0; i < 6; i++ {
		s.addLog("INFO", "ROT", fmt.Sprintf("epoch %d: key_ID [hidden] active on both radios in 3.4s, slave answered under the new key", 35+i))
	}
	go s.run()
	return s
}

func (s *sim) addLog(level, tag, msg string) {
	line := fmt.Sprintf("%s [%s] KMS [%s] %s", time.Now().Format("15:04:05"), level, tag, msg)
	s.logs = append(s.logs, line)
	if len(s.logs) > 300 {
		s.logs = s.logs[1:]
	}
	for c := range s.logSubs {
		select {
		case c <- line:
		default:
		}
	}
}

func (s *sim) say(text, from, layer string) {
	m := link.AppMessage{From: from, Epoch: s.epoch, Text: text, At: time.Now(), Layer: layer}
	s.msgs = append(s.msgs, m)
	for c := range s.subs {
		select {
		case c <- m:
		default:
		}
	}
}

// run rotates the simulated key on schedule and has the other Pi say something now and then
func (s *sim) run() {
	t := time.NewTicker(time.Second)
	n := 0
	for range t.C {
		s.mu.Lock()
		if s.service == "active" && time.Now().After(s.next) {
			s.epoch++
			s.rotations++
			s.stock -= 2
			s.activated, s.lastOK, s.heard = time.Now(), time.Now(), time.Now()
			s.next = s.activated.Add(s.interval)
			s.addLog("INFO", "KEY", fmt.Sprintf("epoch %d: enc_keys gave key_ID [hidden] (256 bits, check value [hidden]), proposing over the radio", s.epoch))
			s.addLog("INFO", "AIR", fmt.Sprintf("epoch %d: ACCEPT from !b7c2e4a1, key confirmation verified", s.epoch))
			s.addLog("INFO", "OK", fmt.Sprintf("epoch %d: key_ID [hidden] active on both radios in 3.1s, slave answered under the new key", s.epoch))
		}
		if n++; n%40 == 0 && s.service == "active" {
			s.say(chatter[(n/40)%len(chatter)], "!b7c2e4a1", link.LayerApp)
		}
		if n%55 == 0 && s.service == "active" {
			s.say("Phone in building B, reading you on the channel.", "!c4d5e6f7", link.LayerChannel)
		}
		s.mu.Unlock()
	}
}

func (s *sim) statusFile() json.RawMessage {
	st := link.Status{Role: "master", Updated: time.Now(), Epoch: s.epoch, Rotations: uint64(s.rotations), Failures: uint64(s.failures)}
	a, nx, ok := s.activated, s.next, s.lastOK
	st.ActivatedAt, st.NextRotation, st.LastOK = &a, &nx, &ok
	h := s.heard
	st.Peer.Node, st.Peer.LastHeard, st.Peer.InStep = "!b7c2e4a1", &h, true
	st.KMS.StoredKeys = s.stock
	st.Radio = &agentproto.RadioInfo{Device: "/dev/ttyACM0", Node: "!a3f09c12", Firmware: "2.7.15", Hardware: "WIO_TRACKER_L1",
		Region: "EU_868", Preset: "LONG_FAST", UsePreset: true, PrimaryName: "qkd", Channel: 0, ChannelName: "qkd", Control: 1, Storage: "ram", Bluetooth: "off"}
	st.Last = "settled: radio confirmed the key, no reboot"
	b, _ := json.Marshal(st)
	return b
}

func (s *sim) view() webui.StatusView {
	s.mu.Lock()
	defer s.mu.Unlock()
	return webui.StatusView{Version: "qkdkms go1.27.5 preview", Host: "pi-a", Configured: true, Service: s.service, Role: "master",
		Protocol: "ETSI GS QKD 014", Interval: short(s.interval), MaxKeyAge: short(3 * s.interval), Status: s.statusFile(), Now: time.Now()}
}

func short(d time.Duration) string {
	v := d.String()
	v = strings.TrimSuffix(v, "0s")
	if strings.HasSuffix(v, "m") || strings.HasSuffix(v, "h") {
		return v
	}
	return d.String()
}

// Do answers like qkdkms admin would on a configured master Pi
func (s *sim) Do(ctx context.Context, req *webui.Request, fn func(webui.Event) error) error {
	data := func(v any) error { b, _ := json.Marshal(v); return fn(webui.Event{Data: b}) }
	lines := func(ls ...string) error {
		for _, l := range ls {
			time.Sleep(180 * time.Millisecond)
			if err := fn(webui.Event{Line: l}); err != nil {
				return err
			}
		}
		return nil
	}
	end := func(err error) error {
		if err != nil {
			return fn(webui.Event{Done: true, Err: err.Error()})
		}
		return fn(webui.Event{Done: true, OK: true})
	}
	s.mu.Lock()
	active := s.service == "active"
	s.mu.Unlock()

	switch req.Op {
	case "status":
		data(s.view())
	case "watch":
		for {
			if data(s.view()) != nil {
				return nil
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(time.Second):
			}
		}
	case "setup-info":
		data(webui.SetupView{Configured: true, Interfaces: []string{"eth0", "wlan0"}, Radios: []string{"/dev/serial/by-id/usb-Meshtastic_radio-1-if00", "/dev/serial/by-id/usb-Meshtastic_radio-2-if00"},
			Form: webui.SetupForm{Role: "master", KMS: "https://192.168.10.1/api/v1/keys", Protocol: "etsi014", LocalSAE: "SAE_A", RemoteSAE: "SAE_B",
				Interval: short(s.interval), Device: "auto", Control: 1, KeysPort: "eth0", IP: "192.168.10.20/24", Firewall: true, AppLayer: true, Pairing: "none"}})
	case "setup":
		if req.Setup == nil || (req.Setup.Role != "master" && req.Setup.Role != "slave") {
			return end(errors.New("role must be master or slave"))
		}
		lines("keeping /etc/qkdkms/config.json, changing only the flags given", "qkdkms setup, "+req.Setup.Role+", preview",
			"directories /etc/qkdkms (root:qkdkms 750), /var/lib/qkdkms (qkdkms 700)", "binaries in /usr/local/bin: qkdkms, qkdradio",
			"config /etc/qkdkms/config.json", "keys port eth0: 192.168.10.20/24, no default route through it",
			"firewall on eth0: only 192.168.10.1:443, nothing inbound",
			"service /etc/systemd/system/qkdkms.service (sandboxed: no capabilities, read-only system, network limited to the box)", "service started")
	case "check":
		lines("[OK] config: master, SAE_A to SAE_B, every "+short(s.interval)+", coordinating over the radio, control channel 1",
			"[OK] certificates: CN=SAE_A, valid until 2027-12-31, key readable by root:qkdkms only",
			"[OK] QKD box: ETSI GS QKD 014 over mutual TLS: KME_A to KME_B, 256-bit keys, key buffer 1834",
			"[OK] TLS: TLS 1.3, X25519MLKEM768 (post-quantum hybrid), TLS_AES_128_GCM_SHA256",
			"[OK] radio: !a3f09c12 firmware 2.7.15, EU_868 LONG_FAST, bluetooth off",
			"[INFO] the other Pi's radio must use the same region, preset and primary channel name (\"qkd\")",
			"[OK] host: no swap", "[OK] keys port firewall active", "[OK] service: running", "", "all good")
	case "certs-show":
		data(webui.CertView{Client: &webui.CertReport{Subject: "CN=SAE_A", Issuer: "CN=QKD box CA", NotAfter: "2027-12-31",
			SHA256: "4F:1A:9C:22:7B:E0:51:3D:88:C6:02:FA:17:B9:64:0E:D3:5A:21:9F:C8:7E:44:B0:16:6D:E9:03:AC:52:F7:8B"},
			KeyMode: "640", CAs: 1, SAE: "SAE_A", URL: "https://192.168.10.1/api/v1/keys"})
	case "certs-fetch":
		time.Sleep(400 * time.Millisecond)
		data(map[string]any{"url": "https://192.168.10.1/api/v1/keys", "chain": []webui.CertReport{
			{Subject: "CN=192.168.10.1", Issuer: "CN=QKD box CA", NotAfter: "2028-06-30", SHA256: "A1:07:3E:C9:52:8D:F4:16:BB:20:7A:E5:39:C1:0F:68:94:DE:23:5B:70:AF:C6:12:8E:4D:F9:31:B7:05:6A:E2"},
			{Subject: "CN=QKD box CA", Issuer: "CN=QKD box CA", NotAfter: "2035-01-01", SHA256: "9E:44:B1:0C:7F:A2:63:D8:15:E9:3B:C7:50:2A:8F:D4:61:0B:EC:97:3A:56:F2:18:C4:7D:A9:0E:B3:65:21:F8"}}})
	case "certs-trust":
		lines("https://192.168.10.1/api/v1/keys presents:", "[1] CN=QKD box CA, issued by CN=QKD box CA, valid until 2035-01-01, SHA-256 "+req.Value, "(matches the fingerprint approved)", "box trusted")
	case "certs-import":
		if len(req.Files) == 0 {
			return end(errors.New("choose the files to import"))
		}
		lines("client certificate: CN=SAE_A", "issued by: CN=QKD box CA", "valid until: 2027-12-31", "trusted CA: CN=QKD box CA")
	case "certs-request":
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "SAE_A"}}, k)
		csr := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
		lines("private key made on this Pi: /etc/qkdkms/certs/client.key (never leaves it)")
		data(map[string]string{"csr": csr, "sae": "SAE_A"})
	case "interval":
		d, err := time.ParseDuration(req.Value)
		if err != nil {
			return end(fmt.Errorf("%q is not a duration: write it like 2m, 5m or 1h", req.Value))
		}
		if d < 2*time.Minute {
			return end(errors.New("config: interval must be at least 2m0s"))
		}
		s.mu.Lock()
		old := s.interval
		s.interval, s.next = d, s.activated.Add(d)
		s.mu.Unlock()
		lines(fmt.Sprintf("interval %s -> %s, radios parked after %s without a rotation (previous config kept as /etc/qkdkms/config.json.bak)", old, d, 3*d),
			"service restarted", "set the same on the other Pi: sudo qkdkms interval "+req.Value)
	case "service":
		s.mu.Lock()
		switch req.Value {
		case "stop":
			s.service = "inactive"
		case "start", "restart":
			s.service = "active"
			s.next = time.Now().Add(5 * time.Second)
		}
		s.mu.Unlock()
	case "send":
		if req.Text == "" {
			return end(errors.New("a message is 1 to 200 bytes"))
		}
		s.mu.Lock()
		ep := s.epoch
		s.mu.Unlock()
		data(map[string]any{"epoch": ep})
		from, layer := "!b7c2e4a1", link.LayerApp
		if req.Flag {
			from, layer = "!c4d5e6f7", link.LayerChannel
		}
		go func() {
			time.Sleep(3 * time.Second)
			s.mu.Lock()
			s.say("Received: \""+req.Text+"\"", from, layer)
			s.mu.Unlock()
		}()
	case "listen":
		c := make(chan link.AppMessage, 16)
		s.mu.Lock()
		recent := append([]link.AppMessage(nil), s.msgs...)
		s.subs[c] = true
		s.mu.Unlock()
		defer func() { s.mu.Lock(); delete(s.subs, c); s.mu.Unlock() }()
		for _, m := range recent {
			data(m)
		}
		for {
			select {
			case m := <-c:
				if data(m) != nil {
					return nil
				}
			case <-ctx.Done():
				return nil
			}
		}
	case "logs":
		c := make(chan string, 64)
		s.mu.Lock()
		history := append([]string(nil), s.logs...)
		s.logSubs[c] = true
		s.mu.Unlock()
		defer func() { s.mu.Lock(); delete(s.logSubs, c); s.mu.Unlock() }()
		for _, l := range history {
			fn(webui.Event{Line: l})
		}
		for {
			select {
			case l := <-c:
				if fn(webui.Event{Line: l}) != nil {
					return nil
				}
			case <-ctx.Done():
				return nil
			}
		}
	case "radios":
		data([]string{"/dev/serial/by-id/usb-Meshtastic_radio-1-if00", "/dev/serial/by-id/usb-Meshtastic_radio-2-if00"})
	case "radio-info", "radio-scrub":
		if active {
			return end(errors.New("the service holds the radio: stop it first"))
		}
		if req.Op == "radio-scrub" {
			lines("radio !a3f09c12: random key written to flash", "radio rebooting, nothing of a QKD key is left")
			break
		}
		data(agentproto.RadioInfo{Node: "!a3f09c12", Firmware: "2.7.15", Hardware: "WIO_TRACKER_L1", Region: "EU_868", Preset: "LONG_FAST",
			PrimaryName: "qkd", Channel: 0, Storage: "ram", Bluetooth: "off", RebootCount: 3})
	default:
		return end(fmt.Errorf("unknown request %q", req.Op))
	}
	return end(nil)
}
