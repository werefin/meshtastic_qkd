package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"meshtastic_qkd/internal/agentproto"
	"meshtastic_qkd/kms/internal/certs"
	"meshtastic_qkd/kms/internal/config"
	"meshtastic_qkd/kms/internal/link"
	"meshtastic_qkd/kms/internal/webui"
)

const uiUser = "qkdkms-ui"

// cmdAdmin is the root half of the web interface: systemd starts it per connection on the admin socket, which only the web
// interface's group can open, and it runs one request from a fixed list, checking every value again
func cmdAdmin() {
	f := os.NewFile(0, "admin socket")
	nc, err := net.FileConn(f)
	f.Close()
	if err != nil {
		die("admin: started by systemd on the admin socket only")
	}
	uc, ok := nc.(*net.UnixConn)
	if !ok || !adminPeer(uc) {
		nc.Close()
		os.Exit(1)
	}
	serveAdmin(uc)
}

// adminPeer: root, or the web interface's own user
func adminPeer(c *net.UnixConn) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	var cred *syscall.Ucred
	raw.Control(func(fd uintptr) { cred, _ = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED) })
	if cred == nil {
		return false
	}
	if cred.Uid == 0 {
		return true
	}
	u, err := user.Lookup(uiUser)
	return err == nil && u.Uid == strconv.Itoa(int(cred.Uid))
}

type adminOut struct {
	mu     sync.Mutex
	enc    *json.Encoder
	redact bool
}

func (o *adminOut) send(ev webui.Event) {
	o.mu.Lock()
	o.enc.Encode(ev) // the browser may be gone; the work still finishes
	o.mu.Unlock()
}

func (o *adminOut) line(s string) {
	if o.redact {
		s = redactKeys(s)
	}
	o.send(webui.Event{Line: s})
}

func (o *adminOut) data(v any) {
	b, err := json.Marshal(v)
	if err == nil {
		o.send(webui.Event{Data: b})
	}
}

func serveAdmin(conn net.Conn) {
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	var req webui.Request
	if err := json.NewDecoder(io.LimitReader(conn, 16<<20)).Decode(&req); err != nil {
		return
	}
	defer req.Wipe()
	conn.SetReadDeadline(time.Time{})
	// streams stop when the web side hangs up; one-off jobs such as setup always run to the end
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { io.Copy(io.Discard, conn); cancel() }()
	// certificate output keeps its SHA-256 fingerprints, the operator compares them; everything else loses key_IDs
	out := &adminOut{enc: json.NewEncoder(conn), redact: !strings.HasPrefix(req.Op, "certs-")}
	if err := runAdmin(ctx, &req, out); err != nil {
		out.send(webui.Event{Done: true, Err: err.Error()})
		return
	}
	out.send(webui.Event{Done: true, OK: true})
}

func runAdmin(ctx context.Context, req *webui.Request, out *adminOut) error {
	switch req.Op {
	case "status":
		out.data(adminStatus())
		return nil
	case "watch":
		return adminWatch(ctx, out)
	case "setup-info":
		out.data(setupInfo())
		return nil
	case "setup":
		return adminSetup(req, out)
	case "check":
		if err := runSelf(out, nil, "check"); err != nil {
			return errors.New("check found problems")
		}
		return nil
	case "certs-show":
		out.data(certsShow())
		return nil
	case "certs-request":
		if err := runSelf(out, nil, "certs", "request", "-force="+strconv.FormatBool(req.Flag)); err != nil {
			return err
		}
		c, err := config.Load(defaultConfig)
		if err != nil {
			return err
		}
		csr, err := os.ReadFile(filepath.Join(c.CertsDir, certs.ClientCSR))
		if err != nil {
			return err
		}
		out.data(map[string]string{"csr": string(csr), "sae": c.KMS.LocalSAE})
		return nil
	case "certs-import":
		return adminImport(req, out)
	case "certs-fetch":
		return adminFetch(out)
	case "certs-trust":
		if !regexp.MustCompile(`^[0-9A-Fa-f: ]{64,100}$`).MatchString(req.Value) || len(normFP(req.Value)) != 64 {
			return errors.New("not a SHA-256 fingerprint")
		}
		return runSelf(out, nil, "certs", "trust-kms", "-expect="+normFP(req.Value))
	case "interval":
		if _, err := time.ParseDuration(req.Value); err != nil {
			return fmt.Errorf("%q is not a duration: write it like 2m, 5m or 1h", req.Value)
		}
		return runSelf(out, nil, "interval", "--", req.Value)
	case "service":
		if req.Value != "start" && req.Value != "stop" && req.Value != "restart" {
			return errors.New("service action must be start, stop or restart")
		}
		return runCmd(context.Background(), out, nil, "systemctl", req.Value, "qkdkms")
	case "send":
		return adminSend(req.Text, req.Flag, out)
	case "listen":
		return adminListen(ctx, out)
	case "logs":
		args := []string{"-u", "qkdkms", "-u", "qkdkms-firewall", "-n", "300", "--no-pager", "-o", "short-iso"}
		if req.Flag {
			args = append(args, "-f")
		}
		runCmd(ctx, out, nil, "journalctl", args...)
		return nil
	case "radios":
		cmd := exec.Command(radioPath(), "list")
		b, _ := cmd.Output()
		out.data(strings.Fields(string(b)))
		return nil
	case "radio-info", "radio-scrub":
		return adminRadio(req, out)
	}
	return fmt.Errorf("unknown request %q", req.Op)
}

// runSelf runs this binary's own command line, so the web interface does exactly what the commands do
func runSelf(out *adminOut, secrets [][]byte, args ...string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	return runCmd(ctx, out, secrets, self, args...)
}

// runCmd streams a command's output line by line; each secret reaches it on its own pipe, fd 3 onwards, never argv or environment
func runCmd(ctx context.Context, out *adminOut, secrets [][]byte, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8"}
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	cmd.Stdout, cmd.Stderr = w, w
	var feeds []*os.File
	for _, s := range secrets {
		sr, sw, err := os.Pipe()
		if err != nil {
			return err
		}
		cmd.ExtraFiles = append(cmd.ExtraFiles, sr)
		feeds = append(feeds, sr)
		go func(b []byte) { sw.Write(b); sw.Close() }(s)
	}
	err = cmd.Start()
	w.Close()
	for _, f := range feeds {
		f.Close()
	}
	if err != nil {
		r.Close()
		return err
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for sc.Scan() {
		out.line(printable(sc.Text()))
	}
	if err := sc.Err(); err != nil {
		// a line past 64 KiB: say so and drain the rest, or the command would block on a full pipe
		out.line("output cut: " + err.Error())
		io.Copy(io.Discard, r)
	}
	r.Close()
	return cmd.Wait()
}

// The web interface never shows a key or anything naming one: key_IDs and check values are cut out of every line it gets
var (
	keyWordRE = regexp.MustCompile(`(?i)(key_?IDs?|keyIds?|check value|key_fp)(\s*[:=]?\s*)("[^"]*"|\[[^\]]*\]|\S+)`)
	uuidRE    = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	hexIDRE   = regexp.MustCompile(`\b[0-9a-f]{32}\b`)
	cvRE      = regexp.MustCompile(`\(\s*[0-9a-f]{8}\s*\)`)
)

func redactKeys(s string) string {
	s = keyWordRE.ReplaceAllString(s, "${1}${2}[hidden]")
	s = uuidRE.ReplaceAllString(s, "[hidden]")
	s = hexIDRE.ReplaceAllString(s, "[hidden]")
	return cvRE.ReplaceAllString(s, "([hidden])")
}

func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if (r < 0x20 && r != '\t') || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

func radioPath() string {
	if c, err := config.Load(defaultConfig); err == nil {
		return radioBinary(c)
	}
	self, _ := os.Executable()
	return filepath.Join(filepath.Dir(self), "qkdradio")
}

func serviceState() string {
	b, _ := exec.Command("systemctl", "is-active", "qkdkms").Output()
	if s := strings.TrimSpace(string(b)); s != "" {
		return s
	}
	return "unknown"
}

func adminStatus() webui.StatusView { return statusWith(serviceState()) }

// adminWatch streams the status while a page is open: one helper for the whole visit instead of one per poll, a change shows
// within a second; the service state, which costs a systemctl run, is refreshed every 5 s
func adminWatch(ctx context.Context, out *adminOut) error {
	var last []byte
	var svc string
	var svcAt, sentAt time.Time
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		if time.Since(svcAt) >= 5*time.Second {
			svc, svcAt = serviceState(), time.Now()
		}
		v := statusWith(svc)
		v.Now = time.Time{}
		b, _ := json.Marshal(v)
		if string(b) != string(last) || time.Since(sentAt) >= 5*time.Second {
			v.Now = time.Now()
			out.data(v)
			last, sentAt = b, time.Now()
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

func statusWith(service string) webui.StatusView {
	host, _ := os.Hostname()
	v := webui.StatusView{Version: version(), Host: host, Service: service, Now: time.Now()}
	c, err := config.Load(defaultConfig)
	switch {
	case c == nil && errors.Is(err, os.ErrNotExist):
	case err != nil:
		v.ConfigErr = err.Error()
	default:
		v.Configured = true
	}
	if c == nil {
		return v
	}
	v.Role, v.Protocol, v.Interval = c.Role, protocolName(c), shortDur(c.Interval.Duration)
	v.MaxKeyAge = "never"
	if a := c.KeyMaxAge(); a > 0 {
		v.MaxKeyAge = shortDur(a)
	}
	if b, err := os.ReadFile(c.StatusFile); err == nil {
		v.Status = scrubStatus(b)
	}
	return v
}

// scrubStatus drops every key_ID and check value from the service's status before it leaves for the browser
func scrubStatus(b []byte) json.RawMessage {
	var st link.Status
	if json.Unmarshal(b, &st) != nil {
		return nil
	}
	st.KeyID, st.KeyFP, st.AppKeyID = "", "", ""
	st.LastError, st.KMS.LastError, st.Last = redactKeys(st.LastError), redactKeys(st.KMS.LastError), redactKeys(st.Last)
	if st.Radio != nil {
		st.Radio.KeyFP = ""
		for i := range st.Radio.Problems {
			st.Radio.Problems[i] = redactKeys(st.Radio.Problems[i])
		}
		for i := range st.Radio.Warnings {
			st.Radio.Warnings[i] = redactKeys(st.Radio.Warnings[i])
		}
	}
	out, _ := json.Marshal(st)
	return out
}

// shortDur writes 2m rather than 2m0s
func shortDur(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

func setupInfo() webui.SetupView {
	v := webui.SetupView{Form: webui.SetupForm{Protocol: "etsi014", Interval: "2m", Device: "auto", Control: 1, Firewall: true, AppLayer: true, Pairing: "none"}}
	if c, _ := config.Load(defaultConfig); c != nil {
		f := &v.Form
		v.Configured = true
		f.Role, f.KMS, f.LocalSAE, f.RemoteSAE = c.Role, c.KMS.URL, c.KMS.LocalSAE, c.KMS.RemoteSAE
		if c.UsesSKIP() {
			f.Protocol = "skip"
		}
		f.Interval, f.RequirePQ, f.AppLayer = shortDur(c.Interval.Duration), c.KMS.RequirePQ, c.AppLayerOn()
		if c.MaxKeyAge != nil {
			f.MaxKeyAge = shortDur(c.MaxKeyAge.Duration)
		}
		f.Device, f.Channel, f.Control, f.HopLimit, f.Peer = c.Radio.Device, c.Radio.Channel, c.Radio.ControlChannel, c.Radio.HopLimit, c.Peer
		f.Device2 = c.Radio.Device2
		if c.PairingSecret != "" {
			v.PairingSet, f.Pairing = true, "keep"
		}
	}
	if b, err := os.ReadFile("/etc/qkdkms/keysport.nft"); err == nil {
		if m := regexp.MustCompile(`iifname "([^"]+)"`).FindSubmatch(b); m != nil {
			v.Form.KeysPort = string(m[1])
		}
	}
	if b, err := exec.Command("nmcli", "-g", "ipv4.addresses", "connection", "show", "qkdkms-keysport").Output(); err == nil {
		v.Form.IP = strings.TrimSpace(string(b))
	}
	if ifs, err := net.Interfaces(); err == nil {
		for _, i := range ifs {
			if i.Flags&net.FlagLoopback == 0 {
				v.Interfaces = append(v.Interfaces, i.Name)
			}
		}
	}
	b, _ := exec.Command(radioPath(), "list").Output()
	v.Radios = strings.Fields(string(b))
	return v
}

var ifaceRE = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)

// text refuses control characters and anything longer than max, so no value can smuggle a second line or flag
func text(what, s string, max int) error {
	if len(s) > max {
		return fmt.Errorf("%s is too long", what)
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%s contains a control character", what)
		}
	}
	return nil
}

// setupArgs turns the form into setup's command line, checked again here; secrets go to pipes, never into argv
func setupArgs(f *webui.SetupForm) ([]string, [][]byte, error) {
	if f.Role != config.RoleMaster && f.Role != config.RoleSlave && f.Role != config.RoleBench {
		return nil, nil, errors.New("role must be master, slave or bench")
	}
	if f.Protocol != "etsi014" && f.Protocol != "skip" {
		return nil, nil, errors.New("protocol must be etsi014 or skip")
	}
	if u, err := url.Parse(f.KMS); err != nil || u.Scheme != "https" || u.Host == "" || text("box address", f.KMS, 512) != nil {
		return nil, nil, errors.New("the box address must be an https:// URL")
	}
	for what, v := range map[string]string{"this Pi's ID": f.LocalSAE, "the other Pi's ID": f.RemoteSAE} {
		if strings.TrimSpace(v) == "" {
			return nil, nil, fmt.Errorf("%s is required", what)
		}
		if err := text(what, v, 128); err != nil {
			return nil, nil, err
		}
	}
	if _, err := time.ParseDuration(f.Interval); err != nil {
		return nil, nil, errors.New("interval must be a duration like 2m or 5m")
	}
	if f.MaxKeyAge != "" {
		if _, err := time.ParseDuration(f.MaxKeyAge); err != nil {
			return nil, nil, errors.New("max key age must be empty, 0 or a duration like 10m")
		}
	}
	if !devicePath(f.Device, true) {
		return nil, nil, errors.New("radio device must be auto or a /dev path")
	}
	if f.Role == config.RoleBench && (!devicePath(f.Device2, false) || f.Device == "auto" || f.Device == f.Device2) {
		return nil, nil, errors.New("bench needs two different radios, each picked by its /dev path")
	}
	if f.Channel < 0 || f.Channel > 7 || f.Control < 0 || f.Control > 7 || f.HopLimit < 0 || f.HopLimit > 7 {
		return nil, nil, errors.New("channel slots and hop limit must be 0 to 7")
	}
	args := []string{"setup",
		"-role=" + f.Role, "-kms=" + f.KMS, "-protocol=" + f.Protocol, "-local-sae=" + f.LocalSAE, "-remote-sae=" + f.RemoteSAE,
		"-interval=" + f.Interval, "-max-key-age=" + f.MaxKeyAge, "-require-pq=" + strconv.FormatBool(f.RequirePQ),
		"-app-layer=" + strconv.FormatBool(f.AppLayer), "-device=" + f.Device, "-channel=" + strconv.Itoa(f.Channel),
		"-control-channel=" + strconv.Itoa(f.Control), "-hop-limit=" + strconv.Itoa(f.HopLimit)}
	if f.Role == config.RoleBench {
		args = append(args, "-device2="+f.Device2)
	}
	if f.KeysPort != "" {
		if !ifaceRE.MatchString(f.KeysPort) {
			return nil, nil, errors.New("keys port must be an interface name such as eth0")
		}
		args = append(args, "-keysport="+f.KeysPort, "-firewall="+strconv.FormatBool(f.Firewall))
		if f.IP != "" {
			if _, _, err := net.ParseCIDR(f.IP); err != nil {
				return nil, nil, errors.New("keys port address must look like 192.168.10.20/24")
			}
			args = append(args, "-ip="+f.IP)
		}
	}
	if f.Peer != "" {
		if _, _, err := net.SplitHostPort(f.Peer); err != nil || text("peer", f.Peer, 256) != nil {
			return nil, nil, errors.New("other Pi must be host:port")
		}
	}
	args = append(args, "-peer="+f.Peer)
	var secrets [][]byte
	switch f.Pairing {
	case "keep", "":
	case "none":
		args = append(args, "-pairing-secret=")
	case "new":
		args = append(args, "-pairing-secret=new")
	case "set":
		if b, err := hex.DecodeString(strings.TrimSpace(string(f.PairingSecret))); err != nil || len(b) < 16 {
			return nil, nil, errors.New("pairing secret must be at least 16 bytes in hex")
		}
		secrets = append(secrets, f.PairingSecret)
		args = append(args, "-pairing-secret-file=/dev/fd/3")
	default:
		return nil, nil, errors.New("pairing must be keep, none, new or set")
	}
	return args, secrets, nil
}

// devicePath accepts a /dev path, or auto when allowed, nothing that could climb out of /dev or smuggle a second line
func devicePath(d string, auto bool) bool {
	if auto && d == "auto" {
		return true
	}
	return strings.HasPrefix(d, "/dev/") && !strings.Contains(d, "..") && text("device", d, 256) == nil
}

func adminSetup(req *webui.Request, out *adminOut) error {
	if req.Setup == nil {
		return errors.New("no setup form")
	}
	args, secrets, err := setupArgs(req.Setup)
	if err != nil {
		return err
	}
	if len(req.Files) > 0 {
		dir, paths, p12, err := stageUploads(req.Files)
		if err != nil {
			return err
		}
		defer scrubDir(dir)
		args = append(args, "-certs="+strings.Join(paths, ","))
		if p12 {
			if len(req.Secret) == 0 {
				return errors.New("the .p12 bundle needs its password")
			}
			args = append(args, fmt.Sprintf("-p12-pass-file=/dev/fd/%d", 3+len(secrets)))
			secrets = append(secrets, req.Secret)
		}
	}
	return runSelf(out, secrets, args...)
}

func adminImport(req *webui.Request, out *adminOut) error {
	if len(req.Files) == 0 {
		return errors.New("choose the files to import")
	}
	dir, paths, p12, err := stageUploads(req.Files)
	if err != nil {
		return err
	}
	defer scrubDir(dir)
	args := []string{"certs", "import"}
	var secrets [][]byte
	if p12 {
		if len(req.Secret) == 0 {
			return errors.New("the .p12 bundle needs its password")
		}
		args = append(args, "-p12-pass-file=/dev/fd/3")
		secrets = append(secrets, req.Secret)
	}
	return runSelf(out, secrets, append(append(args, "--"), paths...)...)
}

// stageUploads writes uploaded certificates to a root-only folder in RAM (/run is tmpfs) under fixed names, keeping the extension
func stageUploads(files []webui.File) (dir string, paths []string, p12 bool, err error) {
	if len(files) > 8 {
		return "", nil, false, errors.New("at most 8 files")
	}
	dir, err = os.MkdirTemp("/run", "qkdkms-upload-")
	if err != nil {
		return "", nil, false, err
	}
	for i, f := range files {
		ext := strings.ToLower(filepath.Ext(f.Name))
		switch ext {
		case ".p12", ".pfx":
			p12 = true
		case ".pem", ".crt", ".cer", ".key", ".der":
		default:
			scrubDir(dir)
			return "", nil, false, fmt.Errorf("%s: only .p12, .pfx, .pem, .crt, .cer, .key and .der files", filepath.Base(f.Name))
		}
		p := filepath.Join(dir, fmt.Sprintf("upload%d%s", i, ext))
		if err := os.WriteFile(p, f.Data, 0o600); err != nil {
			scrubDir(dir)
			return "", nil, false, err
		}
		paths = append(paths, p)
	}
	return dir, paths, p12, nil
}

// scrubDir overwrites every uploaded file with zeros before removing the folder
func scrubDir(dir string) {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		if st, err := os.Stat(p); err == nil {
			os.WriteFile(p, make([]byte, st.Size()), 0o600)
		}
	}
	os.RemoveAll(dir)
}

func certsShow() webui.CertView {
	var v webui.CertView
	c, err := config.Load(defaultConfig)
	if c == nil {
		v.ClientEr = "not set up yet: " + err.Error()
		return v
	}
	v.SAE, v.URL = c.KMS.LocalSAE, c.KMS.URL
	if r, err := certs.Inspect(c.CertsDir); err != nil {
		v.ClientEr = err.Error()
	} else {
		v.Client = &webui.CertReport{Subject: r.Subject, Issuer: r.Issuer, NotAfter: r.NotAfter.Format(time.DateOnly), SHA256: r.SHA256, Warnings: r.Warnings}
	}
	if st, err := os.Stat(filepath.Join(c.CertsDir, certs.ClientKey)); err == nil {
		v.KeyMode = fmt.Sprintf("%o", st.Mode().Perm())
	}
	if b, err := os.ReadFile(filepath.Join(c.CertsDir, certs.CACert)); err == nil {
		v.CAs = strings.Count(string(b), "BEGIN CERTIFICATE")
	}
	return v
}

func adminFetch(out *adminOut) error {
	c, err := config.Load(defaultConfig)
	if c == nil {
		return fmt.Errorf("set the Pi up first: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	chain, err := certs.FetchServerChain(ctx, c.KMS.URL, c.CertsDir)
	if err != nil {
		return fmt.Errorf("%v (is the Pi on the box's keys port?)", err)
	}
	var list []webui.CertReport
	for _, x := range chain {
		list = append(list, webui.CertReport{Subject: x.Subject.String(), Issuer: x.Issuer.String(), NotAfter: x.NotAfter.Format(time.DateOnly), SHA256: certs.Fingerprint(x)})
	}
	out.data(map[string]any{"url": c.KMS.URL, "chain": list})
	return nil
}

func appConn() (*net.UnixConn, error) {
	c, err := config.Load(defaultConfig)
	if c == nil {
		return nil, fmt.Errorf("not set up yet: %v", err)
	}
	return dialApp(appSocket(c))
}

// adminSend sends through the service's own socket, so the text never shows in a process list; channel is plain channel text
func adminSend(msg string, channel bool, out *adminOut) error {
	max := link.MaxAppText
	if channel {
		max = link.MaxChannelText
	}
	if msg == "" || len(msg) > max {
		return fmt.Errorf("a message is 1 to %d bytes", max)
	}
	c, err := appConn()
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	json.NewEncoder(c).Encode(appRequest{Op: "send", Text: msg, Channel: channel})
	var r appReply
	if err := json.NewDecoder(c).Decode(&r); err != nil {
		return fmt.Errorf("no answer from the service: %v", err)
	}
	if !r.OK {
		return errors.New(r.Err)
	}
	out.data(map[string]any{"epoch": r.Epoch})
	return nil
}

func adminListen(ctx context.Context, out *adminOut) error {
	c, err := appConn()
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	defer c.Close()
	json.NewEncoder(c).Encode(appRequest{Op: "listen"})
	dec := json.NewDecoder(c)
	for {
		var m link.AppMessage
		if err := dec.Decode(&m); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return errors.New("the service stopped")
		}
		m.KeyID = ""
		out.data(m)
	}
}

func adminRadio(req *webui.Request, out *adminOut) error {
	if serviceState() == "active" {
		return errors.New("the service holds the radio: stop it first")
	}
	dev := req.Value
	if dev == "" {
		dev = "auto"
	}
	if dev != "auto" && (!strings.HasPrefix(dev, "/dev/") || strings.Contains(dev, "..") || text("device", dev, 256) != nil) {
		return errors.New("radio device must be auto or a /dev path")
	}
	ch := "0"
	if c, _ := config.Load(defaultConfig); c != nil {
		ch = strconv.Itoa(c.Radio.Channel)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if req.Op == "radio-scrub" {
		return runCmd(ctx, out, nil, radioPath(), "scrub", "-device="+dev, "-channel="+ch)
	}
	b, err := exec.CommandContext(ctx, radioPath(), "info", "-json", "-device="+dev, "-channel="+ch).Output()
	var ri agentproto.RadioInfo
	if err != nil || json.Unmarshal(b, &ri) != nil {
		return errors.New("the radio did not answer: is it plugged in?")
	}
	ri.KeyFP = ""
	out.data(ri)
	return nil
}
