package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"meshtastic_qkd/kms/internal/config"
)

// cmdSetup does everything a Pi needs: service user, directories, both binaries, config, certificates, the box's keys port, its firewall
// and the service. Run again, it keeps the config and changes only what the flags given say; the previous one is kept as config.json.bak
func cmdSetup(args []string) {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	role := fs.String("role", "", "master (this Pi's box serves enc_keys, drives rotation), slave, or bench (one box, two radios on this Pi)")
	kmsURL := fs.String("kms", "", "the box on its keys port: ETSI 014 base URL, e.g. https://192.168.10.1/api/v1/keys, or its SKIP address")
	protocol := fs.String("protocol", "etsi014", "how the box delivers keys: etsi014 or skip")
	local := fs.String("local-sae", "", "this Pi's SAE ID on its box")
	remote := fs.String("remote-sae", "", "the other Pi's SAE ID")
	certFiles := fs.String("certs", "", "comma-separated: client certificate, its key and the CA (PEM), or one .p12/.pfx bundle from the box")
	passFile := fs.String("p12-pass-file", "", "file holding the bundle password; without it you are asked")
	trust := fs.Bool("trust-kms", false, "fetch the box's server certificate now and trust it after showing its fingerprint (box must be reachable)")
	keysport := fs.String("keysport", "", "interface cabled to the box's keys port, e.g. eth0; enables the firewall on it")
	ip := fs.String("ip", "", "static address on the keys port, e.g. 192.168.10.20/24 (default: DHCP)")
	firewall := fs.Bool("firewall", true, "with -keysport: the keys port talks to the box and nothing else")
	interval := fs.Duration("interval", 2*time.Minute, "how often a fresh key goes into the radio")
	maxAge := fs.String("max-key-age", "", "park the radio on a random key after this long without a rotation; empty: 3 x interval, 0: never")
	channel := fs.Int("channel", 0, "radio channel slot carrying the QKD key (0 = primary)")
	control := fs.Int("control-channel", 1, "radio channel slot the two Pis coordinate on")
	device := fs.String("device", "auto", "radio serial device, auto finds the one attached")
	device2 := fs.String("device2", "", "bench only: the second radio's serial device (qkdradio list)")
	hops := fs.Int("hop-limit", 0, "0 when the two radios hear each other directly, 1 to 3 only with relays between the buildings")
	requirePQ := fs.Bool("require-pq", false, "refuse a TLS session with the box that lacks the post-quantum key exchange")
	appLayer := fs.Bool("app-layer", true, "a second QKD key per rotation for qkdkms send / listen")
	peer := fs.String("peer", "", "only if the two Pis' networks route to each other: other Pi as host:"+config.DefaultPort)
	secret := fs.String("pairing-secret", "", "optional hex, same on both Pis, makes the control channel confidential; \"new\" makes one")
	secretFile := fs.String("pairing-secret-file", "", "read the pairing secret from this file instead, it stays out of the process list")
	noStart := fs.Bool("no-start", false, "install but do not start the service")
	root := fs.String("root", "/", "install under this directory instead of / (dry runs, tests)")
	fs.Parse(args)

	real := *root == "/"
	if real && !isRoot() {
		die("setup installs a system service: run it with sudo")
	}
	at := func(p string) string { return filepath.Join(*root, p) }
	cfgPath := at("/etc/qkdkms/config.json")
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })

	// start from the config already there, so settings no flag names survive a re-run
	c := config.Default(*role)
	if old, _ := config.Load(cfgPath); old != nil {
		c = old
		fmt.Printf("keeping %s, changing only the flags given\n", cfgPath)
	}
	if given["role"] {
		c.Role = *role
	}
	if given["kms"] && *kmsURL != c.KMS.URL {
		c.KMS.URL, c.KMS.ServerName, c.KMS.VerifyHostname = *kmsURL, "", nil // a new box: trust-kms decides the name check again
	}
	if given["protocol"] {
		c.KMS.Protocol = ""
		if *protocol != "etsi014" {
			c.KMS.Protocol = *protocol
		}
	}
	if given["local-sae"] {
		c.KMS.LocalSAE = *local
	}
	if given["remote-sae"] {
		c.KMS.RemoteSAE = *remote
	}
	if given["require-pq"] {
		c.KMS.RequirePQ = *requirePQ
	}
	if given["interval"] {
		c.Interval.Duration = *interval
	}
	if given["max-key-age"] {
		c.MaxKeyAge = nil
		if *maxAge != "" {
			d, err := time.ParseDuration(*maxAge)
			if err != nil {
				die("-max-key-age: %v", err)
			}
			c.MaxKeyAge = &config.Duration{Duration: d}
		}
	}
	if given["device"] {
		c.Radio.Device = *device
	}
	if given["device2"] {
		c.Radio.Device2 = *device2
	}
	if given["channel"] {
		c.Radio.Channel = *channel
	}
	if given["control-channel"] {
		c.Radio.ControlChannel = *control
	}
	if given["hop-limit"] {
		c.Radio.HopLimit = *hops
	}
	if given["app-layer"] {
		c.AppLayer = appLayer
	}
	if given["peer"] {
		c.Peer, c.Listen = *peer, ""
		if *peer != "" {
			c.Listen = ":" + config.DefaultPort
		}
	}
	if given["pairing-secret-file"] {
		b, err := os.ReadFile(*secretFile)
		if err != nil {
			die("-pairing-secret-file: %v", err)
		}
		*secret, given["pairing-secret"] = strings.TrimSpace(string(b)), true
	}
	if given["pairing-secret"] {
		if *secret == "new" {
			*secret = randomHex(32)
			fmt.Printf("pairing secret, give the other Pi the same: -pairing-secret %s\n", *secret)
		}
		c.PairingSecret = *secret
	}
	if err := c.Validate(); err != nil {
		fs.Usage()
		die("%v", err)
	}

	c.CertsDir = at("/etc/qkdkms/certs")
	step := func(f string, a ...any) { fmt.Printf(f+"\n", a...) }
	fmt.Printf("qkdkms setup, %s, %s\n", c.Role, version())

	// service user: no login, no home, in dialout for the radio's serial port
	uid, gid := 0, 0
	if real {
		if _, err := user.Lookup("qkdkms"); err != nil {
			run("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", "--groups", "dialout", "qkdkms")
			step("service user qkdkms created (no login, member of dialout)")
		}
		g, err := user.LookupGroup("qkdkms")
		if err != nil {
			die("group qkdkms: %v", err)
		}
		gid, _ = strconv.Atoi(g.Gid)
		u, _ := user.Lookup("qkdkms")
		uid, _ = strconv.Atoi(u.Uid)
	}

	// directories: config and certificates readable by the service, writable by root only; state private to the service
	mkdir(at("/etc/qkdkms"), 0o750, 0, gid, real)
	mkdir(c.CertsDir, 0o750, 0, gid, real)
	mkdir(at("/var/lib/qkdkms"), 0o700, uid, gid, real)
	mkdir(at("/usr/local/bin"), 0o755, 0, 0, real)
	step("directories /etc/qkdkms (root:qkdkms 750), /var/lib/qkdkms (qkdkms 700)")

	// both binaries
	if err := installBinaries(at("/usr/local/bin")); err != nil {
		die("%v", err)
	}
	step("binaries in /usr/local/bin: qkdkms, qkdradio")

	// config, old one kept
	if _, err := os.Stat(cfgPath); err == nil {
		os.Rename(cfgPath, cfgPath+".bak")
	}
	c.CertsDir = "/etc/qkdkms/certs"
	if err := writeOwned(cfgPath, c.Marshal(), 0o640, 0, gid, real); err != nil {
		die("%v", err)
	}
	c.CertsDir = at("/etc/qkdkms/certs")
	step("config %s", cfgPath)

	// certificates
	o := owner()
	if *certFiles != "" {
		fmt.Println("certificates:")
		if err := importCerts(c, strings.Split(*certFiles, ","), *passFile, o); err != nil {
			die("%v", err)
		}
	}
	if *trust {
		if err := trustKMS(c, cfgPath, false, "", o); err != nil {
			die("%v", err)
		}
	}
	certsOK := checkClientCert(c) == nil
	if !certsOK {
		step("certificates still missing: %v", checkClientCert(c))
	}

	// keys port: static address, and a firewall so the port can reach the box and nothing else can reach the Pi through it
	box := boxAddr(c.KMS.URL)
	if *keysport != "" && real {
		if *ip != "" {
			keysportAddress(*keysport, *ip)
			step("keys port %s: %s, no default route through it", *keysport, *ip)
		}
		if *firewall {
			if err := installFirewall(*keysport, box, c.Peer); err != nil {
				step("firewall NOT installed: %v", err)
			} else {
				step("firewall on %s: only %s:%s, nothing inbound", *keysport, box.ip, box.port)
			}
		}
	}

	// serial drivers at every boot: the sandbox resolves ttyACM and ttyUSB when the service starts, a driver loaded later stays refused
	if err := serialDrivers(at("/etc/modules-load.d/qkdkms.conf"), real); err != nil {
		step("serial drivers NOT set to load at boot: %v", err)
	} else {
		step("serial drivers cdc_acm, usbserial load at boot: a radio plugged in later is still allowed")
	}

	// service
	unitPath := at("/etc/systemd/system/qkdkms.service")
	if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil {
		die("%v", err)
	}
	if err := os.WriteFile(unitPath, []byte(unit(c, box, *firewall && *keysport != "")), 0o644); err != nil {
		die("%v", err)
	}
	step("service %s (sandboxed: no capabilities, read-only system, network limited to the box)", unitPath)
	if real {
		run("systemctl", "daemon-reload")
		run("systemctl", "enable", "qkdkms")
		if certsOK && !*noStart {
			run("systemctl", "restart", "qkdkms")
			step("service started")
		}
	}

	fmt.Println("done")
	if !certsOK {
		fmt.Println("trust the box's CA, once the Pi is on its keys port, if the bundle had none: sudo qkdkms certs trust-kms")
		fmt.Println("start: sudo systemctl start qkdkms")
	}
	fmt.Println("check everything: sudo qkdkms check")
	fmt.Println("what it is doing: sudo qkdkms status")
	fmt.Println("log: journalctl -u qkdkms -f")
}

type hostPort struct {
	ip, port string
	literal  bool // kms.url names the box by address, not by a name that needs DNS at run time
}

// boxAddr resolves the box's address once; the firewall and the service's IP allow-list need a literal address
func boxAddr(raw string) hostPort {
	u, err := url.Parse(raw)
	if err != nil {
		return hostPort{}
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	host := u.Hostname()
	if net.ParseIP(host) != nil {
		return hostPort{ip: host, port: port, literal: true}
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return hostPort{port: port}
	}
	return hostPort{ip: ips[0].String(), port: port}
}

// unit is the systemd service, sandboxed as far as a process that opens a USB serial port and one TLS connection can be
func unit(c *config.Config, box hostPort, firewalled bool) string {
	ipRules := ""
	if box.literal { // with a host name the service needs DNS, which an allow-list of the box alone would block
		allow := []string{"localhost", box.ip}
		if c.Peer != "" {
			if h, _, err := net.SplitHostPort(c.Peer); err == nil && net.ParseIP(h) != nil {
				allow = append(allow, h)
			} else {
				allow = nil // peer given by name: cannot pin the allow-list
			}
		}
		if allow != nil {
			ipRules = "IPAddressDeny=any\nIPAddressAllow=" + strings.Join(allow, " ") + "\n"
		}
	}
	after := "network-online.target time-sync.target"
	if firewalled {
		after += " qkdkms-firewall.service"
	}
	return fmt.Sprintf(`# written by qkdkms setup
[Unit]
Description=qkdkms %s: fresh QKD keys from the QKD box into the LoRa radio
Wants=network-online.target
After=%s

[Service]
Type=simple
User=qkdkms
Group=qkdkms
SupplementaryGroups=dialout
ExecStart=/usr/local/bin/qkdkms run -config /etc/qkdkms/config.json
Restart=always
RestartSec=5
TimeoutStopSec=40
StateDirectory=qkdkms
StateDirectoryMode=0700
RuntimeDirectory=qkdkms
RuntimeDirectoryMode=0750
UMask=0077

# keys never reach swap or a core file
LimitMEMLOCK=infinity
LimitCORE=0

# no privileges, nothing to escalate to
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictRealtime=yes
RestrictNamespaces=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

# read-only view of the system, no home directories, private /tmp, no shared IPC, only its own processes in /proc
ProtectSystem=strict
PrivateIPC=yes
RemoveIPC=yes
ProcSubset=pid
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible

# devices: the radio's USB serial port only
DevicePolicy=closed
DeviceAllow=char-ttyACM rw
DeviceAllow=char-ttyUSB rw

# network: IPv4/IPv6 to the box only
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
%s
[Install]
WantedBy=multi-user.target
`, c.Role, after, ipRules)
}

// installFirewall: the keys port reaches the box's HTTPS port (and DHCP), answers nothing, forwards nothing; other interfaces are untouched
func installFirewall(iface string, box hostPort, peer string) error {
	nft, err := exec.LookPath("nft")
	if err != nil {
		return errors.New("nft not found: sudo apt install nftables, then run setup again")
	}
	if box.ip == "" {
		return errors.New("the box's address in kms.url does not resolve")
	}
	fam := "ip"
	if strings.Contains(box.ip, ":") {
		fam = "ip6"
	}
	peerRules := ""
	if peer != "" {
		if h, p, err := net.SplitHostPort(peer); err == nil && net.ParseIP(h) != nil {
			pf := "ip"
			if strings.Contains(h, ":") {
				pf = "ip6"
			}
			peerRules = fmt.Sprintf("\t\toifname %q %s daddr %s udp dport %s accept\n", iface, pf, h, p)
			peerRules += fmt.Sprintf("\t\tiifname %q %s saddr %s udp dport %s accept\n", iface, pf, h, config.DefaultPort)
		}
	}
	rules := fmt.Sprintf(`# written by qkdkms setup: %[1]s is cabled to the QKD box's keys port, it talks to the box and to nothing else
table inet qkdkms {}
delete table inet qkdkms
table inet qkdkms {
	chain input {
		type filter hook input priority filter; policy accept;
		iifname %[1]q ct state established,related accept
		iifname %[1]q udp sport 67 udp dport 68 accept
%[5]s		iifname %[1]q counter drop
	}
	chain forward {
		type filter hook forward priority filter; policy accept;
		iifname %[1]q counter drop
		oifname %[1]q counter drop
	}
	chain output {
		type filter hook output priority filter; policy accept;
		oifname %[1]q ct state established,related accept
		oifname %[1]q %[2]s daddr %[3]s tcp dport %[4]s accept
		oifname %[1]q %[2]s daddr %[3]s icmp type echo-request accept
		oifname %[1]q udp sport 68 udp dport 67 accept
		oifname %[1]q counter drop
	}
}
`, iface, fam, box.ip, box.port, peerRules)
	if err := os.WriteFile("/etc/qkdkms/keysport.nft", []byte(rules), 0o640); err != nil {
		return err
	}
	svc := fmt.Sprintf(`# written by qkdkms setup
[Unit]
Description=qkdkms: the QKD box keys port talks to the box only
Wants=network-pre.target
Before=network-pre.target qkdkms.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=%[1]s -f /etc/qkdkms/keysport.nft
ExecStop=%[1]s delete table inet qkdkms

[Install]
WantedBy=multi-user.target
`, nft)
	if err := os.WriteFile("/etc/systemd/system/qkdkms-firewall.service", []byte(svc), 0o644); err != nil {
		return err
	}
	run("systemctl", "daemon-reload")
	if out, err := exec.Command("systemctl", "enable", "--now", "qkdkms-firewall").CombinedOutput(); err != nil {
		return fmt.Errorf("%v: %s", err, out)
	}
	return nil
}

// keysportAddress gives the keys port a fixed address through NetworkManager, never a default route
func keysportAddress(iface, cidr string) {
	if _, err := exec.LookPath("nmcli"); err != nil {
		fmt.Printf("nmcli not found, set %s to %s yourself\n", iface, cidr)
		return
	}
	exec.Command("nmcli", "connection", "delete", "qkdkms-keysport").Run()
	run("nmcli", "connection", "add", "type", "ethernet", "ifname", iface, "con-name", "qkdkms-keysport",
		"ipv4.method", "manual", "ipv4.addresses", cidr, "ipv4.never-default", "yes", "ipv6.method", "disabled", "connection.autoconnect", "yes")
	exec.Command("nmcli", "connection", "up", "qkdkms-keysport").Run() // fails harmlessly while the cable is not in
}

func run(name string, args ...string) {
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		die("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
}

func mkdir(p string, mode os.FileMode, uid, gid int, chown bool) {
	if err := os.MkdirAll(p, mode); err != nil {
		die("%v", err)
	}
	os.Chmod(p, mode)
	if chown {
		os.Chown(p, uid, gid)
	}
}

func writeOwned(p string, b []byte, mode os.FileMode, uid, gid int, chown bool) error {
	if err := os.WriteFile(p, b, mode); err != nil {
		return err
	}
	os.Chmod(p, mode)
	if chown {
		return os.Chown(p, uid, gid)
	}
	return nil
}

// serialDrivers lists the radio's USB serial drivers for systemd-modules-load and, on a real install, loads them now
func serialDrivers(path string, load bool) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	conf := "# written by qkdkms setup: the service's device allow-list needs these loaded before it starts\ncdc_acm\nusbserial\n"
	if err := os.WriteFile(path, []byte(conf), 0o644); err != nil {
		return err
	}
	if load {
		for _, m := range []string{"cdc_acm", "usbserial"} {
			exec.Command("modprobe", "-q", m).Run() // built into the kernel or absent: nothing to load
		}
	}
	return nil
}

// installBinaries copies qkdkms and qkdradio from the folder this binary runs from, unless they already run from there
func installBinaries(dir string) error {
	self, _ := os.Executable()
	for _, name := range []string{"qkdkms", "qkdradio"} {
		src := filepath.Join(filepath.Dir(self), name)
		dst := filepath.Join(dir, name)
		if same(src, dst) {
			continue
		}
		if err := copyFile(src, dst, 0o755); err != nil {
			return fmt.Errorf("installing %s: %v (keep qkdkms and qkdradio in the same folder)", name, err)
		}
	}
	return nil
}

func same(a, b string) bool {
	sa, err1 := os.Stat(a)
	sb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(sa, sb)
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}
