package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"meshtastic_qkd/internal/harden"
	"meshtastic_qkd/kms/internal/webui"
)

const (
	uiState   = "/var/lib/qkdkms-ui"
	adminSock = "/run/qkdkms-admin.sock"
)

// cmdUI installs the web interface with one command; its service runs qkdkms ui serve, as its own unprivileged user
func cmdUI(args []string) {
	if len(args) > 0 && args[0] == "serve" {
		uiServe(args[1:])
		return
	}
	fs := flag.NewFlagSet("ui", flag.ExitOnError)
	port := fs.Int("port", 443, "HTTPS port of web interface")
	newCode := fs.Bool("code", false, "only print a new one-time code: one sign-in within 15 minutes")
	remove := fs.Bool("remove", false, "uninstall web interface and Pi's own Wi-Fi; QKD service stays")
	noHotspot := fs.Bool("no-hotspot", false, "leave Pi's Wi-Fi as it is: page is then reached over building network")
	newWifi := fs.Bool("new-wifi-password", false, "a new password for Pi's own Wi-Fi")
	fs.Parse(args)
	if !isRoot() {
		die("web interface installs a system service: run it with sudo")
	}
	if *remove {
		uiRemove()
		return
	}
	if *newCode {
		uid, gid, err := uiIDs()
		if err != nil {
			die("web interface not installed: sudo qkdkms ui")
		}
		code, err := webui.NewCode(uiState, uid, gid)
		if err != nil {
			die("%v", err)
		}
		fmt.Printf("one-time code, one sign-in within 15 minutes: %s\n", code)
		return
	}
	if *port < 1 || *port > 65535 {
		die("-port must be 1 to 65535")
	}

	if _, err := user.Lookup(uiUser); err != nil {
		run("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", uiUser)
	}
	uid, gid, err := uiIDs()
	if err != nil {
		die("user %s: %v", uiUser, err)
	}

	mkdir("/usr/local/bin", 0o755, 0, 0, true)
	if err := installBinaries("/usr/local/bin"); err != nil {
		die("%v", err)
	}
	mkdir(uiState, 0o700, uid, gid, true)
	var extra []net.IP
	if !*noHotspot {
		extra = append(extra, net.ParseIP(hotspotIP))
	}
	fp, err := webui.EnsureCert(uiState, uid, gid, extra...)
	if err != nil {
		die("certificate for web interface: %v", err)
	}
	for _, old := range []string{"password", "setup-code"} {
		os.Remove(filepath.Join(uiState, old)) // left by versions that signed in with a password
	}
	code, err := webui.NewCode(uiState, uid, gid)
	if err != nil {
		die("%v", err)
	}

	units := map[string]string{
		"qkdkms-ui.service":     uiUnit(*port),
		"qkdkms-admin.socket":   adminSocketUnit,
		"qkdkms-admin@.service": adminServiceUnit,
	}
	for name, body := range units {
		if err := os.WriteFile(filepath.Join("/etc/systemd/system", name), []byte(body), 0o644); err != nil {
			die("%v", err)
		}
	}
	run("systemctl", "daemon-reload")
	run("systemctl", "enable", "--now", "qkdkms-admin.socket")
	run("systemctl", "enable", "qkdkms-ui")
	run("systemctl", "restart", "qkdkms-ui")

	suffix := ""
	if *port != 443 {
		suffix = ":" + strconv.Itoa(*port)
	}
	var h hotspot
	if !*noHotspot {
		if h, err = setupHotspot(*newWifi); err != nil {
			fmt.Printf("own Wi-Fi not set up: %v\n\n", err)
		}
	}
	fmt.Println("Meshtastic QKD web interface is running.")
	if h.ssid != "" {
		fmt.Printf("Pi's own Wi-Fi, no internet needed: %s\nWi-Fi password: %s\npage: https://%s%s\n", h.ssid, h.pass, hotspotIP, suffix)
	} else {
		for _, a := range uiAddresses() {
			fmt.Printf("page: https://%s%s\n", a, suffix)
		}
	}
	fmt.Printf("certificate SHA-256, compare it with browser's warning: %s\n", fp)
	fmt.Printf("one-time code, one sign-in within 15 minutes: %s\nanother one: sudo qkdkms ui -code\n", code)
	if h.ssid != "" {
		fmt.Println("in 10 seconds this Pi's Wi-Fi becomes its own network: an SSH session over building Wi-Fi ends there")
		hotspotUpLater()
	}
}

// uiIDs are the web interface user's uid and gid
func uiIDs() (int, int, error) {
	u, err := user.Lookup(uiUser)
	if err != nil {
		return 0, 0, err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	return uid, gid, nil
}

// uiAddresses are the ways a laptop can reach the interface: the Pi's addresses, never the keys port's, then its .local name
func uiAddresses() []string {
	var out []string
	skip := ""
	if b, err := os.ReadFile("/etc/qkdkms/keysport.nft"); err == nil {
		if m := regexp.MustCompile(`iifname "([^"]+)"`).FindSubmatch(b); m != nil {
			skip = string(m[1])
		}
	}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 || i.Flags&net.FlagUp == 0 || i.Name == skip {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
				out = append(out, n.IP.String())
			}
		}
	}
	if h, err := os.Hostname(); err == nil && h != "" && !strings.Contains(h, ".") {
		out = append(out, h+".local")
	}
	return out
}

func uiRemove() {
	hotspotRemove()
	exec.Command("systemctl", "disable", "--now", "qkdkms-ui", "qkdkms-admin.socket").Run()
	for _, n := range []string{"qkdkms-ui.service", "qkdkms-admin.socket", "qkdkms-admin@.service"} {
		os.Remove(filepath.Join("/etc/systemd/system", n))
	}
	exec.Command("systemctl", "daemon-reload").Run()
	os.RemoveAll(uiState)
	exec.Command("userdel", uiUser).Run()
	fmt.Println("web interface and Pi's own Wi-Fi removed, building Wi-Fi back on autoconnect; QKD service is untouched")
}

func uiServe(args []string) {
	fs := flag.NewFlagSet("ui serve", flag.ExitOnError)
	listen := fs.String("listen", ":443", "HTTPS address")
	redirect := fs.String("redirect", ":80", "plain HTTP address that only redirects to HTTPS; empty for none")
	state := fs.String("state", uiState, "one-time code and interface's certificate")
	sock := fs.String("admin", adminSock, "root helper's socket")
	fs.Parse(args)
	harden.Process()

	if _, err := webui.EnsureCert(*state, -1, -1); err != nil {
		die("%v", err)
	}
	tc, err := webui.TLSConfig(*state)
	if err != nil {
		die("%v", err)
	}
	ui := webui.New(webui.SocketAdmin(*sock), *state, nil)
	quiet := log.New(io.Discard, "", 0) // every browser that has not accepted the certificate yet logs a handshake error
	if *redirect != "" {
		_, port, _ := net.SplitHostPort(*listen)
		go (&http.Server{Addr: *redirect, ReadHeaderTimeout: 5 * time.Second, ErrorLog: quiet,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				host := r.Host
				if h, _, err := net.SplitHostPort(r.Host); err == nil {
					host = h
				}
				if !ui.HostOK(host) {
					http.Error(w, "unknown host name", http.StatusMisdirectedRequest)
					return
				}
				if port != "" && port != "443" {
					host = net.JoinHostPort(host, port)
				}
				http.Redirect(w, r, "https://"+host+"/", http.StatusMovedPermanently)
			})}).ListenAndServe()
	}
	srv := &http.Server{Addr: *listen, Handler: ui, TLSConfig: tc, ErrorLog: quiet,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10}
	fmt.Printf("web interface on %s, TLS 1.3 only\n", *listen)
	die("%v", srv.ListenAndServeTLS("", ""))
}

// uiUnit: the web side runs as its own user with no way into the QKD config, certificates or keys, reachable from private networks only
func uiUnit(port int) string {
	return fmt.Sprintf(`# written by qkdkms ui
[Unit]
Description=Meshtastic QKD web interface
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=%[1]s
Group=%[1]s
ExecStart=/usr/local/bin/qkdkms ui serve -listen :%[2]d -redirect :80
Restart=always
RestartSec=3
StateDirectory=qkdkms-ui
StateDirectoryMode=0700
UMask=0077
LimitCORE=0

AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictRealtime=yes
RestrictNamespaces=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateIPC=yes
RemoveIPC=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
InaccessiblePaths=-/etc/qkdkms -/var/lib/qkdkms -/run/qkdkms

RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
IPAddressDeny=any
IPAddressAllow=localhost link-local 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 fc00::/7

[Install]
WantedBy=multi-user.target
`, uiUser, port)
}

const adminSocketUnit = `# written by qkdkms ui
[Unit]
Description=Meshtastic QKD web interface: socket of root helper, open to web interface only

[Socket]
ListenStream=/run/qkdkms-admin.sock
SocketUser=root
SocketGroup=qkdkms-ui
SocketMode=0660
Accept=yes
MaxConnections=16

[Install]
WantedBy=sockets.target
`

const adminServiceUnit = `# written by qkdkms ui
[Unit]
Description=Meshtastic QKD web interface: root helper, one request

[Service]
ExecStart=/usr/local/bin/qkdkms admin
StandardInput=socket
StandardOutput=journal
StandardError=journal
NoNewPrivileges=yes
PrivateTmp=yes
LimitCORE=0
`
