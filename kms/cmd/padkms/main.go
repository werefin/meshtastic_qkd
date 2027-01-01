// padkms is a one-time pad key source for when no QKD box is at hand: one true random pad, generated once from a Pi's hardware
// noise and carried by USB stick to both Pis, served to qkdkms over ETSI GS QKD 014 on localhost, every key used once then wiped
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"meshtastic_qkd/internal/harden"
	"meshtastic_qkd/internal/logx"
	"meshtastic_qkd/kms/internal/pad"
)

const (
	stateDir   = "/var/lib/padkms"
	certsDir   = "/etc/padkms"
	svcUser    = "padkms"
	unitPath   = "/etc/systemd/system/padkms.service"
	defListen  = "127.0.0.1:8014"
	perRotate  = 2 // radio key and application key
	installDir = "/usr/local/bin"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "gen":
		cmdGen(os.Args[2:])
	case "setup":
		cmdSetup(os.Args[2:])
	case "serve":
		cmdServe(os.Args[2:])
	case "status":
		cmdStatus(os.Args[2:])
	case "version":
		fmt.Println(version())
	default:
		usage()
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage: padkms <command> [flags]

  gen      -master SAE -slave SAE -out FILE [-size 1G]   make a pad from this Pi's hardware noise, once, onto a USB stick
  setup    -pad FILE -sae SAE                           load pad on this Pi, install service, print qkdkms setup line
  status                                                 pad, keys left, years left
  serve    service itself, started by systemd
  version
`)
	os.Exit(2)
}

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "padkms: "+format+"\n", a...)
	os.Exit(1)
}

func version() string {
	v := "padkms"
	if bi, ok := debug.ReadBuildInfo(); ok {
		v += " " + bi.GoVersion
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 12 {
				v += " " + s.Value[:12]
			}
			if s.Key == "vcs.modified" && s.Value == "true" {
				v += "-dirty"
			}
		}
	}
	return v
}

// gen

func cmdGen(args []string) {
	fs := flag.NewFlagSet("gen", flag.ExitOnError)
	master := fs.String("master", "", "SAE ID that draws keys (qkdkms master)")
	slave := fs.String("slave", "", "SAE ID that fetches them (qkdkms slave)")
	size := fs.String("size", "1G", "pad size: 1G lasts about 60 years at one rotation every 2 minutes")
	out := fs.String("out", "", "pad file to write, on a USB stick")
	raw := fs.String("raw", "/dev/hwrng", "hardware noise source")
	fs.Parse(args)
	if *master == "" || *slave == "" || *out == "" {
		die("gen needs -master, -slave and -out")
	}
	bytes, err := parseSize(*size)
	if err != nil {
		die("%v", err)
	}
	src, err := os.Open(*raw)
	if errors.Is(err, os.ErrPermission) {
		die("reading %s needs root: sudo padkms gen ...", *raw)
	} else if err != nil {
		die("no hardware noise source at %s: generate pad on a Raspberry Pi (%v)", *raw, err)
	}
	defer src.Close()
	if *raw != "/dev/hwrng" {
		fmt.Printf("warning: %s is not this Pi's hardware noise source: pad is then only as random as that source, not ITS\n", *raw)
	}

	tmp := *out + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		die("%v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() { <-ctx.Done(); f.Close(); os.Remove(tmp) }()

	keys := bytes / pad.KeyBytes
	fmt.Printf("generating %s pad, %d keys, %s --> %s, from %s: health-tested, SHA3-256 2:1, mixed with kernel generator\n",
		*size, keys, *master, *slave, *raw)
	start, last := time.Now(), time.Now()
	w := bufio.NewWriterSize(f, 1<<20)
	h, err := pad.Generate(w, pad.GenOptions{
		Raw: bufio.NewReaderSize(src, 64<<10), Mix: rand.Reader, Keys: keys, Master: *master, Slave: *slave,
		Progress: func(done, total uint64) {
			if time.Since(last) < 5*time.Second && done < total {
				return
			}
			last = time.Now()
			el := time.Since(start).Seconds()
			rate := float64(done*2*pad.KeyBytes) / el // raw bytes per second
			eta := time.Duration(float64(total-done)*2*pad.KeyBytes/rate) * time.Second
			fmt.Printf("  %5.1f%%  noise %.0f KiB/s  %s left\n", 100*float64(done)/float64(total), rate/1024, eta.Round(time.Minute))
		},
	})
	if err == nil {
		err = w.Flush()
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, *out)
	}
	if err != nil {
		os.Remove(tmp)
		if ctx.Err() != nil {
			die("interrupted, nothing written")
		}
		die("%v", err)
	}
	fmt.Printf("\npad %s written to %s in %s: %d keys, %s --> %s, %s\n", h.IDString(), *out,
		time.Since(start).Round(time.Second), keys, *master, *slave, lifetime(keys))
	fmt.Printf("\nnext, on each Pi with this stick plugged in:\n  %s Pi:  sudo padkms setup -pad %s -sae %s\n  %s Pi:  sudo padkms setup -pad %s -sae %s\n",
		*master, *out, *master, *slave, *out, *slave)
	fmt.Println("then keep stick locked away or destroy it: flash keeps copies even after deleting")
}

func parseSize(s string) (uint64, error) {
	mult := uint64(1)
	switch {
	case strings.HasSuffix(s, "G"):
		mult, s = 1<<30, strings.TrimSuffix(s, "G")
	case strings.HasSuffix(s, "M"):
		mult, s = 1<<20, strings.TrimSuffix(s, "M")
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || n == 0 || n*mult < 1<<20 || n*mult > 64<<30 {
		return 0, errors.New("-size must be between 1M and 64G, e.g. 256M or 1G")
	}
	return n * mult, nil
}

// lifetime is how long keys last at two keys per rotation
func lifetime(keys uint64) string {
	d := func(every time.Duration) string {
		h := float64(keys/perRotate) * every.Hours()
		if h >= 2*365*24 {
			return fmt.Sprintf("about %.0f years", h/(365*24))
		}
		return fmt.Sprintf("about %.0f days", h/24)
	}
	return d(2*time.Minute) + " at one rotation every 2 minutes, " + d(10*time.Minute) + " every 10"
}

// setup

func cmdSetup(args []string) {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	src := fs.String("pad", "", "pad file made by padkms gen, e.g. on a USB stick")
	sae := fs.String("sae", "", "this Pi's SAE ID, as in pad")
	listen := fs.String("listen", defListen, "ETSI 014 address, localhost only")
	fs.Parse(args)
	if *src == "" || *sae == "" {
		die("setup needs -pad and -sae")
	}
	if os.Geteuid() != 0 {
		die("setup installs a system service: run it with sudo")
	}
	if host, _, err := net.SplitHostPort(*listen); err != nil || !net.ParseIP(host).IsLoopback() {
		die("-listen must be a loopback address such as %s: keys never leave this Pi", defListen)
	}

	if _, err := user.Lookup(svcUser); err != nil {
		run("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", svcUser)
	}
	u, err := user.Lookup(svcUser)
	if err != nil {
		die("user %s: %v", svcUser, err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)

	exec.Command("systemctl", "stop", "padkms").Run() // no key leaves while pad is replaced
	must(os.MkdirAll(stateDir, 0o700))
	must(os.Chown(stateDir, uid, gid))
	must(os.Chmod(stateDir, 0o700))
	h, next, err := pad.Import(*src, stateDir, *sae)
	if err != nil {
		die("%v", err)
	}
	for _, n := range []string{"pad", "state"} {
		must(os.Chown(filepath.Join(stateDir, n), uid, gid))
	}
	role := "slave, fetches keys " + h.Master + " names"
	if *sae == h.Master {
		role = "master, draws keys for " + h.Slave
	}
	fmt.Printf("pad %s loaded: %s --> %s, this Pi %s, %d of %d keys left\n", h.IDString(), h.Master, h.Slave, role, h.Keys-min(next, h.Keys), h.Keys)

	must(os.MkdirAll(certsDir, 0o750))
	must(os.Chown(certsDir, 0, gid))
	must(os.Chmod(certsDir, 0o750))
	if clientCN(filepath.Join(certsDir, "client.crt")) != *sae {
		if err := pad.MakePKI(certsDir, *sae); err != nil {
			die("certificates: %v", err)
		}
		fmt.Printf("certificates in %s: local CA, server for 127.0.0.1, client CN=%s, EC P-256, CA key never stored\n", certsDir, *sae)
	} else {
		fmt.Printf("certificates in %s kept: qkdkms keeps trusting them\n", certsDir)
	}
	must(os.Chown(filepath.Join(certsDir, "server.key"), 0, gid))
	must(os.Chmod(filepath.Join(certsDir, "server.key"), 0o640))
	must(os.Chmod(filepath.Join(certsDir, "client.key"), 0o600))
	must(os.WriteFile(filepath.Join(certsDir, "sae"), []byte(*sae+"\n"), 0o644))

	self, _ := os.Executable()
	dst := filepath.Join(installDir, "padkms")
	if !sameFile(self, dst) {
		must(copyFile(self, dst, 0o755))
	}
	must(os.WriteFile(unitPath, []byte(unit(*sae, *listen)), 0o644))
	run("systemctl", "daemon-reload")
	run("systemctl", "enable", "--now", "padkms")
	run("systemctl", "restart", "padkms")
	fmt.Printf("service padkms on https://%s (sandboxed, localhost only, memory locked)\n", *listen)

	r, remote := "master", h.Slave
	if *sae == h.Slave {
		r, remote = "slave", h.Master
	}
	fmt.Printf("\npoint qkdkms at it, same interval on both Pis:\n  sudo ./qkdkms setup -role %s -kms https://%s/api/v1/keys -local-sae %s -remote-sae %s \\\n    -certs %s/client.crt,%s/client.key,%s/ca.crt -require-pq\n",
		r, *listen, *sae, remote, certsDir, certsDir, certsDir)
	fmt.Println("\nonce both Pis have loaded it, keep USB stick locked away or destroy it: flash keeps copies even after deleting")
}

func unit(sae, listen string) string {
	return fmt.Sprintf(`# written by padkms setup
[Unit]
Description=padkms: one-time pad keys over ETSI 014, localhost only
Before=qkdkms.service

[Service]
Type=simple
User=padkms
Group=padkms
ExecStart=%s/padkms serve -sae %s -listen %s
Restart=always
RestartSec=5
StateDirectory=padkms
StateDirectoryMode=0700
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

# read-only system, own state directory only, no devices
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateIPC=yes
RemoveIPC=yes
ProcSubset=pid
ProtectProc=invisible
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes

# network: loopback only
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
IPAddressDeny=any
IPAddressAllow=localhost

[Install]
WantedBy=multi-user.target
`, installDir, sae, listen)
}

func clientCN(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return ""
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil || time.Now().After(c.NotAfter) {
		return ""
	}
	return c.Subject.CommonName
}

// serve

func cmdServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	sae := fs.String("sae", "", "this Pi's SAE ID")
	listen := fs.String("listen", defListen, "ETSI 014 address, localhost only")
	dir := fs.String("dir", stateDir, "pad and state")
	certs := fs.String("certs", certsDir, "server certificate, key and local CA")
	fs.Parse(args)
	lg := logx.New("PAD", "")
	if locked, err := harden.Process(); err != nil {
		lg.Warn(logx.TagCfg, "hardening: %v", err)
	} else if locked {
		lg.Info(logx.TagCfg, "memory locked and not dumpable: keys never reach swap, a core file or another process")
	} else {
		lg.Warn(logx.TagCfg, "memory NOT locked (LimitMEMLOCK=infinity missing?): keys could reach swap")
	}
	if host, _, err := net.SplitHostPort(*listen); err != nil || !net.ParseIP(host).IsLoopback() {
		lg.Error(logx.TagNet, "-listen must be a loopback address: keys never leave this Pi")
		os.Exit(1)
	}
	k, err := pad.OpenKME(*dir, *sae, lg)
	if err != nil {
		lg.Error(logx.TagKey, "%v", err)
		os.Exit(1)
	}
	defer k.Close()
	tc, err := pad.TLSConfig(filepath.Join(*certs, "server.crt"), filepath.Join(*certs, "server.key"), filepath.Join(*certs, "ca.crt"))
	if err != nil {
		lg.Error(logx.TagTLS, "%v", err)
		os.Exit(1)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		lg.Error(logx.TagNet, "%v", err)
		os.Exit(1)
	}
	srv := &http.Server{Handler: k.Handler(), TLSConfig: tc, ReadHeaderTimeout: 10 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() { <-ctx.Done(); srv.Close() }()
	lg.Info(logx.TagKey, "%s, ETSI 014 on https://%s, TLS 1.3 with mutual certificates, %d keys left", version(), *listen, k.Left())
	if err := srv.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		lg.Error(logx.TagNet, "%v", err)
		os.Exit(1)
	}
}

// status

func cmdStatus(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	dir := fs.String("dir", stateDir, "pad and state")
	fs.Parse(args)
	b, err := os.ReadFile(filepath.Join(certsDir, "sae"))
	if errors.Is(err, os.ErrPermission) {
		die("run it with sudo")
	} else if err != nil {
		die("no pad set up here: sudo padkms setup -pad FILE -sae SAE")
	}
	sae := strings.TrimSpace(string(b))
	k, err := pad.OpenKME(*dir, sae, nil)
	if errors.Is(err, os.ErrPermission) {
		die("run it with sudo")
	} else if err != nil {
		die("%v", err)
	}
	defer k.Close()
	h, left := k.Header(), k.Left()
	fmt.Printf("pad %s: %s --> %s, this Pi %s\n%d of %d keys left, %s\n", h.IDString(), h.Master, h.Slave, sae, left, h.Keys, lifetime(left))
	if out, _ := exec.Command("systemctl", "is-active", "padkms").Output(); strings.TrimSpace(string(out)) != "active" {
		fmt.Println("service padkms is not running: sudo systemctl start padkms")
	}
}

// helpers

func run(name string, args ...string) {
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		die("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
}

func must(err error) {
	if err != nil {
		die("%v", err)
	}
}

func sameFile(a, b string) bool {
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
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}
