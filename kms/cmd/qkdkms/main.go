// qkdkms is the KMS side on each Pi: fresh keys from the QKD box over ETSI GS QKD 014, agreed with the other Pi over the radio,
// written into the radio's channel PSK by qkdradio; subcommands setup, check, status, send, listen, certs, run
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"sync"
	"syscall"
	"time"

	"meshtastic_qkd/internal/harden"
	"meshtastic_qkd/internal/logx"
	"meshtastic_qkd/kms/internal/certs"
	"meshtastic_qkd/kms/internal/config"
	"meshtastic_qkd/kms/internal/etsi014"
	"meshtastic_qkd/kms/internal/link"
	"meshtastic_qkd/kms/internal/skip"
)

const defaultConfig = "/etc/qkdkms/config.json"

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	args := os.Args[2:]
	switch os.Args[1] {
	case "setup":
		cmdSetup(args)
	case "certs":
		cmdCerts(args)
	case "check":
		os.Exit(cmdCheck(args))
	case "status":
		cmdStatus(args)
	case "interval":
		cmdInterval(args)
	case "ui":
		cmdUI(args)
	case "admin":
		cmdAdmin()
	case "send":
		cmdSend(args)
	case "listen":
		cmdListen(args)
	case "run":
		os.Exit(cmdRun(args))
	case "version":
		fmt.Println(version())
	default:
		usage()
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage: qkdkms <command> [flags]

  ui       web interface: install it once, then do everything from the browser
  setup    everything, once per Pi (run with -h for its flags)
  check    verify certificates, QKD box, radio and host
  status   what the running service is doing
  interval [2m]     show or change how often a fresh key goes into the radio, same on both Pis
  send     "text"   application message to the other Pi, AES-256-GCM under the application QKD key
  listen            application messages from the other Pi, as they arrive
  certs    request | import | trust-kms | show
  run      the service itself, started by systemd
  version
`)
	os.Exit(2)
}

func version() string {
	v := "qkdkms"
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

func load(path string) *config.Config {
	c, err := config.Load(path)
	if err != nil {
		die("%v", err)
	}
	return c
}

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "qkdkms: "+format+"\n", a...)
	os.Exit(1)
}

func kmsConfig(c *config.Config) etsi014.Config {
	return etsi014.Config{
		URL:            c.KMS.URL,
		RemoteSAE:      c.KMS.RemoteSAE,
		CertFile:       filepath.Join(c.CertsDir, certs.ClientCert),
		KeyFile:        filepath.Join(c.CertsDir, certs.ClientKey),
		CAFile:         filepath.Join(c.CertsDir, certs.CACert),
		ServerName:     c.KMS.ServerName,
		VerifyHostname: c.VerifyHostname(),
		KeyBits:        c.KMS.KeyBits,
		RequirePQ:      c.KMS.RequirePQ,
	}
}

// keyClient is the QKD box, over ETSI GS QKD 014 or SKIP
type keyClient interface {
	link.KeySource
	TLS() etsi014.TLSInfo
}

func newKeyClient(c *config.Config) (keyClient, error) {
	if c.UsesSKIP() {
		return skip.New(skip.Config{URL: c.KMS.URL, LocalID: c.KMS.LocalSAE, RemoteID: c.KMS.RemoteSAE, TLS: kmsConfig(c), KeyBits: c.KMS.KeyBits})
	}
	return etsi014.New(kmsConfig(c))
}

func protocolName(c *config.Config) string {
	if c.UsesSKIP() {
		return "SKIP"
	}
	return "ETSI 014"
}

// keyBuffer reads the box's key buffer, ETSI 014 stored_key_count; SKIP does not report one
func keyBuffer(n int) string {
	if n < 0 {
		return "key buffer not reported"
	}
	return fmt.Sprintf("key buffer %d", n)
}

func radioBinary(c *config.Config) string {
	if c.Radio.Binary != "" {
		return c.Radio.Binary
	}
	if self, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(self), "qkdradio")
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	if p, err := exec.LookPath("qkdradio"); err == nil {
		return p
	}
	return "/usr/local/bin/qkdradio"
}

func agentArgs(c *config.Config, device string) []string {
	return []string{"agent",
		"-device", device,
		"-channel", strconv.Itoa(c.Radio.Channel),
		"-channel-name", c.Radio.ChannelName,
		"-control", strconv.Itoa(c.Radio.ControlChannel),
		"-control-name", c.Radio.ControlName,
		"-hops", strconv.Itoa(c.Radio.HopLimit),
		"-storage", c.Radio.Storage,
		"-scrub=" + strconv.FormatBool(c.ScrubOn()),
		"-park-on-exit=" + strconv.FormatBool(c.ParkOnExit()),
		"-state-dir", c.StateDir,
	}
}

func cmdRun(args []string) int {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	path := fs.String("config", defaultConfig, "config file")
	fs.Parse(args)
	c := load(*path)
	log := logx.New("KMS", strconv.Itoa(os.Getpid()))

	if locked, err := harden.Process(); err != nil {
		log.Warn(logx.TagCfg, "hardening: %v", err)
	} else if locked {
		log.Info(logx.TagCfg, "memory locked and not dumpable: keys never reach swap, a core file or another process")
	} else {
		log.Warn(logx.TagCfg, "memory NOT locked (LimitMEMLOCK=infinity missing?): keys could reach swap")
	}
	if c.Radio.Storage == "flash" {
		log.Warn(logx.TagCfg, "radio.storage is flash: every rotation writes the radio's flash, keys rest there and the flash wears")
	}

	kms, err := newKeyClient(c)
	if err != nil {
		log.Error(logx.TagTLS, "%v", err)
		return 1
	}
	sctx, scancel := context.WithTimeout(context.Background(), 15*time.Second)
	if st, err := kms.Status(sctx); err != nil {
		log.Warn(logx.TagKey, "QKD box not reachable yet: %v (retried at every rotation)", err)
	} else {
		log.Info(logx.TagKey, "QKD box over %s: %s to %s, %d-bit keys, %s", protocolName(c), st.SourceKME, st.TargetKME, st.KeySize, keyBuffer(st.StoredKeyCount))
		if t := kms.TLS(); t.PostQuantum {
			log.Info(logx.TagTLS, "session with the box: %s", t)
		} else {
			log.Warn(logx.TagTLS, "session with the box: %s: keys reach this Pi under classical key exchange only", t)
		}
	}
	scancel()
	if r, err := certs.Inspect(c.CertsDir); err == nil {
		log.Info(logx.TagTLS, "SAE %s, client certificate %s, valid until %s", c.KMS.LocalSAE, r.Subject, r.NotAfter.Format(time.DateOnly))
		for _, w := range r.Warnings {
			log.Warn(logx.TagTLS, "%s", w)
		}
	}

	// one radio agent per radio: one for master and slave, two on a bench, behind a fan-out that writes each key into both
	devices := []string{c.Radio.Device}
	if c.Role == config.RoleBench {
		devices = append(devices, c.Radio.Device2)
	}
	var procs []*link.ProcRadio
	var radios []link.Radio
	for _, d := range devices {
		p := link.NewProcRadio(radioBinary(c), agentArgs(c, d), log)
		procs, radios = append(procs, p), append(radios, p)
	}
	var radio link.Radio = procs[0]
	if len(radios) > 1 {
		radio = link.NewFanout(radios...)
	}
	node := link.New(link.Options{
		Role: c.Role, Interval: c.Interval.Duration, MaxKeyAge: c.KeyMaxAge(), Confirm: true, AppLayer: c.AppLayerOn(), Hops: c.Radio.HopLimit,
		ControlKey: link.ControlKey(c.KMS.LocalSAE, c.KMS.RemoteSAE, c.Secret()),
		Peer:       c.Peer, Listen: c.Listen,
		StateDir: c.StateDir, StatusFile: c.StatusFile,
	}, kms, radio, log)
	for _, p := range procs {
		p.OnStart = node.Reapply
		p.OnEvent = node.RadioEvent
	}

	failClosed := "never, keeps the last key"
	if age := c.KeyMaxAge(); age > 0 {
		failClosed = "after " + age.String()
	}
	via := "over the radio"
	switch {
	case c.Peer != "":
		via = "over UDP with " + c.Peer
	case c.Role == config.RoleBench:
		via = "with no other Pi: each key goes into both radios of this Pi"
	}
	log.Info(logx.TagRot, "%s, %s: fresh key from %s every %s into radio channel %d (%s), coordinating %s, fail closed %s",
		version(), c.Role, c.KMS.URL, c.Interval.Duration, c.Radio.Channel, c.Radio.Storage, via, failClosed)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	radioDone := make(chan struct{})
	var radiosWG sync.WaitGroup
	for _, p := range procs {
		radiosWG.Add(1)
		go func() { defer radiosWG.Done(); p.Run(ctx) }()
	}
	go func() { radiosWG.Wait(); close(radioDone) }()
	go certWatch(ctx, c, log)
	if err := serveApp(ctx, appSocket(c), node, log); err != nil {
		log.Warn(logx.TagCfg, "application socket: %v", err)
	}

	err = node.Run(ctx)
	fatal := err != nil && ctx.Err() == nil
	if fatal {
		log.Error(logx.TagErr, "%v", err)
	}
	stop()
	<-radioDone // each agent parks its radio before it exits
	log.Info(logx.TagRot, "stopped")
	if fatal {
		return 1
	}
	return 0
}

func certWatch(ctx context.Context, c *config.Config, log *logx.Logger) {
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if r, err := certs.Inspect(c.CertsDir); err == nil {
				for _, w := range r.Warnings {
					log.Warn(logx.TagTLS, "%s", w)
				}
			}
		}
	}
}

func cmdStatus(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	path := fs.String("config", defaultConfig, "config file")
	asJSON := fs.Bool("json", false, "raw status")
	fs.Parse(args)
	c := load(*path)
	b, err := os.ReadFile(c.StatusFile)
	if err != nil {
		die("no status yet (sudo systemctl status qkdkms): %v", err)
	}
	if *asJSON {
		os.Stdout.Write(b)
		return
	}
	var s link.Status
	if err := json.Unmarshal(b, &s); err != nil {
		die("%v", err)
	}
	ago := func(t *time.Time) string {
		if t == nil {
			return "never"
		}
		return fmt.Sprintf("%s (%s ago)", t.Format("15:04:05"), time.Since(*t).Round(time.Second))
	}
	fmt.Printf("role          %s\n", s.Role)
	if s.KeyID != "" {
		fmt.Printf("key           key_ID %s, check value %s, epoch %d, active since %s\n", s.KeyID, s.KeyFP, s.Epoch, ago(s.ActivatedAt))
	} else {
		fmt.Printf("key           none yet\n")
	}
	if s.Parked {
		fmt.Printf("              PARKED on a random key: no rotation succeeded within max_key_age (fail closed)\n")
	}
	if s.NextRotation != nil && s.Role == config.RoleMaster {
		fmt.Printf("next          %s\n", s.NextRotation.Format("15:04:05"))
	}
	fmt.Printf("rotations     %d ok, %d failed, last ok %s\n", s.Rotations, s.Failures, ago(s.LastOK))
	if s.LastError != "" {
		fmt.Printf("last error    %s\n", s.LastError)
	}
	peer := "not heard yet"
	if s.Peer.Node != "" {
		peer = fmt.Sprintf("radio %s, last heard %s", s.Peer.Node, ago(s.Peer.LastHeard))
		if s.Peer.InStep {
			peer += ", in step: last rotation confirmed over the air under the new key"
		}
	}
	fmt.Printf("other Pi      %s\n", peer)
	box := keyBuffer(s.KMS.StoredKeys)
	if s.KMS.LastError != "" {
		box += ", last error: " + s.KMS.LastError
	}
	fmt.Printf("QKD box       %s\n", box)
	if r := s.Radio; r != nil {
		fmt.Printf("radio         %s firmware %s, %s %s, QKD channel %d, control channel %d, bluetooth %s, storage %s\n",
			r.Node, r.Firmware, r.Region, r.Preset, r.Channel, r.Control, r.Bluetooth, r.Storage)
		for _, p := range r.Problems {
			fmt.Printf("  PROBLEM     %s\n", p)
		}
	}
	if s.Last != "" {
		fmt.Printf("radio event   %s\n", s.Last)
	}
	if s.AppKeyID != "" {
		fmt.Printf("app key       key_ID %s, for qkdkms send / listen\n", s.AppKeyID)
	}
	fmt.Printf("updated       %s\n", ago(&s.Updated))
}

func isRoot() bool { return os.Geteuid() == 0 }

func serviceActive() bool {
	return exec.Command("systemctl", "is-active", "--quiet", "qkdkms").Run() == nil
}
