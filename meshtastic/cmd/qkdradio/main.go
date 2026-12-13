// qkdradio is the part that goes through the radio. It runs on the Pi, not on the radio: the radio keeps its stock Meshtastic firmware, and
// qkdradio drives it over USB through the same serial API the phone app uses, putting keys into its channel PSK without a reboot
//
//	qkdradio agent   run under qkdkms, JSON lines on stdin and stdout, never by hand
//	qkdradio info    what the radio holds: node, firmware, LoRa settings, key check value, exposure
//	qkdradio scrub   leave a random key in the radio's flash and reboot it, for decommissioning
//	qkdradio list    serial devices attached
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"meshtastic_qkd/internal/agentproto"
	"meshtastic_qkd/internal/harden"
	"meshtastic_qkd/internal/logx"
	"meshtastic_qkd/meshtastic/internal/agent"
	"meshtastic_qkd/meshtastic/internal/radio"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "agent":
		runAgent(os.Args[2:])
	case "info":
		runInfo(os.Args[2:])
	case "scrub":
		runScrub(os.Args[2:])
	case "list":
		devs, _ := radio.List()
		for _, d := range devs {
			fmt.Println(d)
		}
		if len(devs) == 0 {
			fmt.Fprintln(os.Stderr, "no USB serial devices")
			os.Exit(1)
		}
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: qkdradio <command> [flags]
  info    [-device auto] [-channel 0] [-json]   show what the radio holds, key check value only
  scrub   [-device auto] [-channel 0]           random key into flash, then REBOOT (decommissioning)
  list                                          attached serial devices
  agent   ...                                   started by qkdkms`)
	os.Exit(2)
}

func runAgent(args []string) {
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	device := fs.String("device", "auto", "serial device, auto picks the one attached radio")
	channel := fs.Int("channel", 0, "channel index that carries the QKD key")
	name := fs.String("channel-name", "qkd", "name for a secondary QKD channel")
	control := fs.Int("control", -1, "channel slot the two Pis coordinate on, -1 for none")
	hops := fs.Uint("hops", 0, "hop limit of qkdkms broadcasts: 0 when the two radios are in direct range, 1-3 with relays between them")
	controlName := fs.String("control-name", "qkdctl", "its name")
	storage := fs.String("storage", agent.StorageRAM, "ram: key in RAM only, no flash write, no reboot; flash: also saved to flash")
	scrub := fs.Bool("scrub", true, "ram only: make sure flash never holds a QKD key")
	stateDir := fs.String("state-dir", "", "where parking-key check values are kept")
	park := fs.Bool("park-on-exit", true, "leave a random key in the radio when stopping")
	fs.Parse(args)

	log := logx.New("RADIO", radio.ShortName(*device))
	if locked, err := harden.Process(); err != nil {
		log.Warn(logx.TagCfg, "hardening: %v", err)
	} else if !locked {
		log.Warn(logx.TagCfg, "memory not locked (RLIMIT_MEMLOCK not unlimited): keys could reach swap")
	}

	var outMu sync.Mutex
	enc := json.NewEncoder(os.Stdout)
	emit := func(ev agentproto.Event) {
		outMu.Lock()
		defer outMu.Unlock()
		enc.Encode(ev)
	}

	a := agent.New(agent.Config{
		Device: *device, Channel: int32(*channel), ChannelName: *name, Control: int32(*control), ControlName: *controlName, Hops: uint32(*hops),
		Storage: *storage, Scrub: *scrub,
		StateDir: *stateDir, ParkOnExit: *park, Emit: emit, Log: log,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Run(ctx)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	eof := make(chan struct{})

	go func() {
		sc := bufio.NewScanner(os.Stdin)
		sc.Buffer(make([]byte, 64*1024), 64*1024)
		for sc.Scan() {
			var c agentproto.Command
			line := sc.Bytes()
			err := json.Unmarshal(line, &c)
			agentproto.Wipe(line) // the raw line held the key in base64
			if err != nil {
				emit(agentproto.Event{Ev: agentproto.EvReply, Err: "bad command line"})
				continue
			}
			emit(a.Handle(ctx, c))
			agentproto.Wipe(c.Key)
		}
		close(eof) // qkdkms gone: nobody guards the key any more
	}()

	select {
	case <-sig:
	case <-eof:
	}
	sctx, scancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer scancel()
	a.Shutdown(sctx)
	cancel()
}

func runInfo(args []string) {
	fs := flag.NewFlagSet("info", flag.ExitOnError)
	device := fs.String("device", "auto", "serial device")
	channel := fs.Int("channel", 0, "QKD channel index")
	asJSON := fs.Bool("json", false, "machine-readable output")
	fs.Parse(args)
	harden.Process()

	dev, err := radio.Resolve(*device)
	if err != nil {
		fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	log := logx.New("RADIO", radio.ShortName(dev))
	s, err := radio.Open(ctx, dev, log)
	if err != nil {
		fatal(err)
	}
	defer s.Close()
	ch, err := s.GetChannel(ctx, int32(*channel))
	if err != nil {
		fatal(err)
	}
	a := agent.New(agent.Config{Channel: int32(*channel), Control: -1})
	ri := agent.Describe(a, s.Info(), ch)

	if *asJSON {
		json.NewEncoder(os.Stdout).Encode(ri)
		return
	}
	fmt.Printf("device       %s\nnode         %s\nfirmware     %s\nhardware     %s\n", ri.Device, ri.Node, ri.Firmware, ri.Hardware)
	fmt.Printf("lora         region %s, preset %s, slot %d\n", ri.Region, ri.Preset, ri.LoRaSlot)
	fmt.Printf("primary      %q\nqkd channel  %d %q, key check value %s\nbluetooth    %s\n", ri.PrimaryName, ri.Channel, ri.ChannelName, ri.KeyFP, ri.Bluetooth)
	for _, p := range ri.Problems {
		fmt.Printf("PROBLEM      %s\n", p)
	}
	for _, w := range ri.Warnings {
		fmt.Printf("warning      %s\n", w)
	}
}

func runScrub(args []string) {
	fs := flag.NewFlagSet("scrub", flag.ExitOnError)
	device := fs.String("device", "auto", "serial device")
	channel := fs.Int("channel", 0, "QKD channel index")
	fs.Parse(args)
	harden.Process()

	dev, err := radio.Resolve(*device)
	if err != nil {
		fatal(err)
	}
	log := logx.New("RADIO", radio.ShortName(dev))
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	s, err := radio.Open(ctx, dev, log)
	if err != nil {
		fatal(fmt.Errorf("%w (stop qkdkms first: sudo systemctl stop qkdkms)", err))
	}
	defer s.Close()

	// begin, write, commit: commit saves to flash whatever transaction state the radio is in, and reboots it
	if err := s.BeginEdit(ctx); err != nil && err != radio.ErrNoReply {
		fatal(err)
	}
	idx := int32(*channel)
	if idx == 0 {
		ch, err := s.GetChannel(ctx, 0)
		if err != nil {
			fatal(err)
		}
		k := make([]byte, 32)
		rand.Read(k)
		raw, err := ch.Rewrite(k, "", radio.RolePrimary)
		if err != nil {
			fatal(err)
		}
		if err := s.WriteChannel(ctx, raw); err != nil && err != radio.ErrNoReply {
			fatal(err)
		}
		agentproto.Wipe(k)
	} else if err := s.WriteDisabled(ctx, idx); err != nil && err != radio.ErrNoReply {
		fatal(err)
	}
	if err := s.CommitEdit(ctx); err != nil && err != radio.ErrNoReply && !strings.Contains(err.Error(), "dropped off") {
		fatal(err)
	}
	log.Info(logx.TagOK, "channel %d scrubbed and committed to flash, the radio is rebooting", idx)
}

func fatal(err error) {
	logx.New("RADIO", "-").Error(logx.TagErr, "%v", err)
	os.Exit(1)
}
