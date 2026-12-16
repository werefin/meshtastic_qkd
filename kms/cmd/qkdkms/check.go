package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"meshtastic_qkd/internal/agentproto"
	"meshtastic_qkd/kms/internal/certs"
	"meshtastic_qkd/kms/internal/config"
	"meshtastic_qkd/kms/internal/link"
)

// cmdCheck verifies everything the service needs, in the order it needs it, and says how to fix what fails
func cmdCheck(args []string) int {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	path := fs.String("config", defaultConfig, "config file")
	fs.Parse(args)

	failed := 0
	line := func(state, what, detail string) {
		if state == "FAIL" {
			failed++
		}
		if what != "" {
			detail = what + ": " + detail
		}
		fmt.Printf("[%s] %s\n", state, detail)
	}

	c, err := config.Load(*path)
	if err != nil {
		line("FAIL", "config", err.Error())
		return 1
	}
	via := "over the radio, control channel " + strconv.Itoa(c.Radio.ControlChannel)
	if c.Peer != "" {
		via = "over UDP with " + c.Peer
	}
	line("OK", "config", fmt.Sprintf("%s, %s to %s, every %s, coordinating %s", c.Role, c.KMS.LocalSAE, c.KMS.RemoteSAE, c.Interval.Duration, via))

	// certificates
	if err := checkClientCert(c); err != nil {
		line("FAIL", "certificates", err.Error())
	} else {
		r, _ := certs.Inspect(c.CertsDir)
		line("OK", "certificates", fmt.Sprintf("%s, valid until %s, key readable by root:qkdkms only", r.Subject, r.NotAfter.Format(time.DateOnly)))
		for _, w := range r.Warnings {
			line("WARN", "", w)
		}
	}

	// the box
	if kms, err := newKeyClient(c); err != nil {
		line("FAIL", "QKD box", err.Error())
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		st, err := kms.Status(ctx)
		cancel()
		switch {
		case err != nil && strings.Contains(err.Error(), "protocol version"):
			line("FAIL", "QKD box", "the box does not offer TLS 1.3, which this system requires: enable TLS 1.3 on the box's keys port")
		case err != nil:
			line("FAIL", "QKD box", fmt.Sprintf("%v (cable in the keys port? box address %s?)", err, c.KMS.URL))
		default:
			line("OK", "QKD box", fmt.Sprintf("%s over mutual TLS: %s to %s, %d-bit keys, %s", protocolName(c), st.SourceKME, st.TargetKME, st.KeySize, keyBuffer(st.StoredKeyCount)))
			if st.KeySize != 0 && st.KeySize != c.KMS.KeyBits {
				line("WARN", "", fmt.Sprintf("box default is %d bits, qkdkms asks for %d", st.KeySize, c.KMS.KeyBits))
			}
			if st.StoredKeyCount == 0 {
				line("WARN", "", "key buffer empty: is the QKD link up?")
			}
			if t := kms.TLS(); t.PostQuantum {
				line("OK", "", "TLS: "+t.String())
			} else {
				line("WARN", "", "TLS: "+t.String()+": the box offers no post-quantum key exchange, keys reach the Pi under classical TLS")
			}
		}
	}

	// the radio: from the running service, or by asking it directly
	var ri *agentproto.RadioInfo
	if serviceActive() {
		if b, err := os.ReadFile(c.StatusFile); err == nil {
			var s link.Status
			if json.Unmarshal(b, &s) == nil {
				ri = s.Radio
			}
		}
		if ri == nil {
			line("WARN", "radio", "service running but has not reported a radio yet: journalctl -u qkdkms")
		}
	} else {
		out, err := exec.Command(radioBinary(c), "info", "-json", "-device", c.Radio.Device, "-channel", strconv.Itoa(c.Radio.Channel)).Output()
		if err != nil {
			line("FAIL", "radio", "not reachable: is it plugged in, and the service stopped? (qkdradio list)")
		} else {
			ri = &agentproto.RadioInfo{}
			json.Unmarshal(out, ri)
		}
	}
	if ri != nil {
		state := "OK"
		if len(ri.Problems) > 0 {
			state = "FAIL"
		}
		line(state, "radio", fmt.Sprintf("%s firmware %s, %s %s, bluetooth %s", ri.Node, ri.Firmware, ri.Region, ri.Preset, ri.Bluetooth))
		if ri.Region == "UNSET" {
			line("FAIL", "", "region UNSET, the radio will not transmit: meshtastic --set lora.region EU_868")
		}
		for _, p := range ri.Problems {
			line("FAIL", "", p)
		}
		for _, w := range ri.Warnings {
			line("WARN", "", w)
		}
		line("INFO", "", "the other Pi's radio must use the same region, preset and primary channel name ("+strconv.Quote(ri.PrimaryName)+")")
	}

	// the host
	if b, err := os.ReadFile("/proc/swaps"); err == nil && strings.Count(strings.TrimSpace(string(b)), "\n") > 0 {
		line("WARN", "host", "swap is on; the service locks its memory anyway, turning swap off is defence in depth: sudo dphys-swapfile swapoff && sudo systemctl disable dphys-swapfile")
	} else {
		line("OK", "host", "no swap")
	}
	if out, err := exec.Command("timedatectl", "show", "-p", "NTPSynchronized", "--value").Output(); err == nil && strings.TrimSpace(string(out)) != "yes" {
		line("WARN", "", "clock not synchronised: certificate validity is checked against it; rotation itself needs no clock (an RTC module helps offline)")
	}
	if out, err := exec.Command("nft", "list", "table", "inet", "qkdkms").CombinedOutput(); err == nil && len(out) > 0 {
		line("OK", "", "keys port firewall active")
	} else {
		line("INFO", "", "no keys port firewall (setup -keysport eth0 installs one)")
	}
	if serviceActive() {
		line("OK", "service", "running: sudo qkdkms status")
	} else {
		line("INFO", "service", "not running: sudo systemctl enable --now qkdkms")
	}

	if failed > 0 {
		fmt.Printf("\n%d problem(s)\n", failed)
		return 1
	}
	fmt.Println("\nall good")
	return 0
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}
