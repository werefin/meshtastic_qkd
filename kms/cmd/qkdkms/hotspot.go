package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// Pi's own Wi-Fi: an access point with no internet behind it, so a laptop reaches the page with every network down
const (
	hotspotConn     = "qkdkms-hotspot"
	hotspotIP       = "10.42.0.1"
	hotspotKeyfile  = "/etc/NetworkManager/system-connections/qkdkms-hotspot.nmconnection"
	hotspotDir      = "/etc/qkdkms-ui"
	hotspotWifiOff  = "/etc/qkdkms-ui/wifi-autoconnect-off"
	hotspotFirewall = "qkdkms-hotspot-firewall"
)

type hotspot struct{ iface, ssid, pass string }

// wifiIface is the Pi's Wi-Fi interface as NetworkManager sees it
func wifiIface() string {
	out, err := exec.Command("nmcli", "-t", "-f", "TYPE,DEVICE", "device").Output()
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(out), "\n") {
		if t, dev, ok := strings.Cut(l, ":"); ok && t == "wifi" && dev != "" {
			return dev
		}
	}
	return ""
}

// wifiPassword is 20 letters and digits that read well on a phone, about 99 bits
func wifiPassword() string {
	const alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
	b := make([]byte, 20)
	rand.Read(b)
	var sb strings.Builder
	for i, v := range b {
		if i > 0 && i%5 == 0 {
			sb.WriteByte('-')
		}
		sb.WriteByte(alphabet[int(v)%len(alphabet)])
	}
	return sb.String()
}

func uuid4() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// setupHotspot writes the access point as a root-only NetworkManager keyfile, the password never on a command line; the
// building Wi-Fi stops autoconnecting, and a firewall keeps clients from reaching any other network through the Pi
func setupHotspot(newPass bool) (hotspot, error) {
	if _, err := exec.LookPath("nmcli"); err != nil {
		return hotspot{}, errors.New("NetworkManager (nmcli) not found: Raspberry Pi OS Bookworm or later has it")
	}
	h := hotspot{iface: wifiIface()}
	if h.iface == "" {
		return hotspot{}, errors.New("no Wi-Fi interface found")
	}
	host, _ := os.Hostname()
	h.ssid = "meshtastic-qkd-" + regexp.MustCompile(`[^A-Za-z0-9-]`).ReplaceAllString(host, "")
	if len(h.ssid) > 32 {
		h.ssid = h.ssid[:32]
	}
	if b, err := os.ReadFile(hotspotKeyfile); err == nil && !newPass {
		if m := regexp.MustCompile(`(?m)^psk=(.+)$`).FindSubmatch(b); m != nil {
			h.pass = string(m[1])
		}
	}
	if h.pass == "" {
		h.pass = wifiPassword()
	}
	keyfile := fmt.Sprintf(`[connection]
id=%s
uuid=%s
type=wifi
interface-name=%s
autoconnect=true
autoconnect-priority=100

[wifi]
mode=ap
ssid=%s
band=bg
channel=6

[wifi-security]
key-mgmt=wpa-psk
proto=rsn
pairwise=ccmp
group=ccmp
psk=%s

[ipv4]
method=shared
address1=%s/24

[ipv6]
method=disabled
`, hotspotConn, uuid4(), h.iface, h.ssid, h.pass, hotspotIP)
	if err := os.MkdirAll(filepath.Dir(hotspotKeyfile), 0o755); err != nil {
		return hotspot{}, err
	}
	if err := writeOwned(hotspotKeyfile, []byte(keyfile), 0o600, 0, 0, true); err != nil {
		return hotspot{}, err
	}
	exec.Command("rfkill", "unblock", "wifi").Run() // Raspberry Pi OS keeps Wi-Fi blocked until a country is set
	run("nmcli", "connection", "reload")

	// building Wi-Fi no longer comes back by itself; the names are kept for ui -remove
	mkdir(hotspotDir, 0o750, 0, 0, true)
	var off []string
	if out, err := exec.Command("nmcli", "-t", "-f", "TYPE,AUTOCONNECT,NAME", "connection", "show").Output(); err == nil {
		for _, l := range strings.Split(string(out), "\n") {
			t, rest, ok := strings.Cut(l, ":")
			auto, name, ok2 := strings.Cut(rest, ":")
			name = strings.ReplaceAll(name, `\:`, ":")
			if ok && ok2 && t == "802-11-wireless" && auto == "yes" && name != hotspotConn {
				if exec.Command("nmcli", "connection", "modify", name, "connection.autoconnect", "no").Run() == nil {
					off = append(off, name)
				}
			}
		}
	}
	if len(off) > 0 {
		f, err := os.OpenFile(hotspotWifiOff, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		if err == nil {
			fmt.Fprintln(f, strings.Join(off, "\n"))
			f.Close()
		}
	}
	return h, hotspotFirewallOn(h.iface)
}

// hotspotFirewallOn drops anything forwarded to or from the access point: clients reach the Pi's page, nothing beyond it
func hotspotFirewallOn(iface string) error {
	nft, err := exec.LookPath("nft")
	if err != nil {
		return errors.New("nft not found: sudo apt install nftables, then run qkdkms ui again")
	}
	rules := fmt.Sprintf(`# written by qkdkms ui: clients of the Pi's own Wi-Fi reach the Pi and nothing through it
table inet qkdkms_hotspot {}
delete table inet qkdkms_hotspot
table inet qkdkms_hotspot {
	chain forward {
		type filter hook forward priority filter; policy accept;
		iifname %[1]q counter drop
		oifname %[1]q counter drop
	}
}
`, iface)
	path := filepath.Join(hotspotDir, "hotspot.nft")
	if err := os.WriteFile(path, []byte(rules), 0o640); err != nil {
		return err
	}
	unit := fmt.Sprintf(`# written by qkdkms ui
[Unit]
Description=Meshtastic QKD: Pi's own Wi-Fi forwards nothing
Wants=network-pre.target
Before=network-pre.target NetworkManager.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=%[1]s -f %[2]s
ExecStop=%[1]s delete table inet qkdkms_hotspot

[Install]
WantedBy=multi-user.target
`, nft, path)
	if err := os.WriteFile("/etc/systemd/system/"+hotspotFirewall+".service", []byte(unit), 0o644); err != nil {
		return err
	}
	run("systemctl", "daemon-reload")
	if out, err := exec.Command("systemctl", "enable", "--now", hotspotFirewall).CombinedOutput(); err != nil {
		return fmt.Errorf("%v: %s", err, out)
	}
	return nil
}

// hotspotUpLater switches to the access point in 10 s, so a session over the building Wi-Fi still gets the printed details
func hotspotUpLater() {
	if out, _ := exec.Command("nmcli", "-t", "-f", "NAME", "connection", "show", "--active").Output(); strings.Contains(string(out), hotspotConn+"\n") {
		return
	}
	if exec.Command("systemd-run", "--on-active=10", "--collect", "/usr/bin/nmcli", "connection", "up", hotspotConn).Run() != nil {
		exec.Command("nmcli", "connection", "up", hotspotConn).Run()
	}
}

// hotspotRemove takes the access point down and gives the building Wi-Fi its autoconnect back
func hotspotRemove() {
	exec.Command("nmcli", "connection", "delete", hotspotConn).Run()
	os.Remove(hotspotKeyfile)
	if b, err := os.ReadFile(hotspotWifiOff); err == nil {
		for _, name := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			if name != "" {
				exec.Command("nmcli", "connection", "modify", name, "connection.autoconnect", "yes").Run()
			}
		}
	}
	exec.Command("systemctl", "disable", "--now", hotspotFirewall).Run()
	os.Remove("/etc/systemd/system/" + hotspotFirewall + ".service")
	os.RemoveAll(hotspotDir)
}
