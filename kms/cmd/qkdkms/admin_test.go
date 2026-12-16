package main

import (
	"encoding/json"
	"strings"
	"testing"

	"meshtastic_qkd/internal/agentproto"
	"meshtastic_qkd/kms/internal/link"
	"meshtastic_qkd/kms/internal/webui"
)

func goodForm() *webui.SetupForm {
	return &webui.SetupForm{Role: "master", KMS: "https://192.168.10.1/api/v1/keys", Protocol: "etsi014", LocalSAE: "SAE_A", RemoteSAE: "SAE_B",
		Interval: "2m", Device: "auto", Control: 1, KeysPort: "eth0", IP: "192.168.10.20/24", Firewall: true, AppLayer: true, Pairing: "none"}
}

func TestSetupArgsGood(t *testing.T) {
	args, secrets, err := setupArgs(goodForm())
	if err != nil {
		t.Fatal(err)
	}
	if len(secrets) != 0 || args[0] != "setup" {
		t.Fatalf("args %v secrets %d", args, len(secrets))
	}
	for _, a := range args[1:] {
		if !strings.HasPrefix(a, "-") || !strings.Contains(a, "=") {
			t.Fatalf("flag %q not in -name=value form, a value could be read as a flag", a)
		}
	}
}

// Every field the browser sends is checked again here: no second line, no extra flag, nothing outside its range
func TestSetupArgsRefusesBadInput(t *testing.T) {
	bad := map[string]func(f *webui.SetupForm){
		"role":           func(f *webui.SetupForm) { f.Role = "root" },
		"protocol":       func(f *webui.SetupForm) { f.Protocol = "ftp" },
		"plain http":     func(f *webui.SetupForm) { f.KMS = "http://192.168.10.1/api/v1/keys" },
		"newline in url": func(f *webui.SetupForm) { f.KMS = "https://192.168.10.1/\n-trust-kms" },
		"control in sae": func(f *webui.SetupForm) { f.LocalSAE = "SAE\x00A" },
		"empty sae":      func(f *webui.SetupForm) { f.RemoteSAE = " " },
		"interval":       func(f *webui.SetupForm) { f.Interval = "soon" },
		"device escape":  func(f *webui.SetupForm) { f.Device = "/dev/../etc/shadow" },
		"device not dev": func(f *webui.SetupForm) { f.Device = "/etc/passwd" },
		"slot":           func(f *webui.SetupForm) { f.Channel = 9 },
		"hops":           func(f *webui.SetupForm) { f.HopLimit = -1 },
		"interface":      func(f *webui.SetupForm) { f.KeysPort = "eth0; reboot" },
		"address":        func(f *webui.SetupForm) { f.IP = "192.168.10.20" },
		"peer":           func(f *webui.SetupForm) { f.Peer = "no-port" },
		"pairing mode":   func(f *webui.SetupForm) { f.Pairing = "guess" },
		"pairing not hex": func(f *webui.SetupForm) {
			f.Pairing, f.PairingSecret = "set", []byte("not hex at all, not hex at all!!")
		},
		"pairing short": func(f *webui.SetupForm) { f.Pairing, f.PairingSecret = "set", []byte("00112233") },
	}
	for name, mutate := range bad {
		f := goodForm()
		mutate(f)
		if _, _, err := setupArgs(f); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPairingSecretNeverInArgv(t *testing.T) {
	f := goodForm()
	secret := "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	f.Pairing, f.PairingSecret = "set", []byte(secret)
	args, secrets, err := setupArgs(f)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(args, " "), secret) {
		t.Fatal("pairing secret on the command line, where any local user can read it")
	}
	if len(secrets) != 1 || string(secrets[0]) != secret || !strings.Contains(strings.Join(args, " "), "-pairing-secret-file=/dev/fd/3") {
		t.Fatalf("pairing secret not handed over on fd 3: %v", args)
	}
}

func TestRedactKeys(t *testing.T) {
	uuid, hexID, cv := "4ce667fd-1b2c-4d5e-8f90-a1b2c3d4e5f6", "0d7a1555c3e94b2a8f6d1e0c9b8a7f65", "a1b2c3d4"
	lines := []string{
		"epoch 7: enc_keys gave key_ID " + uuid + " (256 bits, check value " + cv + "), proposing over the radio",
		"SKIP key sae-1 --> sae-2, 256 bits, keyId " + hexID,
		"key_ID raw-text-id-42 (" + cv + ") written back after reconnect",
		"enc_keys SAE_A --> SAE_B, 2 x 256 bits, key_ID [" + uuid + " " + uuid + "], stock 99",
		`slave !b7c2 holds key_ID "abc-1", this side key_ID "def-2": rotating now`,
		"application message, 12 bytes, AES-256-GCM under app key_ID " + uuid + " (epoch 3)",
	}
	for _, l := range lines {
		r := redactKeys(l)
		for _, secret := range []string{uuid, hexID, cv, "raw-text-id-42", "abc-1", "def-2"} {
			if strings.Contains(r, secret) {
				t.Errorf("%q survives in %q", secret, r)
			}
		}
		if !strings.Contains(r, "[hidden]") {
			t.Errorf("nothing hidden in %q", r)
		}
	}
	plain := "[OK] QKD box --> ETSI GS QKD 014 over mutual TLS: KME_A to KME_B, 256-bit keys, 1834 keys in stock"
	if redactKeys(plain) != plain {
		t.Fatalf("line without keys changed: %q", redactKeys(plain))
	}
}

func TestStatusLeavesNoKeyFields(t *testing.T) {
	st := link.Status{Role: "master", Epoch: 7, KeyID: "4ce667fd-1b2c-4d5e-8f90-a1b2c3d4e5f6", KeyFP: "a1b2c3d4", AppKeyID: "app-key-77",
		LastError: "no key confirmation for key_ID 4ce667fd-1b2c-4d5e-8f90-a1b2c3d4e5f6 after 4 proposals",
		Radio:     &agentproto.RadioInfo{Node: "!a3f0", KeyFP: "e5f6a7b8"}}
	b, _ := json.Marshal(st)
	out := string(scrubStatus(b))
	for _, secret := range []string{"4ce667fd", "a1b2c3d4", "app-key-77", "e5f6a7b8", `"key_id"`, `"key_check_value"`, `"app_key_id"`, `"key_fp"`} {
		if strings.Contains(out, secret) {
			t.Errorf("%s reaches the browser: %s", secret, out)
		}
	}
	if !strings.Contains(out, `"epoch":7`) {
		t.Fatalf("epoch lost: %s", out)
	}
}

// Bench needs two different radios named by path; the form's second radio reaches setup as -device2
func TestSetupArgsBench(t *testing.T) {
	f := goodForm()
	f.Role, f.Device, f.Device2 = "bench", "/dev/serial/by-id/radio-1", "/dev/serial/by-id/radio-2"
	args, _, err := setupArgs(f)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(args, " "), "-device2=/dev/serial/by-id/radio-2") {
		t.Fatalf("second radio missing: %v", args)
	}
	for name, mutate := range map[string]func(f *webui.SetupForm){
		"auto":        func(f *webui.SetupForm) { f.Device = "auto" },
		"same radio":  func(f *webui.SetupForm) { f.Device2 = f.Device },
		"no second":   func(f *webui.SetupForm) { f.Device2 = "" },
		"escape":      func(f *webui.SetupForm) { f.Device2 = "/dev/../etc/shadow" },
		"second line": func(f *webui.SetupForm) { f.Device2 = "/dev/ttyACM1\n-role=master" },
	} {
		g := *f
		mutate(&g)
		if _, _, err := setupArgs(&g); err == nil {
			t.Errorf("bench with %s accepted", name)
		}
	}
}
