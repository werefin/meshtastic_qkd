package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Both serial drivers are listed for systemd-modules-load, so a radio plugged in after boot is not refused
func TestSerialDriversListed(t *testing.T) {
	p := filepath.Join(t.TempDir(), "etc", "modules-load.d", "qkdkms.conf")
	if err := serialDrivers(p, false); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	lines := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		lines[strings.TrimSpace(l)] = true
	}
	for _, m := range []string{"cdc_acm", "usbserial"} {
		if !lines[m] {
			t.Fatalf("%s missing from %s:\n%s", m, p, b)
		}
	}
}
