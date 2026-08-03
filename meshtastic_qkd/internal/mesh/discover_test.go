package mesh

import "testing"

func TestSerialFromByID(t *testing.T) {
	for _, tc := range []struct{ name, want string }{
		{"usb-Seeed_Studio_TRACKER_L1_4C5A0A2C4A3FBACB-if00", "4C5A0A2C4A3FBACB"},
		{"usb-Seeed_Studio_TRACKER_L1_C253D40C7132B761-if00", "C253D40C7132B761"},
		{"unexpected-shape", "unexpected-shape"},
	} {
		if got := serialFromByID(tc.name); got != tc.want {
			t.Errorf("serialFromByID(%q) = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// An explicit device path must be passed through untouched, so udev symlinks
// and plain /dev/ttyACMn keep working.
func TestResolveDevicePassesThroughExplicitPaths(t *testing.T) {
	got, err := ResolveDevice("/dev/wio-alice", 0, 2)
	if err != nil {
		t.Fatalf("ResolveDevice: %v", err)
	}
	if got != "/dev/wio-alice" {
		t.Fatalf("got %q, want /dev/wio-alice", got)
	}
}
