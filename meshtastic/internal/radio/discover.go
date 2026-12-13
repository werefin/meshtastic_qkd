package radio

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const byIDDir = "/dev/serial/by-id"

// knownRadio matches by-id names of boards that run Meshtastic over native USB
var knownRadio = []string{"TRACKER", "Meshtastic", "Seeed", "RAK", "WisCore", "nRF52", "XIAO", "T-Echo", "Heltec"}

// List returns every USB serial device under /dev/serial/by-id, stable across replugging, sorted by name
func List() ([]string, error) {
	entries, err := os.ReadDir(byIDDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, e := range entries {
		out = append(out, filepath.Join(byIDDir, e.Name()))
	}
	sort.Strings(out)
	return out, nil
}

// Resolve turns "auto" into the one attached radio, anything else is used as given
func Resolve(device string) (string, error) {
	if device != "" && device != "auto" {
		return device, nil
	}
	all, err := List()
	if err != nil {
		return "", fmt.Errorf("radio: listing %s: %w", byIDDir, err)
	}
	var radios []string
	for _, p := range all {
		for _, k := range knownRadio {
			if strings.Contains(strings.ToLower(filepath.Base(p)), strings.ToLower(k)) {
				radios = append(radios, p)
				break
			}
		}
	}
	switch {
	case len(radios) == 1:
		return radios[0], nil
	case len(radios) > 1:
		return "", fmt.Errorf("radio: %d radios attached (%s), set radio.device to one of them", len(radios), strings.Join(radios, ", "))
	case len(all) == 1:
		return all[0], nil
	case len(all) > 1:
		return "", fmt.Errorf("radio: %d serial devices and none looks like a radio (%s), set radio.device", len(all), strings.Join(all, ", "))
	}
	if _, err := os.Stat("/dev/ttyACM0"); err == nil {
		return "/dev/ttyACM0", nil
	}
	return "", fmt.Errorf("radio: no radio attached, check the USB cable and that the radio is powered")
}

// ShortName is the last part of a by-id name, the USB serial, for log prefixes
func ShortName(path string) string {
	name := strings.TrimSuffix(filepath.Base(path), "-if00")
	if i := strings.LastIndex(name, "_"); i >= 0 && i+1 < len(name) {
		return name[i+1:]
	}
	return name
}
