package mesh

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// byIDDir holds one symlink per USB serial device, named after the device's
// own manufacturer/product/serial strings. Unlike /dev/ttyACM0, these names
// belong to the physical device and survive unplugging, power cycling and
// re-enumeration in a different order.
const byIDDir = "/dev/serial/by-id"

// Node is one discovered Meshtastic radio.
type Node struct {
	Path   string // stable /dev/serial/by-id path - use this, not /dev/ttyACMn
	Serial string // USB serial number, unique per physical board
}

func (n Node) String() string { return fmt.Sprintf("%s (%s)", n.Serial, n.Path) }

// DiscoverNodes lists attached Wio Tracker nodes, sorted by serial number so
// the same physical radio always lands in the same position regardless of
// which order they were plugged in.
//
// The kernel hands out ttyACM numbers first-come-first-served, so they track
// plug order rather than identity: power cycle one node and /dev/ttyACM0 can
// become /dev/ttyACM2, or worse, silently refer to the *other* radio. Keying
// off the serial number removes that class of bug entirely.
func DiscoverNodes() ([]Node, error) {
	entries, err := os.ReadDir(byIDDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("mesh: %s does not exist - no USB serial devices are attached", byIDDir)
		}
		return nil, fmt.Errorf("mesh: reading %s: %w", byIDDir, err)
	}

	var nodes []Node
	for _, e := range entries {
		name := e.Name()
		// e.g. usb-Seeed_Studio_TRACKER_L1_4C5A0A2C4A3FBACB-if00
		if !strings.Contains(name, "TRACKER_L1") {
			continue
		}
		nodes = append(nodes, Node{
			Path:   filepath.Join(byIDDir, name),
			Serial: serialFromByID(name),
		})
	}

	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Serial < nodes[j].Serial })
	return nodes, nil
}

// serialFromByID pulls the serial out of a by-id link name, falling back to
// the whole name if it doesn't have the expected shape.
func serialFromByID(name string) string {
	trimmed := strings.TrimSuffix(name, "-if00")
	if i := strings.LastIndex(trimmed, "_"); i >= 0 && i+1 < len(trimmed) {
		return trimmed[i+1:]
	}
	return name
}

// ResolveDevice turns a device flag into a concrete path. "auto" picks the
// index'th discovered node (0 = first by serial); anything else is used
// as-is, so an explicit /dev/ttyACM0 or a udev symlink still works.
func ResolveDevice(flagValue string, index int, want int) (string, error) {
	if flagValue != "auto" {
		return flagValue, nil
	}

	nodes, err := DiscoverNodes()
	if err != nil {
		return "", err
	}
	if len(nodes) < want {
		return "", fmt.Errorf("mesh: found %d Wio Tracker node(s), need %d: %s\n"+
			"check that both are plugged in and powered - a node that dropped off USB "+
			"will not appear here", len(nodes), want, describe(nodes))
	}
	return nodes[index].Path, nil
}

func describe(nodes []Node) string {
	if len(nodes) == 0 {
		return "none attached"
	}
	var parts []string
	for _, n := range nodes {
		parts = append(parts, n.Serial)
	}
	return strings.Join(parts, ", ")
}
