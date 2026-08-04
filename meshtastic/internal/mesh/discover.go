package mesh

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// byIDDir holds one symlink per USB serial device, named after the device itself, so the name survives replugging and re-enumeration
const byIDDir = "/dev/serial/by-id"

type Node struct {
	Path   string // stable by-id path, not /dev/ttyACMn
	Serial string
}

// DiscoverNodes lists attached Wio Trackers sorted by serial, so the same radio always lands in the same position whatever order they were plugged in
func DiscoverNodes() ([]Node, error) {
	entries, err := os.ReadDir(byIDDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("mesh: %s does not exist --> no USB serial devices are attached", byIDDir)
		}
		return nil, fmt.Errorf("mesh: reading %s: %w", byIDDir, err)
	}

	var nodes []Node
	for _, e := range entries {
		name := e.Name() // usb-Seeed_Studio_TRACKER_L1_4C5A0A2C4A3FBACB-if00
		if !strings.Contains(name, "TRACKER_L1") {
			continue
		}
		nodes = append(nodes, Node{
			Path:   filepath.Join(byIDDir, name),
			Serial: SerialFromPath(name),
		})
	}

	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Serial < nodes[j].Serial })
	return nodes, nil
}

// SerialFromPath extracts the USB serial from a by-id path or name, and falls back to the base name for anything else
func SerialFromPath(devicePath string) string {
	name := filepath.Base(devicePath)
	trimmed := strings.TrimSuffix(name, "-if00")
	if i := strings.LastIndex(trimmed, "_"); i >= 0 && i+1 < len(trimmed) {
		return trimmed[i+1:]
	}
	return name
}

// ResolveDevice picks the index discovered node when flagValue is "auto", otherwise passes the value through so udev symlinks still work
func ResolveDevice(flagValue string, index int, want int) (string, error) {
	if flagValue != "auto" {
		return flagValue, nil
	}

	nodes, err := DiscoverNodes()
	if err != nil {
		return "", err
	}
	if len(nodes) < want {
		return "", fmt.Errorf("mesh: found %d Wio Tracker node(s), need %d (%s), check both are plugged in and powered",
			len(nodes), want, describe(nodes))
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
