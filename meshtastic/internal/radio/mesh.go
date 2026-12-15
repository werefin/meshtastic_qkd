package radio

import (
	"fmt"

	"meshtastic_qkd/meshtastic/internal/pb"
)

// Field numbers from meshtastic/protobufs (admin, mesh, channel, config, portnums .proto), checked against master

const (
	PortText    = 1   // TEXT_MESSAGE_APP: plain channel text, what the Meshtastic phone app sends
	PortRouting = 5   // ROUTING_APP: ACKs and NAKs
	PortAdmin   = 6   // ADMIN_APP
	PortQKD     = 300 // private range 256-511: coordination between the two Pis
	PortApp     = 256 // PRIVATE_APP: application messages, AES-256-GCM under the application QKD key

	Broadcast = 0xFFFFFFFF

	// SPECIAL_NONCE_ONLY_CONFIG in PhoneAPI.h: the config dump without the node database, faster on a busy mesh; older firmware treats it as a normal nonce
	nonceOnlyConfig = 69420
)

const (
	RoleDisabled  = 0
	RolePrimary   = 1
	RoleSecondary = 2
)

// ToRadio
const (
	toRadioPacket     = 1
	toRadioWantConfig = 3
	toRadioDisconnect = 4
	toRadioHeartbeat  = 7
)

// FromRadio
const (
	fromRadioPacket         = 2
	fromRadioMyInfo         = 3
	fromRadioConfig         = 5
	fromRadioConfigComplete = 7
	fromRadioRebooted       = 8
	fromRadioChannel        = 10
	fromRadioMetadata       = 13
)

// AdminMessage
const (
	adminGetChannelRequest  = 1 // uint32, channel index + 1
	adminGetChannelResponse = 2
	adminSetChannel         = 33
	adminBeginEditSettings  = 64
	adminCommitEditSettings = 65
)

// Channel is one channel slot, Settings kept raw so a rewrite changes only the PSK
type Channel struct {
	Index    int32
	Role     int32
	Settings []byte
	PSK      []byte
	Name     string
}

func parseChannel(raw []byte) (Channel, error) {
	var c Channel
	fields, err := pb.Parse(raw)
	if err != nil {
		return c, fmt.Errorf("radio: parsing Channel: %w", err)
	}
	for _, f := range fields {
		switch f.Num {
		case 1:
			c.Index = int32(f.U)
		case 2:
			c.Settings = f.B
		case 3:
			c.Role = int32(f.U)
		}
	}
	settings, err := pb.Parse(c.Settings)
	if err != nil {
		return c, fmt.Errorf("radio: parsing ChannelSettings: %w", err)
	}
	for _, f := range settings {
		switch f.Num {
		case 2:
			c.PSK = f.B
		case 3:
			c.Name = string(f.B)
		}
	}
	return c, nil
}

// Rewrite returns the Channel encoding for set_channel: ChannelSettings fields kept byte for byte (module_settings, fields this code has never
// heard of) except psk, name when one is given, and uplink/downlink, forced off --> a QKD channel must never be bridged to an MQTT broker
func (c Channel) Rewrite(psk []byte, name string, role int32) ([]byte, error) {
	if len(psk) != 16 && len(psk) != 32 {
		return nil, fmt.Errorf("radio: PSK must be 16 or 32 bytes, got %d", len(psk))
	}
	old, err := pb.Parse(c.Settings)
	if err != nil {
		return nil, fmt.Errorf("radio: parsing ChannelSettings: %w", err)
	}
	s := pb.NewWriter()
	for _, f := range old {
		switch {
		case f.Num == 2, f.Num == 3 && name != "", f.Num == 5, f.Num == 6:
			continue
		}
		s.Field(f)
	}
	s.Bytes(2, psk)
	if name != "" {
		s.Bytes(3, []byte(name))
	}
	s.Bool(5, false) // uplink_enabled
	s.Bool(6, false) // downlink_enabled
	return pb.NewWriter().
		Varint(1, uint64(uint32(c.Index))).
		Bytes(2, s.Out()).
		Varint(3, uint64(role)).
		Out(), nil
}

// disabledChannel is an empty, disabled slot, used to scrub a secondary channel out of flash
func disabledChannel(index int32) []byte {
	return pb.NewWriter().Varint(1, uint64(uint32(index))).Bytes(2, nil).Varint(3, RoleDisabled).Out()
}

// Outgoing

func encodeData(port uint64, payload []byte, wantResponse bool) []byte {
	w := pb.NewWriter().Varint(1, port).Bytes(2, payload)
	if wantResponse {
		w.Bool(3, true)
	}
	return w.Out()
}

// encodeMeshPacket leaves from unset, the firmware fills it in; id and hop_limit are always set, as the reference client does
func encodeMeshPacket(to, channel, id, hopLimit uint32, data []byte) []byte {
	return pb.NewWriter().
		Fixed32(2, to).
		Varint(3, uint64(channel)).
		Bytes(4, data).
		Fixed32(6, id).
		Varint(9, uint64(hopLimit)).
		Out()
}

func toRadioWithPacket(packet []byte) []byte {
	return pb.NewWriter().Bytes(toRadioPacket, packet).Out()
}

// Incoming

type packet struct {
	from, to  uint32
	channel   uint32
	id        uint32
	decoded   bool
	port      uint64
	payload   []byte
	requestID uint32
}

type myInfo struct {
	nodeNum     uint32
	rebootCount uint32
	pioEnv      string
}

type fromRadio struct {
	kind     int
	packet   packet
	myInfo   myInfo
	inner    []byte // raw Channel, Config or DeviceMetadata
	nonce    uint32
	rebooted bool
}

func parseFromRadio(buf []byte) (fromRadio, error) {
	var fr fromRadio
	fields, err := pb.Parse(buf)
	if err != nil {
		return fr, err
	}
	for _, f := range fields {
		switch f.Num {
		case fromRadioPacket:
			fr.kind = f.Num
			fr.packet, err = parsePacket(f.B)
		case fromRadioMyInfo:
			fr.kind = f.Num
			fr.myInfo, err = parseMyInfo(f.B)
		case fromRadioConfig, fromRadioChannel, fromRadioMetadata:
			fr.kind = f.Num
			fr.inner = f.B
		case fromRadioConfigComplete:
			fr.kind = f.Num
			fr.nonce = uint32(f.U)
		case fromRadioRebooted:
			fr.kind = f.Num
			fr.rebooted = f.Bool()
		}
		if err != nil {
			return fr, err
		}
	}
	return fr, nil
}

func parsePacket(buf []byte) (packet, error) {
	var p packet
	fields, err := pb.Parse(buf)
	if err != nil {
		return p, err
	}
	var data []byte
	for _, f := range fields {
		switch f.Num {
		case 1:
			p.from = uint32(f.U)
		case 2:
			p.to = uint32(f.U)
		case 3:
			p.channel = uint32(f.U)
		case 4:
			p.decoded = true
			data = f.B
		case 6:
			p.id = uint32(f.U)
		}
	}
	if !p.decoded {
		return p, nil // encrypted under a key this radio does not hold
	}
	dfields, err := pb.Parse(data)
	if err != nil {
		return p, err
	}
	for _, f := range dfields {
		switch f.Num {
		case 1:
			p.port = f.U
		case 2:
			p.payload = f.B
		case 6:
			p.requestID = uint32(f.U)
		}
	}
	return p, nil
}

func parseMyInfo(buf []byte) (myInfo, error) {
	var m myInfo
	fields, err := pb.Parse(buf)
	if err != nil {
		return m, err
	}
	for _, f := range fields {
		switch f.Num {
		case 1:
			m.nodeNum = uint32(f.U)
		case 8:
			m.rebootCount = uint32(f.U)
		case 13:
			m.pioEnv = string(f.B)
		}
	}
	return m, nil
}

// LoRa holds the LoRaConfig fields that decide whether two radios can hear each other at all
type LoRa struct {
	UsePreset  bool
	Preset     uint32
	Region     uint32
	ChannelNum uint32 // 0 means the frequency slot is derived from the primary channel's name
	TxEnabled  bool
	Seen       bool
}

// Exposure holds the settings that decide who else can read the channel key out of this radio
type Exposure struct {
	BluetoothSeen    bool
	BluetoothEnabled bool
	BluetoothMode    uint32 // 0 RANDOM_PIN, 1 FIXED_PIN, 2 NO_PIN
	SecuritySeen     bool
	AdminKeys        int  // remote admins holding one of these keys can read every channel over the mesh
	AdminChannel     bool // legacy admin channel: anyone holding that channel's key can administer the node
	IsManaged        bool // local admin is ignored, keys cannot be written
	DebugLogAPI      bool
}

const (
	BluetoothRandomPIN = 0
	BluetoothFixedPIN  = 1
	BluetoothNoPIN     = 2
)

// Problems lists what would leak a key written into this radio, the agent refuses to write while any is present
func (e Exposure) Problems() []string {
	var p []string
	if e.BluetoothEnabled && e.BluetoothMode == BluetoothNoPIN {
		p = append(p, "Bluetooth pairing needs no PIN, anyone in range can read the key: meshtastic --set bluetooth.mode RANDOM_PIN (or bluetooth.enabled false)")
	}
	if e.AdminChannel {
		p = append(p, "legacy admin channel is enabled, its key holders can read the QKD key remotely: meshtastic --set security.admin_channel_enabled false")
	}
	if e.IsManaged {
		p = append(p, "radio is in managed mode, it ignores local admin and cannot be keyed: meshtastic --set security.is_managed false")
	}
	return p
}

// Warnings are exposures that are legitimate but worth stating in a security demo
func (e Exposure) Warnings() []string {
	var w []string
	if e.AdminKeys > 0 {
		w = append(w, fmt.Sprintf("%d remote admin key(s) configured, their holders can read the QKD key over the mesh", e.AdminKeys))
	}
	if e.BluetoothEnabled && e.BluetoothMode == BluetoothFixedPIN {
		w = append(w, "Bluetooth uses a fixed PIN, anyone who knows it can read the key; RANDOM_PIN shows a fresh PIN on the screen")
	}
	if e.BluetoothEnabled {
		w = append(w, "a paired Bluetooth phone receives the channel key in its config download")
	}
	return w
}

func parseExposure(config []byte, e *Exposure) {
	fields, err := pb.Parse(config)
	if err != nil {
		return
	}
	if bt, ok := pb.First(fields, 7); ok { // Config.bluetooth
		e.BluetoothSeen = true
		e.BluetoothEnabled, e.BluetoothMode = false, 0
		inner, _ := pb.Parse(bt.B)
		for _, f := range inner {
			switch f.Num {
			case 1:
				e.BluetoothEnabled = f.Bool()
			case 2:
				e.BluetoothMode = uint32(f.U)
			}
		}
	}
	if sec, ok := pb.First(fields, 8); ok { // Config.security
		e.SecuritySeen = true
		inner, _ := pb.Parse(sec.B)
		for _, f := range inner {
			switch f.Num {
			case 3:
				if len(f.B) > 0 {
					e.AdminKeys++
				}
			case 4:
				e.IsManaged = f.Bool()
			case 6:
				e.DebugLogAPI = f.Bool()
			case 8:
				e.AdminChannel = f.Bool()
			}
		}
	}
}

func parseLoRa(config []byte) (LoRa, bool) {
	fields, err := pb.Parse(config)
	if err != nil {
		return LoRa{}, false
	}
	lf, ok := pb.First(fields, 6) // Config.lora
	if !ok {
		return LoRa{}, false
	}
	inner, err := pb.Parse(lf.B)
	if err != nil {
		return LoRa{}, false
	}
	l := LoRa{Seen: true}
	for _, f := range inner {
		switch f.Num {
		case 1:
			l.UsePreset = f.Bool()
		case 2:
			l.Preset = uint32(f.U)
		case 7:
			l.Region = uint32(f.U)
		case 9:
			l.TxEnabled = f.Bool()
		case 11:
			l.ChannelNum = uint32(f.U)
		}
	}
	return l, true
}

func parseFirmwareVersion(metadata []byte) string {
	fields, err := pb.Parse(metadata)
	if err != nil {
		return ""
	}
	if f, ok := pb.First(fields, 1); ok {
		return string(f.B)
	}
	return ""
}

func parseRoutingError(payload []byte) (code uint64, present bool) {
	fields, err := pb.Parse(payload)
	if err != nil {
		return 0, false
	}
	f, ok := pb.First(fields, 3) // Routing.error_reason
	return f.U, ok
}

func parseAdminChannel(payload []byte) (Channel, bool, error) {
	fields, err := pb.Parse(payload)
	if err != nil {
		return Channel{}, false, err
	}
	f, ok := pb.First(fields, adminGetChannelResponse)
	if !ok {
		return Channel{}, false, nil
	}
	c, err := parseChannel(f.B)
	return c, true, err
}

// Names for logs

var presetNames = map[uint32]string{
	0: "LONG_FAST", 1: "LONG_SLOW", 2: "VERY_LONG_SLOW", 3: "MEDIUM_SLOW", 4: "MEDIUM_FAST", 5: "SHORT_SLOW", 6: "SHORT_FAST",
	7: "LONG_MODERATE", 8: "SHORT_TURBO", 9: "LONG_TURBO",
}

var regionNames = map[uint32]string{0: "UNSET", 1: "US", 2: "EU_433", 3: "EU_868", 4: "CN", 5: "JP"}

var routingErrors = map[uint64]string{
	0: "NONE", 1: "NO_ROUTE", 2: "GOT_NAK", 3: "TIMEOUT", 32: "BAD_REQUEST", 33: "NOT_AUTHORIZED",
	36: "ADMIN_BAD_SESSION_KEY", 37: "ADMIN_PUBLIC_KEY_UNAUTHORIZED",
}

func PresetName(p uint32) string { return nameOr(presetNames, p, "PRESET_%d") }
func RegionName(r uint32) string { return nameOr(regionNames, r, "REGION_%d") }

func nameOr(m map[uint32]string, v uint32, format string) string {
	if n, ok := m[v]; ok {
		return n
	}
	return fmt.Sprintf(format, v)
}

func routingErrorName(code uint64) string {
	if n, ok := routingErrors[code]; ok {
		return n
	}
	return fmt.Sprintf("error %d", code)
}
