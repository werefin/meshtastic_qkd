// Package meshadmin builds and parses Meshtastic's AdminMessage protobuf
// chain, specifically the get_channel/set_channel exchange used to push a
// QKD-derived key directly into a Meshtastic channel's PSK (pre-shared
// key), instead of (or alongside) doing AES-GCM in software over a
// private port number.
//
// Field numbers below are taken directly from meshtastic/protobufs
// (admin.proto, channel.proto, mesh.proto), not guessed:
//
//	ToRadio.want_config_id      = 3  (uint32)
//	FromRadio.my_info           = 3  (MyNodeInfo)
//	MyNodeInfo.my_node_num      = 1  (uint32)
//	AdminMessage.get_channel_request  = 1   (uint32, channel index)
//	AdminMessage.get_channel_response = 2   (Channel)
//	AdminMessage.set_channel          = 33  (Channel)
//	AdminMessage.session_passkey      = 101 (bytes - required on set_x, expires 300s)
//	Channel.index    = 1 (int32)
//	Channel.settings = 2 (ChannelSettings)
//	Channel.role     = 3 (enum: 0=DISABLED, 1=PRIMARY, 2=SECONDARY)
//	ChannelSettings.psk  = 2 (bytes - must be 0, 16, or 32 bytes)
//	ChannelSettings.name = 3 (string)
package meshadmin

import (
	"fmt"

	"kms-go/internal/pbwire"
)

// PortNumAdmin is meshtastic/portnums.proto's ADMIN_APP.
const PortNumAdmin = 6

const (
	channelRolePrimary   = 1
	channelRoleSecondary = 2
)

// BuildWantConfig builds a ToRadio{want_config_id} - the standard handshake
// a client sends right after connecting, which makes the node reply with
// (among other things) a MyNodeInfo containing its own node number. That
// node number is what admin messages must be addressed "to".
func BuildWantConfig(nonce uint32) []byte {
	w := pbwire.NewWriter()
	w.VarintField(3, uint64(nonce)) // ToRadio.want_config_id
	return w.Bytes()
}

// ParseMyNodeInfo checks a raw FromRadio frame for FromRadio.my_info and
// returns its my_node_num if present. Unlike ciphertext/admin traffic,
// MyNodeInfo isn't wrapped in a MeshPacket - it's a top-level FromRadio field.
func ParseMyNodeInfo(fromRadioFrame []byte) (nodeNum uint32, ok bool) {
	fields, err := pbwire.Parse(fromRadioFrame)
	if err != nil {
		return 0, false
	}
	myInfoField, found := pbwire.First(fields, 3) // FromRadio.my_info
	if !found || myInfoField.Type != pbwire.WireBytes {
		return 0, false
	}
	innerFields, err := pbwire.Parse(myInfoField.Raw)
	if err != nil {
		return 0, false
	}
	nodeNumField, found := pbwire.First(innerFields, 1) // MyNodeInfo.my_node_num
	if !found {
		return 0, false
	}
	return uint32(nodeNumField.AsVarint()), true
}

// buildAdminData wraps an AdminMessage body in Data{portnum: ADMIN_APP}.
func buildAdminData(adminMessageBody []byte) []byte {
	w := pbwire.NewWriter()
	w.VarintField(1, PortNumAdmin) // Data.portnum
	w.BytesField(2, adminMessageBody)
	return w.Bytes()
}

// BuildGetChannelRequest builds the Data payload for an AdminMessage asking
// the locally-connected node for its current settings on the given channel
// index. Pass the resulting bytes as the payload to Bridge.Send(PortNumAdmin, ...).
func BuildGetChannelRequest(channelIndex uint32) []byte {
	admin := pbwire.NewWriter()
	admin.VarintField(1, uint64(channelIndex)) // AdminMessage.get_channel_request
	return buildAdminData(admin.Bytes())
}

// AdminResponse holds whatever was extracted from a get_channel_response.
type AdminResponse struct {
	HasChannel     bool
	ChannelIndex   int32
	ChannelRole    int32
	ChannelPSK     []byte
	ChannelName    string
	SessionPasskey []byte // required to echo back on the following set_channel
}

// ParseAdminResponse parses a Data payload (already extracted from a
// MeshPacket.decoded field with portnum == PortNumAdmin) as an AdminMessage
// and pulls out the get_channel_response + session_passkey, if present.
func ParseAdminResponse(dataPayload []byte) (AdminResponse, error) {
	var resp AdminResponse

	fields, err := pbwire.Parse(dataPayload)
	if err != nil {
		return resp, fmt.Errorf("meshadmin: parsing AdminMessage: %w", err)
	}

	if passkey, found := pbwire.First(fields, 101); found { // session_passkey
		resp.SessionPasskey = passkey.Raw
	}

	channelField, found := pbwire.First(fields, 2) // get_channel_response
	if !found {
		return resp, nil // not a channel response (could be some other admin reply) - not an error
	}

	channelFields, err := pbwire.Parse(channelField.Raw)
	if err != nil {
		return resp, fmt.Errorf("meshadmin: parsing embedded Channel: %w", err)
	}
	resp.HasChannel = true

	if idx, found := pbwire.First(channelFields, 1); found { // Channel.index
		resp.ChannelIndex = int32(idx.AsVarint())
	}
	if role, found := pbwire.First(channelFields, 3); found { // Channel.role
		resp.ChannelRole = int32(role.AsVarint())
	}
	if settingsField, found := pbwire.First(channelFields, 2); found { // Channel.settings
		settingsFields, err := pbwire.Parse(settingsField.Raw)
		if err != nil {
			return resp, fmt.Errorf("meshadmin: parsing embedded ChannelSettings: %w", err)
		}
		if psk, found := pbwire.First(settingsFields, 2); found { // ChannelSettings.psk
			resp.ChannelPSK = psk.Raw
		}
		if name, found := pbwire.First(settingsFields, 3); found { // ChannelSettings.name
			resp.ChannelName = string(name.Raw)
		}
	}

	return resp, nil
}

// BuildSetChannelPSK builds the Data payload for an AdminMessage that sets
// a channel's PSK to a QKD-derived key. psk must be exactly 16 bytes
// (AES128) or 32 bytes (AES256) per ChannelSettings' documented constraint;
// our ETSI 014 keys are 32 bytes, so this always uses AES256.
// sessionPasskey MUST be the one just received from a prior
// get_channel_response (valid for 300 seconds) - Meshtastic firmware
// rejects set_x admin commands without a fresh, matching passkey.
func BuildSetChannelPSK(channelIndex int32, psk []byte, channelName string, keepRole int32, sessionPasskey []byte) ([]byte, error) {
	if len(psk) != 16 && len(psk) != 32 {
		return nil, fmt.Errorf("meshadmin: psk must be 16 or 32 bytes (AES128/AES256), got %d", len(psk))
	}
	if len(sessionPasskey) == 0 {
		return nil, fmt.Errorf("meshadmin: sessionPasskey is required for set_channel (get one via get_channel_request first)")
	}
	if keepRole == 0 {
		keepRole = channelRolePrimary
	}

	settings := pbwire.NewWriter()
	settings.BytesField(2, psk) // ChannelSettings.psk
	if channelName != "" {
		settings.BytesField(3, []byte(channelName)) // ChannelSettings.name
	}

	channel := pbwire.NewWriter()
	channel.VarintField(1, uint64(uint32(channelIndex))) // Channel.index
	channel.BytesField(2, settings.Bytes())              // Channel.settings
	channel.VarintField(3, uint64(keepRole))             // Channel.role

	admin := pbwire.NewWriter()
	admin.BytesField(33, channel.Bytes()) // AdminMessage.set_channel
	admin.BytesField(101, sessionPasskey) // AdminMessage.session_passkey

	return buildAdminData(admin.Bytes()), nil
}
