// Package agentproto is the line protocol between qkdkms and the qkdradio agent it spawns on the same Pi: one JSON object per line, commands on
// the agent's stdin, events on its stdout --> keys cross only this private pipe, never argv, the environment or a file
package agentproto

// Commands
const (
	CmdPrepare = "prepare" // stage a QKD key and everything needed to write it, write nothing yet
	CmdGo      = "go"      // write the staged key now
	CmdAbort   = "abort"   // drop the staged key
	CmdApply   = "apply"   // set the QKD key to hold and write it now, used after a restart
	CmdPark    = "park"    // replace the QKD key with a random one nobody has: fail closed
	CmdControl = "control" // set the control channel key, the channel the two Pis use to agree on keys
	CmdSend    = "send"    // broadcast on the QKD or control channel: coordination, application, or plain channel text
	CmdInfo    = "info"
)

// Slots
const (
	SlotQKD     = "qkd"
	SlotControl = "control"
)

// Events; replies carry the command's ID, the rest have ID 0
const (
	EvReply        = "reply"
	EvConnected    = "connected"
	EvDisconnected = "disconnected"
	EvRestored     = "restored" // the held key was written back after a reconnect or radio reboot
	EvSettled      = "settled"  // verdict some seconds after a write: did the radio keep the key and stay up
	EvRx           = "rx"       // a coordination, application or channel text message heard over the air
)

type Command struct {
	Cmd     string `json:"cmd"`
	ID      uint64 `json:"id"`
	Key     []byte `json:"key,omitempty"`
	KeyID   string `json:"key_id,omitempty"`
	Epoch   uint64 `json:"epoch,omitempty"`
	Slot    string `json:"slot,omitempty"`
	Port    uint32 `json:"port,omitempty"` // send: 300 coordination (default), 256 application, 1 channel text
	Payload []byte `json:"payload,omitempty"`
}

type Event struct {
	Ev      string     `json:"ev"`
	ID      uint64     `json:"id,omitempty"`
	OK      bool       `json:"ok"`
	Err     string     `json:"err,omitempty"`
	Detail  string     `json:"detail,omitempty"`
	KeyID   string     `json:"key_id,omitempty"`
	KeyFP   string     `json:"key_fp,omitempty"`
	Radio   *RadioInfo `json:"radio,omitempty"`
	Slot    string     `json:"slot,omitempty"`
	From    uint32     `json:"from,omitempty"`
	Port    uint32     `json:"port,omitempty"`
	Payload []byte     `json:"payload,omitempty"`
}

// RadioInfo describes the radio with no key material, only check values
type RadioInfo struct {
	Device      string   `json:"device"`
	Node        string   `json:"node"`
	NodeNum     uint32   `json:"node_num"`
	Firmware    string   `json:"firmware,omitempty"`
	Hardware    string   `json:"hardware,omitempty"`
	RebootCount uint32   `json:"reboot_count,omitempty"`
	Region      string   `json:"region"`
	Preset      string   `json:"preset"`
	UsePreset   bool     `json:"use_preset"`
	LoRaSlot    uint32   `json:"lora_channel_num"`
	PrimaryName string   `json:"primary_name"`
	Channel     int32    `json:"channel"`
	ChannelName string   `json:"channel_name"`
	Control     int32    `json:"control_channel"`
	KeyFP       string   `json:"key_fp,omitempty"`
	Storage     string   `json:"storage"`
	Bluetooth   string   `json:"bluetooth"`
	Problems    []string `json:"problems,omitempty"` // each one would leak the key, the agent refuses to key the radio
	Warnings    []string `json:"warnings,omitempty"`
}
