package link

import (
	"encoding/json"
	"os"
	"time"

	"meshtastic_qkd/internal/agentproto"
	"meshtastic_qkd/internal/logx"
)

// Status is what qkdkms status shows; it holds key_IDs and check values, never key material
type Status struct {
	Role         string     `json:"role"`
	Updated      time.Time  `json:"updated"`
	Epoch        uint32     `json:"epoch"`
	KeyID        string     `json:"key_id,omitempty"`
	KeyFP        string     `json:"key_check_value,omitempty"`
	AppKeyID     string     `json:"app_key_id,omitempty"`
	ActivatedAt  *time.Time `json:"activated_at,omitempty"`
	Parked       bool       `json:"parked"`
	NextRotation *time.Time `json:"next_rotation,omitempty"`
	LastOK       *time.Time `json:"last_ok,omitempty"`
	LastError    string     `json:"last_error,omitempty"`
	Rotations    uint64     `json:"rotations"`
	Failures     uint64     `json:"failures"`

	Peer struct {
		Node      string     `json:"node,omitempty"`
		LastHeard *time.Time `json:"last_heard,omitempty"`
		InStep    bool       `json:"in_step"` // last rotation confirmed over the air under the new key
	} `json:"peer"`

	KMS struct {
		StoredKeys int    `json:"stored_keys"`
		LastError  string `json:"last_error,omitempty"`
	} `json:"kms"`

	Radio *agentproto.RadioInfo `json:"radio,omitempty"`
	Last  string                `json:"last_radio_event,omitempty"`
}

func (n *Node) heard(from uint32) {
	now := time.Now()
	n.mu.Lock()
	n.status.Peer.Node, n.status.Peer.LastHeard = nodeName(from), &now
	n.mu.Unlock()
}

func (n *Node) setNext(t time.Time) {
	n.mu.Lock()
	n.status.NextRotation = &t
	n.mu.Unlock()
	n.writeStatus()
}

func (n *Node) setKMSError(err error) {
	n.mu.Lock()
	n.status.KMS.LastError = logx.Clean(err.Error())
	n.mu.Unlock()
}

func (n *Node) fail(err error) {
	n.mu.Lock()
	n.status.Failures++
	n.status.LastError = logx.Clean(err.Error())
	n.mu.Unlock()
	n.writeStatus()
}

func (n *Node) ok(inStep bool) {
	now := time.Now()
	n.mu.Lock()
	n.status.Rotations++
	n.status.LastOK = &now
	n.status.LastError = ""
	n.status.Peer.InStep = inStep
	n.mu.Unlock()
	n.writeStatus()
}

// RadioEvent records radio agent events in the status, the agent logs them itself
func (n *Node) RadioEvent(ev agentproto.Event) {
	n.mu.Lock()
	if ev.Radio != nil {
		n.status.Radio = ev.Radio
	}
	n.status.Last = ev.Ev
	if ev.Detail != "" {
		n.status.Last += ": " + ev.Detail
	} else if ev.Err != "" {
		n.status.Last += ": " + ev.Err
	}
	n.mu.Unlock()
	n.writeStatus()
}

func (n *Node) writeStatus() {
	if n.opt.StatusFile == "" {
		return
	}
	n.mu.Lock()
	n.status.Updated = time.Now()
	if ri := n.radio.Info(); ri != nil {
		n.status.Radio = ri
	}
	b, err := json.MarshalIndent(n.status, "", "  ")
	n.mu.Unlock()
	if err == nil {
		writeFile(n.opt.StatusFile, append(b, '\n'))
	}
}

func writeJSON(path string, v any) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err == nil {
		writeFile(path, append(b, '\n'))
	}
}

func writeFile(path string, b []byte) {
	tmp := path + ".tmp"
	if os.WriteFile(tmp, b, 0o640) == nil {
		os.Rename(tmp, path)
	}
}
