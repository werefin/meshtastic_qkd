package meshadmin

import (
	"fmt"
	"time"

	"kms-go/internal/meshtastic"
)

// Session manages the get_channel/set_channel admin handshake against one
// locally-connected Meshtastic node
type Session struct {
	bridge      *meshtastic.Bridge
	nodeNumCh   chan uint32
	adminRespCh chan []byte
	nodeNum     uint32
	haveNodeNum bool
}

func NewSession(bridge *meshtastic.Bridge) *Session {
	return &Session{
		bridge:      bridge,
		nodeNumCh:   make(chan uint32, 4),
		adminRespCh: make(chan []byte, 4),
	}
}

// HandleOtherFrame should be called from ReceiveLoop's onOtherFrame callback
// with every frame that wasn't a decodable Data packet
func (s *Session) HandleOtherFrame(frame []byte) {
	if nodeNum, ok := ParseMyNodeInfo(frame); ok {
		select {
		case s.nodeNumCh <- nodeNum:
		default: // channel full - fine, we only need the most recent one
		}
	}
}

// HandlePacket should be called from ReceiveLoop's onPacket callback for
// every packet
func (s *Session) HandlePacket(portNum uint64, payload []byte) bool {
	if portNum != PortNumAdmin {
		return false
	}
	select {
	case s.adminRespCh <- payload:
	default:
	}
	return true
}

// PushChannelPSK runs the full handshake and installs psk (16 or 32 bytes) as
// the given channel's pre-shared key: want_config (to learn our own node
func (s *Session) PushChannelPSK(channelIndex uint32, psk []byte, channelName string, timeout time.Duration) error {
	nodeNum, err := s.ensureNodeNum(timeout)
	if err != nil {
		return fmt.Errorf("meshadmin: learning local node number: %w", err)
	}

	getReq := BuildGetChannelRequest(channelIndex)
	if err := s.bridge.SendTo(nodeNum, PortNumAdmin, getReq); err != nil {
		return fmt.Errorf("meshadmin: sending get_channel_request: %w", err)
	}

	resp, err := s.waitForChannelResponse(channelIndex, timeout)
	if err != nil {
		return fmt.Errorf("meshadmin: waiting for get_channel_response: %w", err)
	}
	if len(resp.SessionPasskey) == 0 {
		return fmt.Errorf("meshadmin: get_channel_response had no session_passkey - can't proceed with set_channel")
	}

	setPayload, err := BuildSetChannelPSK(int32(channelIndex), psk, channelName, resp.ChannelRole, resp.SessionPasskey)
	if err != nil {
		return fmt.Errorf("meshadmin: building set_channel: %w", err)
	}
	if err := s.bridge.SendTo(nodeNum, PortNumAdmin, setPayload); err != nil {
		return fmt.Errorf("meshadmin: sending set_channel: %w", err)
	}

	// Meshtastic firmware doesn't reliably ack set_channel with a distinct
	// confirmation message in all versions, so we don't block waiting for one
	return nil
}

func (s *Session) ensureNodeNum(timeout time.Duration) (uint32, error) {
	if s.haveNodeNum {
		return s.nodeNum, nil
	}

	nonce := uint32(time.Now().UnixNano())
	if err := s.bridge.SendRawToRadio(BuildWantConfig(nonce)); err != nil {
		return 0, fmt.Errorf("sending want_config_id: %w", err)
	}

	select {
	case nodeNum := <-s.nodeNumCh:
		s.nodeNum = nodeNum
		s.haveNodeNum = true
		return nodeNum, nil
	case <-time.After(timeout):
		return 0, fmt.Errorf("timed out waiting for MyNodeInfo after want_config_id")
	}
}

func (s *Session) waitForChannelResponse(channelIndex uint32, timeout time.Duration) (AdminResponse, error) {
	deadline := time.After(timeout)
	for {
		select {
		case payload := <-s.adminRespCh:
			resp, err := ParseAdminResponse(payload)
			if err != nil {
				continue // not parseable as an AdminMessage we understand - keep waiting
			}
			if resp.HasChannel && uint32(resp.ChannelIndex) == channelIndex {
				return resp, nil
			}
			// Some other admin response arrived first (rare on serial, but
			// possible if something else on this link uses ADMIN_APP) - keep
		case <-deadline:
			return AdminResponse{}, fmt.Errorf("timed out waiting for get_channel_response for channel %d", channelIndex)
		}
	}
}
