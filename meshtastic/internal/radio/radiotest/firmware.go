// Package radiotest is a fake Meshtastic node for tests, modelled on the firmware's AdminModule: set_channel changes RAM and, unless an edit
// transaction is open, flash too; commit_edit_settings saves everything and reboots; a reboot reloads RAM from flash and drops the serial link
package radiotest

import (
	"bufio"
	"io"
	"net"
	"sync"

	"meshtastic_qkd/meshtastic/internal/pb"
)

type Firmware struct {
	NodeNum uint32

	// RebootOnFlashWrite models the nRF52 crash the project saw: every flash write takes the radio down
	RebootOnFlashWrite bool

	// Config holds extra raw Config messages sent in every config dump, e.g. Bluetooth or security settings
	Config [][]byte

	// Air receives every broadcast on the probe port
	Air func(from uint32, channel uint32, payload []byte)

	mu          sync.Mutex
	ram, flash  map[int32][]byte
	txOpen      bool
	flashWrites int
	reboots     int
	conn        net.Conn
	wmu         sync.Mutex
	Seen        []uint64 // raw get_channel_request values, to check the index+1 encoding
}

func New(node uint32, channels map[int32][]byte) *Firmware {
	f := &Firmware{NodeNum: node, ram: map[int32][]byte{}, flash: map[int32][]byte{}}
	for i, c := range channels {
		f.ram[i] = c
		f.flash[i] = c
	}
	return f
}

// Channel builds a raw Channel the way the firmware stores it
func Channel(index int32, role int32, psk []byte, name string, extra ...pb.Field) []byte {
	s := pb.NewWriter()
	for _, e := range extra {
		s.Field(e)
	}
	s.Bytes(2, psk)
	if name != "" {
		s.Bytes(3, []byte(name))
	}
	return pb.NewWriter().Varint(1, uint64(index)).Bytes(2, s.Out()).Varint(3, uint64(role)).Out()
}

// Connect plugs the radio in and returns the host side of its serial port
func (f *Firmware) Connect() net.Conn {
	host, dev := net.Pipe()
	f.mu.Lock()
	f.conn = dev
	f.mu.Unlock()
	go f.serve(dev)
	return host
}

// Reboot drops the serial link and reloads RAM from flash, the edit transaction is gone with it
func (f *Firmware) Reboot() {
	f.mu.Lock()
	f.reboots++
	f.txOpen = false
	f.ram = map[int32][]byte{}
	for i, c := range f.flash {
		f.ram[i] = c
	}
	c := f.conn
	f.conn = nil
	f.mu.Unlock()
	if c != nil {
		c.Close()
	}
}

// Unplug drops the serial link while the radio stays powered, as on battery: RAM and the edit transaction survive
func (f *Firmware) Unplug() {
	f.mu.Lock()
	c := f.conn
	f.conn = nil
	f.mu.Unlock()
	if c != nil {
		c.Close()
	}
}

func (f *Firmware) RAM(i int32) []byte   { f.mu.Lock(); defer f.mu.Unlock(); return f.ram[i] }
func (f *Firmware) Flash(i int32) []byte { f.mu.Lock(); defer f.mu.Unlock(); return f.flash[i] }
func (f *Firmware) FlashWrites() int     { f.mu.Lock(); defer f.mu.Unlock(); return f.flashWrites }
func (f *Firmware) Reboots() int         { f.mu.Lock(); defer f.mu.Unlock(); return f.reboots }
func (f *Firmware) TxOpen() bool         { f.mu.Lock(); defer f.mu.Unlock(); return f.txOpen }

// PSK extracts the key from a raw Channel
func PSK(raw []byte) []byte {
	fields, _ := pb.Parse(raw)
	s, _ := pb.First(fields, 2)
	inner, _ := pb.Parse(s.B)
	k, _ := pb.First(inner, 2)
	return k.B
}

// Deliver hands the host a probe packet as if heard over the air on channel
func (f *Firmware) Deliver(from uint32, channel uint32, payload []byte) {
	data := pb.NewWriter().Varint(1, 300).Bytes(2, payload).Out()
	pkt := pb.NewWriter().Fixed32(1, from).Fixed32(2, 0xFFFFFFFF).Varint(3, uint64(channel)).Bytes(4, data).Fixed32(6, 77).Out()
	f.send(pb.NewWriter().Bytes(2, pkt).Out())
}

func (f *Firmware) send(payload []byte) {
	f.mu.Lock()
	c := f.conn
	f.mu.Unlock()
	if c == nil {
		return
	}
	frame := append([]byte{0x94, 0xC3, byte(len(payload) >> 8), byte(len(payload))}, payload...)
	f.wmu.Lock()
	defer f.wmu.Unlock()
	c.Write(frame)
}

func (f *Firmware) serve(c net.Conn) {
	r := bufio.NewReader(c)
	for {
		payload, err := readFrame(r)
		if err != nil {
			return
		}
		fields, err := pb.Parse(payload)
		if err != nil {
			continue
		}
		for _, fl := range fields {
			switch fl.Num {
			case 3:
				f.dump(uint32(fl.U))
			case 1:
				f.packet(fl.B)
			}
		}
	}
}

func readFrame(r *bufio.Reader) ([]byte, error) {
	for {
		b, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		if b != 0x94 {
			continue
		}
		if b, err = r.ReadByte(); err != nil {
			return nil, err
		}
		if b != 0xC3 {
			continue
		}
		var l [2]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return nil, err
		}
		buf := make([]byte, int(l[0])<<8|int(l[1]))
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		return buf, nil
	}
}

func (f *Firmware) dump(nonce uint32) {
	f.send(pb.NewWriter().Varint(1, 1).Bytes(3, pb.NewWriter().Varint(1, uint64(f.NodeNum)).Varint(8, uint64(f.Reboots())).Bytes(13, []byte("seeed_wio_tracker_L1")).Out()).Out())
	f.send(pb.NewWriter().Bytes(13, pb.NewWriter().Bytes(1, []byte("2.6.11.test")).Out()).Out())
	for i := int32(0); i < 8; i++ {
		raw := f.RAM(i)
		if raw == nil {
			raw = Channel(i, 0, nil, "")
		}
		f.send(pb.NewWriter().Bytes(10, raw).Out())
	}
	lora := pb.NewWriter().Bool(1, true).Varint(2, 0).Varint(7, 3).Bool(9, true).Out()
	f.send(pb.NewWriter().Bytes(5, pb.NewWriter().Bytes(6, lora).Out()).Out())
	for _, c := range f.Config {
		f.send(pb.NewWriter().Bytes(5, c).Out())
	}
	f.send(pb.NewWriter().Varint(7, uint64(nonce)).Out())
}

func (f *Firmware) packet(raw []byte) {
	fields, err := pb.Parse(raw)
	if err != nil {
		return
	}
	to, _ := pb.First(fields, 2)
	id, _ := pb.First(fields, 6)
	ch, _ := pb.First(fields, 3)
	dec, ok := pb.First(fields, 4)
	if !ok {
		return
	}
	data, _ := pb.Parse(dec.B)
	port, _ := pb.First(data, 1)
	body, _ := pb.First(data, 2)
	wantResp, _ := pb.First(data, 3)

	if port.U == 300 && uint32(to.U) == 0xFFFFFFFF {
		if f.Air != nil {
			f.Air(f.NodeNum, uint32(ch.U), body.B)
		}
		return
	}
	if port.U != 6 || uint32(to.U) != f.NodeNum {
		return
	}
	admin, _ := pb.Parse(body.B)
	for _, a := range admin {
		switch a.Num {
		case 1: // get_channel_request, index + 1
			f.mu.Lock()
			f.Seen = append(f.Seen, a.U)
			c := f.ram[int32(a.U)-1]
			f.mu.Unlock()
			if c == nil {
				c = Channel(int32(a.U)-1, 0, nil, "")
			}
			f.reply(uint32(id.U), 6, pb.NewWriter().Bytes(2, c).Out())
		case 33: // set_channel
			cf, _ := pb.Parse(a.B)
			idx, _ := pb.First(cf, 1)
			f.mu.Lock()
			f.ram[int32(idx.U)] = a.B
			wrote := !f.txOpen
			if wrote {
				f.flash[int32(idx.U)] = a.B
				f.flashWrites++
			}
			f.mu.Unlock()
			if wantResp.Bool() {
				f.ack(uint32(id.U))
			}
			if wrote && f.RebootOnFlashWrite {
				f.Reboot()
			}
		case 64:
			f.mu.Lock()
			f.txOpen = true
			f.mu.Unlock()
			f.ack(uint32(id.U))
		case 65:
			f.mu.Lock()
			f.txOpen = false
			for i, c := range f.ram {
				f.flash[i] = c
			}
			f.flashWrites++
			f.mu.Unlock()
			f.ack(uint32(id.U))
			f.Reboot()
		}
	}
}

func (f *Firmware) ack(requestID uint32) {
	f.reply(requestID, 5, pb.NewWriter().Varint(3, 0).Out())
}

func (f *Firmware) reply(requestID uint32, port uint64, payload []byte) {
	data := pb.NewWriter().Varint(1, port).Bytes(2, payload).Fixed32(6, requestID).Out()
	pkt := pb.NewWriter().Fixed32(1, f.NodeNum).Fixed32(2, f.NodeNum).Bytes(4, data).Fixed32(6, requestID+1000).Out()
	f.send(pb.NewWriter().Bytes(2, pkt).Out())
}
