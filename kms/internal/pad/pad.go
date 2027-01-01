// Package pad is a one-time pad key source behind ETSI GS QKD 014: both Pis hold a copy of one true random pad, master's KME
// hands out its next unused keys, slave's KME serves those same keys by key_ID, and every key is wiped once used
package pad

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	magic     = "QKDPAD01"
	HeaderLen = 4096
	KeyBytes  = 32 // one key, 256 bits
	maxSAE    = 64
	maxKeys   = 1 << 56 // key_ID carries 56 bits of index
)

// Header is what both copies share: pad ID, number of keys, SAE that draws keys (master) and SAE that only fetches them (slave)
type Header struct {
	ID     [8]byte
	Keys   uint64
	Master string
	Slave  string
}

func (h Header) IDString() string { return hex.EncodeToString(h.ID[:]) }

func (h Header) marshal() ([]byte, error) {
	if h.Master == "" || h.Slave == "" || h.Master == h.Slave || len(h.Master) > maxSAE || len(h.Slave) > maxSAE {
		return nil, errors.New("pad: master and slave SAE IDs must differ, 1 to 64 characters each")
	}
	if h.Keys == 0 || h.Keys > maxKeys {
		return nil, errors.New("pad: key count out of range")
	}
	b := make([]byte, HeaderLen)
	copy(b, magic)
	copy(b[8:], h.ID[:])
	binary.BigEndian.PutUint64(b[16:], h.Keys)
	b[24] = byte(len(h.Master))
	copy(b[25:], h.Master)
	b[25+maxSAE] = byte(len(h.Slave))
	copy(b[26+maxSAE:], h.Slave)
	return b, nil
}

func parseHeader(b []byte) (Header, error) {
	var h Header
	if len(b) < HeaderLen || string(b[:8]) != magic {
		return h, errors.New("pad: not a pad file")
	}
	copy(h.ID[:], b[8:16])
	h.Keys = binary.BigEndian.Uint64(b[16:])
	ml, sl := int(b[24]), int(b[25+maxSAE])
	if ml == 0 || ml > maxSAE || sl == 0 || sl > maxSAE || h.Keys == 0 || h.Keys > maxKeys {
		return h, errors.New("pad: damaged header")
	}
	h.Master = string(b[25 : 25+ml])
	h.Slave = string(b[26+maxSAE : 26+maxSAE+sl])
	return h, nil
}

// File is an open pad: header plus Keys keys of KeyBytes each, a used key is all zeros
type File struct {
	f *os.File
	Header
}

func Open(path string) (*File, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	b := make([]byte, HeaderLen)
	if _, err := io.ReadFull(f, b); err != nil {
		f.Close()
		return nil, fmt.Errorf("pad: %s: %w", path, err)
	}
	h, err := parseHeader(b)
	if err != nil {
		f.Close()
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || uint64(st.Size()) != HeaderLen+h.Keys*KeyBytes {
		f.Close()
		return nil, fmt.Errorf("pad: %s is truncated or padded: copy it again", path)
	}
	return &File{f: f, Header: h}, nil
}

func (p *File) Close() error { return p.f.Close() }

// Key reads key i into dst, which must be KeyBytes long; a wiped key is refused
func (p *File) Key(i uint64, dst []byte) error {
	if i >= p.Keys {
		return errors.New("pad: key index out of range")
	}
	if _, err := p.f.ReadAt(dst[:KeyBytes], int64(HeaderLen+i*KeyBytes)); err != nil {
		return err
	}
	if bytes.Equal(dst[:KeyBytes], make([]byte, KeyBytes)) {
		return errors.New("pad: key already used")
	}
	return nil
}

// Wipe overwrites keys from..to-1 with zeros and syncs; flash may still keep old copies, the file no longer does
func (p *File) Wipe(from, to uint64) error {
	to = min(to, p.Keys)
	zero := make([]byte, 64<<10)
	for off := HeaderLen + from*KeyBytes; off < HeaderLen+to*KeyBytes; {
		n := min(uint64(len(zero)), HeaderLen+to*KeyBytes-off)
		if _, err := p.f.WriteAt(zero[:n], int64(off)); err != nil {
			return err
		}
		off += n
	}
	return p.f.Sync()
}

// KeyID names key i of pad id as an RFC 9562 version 8 UUID: 60 bits of pad ID, then 56 bits of index
func KeyID(id [8]byte, i uint64) string {
	var b [16]byte
	copy(b[:6], id[:6])
	b[6] = 0x80 | id[6]&0x0f
	b[7] = id[7]
	b[8] = 0x80 | byte(i>>56)&0x3f
	for k := 0; k < 7; k++ {
		b[9+k] = byte(i >> (8 * (6 - k)))
	}
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// ParseKeyID returns index of a key_ID made by KeyID for pad id, false for any other key_ID
func ParseKeyID(id [8]byte, s string) (uint64, bool) {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return 0, false
	}
	b, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil || len(b) != 16 {
		return 0, false
	}
	if !bytes.Equal(b[:6], id[:6]) || b[6] != 0x80|id[6]&0x0f || b[7] != id[7] || b[8]>>6 != 2 || b[8]&0x3f != 0 {
		return 0, false
	}
	var i uint64
	for k := 0; k < 7; k++ {
		i = i<<8 | uint64(b[9+k])
	}
	return i, true
}

// State remembers, per pad ever loaded here, first key not yet used: it only moves forward, so no key is handed out twice
type State struct {
	path string
	Next map[string]uint64 `json:"next"`
}

func LoadState(path string) (*State, error) {
	s := &State{path: path, Next: map[string]uint64{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, s); err != nil {
		return nil, fmt.Errorf("pad: state %s is damaged: %w", path, err)
	}
	if s.Next == nil {
		s.Next = map[string]uint64{}
	}
	return s, nil
}

// Advance records next for pad id before any key below it leaves this KME; it never goes back
func (s *State) Advance(id string, next uint64) error {
	if next < s.Next[id] {
		return errors.New("pad: state never goes back")
	}
	old, had := s.Next[id]
	s.Next[id] = next
	if err := s.save(); err != nil {
		if had {
			s.Next[id] = old
		} else {
			delete(s.Next, id)
		}
		return err
	}
	return nil
}

func (s *State) save() error {
	b, _ := json.Marshal(s)
	tmp := s.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, s.path)
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return syncDir(filepath.Dir(s.path))
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Import copies a pad into dir as dir/pad for SAE local, wiping every key this Pi already used from that pad;
// it returns pad's header and first unused key
func Import(src, dir, local string) (Header, uint64, error) {
	in, err := Open(src)
	if err != nil {
		return Header{}, 0, err
	}
	defer in.Close()
	h := in.Header
	if local != h.Master && local != h.Slave {
		return h, 0, fmt.Errorf("pad: made for %s --> %s, not for SAE %s", h.Master, h.Slave, local)
	}
	st, err := LoadState(filepath.Join(dir, "state"))
	if err != nil {
		return h, 0, err
	}
	next := st.Next[h.IDString()]
	dst := filepath.Join(dir, "pad")
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return h, 0, err
	}
	_, err = in.f.Seek(0, io.SeekStart)
	if err == nil {
		_, err = io.Copy(out, in.f)
	}
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return h, 0, err
	}
	p, err := Open(tmp)
	if err == nil {
		err = p.Wipe(0, next) // keys this Pi already used never come back, even from an old copy
		p.Close()
	}
	if err == nil {
		err = os.Rename(tmp, dst)
	}
	if err != nil {
		os.Remove(tmp)
		return h, 0, err
	}
	if err := syncDir(dir); err != nil {
		return h, 0, err
	}
	return h, next, st.Advance(h.IDString(), next)
}
