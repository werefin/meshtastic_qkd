package agentproto

import (
	"crypto/sha256"
	"encoding/hex"
)

// Fingerprint is a key check value: 32 bits of a domain-separated SHA-256, enough to tell keys apart in logs, useless for recovering one
func Fingerprint(key []byte) string {
	if len(key) == 0 {
		return "none"
	}
	h := sha256.New()
	h.Write([]byte("qkdkms/v1/kcv\x00"))
	h.Write(key)
	return hex.EncodeToString(h.Sum(nil)[:4])
}

// Wipe overwrites key material once it is no longer needed --> best effort, the Go runtime may hold copies, which is why memory is also locked
func Wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
