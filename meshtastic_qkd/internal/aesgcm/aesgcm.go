// Package aesgcm is the message encryption layer: AES-256-GCM with the QKD
// key, producing nonce || ciphertext || tag.
//
// GCM gives both confidentiality and authenticity, so a modified packet is
// rejected rather than decrypted into garbage. The key_ID is passed as
// additional authenticated data, which binds each message to the specific
// QKD key it was encrypted under - a message cannot be replayed under a
// different key without the tag check failing.
package aesgcm

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"io"
)

// Encrypt returns nonce || ciphertext || tag. key must be exactly 32 bytes.
func Encrypt(key, plaintext, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("aesgcm: generating nonce: %w", err)
	}

	// Seal appends to nonce, so the result is nonce || ciphertext || tag.
	return gcm.Seal(nonce, nonce, plaintext, aad), nil
}

// Decrypt reverses Encrypt. It returns an error - never partial plaintext -
// if the tag check fails, which is what makes tampering detectable.
func Decrypt(key, blob, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}

	if len(blob) < gcm.NonceSize() {
		return nil, fmt.Errorf("aesgcm: blob of %d bytes is too short to hold a %d-byte nonce",
			len(blob), gcm.NonceSize())
	}
	nonce, ct := blob[:gcm.NonceSize()], blob[gcm.NonceSize():]

	plaintext, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, fmt.Errorf("aesgcm: authentication failed - wrong key, wrong key_ID, or the "+
			"message was modified in transit: %w", err)
	}
	return plaintext, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("aesgcm: key must be 32 bytes for AES-256, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aesgcm: %w", err)
	}
	return cipher.NewGCM(block)
}
