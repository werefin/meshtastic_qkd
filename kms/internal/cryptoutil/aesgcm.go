// Package cryptoutil wraps AES-256-GCM so the rest of the KMS never touches nonce handling or cipher setup
package cryptoutil

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

// Encrypt seals plaintext under the given 32-byte key --> returned blob is nonce||ciphertext||tag, which is what Decrypt expects back
func Encrypt(key, plaintext, additionalData []byte) ([]byte, error) {
	gcm, err := NewGCM(key)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("cryptoutil: generating nonce: %w", err)
	}

	// Seal appends to nonce, giving nonce||ciphertext||tag in one buffer
	return gcm.Seal(nonce, nonce, plaintext, additionalData), nil
}

// Decrypt reverses Encrypt. blob must be nonce||ciphertext||tag as produced above
func Decrypt(key, blob, additionalData []byte) ([]byte, error) {
	gcm, err := NewGCM(key)
	if err != nil {
		return nil, err
	}
	return Open(gcm, blob, additionalData)
}

// NewGCM builds the AEAD once so callers decrypting many blobs under one key, do not rebuild the GHASH tables per blob
func NewGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("cryptoutil: key must be 32 bytes (AES-256), got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("cryptoutil: aes.NewCipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("cryptoutil: cipher.NewGCM: %w", err)
	}
	return gcm, nil
}

// Open splits nonce||ciphertext||tag and authenticates it under an AEAD built by NewGCM
func Open(gcm cipher.AEAD, blob, additionalData []byte) ([]byte, error) {
	ns := gcm.NonceSize()
	if len(blob) < ns {
		return nil, errors.New("cryptoutil: ciphertext shorter than nonce")
	}
	plaintext, err := gcm.Open(nil, blob[:ns], blob[ns:], additionalData)
	if err != nil {
		return nil, fmt.Errorf("cryptoutil: decryption/auth failed: %w", err)
	}
	return plaintext, nil
}
