package aesgcm

import (
	"bytes"
	"testing"
)

func testKey() []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i)
	}
	return k
}

func TestRoundTrip(t *testing.T) {
	key, msg, aad := testKey(), []byte("QKD-secured hello over LoRa"), []byte("key-id-1")

	blob, err := Encrypt(key, msg, aad)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if bytes.Contains(blob, msg) {
		t.Fatal("plaintext is visible in the ciphertext")
	}

	got, err := Decrypt(key, blob, aad)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("round trip mismatch: got %q, want %q", got, msg)
	}
}

// A modified packet must be rejected outright - this is what makes tampering
// on the LoRa link detectable rather than silently producing garbage.
func TestTamperedCiphertextIsRejected(t *testing.T) {
	key, aad := testKey(), []byte("key-id-1")

	blob, err := Encrypt(key, []byte("transfer 100 EUR"), aad)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	for _, pos := range []int{0, len(blob) / 2, len(blob) - 1} {
		tampered := bytes.Clone(blob)
		tampered[pos] ^= 0x01

		if _, err := Decrypt(key, tampered, aad); err == nil {
			t.Fatalf("flipping a bit at offset %d was accepted", pos)
		}
	}
}

func TestWrongKeyIsRejected(t *testing.T) {
	aad := []byte("key-id-1")
	blob, err := Encrypt(testKey(), []byte("secret"), aad)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	other := testKey()
	other[0] ^= 0xff

	if _, err := Decrypt(other, blob, aad); err == nil {
		t.Fatal("a message decrypted under the wrong key")
	}
}

// The key_ID is the AAD, so a message cannot be passed off as having been
// encrypted under a different QKD key.
func TestWrongKeyIDIsRejected(t *testing.T) {
	key := testKey()
	blob, err := Encrypt(key, []byte("secret"), []byte("key-id-1"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	if _, err := Decrypt(key, blob, []byte("key-id-2")); err == nil {
		t.Fatal("a message decrypted under the wrong key_ID")
	}
}

func TestShortKeyRejected(t *testing.T) {
	if _, err := Encrypt(make([]byte, 16), []byte("x"), nil); err == nil {
		t.Fatal("a 16-byte key was accepted for AES-256")
	}
}
