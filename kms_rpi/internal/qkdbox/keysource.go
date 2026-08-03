package qkdbox

// KeySource is satisfied by anything that can hand out QKD-derived keys
// the way our KMS needs: a "give me a new key" call (master side, used at
// each rotation) and a "give me the key with this ID" call (slave side,
// used to confirm/fetch a key the master already picked).
//
// Both *Client (the real ETSI GS QKD 014 REST client) and *CSVKeySource
// (a static file of pre-generated keys) implement this, so main.go can
// treat them interchangeably depending on config.
type KeySource interface {
	GetNewKey(numberOfKeys int) (Key, error)
	GetKeyByID(keyID string) (Key, error)
}

// Compile-time check that *Client satisfies KeySource.
var _ KeySource = (*Client)(nil)
