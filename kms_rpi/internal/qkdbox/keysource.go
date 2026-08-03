package qkdbox

// KeySource is anything that can hand out QKD keys: a fresh one for the master
// side, or a specific key_ID for the slave side
type KeySource interface {
	GetNewKey(numberOfKeys int) (Key, error)
	GetKeyByID(keyID string) (Key, error)
}

// Compile-time check that *Client satisfies KeySource
var _ KeySource = (*Client)(nil)
