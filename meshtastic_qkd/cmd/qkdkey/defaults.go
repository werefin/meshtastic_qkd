package main

// Local snapshot of the skQCI pool: skQCI's _pop_key deletes row 0 and
// rewrites the file, which would shift our cursor. Override with -csv/-state
const (
	defaultCSV     = "keys/qkd_keys.csv"
	defaultPoolKey = "keys/.pool_key"
	defaultState   = "state/pool_cursor.json"
)
