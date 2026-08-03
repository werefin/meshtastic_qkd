package main

// Defaults point at the local snapshot of the skQCI pool in keys/, taken so
// this folder is self-contained and so skQCI's own app.py cannot consume rows
// underneath us (its _pop_key deletes row 0 and rewrites the file, which would
// silently shift our row cursor). Override with -csv, -pool-key and -state.
const (
	defaultCSV     = "keys/qkd_keys.csv"
	defaultPoolKey = "keys/.pool_key"
	defaultState   = "state/pool_cursor.json"
)
