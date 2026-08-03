package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"time"

	"kms-go/internal/cryptoutil"
	"kms-go/internal/qkdbox"
	"kms-go/internal/meshadmin"
	"kms-go/internal/meshtastic"
	"kms-go/internal/pbwire"
)

type pipeRW struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (p *pipeRW) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *pipeRW) Write(b []byte) (int, error) { return p.w.Write(b) }

func main() {
	// --- 1. AES-GCM roundtrip + tamper detection ---
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	plaintext := []byte("hello over QKD-secured LoRa")
	blob, err := cryptoutil.Encrypt(key, plaintext, []byte("key-id-123"))
	must(err)
	decrypted, err := cryptoutil.Decrypt(key, blob, []byte("key-id-123"))
	must(err)
	if !bytes.Equal(decrypted, plaintext) {
		panic("AES-GCM roundtrip mismatch")
	}
	fmt.Println("[OK] AES-GCM roundtrip")

	if _, err := cryptoutil.Decrypt(key, blob, []byte("wrong-id")); err == nil {
		panic("expected auth failure with wrong AAD, got none")
	}
	fmt.Println("[OK] AES-GCM AAD tamper-detection")

	// --- 2. Encode side: does Bridge.Send produce a well-formed frame? ---
	var sendBuf bytes.Buffer
	sendBridge := meshtastic.NewBridge(&sendBuf, meshtastic.Config{})
	must(sendBridge.Send(meshtastic.PortNumCiphertext, blob))

	frame := sendBuf.Bytes()
	if frame[0] != 0x94 || frame[1] != 0xC3 {
		panic("frame header magic bytes wrong")
	}
	length := int(frame[2])<<8 | int(frame[3])
	if len(frame) != 4+length {
		panic("frame length header doesn't match payload size")
	}
	fmt.Println("[OK] Frame header (0x94 0xC3 + length) well-formed")

	toRadioFields, err := pbwire.Parse(frame[4:])
	must(err)
	packetField, ok := pbwire.First(toRadioFields, 1) // ToRadio.packet
	if !ok {
		panic("ToRadio.packet (field 1) missing")
	}
	meshPacketFields, err := pbwire.Parse(packetField.Raw)
	must(err)
	decodedField, ok := pbwire.First(meshPacketFields, 4) // MeshPacket.decoded
	if !ok {
		panic("MeshPacket.decoded (field 4) missing")
	}
	toField, ok := pbwire.First(meshPacketFields, 2) // MeshPacket.to
	if !ok || toField.Type != pbwire.WireFixed32 {
		panic("MeshPacket.to (field 2) missing or wrong wire type")
	}
	dataFields, err := pbwire.Parse(decodedField.Raw)
	must(err)
	portField, ok := pbwire.First(dataFields, 1)
	if !ok || portField.AsVarint() != meshtastic.PortNumCiphertext {
		panic("Data.portnum mismatch")
	}
	payloadField, ok := pbwire.First(dataFields, 2)
	if !ok || !bytes.Equal(payloadField.Raw, blob) {
		panic("Data.payload doesn't match original ciphertext blob")
	}
	fmt.Println("[OK] Encoded MeshPacket/Data fields parse back correctly")

	// --- 3. Decode side: build a synthetic FromRadio frame the way real
	// firmware would (same MeshPacket bytes, wrapped under FromRadio field 2
	// instead of ToRadio field 1) and confirm ReceiveLoop decodes it.
	fromRadioW := pbwire.NewWriter()
	fromRadioW.BytesField(2, packetField.Raw) // FromRadio.packet = 2
	fromRadioBytes := fromRadioW.Bytes()

	pr, pw := io.Pipe()
	rw := &pipeRW{r: pr, w: pw}
	recvBridge := meshtastic.NewBridge(rw, meshtastic.Config{})

	type result struct {
		port    uint64
		payload []byte
	}
	received := make(chan result, 1)
	go func() {
		_ = recvBridge.ReceiveLoop(func(portNum uint64, payload []byte) {
			received <- result{portNum, payload}
		}, nil)
	}()

	go func() {
		_ = meshtastic.WriteFrame(pw, fromRadioBytes)
	}()

	select {
	case got := <-received:
		if got.port != meshtastic.PortNumCiphertext {
			panic(fmt.Sprintf("expected portnum %d, got %d", meshtastic.PortNumCiphertext, got.port))
		}
		if !bytes.Equal(got.payload, blob) {
			panic("decoded payload doesn't match original ciphertext blob")
		}
		fmt.Println("[OK] FromRadio frame decodes back to original ciphertext via ReceiveLoop")
	case <-time.After(2 * time.Second):
		panic("timed out waiting for ReceiveLoop to decode the frame")
	}

	// --- 4. meshadmin: MyNodeInfo parsing ---
	myNodeInfoW := pbwire.NewWriter()
	innerMyNodeInfo := pbwire.NewWriter()
	innerMyNodeInfo.VarintField(1, 12345)              // MyNodeInfo.my_node_num
	myNodeInfoW.BytesField(3, innerMyNodeInfo.Bytes()) // FromRadio.my_info
	nodeNum, ok := meshadmin.ParseMyNodeInfo(myNodeInfoW.Bytes())
	if !ok || nodeNum != 12345 {
		panic(fmt.Sprintf("expected ParseMyNodeInfo to return 12345, got %d, ok=%v", nodeNum, ok))
	}
	fmt.Println("[OK] meshadmin: ParseMyNodeInfo extracts my_node_num")

	// --- 5. meshadmin: get_channel_request encodes as a Data(ADMIN_APP) payload ---
	getReq := meshadmin.BuildGetChannelRequest(0)
	getReqFields, err := pbwire.Parse(getReq)
	must(err)
	adminPortField, ok := pbwire.First(getReqFields, 1)
	if !ok || adminPortField.AsVarint() != meshadmin.PortNumAdmin {
		panic("BuildGetChannelRequest: Data.portnum isn't ADMIN_APP")
	}
	fmt.Println("[OK] meshadmin: BuildGetChannelRequest wraps AdminMessage in Data(ADMIN_APP)")

	// --- 6. meshadmin: synthetic get_channel_response -> ParseAdminResponse ---
	settingsW := pbwire.NewWriter()
	fakePSK := bytes.Repeat([]byte{0xAB}, 32)
	settingsW.BytesField(2, fakePSK)             // ChannelSettings.psk
	settingsW.BytesField(3, []byte("demo-chan")) // ChannelSettings.name

	channelW := pbwire.NewWriter()
	channelW.VarintField(1, 0)                // Channel.index
	channelW.BytesField(2, settingsW.Bytes()) // Channel.settings
	channelW.VarintField(3, 1)                // Channel.role = PRIMARY

	adminRespW := pbwire.NewWriter()
	adminRespW.BytesField(2, channelW.Bytes()) // get_channel_response
	fakeSessionPasskey := []byte{0x01, 0x02, 0x03, 0x04}
	adminRespW.BytesField(101, fakeSessionPasskey) // session_passkey

	resp, err := meshadmin.ParseAdminResponse(adminRespW.Bytes())
	must(err)
	if !resp.HasChannel || resp.ChannelIndex != 0 || !bytes.Equal(resp.ChannelPSK, fakePSK) {
		panic("ParseAdminResponse: channel fields didn't round-trip")
	}
	if !bytes.Equal(resp.SessionPasskey, fakeSessionPasskey) {
		panic("ParseAdminResponse: session_passkey didn't round-trip")
	}
	if resp.ChannelName != "demo-chan" {
		panic("ParseAdminResponse: channel name didn't round-trip")
	}
	fmt.Println("[OK] meshadmin: ParseAdminResponse extracts channel PSK/name/role + session_passkey")

	// --- 7. meshadmin: BuildSetChannelPSK with our real 32-byte QKD-shaped key ---
	qkdShapedKey := make([]byte, 32)
	for i := range qkdShapedKey {
		qkdShapedKey[i] = byte(200 + i)
	}
	setPayload, err := meshadmin.BuildSetChannelPSK(0, qkdShapedKey, "qkd-demo", resp.ChannelRole, resp.SessionPasskey)
	must(err)
	setFields, err := pbwire.Parse(setPayload)
	must(err)
	setPortField, ok := pbwire.First(setFields, 1)
	if !ok || setPortField.AsVarint() != meshadmin.PortNumAdmin {
		panic("BuildSetChannelPSK: Data.portnum isn't ADMIN_APP")
	}
	setAdminBody, ok := pbwire.First(setFields, 2)
	if !ok {
		panic("BuildSetChannelPSK: missing Data.payload")
	}
	setAdminFields, err := pbwire.Parse(setAdminBody.Raw)
	must(err)
	setChannelField, ok := pbwire.First(setAdminFields, 33) // AdminMessage.set_channel
	if !ok {
		panic("BuildSetChannelPSK: missing AdminMessage.set_channel")
	}
	setPasskeyField, ok := pbwire.First(setAdminFields, 101)
	if !ok || !bytes.Equal(setPasskeyField.Raw, fakeSessionPasskey) {
		panic("BuildSetChannelPSK: session_passkey didn't echo back correctly")
	}
	setChannelInnerFields, err := pbwire.Parse(setChannelField.Raw)
	must(err)
	setSettingsField, ok := pbwire.First(setChannelInnerFields, 2)
	if !ok {
		panic("BuildSetChannelPSK: missing Channel.settings")
	}
	setSettingsFields, err := pbwire.Parse(setSettingsField.Raw)
	must(err)
	setPSKField, ok := pbwire.First(setSettingsFields, 2)
	if !ok || !bytes.Equal(setPSKField.Raw, qkdShapedKey) {
		panic("BuildSetChannelPSK: our 32-byte QKD key didn't round-trip as ChannelSettings.psk")
	}
	fmt.Println("[OK] meshadmin: BuildSetChannelPSK correctly embeds a 32-byte QKD key as ChannelSettings.psk (AES256)")

	// --- 8. meshadmin: reject wrong-size keys (must be 16 or 32 bytes) ---
	_, err = meshadmin.BuildSetChannelPSK(0, make([]byte, 24), "", 1, fakeSessionPasskey)
	if err == nil {
		panic("BuildSetChannelPSK: expected an error for a 24-byte key, got none")
	}
	fmt.Println("[OK] meshadmin: rejects non-16/32-byte keys")

	// --- 9. qkdbox.CSVKeySource: base64-encoded CSV, shared Alice/Bob usage ---
	csvKey1 := make([]byte, 32)
	csvKey2 := make([]byte, 32)
	for i := range csvKey1 {
		csvKey1[i] = byte(i)
		csvKey2[i] = byte(255 - i)
	}
	csvContent := fmt.Sprintf("key_id,key\nk001,%s\nk002,%s\n",
		base64.StdEncoding.EncodeToString(csvKey1), base64.StdEncoding.EncodeToString(csvKey2))

	tmpCSV, err := os.CreateTemp("", "qkd-keys-*.csv")
	must(err)
	defer os.Remove(tmpCSV.Name())
	_, err = tmpCSV.WriteString(csvContent)
	must(err)
	must(tmpCSV.Close())

	src, err := qkdbox.LoadCSVKeySource(qkdbox.CSVConfig{Path: tmpCSV.Name(), Encoding: "base64"})
	must(err)
	if src.RemainingKeys() != 2 {
		panic(fmt.Sprintf("expected 2 remaining keys, got %d", src.RemainingKeys()))
	}

	// Alice's side: GetNewKey consumes sequentially.
	aliceKey, err := src.GetNewKey(1)
	must(err)
	if aliceKey.KeyID != "k001" {
		panic(fmt.Sprintf("expected first GetNewKey to return k001, got %s", aliceKey.KeyID))
	}
	if src.RemainingKeys() != 1 {
		panic("GetNewKey should have advanced the cursor")
	}

	// Bob's side: GetKeyByID looks the SAME key up by ID, on the SAME
	// shared instance - simulating one shared CSV for the single-Pi design.
	bobKey, err := src.GetKeyByID("k001")
	must(err)
	aliceBytes, err := aliceKey.Bytes()
	must(err)
	bobBytes, err := bobKey.Bytes()
	must(err)
	if !bytes.Equal(aliceBytes, csvKey1) || !bytes.Equal(bobBytes, csvKey1) {
		panic("CSV key source: Alice's and Bob's view of k001 don't match the original key")
	}
	fmt.Println("[OK] qkdbox.CSVKeySource: shared Alice/Bob usage returns identical key bytes for the same key_id")

	// Exhaustion: after consuming both rows, a third GetNewKey should error.
	_, err = src.GetNewKey(1)
	must(err) // k002
	_, err = src.GetNewKey(1)
	if err == nil {
		panic("expected an error once the CSV key source is exhausted")
	}
	fmt.Println("[OK] qkdbox.CSVKeySource: errors cleanly once keys are exhausted")

	// --- 10. qkdbox.CSVKeySource with PoolKeyPath: replicate skQCI's exact
	// _wrap_key scheme (base64(key) -> AES-256-GCM w/ AAD=key_ID ->
	// "enc:" + base64(nonce+ct)) and confirm our Go unwrap reverses it.
	poolKey := make([]byte, 32)
	_, err = rand.Read(poolKey)
	must(err)

	realKey := make([]byte, 32)
	_, err = rand.Read(realKey)
	must(err)
	realKeyID := "skqci-test-id-0001"

	wrapped := skqciWrapKey(poolKey, base64.StdEncoding.EncodeToString(realKey), realKeyID)

	poolKeyFile, err := os.CreateTemp("", "pool-key-*.txt")
	must(err)
	defer os.Remove(poolKeyFile.Name())
	_, err = poolKeyFile.WriteString(base64.StdEncoding.EncodeToString(poolKey))
	must(err)
	must(poolKeyFile.Close())

	csvContent2 := fmt.Sprintf("key_ID,key_b64\n%s,%s\n", realKeyID, wrapped)
	csvFile2, err := os.CreateTemp("", "skqci-keys-*.csv")
	must(err)
	defer os.Remove(csvFile2.Name())
	_, err = csvFile2.WriteString(csvContent2)
	must(err)
	must(csvFile2.Close())

	unwrappedSrc, err := qkdbox.LoadCSVKeySource(qkdbox.CSVConfig{
		Path:        csvFile2.Name(),
		Encoding:    "base64",
		ValuePrefix: "enc:",
		PoolKeyPath: poolKeyFile.Name(),
	})
	must(err)

	unwrappedKey, err := unwrappedSrc.GetNewKey(1)
	must(err)
	unwrappedBytes, err := unwrappedKey.Bytes()
	must(err)
	if !bytes.Equal(unwrappedBytes, realKey) {
		panic("skQCI-style unwrap didn't reproduce the original 32-byte key")
	}
	fmt.Println("[OK] qkdbox.CSVKeySource + PoolKeyPath: skQCI's exact wrap scheme unwraps correctly")

	fmt.Println("\nAll smoke tests passed.")
}

// skqciWrapKey replicates app.py's _wrap_key exactly, for testing our Go
// unwrap against a known-correct reference implementation of the scheme
// (not against real production keys/pool key, which stay out of this repo).
func skqciWrapKey(poolKey []byte, keyB64 string, keyID string) string {
	block, err := aes.NewCipher(poolKey)
	if err != nil {
		panic(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	nonce := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		panic(err)
	}
	ct := gcm.Seal(nil, nonce, []byte(keyB64), []byte(keyID))
	blob := append(append([]byte{}, nonce...), ct...)
	return "enc:" + base64.StdEncoding.EncodeToString(blob)
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
