// Command kms is the single Raspberry Pi Key Management System for the
// QKD-secured Meshtastic demonstrator. One process holds BOTH SAE
// identities (Alice and Bob), talks to both QKD box endpoints over
// ETSI GS QKD 014, and drives both Wio Tracker L1 Pro nodes over USB
// serial - one per side of the link.
//
// Because a single process already knows both sides' keys the moment it
// fetches one (enc_keys on Alice's SAE, then dec_keys on Bob's SAE to
// confirm it's the same key), there's no need to announce key_IDs over
// the mesh itself.
//
// Optionally (push_psk_to_channel: true in config), each new key is ALSO
// pushed directly into the Meshtastic channel's PSK via the AdminMessage
// get/set-channel handshake - so the mesh's own encryption uses the QKD
// key, not just the software AES-GCM layer over PortNumCiphertext.
package main

import (
	"embed"
	"flag"
	"fmt"
	"log"
	"net/http"
	"time"

	"kms-go/internal/api"
	"kms-go/internal/auditlog"
	"kms-go/internal/config"
	"kms-go/internal/cryptoutil"
	"kms-go/internal/qkdbox"
	"kms-go/internal/keystore"
	"kms-go/internal/meshadmin"
	"kms-go/internal/meshtastic"
)

//go:embed web/dashboard
var dashboardFS embed.FS

func main() {
	configPath := flag.String("config", "config.json", "path to config JSON file")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("config error: %v", err)
	}

	audit, err := auditlog.New(cfg.AuditLogPath)
	if err != nil {
		log.Fatalf("audit log init error: %v", err)
	}

	store := keystore.New(cfg.KeysStatePath, 200)

	aliceClient, bobClient, err := buildKeySources(cfg)
	if err != nil {
		log.Fatalf("QKD key source init error: %v", err)
	}

	aliceSerial, err := meshtastic.OpenSerial(cfg.Alice.Meshtastic.Device)
	if err != nil {
		log.Fatalf("opening Alice's Meshtastic serial port %s: %v", cfg.Alice.Meshtastic.Device, err)
	}
	defer aliceSerial.Close()

	bobSerial, err := meshtastic.OpenSerial(cfg.Bob.Meshtastic.Device)
	if err != nil {
		log.Fatalf("opening Bob's Meshtastic serial port %s: %v", cfg.Bob.Meshtastic.Device, err)
	}
	defer bobSerial.Close()

	aliceBridge := meshtastic.NewBridge(aliceSerial, meshtastic.Config{
		ToAddr:  cfg.Alice.Meshtastic.ToAddr,
		Channel: cfg.Alice.Meshtastic.Channel,
	})
	bobBridge := meshtastic.NewBridge(bobSerial, meshtastic.Config{
		ToAddr:  cfg.Bob.Meshtastic.ToAddr,
		Channel: cfg.Bob.Meshtastic.Channel,
	})

	// Both nodes need the client handshake before the firmware will stream
	// anything back to us. Without it the KMS transmits fine but never
	// receives a single packet - confirmed against real Wio Tracker hardware.
	for _, link := range []struct {
		name   string
		bridge *meshtastic.Bridge
	}{{"alice", aliceBridge}, {"bob", bobBridge}} {
		if err := link.bridge.StartClientSession(uint32(time.Now().UnixNano())); err != nil {
			log.Fatalf("Meshtastic handshake with %s's node failed: %v", link.name, err)
		}
	}

	aliceAdmin := meshadmin.NewSession(aliceBridge)
	bobAdmin := meshadmin.NewSession(bobBridge)

	app := &application{
		cfg:         cfg,
		store:       store,
		audit:       audit,
		aliceClient: aliceClient,
		bobClient:   bobClient,
		aliceBridge: aliceBridge,
		bobBridge:   bobBridge,
		aliceAdmin:  aliceAdmin,
		bobAdmin:    bobAdmin,
	}

	apiServer := api.New(store, audit, app, app)
	app.apiServer = apiServer

	go func() {
		err := aliceBridge.ReceiveLoop(
			func(portNum uint64, payload []byte) {
				if aliceAdmin.HandlePacket(portNum, payload) {
					return // consumed as an admin-port response
				}
				app.handleIncoming("alice", portNum, payload)
			},
			aliceAdmin.HandleOtherFrame,
		)
		log.Printf("Alice's mesh receive loop ended: %v", err)
	}()
	go func() {
		err := bobBridge.ReceiveLoop(
			func(portNum uint64, payload []byte) {
				if bobAdmin.HandlePacket(portNum, payload) {
					return
				}
				app.handleIncoming("bob", portNum, payload)
			},
			bobAdmin.HandleOtherFrame,
		)
		log.Printf("Bob's mesh receive loop ended: %v", err)
	}()

	go app.rotationLoop()

	log.Printf("KMS starting: listen=%s alice_device=%s bob_device=%s",
		cfg.ListenAddr, cfg.Alice.Meshtastic.Device, cfg.Bob.Meshtastic.Device)
	if err := http.ListenAndServe(cfg.ListenAddr, apiServer.Handler(dashboardFS)); err != nil {
		log.Fatalf("HTTP server error: %v", err)
	}
}

func buildKeySources(cfg config.Config) (alice, bob qkdbox.KeySource, err error) {
	switch cfg.QKDSource {
	case "csv":
		// Single shared CSV: Alice consumes rows sequentially via
		// GetNewKey, Bob looks the same key up by ID via GetKeyByID -
		// both against the SAME loaded instance.
		src, err := qkdbox.LoadCSVKeySource(qkdbox.CSVConfig{
			Path:           cfg.CSV.Path,
			Encoding:       cfg.CSV.Encoding,
			StatePath:      cfg.CSV.StatePath,
			ValuePrefix:    cfg.CSV.ValuePrefix,
			PoolKeyPath:    cfg.CSV.PoolKeyPath,
			AllowAnyLength: cfg.CSV.AllowAnyLength,
		})
		if err != nil {
			return nil, nil, err
		}
		log.Printf("QKD source: CSV file %s (encoding=%s, %d keys remaining)",
			cfg.CSV.Path, orDefault(cfg.CSV.Encoding, "base64"), src.RemainingKeys())
		return src, src, nil

	default: // "etsi014"
		aliceClient, err := newQKDClient(cfg.Alice)
		if err != nil {
			return nil, nil, fmt.Errorf("Alice ETSI 014 client init error: %w", err)
		}
		bobClient, err := newQKDClient(cfg.Bob)
		if err != nil {
			return nil, nil, fmt.Errorf("Bob ETSI 014 client init error: %w", err)
		}
		return aliceClient, bobClient, nil
	}
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func newQKDClient(sae config.SAEConfig) (*qkdbox.Client, error) {
	return qkdbox.NewClient(qkdbox.ClientConfig{
		BaseURL:     sae.BaseURL,
		ClientCert:  sae.ClientCert,
		ClientKey:   sae.ClientKey,
		CACert:      sae.CACert,
		LocalSAEID:  sae.LocalSAEID,
		RemoteSAEID: sae.RemoteSAEID,
		SkipVerify:  sae.SkipVerify,
		Timeout:     10 * time.Second,
	})
}

type application struct {
	cfg         config.Config
	store       *keystore.Store
	audit       *auditlog.Logger
	aliceClient qkdbox.KeySource
	bobClient   qkdbox.KeySource
	aliceBridge *meshtastic.Bridge
	bobBridge   *meshtastic.Bridge
	aliceAdmin  *meshadmin.Session
	bobAdmin    *meshadmin.Session
	apiServer   *api.Server
}

func (a *application) RotateNow() error {
	key, err := a.aliceClient.GetNewKey(1)
	if err != nil {
		_ = a.audit.Log("error", fmt.Sprintf("enc_keys (alice) failed: %v", err))
		return err
	}

	confirmed, err := a.bobClient.GetKeyByID(key.KeyID)
	if err != nil {
		_ = a.audit.Log("error", fmt.Sprintf("dec_keys (bob) for key_ID %s failed: %v", key.KeyID, err))
		return err
	}

	keyBytes, err := confirmed.Bytes()
	if err != nil {
		_ = a.audit.Log("error", fmt.Sprintf("decoding key material failed: %v", err))
		return err
	}

	a.store.SetActive(key.KeyID, keyBytes)
	_ = a.audit.Log("key_rotation", fmt.Sprintf("new active key_id=%s (confirmed on both alice+bob)", key.KeyID))

	// Experimental: also push the key as the Meshtastic channel's PSK on
	// whichever side(s) have push_psk_to_channel enabled in config.
	if a.cfg.Alice.Meshtastic.PushPSKToChannel {
		a.pushChannelPSK("alice", a.aliceAdmin, a.cfg.Alice.Meshtastic, keyBytes)
	}
	if a.cfg.Bob.Meshtastic.PushPSKToChannel {
		a.pushChannelPSK("bob", a.bobAdmin, a.cfg.Bob.Meshtastic, keyBytes)
	}

	return nil
}

func (a *application) pushChannelPSK(link string, session *meshadmin.Session, mcfg config.MeshtasticLinkConfig, keyBytes []byte) {
	err := session.PushChannelPSK(mcfg.PSKChannelIndex, keyBytes, mcfg.PSKChannelName, 10*time.Second)
	if err != nil {
		_ = a.audit.Log("error", fmt.Sprintf("pushing channel PSK via %s failed: %v", link, err))
		return
	}
	_ = a.audit.Log("channel_psk_pushed", fmt.Sprintf("via=%s channel=%d", link, mcfg.PSKChannelIndex))
}

func (a *application) SendTestMessage(link string, text string) error {
	active, err := a.store.Active()
	if err != nil {
		return fmt.Errorf("no active key yet - wait for the first rotation: %w", err)
	}

	blob, err := cryptoutil.Encrypt(active.Key, []byte(text), []byte(active.KeyID))
	if err != nil {
		return fmt.Errorf("encrypting message: %w", err)
	}

	var bridge *meshtastic.Bridge
	switch link {
	case "alice":
		bridge = a.aliceBridge
	case "bob":
		bridge = a.bobBridge
	default:
		return fmt.Errorf("unknown link %q, must be \"alice\" or \"bob\"", link)
	}

	if err := bridge.Send(meshtastic.PortNumCiphertext, blob); err != nil {
		_ = a.audit.Log("error", fmt.Sprintf("sending ciphertext via %s failed: %v", link, err))
		return err
	}

	_ = a.audit.Log("message_sent", fmt.Sprintf("via=%s key_id=%s len=%d", link, active.KeyID, len(text)))
	return nil
}

func (a *application) handleIncoming(link string, portNum uint64, payload []byte) {
	if portNum != meshtastic.PortNumCiphertext {
		return
	}

	active, err := a.store.Active()
	if err != nil {
		_ = a.audit.Log("error", fmt.Sprintf("received ciphertext via %s but no active key yet", link))
		return
	}
	plaintext, err := cryptoutil.Decrypt(active.Key, payload, []byte(active.KeyID))
	if err != nil {
		_ = a.audit.Log("error", fmt.Sprintf("decrypt failed via %s under key_id=%s: %v", link, active.KeyID, err))
		return
	}
	_ = a.audit.Log("message_received", fmt.Sprintf("via=%s key_id=%s text=%q", link, active.KeyID, string(plaintext)))
	a.apiServer.NoteReceived(fmt.Sprintf("[%s] %s", link, plaintext))
}

func (a *application) rotationLoop() {
	if err := a.RotateNow(); err != nil {
		log.Printf("initial key rotation failed: %v", err)
	}

	ticker := time.NewTicker(a.cfg.RotationInterval())
	defer ticker.Stop()
	for range ticker.C {
		if err := a.RotateNow(); err != nil {
			log.Printf("scheduled key rotation failed: %v", err)
		}
	}
}
