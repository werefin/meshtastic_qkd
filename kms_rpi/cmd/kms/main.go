// Command kms holds both SAE identities, talks to both QKD endpoints over
// ETSI GS QKD 014, and drives both Wio Tracker nodes over USB serial
package main

import (
	"embed"
	"flag"
	"fmt"
	"net/http"
	"os"
	"time"

	"kms-go/internal/api"
	"kms-go/internal/auditlog"
	"kms-go/internal/config"
	"kms-go/internal/cryptoutil"
	"kms-go/internal/qkdbox"
	"kms-go/internal/keystore"
	kmslog "kms-go/internal/log"
	"kms-go/internal/meshadmin"
	"kms-go/internal/meshtastic"
)

//go:embed web/dashboard
var dashboardFS embed.FS

var lg *kmslog.Logger

// link is one SAE identity and the radio that carries it. Holding them
// together keeps alice and bob provably symmetric
type link struct {
	name   string
	mcfg   config.MeshtasticLinkConfig
	client qkdbox.KeySource
	bridge *meshtastic.Bridge
	admin  *meshadmin.Session
	close  func()
}

func main() {
	configPath := flag.String("config", "config.json", "path to config JSON file")
	flag.Parse()

	lg = kmslog.New("KMS", fmt.Sprint(os.Getpid()))

	cfg, err := config.Load(*configPath)
	if err != nil {
		fatal(kmslog.TagCfg, "config error: %v", err)
	}

	audit, err := auditlog.New(cfg.AuditLogPath)
	if err != nil {
		fatal(kmslog.TagCfg, "audit log init error: %v", err)
	}

	store := keystore.New(cfg.KeysStatePath, 200)

	lg.Info(kmslog.TagPool, "key source %q", cfg.QKDSource)
	aliceClient, bobClient, err := qkdbox.BuildSources(cfg)
	if err != nil {
		fatal(kmslog.TagPool, "key source init: %v", err)
	}

	app := &application{cfg: cfg, store: store, audit: audit}

	for i, sae := range []config.SAEConfig{cfg.Alice, cfg.Bob} {
		client := aliceClient
		if i == 1 {
			client = bobClient
		}
		l, err := openLink(sae, client)
		if err != nil {
			fatal(kmslog.TagCfg, "%v", err)
		}
		defer l.close()
		app.links = append(app.links, l)
	}

	apiServer := api.New(store, audit, app, app)
	apiServer.SetToken(cfg.APIToken)
	app.apiServer = apiServer

	for _, l := range app.links {
		go app.receive(l)
	}
	go app.rotationLoop()

	lg.Info(kmslog.TagCfg, "listening on %s (token required), links %s and %s",
		cfg.ListenAddr, app.links[0].name, app.links[1].name)
	if err := http.ListenAndServe(cfg.ListenAddr, apiServer.Handler(dashboardFS)); err != nil {
		fatal(kmslog.TagErr, "HTTP server error: %v", err)
	}
}

func fatal(tag, format string, args ...any) {
	lg.Error(tag, format, args...)
	os.Exit(1)
}

// openLink opens one radio, performs the client handshake and wires its admin
// session. Without the handshake the firmware never streams packets back
func openLink(sae config.SAEConfig, client qkdbox.KeySource) (*link, error) {
	serial, err := meshtastic.OpenSerial(sae.Meshtastic.Device)
	if err != nil {
		return nil, fmt.Errorf("opening %s's serial port %s: %w", sae.Name, sae.Meshtastic.Device, err)
	}

	bridge := meshtastic.NewBridge(serial, meshtastic.Config{
		ToAddr:  sae.Meshtastic.ToAddr,
		Channel: sae.Meshtastic.Channel,
	})
	if err := bridge.StartClientSession(uint32(time.Now().UnixNano())); err != nil {
		serial.Close()
		return nil, fmt.Errorf("handshake with %s's node failed: %w", sae.Name, err)
	}
	lg.Info(kmslog.TagCfg, "%s ready on %s", sae.Name, sae.Meshtastic.Device)

	return &link{
		name:   sae.Name,
		mcfg:   sae.Meshtastic,
		client: client,
		bridge: bridge,
		admin:  meshadmin.NewSession(bridge),
		close:  func() { serial.Close() },
	}, nil
}

type application struct {
	cfg       config.Config
	store     *keystore.Store
	audit     *auditlog.Logger
	links     []*link
	apiServer *api.Server
}

// linkByName maps the dashboard's link string onto a radio
func (a *application) linkByName(name string) (*link, error) {
	for _, l := range a.links {
		if l.name == name {
			return l, nil
		}
	}
	return nil, fmt.Errorf("unknown link %q", name)
}

func (a *application) receive(l *link) {
	err := l.bridge.ReceiveLoop(
		func(portNum uint64, payload []byte) {
			if l.admin.HandlePacket(portNum, payload) {
				return // consumed as an admin-port response
			}
			a.handleIncoming(l.name, portNum, payload)
		},
		l.admin.HandleOtherFrame,
	)
	lg.Warn(kmslog.TagErr, "%s mesh receive loop ended: %v", l.name, err)
}

func (a *application) RotateNow() error {
	alice, bob := a.links[0], a.links[1]

	key, err := alice.client.GetNewKey(1)
	if err != nil {
		a.auditErr("enc_keys (%s) failed: %v", alice.name, err)
		return err
	}

	confirmed, err := bob.client.GetKeyByID(key.KeyID)
	if err != nil {
		a.auditErr("dec_keys (%s) for key_ID %s failed: %v", bob.name, key.KeyID, err)
		return err
	}

	keyBytes, err := confirmed.Bytes()
	if err != nil {
		a.auditErr("decoding key material failed: %v", err)
		return err
	}

	a.store.SetActive(key.KeyID, keyBytes)
	_ = a.audit.Log("key_rotation", fmt.Sprintf("new active key_id=%s (confirmed on both sides)", key.KeyID))
	lg.Info(kmslog.TagRotate, "active key_ID %s, confirmed on both sides", key.KeyID)

	// Experimental: also push the key as the channel PSK where configured
	for _, l := range a.links {
		if l.mcfg.PushPSKToChannel {
			a.pushChannelPSK(l, keyBytes)
		}
	}
	return nil
}

func (a *application) pushChannelPSK(l *link, keyBytes []byte) {
	if err := l.admin.PushChannelPSK(l.mcfg.PSKChannelIndex, keyBytes, l.mcfg.PSKChannelName, 10*time.Second); err != nil {
		a.auditErr("pushing channel PSK via %s failed: %v", l.name, err)
		return
	}
	_ = a.audit.Log("channel_psk_pushed", fmt.Sprintf("via=%s channel=%d", l.name, l.mcfg.PSKChannelIndex))
	lg.Info(kmslog.TagPSK, "pushed channel %d PSK via %s", l.mcfg.PSKChannelIndex, l.name)
}

func (a *application) SendTestMessage(name string, text string) error {
	active, err := a.store.Active()
	if err != nil {
		return fmt.Errorf("no active key yet - wait for the first rotation: %w", err)
	}

	l, err := a.linkByName(name)
	if err != nil {
		return err
	}

	blob, err := cryptoutil.Encrypt(active.Key, []byte(text), []byte(active.KeyID))
	if err != nil {
		return fmt.Errorf("encrypting message: %w", err)
	}

	if err := l.bridge.Send(meshtastic.PortNumCiphertext, blob); err != nil {
		a.auditErr("sending ciphertext via %s failed: %v", l.name, err)
		return err
	}

	_ = a.audit.Log("message_sent", fmt.Sprintf("via=%s key_id=%s len=%d", l.name, active.KeyID, len(text)))
	lg.Info(kmslog.TagSend, "sent %d bytes via %s under key_ID %s", len(blob), l.name, active.KeyID)
	return nil
}

func (a *application) handleIncoming(name string, portNum uint64, payload []byte) {
	if portNum != meshtastic.PortNumCiphertext {
		return
	}

	active, err := a.store.Active()
	if err != nil {
		a.auditErr("received ciphertext via %s but no active key yet", name)
		return
	}
	plaintext, err := cryptoutil.Decrypt(active.Key, payload, []byte(active.KeyID))
	if err != nil {
		a.auditErr("decrypt failed via %s under key_id=%s: %v", name, active.KeyID, err)
		return
	}

	_ = a.audit.Log("message_received", fmt.Sprintf("via=%s key_id=%s text=%q", name, active.KeyID, string(plaintext)))
	lg.Info(kmslog.TagRecv, "decrypted %d bytes via %s under key_ID %s", len(plaintext), name, active.KeyID)
	a.apiServer.NoteReceived(fmt.Sprintf("[%s] %s", name, plaintext))
}

// auditErr records a failure in both the audit log and the process log
func (a *application) auditErr(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	_ = a.audit.Log("error", msg)
	lg.Error(kmslog.TagErr, "%s", msg)
}

func (a *application) rotationLoop() {
	if err := a.RotateNow(); err != nil {
		lg.Error(kmslog.TagRotate, "initial key rotation failed: %v", err)
	}

	ticker := time.NewTicker(a.cfg.RotationInterval())
	defer ticker.Stop()
	for range ticker.C {
		if err := a.RotateNow(); err != nil {
			lg.Error(kmslog.TagRotate, "scheduled key rotation failed: %v", err)
		}
	}
}
