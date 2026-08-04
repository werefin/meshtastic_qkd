package qkdbox

import (
	"fmt"
	"time"

	"kms-go/internal/config"
)

// BuildSources returns the key sources for both SAE identities, with a CSV pool both sides share one instance, mirroring enc_keys/dec_keys on one file
func BuildSources(cfg config.Config) (alice, bob KeySource, err error) {
	switch cfg.QKDSource {
	case "csv":
		src, err := LoadCSVKeySource(CSVConfig{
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
		return src, src, nil

	default: // "etsi014"
		aliceClient, err := newClient(cfg.Alice)
		if err != nil {
			return nil, nil, fmt.Errorf("alice ETSI 014 client: %w", err)
		}
		bobClient, err := newClient(cfg.Bob)
		if err != nil {
			return nil, nil, fmt.Errorf("bob ETSI 014 client: %w", err)
		}
		return aliceClient, bobClient, nil
	}
}

func newClient(sae config.SAEConfig) (*Client, error) {
	return NewClient(ClientConfig{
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
