package webui

import (
	"encoding/json"
	"time"
)

// StatusView is what the overview shows; Status is the service's status file with key_IDs and check values removed
type StatusView struct {
	Version    string          `json:"version"`
	Host       string          `json:"host"`
	Configured bool            `json:"configured"`
	ConfigErr  string          `json:"config_error,omitempty"`
	Service    string          `json:"service"`
	Role       string          `json:"role,omitempty"`
	Protocol   string          `json:"protocol,omitempty"`
	Interval   string          `json:"interval,omitempty"`
	MaxKeyAge  string          `json:"max_key_age,omitempty"`
	Status     json.RawMessage `json:"status,omitempty"`
	Now        time.Time       `json:"now"`
}

// SetupView fills the setup page: the current settings and what this Pi has to choose from
type SetupView struct {
	Form       SetupForm `json:"form"`
	Configured bool      `json:"configured"`
	PairingSet bool      `json:"pairing_set"`
	Interfaces []string  `json:"interfaces"`
	Radios     []string  `json:"radios"`
}

// CertView is what is installed for mutual TLS with the box
type CertView struct {
	Client   *CertReport `json:"client,omitempty"`
	ClientEr string      `json:"client_error,omitempty"`
	KeyMode  string      `json:"key_mode,omitempty"`
	CAs      int         `json:"cas"`
	SAE      string      `json:"sae,omitempty"`
	URL      string      `json:"url,omitempty"`
}

type CertReport struct {
	Subject  string   `json:"subject"`
	Issuer   string   `json:"issuer"`
	NotAfter string   `json:"not_after"`
	SHA256   string   `json:"sha256,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}
