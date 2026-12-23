// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

// Package cli holds the flags the examples share: how to reach the MASQUE
// provider and which credential to use. Every flag can also come from an
// environment variable, so the examples can run from a .env file without
// arguments. It is example code, not part of the SDK's API.
package cli

import (
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/masque"
)

// Flags are the shared settings.
type Flags struct {
	Endpoint         string
	Authority        string
	ServerName       string
	CAFile           string
	VPC              string
	CredentialFile   string
	CredentialEnv    string
	ConnectorKeyFile string
	ConnectorKeyID   string
	HTTP             string
	H3Retry          string
	LogLevel         string
}

// Settings is what the flags build: the MASQUE config, the credential
// source and the logger.
type Settings struct {
	Masque     masque.Config
	Credential connect.CredentialSource
	Logger     *slog.Logger
}

// Register adds the shared flags to fs, defaulting each to its
// environment variable.
func (f *Flags) Register(fs *flag.FlagSet) {
	fs.StringVar(&f.Endpoint, "endpoint", env("MASQUE_ENDPOINT", ""),
		"host:port to dial; default the authority on port 443 ($MASQUE_ENDPOINT)")
	fs.StringVar(&f.Authority, "authority", env("MASQUE_AUTHORITY", ""),
		"the :authority the provider expects, exactly as configured there ($MASQUE_AUTHORITY)")
	fs.StringVar(&f.ServerName, "server-name", env("MASQUE_SERVER_NAME", ""),
		"TLS server name to verify; default the authority's host ($MASQUE_SERVER_NAME)")
	fs.StringVar(&f.CAFile, "ca", env("MASQUE_CA_FILE", ""),
		"PEM file of the CA that signs the provider's certificate; default the system roots ($MASQUE_CA_FILE)")
	fs.StringVar(&f.VPC, "vpc", env("MASQUE_VPC", ""),
		"Galactic-VPC selector, namespace/name; default the grant JSON's vpc, required with a Connector key ($MASQUE_VPC)")
	fs.StringVar(&f.CredentialFile, "credential-file", env("MASQUE_CREDENTIAL_FILE", ""),
		"file holding the credential or the grant JSON, reread on every connect ($MASQUE_CREDENTIAL_FILE)")
	fs.StringVar(&f.CredentialEnv, "credential-env", "MASQUE_CREDENTIAL",
		"environment variable holding the credential or the grant JSON, when no file is given")
	fs.StringVar(&f.ConnectorKeyFile, "connector-key-file", env("MASQUE_CONNECTOR_KEY_FILE", ""),
		"file holding a Connector key's Ed25519 seed, as 64 hex digits or a PKCS #8 PEM private key; use in place of a grant, with -vpc ($MASQUE_CONNECTOR_KEY_FILE)")
	fs.StringVar(&f.ConnectorKeyID, "connector-key-id", env("MASQUE_CONNECTOR_KEY_ID", ""),
		"the Connector key's ID, the lowercase hex of its public key, checked against the seed; default derived from the seed ($MASQUE_CONNECTOR_KEY_ID)")
	fs.StringVar(&f.HTTP, "http", env("MASQUE_HTTP", "auto"),
		"the HTTP version: auto, h3 or h2 ($MASQUE_HTTP)")
	fs.StringVar(&f.H3Retry, "h3-retry", env("MASQUE_H3_RETRY", ""),
		"after falling back to HTTP/2, wait this long before moving back to HTTP/3; default 30s, 0 turns it off ($MASQUE_H3_RETRY)")
	fs.StringVar(&f.LogLevel, "log-level", env("MASQUE_LOG_LEVEL", "info"),
		"debug, info, warn or error ($MASQUE_LOG_LEVEL)")
}

// grantSource is a credential source that can also report the grant it
// reads, for its VPC.
type grantSource interface {
	connect.CredentialSource
	Grant() (masque.Grant, error)
}

// Settings builds the MASQUE config, credential source and logger from
// the flags.
func (f *Flags) Settings() (Settings, error) {
	var level slog.Level
	if err := level.UnmarshalText([]byte(f.LogLevel)); err != nil {
		return Settings{}, fmt.Errorf("-log-level: %w", err)
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	// Empty keeps the default. Zero, as the contract's h3Retry says, or a
	// negative duration turns moving back off.
	var h3Retry time.Duration
	if f.H3Retry != "" {
		var err error
		if h3Retry, err = time.ParseDuration(f.H3Retry); err != nil {
			return Settings{}, fmt.Errorf("-h3-retry: %w", err)
		}
		if h3Retry <= 0 {
			h3Retry = masque.H3RetryOff
		}
	}

	var roots *x509.CertPool
	if f.CAFile != "" {
		pem, err := os.ReadFile(f.CAFile)
		if err != nil {
			return Settings{}, fmt.Errorf("-ca: %w", err)
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return Settings{}, errors.New("-ca: no certificate in the file")
		}
	}

	src, vpc, err := f.credential(logger)
	if err != nil {
		return Settings{}, err
	}

	return Settings{
		Masque: masque.Config{
			Endpoint:    f.Endpoint,
			Authority:   f.Authority,
			ServerName:  f.ServerName,
			RootCAs:     roots,
			VPC:         vpc,
			HTTP:        masque.HTTP(strings.ToLower(f.HTTP)),
			DialTimeout: 15 * time.Second,
			H3Retry:     h3Retry,
		},
		Credential: src,
		Logger:     logger,
	}, nil
}

func env(name, def string) string {
	if v, ok := os.LookupEnv(name); ok {
		return v
	}
	return def
}
