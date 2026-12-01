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
	Endpoint       string
	Authority      string
	ServerName     string
	CAFile         string
	Insecure       bool
	VPC            string
	CredentialFile string
	CredentialEnv  string
	Transport      string
	H3Retry        string
	LogLevel       string
}

// Settings is what the flags build: the MASQUE driver's config, the
// credential source and the logger.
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
	fs.BoolVar(&f.Insecure, "insecure", env("MASQUE_INSECURE", "") == "true",
		"skip certificate verification, for testing only ($MASQUE_INSECURE=true)")
	fs.StringVar(&f.VPC, "vpc", env("MASQUE_VPC", ""),
		"Galactic-VPC selector, namespace/name; default the grant JSON's vpc ($MASQUE_VPC)")
	fs.StringVar(&f.CredentialFile, "credential-file", env("MASQUE_CREDENTIAL_FILE", ""),
		"file holding the credential or the grant JSON, reread on every connect ($MASQUE_CREDENTIAL_FILE)")
	fs.StringVar(&f.CredentialEnv, "credential-env", "MASQUE_CREDENTIAL",
		"environment variable holding the credential or the grant JSON, when no file is given")
	fs.StringVar(&f.Transport, "transport", env("MASQUE_TRANSPORT", "auto"),
		"auto, h3 or h2 ($MASQUE_TRANSPORT)")
	fs.StringVar(&f.H3Retry, "h3-retry", env("MASQUE_H3_RETRY", ""),
		"after falling back to HTTP/2, wait this long before moving back to HTTP/3; default 30s, negative turns it off ($MASQUE_H3_RETRY)")
	fs.StringVar(&f.LogLevel, "log-level", env("MASQUE_LOG_LEVEL", "info"),
		"debug, info, warn or error ($MASQUE_LOG_LEVEL)")
}

// grantSource is a credential source that can also report the grant it
// reads, for its VPC.
type grantSource interface {
	connect.CredentialSource
	Grant() (masque.Grant, error)
}

// Settings builds the driver config, credential source and logger from the
// flags.
func (f *Flags) Settings() (Settings, error) {
	var level slog.Level
	if err := level.UnmarshalText([]byte(f.LogLevel)); err != nil {
		return Settings{}, fmt.Errorf("-log-level: %w", err)
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	var h3Retry time.Duration
	if f.H3Retry != "" {
		var err error
		if h3Retry, err = time.ParseDuration(f.H3Retry); err != nil {
			return Settings{}, fmt.Errorf("-h3-retry: %w", err)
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

	var src grantSource = masque.GrantEnv(f.CredentialEnv)
	if f.CredentialFile != "" {
		src = masque.GrantFile(f.CredentialFile)
	}

	// The grant names its VPC, so -vpc is needed only to override it or
	// when the credential is bare.
	vpc := f.VPC
	if vpc == "" {
		g, err := src.Grant()
		if err != nil {
			return Settings{}, err
		}
		if g.VPC == "" {
			return Settings{}, errors.New("no VPC: set -vpc ($MASQUE_VPC), or use the grant JSON as the credential")
		}
		vpc = g.VPC
		logger.Debug("VPC taken from the grant", "vpc", vpc)
	}

	return Settings{
		Masque: masque.Config{
			Endpoint:           f.Endpoint,
			Authority:          f.Authority,
			ServerName:         f.ServerName,
			RootCAs:            roots,
			InsecureSkipVerify: f.Insecure,
			VPC:                vpc,
			Transport:          masque.Transport(strings.ToLower(f.Transport)),
			DialTimeout:        15 * time.Second,
			H3Retry:            h3Retry,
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
