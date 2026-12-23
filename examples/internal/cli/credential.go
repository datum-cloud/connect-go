// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"runtime"
	"strings"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/credential"
	"go.datum.net/connect-go/masque"
)

// credential picks the credential source from the flags: a grant, from
// -credential-file or the -credential-env variable, or a Connector key,
// from -connector-key-file. Exactly one must be set. It returns the source
// and the VPC to join.
func (f *Flags) credential(logger *slog.Logger) (connect.CredentialSource, string, error) {
	grantEnv := os.Getenv(f.CredentialEnv) != ""
	grant := f.CredentialFile != "" || grantEnv
	key := f.ConnectorKeyFile != ""
	switch {
	case grant && key:
		from := "-credential-file"
		if f.CredentialFile == "" {
			from = "$" + f.CredentialEnv
		}
		return nil, "", fmt.Errorf("two credentials: a grant (%s) and a Connector key (-connector-key-file); set only one", from)
	case !grant && !key:
		return nil, "", fmt.Errorf("no credential: set -credential-file ($MASQUE_CREDENTIAL_FILE) or $%s to a grant, or -connector-key-file ($MASQUE_CONNECTOR_KEY_FILE) to a Connector key", f.CredentialEnv)
	case f.ConnectorKeyID != "" && !key:
		return nil, "", errors.New("-connector-key-id needs -connector-key-file")
	case key:
		src, err := f.connectorKey(logger)
		if err != nil {
			return nil, "", err
		}
		return src, src.VPC(), nil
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
			return nil, "", err
		}
		if g.VPC == "" {
			return nil, "", errors.New("no VPC: set -vpc ($MASQUE_VPC), or use the grant JSON as the credential")
		}
		vpc = g.VPC
		logger.Debug("VPC taken from the grant", "vpc", vpc)
	}
	return src, vpc, nil
}

// connectorKey reads the seed file and builds the Connector key source.
// The VPC comes from -vpc: a key carries no VPC of its own.
func (f *Flags) connectorKey(logger *slog.Logger) (*credential.ConnectorKey, error) {
	if f.VPC == "" {
		return nil, errors.New("a Connector key needs -vpc ($MASQUE_VPC), the VPC the key is authorized for")
	}
	if fi, err := os.Stat(f.ConnectorKeyFile); err == nil && runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		logger.Warn("the Connector key file is readable by other users; chmod 600 it", "file", f.ConnectorKeyFile)
	}
	raw, err := os.ReadFile(f.ConnectorKeyFile)
	if err != nil {
		return nil, fmt.Errorf("-connector-key-file: %w", err)
	}
	seed, err := DecodeSeed(raw)
	clear(raw)
	if err != nil {
		return nil, fmt.Errorf("-connector-key-file %s: %w", f.ConnectorKeyFile, err)
	}
	defer clear(seed)

	keyID := f.ConnectorKeyID
	if keyID == "" {
		keyID = KeyID(seed)
	}
	src, err := credential.NewConnectorKey(credential.ConnectorKeyConfig{Seed: seed, KeyID: keyID, VPC: f.VPC})
	if err != nil {
		return nil, err
	}
	// The key ID is the public key, so it is safe to log, and it is what
	// the platform has to authorize.
	logger.Info("using a Connector key", "key_id", src.KeyID(), "vpc", src.VPC())
	return src, nil
}

// errSeedFormat is DecodeSeed's error for content it doesn't recognize. It
// never quotes the content, which is secret.
var errSeedFormat = errors.New("want 64 hex digits (a 32-byte Ed25519 seed) or a PEM \"PRIVATE KEY\" block holding a PKCS #8 Ed25519 key")

// DecodeSeed returns the 32-byte Ed25519 seed in a Connector key file:
// either the seed as 64 hex digits, or a PEM "PRIVATE KEY" block holding a
// PKCS #8 Ed25519 private key, as openssl genpkey -algorithm ed25519
// writes. Surrounding whitespace is ignored. Its errors never include the
// file's content.
func DecodeSeed(raw []byte) ([]byte, error) {
	text := bytes.TrimSpace(raw)
	if bytes.HasPrefix(text, []byte("-----BEGIN")) {
		block, rest := pem.Decode(text)
		if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
			return nil, errSeedFormat
		}
		defer clear(block.Bytes)
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, errSeedFormat
		}
		priv, ok := key.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("the PEM key is a %T, not an Ed25519 key", key)
		}
		seed := bytes.Clone(priv.Seed())
		clear(priv)
		return seed, nil
	}
	if len(text) != 2*ed25519.SeedSize {
		return nil, errSeedFormat
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := hex.Decode(seed, text); err != nil {
		// hex's error quotes the offending character, which is part of
		// the seed.
		clear(seed)
		return nil, errSeedFormat
	}
	return seed, nil
}

// KeyID is the ID of the Connector key with this seed: the lowercase hex of
// its public key.
func KeyID(seed []byte) string {
	return hex.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
}

// Token returns the bearer token src supplies for one session to
// authority. A source whose tokens name the gateway, such as a Connector
// key, signs one for the authority's host, as a connect.Client asks it to.
func Token(ctx context.Context, src connect.CredentialSource, authority string) (string, error) {
	var cred connect.Credential
	var err error
	if as, ok := src.(connect.AudienceSource); ok {
		cred, err = as.CredentialFor(ctx, authorityHost(authority))
	} else {
		cred, err = src.Credential(ctx)
	}
	if err != nil {
		return "", err
	}
	token, ok := cred.(connect.BearerToken)
	if !ok {
		return "", fmt.Errorf("need a bearer token, got %T", cred)
	}
	return string(token), nil
}

// authorityHost is the host of authority, in lowercase and without a port
// or brackets.
func authorityHost(authority string) string {
	host := authority
	if h, _, err := net.SplitHostPort(authority); err == nil {
		host = h
	}
	return strings.ToLower(strings.Trim(host, "[]"))
}

// SourceFailure marks an error from the credential source, so DownText can
// tell it apart from other reasons the tunnel went down.
type SourceFailure struct{ Err error }

func (e *SourceFailure) Error() string { return e.Err.Error() }
func (e *SourceFailure) Unwrap() error { return e.Err }

// Tag wraps src so its errors come back as a *SourceFailure. It keeps a
// Connector key's connect.KeySource methods, which the client needs to
// sign each token for its gateway.
func Tag(src connect.CredentialSource) connect.CredentialSource {
	if ks, ok := src.(connect.KeySource); ok {
		return taggedKey{KeySource: ks}
	}
	return tagged{src: src}
}

// tagged wraps a plain credential source's errors.
type tagged struct{ src connect.CredentialSource }

func (t tagged) Credential(ctx context.Context) (connect.Credential, error) {
	return tagErr(t.src.Credential(ctx))
}

// taggedKey wraps a KeySource's errors and keeps its VPC and Propagation.
type taggedKey struct{ connect.KeySource }

func (t taggedKey) Credential(ctx context.Context) (connect.Credential, error) {
	return tagErr(t.KeySource.Credential(ctx))
}

func (t taggedKey) CredentialFor(ctx context.Context, audience string) (connect.Credential, error) {
	return tagErr(t.KeySource.CredentialFor(ctx, audience))
}

func tagErr(cred connect.Credential, err error) (connect.Credential, error) {
	if err != nil {
		return nil, &SourceFailure{Err: err}
	}
	return cred, nil
}

// DownText is a Down event's error as the examples log it. A Down error
// can carry the credential source's error, whose text may hold credential
// material, so a source failure is logged without that text.
func DownText(err error) string {
	if err == nil {
		return ""
	}
	if _, ok := errors.AsType[*SourceFailure](err); ok {
		return "the credential source failed (error withheld from the log)"
	}
	return err.Error()
}
