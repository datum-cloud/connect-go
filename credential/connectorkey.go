// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package credential

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"time"
	"unicode"

	"go.datum.net/connect-go"
)

// DefaultPropagation is how long a [ConnectorKey] refused with 401 is
// retried when its configuration doesn't say. The provider learns of a newly
// authorized key when it next syncs authorized keys, every 2 seconds, so a
// 401 soon after the key was authorized can mean "not yet".
const DefaultPropagation = 30 * time.Second

// keyTokenPrefix is the version tag of a Connector key token.
const keyTokenPrefix = "dck1."

// keyTokenLifetime is how long a token is valid after it is issued: the
// longest the provider accepts.
const keyTokenLifetime = 300 * time.Second

// keyTokenNonceSize is how many random bytes each token's nonce holds.
const keyTokenNonceSize = 16

// ConnectorKeyConfig describes a [ConnectorKey].
type ConnectorKeyConfig struct {
	// Seed is the key's 32-byte Ed25519 private key seed (RFC 8032).
	// Required. NewConnectorKey copies it.
	Seed []byte
	// KeyID is the key's ID: the lowercase hex of its 32-byte public key.
	// Required. It must be the public key of Seed.
	KeyID string
	// VPC is the VPC the key is authorized for, as namespace/name.
	// Required. It must be the client's masque.Config.VPC.
	VPC string
	// Propagation is how long the client retries a 401 before the key
	// counts as revoked. Zero means DefaultPropagation; a negative value is
	// invalid.
	Propagation time.Duration
}

// ConnectorKey is a credential source that signs a new token with an
// Ed25519 key for every attempt, instead of reading a token that someone
// else issued. The platform authorizes the key's public key for one VPC.
//
// Each token is a bearer token of the form dck1.<payload>.<signature>, as
// Datum's provider defines it. Its payload names the key, the VPC and the
// gateway host the client dials, and is valid for 300 seconds from the time
// it was signed, with a new random nonce each time, so no two tokens are the
// same credential.
//
// ConnectorKey implements [connect.KeySource]: a connect.Client asks it for
// a token for the host of masque.Config.Authority, retries a 401 until
// Propagation after the first, and stops at a 403. Its Credential method,
// which has no gateway host to sign for, always fails.
//
// A ConnectorKey never prints or logs its seed: fmt and log/slog show only
// its key ID and VPC. It is safe for concurrent use.
type ConnectorKey struct {
	key         ed25519.PrivateKey
	keyID       string
	vpc         string
	propagation time.Duration

	// now and random are time.Now and crypto/rand.Reader, except in tests.
	now    func() time.Time
	random io.Reader
}

var _ connect.KeySource = (*ConnectorKey)(nil)

// NewConnectorKey checks cfg and returns a ConnectorKey. Every error it
// returns wraps [connect.ErrInvalidConfig]: the seed is not 32 bytes, the
// key ID is not the lowercase hex of the seed's public key, the VPC is not
// namespace/name, or Propagation is negative.
func NewConnectorKey(cfg ConnectorKeyConfig) (*ConnectorKey, error) {
	if len(cfg.Seed) != ed25519.SeedSize {
		return nil, invalidConfig("the Connector key seed is %d bytes, want %d", len(cfg.Seed), ed25519.SeedSize)
	}
	key := ed25519.NewKeyFromSeed(cfg.Seed)
	if want := hex.EncodeToString(key.Public().(ed25519.PublicKey)); cfg.KeyID != want {
		return nil, invalidConfig("the Connector key ID %q is not the lowercase hex of the seed's public key", cfg.KeyID)
	}
	if !validVPC(cfg.VPC) {
		return nil, invalidConfig("the Connector key's VPC %q is not namespace/name", cfg.VPC)
	}
	switch {
	case cfg.Propagation == 0:
		cfg.Propagation = DefaultPropagation
	case cfg.Propagation < 0:
		return nil, invalidConfig("the Connector key's propagation %v is negative", cfg.Propagation)
	}
	return &ConnectorKey{
		key:         key,
		keyID:       cfg.KeyID,
		vpc:         cfg.VPC,
		propagation: cfg.Propagation,
		now:         time.Now,
		random:      rand.Reader,
	}, nil
}

// KeyID is the key's ID, the lowercase hex of its public key.
func (k *ConnectorKey) KeyID() string { return k.keyID }

// VPC is the VPC the key is authorized for.
func (k *ConnectorKey) VPC() string { return k.vpc }

// Propagation is how long the client retries a 401 before the key counts
// as revoked.
func (k *ConnectorKey) Propagation() time.Duration { return k.propagation }

// Credential implements connect.CredentialSource. It always fails: a token
// names the gateway host it is for, which only CredentialFor is given. A
// connect.Client calls CredentialFor.
func (k *ConnectorKey) Credential(context.Context) (connect.Credential, error) {
	return nil, errors.New("credential: a Connector key signs a token for a gateway host; call CredentialFor")
}

// CredentialFor signs a new token for the gateway host audience, such as
// the host of masque.Config.Authority, without a port. The host is sent in
// lowercase. It fails for an empty host or an IP address.
func (k *ConnectorKey) CredentialFor(_ context.Context, audience string) (connect.Credential, error) {
	audience = strings.ToLower(audience)
	if audience == "" {
		return nil, errors.New("credential: a Connector key token needs a gateway host")
	}
	if _, err := netip.ParseAddr(strings.Trim(audience, "[]")); err == nil {
		return nil, fmt.Errorf("credential: a Connector key token names a gateway host, not the IP address %q", audience)
	}
	nonce := make([]byte, keyTokenNonceSize)
	if _, err := io.ReadFull(k.random, nonce); err != nil {
		return nil, fmt.Errorf("credential: a Connector key token nonce: %w", err)
	}
	iat := k.now().Unix()
	// The members are in the order the provider documents; a struct, unlike
	// a map, keeps it.
	payload, err := json.Marshal(keyClaims{
		Key:      k.keyID,
		VPC:      k.vpc,
		Audience: audience,
		IssuedAt: iat,
		Expires:  iat + int64(keyTokenLifetime/time.Second),
		Nonce:    base64.RawURLEncoding.EncodeToString(nonce),
	})
	if err != nil {
		return nil, fmt.Errorf("credential: a Connector key token: %w", err)
	}
	signed := keyTokenPrefix + base64.RawURLEncoding.EncodeToString(payload)
	sig := ed25519.Sign(k.key, []byte(signed))
	return connect.BearerToken(signed + "." + base64.RawURLEncoding.EncodeToString(sig)), nil
}

// String describes the key by its ID and VPC, never its seed.
func (k *ConnectorKey) String() string {
	return fmt.Sprintf("credential.ConnectorKey{KeyID: %q, VPC: %q}", k.keyID, k.vpc)
}

// GoString is String, so %#v doesn't print the seed either.
func (k *ConnectorKey) GoString() string { return k.String() }

// LogValue logs the key by its ID and VPC, never its seed.
func (k *ConnectorKey) LogValue() slog.Value {
	return slog.GroupValue(slog.String("key_id", k.keyID), slog.String("vpc", k.vpc))
}

// keyClaims is a Connector key token's payload.
type keyClaims struct {
	Key      string `json:"key"`
	VPC      string `json:"vpc"`
	Audience string `json:"aud"`
	IssuedAt int64  `json:"iat"`
	Expires  int64  `json:"exp"`
	Nonce    string `json:"nonce"`
}

// invalidConfig returns an error wrapping connect.ErrInvalidConfig.
func invalidConfig(format string, args ...any) error {
	return fmt.Errorf("%w: credential: %s", connect.ErrInvalidConfig, fmt.Sprintf(format, args...))
}

// validVPC reports whether v is namespace/name: two non-empty parts, with
// no further slash, whitespace or control character, as masque.Config
// requires of its VPC.
func validVPC(v string) bool {
	ns, name, ok := strings.Cut(v, "/")
	return ok && ns != "" && name != "" && !strings.Contains(name, "/") &&
		strings.IndexFunc(v, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) < 0
}
