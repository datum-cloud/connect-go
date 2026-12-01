// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package connect

import (
	"bytes"
	"context"
	"crypto/tls"
)

// Credential is what a driver authenticates with: a [BearerToken] for
// MASQUE, a [KeyPair] for WireGuard or a [Certificate] for IPsec. The set is
// closed; a driver checks for the type it needs.
type Credential interface {
	// equal reports whether c is the same credential, so the Client can
	// tell a rotated credential from the one that was just refused.
	equal(c Credential) bool
}

// CredentialSource supplies the credential for each connection attempt.
// The Client asks again after a credential is refused, so a source that
// rereads a file or a keychain picks up a rotated credential.
type CredentialSource interface {
	Credential(ctx context.Context) (Credential, error)
}

// BearerToken is a credential sent as an HTTP bearer token.
type BearerToken string

func (t BearerToken) equal(c Credential) bool {
	o, ok := c.(BearerToken)
	return ok && o == t
}

// KeyPair is a Curve25519 key pair, as WireGuard uses. The private key is
// generated on the device and never leaves it; only the public key is
// registered.
type KeyPair struct {
	Private, Public [32]byte
}

func (k KeyPair) equal(c Credential) bool {
	o, ok := c.(KeyPair)
	return ok && o == k
}

// Certificate is an X.509 client certificate with its private key.
type Certificate struct {
	TLS tls.Certificate
}

func (k Certificate) equal(c Credential) bool {
	o, ok := c.(Certificate)
	if !ok || len(o.TLS.Certificate) != len(k.TLS.Certificate) {
		return false
	}
	for i := range k.TLS.Certificate {
		if !bytes.Equal(k.TLS.Certificate[i], o.TLS.Certificate[i]) {
			return false
		}
	}
	return true
}
