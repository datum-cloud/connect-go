// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package credential

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"go.datum.net/connect-go"
)

// The provider's interoperability vector: signing these claims with the key
// whose seed is 0x00, 0x01, ... 0x1f gives vectorToken byte for byte, since
// Ed25519 signatures are deterministic.
const (
	vectorKeyID = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"
	vectorToken = "dck1.eyJrZXkiOiIwM2ExMDdiZmYzY2UxMGJlMWQ3MGRkMThlNzRiYzA5OTY3ZTRkNjMwOWJhNTBkNWYxZGRjODY2NDEy" +
		"NTUzMWI4IiwidnBjIjoidGVuYW50L3ZwYyIsImF1ZCI6ImdhdGV3YXkuZXhhbXBsZS5jb20iLCJpYXQiOjE3OTg3NjE2MDAsImV4cCI6MTc5" +
		"ODc2MTkwMCwibm9uY2UiOiJBQUVDQXdRRkJnY0lDUW9MREEwT0R3In0.1TBwQ76HHWymcrDmHg3FeDXkHe369HGsFjrs4gC01zcuyOn4T2tz" +
		"b_ji6-fZ6NO-It4xHjVawODt9E8pk8L3DQ"
	vectorHost = "gateway.example.com"
	vectorVPC  = "tenant/vpc"
)

var vectorIssued = time.Unix(1798761600, 0)

// vectorSeed is 0x00, 0x01, ... 0x1f.
func vectorSeed() []byte {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	return seed
}

// counting is a reader that returns 0x00, 0x01, ... in order, like the
// vector's nonce.
type counting struct{ next byte }

func (c *counting) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = c.next
		c.next++
	}
	return len(b), nil
}

func vectorKey(t *testing.T) *ConnectorKey {
	t.Helper()
	k, err := NewConnectorKey(ConnectorKeyConfig{Seed: vectorSeed(), KeyID: vectorKeyID, VPC: vectorVPC})
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// decodeToken returns the payload of a dck1 token and checks its signature
// with pub.
func decodeToken(t *testing.T, tok connect.Credential, pub ed25519.PublicKey) keyClaims {
	t.Helper()
	s := string(tok.(connect.BearerToken))
	rest, ok := strings.CutPrefix(s, keyTokenPrefix)
	if !ok {
		t.Fatalf("token %q doesn't start with %q", s, keyTokenPrefix)
	}
	p64, sig64, _ := strings.Cut(rest, ".")
	sig, err := base64.RawURLEncoding.Strict().DecodeString(sig64)
	if err != nil || !ed25519.Verify(pub, []byte(keyTokenPrefix+p64), sig) {
		t.Fatalf("token signature doesn't verify: %v", err)
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(p64)
	if err != nil {
		t.Fatal(err)
	}
	var c keyClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// TestConnectorKeyVector covers CRED-07's vector clause: the source signs
// the provider's test vector byte for byte, with the audience lowercased.
func TestConnectorKeyVector(t *testing.T) {
	for _, aud := range []string{vectorHost, "Gateway.Example.COM"} {
		k := vectorKey(t)
		k.now = func() time.Time { return vectorIssued }
		k.random = &counting{}
		got, err := k.CredentialFor(t.Context(), aud)
		if err != nil {
			t.Fatal(err)
		}
		if got != connect.BearerToken(vectorToken) {
			t.Errorf("CredentialFor(%q) =\n%s\nwant\n%s", aud, got, vectorToken)
		}
	}
}

// TestConnectorKeyTokens covers the rest of CRED-07 for the source: every
// token is new, names the key, VPC and audience, expires 300 s after it was
// issued, and carries a fresh 16-byte nonce.
func TestConnectorKeyTokens(t *testing.T) {
	k := vectorKey(t)
	pub := ed25519.NewKeyFromSeed(vectorSeed()).Public().(ed25519.PublicKey)
	before := time.Now().Unix()
	a, err := k.CredentialFor(t.Context(), vectorHost)
	if err != nil {
		t.Fatal(err)
	}
	b, err := k.CredentialFor(t.Context(), vectorHost)
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Error("two tokens are the same credential")
	}
	ca, cb := decodeToken(t, a, pub), decodeToken(t, b, pub)
	for _, c := range []keyClaims{ca, cb} {
		if c.Key != vectorKeyID || c.VPC != vectorVPC || c.Audience != vectorHost {
			t.Errorf("claims %+v, want key %s, VPC %s and audience %s", c, vectorKeyID, vectorVPC, vectorHost)
		}
		if c.IssuedAt < before || c.IssuedAt > time.Now().Unix() {
			t.Errorf("iat %d is not the current time", c.IssuedAt)
		}
		if c.Expires-c.IssuedAt != 300 {
			t.Errorf("exp - iat = %d, want 300", c.Expires-c.IssuedAt)
		}
		if n, err := base64.RawURLEncoding.Strict().DecodeString(c.Nonce); err != nil || len(n) < 16 {
			t.Errorf("nonce %q is not base64url of at least 16 bytes: %v", c.Nonce, err)
		}
	}
	if ca.Nonce == cb.Nonce {
		t.Error("two tokens share a nonce")
	}
}

// TestConnectorKeyNeedsAHost checks that a token is never signed without a
// gateway host, nor for an IP address, and that Credential, which has no
// host, fails.
func TestConnectorKeyNeedsAHost(t *testing.T) {
	k := vectorKey(t)
	for _, aud := range []string{"", "192.0.2.10", "2001:db8::10", "[2001:db8::10]"} {
		if tok, err := k.CredentialFor(t.Context(), aud); err == nil {
			t.Errorf("CredentialFor(%q) = %v, want an error", aud, tok)
		}
	}
	if tok, err := k.Credential(t.Context()); err == nil {
		t.Errorf("Credential = %v, want an error", tok)
	}
}

// TestNewConnectorKeyRejects covers the source's part of CRED-08: a seed
// that is not 32 bytes, a key ID that isn't the lowercase hex of the seed's
// public key, a malformed VPC and a negative propagation are configuration
// errors.
func TestNewConnectorKeyRejects(t *testing.T) {
	other := hex.EncodeToString(ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey))
	for name, cfg := range map[string]ConnectorKeyConfig{
		"short seed":           {Seed: vectorSeed()[:31], KeyID: vectorKeyID, VPC: vectorVPC},
		"long seed":            {Seed: append(vectorSeed(), 0), KeyID: vectorKeyID, VPC: vectorVPC},
		"no seed":              {KeyID: vectorKeyID, VPC: vectorVPC},
		"another key's ID":     {Seed: vectorSeed(), KeyID: other, VPC: vectorVPC},
		"uppercase key ID":     {Seed: vectorSeed(), KeyID: strings.ToUpper(vectorKeyID), VPC: vectorVPC},
		"no key ID":            {Seed: vectorSeed(), VPC: vectorVPC},
		"no VPC":               {Seed: vectorSeed(), KeyID: vectorKeyID},
		"VPC without a name":   {Seed: vectorSeed(), KeyID: vectorKeyID, VPC: "tenant/"},
		"negative propagation": {Seed: vectorSeed(), KeyID: vectorKeyID, VPC: vectorVPC, Propagation: -time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewConnectorKey(cfg); !errors.Is(err, connect.ErrInvalidConfig) {
				t.Errorf("NewConnectorKey = %v, want an error wrapping ErrInvalidConfig", err)
			}
		})
	}
}

func TestConnectorKeyPropagation(t *testing.T) {
	if DefaultPropagation != 30*time.Second {
		t.Errorf("DefaultPropagation = %v, want the contract's 30s", DefaultPropagation)
	}
	if p := vectorKey(t).Propagation(); p != DefaultPropagation {
		t.Errorf("default propagation = %v, want 30s", p)
	}
	k, err := NewConnectorKey(ConnectorKeyConfig{Seed: vectorSeed(), KeyID: vectorKeyID, VPC: vectorVPC, Propagation: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if k.Propagation() != time.Minute || k.VPC() != vectorVPC || k.KeyID() != vectorKeyID {
		t.Errorf("got propagation %v, VPC %q, key ID %q", k.Propagation(), k.VPC(), k.KeyID())
	}
}

// TestConnectorKeyNeverPrintsSeed covers the source's part of CRED-14:
// formatting or logging the source shows its key ID, never its seed.
func TestConnectorKeyNeverPrintsSeed(t *testing.T) {
	k := vectorKey(t)
	var logs bytes.Buffer
	slog.New(slog.NewTextHandler(&logs, nil)).Info("source", "key", k)
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("source", "key", k)
	shown := logs.String() + fmt.Sprintf("%v %+v %#v %s", k, k, k, k)
	if !strings.Contains(shown, vectorKeyID) {
		t.Errorf("formatted source doesn't name its key ID: %s", shown)
	}
	seed := vectorSeed()
	for _, secret := range []string{hex.EncodeToString(seed), base64.StdEncoding.EncodeToString(seed), fmt.Sprint(seed)} {
		if strings.Contains(shown, secret) {
			t.Errorf("formatted source contains its seed: %s", shown)
		}
	}
}
