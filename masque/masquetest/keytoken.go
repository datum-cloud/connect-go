// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masquetest

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"time"
)

// keyTokenPrefix is the version tag of a Connector key token.
const keyTokenPrefix = "dck1."

// Bounds the provider applies to a Connector key token.
const (
	keyTokenMaxLifetime = 300 // seconds from iat to exp
	keyTokenSkew        = 60 * time.Second
	keyTokenMinNonce    = 16 // bytes
)

// KeyClaims is the payload of a Connector key token.
type KeyClaims struct {
	Key      string `json:"key"`
	VPC      string `json:"vpc"`
	Audience string `json:"aud"`
	IssuedAt int64  `json:"iat"`
	Expires  int64  `json:"exp"`
	Nonce    string `json:"nonce"`
}

// ParseKeyToken returns the payload of the Connector key token token,
// dck1.<payload>.<signature>, and reports whether pub signed it. It reports
// false for a token that is malformed or has a member missing or extra.
func ParseKeyToken(token string, pub ed25519.PublicKey) (KeyClaims, bool) {
	rest, ok := strings.CutPrefix(token, keyTokenPrefix)
	if !ok {
		return KeyClaims{}, false
	}
	payload64, sig64, ok := strings.Cut(rest, ".")
	if !ok {
		return KeyClaims{}, false
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(payload64)
	if err != nil {
		return KeyClaims{}, false
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(sig64)
	if err != nil || len(pub) != ed25519.PublicKeySize ||
		!ed25519.Verify(pub, []byte(keyTokenPrefix+payload64), sig) {
		return KeyClaims{}, false
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(payload, &members); err != nil || len(members) != 6 {
		return KeyClaims{}, false
	}
	var c KeyClaims
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return KeyClaims{}, false
	}
	return c, true
}

// admitKey checks the Connector key token of r as the provider does and
// returns the status to refuse it with, or zero.
func (p *Provider) admitKey(r *http.Request, token string) int {
	now := time.Now()
	pub := p.opts.AuthorizedKey
	c, ok := ParseKeyToken(token, pub)
	if !ok || c.Key != hex.EncodeToString(pub) {
		return http.StatusUnauthorized
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(r.Host); err == nil {
		host = h
	}
	nonce, err := base64.RawURLEncoding.DecodeString(c.Nonce)
	switch {
	case c.Audience == "" || c.Audience != strings.ToLower(host),
		c.VPC != r.Header.Get("Galactic-VPC"),
		c.Expires <= c.IssuedAt || c.Expires-c.IssuedAt > keyTokenMaxLifetime,
		now.Before(time.Unix(c.IssuedAt, 0).Add(-keyTokenSkew)),
		now.After(time.Unix(c.Expires, 0).Add(keyTokenSkew)),
		err != nil || len(nonce) < keyTokenMinNonce:
		return http.StatusUnauthorized
	case c.VPC != p.opts.VPC:
		// The key is authorized, but for another VPC.
		return http.StatusForbidden
	}
	p.mu.Lock()
	code, until := p.keyCode, p.keyUntil
	p.mu.Unlock()
	if code != 0 && (until.IsZero() || now.Before(until)) {
		return code
	}
	return 0
}
